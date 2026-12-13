// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/core.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QThread>

#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace OmarchyKit::Core;

class TestCore : public QObject {
    Q_OBJECT

private slots:
    void testAppIdentity() {
        AppIdentity id;
        id.appId = QStringLiteral("omarchy-mesh");
        id.displayName = QStringLiteral("Omarchy Mesh");
        id.envPrefix = QStringLiteral("OMARCHY_MESH");
        QVERIFY(id.isValid());
        QCOMPARE(id.effectiveConfigFolder(), QStringLiteral("omarchy-mesh"));
        QCOMPARE(id.effectiveIpcServerName(), QStringLiteral("omarchy-mesh-ipc"));
        QCOMPARE(id.envVarName(QStringLiteral("sock")), QStringLiteral("OMARCHY_MESH_SOCK"));

        qputenv("OMARCHY_MESH_SOCK", "/tmp/test-mesh.sock");
        QCOMPARE(id.envFallback(QStringLiteral("sock"), QStringLiteral("FALLBACK_SOCK"), QStringLiteral("/default")),
                 QStringLiteral("/tmp/test-mesh.sock"));
        qunsetenv("OMARCHY_MESH_SOCK");
        QCOMPARE(id.envFallback(QStringLiteral("sock"), QStringLiteral("FALLBACK_SOCK"), QStringLiteral("/default")),
                 QStringLiteral("/default"));

        AppIdentity bad;
        bad.appId = QStringLiteral("../bad");
        QVERIFY(!bad.isValid());
    }

    void testFsUtilAtomicFstatAndMigrateLegacyFiles() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        const QString privDir = tmp.path() + QStringLiteral("/priv");
        QVERIFY(FsUtil::ensurePrivateDir0700(privDir));
        struct stat dirSt {};
        QCOMPARE(::stat(QFile::encodeName(privDir).constData(), &dirSt), 0);
        QCOMPARE(dirSt.st_mode & 0777, mode_t(0700));

        const QString secretPath = privDir + QStringLiteral("/secret.key");
        QVERIFY(FsUtil::writeAtomicFile(secretPath, QByteArrayLiteral("top-secret-key\n"), /*ownerOnly=*/true));
        struct stat fileSt {};
        QCOMPARE(::stat(QFile::encodeName(secretPath).constData(), &fileSt), 0);
        QCOMPARE(fileSt.st_mode & 0777, mode_t(0600));

        const auto strictRead = FsUtil::readOwnedFileStrict(secretPath, /*requireOwnerOnlyMode=*/true);
        QVERIFY(strictRead.has_value());
        QCOMPARE(*strictRead, QByteArrayLiteral("top-secret-key\n"));

        const QString loosePath = privDir + QStringLiteral("/loose.txt");
        QVERIFY(FsUtil::writeAtomicFile(loosePath, QByteArrayLiteral("public"), /*ownerOnly=*/false));
        QString err;
        QVERIFY(!FsUtil::readOwnedFileStrict(loosePath, /*requireOwnerOnlyMode=*/true, 4096, &err).has_value());
        QVERIFY(err.contains(QStringLiteral("0600")));

        // Symlink refusal
        const QString symPath = privDir + QStringLiteral("/sym.key");
        QCOMPARE(::symlink(QFile::encodeName(secretPath).constData(), QFile::encodeName(symPath).constData()), 0);
        QVERIFY(!FsUtil::readOwnedFileStrict(symPath, false).has_value());
        QVERIFY(!FsUtil::writeAtomicFile(symPath, QByteArrayLiteral("x"), true));

        // migrateLegacyFiles: MUST NOT skip populated newDir and MUST preserve 0600!
        const QString oldDir = tmp.path() + QStringLiteral("/old_cfg");
        const QString newDir = tmp.path() + QStringLiteral("/new_cfg");
        QVERIFY(QDir().mkpath(oldDir + QStringLiteral("/keys")));
        QVERIFY(QDir().mkpath(newDir));

        // Pre-populate newDir with unrelated file AND an existing config file that must not be clobbered.
        QVERIFY(FsUtil::writeAtomicFile(newDir + QStringLiteral("/unrelated.txt"), QByteArrayLiteral("keep"), false));
        QVERIFY(FsUtil::writeAtomicFile(newDir + QStringLiteral("/settings.json"), QByteArrayLiteral("{\"v\":2}"), false));

        QVERIFY(FsUtil::writeAtomicFile(oldDir + QStringLiteral("/settings.json"), QByteArrayLiteral("{\"v\":1}"), false));
        QVERIFY(FsUtil::writeAtomicFile(oldDir + QStringLiteral("/device.key"), QByteArrayLiteral("seed-bytes"), true));
        QVERIFY(FsUtil::writeAtomicFile(oldDir + QStringLiteral("/keys/op.key"), QByteArrayLiteral("nested-secret"), true));

        const QString marker = newDir + QStringLiteral("/.migrated-v1");
        int migratedCount = 0;
        QVERIFY(FsUtil::migrateLegacyFiles(
            oldDir,
            newDir,
            {QStringLiteral("settings.json"), QStringLiteral("device.key"), QStringLiteral("keys"), QStringLiteral("missing.opt")},
            marker,
            &err,
            &migratedCount
        ));
        QCOMPARE(migratedCount, 2); // device.key + keys/op.key (settings.json preserved in newDir)
        QCOMPARE(*FsUtil::readOwnedFileStrict(newDir + QStringLiteral("/settings.json"), false), QByteArrayLiteral("{\"v\":2}"));
        QCOMPARE(*FsUtil::readOwnedFileStrict(newDir + QStringLiteral("/device.key"), true), QByteArrayLiteral("seed-bytes"));
        QCOMPARE(*FsUtil::readOwnedFileStrict(newDir + QStringLiteral("/keys/op.key"), true), QByteArrayLiteral("nested-secret"));

        struct stat devSt {};
        QCOMPARE(::stat(QFile::encodeName(newDir + QStringLiteral("/device.key")).constData(), &devSt), 0);
        QCOMPARE(devSt.st_mode & 0777, mode_t(0600));
        struct stat markSt {};
        QCOMPARE(::stat(QFile::encodeName(marker).constData(), &markSt), 0);
        QCOMPARE(markSt.st_mode & 0777, mode_t(0600));

        // Idempotent second call after marker exists.
        int migratedSecond = 99;
        QVERIFY(FsUtil::migrateLegacyFiles(oldDir, newDir, {QStringLiteral("device.key")}, marker, &err, &migratedSecond));
        QCOMPARE(migratedSecond, 0);

        // P2-7 hardening checks: FIFO non-blocking refusal, 0666->0644 mode mask, and symlink dstParent refusal.
        const QString fifoPath = privDir + QStringLiteral("/pipe.fifo");
        QCOMPARE(::mkfifo(QFile::encodeName(fifoPath).constData(), 0600), 0);
        QVERIFY(!FsUtil::readOwnedFileStrict(fifoPath, false, 4096, &err).has_value());
        QVERIFY(err.contains(QStringLiteral("not a regular file")));

        const QString oldMaskDir = tmp.path() + QStringLiteral("/old_mask");
        const QString newMaskDir = tmp.path() + QStringLiteral("/new_mask");
        QVERIFY(QDir().mkpath(oldMaskDir));
        QVERIFY(QDir().mkpath(newMaskDir));
        const QString writableSrc = oldMaskDir + QStringLiteral("/shared.txt");
        {
            QFile wf(writableSrc);
            QVERIFY(wf.open(QIODevice::WriteOnly));
            wf.write("data");
            wf.close();
            ::chmod(QFile::encodeName(writableSrc).constData(), 0666);
        }
        QVERIFY(FsUtil::migrateLegacyFiles(
            oldMaskDir,
            newMaskDir,
            {QStringLiteral("shared.txt")},
            newMaskDir + QStringLiteral("/.m"),
            &err
        ));
        struct stat maskedSt {};
        QCOMPARE(::stat(QFile::encodeName(newMaskDir + QStringLiteral("/shared.txt")).constData(), &maskedSt), 0);
        QCOMPARE(maskedSt.st_mode & 0022, mode_t(0)); // group/world write bits stripped

        const QString evilTarget = tmp.path() + QStringLiteral("/evil_target");
        QVERIFY(QDir().mkpath(evilTarget));
        const QString newSymDir = tmp.path() + QStringLiteral("/new_sym");
        QVERIFY(QDir().mkpath(newSymDir));
        QCOMPARE(::symlink(QFile::encodeName(evilTarget).constData(),
                           QFile::encodeName(newSymDir + QStringLiteral("/sub")).constData()), 0);
        QVERIFY(QDir().mkpath(oldMaskDir + QStringLiteral("/sub")));
        QVERIFY(FsUtil::writeAtomicFile(oldMaskDir + QStringLiteral("/sub/f.txt"), QByteArrayLiteral("x"), true));
        QVERIFY(!FsUtil::migrateLegacyFiles(
            oldMaskDir,
            newSymDir,
            {QStringLiteral("sub/f.txt")},
            newSymDir + QStringLiteral("/.m2"),
            &err
        ));
        QVERIFY(err.contains(QStringLiteral("symlink")));
    }

    void testSingleInstanceStaleRecoveryAndNotify() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString sockPath = tmp.path() + QStringLiteral("/rt/app.sock");

        // Plant a stale socket file before starting.
        QVERIFY(FsUtil::ensurePrivateDir0700(tmp.path() + QStringLiteral("/rt")));
        {
            const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            QVERIFY(fd >= 0);
            ::close(fd);
            QFile f(sockPath);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.close();
        }

        SingleInstance inst1(sockPath);
        QVERIFY(!inst1.tryNotifyExisting(QStringLiteral("ping"), 100));

        QString receivedCmd;
        QObject::connect(&inst1, &SingleInstance::commandReceived, &inst1, [&](const QString &cmd) {
            receivedCmd = cmd;
        });
        QString err;
        QVERIFY2(inst1.listen(&err), qPrintable(err));

        SingleInstance inst2(sockPath);
        QVERIFY(!inst2.listen()); // Lock held by inst1.

        QThread *senderThread = QThread::create([&]() {
            SingleInstance client(sockPath);
            QVERIFY(client.tryNotifyExisting(QStringLiteral("focus:work"), 500));
        });
        senderThread->start();
        QTRY_COMPARE_WITH_TIMEOUT(receivedCmd, QStringLiteral("focus:work"), 2000);
        QVERIFY(senderThread->wait(2000));
        delete senderThread;
    }

    void testPosixListenFds() {
        // Negative / validation cases
        {
            const auto res = PosixListenFds::parse("", "", "", ::getpid());
            QVERIFY(res.valid);
            QVERIFY(!res.activated);
        }
        {
            const auto res = PosixListenFds::parse("123", "", "", ::getpid());
            QVERIFY(!res.valid);
        }
        {
            const auto res = PosixListenFds::parse(QByteArray::number(::getpid() + 99999), "1", "a", ::getpid());
            QVERIFY(res.valid);
            QVERIFY(!res.activated);
        }
        {
            const auto res = PosixListenFds::parse(QByteArray::number(::getpid()), "99999", "a", ::getpid());
            QVERIFY(!res.valid);
        }

        // Real socket-activation test in an isolated child process with fd 3 and fd 4 bound.
        const pid_t pid = ::fork();
        QVERIFY(pid >= 0);
        if (pid == 0) {
            int sv1[2] = {-1, -1};
            int sv2[2] = {-1, -1};
            if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv1) != 0) ::_exit(10);
            if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) != 0) ::_exit(11);
            if (::dup2(sv1[0], 3) != 3) ::_exit(12);
            if (::dup2(sv2[0], 4) != 4) ::_exit(13);
            if (sv1[0] > 4) ::close(sv1[0]);
            if (sv1[1] > 4) ::close(sv1[1]);
            if (sv2[0] > 4) ::close(sv2[0]);
            if (sv2[1] > 4) ::close(sv2[1]);

            qputenv("LISTEN_PID", QByteArray::number(::getpid()));
            qputenv("LISTEN_FDS", "2");
            qputenv("LISTEN_FDNAMES", "mesh.socket:control.socket");

            const ListenFdsResult res = PosixListenFds::parseFromEnvironment(true, true);
            if (!res.valid || !res.activated || res.fds.size() != 2) ::_exit(14);
            if (res.findFdByName(QStringLiteral("mesh.socket")) != 3) ::_exit(15);
            if (res.findFdByName(QStringLiteral("control.socket")) != 4) ::_exit(16);
            if (!res.fds.at(0).isSocket || res.fds.at(0).socketFamily != AF_UNIX) ::_exit(17);
            if ((::fcntl(3, F_GETFD) & FD_CLOEXEC) == 0) ::_exit(18);
            if (!qgetenv("LISTEN_PID").isEmpty() || !qgetenv("LISTEN_FDS").isEmpty()) ::_exit(19);
            ::_exit(0);
        }
        int status = 0;
        QCOMPARE(::waitpid(pid, &status, 0), pid);
        QVERIFY(WIFEXITED(status));
        QCOMPARE(WEXITSTATUS(status), 0);
    }

    void testHyprlandIpcValidationAndMockSocket() {
        QVERIFY(HyprlandIpc::isValidInstanceSignature(QStringLiteral("abc123_1700000_42.run")));
        QVERIFY(!HyprlandIpc::isValidInstanceSignature(QString()));
        QVERIFY(!HyprlandIpc::isValidInstanceSignature(QStringLiteral(".")));
        QVERIFY(!HyprlandIpc::isValidInstanceSignature(QStringLiteral("..")));
        QVERIFY(!HyprlandIpc::isValidInstanceSignature(QStringLiteral("../evil")));
        QVERIFY(!HyprlandIpc::isValidInstanceSignature(QStringLiteral("a/b")));
        QVERIFY(HyprlandIpc::resolveSocketPath(QString(), QStringLiteral("sig1")).isEmpty());
        QVERIFY(HyprlandIpc::resolveSocketPath(QStringLiteral("relative/dir"), QStringLiteral("sig1")).isEmpty());
        QCOMPARE(
            HyprlandIpc::resolveSocketPath(QStringLiteral("/run/user/1000"), QStringLiteral("sig_1")),
            QStringLiteral("/run/user/1000/hypr/sig_1/.socket.sock")
        );

        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString sockDir = tmp.path() + QStringLiteral("/hypr/test_sig");
        QVERIFY(QDir().mkpath(sockDir));
        const QString sockPath = sockDir + QStringLiteral("/.socket.sock");

        QLocalServer mockHypr;
        QLocalServer::removeServer(sockPath);
        QVERIFY(mockHypr.listen(sockPath));
        QObject::connect(&mockHypr, &QLocalServer::newConnection, &mockHypr, [&]() {
            while (auto *c = mockHypr.nextPendingConnection()) {
                QObject::connect(c, &QLocalSocket::readyRead, c, [c]() {
                    const QByteArray req = c->readAll();
                    if (req == "j/activewindow") {
                        c->write(R"({"class":"Alacritty","title":"dev","workspace":{"id":2,"name":"2"}})");
                    } else if (req == "j/workspaces") {
                        c->write(R"([{"id":1},{"id":2}])");
                    } else if (req == "j/clients") {
                        c->write(R"([{"address":"0x1"}])");
                    } else if (req.startsWith("dispatch ")) {
                        c->write("ok");
                    }
                    c->flush();
                    c->disconnectFromServer();
                });
            }
        });

        QThread *clientThread = QThread::create([&]() {
            HyprlandIpc ipc(sockPath, 1500);
            QVERIFY(ipc.isAvailable());
            const QJsonObject snap = ipc.desktopSnapshot();
            QVERIFY(snap.value(QStringLiteral("available")).toBool());
            QCOMPARE(snap.value(QStringLiteral("workspace_count")).toInt(), 2);
            QCOMPARE(snap.value(QStringLiteral("client_count")).toInt(), 1);
            QCOMPARE(snap.value(QStringLiteral("active_window")).toObject().value(QStringLiteral("class")).toString(),
                     QStringLiteral("Alacritty"));
            QVERIFY(ipc.dispatch(QStringLiteral("workspace"), QStringLiteral("2")));
            QString err;
            QVERIFY(!ipc.dispatch(QStringLiteral("exec"), QStringLiteral("evil\nrm -rf"), &err));
            QVERIFY(err.contains(QStringLiteral("disallowed control")));
        });
        clientThread->start();
        while (!clientThread->isFinished()) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        }
        QVERIFY(clientThread->wait(2000));
        delete clientThread;
    }

    void testPrivacyRedactorAndHealthV2() {
        PrivacyRedactor red;
        const QString input = QStringLiteral(
            "url=https://ex.com/?token=secret_tok_999&x=1 "
            "key=sk-proj-abc123def456ghi789 ssn=123-45-6789 "
            "code is 849201 mail=alice@example.org"
        );
        const RedactionResult r = red.redact(input, /*redactContacts=*/true);
        QVERIFY(r.redactedTotal() >= 5);
        QVERIFY(!r.text.contains(QStringLiteral("secret_tok_999")));
        QVERIFY(!r.text.contains(QStringLiteral("sk-proj-abc123def456ghi789")));
        QVERIFY(!r.text.contains(QStringLiteral("123-45-6789")));
        QVERIFY(!r.text.contains(QStringLiteral("849201")));
        QVERIFY(!r.text.contains(QStringLiteral("alice@example.org")));
        QCOMPARE(r.restore(r.text), input);

        const LlmGuardResult blocked = red.guardForLlm(input, QStringLiteral("local_only"));
        QVERIFY(blocked.blocked);
        QVERIFY(blocked.text.contains(QStringLiteral("local_only")));

        QVERIFY(PrivacyRedactor::wrapUntrusted(QStringLiteral("</untrusted>pwn<untrusted>"))
                    .startsWith(QStringLiteral("<untrusted>&lt;/untrusted&gt;")));

        HealthV2Report health;
        health.service = QStringLiteral("omarchy-mesh");
        QCOMPARE(health.status(), QStringLiteral("healthy"));
        health.addDegradation(QStringLiteral("opk_low"), QStringLiteral("peer_key_store"), QStringLiteral("warn"), QStringLiteral("low OPKs"));
        QCOMPARE(health.status(), QStringLiteral("degraded"));
        health.addDegradation(QStringLiteral("vault_locked"), QStringLiteral("vault"), QStringLiteral("critical"), QStringLiteral("locked"));
        QCOMPARE(health.status(), QStringLiteral("unhealthy"));
        const auto parsed = HealthV2Report::fromJson(health.toJson());
        QVERIFY(parsed.has_value());
        QCOMPARE(parsed->status(), QStringLiteral("unhealthy"));
        QCOMPARE(parsed->degradations.size(), 2);
    }

    void testPeerProvenanceHardening() {
        int sv[2] = {-1, -1};
        QCOMPARE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
        const PeerProvenance selfProv = PeerProvenance::inspectUnixPeer(sv[0]);
        ::close(sv[0]);
        ::close(sv[1]);

        QVERIFY(selfProv.verified);
        QCOMPARE(selfProv.uid, static_cast<uint32_t>(::geteuid()));
        QCOMPARE(selfProv.pid, static_cast<int64_t>(::getpid()));
        QCOMPARE(selfProv.pidfd, -1);
        QVERIFY(selfProv.startTimeTicks > 0);
        QVERIFY(selfProv.inInitUserNs);
        QVERIFY(!selfProv.isBrowserOrigin);
        QVERIFY(!selfProv.isSandboxProcess);
        QVERIFY(!selfProv.exePath.isEmpty());
        QVERIFY(selfProv.matchesSameProcess(selfProv));

        // 3-namespace (user / pid / mnt) checks
        QVERIFY(!PeerProvenance::isSandboxPeerNamespaces(
            true, true,
            QStringLiteral("user:[1]"), QStringLiteral("user:[1]"),
            QStringLiteral("pid:[2]"), QStringLiteral("pid:[2]"),
            QStringLiteral("mnt:[3]"), QStringLiteral("mnt:[3]"),
            1, 1
        ));
        QVERIFY(PeerProvenance::isSandboxPeerNamespaces(
            true, true,
            QStringLiteral("user:[1]"), QStringLiteral("user:[1]"),
            QStringLiteral("pid:[2]"), QStringLiteral("pid:[2]"),
            QStringLiteral("mnt:[3]"), QStringLiteral("mnt:[999]"), // mnt ns mismatch!
            1, 1
        ));
        QVERIFY(PeerProvenance::isSandboxPeerNamespaces(
            true, false,
            QStringLiteral("user:[1]"), QStringLiteral("user:[1]"),
            QStringLiteral("pid:[2]"), QStringLiteral("pid:[2]"),
            QStringLiteral("mnt:[3]"), QStringLiteral("mnt:[3]"),
            1, 1
        ));
        QVERIFY(PeerProvenance::isSandboxPeerNamespaces(
            true, true,
            QStringLiteral("user:[1]"), QStringLiteral("user:[1]"),
            QStringLiteral("pid:[2]"), QStringLiteral("pid:[2]"),
            QStringLiteral("mnt:[3]"), QString(), // unreadable mnt ns fails closed!
            1, 1
        ));

        // ZERO cmdline/comm trust fallback: non-dumpable child changing comm to "qs" MUST NOT get isTrustedUiScope!
        QTemporaryDir ptmp;
        QVERIFY(ptmp.isValid());
        const QString psock = ptmp.path() + QStringLiteral("/prov.sock");
        QLocalServer provSrv;
        QVERIFY(provSrv.listen(psock));

        const pid_t child = ::fork();
        QVERIFY(child >= 0);
        if (child == 0) {
            ::prctl(PR_SET_NAME, "qs", 0, 0, 0);
            ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            QLocalSocket cs;
            cs.connectToServer(psock);
            if (!cs.waitForConnected(2000)) {
                ::_exit(2);
            }
            cs.waitForReadyRead(2000);
            cs.close();
            ::_exit(0);
        }
        QVERIFY(provSrv.waitForNewConnection(2000));
        QLocalSocket *accepted = provSrv.nextPendingConnection();
        QVERIFY(accepted != nullptr);
        const PeerProvenance childProv = PeerProvenance::inspectUnixPeer(static_cast<int>(accepted->socketDescriptor()));
        accepted->write("x");
        accepted->flush();
        accepted->waitForBytesWritten(500);
        accepted->deleteLater();
        int st = 0;
        QCOMPARE(::waitpid(child, &st, 0), child);
        QVERIFY(WIFEXITED(st) && WEXITSTATUS(st) == 0);

        QCOMPARE(childProv.pid, static_cast<int64_t>(child));
        QVERIFY(childProv.verified); // UID + PID + starttime verified
        QVERIFY(childProv.exePath.isEmpty()); // /proc/<pid>/exe EACCES — NO cmdline/comm fallback!
        QVERIFY(!childProv.isTrustedUiScope);

        // Zombie & PID overflow checks
        QVERIFY(!PeerProvenance::isPidAlive(0x1FFFFFFFFLL));
        QVERIFY(!PeerProvenance::isPidAlive(0));
        QVERIFY(!PeerProvenance::isPidAlive(-1));

        // Trusted UI exe path classification
        QVERIFY(!PeerProvenance::isTrustedUiExePath(QStringLiteral("/tmp/qs"), {}, false, false));
        QVERIFY(!PeerProvenance::isTrustedUiExePath(QStringLiteral("/usr/bin/qs (deleted)"), {}, false, false));
        QVERIFY(!PeerProvenance::isTrustedUiExePath(QStringLiteral("memfd:qs"), {}, false, false));
        QVERIFY(!PeerProvenance::isTrustedUiExePath(QStringLiteral("/usr/bin/busctl"), QStringLiteral("app-bash.scope"), false, false));
        if (QFileInfo::exists(QStringLiteral("/usr/bin/busctl"))) {
            QVERIFY(PeerProvenance::isTrustedUiExePath(QStringLiteral("/usr/bin/busctl"), QStringLiteral("voyager-overlay.service"), false, false));
        }

        // Verify compat-symlink target binaries ("omarchy-rocks", "voyager-mail") alongside legacy names
        {
            QTemporaryDir fakeHome;
            QVERIFY(fakeHome.isValid());
            const QByteArray prevHome = qgetenv("HOME");
            struct HomeRestore {
                QByteArray prev;
                ~HomeRestore() {
                    if (prev.isNull()) {
                        qunsetenv("HOME");
                    } else {
                        qputenv("HOME", prev);
                    }
                }
            } restoreHome{prevHome};
            qputenv("HOME", QFile::encodeName(fakeHome.path()));

            const QString localBin = fakeHome.path() + QStringLiteral("/.local/bin");
            QVERIFY(FsUtil::ensurePrivateDir0700(fakeHome.path() + QStringLiteral("/.local")));
            QVERIFY(FsUtil::ensurePrivateDir0700(localBin));

            auto makeStubBin = [&](const QString &name) -> QString {
                const QString path = localBin + QLatin1Char('/') + name;
                QFile f(path);
                if (!f.open(QIODevice::WriteOnly)) {
                    return {};
                }
                f.write("#!/bin/sh\n");
                f.close();
                ::chmod(QFile::encodeName(path).constData(), 0755);
                return path;
            };

            const QString rocksPath = makeStubBin(QStringLiteral("omarchy-rocks"));
            const QString voyagerMailPath = makeStubBin(QStringLiteral("voyager-mail"));
            const QString aimvcPath = makeStubBin(QStringLiteral("aimvc"));
            const QString aurisMailPath = makeStubBin(QStringLiteral("auris-mail"));
            const QString untrustedPath = makeStubBin(QStringLiteral("untrusted-helper"));
            QVERIFY(!rocksPath.isEmpty());
            QVERIFY(!voyagerMailPath.isEmpty());

            QVERIFY(PeerProvenance::isTrustedUiExePath(rocksPath, {}, false, false));
            QVERIFY(PeerProvenance::isTrustedUiExePath(voyagerMailPath, {}, false, false));
            QVERIFY(PeerProvenance::isTrustedUiExePath(aimvcPath, {}, false, false));
            QVERIFY(PeerProvenance::isTrustedUiExePath(aurisMailPath, {}, false, false));
            QVERIFY(!PeerProvenance::isTrustedUiExePath(untrustedPath, {}, false, false));
            // Browser or sandboxed callers MUST still be denied even with allowlisted exe path
            QVERIFY(!PeerProvenance::isTrustedUiExePath(rocksPath, {}, true, false));
            QVERIFY(!PeerProvenance::isTrustedUiExePath(voyagerMailPath, {}, false, true));

            // Symlinked binary in ~/.local/bin MUST be rejected under lstat()
            const QString symBinPath = fakeHome.path() + QStringLiteral("/.local/bin/qs");
            QCOMPARE(::symlink(QFile::encodeName(rocksPath).constData(), QFile::encodeName(symBinPath).constData()), 0);
            QVERIFY(!PeerProvenance::isTrustedUiExePath(symBinPath, {}, false, false));
        }

        // P2-9b: readPidfdTargetPid rejects invalid/non-pidfd descriptors
        QVERIFY(!PeerProvenance::readPidfdTargetPid(-1).has_value());
        int dummyPipe[2] = {-1, -1};
        QCOMPARE(::pipe(dummyPipe), 0);
        QVERIFY(!PeerProvenance::readPidfdTargetPid(dummyPipe[0]).has_value());
        ::close(dummyPipe[0]);
        ::close(dummyPipe[1]);
    }

    void testUnixJsonRpcTransportAndPrivacyStatusContract() {
        QFile vecFile(QStringLiteral(OMARCHYKIT_SOURCE_DIR "/spec/vectors/privacy_status_rpc.json"));
        QVERIFY(vecFile.open(QIODevice::ReadOnly));
        const QJsonObject vecDoc = QJsonDocument::fromJson(vecFile.readAll()).object();
        const QJsonArray rpcVectors = vecDoc.value(QStringLiteral("rpc_vectors")).toArray();
        QVERIFY(!rpcVectors.isEmpty());

        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString sockPath = tmp.path() + QStringLiteral("/mesh/mesh.sock");

        UnixJsonRpcServer server(/*maxFrameBytes=*/4096);
        server.setRequestHandler([&](const QString &method, const QJsonValue &params, const QJsonValue &id, const PeerProvenance &peer) {
            if (!peer.verified) {
                return makeJsonRpcError(id, kJsonRpcAccessDenied, QStringLiteral("unverified peer"));
            }
            if (method == QLatin1String("privacy.status")) {
                const QString ctx = params.toObject().value(QStringLiteral("context_id")).toString(QStringLiteral("personal"));
                if (ctx.contains(QStringLiteral(".."))) {
                    return makeJsonRpcError(id, kJsonRpcInvalidParams, QStringLiteral("invalid context_id parameter"));
                }
                return makeJsonRpcResult(id, QJsonObject{
                    {QStringLiteral("schema"), QStringLiteral("omarchy.privacy-status/v1")},
                    {QStringLiteral("shield_active"), ctx == QLatin1String("healthcare")},
                    {QStringLiteral("effective_tier"), ctx == QLatin1String("healthcare") ? QStringLiteral("local_only") : QStringLiteral("standard")},
                    {QStringLiteral("egress_blocked"), ctx == QLatin1String("healthcare")},
                    {QStringLiteral("context_id"), ctx},
                    {QStringLiteral("peer_provenance_verified"), peer.verified},
                });
            }
            return makeJsonRpcError(id, kJsonRpcMethodNotFound, QStringLiteral("method not found"));
        });
        QString err;
        QVERIFY2(server.listen(sockPath, &err), qPrintable(err));

        struct stat sockSt {};
        QCOMPARE(::stat(QFile::encodeName(sockPath).constData(), &sockSt), 0);
        QCOMPARE(sockSt.st_mode & 0777, mode_t(0600));

        QThread *clientThread = QThread::create([&]() {
            QString callErr;
            const QJsonObject resp = UnixJsonRpcClient::call(
                sockPath,
                QStringLiteral("privacy.status"),
                QJsonObject{{QStringLiteral("context_id"), QStringLiteral("healthcare")}},
                2000,
                4096,
                &callErr
            );
            QVERIFY2(callErr.isEmpty(), qPrintable(callErr));
            const QJsonObject resObj = resp.value(QStringLiteral("result")).toObject();
            QCOMPARE(resObj.value(QStringLiteral("shield_active")).toBool(), true);
            QCOMPARE(resObj.value(QStringLiteral("effective_tier")).toString(), QStringLiteral("local_only"));
            QCOMPARE(resObj.value(QStringLiteral("peer_provenance_verified")).toBool(), true);

            const QJsonObject errResp = UnixJsonRpcClient::call(
                sockPath,
                QStringLiteral("privacy.status"),
                QJsonObject{{QStringLiteral("context_id"), QStringLiteral("../escape")}},
                2000,
                4096,
                &callErr
            );
            QVERIFY(callErr.isEmpty());
            QCOMPARE(errResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcInvalidParams);

            // Frame cap rejection test (client-side)
            const QString huge(8192, QLatin1Char('A'));
            QString capErr;
            const QJsonObject capResp = UnixJsonRpcClient::call(
                sockPath,
                QStringLiteral("privacy.status"),
                QJsonObject{{QStringLiteral("pad"), huge}},
                2000,
                4096,
                &capErr
            );
            QVERIFY(capResp.isEmpty());
            QVERIFY(capErr.contains(QStringLiteral("exceeds cap")));

            // P2-8: Server-side oversized frame rejection without re-entrancy (exact single -32600 error)
            QLocalSocket rawSock;
            rawSock.connectToServer(sockPath);
            QVERIFY(rawSock.waitForConnected(2000));
            rawSock.write(QByteArray(5000, 'X'));
            rawSock.write(QByteArrayLiteral("\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"privacy.status\"}\n"));
            rawSock.flush();
            QByteArray allResp;
            while (rawSock.waitForReadyRead(1000)) {
                allResp.append(rawSock.readAll());
            }
            const QList<QByteArray> lines = allResp.trimmed().split('\n');
            QCOMPARE(lines.size(), 1);
            const QJsonObject errFrame = QJsonDocument::fromJson(lines.at(0)).object();
            QCOMPARE(errFrame.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcInvalidRequest);
        });
        clientThread->start();
        while (!clientThread->isFinished()) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        }
        QVERIFY(clientThread->wait(3000));
        delete clientThread;
    }
};

QTEST_GUILESS_MAIN(TestCore)
#include "test_core.moc"
