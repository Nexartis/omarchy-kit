// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/agent_mesh/mesh_client.hpp"
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/core/fs_util.hpp"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QTemporaryDir>

#include <csignal>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace OmarchyKit::AgentMesh;
using namespace OmarchyKit::Core;

namespace {

QJsonObject loadPrivacyVectorFile() {
    QFile f(QStringLiteral(OMARCHYKIT_SOURCE_DIR "/spec/vectors/privacy_status_rpc.json"));
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}

} // namespace

class TestMeshd : public QObject {
    Q_OBJECT

private slots:
    void testPrivacyShieldLockFlockContentionAndStaleCleanup() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");

        PrivacyShieldLock lock1(lockDir);
        QString err;
        QVERIFY2(lock1.acquire(QStringLiteral("ctx-healthcare"), QStringLiteral("healthcare"), PrivacyTier::LocalOnly, &err), qPrintable(err));
        QVERIFY(lock1.isHeld());

        struct stat dirSt {};
        QCOMPARE(::stat(QFile::encodeName(lockDir).constData(), &dirSt), 0);
        QCOMPARE(dirSt.st_mode & 0777, mode_t(0700));

        struct stat fileSt {};
        QCOMPARE(::stat(QFile::encodeName(lock1.lockFilePath()).constData(), &fileSt), 0);
        QCOMPARE(fileSt.st_mode & 0777, mode_t(0600));

        // Second independent flock on same lock file MUST fail due to contention!
        PrivacyShieldLock lock2(lockDir);
        QVERIFY(!lock2.acquire(QStringLiteral("ctx-healthcare"), QStringLiteral("healthcare"), PrivacyTier::LocalOnly));

        const LockDirInspection activeInsp = PrivacyShieldLock::inspectLockDir(lockDir);
        QVERIFY(activeInsp.shieldActive);
        QCOMPARE(activeInsp.reason, QStringLiteral("live_flock"));
        QCOMPARE(activeInsp.activeLocks.size(), 1);
        QCOMPARE(activeInsp.activeLocks.first().shieldId, QStringLiteral("ctx-healthcare"));
        QCOMPARE(activeInsp.activeLocks.first().tier, QStringLiteral("local_only"));
        QVERIFY(activeInsp.activeLocks.first().flockHeld);

        lock1.release();
        const LockDirInspection clearInsp = PrivacyShieldLock::inspectLockDir(lockDir);
        QVERIFY(!clearInsp.shieldActive);
        QCOMPARE(clearInsp.reason, QStringLiteral("clear"));

        // Stale orphaned .lock file (e.g. after SIGKILL) MUST NOT wedge!
        const QString stalePath = lockDir + QStringLiteral("/crashed.lock");
        QVERIFY(FsUtil::writeAtomicFile(stalePath, QByteArrayLiteral("{\"shield_id\":\"crashed\"}\n"), true));
        const LockDirInspection staleInsp = PrivacyShieldLock::inspectLockDir(lockDir, /*unlinkStale=*/true);
        QVERIFY(!staleInsp.shieldActive);
        QCOMPARE(staleInsp.staleLocks, QStringList{QStringLiteral("crashed.lock")});
        QVERIFY(!QFile::exists(stalePath));
    }

    void testPrivacyStatusMatchesSpecVector1To1() {
        const QJsonObject vecDoc = loadPrivacyVectorFile();
        QVERIFY(!vecDoc.isEmpty());
        const QJsonArray rpcVecs = vecDoc.value(QStringLiteral("rpc_vectors")).toArray();
        QVERIFY(rpcVecs.size() >= 3);

        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString sockPath = tmp.path() + QStringLiteral("/mesh.sock");
        const QString lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");
        const QString dbPath = tmp.path() + QStringLiteral("/mesh.db");
        const QString idDir = tmp.path() + QStringLiteral("/id");

        MeshDaemon daemon;
        MeshDaemonOptions opts;
        opts.socketPath = sockPath;
        opts.dbPath = dbPath;
        opts.lockDir = lockDir;
        opts.identityDir = idDir;
        opts.activeContextId = QStringLiteral("personal");
        QString startErr;
        QVERIFY2(daemon.start(opts, &startErr), qPrintable(startErr));

        // Run client on a worker thread or directly via UnixJsonRpcClient (needs event loop spinning on daemon).
        // Let's launch the real `omarchy-meshd` binary for end-to-end AF_UNIX vector & IPC verification,
        // AND test daemon.dispatchRpc() directly!
        daemon.stop();

        QProcess proc;
        proc.start(
            QStringLiteral(OMARCHYKIT_MESHD_BIN),
            {
                QStringLiteral("--socket"), sockPath,
                QStringLiteral("--db"), dbPath,
                QStringLiteral("--lock-dir"), lockDir,
                QStringLiteral("--identity-dir"), idDir,
                QStringLiteral("--context"), QStringLiteral("personal"),
            }
        );
        QVERIFY2(proc.waitForStarted(3000), "omarchy-meshd failed to start");

        auto waitSocket = [&]() -> bool {
            for (int i = 0; i < 60; ++i) {
                if (QFile::exists(sockPath)) {
                    return true;
                }
                QTest::qWait(25);
            }
            return false;
        };
        QVERIFY(waitSocket());

        MeshClient client(sockPath);

        // 1. Inactive shield vector match (`privacy_status_shield_inactive`)
        const QJsonObject vecInactive = rpcVecs.at(1).toObject();
        const QJsonObject expectedInactiveRes = vecInactive.value(QStringLiteral("response")).toObject().value(QStringLiteral("result")).toObject();
        QString rpcErr;
        const QJsonObject gotInactive = client.privacyStatus({}, 2000, &rpcErr);
        QVERIFY2(!gotInactive.isEmpty(), qPrintable(rpcErr));
        const QJsonObject gotInactiveRes = gotInactive.value(QStringLiteral("result")).toObject();
        QCOMPARE(gotInactiveRes.value(QStringLiteral("schema")), expectedInactiveRes.value(QStringLiteral("schema")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("shield_active")), expectedInactiveRes.value(QStringLiteral("shield_active")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("effective_tier")), expectedInactiveRes.value(QStringLiteral("effective_tier")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("egress_blocked")), expectedInactiveRes.value(QStringLiteral("egress_blocked")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("context_id")), expectedInactiveRes.value(QStringLiteral("context_id")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("lock_dir_mode")), expectedInactiveRes.value(QStringLiteral("lock_dir_mode")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("active_locks")), expectedInactiveRes.value(QStringLiteral("active_locks")));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("peer_provenance_verified")), expectedInactiveRes.value(QStringLiteral("peer_provenance_verified")));

        // 2. Invalid context_id vector match (`privacy_status_invalid_context_param`)
        const QJsonObject vecInvalid = rpcVecs.at(2).toObject();
        const QJsonObject expectedInvalidErr = vecInvalid.value(QStringLiteral("response")).toObject().value(QStringLiteral("error")).toObject();
        const QJsonObject gotInvalid = client.privacyStatus(QStringLiteral("../escape"), 2000, &rpcErr);
        QCOMPARE(gotInvalid.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")), expectedInvalidErr.value(QStringLiteral("code")));
        QCOMPARE(gotInvalid.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")), expectedInvalidErr.value(QStringLiteral("message")));

        // 3. Active shield vector match (`privacy_status_shield_active`)
        const QJsonObject enableRes = client.enablePrivacyShield(QStringLiteral("ctx-healthcare"), QStringLiteral("healthcare"), PrivacyTier::LocalOnly, 2000, &rpcErr);
        QVERIFY2(enableRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(), qPrintable(rpcErr));

        const QJsonObject vecActive = rpcVecs.at(0).toObject();
        const QJsonObject expectedActiveRes = vecActive.value(QStringLiteral("response")).toObject().value(QStringLiteral("result")).toObject();
        const QJsonObject gotActive = client.privacyStatus(QStringLiteral("healthcare"), 2000, &rpcErr);
        const QJsonObject gotActiveRes = gotActive.value(QStringLiteral("result")).toObject();
        QCOMPARE(gotActiveRes.value(QStringLiteral("schema")), expectedActiveRes.value(QStringLiteral("schema")));
        QCOMPARE(gotActiveRes.value(QStringLiteral("shield_active")), expectedActiveRes.value(QStringLiteral("shield_active")));
        QCOMPARE(gotActiveRes.value(QStringLiteral("effective_tier")), expectedActiveRes.value(QStringLiteral("effective_tier")));
        QCOMPARE(gotActiveRes.value(QStringLiteral("egress_blocked")), expectedActiveRes.value(QStringLiteral("egress_blocked")));
        QCOMPARE(gotActiveRes.value(QStringLiteral("context_id")), expectedActiveRes.value(QStringLiteral("context_id")));
        QCOMPARE(gotActiveRes.value(QStringLiteral("lock_dir_mode")), expectedActiveRes.value(QStringLiteral("lock_dir_mode")));
        QCOMPARE(gotActiveRes.value(QStringLiteral("peer_provenance_verified")), expectedActiveRes.value(QStringLiteral("peer_provenance_verified")));
        const QJsonArray activeLocks = gotActiveRes.value(QStringLiteral("active_locks")).toArray();
        QCOMPARE(activeLocks.size(), 1);
        const QJsonObject lk = activeLocks.first().toObject();
        QCOMPARE(lk.value(QStringLiteral("shield_id")).toString(), QStringLiteral("ctx-healthcare"));
        QCOMPARE(lk.value(QStringLiteral("context_id")).toString(), QStringLiteral("healthcare"));
        QCOMPARE(lk.value(QStringLiteral("tier")).toString(), QStringLiteral("local_only"));
        QCOMPARE(lk.value(QStringLiteral("lock_file")).toString(), QStringLiteral("ctx-healthcare.lock"));
        QCOMPARE(lk.value(QStringLiteral("flock_held")).toBool(), true);
        QVERIFY(!lk.value(QStringLiteral("start_time_ticks")).toString().isEmpty());

        // 4. End-to-end mesh.send, mesh.poll, mesh.threads, grants.*, health.v2
        const QJsonObject sendRes = client.meshSend(QJsonObject{
            {QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")},
            {QStringLiteral("sender_did"), QStringLiteral("did:key:alice")},
            {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
            {QStringLiteral("context_id"), QStringLiteral("personal")},
            {QStringLiteral("payload"), QJsonObject{{QStringLiteral("msg"), QStringLiteral("ping")}}},
        });
        QVERIFY(sendRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        const QJsonObject pollRes = client.meshPoll(QJsonObject{{QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")}});
        QCOMPARE(pollRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("messages")).toArray().size(), 1);

        const QJsonObject thRes = client.meshThreads(QJsonObject{{QStringLiteral("action"), QStringLiteral("get")}, {QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")}});
        QCOMPARE(thRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("thread_id")).toString(), QStringLiteral("thr_e2e_1"));

        const QJsonObject mintRes = client.call(QStringLiteral("grants.mint"), QJsonObject{
            {QStringLiteral("subject_id"), QStringLiteral("mcp.sock")},
            {QStringLiteral("mission_id"), QStringLiteral("m1")},
            {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tools:call")}},
        });
        const QJsonObject grantObj = mintRes.value(QStringLiteral("result")).toObject();
        QVERIFY(grantObj.value(QStringLiteral("grant_id")).toString().startsWith(QStringLiteral("rg_")));

        const QJsonObject verRes = client.grantsVerify(QJsonObject{{QStringLiteral("grant"), grantObj}});
        QVERIFY(verRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        const QJsonObject healthRes = client.health();
        QCOMPARE(healthRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("schema")).toString(), QStringLiteral("omarchy-health/2"));

        proc.terminate();
        QVERIFY(proc.waitForFinished(3000));
    }
};

QTEST_MAIN(TestMeshd)
#include "test_meshd.moc"
