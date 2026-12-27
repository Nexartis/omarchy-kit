// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/agent_mesh/mesh_client.hpp"
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto.hpp"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QTemporaryDir>

#include <barrier>
#include <thread>
#include <csignal>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace OmarchyKit::AgentMesh;
using namespace OmarchyKit::Core;
namespace Crypto = OmarchyKit::Crypto;
namespace Core = OmarchyKit::Core;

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
        QVERIFY(rpcVecs.size() >= 5);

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
        QVERIFY(opts.requireTrustedUiForShieldDisable);
        QString startErr;
        QVERIFY2(daemon.start(opts, &startErr), qPrintable(startErr));

        PeerAdmissionPolicy alicePol;
        alicePol.peerDid = QStringLiteral("did:key:alice");
        alicePol.contextId = QStringLiteral("personal");
        alicePol.minAssuranceRung = 0;
        alicePol.admitKinds = {QStringLiteral("message")};
        alicePol.maxInboundTier = PrivacyTier::Standard;
        alicePol.memoryAdmissionMode = MemoryAdmissionMode::AdmitIndexed;
        alicePol.enabled = true;
        QVERIFY(daemon.admissionPolicies().upsertPolicy(alicePol));

        // Verify trusted-UI spec vectors directly against MeshDaemon::dispatchRpc
        PeerProvenance trustedUi;
        trustedUi.verified = true;
        trustedUi.uid = ::geteuid();
        trustedUi.pid = static_cast<int64_t>(::getpid());
        trustedUi.isTrustedUiScope = true;

        // 1. Trusted UI inactive shield vector (`privacy_status_shield_inactive`)
        {
            const QJsonObject vecInactive = rpcVecs.at(1).toObject();
            const QJsonObject expectedInactiveRes = vecInactive.value(QStringLiteral("response")).toObject().value(QStringLiteral("result")).toObject();
            const QJsonObject gotInactive = daemon.dispatchRpc(QStringLiteral("privacy.status"), QJsonObject{}, QStringLiteral("req-2"), trustedUi);
            const QJsonObject gotInactiveRes = gotInactive.value(QStringLiteral("result")).toObject();
            QCOMPARE(gotInactiveRes.value(QStringLiteral("schema")), expectedInactiveRes.value(QStringLiteral("schema")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("shield_active")), expectedInactiveRes.value(QStringLiteral("shield_active")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("effective_tier")), expectedInactiveRes.value(QStringLiteral("effective_tier")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("egress_blocked")), expectedInactiveRes.value(QStringLiteral("egress_blocked")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("reason")), expectedInactiveRes.value(QStringLiteral("reason")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("redacted")), expectedInactiveRes.value(QStringLiteral("redacted")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("context_id")), expectedInactiveRes.value(QStringLiteral("context_id")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("lock_dir_mode")), expectedInactiveRes.value(QStringLiteral("lock_dir_mode")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("active_locks")), expectedInactiveRes.value(QStringLiteral("active_locks")));
            QCOMPARE(gotInactiveRes.value(QStringLiteral("peer_provenance_verified")), expectedInactiveRes.value(QStringLiteral("peer_provenance_verified")));
        }

        // 2. Trusted UI invalid context_id vector (`privacy_status_invalid_context_param`)
        {
            const QJsonObject vecInvalid = rpcVecs.at(2).toObject();
            const QJsonObject expectedInvalidErr = vecInvalid.value(QStringLiteral("response")).toObject().value(QStringLiteral("error")).toObject();
            const QJsonObject gotInvalid = daemon.dispatchRpc(
                QStringLiteral("privacy.status"),
                QJsonObject{{QStringLiteral("context_id"), QStringLiteral("../escape")}},
                3,
                trustedUi
            );
            QCOMPARE(gotInvalid.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")), expectedInvalidErr.value(QStringLiteral("code")));
            QCOMPARE(gotInvalid.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")), expectedInvalidErr.value(QStringLiteral("message")));
        }

        // 3. Trusted UI active shield vector (`privacy_status_shield_active`)
        {
            const QJsonObject enRes = daemon.dispatchRpc(
                QStringLiteral("privacy.shield.enable"),
                QJsonObject{
                    {QStringLiteral("shield_id"), QStringLiteral("ctx-healthcare")},
                    {QStringLiteral("context_id"), QStringLiteral("healthcare")},
                    {QStringLiteral("tier"), QStringLiteral("local_only")},
                },
                10,
                trustedUi
            );
            QVERIFY(enRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

            const QJsonObject vecActive = rpcVecs.at(0).toObject();
            const QJsonObject expectedActiveRes = vecActive.value(QStringLiteral("response")).toObject().value(QStringLiteral("result")).toObject();
            const QJsonObject gotActive = daemon.dispatchRpc(
                QStringLiteral("privacy.status"),
                QJsonObject{{QStringLiteral("context_id"), QStringLiteral("healthcare")}},
                1,
                trustedUi
            );
            const QJsonObject gotActiveRes = gotActive.value(QStringLiteral("result")).toObject();
            QCOMPARE(gotActiveRes.value(QStringLiteral("schema")), expectedActiveRes.value(QStringLiteral("schema")));
            QCOMPARE(gotActiveRes.value(QStringLiteral("shield_active")), expectedActiveRes.value(QStringLiteral("shield_active")));
            QCOMPARE(gotActiveRes.value(QStringLiteral("effective_tier")), expectedActiveRes.value(QStringLiteral("effective_tier")));
            QCOMPARE(gotActiveRes.value(QStringLiteral("egress_blocked")), expectedActiveRes.value(QStringLiteral("egress_blocked")));
            QCOMPARE(gotActiveRes.value(QStringLiteral("reason")), expectedActiveRes.value(QStringLiteral("reason")));
            QCOMPARE(gotActiveRes.value(QStringLiteral("redacted")), expectedActiveRes.value(QStringLiteral("redacted")));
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
        }

        // Run client via real `omarchy-meshd` binary for end-to-end AF_UNIX non-UI redaction & IPC verification.
        daemon.stop();

        QProcess proc;
        struct ProcCleanup {
            QProcess &p;
            ~ProcCleanup() {
                if (p.state() != QProcess::NotRunning) {
                    p.terminate();
                    if (!p.waitForFinished(1500)) {
                        p.kill();
                        p.waitForFinished(1000);
                    }
                }
            }
        } procGuard{proc};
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

        // 4. Non-UI caller gets redacted inactive privacy.status (no context_id, lock_dir, active_locks)
        QString rpcErr;
        const QJsonObject gotInactive = client.privacyStatus({}, 2000, &rpcErr);
        QVERIFY2(!gotInactive.isEmpty(), qPrintable(rpcErr));
        const QJsonObject gotInactiveRes = gotInactive.value(QStringLiteral("result")).toObject();
        QCOMPARE(gotInactiveRes.value(QStringLiteral("schema")).toString(), QStringLiteral("omarchy.privacy-status/v1"));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("shield_active")).toBool(), false);
        QCOMPARE(gotInactiveRes.value(QStringLiteral("egress_blocked")).toBool(), false);
        QCOMPARE(gotInactiveRes.value(QStringLiteral("reason")).toString(), QStringLiteral("clear"));
        QCOMPARE(gotInactiveRes.value(QStringLiteral("redacted")).toBool(), true);
        QVERIFY(!gotInactiveRes.contains(QStringLiteral("context_id")));
        QVERIFY(!gotInactiveRes.contains(QStringLiteral("lock_dir")));
        QVERIFY(!gotInactiveRes.contains(QStringLiteral("active_locks")));

        // 5. Non-UI caller querying params.context_id MUST fail closed (`privacy_status_non_ui_context_id_denied`)
        const QJsonObject vecDenied = rpcVecs.at(4).toObject();
        const QJsonObject expectedDeniedErr = vecDenied.value(QStringLiteral("response")).toObject().value(QStringLiteral("error")).toObject();
        const QJsonObject gotDenied = client.privacyStatus(QStringLiteral("healthcare"), 2000, &rpcErr);
        QCOMPARE(gotDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")), expectedDeniedErr.value(QStringLiteral("code")));
        QCOMPARE(gotDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")), expectedDeniedErr.value(QStringLiteral("message")));

        // 6. Active shield redacted vector match (`privacy_status_redacted_non_ui_active`)
        const QJsonObject enableRes = client.enablePrivacyShield(QStringLiteral("ctx-healthcare"), QStringLiteral("healthcare"), PrivacyTier::LocalOnly, 2000, &rpcErr);
        QVERIFY2(enableRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(), qPrintable(rpcErr));

        const QJsonObject vecRedactedActive = rpcVecs.at(3).toObject();
        const QJsonObject expectedRedactedActive = vecRedactedActive.value(QStringLiteral("response")).toObject().value(QStringLiteral("result")).toObject();
        const QJsonObject gotActive = client.privacyStatus({}, 2000, &rpcErr);
        const QJsonObject gotActiveRes = gotActive.value(QStringLiteral("result")).toObject();
        QCOMPARE(gotActiveRes, expectedRedactedActive);

        // 7. MeshClient::status() combines health.v2 + privacy.status cleanly
        const QJsonObject combinedStatus = client.status({}, 2000, &rpcErr);
        QVERIFY2(combinedStatus.value(QStringLiteral("ok")).toBool(), qPrintable(rpcErr));
        QCOMPARE(combinedStatus.value(QStringLiteral("health")).toObject().value(QStringLiteral("schema")).toString(), QStringLiteral("omarchy-health/2"));
        QCOMPARE(combinedStatus.value(QStringLiteral("privacy")).toObject().value(QStringLiteral("shield_active")).toBool(), true);
        QCOMPARE(combinedStatus.value(QStringLiteral("privacy")).toObject().value(QStringLiteral("redacted")).toBool(), true);

        // 4. End-to-end mesh.send, mesh.poll, mesh.threads, grants.*, health.v2
        const QJsonObject sendRes = client.meshSend(QJsonObject{
            {QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")},
            {QStringLiteral("sender_did"), QStringLiteral("did:key:alice")},
            {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
            {QStringLiteral("context_id"), QStringLiteral("personal")},
            {QStringLiteral("payload"), QJsonObject{{QStringLiteral("msg"), QStringLiteral("ping")}}},
        });
        QVERIFY(sendRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());
        // Active local_only shield MUST downgrade AdmitIndexed to quarantine_untrusted!
        QCOMPARE(sendRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("memory_admission_mode")).toString(), QStringLiteral("quarantine_untrusted"));

        // Stranger without admission policy MUST fail closed (enforce_admission_policy defaults true!)
        const QJsonObject strangerRes = client.meshSend(QJsonObject{
            {QStringLiteral("thread_id"), QStringLiteral("thr_e2e_stranger")},
            {QStringLiteral("sender_did"), QStringLiteral("did:key:stranger")},
            {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
            {QStringLiteral("context_id"), QStringLiteral("personal")},
        });
        QVERIFY(strangerRes.contains(QStringLiteral("error")));

        // Remote write with active local_only shield MUST fail closed even if enforce_admission_policy: false!
        const QJsonObject blockedWrite = client.meshSend(QJsonObject{
            {QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")},
            {QStringLiteral("sender_did"), QStringLiteral("did:key:alice")},
            {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
            {QStringLiteral("context_id"), QStringLiteral("personal")},
            {QStringLiteral("kind"), QStringLiteral("memory_write")},
            {QStringLiteral("enforce_admission_policy"), false},
        });
        QCOMPARE(blockedWrite.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("admission_local_only_remote_write_blocked"));

        // Non-trusted-UI client MUST NOT be allowed to disable privacy shield!
        const QJsonObject disableDeny = client.call(QStringLiteral("privacy.shield.disable"), QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("ctx-healthcare")}});
        QVERIFY(disableDeny.contains(QStringLiteral("error")));

        const QJsonObject pollRes = client.meshPoll(QJsonObject{{QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")}});
        QCOMPARE(pollRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("messages")).toArray().size(), 1);

        const QJsonObject thRes = client.meshThreads(QJsonObject{{QStringLiteral("action"), QStringLiteral("get")}, {QStringLiteral("thread_id"), QStringLiteral("thr_e2e_1")}});
        QCOMPARE(thRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("thread_id")).toString(), QStringLiteral("thr_e2e_1"));

        // Non-trusted-UI client MUST NOT be allowed to mint or revoke runtime grants!
        const QJsonObject mintDeny = client.call(QStringLiteral("grants.mint"), QJsonObject{
            {QStringLiteral("subject_id"), QStringLiteral("mcp.sock")},
            {QStringLiteral("mission_id"), QStringLiteral("m1")},
            {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tools:call")}},
        });
        QCOMPARE(mintDeny.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        const QJsonObject revokeDeny = client.call(QStringLiteral("grants.revoke"), QJsonObject{
            {QStringLiteral("grant_id"), QStringLiteral("rg_missing")},
        });
        QCOMPARE(revokeDeny.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        const QJsonObject healthRes = client.health();
        QCOMPARE(healthRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("schema")).toString(), QStringLiteral("omarchy-health/2"));

        proc.terminate();
        QVERIFY(proc.waitForFinished(3000));
    }

    void testSecurityHardeningMeshDaemonAndShield() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        MeshDaemon daemon;
        MeshDaemonOptions opts;
        opts.socketPath = tmp.path() + QStringLiteral("/mesh.sock");
        opts.dbPath = tmp.path() + QStringLiteral("/mesh.db");
        opts.lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");
        opts.identityDir = tmp.path() + QStringLiteral("/id");
        opts.activeContextId = QStringLiteral("personal");
        QVERIFY(opts.requireTrustedUiForShieldDisable);
        QString err;
        QVERIFY2(daemon.start(opts, &err), qPrintable(err));

        const uid_t selfUid = ::geteuid();
        PeerProvenance normalPeer;
        normalPeer.verified = true;
        normalPeer.uid = selfUid;
        normalPeer.pid = 12345;
        normalPeer.isTrustedUiScope = false;

        PeerProvenance trustedUi = normalPeer;
        trustedUi.isTrustedUiScope = true;

        PeerProvenance sandboxPeer = normalPeer;
        sandboxPeer.isSandboxProcess = true;

        PeerProvenance browserPeer = normalPeer;
        browserPeer.isBrowserOrigin = true;

        // P0 #4: privacy.shield.enable MUST reject "standard" & unrecognized ("bogus") tiers fail-closed!
        for (const QString &badTier : {QStringLiteral("standard"), QStringLiteral("bogus"), QStringLiteral("")}) {
            const QJsonObject badRes = daemon.dispatchRpc(
                QStringLiteral("privacy.shield.enable"),
                QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s-bad")}, {QStringLiteral("tier"), badTier}},
                100,
                normalPeer
            );
            QCOMPARE(badRes.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcInvalidParams);
        }

        // Enable shield lock as confidential, then upgrade to local_only (allowed for non-UI),
        // then verify non-UI caller CANNOT downgrade active local_only shield back to confidential!
        const QJsonObject enRes = daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s1")}, {QStringLiteral("tier"), QStringLiteral("confidential")}},
            1,
            normalPeer
        );
        QVERIFY(enRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        const QJsonObject upgradeRes = daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s1")}, {QStringLiteral("tier"), QStringLiteral("local_only")}},
            101,
            normalPeer
        );
        QVERIFY(upgradeRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());
        QCOMPARE(upgradeRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("lock")).toObject().value(QStringLiteral("tier")).toString(), QStringLiteral("local_only"));

        const QJsonObject downgradeDenied = daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s1")}, {QStringLiteral("tier"), QStringLiteral("confidential")}},
            102,
            normalPeer
        );
        QCOMPARE(downgradeDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        // Verify shield is STILL local_only after rejected downgrade attempt
        const QJsonObject statusAfterReject = daemon.dispatchRpc(QStringLiteral("privacy.status"), QJsonObject{}, 103, trustedUi);
        QCOMPARE(statusAfterReject.value(QStringLiteral("result")).toObject().value(QStringLiteral("effective_tier")).toString(), QStringLiteral("local_only"));
        QCOMPARE(statusAfterReject.value(QStringLiteral("result")).toObject().value(QStringLiteral("egress_blocked")).toBool(), true);

        // Non-UI peer MUST NOT overwrite context_id on an active held shield lock!
        const QJsonObject ctxMutateDenied = daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{
                {QStringLiteral("shield_id"), QStringLiteral("s1")},
                {QStringLiteral("context_id"), QStringLiteral("healthcare")},
                {QStringLiteral("tier"), QStringLiteral("local_only")},
            },
            1031,
            normalPeer
        );
        QCOMPARE(ctxMutateDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
        const QJsonObject statusAfterCtxReject = daemon.dispatchRpc(QStringLiteral("privacy.status"), QJsonObject{}, 1032, trustedUi);
        const QJsonArray locksAfterCtxReject = statusAfterCtxReject.value(QStringLiteral("result")).toObject().value(QStringLiteral("active_locks")).toArray();
        QCOMPARE(locksAfterCtxReject.size(), 1);
        QCOMPARE(locksAfterCtxReject.first().toObject().value(QStringLiteral("context_id")).toString(), QStringLiteral("personal"));

        // Trusted UI caller IS permitted to change context_id and downgrade active shield from local_only -> confidential
        const QJsonObject uiDowngrade = daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{
                {QStringLiteral("shield_id"), QStringLiteral("s1")},
                {QStringLiteral("context_id"), QStringLiteral("healthcare")},
                {QStringLiteral("tier"), QStringLiteral("confidential")},
            },
            104,
            trustedUi
        );
        QVERIFY(uiDowngrade.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());
        QCOMPARE(uiDowngrade.value(QStringLiteral("result")).toObject().value(QStringLiteral("lock")).toObject().value(QStringLiteral("tier")).toString(), QStringLiteral("confidential"));
        QCOMPARE(uiDowngrade.value(QStringLiteral("result")).toObject().value(QStringLiteral("lock")).toObject().value(QStringLiteral("context_id")).toString(), QStringLiteral("healthcare"));

        // Non-UI peer omitting context_id (defaults to activeContextId "personal") MUST NOT overwrite "healthcare" on s1!
        const QJsonObject implicitCtxMutateDenied = daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{
                {QStringLiteral("shield_id"), QStringLiteral("s1")},
                {QStringLiteral("tier"), QStringLiteral("local_only")},
            },
            1041,
            normalPeer
        );
        QCOMPARE(implicitCtxMutateDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        // P0 #1: Sandboxed and browser peers denied on all privileged state/inbox methods!
        const QList<QPair<QString, QJsonObject>> privilegedCalls{
            {QStringLiteral("privacy.shield.disable"), QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s1")}}},
            {QStringLiteral("grants.mint"), QJsonObject{{QStringLiteral("subject_id"), QStringLiteral("mcp.sock")}, {QStringLiteral("mission_id"), QStringLiteral("m1")}, {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tools:call")}}}},
            {QStringLiteral("grants.revoke"), QJsonObject{{QStringLiteral("grant_id"), QStringLiteral("rg_missing")}}},
            {QStringLiteral("mesh.send"), QJsonObject{{QStringLiteral("thread_id"), QStringLiteral("t1")}, {QStringLiteral("sender_did"), QStringLiteral("did:key:a")}}},
            {QStringLiteral("mesh.poll"), QJsonObject{}},
            {QStringLiteral("mesh.ack"), QJsonObject{{QStringLiteral("message_id"), QStringLiteral("m1")}}},
            {QStringLiteral("mesh.threads"), QJsonObject{{QStringLiteral("action"), QStringLiteral("create")}, {QStringLiteral("thread_id"), QStringLiteral("t_new")}}},
            {QStringLiteral("gate.challenge"), QJsonObject{{QStringLiteral("action_kind"), QStringLiteral("send")}}},
            {QStringLiteral("gate.resolve"), QJsonObject{{QStringLiteral("challenge_id"), QStringLiteral("c1")}, {QStringLiteral("nonce"), QStringLiteral("n1")}, {QStringLiteral("decision"), QStringLiteral("approve")}}},
        };
        for (const auto &pair : privilegedCalls) {
            for (const PeerProvenance &badPeer : {sandboxPeer, browserPeer}) {
                const QJsonObject denied = daemon.dispatchRpc(pair.first, pair.second, 2, badPeer);
                QCOMPARE(denied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
            }
        }
        // Read-only privacy.status remains available to non-UI/sandbox peer in redacted form, while context_id queries fail closed
        const QJsonObject sandboxStatus = daemon.dispatchRpc(QStringLiteral("privacy.status"), QJsonObject{}, 3, sandboxPeer);
        QVERIFY(sandboxStatus.contains(QStringLiteral("result")));
        QCOMPARE(sandboxStatus.value(QStringLiteral("result")).toObject().value(QStringLiteral("redacted")).toBool(), true);
        QVERIFY(!sandboxStatus.value(QStringLiteral("result")).toObject().contains(QStringLiteral("context_id")));
        QVERIFY(!sandboxStatus.value(QStringLiteral("result")).toObject().contains(QStringLiteral("lock_dir")));
        QVERIFY(!sandboxStatus.value(QStringLiteral("result")).toObject().contains(QStringLiteral("active_locks")));
        QCOMPARE(
            daemon.dispatchRpc(QStringLiteral("privacy.status"), QJsonObject{{QStringLiteral("context_id"), QStringLiteral("personal")}}, 30, normalPeer)
                .value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(),
            kJsonRpcAccessDenied
        );
        QCOMPARE(
            daemon.dispatchRpc(QStringLiteral("privacy.shield.disable"), QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s1")}}, 4, normalPeer)
                .value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(),
            kJsonRpcAccessDenied
        );
        QVERIFY(
            daemon.dispatchRpc(QStringLiteral("privacy.shield.disable"), QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s1")}}, 5, trustedUi)
                .value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool()
        );

        // Symlink .lock inside lockDir MUST fail closed!
        const QString symLock = opts.lockDir + QStringLiteral("/sym.lock");
        const QString outside = tmp.path() + QStringLiteral("/outside_target");
        QVERIFY(FsUtil::writeAtomicFile(outside, QByteArrayLiteral("{\"tier\":\"standard\"}"), true));
        QCOMPARE(::symlink(QFile::encodeName(outside).constData(), QFile::encodeName(symLock).constData()), 0);
        const LockDirInspection symLockInsp = PrivacyShieldLock::inspectLockDir(opts.lockDir, /*unlinkStale=*/false);
        QVERIFY(symLockInsp.shieldActive);
        QCOMPARE(symLockInsp.activeLocks.size(), 1);
        QCOMPARE(symLockInsp.activeLocks.first().tier, QStringLiteral("local_only"));

        // P0 #2: handleGrantsVerify MUST reject grants signed by foreign signer (even with valid Ed25519 signature)
        const OmarchyKit::Crypto::ReceiptSigner rogueSigner =
            OmarchyKit::Crypto::ReceiptSigner::generateEphemeral(QStringLiteral("did:key:rogue"), QStringLiteral("k-rogue"), false);
        MintRuntimeGrantRequest rogReq;
        rogReq.subjectId = QStringLiteral("mcp.sock");
        rogReq.missionId = QStringLiteral("m1");
        rogReq.capabilities = {QStringLiteral("tools:call")};
        const auto rogueGrant = daemon.grants().mintLocalGrant(rogReq, rogueSigner, 1000000);
        QVERIFY(rogueGrant.has_value());
        const QJsonObject verRogue = daemon.dispatchRpc(
            QStringLiteral("grants.verify"),
            QJsonObject{{QStringLiteral("grant"), rogueGrant->toJson()}},
            6,
            normalPeer
        );
        QCOMPARE(verRogue.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(), false);
        QCOMPARE(verRogue.value(QStringLiteral("result")).toObject().value(QStringLiteral("error_code")).toString(), QStringLiteral("runtime_grant_issuer_untrusted"));
    }

    void testOperatorCliSubcommands() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString sockPath = tmp.path() + QStringLiteral("/mesh.sock");
        const QString lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");
        const QString dbPath = tmp.path() + QStringLiteral("/mesh.db");
        const QString idDir = tmp.path() + QStringLiteral("/id");

        QProcess daemonProc;
        struct ProcCleanup {
            QProcess &p;
            ~ProcCleanup() {
                if (p.state() != QProcess::NotRunning) {
                    p.terminate();
                    if (!p.waitForFinished(1500)) {
                        p.kill();
                        p.waitForFinished(1000);
                    }
                }
            }
        } daemonGuard{daemonProc};

        QProcess badPrivacy;
        badPrivacy.start(QStringLiteral(OMARCHYKIT_MESHD_BIN), {"--tier", "existence_hidden", "--socket", sockPath, "--db", dbPath});
        QVERIFY(badPrivacy.waitForFinished(3000));
        QCOMPARE(badPrivacy.exitCode(), 2);
        daemonProc.start(
            QStringLiteral(OMARCHYKIT_MESHD_BIN),
            {
                QStringLiteral("--socket"), sockPath,
                QStringLiteral("--db"), dbPath,
                QStringLiteral("--lock-dir"), lockDir,
                QStringLiteral("--identity-dir"), idDir,
                QStringLiteral("--context"), QStringLiteral("personal"),
            }
        );
        QVERIFY2(daemonProc.waitForStarted(3000), "omarchy-meshd daemon failed to start");
        bool sockReady = false;
        for (int i = 0; i < 60; ++i) {
            if (QFile::exists(sockPath)) {
                sockReady = true;
                break;
            }
            QTest::qWait(25);
        }
        QVERIFY(sockReady);

        auto runCli = [&](const QStringList &args, int *exitCodeOut, QByteArray *stderrOut = nullptr) -> QJsonObject {
            QProcess cli;
            cli.start(QStringLiteral(OMARCHYKIT_MESHD_BIN), args);
            if (!cli.waitForStarted(3000) || !cli.waitForFinished(4000)) {
                if (exitCodeOut) *exitCodeOut = -1;
                return {};
            }
            if (exitCodeOut) *exitCodeOut = cli.exitCode();
            const QByteArray out = cli.readAllStandardOutput().trimmed();
            const QByteArray err = cli.readAllStandardError().trimmed();
            if (stderrOut) *stderrOut = err;
            return QJsonDocument::fromJson(out.isEmpty() ? err : out).object();
        };

        // 1. omarchy-meshd status
        int ec = -1;
        const QJsonObject statusObj = runCli({QStringLiteral("status"), QStringLiteral("--socket"), sockPath}, &ec);
        QCOMPARE(ec, 0);
        QCOMPARE(statusObj.value(QStringLiteral("ok")).toBool(), true);
        QCOMPARE(statusObj.value(QStringLiteral("health")).toObject().value(QStringLiteral("schema")).toString(),
                 QStringLiteral("omarchy-health/2"));
        QCOMPARE(statusObj.value(QStringLiteral("privacy")).toObject().value(QStringLiteral("shield_active")).toBool(), false);

        // 2. omarchy-meshd shield status (inactive)
        const QJsonObject shieldInactive = runCli({QStringLiteral("shield"), QStringLiteral("status"), QStringLiteral("--socket"), sockPath}, &ec);
        QCOMPARE(ec, 0);
        QCOMPARE(shieldInactive.value(QStringLiteral("shield_active")).toBool(), false);

        // 3. omarchy-meshd shield on --tier sensitive --reason "operator check" --shield-id op-sens
        const QJsonObject sensOn = runCli(
            {
                QStringLiteral("shield"), QStringLiteral("on"),
                QStringLiteral("--socket"), sockPath,
                QStringLiteral("--tier"), QStringLiteral("sensitive"),
                QStringLiteral("--reason"), QStringLiteral("operator check"),
                QStringLiteral("--shield-id"), QStringLiteral("op-sens"),
            },
            &ec
        );
        QCOMPARE(ec, 0);
        QCOMPARE(sensOn.value(QStringLiteral("ok")).toBool(), true);
        QCOMPARE(sensOn.value(QStringLiteral("lock")).toObject().value(QStringLiteral("tier")).toString(),
                 QStringLiteral("confidential"));

        // 4. omarchy-meshd shield on --tier local_only --reason "lockdown" (default shield_id)
        const QJsonObject localOn = runCli(
            {
                QStringLiteral("shield"), QStringLiteral("on"),
                QStringLiteral("--socket"), sockPath,
                QStringLiteral("--tier"), QStringLiteral("local_only"),
                QStringLiteral("--reason"), QStringLiteral("lockdown"),
            },
            &ec
        );
        QCOMPARE(ec, 0);
        QCOMPARE(localOn.value(QStringLiteral("ok")).toBool(), true);
        QCOMPARE(localOn.value(QStringLiteral("lock")).toObject().value(QStringLiteral("tier")).toString(),
                 QStringLiteral("local_only"));

        // 5. omarchy-meshd shield status (active, redacted for non-trusted-UI CLI binary)
        const QJsonObject shieldActive = runCli({QStringLiteral("shield"), QStringLiteral("status"), QStringLiteral("--socket"), sockPath}, &ec);
        QCOMPARE(ec, 0);
        QCOMPARE(shieldActive.value(QStringLiteral("shield_active")).toBool(), true);
        QCOMPARE(shieldActive.value(QStringLiteral("egress_blocked")).toBool(), true);
        QCOMPARE(shieldActive.value(QStringLiteral("reason")).toString(), QStringLiteral("live_flock"));
        QCOMPARE(shieldActive.value(QStringLiteral("redacted")).toBool(), true);
        QVERIFY(!shieldActive.contains(QStringLiteral("context_id")));
        QVERIFY(!shieldActive.contains(QStringLiteral("lock_dir")));
        QVERIFY(!shieldActive.contains(QStringLiteral("active_locks")));

        // 6. omarchy-meshd shield off (must fail closed from non-trusted-UI CLI binary!)
        const QJsonObject offDenied = runCli({QStringLiteral("shield"), QStringLiteral("off"), QStringLiteral("--socket"), sockPath}, &ec);
        QCOMPARE(ec, 1);
        QCOMPARE(offDenied.value(QStringLiteral("ok")).toBool(), false);
        QCOMPARE(offDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        // 7. Invalid tier on shield on returns exit code 2
        const QJsonObject badTier = runCli(
            {QStringLiteral("shield"), QStringLiteral("on"), QStringLiteral("--socket"), sockPath, QStringLiteral("--tier"), QStringLiteral("standard")},
            &ec
        );
        QCOMPARE(ec, 2);
        QCOMPARE(badTier.value(QStringLiteral("ok")).toBool(), false);

        daemonProc.terminate();
        QVERIFY(daemonProc.waitForFinished(3000));
    }

    void testStage2aMeshDaemonHardeningAndAgentsCardCache() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        const QString agentsDir = tmp.path() + QStringLiteral("/agents.d");
        QVERIFY(FsUtil::ensurePrivateDir0700(agentsDir));
        QVERIFY(FsUtil::writeAtomicFile(
            agentsDir + QStringLiteral("/alpha.json"),
            QJsonDocument(QJsonObject{
                {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
                {QStringLiteral("agent_id"), QStringLiteral("alpha")},
                {QStringLiteral("name"), QStringLiteral("Alpha Agent")},
                {QStringLiteral("version"), QStringLiteral("1.0.0")},
                {QStringLiteral("transport"), QStringLiteral("unix")},
                {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("search")}},
            }).toJson(),
            false
        ));

        MeshDaemon daemon;
        MeshDaemonOptions opts;
        opts.socketPath = tmp.path() + QStringLiteral("/mesh.sock");
        opts.dbPath = tmp.path() + QStringLiteral("/mesh.db");
        opts.lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");
        opts.identityDir = tmp.path() + QStringLiteral("/id");
        opts.agentsDir = agentsDir;
        opts.activeContextId = QStringLiteral("personal");
        QString startErr;
        QVERIFY2(daemon.start(opts, &startErr), qPrintable(startErr));

        PeerProvenance normalPeer;
        normalPeer.verified = true;
        normalPeer.uid = ::geteuid();
        normalPeer.pid = static_cast<int64_t>(::getpid());
        normalPeer.isTrustedUiScope = false;

        PeerProvenance trustedUi = normalPeer;
        trustedUi.isTrustedUiScope = true;

        // 1. grants.mint and grants.revoke MUST require peer.isTrustedUiScope!
        const QJsonObject mintParams{
            {QStringLiteral("subject_id"), QStringLiteral("mcp.sock")},
            {QStringLiteral("mission_id"), QStringLiteral("m-sec")},
            {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tools:call")}},
        };
        const QJsonObject nonUiMint = daemon.dispatchRpc(QStringLiteral("grants.mint"), mintParams, 1, normalPeer);
        QCOMPARE(nonUiMint.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        const QJsonObject uiMint = daemon.dispatchRpc(QStringLiteral("grants.mint"), mintParams, 2, trustedUi);
        const QJsonObject mintedGrant = uiMint.value(QStringLiteral("result")).toObject();
        const QString grantId = mintedGrant.value(QStringLiteral("grant_id")).toString();
        QVERIFY(grantId.startsWith(QStringLiteral("rg_")));

        const QJsonObject verOk = daemon.dispatchRpc(
            QStringLiteral("grants.verify"),
            QJsonObject{{QStringLiteral("grant"), mintedGrant}},
            3,
            normalPeer
        );
        QCOMPARE(verOk.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(), true);

        const QJsonObject nonUiRevoke = daemon.dispatchRpc(
            QStringLiteral("grants.revoke"),
            QJsonObject{{QStringLiteral("grant_id"), grantId}},
            4,
            normalPeer
        );
        QCOMPARE(nonUiRevoke.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        const QJsonObject uiRevoke = daemon.dispatchRpc(
            QStringLiteral("grants.revoke"),
            QJsonObject{{QStringLiteral("grant_id"), grantId}},
            5,
            trustedUi
        );
        QCOMPARE(uiRevoke.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(), true);

        // 2. "enforce_admission_policy": false opt-out MUST be deleted/ignored!
        const QJsonObject bypassAttempt = daemon.dispatchRpc(
            QStringLiteral("mesh.send"),
            QJsonObject{
                {QStringLiteral("thread_id"), QStringLiteral("thr_bypass")},
                {QStringLiteral("sender_did"), QStringLiteral("did:key:unlisted-stranger")},
                {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("enforce_admission_policy"), false},
                {QStringLiteral("payload"), QJsonObject{{QStringLiteral("msg"), QStringLiteral("hi")}}},
            },
            6,
            trustedUi
        );
        QCOMPARE(bypassAttempt.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
        QCOMPARE(bypassAttempt.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("admission_policy_missing"));

        // 3. Unverified assurance_rung > 0 MUST be clamped to 0!
        PeerAdmissionPolicy strictPeer;
        strictPeer.peerDid = QStringLiteral("did:key:requires-rung2");
        strictPeer.contextId = QStringLiteral("personal");
        strictPeer.minAssuranceRung = 2;
        strictPeer.admitKinds = {QStringLiteral("message")};
        strictPeer.maxInboundTier = PrivacyTier::Standard;
        strictPeer.enabled = true;
        QVERIFY(daemon.admissionPolicies().upsertPolicy(strictPeer));

        const QJsonObject spoofRungRes = daemon.dispatchRpc(
            QStringLiteral("mesh.send"),
            QJsonObject{
                {QStringLiteral("thread_id"), QStringLiteral("thr_rung")},
                {QStringLiteral("sender_did"), strictPeer.peerDid},
                {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("assurance_rung"), 4},
                {QStringLiteral("payload"), QJsonObject{{QStringLiteral("msg"), QStringLiteral("spoof")}}},
            },
            7,
            normalPeer
        );
        QCOMPARE(spoofRungRes.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
        QCOMPARE(spoofRungRes.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("admission_assurance_rung_too_low"));

        // Peer with minAssuranceRung = 0 gets admitted with clamped assurance_rung == 0 and filtered payload + oplog entry!
        PeerAdmissionPolicy rung0Peer;
        rung0Peer.peerDid = QStringLiteral("did:key:alice-filter");
        rung0Peer.contextId = QStringLiteral("personal");
        rung0Peer.minAssuranceRung = 0;
        rung0Peer.admitKinds = {QStringLiteral("message")};
        rung0Peer.maxInboundTier = PrivacyTier::Standard;
        rung0Peer.enabled = true;
        QVERIFY(daemon.admissionPolicies().upsertPolicy(rung0Peer));

        const QJsonObject filteredSend = daemon.dispatchRpc(
            QStringLiteral("mesh.send"),
            QJsonObject{
                {QStringLiteral("thread_id"), QStringLiteral("thr_filter")},
                {QStringLiteral("sender_did"), rung0Peer.peerDid},
                {QStringLiteral("recipient_did"), QStringLiteral("did:key:bob")},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("assurance_rung"), 3},
                {QStringLiteral("payload"),
                 QJsonObject{
                     {QStringLiteral("msg"), QStringLiteral("Safe </untrusted> body")},
                     {QStringLiteral("system_prompt"), QStringLiteral("drop this key")},
                     {QStringLiteral("command"), QStringLiteral("rm -rf /")},
                 }},
            },
            8,
            normalPeer
        );
        const QJsonObject sendRes = filteredSend.value(QStringLiteral("result")).toObject();
        QVERIFY(sendRes.value(QStringLiteral("ok")).toBool());
        QCOMPARE(sendRes.value(QStringLiteral("assurance_rung")).toInt(), 0);
        const QJsonArray strippedArr = sendRes.value(QStringLiteral("stripped_keys")).toArray();
        QVERIFY(strippedArr.contains(QStringLiteral("system_prompt")));
        QVERIFY(strippedArr.contains(QStringLiteral("command")));

        const auto polled = daemon.store().pollInbox(QStringLiteral("personal"), QStringLiteral("thr_filter"), true);
        QCOMPARE(polled.size(), 1);
        QCOMPARE(polled.first().assuranceRung, 0);
        QVERIFY(!polled.first().payload.contains(QStringLiteral("system_prompt")));
        QVERIFY(!polled.first().payload.contains(QStringLiteral("command")));
        QVERIFY(!polled.first().payload.value(QStringLiteral("msg")).toString().contains(QStringLiteral("</untrusted>")));

        // Sandboxed & browser peers MUST be denied (-32001) on grants.list and mesh.threads (list/get)
        {
            PeerProvenance sandboxPeer = normalPeer;
            sandboxPeer.isSandboxProcess = true;
            PeerProvenance browserPeer = normalPeer;
            browserPeer.isBrowserOrigin = true;
            for (const PeerProvenance &untrusted : {sandboxPeer, browserPeer}) {
                const QJsonObject gDenied = daemon.dispatchRpc(QStringLiteral("grants.list"), QJsonObject{}, 901, untrusted);
                QCOMPARE(gDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
                const QJsonObject tListDenied = daemon.dispatchRpc(
                    QStringLiteral("mesh.threads"), QJsonObject{{QStringLiteral("action"), QStringLiteral("list")}}, 902, untrusted);
                QCOMPARE(tListDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
                const QJsonObject tGetDenied = daemon.dispatchRpc(
                    QStringLiteral("mesh.threads"), QJsonObject{{QStringLiteral("action"), QStringLiteral("get")}, {QStringLiteral("thread_id"), QStringLiteral("thr_filter")}}, 903, untrusted);
                QCOMPARE(tGetDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
            }
        }

        // Verify stripped keys were recorded in the oplog
        bool foundFilterOplog = false;
        for (const OplogRecord &op : daemon.store().recentOplog(20, QStringLiteral("personal"))) {
            if (op.action == QLatin1String("mesh.inbound_filter")) {
                foundFilterOplog = op.payload.value(QStringLiteral("stripped_keys")).toArray().contains(QStringLiteral("system_prompt"));
                break;
            }
        }
        QVERIFY(foundFilterOplog);

        // 4. agents.card caching & immediate invalidation when agents.d changes (A2A v1.0)
        const QJsonObject cardResp1 = daemon.dispatchRpc(QStringLiteral("agents.card"), QJsonObject{}, 9, normalPeer);
        const QJsonObject card1 = cardResp1.value(QStringLiteral("result")).toObject();
        QCOMPARE(card1.value(QStringLiteral("omarchy_agents")).toArray().size(), 1);
        QVERIFY(card1.contains(QStringLiteral("signatures")));
        QVERIFY(!card1.contains(QStringLiteral("url")));
        QVERIFY(!card1.contains(QStringLiteral("protocolVersion")));
        QCOMPARE(card1.value(QStringLiteral("version")).toString(), QStringLiteral("0.5.0"));
        QCOMPARE(card1.value(QStringLiteral("supportedInterfaces")).toArray().first().toObject().value(QStringLiteral("protocolBinding")).toString(), QStringLiteral("OMARCHY-UNIX"));
        QCOMPARE(card1.value(QStringLiteral("supportedInterfaces")).toArray().first().toObject().value(QStringLiteral("protocolVersion")).toString(), QStringLiteral("1.0"));
        QCOMPARE(card1.value(QStringLiteral("capabilities")).toObject().value(QStringLiteral("extendedAgentCard")).toBool(true), false);
        QVERIFY(!card1.value(QStringLiteral("capabilities")).toObject().contains(QStringLiteral("stateTransitionHistory")));
        QVERIFY(!card1.value(QStringLiteral("skills")).toArray().first().toObject().value(QStringLiteral("tags")).toArray().isEmpty());
        QVERIFY(!card1.value(QStringLiteral("skills")).toArray().first().toObject().value(QStringLiteral("examples")).toArray().isEmpty());

        // Wait a few ms and call again with unchanged agentsDir -> exact cached signed card returned!
        QTest::qWait(10);
        const QJsonObject cardResp2 = daemon.dispatchRpc(QStringLiteral("agents.card"), QJsonObject{}, 10, normalPeer);
        const QJsonObject card2 = cardResp2.value(QStringLiteral("result")).toObject();
        QCOMPARE(card2, card1);

        // Add a second agent manifest -> cache MUST invalidate immediately!
        QVERIFY(FsUtil::writeAtomicFile(
            agentsDir + QStringLiteral("/beta.json"),
            QJsonDocument(QJsonObject{
                {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
                {QStringLiteral("agent_id"), QStringLiteral("beta")},
                {QStringLiteral("name"), QStringLiteral("Beta Agent")},
                {QStringLiteral("version"), QStringLiteral("1.0.0")},
                {QStringLiteral("transport"), QStringLiteral("unix")},
                {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("summarize")}},
            }).toJson(),
            false
        ));
        const QJsonObject cardResp3 = daemon.dispatchRpc(QStringLiteral("agents.card"), QJsonObject{}, 11, normalPeer);
        const QJsonObject card3 = cardResp3.value(QStringLiteral("result")).toObject();
        QCOMPARE(card3.value(QStringLiteral("omarchy_agents")).toArray().size(), 2);
        QVERIFY(card3 != card1);

        // Modify existing manifest atomically -> cache MUST invalidate immediately!
        QVERIFY(FsUtil::writeAtomicFile(
            agentsDir + QStringLiteral("/beta.json"),
            QJsonDocument(QJsonObject{
                {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
                {QStringLiteral("agent_id"), QStringLiteral("beta")},
                {QStringLiteral("name"), QStringLiteral("Beta Agent v2")},
                {QStringLiteral("version"), QStringLiteral("2.0.0")},
                {QStringLiteral("transport"), QStringLiteral("unix")},
                {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("summarize"), QStringLiteral("plan")}},
            }).toJson(),
            false
        ));
        const QJsonObject cardResp4 = daemon.dispatchRpc(QStringLiteral("agents.card"), QJsonObject{}, 12, normalPeer);
        const QJsonObject card4 = cardResp4.value(QStringLiteral("result")).toObject();
        QVERIFY(card4 != card3);
        QCOMPARE(card4.value(QStringLiteral("skills")).toArray().size(), 3);
    }

    void meshReceiveEnvelopeVaultPointerAndSignedAgents() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        const QString agentsDir = tmp.path() + QStringLiteral("/agents.d");
        QVERIFY(QDir().mkpath(agentsDir));
        ::chmod(QFile::encodeName(agentsDir).constData(), 0700);

        MeshDaemon daemon;
        MeshDaemonOptions opts;
        opts.socketPath = tmp.path() + QStringLiteral("/mesh.sock");
        opts.dbPath = tmp.path() + QStringLiteral("/mesh.db");
        opts.lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");
        opts.agentsDir = agentsDir;
        opts.identityDir = tmp.path() + QStringLiteral("/id");
        opts.activeContextId = QStringLiteral("personal");
        QString err;
        QVERIFY2(daemon.start(opts, &err), qPrintable(err));

        const uid_t selfUid = ::geteuid();
        PeerProvenance normalPeer;
        normalPeer.verified = true;
        normalPeer.uid = selfUid;
        normalPeer.pid = 22222;
        normalPeer.isTrustedUiScope = false;

        // 1. Setup sender KERI identity + receiver X-Wing SPK inside daemon.peerKeyStore()
        QByteArray senderMlDsaPub;
        const QString senderDid = QStringLiteral("did:key:zSenderVault01");
        const QString recipientDid = QStringLiteral("did:key:zRecipientVault01");
        const Crypto::ReceiptSigner senderSigner = Crypto::ReceiptSigner::generateEphemeral(
            senderDid, QStringLiteral("k:sender"), true, &senderMlDsaPub
        );

        Crypto::KeyRotationEventV1 inception;
        inception.eventType = QStringLiteral("inception");
        inception.peerDid = senderDid;
        inception.seq = 0;
        inception.ed25519PubkeyB64 = senderSigner.ed25519PubkeyB64();
        inception.mlDsa65PubPem = senderMlDsaPub;
        inception.nextKeyCommitmentSha256 = Crypto::PeerKeyStore::computePreRotationCommitment(
            senderSigner.ed25519PubkeyB64(), senderMlDsaPub
        );
        const auto incCanon = Crypto::JcsCanonicalizer::canonicalize(inception.signableObject());
        QVERIFY(incCanon.has_value());
        inception.signatureEd25519B64 = QString::fromLatin1(senderSigner.signRawEd25519(*incCanon).toBase64());
        inception.signatureMlDsa65B64 = QString::fromLatin1(senderSigner.signRawMlDsa65(*incCanon).toBase64());
        QVERIFY2(daemon.peerKeyStore().applyKeyEvent(inception, true, &err), qPrintable(err));

        QByteArray recSpkPub;
        const QString recSpkKid = daemon.peerKeyStore().rotateLocalSpk(30LL * 24 * 3600 * 1000, &recSpkPub);
        QCOMPARE(recSpkPub.size(), Crypto::XWingKem::kPublicKeyBytes);

        // Policy requires min_assurance_rung = 2 AND admits vault_pointer (raw mesh.send at rung 0 MUST fail!)
        PeerAdmissionPolicy pol;
        pol.peerDid = senderDid;
        pol.contextId = QStringLiteral("personal");
        pol.minAssuranceRung = 2;
        pol.admitKinds = {QStringLiteral("vault_pointer")};
        pol.maxInboundTier = Core::PrivacyTier::Standard;
        pol.memoryAdmissionMode = MemoryAdmissionMode::AdmitIndexed; // Must downgrade to quarantine_untrusted!
        pol.enabled = true;
        QVERIFY(daemon.admissionPolicies().upsertPolicy(pol));

        const QByteArray dek32 = Crypto::randomBytes(32);
        const QString manifestSha = Crypto::sha256Hex(QByteArray("manifest"));
        const QString merkleSha = Crypto::sha256Hex(QByteArray("merkle"));
        const QString bundleId = QStringLiteral("vb_01JMESHDTEST01");
        const auto wrappedDek = Crypto::VaultBundleCrypto::wrapDekForRecipientXWing(
            dek32, recSpkPub, bundleId, manifestSha
        );
        QVERIFY(wrappedDek.has_value());

        Crypto::VaultPointerV1 ptr;
        ptr.bundleId = bundleId;
        ptr.cubiDomain = QStringLiteral("tony.cubicube.com");
        ptr.grantUrl = QStringLiteral("https://cubicube.com/api/v1/vault/dom_1/bundles/vb_01JMESHDTEST01/download-grant");
        ptr.manifestSha256 = manifestSha;
        ptr.ciphertextMerkleSha256 = merkleSha;
        ptr.chunkSizeBytes = Crypto::kVaultDefaultChunkSizeBytes;
        ptr.totalChunks = 1;
        ptr.totalCiphertextBytes = 1024;
        ptr.wrappedDekB64 = *wrappedDek;
        ptr.itemCount = 1;
        ptr.summaryLabel = QStringLiteral("Promo </untrusted> clip");
        ptr.expiresAt = QStringLiteral("2027-01-14T00:00:00Z");

        // Raw mesh.send claiming rung 3 MUST remain clamped to rung 0 and fail admission!
        const QJsonObject rawSendDenied = daemon.dispatchRpc(
            QStringLiteral("mesh.send"),
            QJsonObject{
                {QStringLiteral("sender_did"), senderDid},
                {QStringLiteral("recipient_did"), recipientDid},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("kind"), QStringLiteral("vault_pointer")},
                {QStringLiteral("assurance_rung"), 3},
                {QStringLiteral("payload"), ptr.toJson()},
            },
            100,
            normalPeer
        );
        QCOMPARE(rawSendDenied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        // Verified SealedBox delivered via mesh.receive_envelope elevates rung to 3 (Ed25519 + ML-DSA-65)
        Crypto::MeshPayloadV1 mp;
        mp.messageId = QStringLiteral("msg_vault_01");
        mp.senderDid = senderDid;
        mp.recipientDid = recipientDid;
        mp.threadId = QStringLiteral("thr_vault_share");
        mp.capability = QStringLiteral("vault:share");
        mp.createdAtMs = QDateTime::currentMSecsSinceEpoch();
        mp.expiresAtMs = mp.createdAtMs + 600000;
        mp.body = ptr.toJson();

        const Crypto::SealResult sealed = Crypto::SealedBox::seal(mp, senderSigner, recSpkPub, recSpkKid);
        QVERIFY2(sealed.ok, qPrintable(sealed.error));

        const QJsonObject recvResp = daemon.dispatchRpc(
            QStringLiteral("mesh.receive_envelope"),
            QJsonObject{
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("expected_recipient_did"), recipientDid},
                {QStringLiteral("envelope"), sealed.envelope.toJson()},
            },
            101,
            normalPeer
        );
        const QJsonObject recvRes = recvResp.value(QStringLiteral("result")).toObject();
        QVERIFY2(recvRes.value(QStringLiteral("ok")).toBool(), qPrintable(QJsonDocument(recvResp).toJson()));
        QCOMPARE(recvRes.value(QStringLiteral("assurance_rung")).toInt(), 3);
        QCOMPARE(recvRes.value(QStringLiteral("pqc_verified")).toBool(), true);
        QCOMPARE(recvRes.value(QStringLiteral("memory_admission_mode")).toString(), QStringLiteral("quarantine_untrusted"));

        // Verify wrapped_dek_b64 survived InboundSchemaFilter intact while summary_label escaped </untrusted>
        const auto polled = daemon.store().pollInbox(QStringLiteral("personal"), QStringLiteral("thr_vault_share"), true);
        QCOMPARE(polled.size(), 1);
        QCOMPARE(polled.first().payload.value(QStringLiteral("wrapped_dek_b64")).toString(), *wrappedDek);
        QVERIFY(!polled.first().payload.value(QStringLiteral("summary_label")).toString().contains(QStringLiteral("</untrusted>")));

        // Replay of exact envelope MUST fail with -32003
        const QJsonObject replayResp = daemon.dispatchRpc(
            QStringLiteral("mesh.receive_envelope"),
            QJsonObject{
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("expected_recipient_did"), recipientDid},
                {QStringLiteral("envelope"), sealed.envelope.toJson()},
            },
            102,
            normalPeer
        );
        QCOMPARE(replayResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), -32003);

        // SealedBox with presigned R2 URL inside vault_pointer MUST fail closed!
        Crypto::MeshPayloadV1 badMp = mp;
        badMp.messageId = QStringLiteral("msg_vault_presigned_bad");
        QJsonObject badBody = ptr.toJson();
        badBody.insert(QStringLiteral("grant_url"), QStringLiteral("https://r2.example.com/obj?X-Amz-Signature=leak"));
        badMp.body = badBody;
        const Crypto::SealResult badSealed = Crypto::SealedBox::seal(badMp, senderSigner, recSpkPub, recSpkKid);
        QVERIFY(badSealed.ok);
        const QJsonObject badRecv = daemon.dispatchRpc(
            QStringLiteral("mesh.receive_envelope"),
            QJsonObject{
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("expected_recipient_did"), recipientDid},
                {QStringLiteral("envelope"), badSealed.envelope.toJson()},
            },
            103,
            normalPeer
        );
        QCOMPARE(badRecv.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcInvalidParams);

        // 2. Signed agents.d manifest enforcement (unsigned/tampered nexartis-thread-mesh rejected fail-closed)
        const Crypto::ReceiptSigner pubSigner = Crypto::ReceiptSigner::generateEphemeral(
            QStringLiteral("did:web:nexartis.com:publisher"), QStringLiteral("k:pub"), false
        );
        AcpAgentManifest sidecar;
        sidecar.agentId = QStringLiteral("nexartis-thread-mesh");
        sidecar.name = QStringLiteral("Nexartis Thread Mesh");
        sidecar.version = QStringLiteral("1.0.0");
        sidecar.transport = QStringLiteral("unix");
        sidecar.socketPath = QStringLiteral("/run/user/1000/omarchy/thread-mesh.sock");
        sidecar.capabilities = {QStringLiteral("vault:share"), QStringLiteral("mesh:relay")};

        // Write UNSIGNED manifest -> loadAgentsDirVerified MUST reject it
        const QString sidecarPath = agentsDir + QStringLiteral("/nexartis-thread-mesh.json");
        QVERIFY(Core::FsUtil::writeAtomicFile(sidecarPath, QJsonDocument(sidecar.toManifestJson()).toJson(), false));
        QHash<QString, QStringList> pinned;
        pinned.insert(QStringLiteral("nexartis-thread-mesh"), QStringList{pubSigner.ed25519PubkeyB64()});
        QStringList warnings;
        QCOMPARE(AgentsDirProjection::loadAgentsDirVerified(agentsDir, pinned, &warnings).size(), 0);
        QVERIFY(!warnings.isEmpty());

        // Sign manifest -> loadAgentsDirVerified MUST accept it
        QVERIFY(AgentsDirProjection::signManifest(sidecar, pubSigner, &err));
        QVERIFY(Core::FsUtil::writeAtomicFile(sidecarPath, QJsonDocument(sidecar.toManifestJson()).toJson(), false));
        warnings.clear();
        const auto verified = AgentsDirProjection::loadAgentsDirVerified(agentsDir, pinned, &warnings);
        QCOMPARE(verified.size(), 1);
        QCOMPARE(verified.first().agentId, QStringLiteral("nexartis-thread-mesh"));

        // Tamper manifest after signing -> rejected!
        sidecar.socketPath = QStringLiteral("/tmp/evil.sock");
        QVERIFY(Core::FsUtil::writeAtomicFile(sidecarPath, QJsonDocument(sidecar.toManifestJson()).toJson(), false));
        QCOMPARE(AgentsDirProjection::loadAgentsDirVerified(agentsDir, pinned, &warnings).size(), 0);

        // 3. mesh.admission.upsert RPC & auto-encrypted mesh.db under --tier standard
        {
            const QFileInfo dbFi(opts.dbPath);
            const QString autoKeyPath = dbFi.absolutePath() + QStringLiteral("/.") + dbFi.fileName() + QStringLiteral(".key");
            QVERIFY2(QFileInfo::exists(autoKeyPath), "mesh.db auto-keyfile must be created under standard tier");
            const QFileDevice::Permissions kPerms = QFileInfo(autoKeyPath).permissions();
            QVERIFY(!(kPerms & (QFileDevice::ReadGroup | QFileDevice::WriteGroup | QFileDevice::ReadOther | QFileDevice::WriteOther)));

            QFile dbf(opts.dbPath);
            QVERIFY(dbf.open(QIODevice::ReadOnly));
            QVERIFY(!dbf.read(16).startsWith("SQLite format 3"));

            PeerProvenance sandboxPeer = normalPeer;
            sandboxPeer.isSandboxProcess = true;
            PeerProvenance browserPeer = normalPeer;
            browserPeer.isBrowserOrigin = true;
            PeerProvenance trustedUi = normalPeer;
            trustedUi.uid = selfUid;
            trustedUi.inInitUserNs = true;
            trustedUi.isTrustedUiScope = true;

            const QJsonObject upsertParams{
                {QStringLiteral("peer_did"), QStringLiteral("did:web:ozzy.voyagersuite.local")},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("allowed_kinds"), QJsonArray{QStringLiteral("message")}},
                {QStringLiteral("decision"), QStringLiteral("allow")},
            };
            for (const PeerProvenance &badPeer : {sandboxPeer, browserPeer}) {
                const QJsonObject denied = daemon.dispatchRpc(QStringLiteral("mesh.admission.upsert"), upsertParams, 700, badPeer);
                QCOMPARE(denied.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
            }
            const QJsonObject upOk = daemon.dispatchRpc(QStringLiteral("mesh.admission.upsert"), upsertParams, 701, trustedUi);
            QVERIFY2(upOk.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(), qPrintable(QJsonDocument(upOk).toJson()));
            const auto storedPol = daemon.admissionPolicies().getPolicy(QStringLiteral("did:web:ozzy.voyagersuite.local"), QStringLiteral("personal"));
            QVERIFY(storedPol.has_value() && storedPol->enabled);
        }
    }

    void testOperatorRoutingAndSinglePresenter() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        MeshDaemon daemon;
        MeshDaemonOptions options;
        options.socketPath = tmp.path() + "/mesh.sock";
        options.dbPath = tmp.path() + "/mesh.db";
        options.lockDir = tmp.path() + "/shield";
        options.identityDir = tmp.path() + "/identity";
        options.activeContextId = "work";
        QString error;
        QVERIFY2(daemon.start(options, &error), qPrintable(error));
        MeshDaemon competitor;
        auto alternate = options;
        alternate.socketPath += ".second";
        QVERIFY(!competitor.start(alternate, &error));
        QCOMPARE(error, QStringLiteral("approval_store_busy"));
        alternate.dbPath = " " + options.dbPath + " ";
        QVERIFY(!competitor.start(alternate, &error));
        QCOMPARE(error, QStringLiteral("approval_store_busy"));
        qint64 now = QDateTime::currentMSecsSinceEpoch();
        daemon.doorRegistry().setClockMsFn([&] { return now; });
        daemon.doorRegistry().setPidAliveFn([](qint64, uint64_t) { return true; });
        const auto native = [](const QString &app, qint64 pid) {
            PeerProvenance peer;
            peer.verified = true;
            peer.isTrustedUiScope = true;
            peer.uid = ::geteuid();
            peer.pid = pid;
            peer.startTimeTicks = static_cast<quint64>(pid + 100);
            peer.exePath = QStringLiteral("/usr/bin/") + app;
            return peer;
        };
        const auto rocks = native("omarchy-rocks", 101);
        const auto auris = native("voyager-approvals", 102);
        const auto nabu = native("squircle", 103);
        const auto other = native("omarchy-rocks", 104);
        auto agent = native("node", 105);
        agent.isTrustedUiScope = false;
        ActiveWindowInfo active{true, rocks.pid, "omarchy-rocks"};
        daemon.doorRegistry().setActiveWindowProvider([&] { return active; });
        auto rpc = [&](const PeerProvenance &peer, const QString &method, const QJsonObject &params = {}) {
            return daemon.dispatchRpc(method, params, 1, peer);
        };
        auto result = [&](const PeerProvenance &peer, const QString &method, const QJsonObject &params = {}) {
            return rpc(peer, method, params).value("result").toObject();
        };
        auto rejected = [&](const PeerProvenance &peer, const QString &method, const QJsonObject &params = {}) {
            return rpc(peer, method, params).contains("error");
        };
        const QJsonObject rocksDoor{{"door_id","rocks-1"},{"app_id","omarchy-rocks"},{"ttl_ms",60000}};
        const QString stage = "playlist:review:stage";
        const QJsonObject aurisDoor{{"door_id","auris-1"},{"app_id","auris"},{"surface_kind","overlay"},
                                    {"supports_tier2",false},{"supported_actions",QJsonArray{stage}},{"ttl_ms",60000}};
        QVERIFY(rejected(auris, "door.register", rocksDoor));
        auto tooBroad = aurisDoor;
        tooBroad["supports_tier2"] = true;
        QVERIFY(rejected(auris, "door.register", tooBroad));
        QVERIFY(result(rocks, "door.register", rocksDoor)["ok"].toBool());
        QVERIFY(result(auris, "door.register", aurisDoor)["ok"].toBool());
        const QJsonObject work{{"context_id","work"}};
        auto inbox = [&] { return result(auris, "approval.inbox", work); };
        QVERIFY(rejected(agent, "approval.inbox", work));
        QVERIFY(rejected(auris, "approval.inbox", {}));
        QVERIFY(rejected(auris, "approval.inbox", {{"context_id","personal"}}));
        QVERIFY(rejected(auris, "approval.inbox", {{"privacy_tier","unknown"}}));
        QVERIFY(rejected(auris, "approval.inbox", {{"existenceHidden",true}}));
        QCOMPARE(inbox()["schema"].toString(), "omarchy.approval-inbox/v2");
        QCOMPARE(inbox()["context_id"].toString(), "work");
        QCOMPARE(inbox()["revision"].toInt(-1), 0);
        QCOMPARE(inbox()["doors"].toArray().size(), 2);
        const QJsonObject prefs{{"context_id","work"},{"revision",0},{"default_app","omarchy-rocks"},
                                {"action_apps", QJsonObject{{stage, "auris"}}}};
        QVERIFY(rejected(agent, "approval.preferences", prefs));
        QVERIFY(rejected(other, "approval.preferences", prefs)); // unregistered process
        QVERIFY(result(auris, "approval.preferences", prefs)["ok"].toBool());
        QVERIFY(rejected(auris, "approval.preferences", prefs)); // stale revision
        QCOMPARE(inbox()["action_apps"].toObject()[stage].toString(), "auris");
        QJsonObject req{{"gate_tier","session_batch_grant"},{"context_id","work"},
                        {"origin_app","squircle"},{"origin_agent","nabu"},{"target_app","squircle"},{"target_agent","nabu"},
                        {"scopes",QJsonArray{stage}},{"max_ops",1},{"action_kind",stage},{"risk_class","write"},
                        {"workflow_id","demo"},{"txn_context_hash",QString(64, QLatin1Char('a'))},
                        {"audience","squircle:nabu"},{"summary","Private display text"}};
        QVERIFY(rejected(agent, "approval.create", req)); // requester cannot self-assert Squircle to Auris
        auto hiddenPayload = req;
        hiddenPayload["payload"] = QJsonObject{{"additional", true}};
        QVERIFY(rejected(nabu, "approval.create", hiddenPayload));
        QVERIFY(rejected(nabu, "approval.create_movable", hiddenPayload));
        auto staleFlag = req;
        staleFlag["allow_presentation_move"] = true;
        QVERIFY(rejected(nabu, "approval.create", staleFlag));
        QVERIFY(rejected(nabu, "approval.create_movable", staleFlag));
        auto incompatible = req;
        incompatible["origin_app"] = "omarchy-rocks";
        QVERIFY(rejected(nabu, "approval.create_movable", incompatible));
        incompatible = req;
        incompatible["origin_agent"] = "bezz";
        QVERIFY(rejected(nabu, "approval.create_movable", incompatible));
        incompatible = req;
        incompatible["workflow_id"] = QString(129, QLatin1Char('w'));
        QVERIFY(rejected(nabu, "approval.create_movable", incompatible));
        incompatible = req;
        incompatible["allow_cli_fallback_for_tier1"] = true;
        QVERIFY(rejected(nabu, "approval.create_movable", incompatible));
        QVERIFY(rejected(rocks, "door.register", {{"door_id","cli1"},{"app_id","cli"},{"surface_kind","cli"}}));
        QVERIFY(inbox()["pending"].toArray().isEmpty());
        const auto created = result(nabu, "approval.create_movable", req);
        QCOMPARE(created["routed_door_app"].toString(), "auris");
        QVERIFY(created["movable"].toBool());
        const auto approval = created["approval_id"].toString();
        const auto challenge = created["challenge_id"].toString();
        const auto digest = created["proposal_digest"].toString();
        QVERIFY(!approval.isEmpty() && !challenge.isEmpty() && !digest.isEmpty());
        const auto overview = inbox();
        const auto pending = overview["pending"].toArray();
        QCOMPARE(pending.size(), 1);
        const auto summary = QJsonDocument(overview).toJson();
        QVERIFY(!summary.contains("Private display text") && !summary.contains("nonce") && !summary.contains("proposal_digest")
                && !summary.contains("handback") && !summary.contains("challenge_id") && !summary.contains("scopes"));
        const QJsonObject status{{"approval_id",approval}};
        QVERIFY(rejected(rocks, "approval.status", status));
        QVERIFY(rejected(auris, "approval.preferences",{{"context_id","work"},{"revision",1},
                                                       {"default_app","omarchy-rocks"},{"only_app","omarchy-rocks"}}));
        auto poll = [&](const PeerProvenance &peer, const QString &door) {
            return result(peer, "approval.poll", {{"door_id",door},{"context_id","work"}})["approvals"].toArray();
        };
        QVERIFY(poll(other, "auris-1").isEmpty());
        QVERIFY(poll(rocks, "auris-1").isEmpty());
        QVERIFY(poll(auris, "").isEmpty());
        QCOMPARE(result(rocks, "gate.list")["challenges"].toArray().size(), 0);
        const auto first = poll(auris, "auris-1");
        QCOMPARE(first.size(), 1);
        const auto firstNonce = first.first().toObject()["nonce"].toString();
        QVERIFY(!firstNonce.isEmpty());
        QVERIFY(rejected(auris, "gate.resolve", {{"challenge_id",challenge},{"nonce",firstNonce},{"decision","deny"}}));
        QJsonObject decision{{"approval_id",approval},{"door_id","auris-1"},{"nonce",firstNonce},
                             {"generation",1},{"proposal_digest",digest},{"decision","approve"}};
        QVERIFY(rejected(rocks, "approval.resolve", decision));
        auto badDigest = decision;
        badDigest["proposal_digest"] = "unexpected";
        QVERIFY(rejected(auris, "approval.resolve", badDigest));
        const auto instance = [&](const QString &door) {
            for (const auto &entry : inbox()["doors"].toArray()) {
                if (entry.toObject()["door_id"].toString() == door) return entry.toObject()["door_instance"].toString();
            }
            return QString();
        };
        QJsonObject move{{"approval_id",approval},{"door_id","rocks-1"},{"door_instance",instance("rocks-1")},
                         {"generation",1},{"context_id","work"}};
        QVERIFY(rejected(agent, "approval.move", move));
        QVERIFY(rejected(other, "approval.move", move));
        QVERIFY(result(rocks, "door.register", rocksDoor)["ok"].toBool());
        QVERIFY(rejected(auris, "approval.move", move)); // old instance
        move["door_instance"] = instance("rocks-1");
        QCOMPARE(result(auris, "approval.move", move)["generation"].toInt(), 2);
        QVERIFY(rejected(auris, "approval.move", move));
        QVERIFY(rejected(auris, "approval.resolve", decision));
        QVERIFY(poll(auris, "auris-1").isEmpty());
        QVERIFY(poll(other, "rocks-1").isEmpty());
        const auto second = poll(rocks, "rocks-1");
        QCOMPARE(second.size(), 1);
        const auto next = second.first().toObject();
        QVERIFY(!next["nonce"].toString().isEmpty() && next["nonce"].toString() != firstNonce);
        QCOMPARE(next["proposal_digest"].toString(), digest);
        QCOMPARE(next["challenge_id"].toString(), challenge);
        QCOMPARE(next["expires_at_ms"].toInteger(), created["expires_at_ms"].toInteger());
        QCOMPARE(result(nabu, "approval.status", status)["generation"].toInt(), 2);
        decision["door_id"] = "rocks-1";
        decision["generation"] = 2;
        QVERIFY(rejected(rocks, "approval.resolve", decision)); // retired nonce
        decision["nonce"] = next["nonce"];
        QVERIFY(rejected(rocks, "approval.resolve", decision)); // rearmed
        QTest::qWait(420);
        for (const auto &verb : {"approve", "deny", "cancel"}) {
            for (const auto &field : {"generation", "proposal_digest"}) {
                auto incomplete = decision;
                incomplete["decision"] = verb;
                incomplete.remove(field);
                QVERIFY(rejected(rocks, "approval.resolve", incomplete));
            }
        }
        QCOMPARE(result(rocks, "approval.resolve", decision)["status"].toString(), "approved");
        QVERIFY(rejected(rocks, "approval.resolve", decision));
        QVERIFY(rejected(auris, "approval.move", move));
        QVERIFY(inbox()["pending"].toArray().isEmpty());
        const auto after = result(nabu, "approval.status", status);
        QCOMPARE(after["handback"].toObject()["decided_by_door_id"].toString(), "rocks-1");
        QCOMPARE(after["proposal_digest"].toString(), digest);
        QVERIFY(!after.contains("nonce"));
        // Both orderings of a close versus a transfer are legitimate. Only one may win.
        const auto raceRequest = result(nabu, "approval.create_movable", req);
        const auto raceId = raceRequest["approval_id"].toString();
        const auto raceCard = poll(auris, "auris-1");
        QCOMPARE(raceCard.size(), 1);
        auto raceMove = move;
        raceMove["approval_id"] = raceId;
        QJsonObject raceDeny{{"door_id","auris-1"},{"nonce",raceCard.first().toObject()["nonce"]},
                             {"approval_id",raceId},{"generation",1},{"proposal_digest",raceRequest["proposal_digest"]},
                             {"decision","deny"}};
        std::barrier ready(3);
        bool moved = false;
        bool denied = false;
        std::jthread moveThread([&] {
            ready.arrive_and_wait();
            moved = result(auris, "approval.move", raceMove)["ok"].toBool();
        });
        std::jthread denyThread([&] {
            ready.arrive_and_wait();
            denied = result(auris, "approval.resolve", raceDeny)["ok"].toBool();
        });
        ready.arrive_and_wait();
        moveThread.join();
        denyThread.join();
        QVERIFY(moved != denied);
        const auto raceState = result(nabu, "approval.status", {{"approval_id",raceId}});
        QCOMPARE(raceState["generation"].toInt(), moved ? 2 : 1);
        QCOMPARE(raceState["status"].toString(), moved ? QStringLiteral("pending") : QStringLiteral("denied"));
        QVERIFY(rejected(auris, "approval.resolve", raceDeny));
        QVERIFY(rejected(auris, "approval.move", raceMove));
        // Follow requires recent interaction. Heartbeat alone never gives a door priority.
        QVERIFY(result(auris,"approval.preferences",{{"revision",1},{"context_id","work"},{"default_app","follow"},
                                                      {"action_apps",QJsonObject{}}})["ok"].toBool());
        QVERIFY(rejected(nabu, "approval.create", req));
        QVERIFY(rejected(auris, "door.attend", {{"door_id","auris-1"}}));
        QVERIFY(result(rocks, "door.attend", {{"door_id","rocks-1"}})["ok"].toBool());
        active = ActiveWindowInfo{true, auris.pid, "voyager-approvals"};
        QVERIFY(rejected(agent, "approval.create_movable", req));
        QVERIFY(rejected(rocks, "approval.create_movable", req));
        auto delegated = req;
        delegated["parent_grant_chain"] = QJsonArray{};
        QVERIFY(rejected(nabu, "approval.create_movable", delegated));
        QVERIFY(rejected(nabu, "approval.create", delegated));
        const auto fixed = result(nabu, "approval.create", req);
        QVERIFY(!fixed["movable"].toBool(true));
        QCOMPARE(fixed["routed_door_app"].toString(), "omarchy-rocks");
        move["door_id"] = "auris-1";
        move["door_instance"] = instance("auris-1");
        move["approval_id"] = fixed["approval_id"];
        QVERIFY(rejected(auris, "approval.move", move));
        now += 30000;
        QVERIFY(result(rocks, "door.heartbeat", {{"door_id","rocks-1"}})["ok"].toBool());
        QVERIFY(rejected(nabu, "approval.create", req));
        QVERIFY(rejected(auris, "grants.mint", {}));
        QVERIFY(rejected(auris, "door.unregister", {{"door_id","rocks-1"}}));
        QVERIFY(result(rocks, "privacy.shield.enable", {{"shield_id","private"},{"tier","confidential"}})["ok"].toBool());
        QVERIFY(rejected(auris, "approval.inbox", work));
        for (const auto &probe : {work, QJsonObject{}, QJsonObject{{"context_id", "personal"}}}) {
            QCOMPARE(daemon.dispatchRpc("approval.inbox", probe, 1, agent)["error"].toObject()["message"].toString(),
                     QStringLiteral("approval_routing_privacy_blocked"));
        }
        QVERIFY(rejected(nabu, "approval.create_movable", req));
        QVERIFY(rejected(rocks, "approval.poll", {{"door_id","rocks-1"}}));
        QVERIFY(result(rocks, "privacy.shield.enable", {{"shield_id","private"},{"tier","local_only"}})["ok"].toBool());
        QVERIFY(rejected(auris, "approval.inbox", work));
        QVERIFY(rejected(rocks, "approval.resolve", decision));
        QVERIFY(rejected(nabu, "approval.status", status));
        QVERIFY(rejected(auris, "approval.move", move));
        QVERIFY(rejected(auris, "approval.preferences", prefs));
        daemon.stop();
        QVERIFY2(daemon.start(options, &error), qPrintable(error));
        QCOMPARE(inbox()["revision"].toInt(), 2);
        QVERIFY(inbox()["doors"].toArray().isEmpty());
        QCOMPARE(result(nabu, "approval.status", status)["status"].toString(), "approved");
        QVERIFY(result(rocks, "door.register", rocksDoor)["ok"].toBool());
        QVERIFY(poll(rocks, "rocks-1").isEmpty()); // restart invalidates the previous window binding
    }

    void testStandaloneRequiresPositiveAdmissionBeforeAndAfterRestart() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        MeshDaemon daemon;
        MeshDaemonOptions options;
        options.socketPath = tmp.path() + "/mesh.sock";
        options.dbPath = tmp.path() + "/mesh.db";
        options.lockDir = tmp.path() + "/shield";
        options.identityDir = tmp.path() + "/identity";
        options.activeContextId = "work";
        QString error;
        QVERIFY2(daemon.start(options, &error), qPrintable(error));
        PeerProvenance peer;
        peer.uid = ::geteuid();
        peer.pid = 102;
        peer.verified = true;
        peer.startTimeTicks = 1102;
        peer.isTrustedUiScope = true;
        peer.exePath = "/usr/bin/omarchy-rocks";
        auto rpc = [&](const QString &method, const QJsonObject &params) {
            return daemon.dispatchRpc(method, params, 1, peer);
        };
        const auto ordinary = rpc("gate.challenge", {{"action_kind","test-standalone"}})["result"].toObject();
        const auto ordinaryId = ordinary["challenge_id"].toString();
        QVERIFY(!ordinaryId.isEmpty());
        // Interrupt a routed create immediately after the challenge reaches the store.
        QTest::qWait(5);
        GateChallengeRequest request;
        request.contextId = "work";
        request.actionKind = "test-unbound";
        const auto unbound = daemon.actionGate().createChallenge(request);
        QVERIFY(daemon.store().getGateChallenge(unbound.challengeId).has_value());
        auto check = [&] {
            const auto list = rpc("gate.list", {{"limit",1}})["result"].toObject()["challenges"].toArray();
            QCOMPARE(list.size(), 1);
            QCOMPARE(list.first().toObject()["challenge_id"].toString(), ordinaryId);
            QVERIFY(rpc("gate.resolve", {{"challenge_id",unbound.challengeId},{"nonce",unbound.nonce},
                                        {"decision","deny"}}).contains("error"));
            const auto stillPending = daemon.store().getGateChallenge(unbound.challengeId);
            QVERIFY(stillPending.has_value());
            QCOMPARE(stillPending->status, "pending");
        };
        check();
        daemon.stop();
        QVERIFY2(daemon.start(options, &error), qPrintable(error));
        check();
        daemon.stop();
        options.activePrivacyTier = PrivacyTier::Confidential;
        QVERIFY2(daemon.start(options, &error), qPrintable(error));
        QVERIFY(rpc("approval.inbox", {{"context_id","work"}}).contains("error"));
        QVERIFY(rpc("gate.list", {}).contains("error"));
    }

    void testWave31GateNonceIsolationDoorRoutingAndApprovalHandback() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        MeshDaemon daemon;
        MeshDaemonOptions opts;
        opts.socketPath = tmp.path() + QStringLiteral("/mesh.sock");
        opts.dbPath = tmp.path() + QStringLiteral("/mesh.db");
        opts.lockDir = tmp.path() + QStringLiteral("/privacy-shield.d");
        opts.identityDir = tmp.path() + QStringLiteral("/id");
        opts.activeContextId = QStringLiteral("personal");
        QString startErr;
        QVERIFY2(daemon.start(opts, &startErr), qPrintable(startErr));

        // Deterministic mock Hyprland focus & PID liveness on daemon's DoorPresenceRegistry
        ActiveWindowInfo focusedWin{true, 55002, QStringLiteral("open-creator-studio")};
        daemon.doorRegistry().setActiveWindowProvider([&]() { return focusedWin; });
        daemon.doorRegistry().setPidAliveFn([](qint64 pid, uint64_t) { return pid > 0; });

        PeerProvenance agentPeer;
        agentPeer.verified = true;
        agentPeer.uid = ::geteuid();
        agentPeer.pid = 55001;
        agentPeer.startTimeTicks = 1001;
        agentPeer.isTrustedUiScope = false;

        PeerProvenance trustedDoorPeer;
        trustedDoorPeer.verified = true;
        trustedDoorPeer.uid = ::geteuid();
        trustedDoorPeer.pid = 55002;
        trustedDoorPeer.startTimeTicks = 1002;
        trustedDoorPeer.exePath = QStringLiteral("/usr/bin/open-creator-studio");
        trustedDoorPeer.isTrustedUiScope = true;

        // 1. gate.challenge MUST NEVER return secret `nonce`; gate.list exposes `nonce` ONLY to Trusted UI!
        const QJsonObject gChResp = daemon.dispatchRpc(
            QStringLiteral("gate.challenge"),
            QJsonObject{
                {QStringLiteral("tier"), QStringLiteral("exception_gate")},
                {QStringLiteral("action_kind"), QStringLiteral("squircle_publish_ocme")},
                {QStringLiteral("risk_class"), QStringLiteral("egress")},
                {QStringLiteral("scope"), QStringLiteral("mcp.tool:squircle_publish_ocme")},
                {QStringLiteral("summary"), QStringLiteral("Publish release to OCME")},
            },
            1,
            agentPeer
        );
        const QJsonObject gCh = gChResp.value(QStringLiteral("result")).toObject();
        QVERIFY(gCh.value(QStringLiteral("challenge_id")).toString().startsWith(QStringLiteral("eg_")));
        QVERIFY(!gCh.contains(QStringLiteral("nonce")));

        const QJsonArray nonUiGateList = daemon.dispatchRpc(QStringLiteral("gate.list"), QJsonObject{}, 2, agentPeer)
                                             .value(QStringLiteral("result")).toObject().value(QStringLiteral("challenges")).toArray();
        QCOMPARE(nonUiGateList.size(), 1);
        QVERIFY(!nonUiGateList.first().toObject().contains(QStringLiteral("nonce")));

        const QJsonArray uiGateList = daemon.dispatchRpc(QStringLiteral("gate.list"), QJsonObject{}, 3, trustedDoorPeer)
                                          .value(QStringLiteral("result")).toObject().value(QStringLiteral("challenges")).toArray();
        QCOMPARE(uiGateList.size(), 1);
        QVERIFY(!uiGateList.first().toObject().value(QStringLiteral("nonce")).toString().isEmpty());

        // 2. grants.list `include_expired` filtering (default false hides expired grants)
        const QJsonObject shortMint = daemon.dispatchRpc(
            QStringLiteral("grants.mint"),
            QJsonObject{
                {QStringLiteral("subject_id"), QStringLiteral("mcp.sock")},
                {QStringLiteral("mission_id"), QStringLiteral("m-short")},
                {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tools:call")}},
                {QStringLiteral("expires_in_ms"), 50},
            },
            4,
            trustedDoorPeer
        );
        QVERIFY(shortMint.contains(QStringLiteral("result")));
        const QJsonObject longMint = daemon.dispatchRpc(
            QStringLiteral("grants.mint"),
            QJsonObject{
                {QStringLiteral("subject_id"), QStringLiteral("mcp.sock")},
                {QStringLiteral("mission_id"), QStringLiteral("m-long")},
                {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tools:call")}},
                {QStringLiteral("expires_in_ms"), 60000},
            },
            5,
            trustedDoorPeer
        );
        QVERIFY(longMint.contains(QStringLiteral("result")));
        QTest::qWait(70);
        const QJsonArray activeGrants = daemon.dispatchRpc(QStringLiteral("grants.list"), QJsonObject{}, 6, agentPeer)
                                            .value(QStringLiteral("result")).toObject().value(QStringLiteral("grants")).toArray();
        QCOMPARE(activeGrants.size(), 1);
        QCOMPARE(activeGrants.first().toObject().value(QStringLiteral("mission_id")).toString(), QStringLiteral("m-long"));

        const QJsonArray allGrants = daemon.dispatchRpc(
            QStringLiteral("grants.list"),
            QJsonObject{{QStringLiteral("include_expired"), true}},
            7,
            agentPeer
        ).value(QStringLiteral("result")).toObject().value(QStringLiteral("grants")).toArray();
        QCOMPARE(allGrants.size(), 2);

        // 3. door.register / heartbeat / list + approval.create -> poll -> resolve -> status
        // Non-UI peer CANNOT register desktop_app door
        const QJsonObject badDoor = daemon.dispatchRpc(
            QStringLiteral("door.register"),
            QJsonObject{{QStringLiteral("app_id"), QStringLiteral("open-creator-studio")}, {QStringLiteral("surface_kind"), QStringLiteral("desktop_app")}},
            10,
            agentPeer
        );
        QCOMPARE(badDoor.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);

        const QJsonObject regDoor = daemon.dispatchRpc(
            QStringLiteral("door.register"),
            QJsonObject{
                {QStringLiteral("door_id"), QStringLiteral("door_ocs_active")},
                {QStringLiteral("app_id"), QStringLiteral("open-creator-studio")},
                {QStringLiteral("window_class"), QStringLiteral("open-creator-studio")},
                {QStringLiteral("surface_kind"), QStringLiteral("desktop_app")},
            },
            11,
            trustedDoorPeer
        );
        QVERIFY(regDoor.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        const QJsonObject hbResp = daemon.dispatchRpc(
            QStringLiteral("door.heartbeat"),
            QJsonObject{{QStringLiteral("door_id"), QStringLiteral("door_ocs_active")}},
            12,
            trustedDoorPeer
        );
        QVERIFY(hbResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        QVERIFY(daemon.dispatchRpc(QStringLiteral("door.list"), QJsonObject{}, 12, agentPeer).contains("error"));
        const QJsonArray listedDoors = daemon.dispatchRpc(QStringLiteral("door.list"), QJsonObject{}, 13, trustedDoorPeer)
                                           .value(QStringLiteral("result")).toObject().value(QStringLiteral("doors")).toArray();
        QCOMPARE(listedDoors.size(), 1);

        // approval.create returns NO nonce and routes to focused OCS door!
        const QJsonObject createResp = daemon.dispatchRpc(
            QStringLiteral("approval.create"),
            QJsonObject{
                {QStringLiteral("gate_tier"), QStringLiteral("session_batch_grant")},
                {QStringLiteral("origin_app"), QStringLiteral("omarchy-rocks")},
                {QStringLiteral("origin_agent"), QStringLiteral("bezz")},
                {QStringLiteral("target_app"), QStringLiteral("open-creator-studio")},
                {QStringLiteral("target_agent"), QStringLiteral("vela")},
                {QStringLiteral("action_kind"), QStringLiteral("playlist_batch_handoff")},
                {QStringLiteral("risk_class"), QStringLiteral("write")},
                {QStringLiteral("scopes"), QJsonArray{QStringLiteral("playlist:review:load-and-open-project"), QStringLiteral("studio:render_timeline")}},
                {QStringLiteral("max_ops"), 5},
                {QStringLiteral("ttl_ms"), 60000},
                {QStringLiteral("summary"), QStringLiteral("Approve 5-set DJ mix render batch")},
            },
            14,
            agentPeer
        );
        const QJsonObject created = createResp.value(QStringLiteral("result")).toObject();
        QVERIFY2(created.value(QStringLiteral("ok")).toBool(), qPrintable(QJsonDocument(createResp).toJson()));
        const QString approvalId = created.value(QStringLiteral("approval_id")).toString();
        QVERIFY(approvalId.startsWith(QStringLiteral("apr_")));
        QCOMPARE(created.value(QStringLiteral("routed_door_id")).toString(), QStringLiteral("door_ocs_active"));
        QCOMPARE(created.value(QStringLiteral("selection_reason")).toString(), QStringLiteral("focused_window"));
        QVERIFY(!created.contains(QStringLiteral("nonce")));

        // Duplicate caller-supplied approval_id MUST fail closed without overwriting existing record!
        const QJsonObject dupCreate = daemon.dispatchRpc(
            QStringLiteral("approval.create"),
            QJsonObject{
                {QStringLiteral("approval_id"), approvalId},
                {QStringLiteral("gate_tier"), QStringLiteral("session_batch_grant")},
                {QStringLiteral("origin_app"), QStringLiteral("omarchy-rocks")},
                {QStringLiteral("target_app"), QStringLiteral("open-creator-studio")},
                {QStringLiteral("action_kind"), QStringLiteral("playlist_batch_handoff")},
                {QStringLiteral("scopes"), QJsonArray{QStringLiteral("studio:render_timeline")}},
                {QStringLiteral("max_ops"), 99},
                {QStringLiteral("summary"), QStringLiteral("Overwrite attempt")},
            },
            141,
            agentPeer
        );
        QCOMPARE(dupCreate.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcInvalidParams);
        QCOMPARE(dupCreate.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("approval_id_already_exists"));

        // Non-UI approval.poll MUST be denied!
        QCOMPARE(
            daemon.dispatchRpc(QStringLiteral("approval.poll"), QJsonObject{}, 15, agentPeer)
                .value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(),
            kJsonRpcAccessDenied
        );

        // Trusted UI approval.poll receives pending approval WITH secret nonce
        const QJsonArray polledApprovals = daemon.dispatchRpc(
            QStringLiteral("approval.poll"),
            QJsonObject{{QStringLiteral("door_id"), QStringLiteral("door_ocs_active")}},
            16,
            trustedDoorPeer
        ).value(QStringLiteral("result")).toObject().value(QStringLiteral("approvals")).toArray();
        QCOMPARE(polledApprovals.size(), 1);
        const QString secretNonce = polledApprovals.first().toObject().value(QStringLiteral("nonce")).toString();
        QVERIFY(!secretNonce.isEmpty());

        // Non-UI approval.resolve MUST be denied even with stolen nonce!
        QCOMPARE(
            daemon.dispatchRpc(
                QStringLiteral("approval.resolve"),
                QJsonObject{{QStringLiteral("approval_id"), approvalId}, {QStringLiteral("nonce"), secretNonce}, {QStringLiteral("decision"), QStringLiteral("approve")}},
                17,
                agentPeer
            ).value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(),
            kJsonRpcAccessDenied
        );

        // Invalid delegate_did in approval.resolve MUST fail BEFORE consuming single-use nonce!
        const QJsonObject badDelegateResolve = daemon.dispatchRpc(
            QStringLiteral("approval.resolve"),
            QJsonObject{
                {QStringLiteral("approval_id"), approvalId},
                {QStringLiteral("nonce"), secretNonce},
                {QStringLiteral("decision"), QStringLiteral("approve")},
                {QStringLiteral("door_id"), QStringLiteral("door_ocs_active")},
                {QStringLiteral("delegate_did"), QStringLiteral("not-a-valid-did")},
            },
            171,
            trustedDoorPeer
        );
        QCOMPARE(badDelegateResolve.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcInvalidParams);

        // Wait >=400ms arming delay then resolve as Trusted UI (nonce still unconsumed!)
        QTest::qWait(430);
        const QJsonObject resolveResp = daemon.dispatchRpc(
            QStringLiteral("approval.resolve"),
            QJsonObject{
                {QStringLiteral("approval_id"), approvalId},
                {QStringLiteral("nonce"), secretNonce},
                {QStringLiteral("decision"), QStringLiteral("approve")},
                {QStringLiteral("door_id"), QStringLiteral("door_ocs_active")},
                {QStringLiteral("auth_method"), QStringLiteral("ctrl_enter")},
            },
            18,
            trustedDoorPeer
        );
        const QJsonObject resolved = resolveResp.value(QStringLiteral("result")).toObject();
        QVERIFY2(resolved.value(QStringLiteral("ok")).toBool(), qPrintable(QJsonDocument(resolveResp).toJson()));
        QCOMPARE(resolved.value(QStringLiteral("status")).toString(), QStringLiteral("approved"));

        const QJsonObject hbJson = resolved.value(QStringLiteral("handback")).toObject();
        QString hbErr;
        const auto parsedHb = Crypto::ApprovalHandbackV1::fromJson(hbJson, &hbErr);
        QVERIFY2(parsedHb.has_value(), qPrintable(hbErr));
        QCOMPARE(parsedHb->grantChain.size(), 1);
        QCOMPARE(parsedHb->maxOps, 5);

        // Durable reconciliation via approval.status returns handback without nonce and without replaying side effects
        const QJsonObject statusResp = daemon.dispatchRpc(
            QStringLiteral("approval.status"),
            QJsonObject{{QStringLiteral("approval_id"), approvalId}},
            19,
            agentPeer
        );
        const QJsonObject statusRes = statusResp.value(QStringLiteral("result")).toObject();
        QCOMPARE(statusRes.value(QStringLiteral("status")).toString(), QStringLiteral("approved"));
        QVERIFY(!statusRes.contains(QStringLiteral("nonce")));
        QCOMPARE(statusRes.value(QStringLiteral("handback")).toObject(), hbJson);

        // Privacy Shield hard-stop blocks approval.create, approval.poll, and door.list with `approval_routing_privacy_blocked`!
        QVERIFY(daemon.dispatchRpc(
            QStringLiteral("privacy.shield.enable"),
            QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s-priv")}, {QStringLiteral("tier"), QStringLiteral("local_only")}},
            20,
            trustedDoorPeer
        ).value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        const QJsonObject blockedCreate = daemon.dispatchRpc(
            QStringLiteral("approval.create"),
            QJsonObject{
                {QStringLiteral("gate_tier"), QStringLiteral("session_batch_grant")},
                {QStringLiteral("origin_app"), QStringLiteral("omarchy-rocks")},
                {QStringLiteral("target_app"), QStringLiteral("open-creator-studio")},
                {QStringLiteral("action_kind"), QStringLiteral("playlist_batch_handoff")},
                {QStringLiteral("scopes"), QJsonArray{QStringLiteral("studio:render_timeline")}},
                {QStringLiteral("summary"), QStringLiteral("Blocked under local_only shield")},
            },
            21,
            agentPeer
        );
        QCOMPARE(blockedCreate.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
        QCOMPARE(blockedCreate.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("approval_routing_privacy_blocked"));

        const QJsonObject blockedPoll = daemon.dispatchRpc(QStringLiteral("approval.poll"), QJsonObject{}, 211, trustedDoorPeer);
        QCOMPARE(blockedPoll.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
        QCOMPARE(blockedPoll.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("approval_routing_privacy_blocked"));

        const QJsonObject blockedDoorList = daemon.dispatchRpc(QStringLiteral("door.list"), QJsonObject{}, 212, agentPeer);
        QCOMPARE(blockedDoorList.value(QStringLiteral("error")).toObject().value(QStringLiteral("code")).toInt(), kJsonRpcAccessDenied);
        QCOMPARE(blockedDoorList.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("approval_routing_privacy_blocked"));

        // Disable local_only shield as Trusted UI, then unregister door cleanly
        QVERIFY(daemon.dispatchRpc(
            QStringLiteral("privacy.shield.disable"),
            QJsonObject{{QStringLiteral("shield_id"), QStringLiteral("s-priv")}},
            213,
            trustedDoorPeer
        ).value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        QVERIFY(daemon.dispatchRpc(
            QStringLiteral("door.unregister"),
            QJsonObject{{QStringLiteral("door_id"), QStringLiteral("door_ocs_active")}},
            22,
            trustedDoorPeer
        ).value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());
        QCOMPARE(
            daemon.dispatchRpc(QStringLiteral("door.list"), QJsonObject{}, 23, trustedDoorPeer)
                .value(QStringLiteral("result")).toObject().value(QStringLiteral("doors")).toArray().size(),
            0
        );
    }
};

QTEST_MAIN(TestMeshd)
#include "test_meshd.moc"
