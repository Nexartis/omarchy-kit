// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/agent_mesh.hpp"
#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTemporaryDir>

#include <sys/stat.h>
#include <unistd.h>

using namespace OmarchyKit::AgentMesh;
using namespace OmarchyKit::Core;
using namespace OmarchyKit::Crypto;

class TestAgentMesh : public QObject {
    Q_OBJECT

private slots:
    void testSqliteStoreFailClosedSqlCipherAndStandardWal() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        // 1. local_only and existence_hidden MUST fail closed when SQLCipher is absent
        //    (or encryptionKeyHex is empty).
        {
            SqliteStore store;
            SqliteStoreOpenOptions opts;
            opts.dbPath = tmp.path() + QStringLiteral("/local_only.db");
            opts.contextId = QStringLiteral("healthcare");
            opts.privacyTier = PrivacyTier::LocalOnly;
            opts.encryptionKeyHex = QString(64, QLatin1Char('a'));

            const SqliteOpenResult res = store.open(opts);
            if (!SqliteStore::hasSqlCipherSupport()) {
                QVERIFY(!res.ok);
                QCOMPARE(res.error, SqliteOpenError::SqlCipherRequired);
                QCOMPARE(res.errorCode, QStringLiteral("SqlCipherRequired"));
                QVERIFY(!QFile::exists(opts.dbPath));
            } else {
                QVERIFY(res.ok);
                store.close();
            }
        }
        {
            SqliteStore store;
            SqliteStoreOpenOptions opts;
            opts.dbPath = tmp.path() + QStringLiteral("/hidden.db");
            opts.contextId = QStringLiteral("vault");
            opts.privacyTier = PrivacyTier::Standard;
            opts.existenceHidden = true;
            opts.encryptionKeyHex.clear();

            const SqliteOpenResult res = store.open(opts);
            QVERIFY(!res.ok);
            QCOMPARE(res.error, SqliteOpenError::SqlCipherRequired);
            QCOMPARE(res.errorCode, QStringLiteral("SqlCipherRequired"));
            QVERIFY(!QFile::exists(opts.dbPath));
        }

        // 2. Standard context opens cleanly in unencrypted WAL mode (<300ms).
        SqliteStore store;
        QElapsedTimer timer;
        timer.start();
        SqliteStoreOpenOptions stdOpts;
        stdOpts.dbPath = tmp.path() + QStringLiteral("/standard.db");
        stdOpts.contextId = QStringLiteral("personal");
        stdOpts.privacyTier = PrivacyTier::Standard;
        stdOpts.hlcNodeId = QStringLiteral("node-a");
        const SqliteOpenResult okRes = store.open(stdOpts);
        QVERIFY2(okRes.ok, qPrintable(okRes.message));
        QVERIFY(timer.elapsed() < 300);
        QCOMPARE(store.schemaVersion(), 1);

        // Verify DB and any newly created WAL/SHM sidecars are strictly 0600 immediately after open.
        for (const QString &dbArtifact : {
                 stdOpts.dbPath,
                 stdOpts.dbPath + QStringLiteral("-wal"),
                 stdOpts.dbPath + QStringLiteral("-shm")}) {
            struct stat st {};
            if (::lstat(QFile::encodeName(dbArtifact).constData(), &st) == 0) {
                QCOMPARE(st.st_mode & 0777, mode_t(0600));
            }
        }

        // HLC monotonicity
        const HlcTimestamp t1 = store.tickHlc();
        const HlcTimestamp t2 = store.tickHlc();
        QVERIFY(t2.wallMs > t1.wallMs || (t2.wallMs == t1.wallMs && t2.logical > t1.logical));
        const HlcTimestamp t3 = store.observeHlc(t2.wallMs + 50000, 7);
        QCOMPARE(t3.wallMs, t2.wallMs + 50000);
        QCOMPARE(t3.logical, qint64(8));
    }

    void testSqliteStoreAtomicInboundMessageAndThreadCreation() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        SqliteStore store;
        SqliteStoreOpenOptions opts;
        opts.dbPath = tmp.path() + QStringLiteral("/mesh.db");
        opts.contextId = QStringLiteral("personal");
        QVERIFY(store.open(opts).ok);

        const QString threadId = QStringLiteral("thr_atomic_01");
        QVERIFY(!store.getThread(threadId).has_value());

        InboundMessageRecord msg;
        msg.messageId = QStringLiteral("msg_01");
        msg.wireDigest = QString(64, QLatin1Char('b'));
        msg.senderDid = QStringLiteral("did:key:alice");
        msg.recipientDid = QStringLiteral("did:key:bob");
        msg.contextId = QStringLiteral("personal");
        msg.threadId = threadId;
        msg.threadTitle = QStringLiteral("Atomic Mesh Thread");
        msg.kind = QStringLiteral("message");
        msg.jti = QStringLiteral("jti_01");
        msg.payload = QJsonObject{{QStringLiteral("body"), QStringLiteral("hello world")}};

        const InboundDeliverResult d1 = store.deliverVerifiedInboundMessage(msg);
        QVERIFY(d1.ok);
        QCOMPARE(d1.status, InboundDeliverStatus::Delivered);
        QVERIFY(d1.threadCreated);

        // Verify thread was created atomically and message is pending in inbox.
        const auto th = store.getThread(threadId);
        QVERIFY(th.has_value());
        QCOMPARE(th->title, QStringLiteral("Atomic Mesh Thread"));
        const auto pending = store.pollInbox(QStringLiteral("personal"), threadId, true);
        QCOMPARE(pending.size(), 1);
        QCOMPARE(pending.first().messageId, QStringLiteral("msg_01"));

        // Replay with same jti / wire_digest MUST fail closed.
        InboundMessageRecord replay = msg;
        replay.messageId = QStringLiteral("msg_02");
        const InboundDeliverResult d2 = store.deliverVerifiedInboundMessage(replay);
        QVERIFY(!d2.ok);
        QCOMPARE(d2.status, InboundDeliverStatus::ReplayDetected);

        QVERIFY(store.ackInboxMessage(QStringLiteral("msg_01")));
        QCOMPARE(store.pollInbox(QStringLiteral("personal"), threadId, true).size(), 0);
        QVERIFY(!store.recentOplog(10).isEmpty());
    }

    void testRuntimeGrantMintVerifyCascadeRevokeAndDelegation() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        SqliteStore store;
        SqliteStoreOpenOptions opts;
        opts.dbPath = tmp.path() + QStringLiteral("/grants.db");
        QVERIFY(store.open(opts).ok);
        RuntimeGrantStore grantStore(&store);

        const ReceiptSigner rootSigner = ReceiptSigner::generateEphemeral(QStringLiteral("did:key:root"), QStringLiteral("k-root"), false);
        const ReceiptSigner hop1Signer = ReceiptSigner::generateEphemeral(QStringLiteral("did:key:agent1"), QStringLiteral("k-1"), false);
        const QString txnHash = QString(64, QLatin1Char('1'));

        // Mint root rg_ grants for mcp.sock and herdr 0.9.5
        MintRuntimeGrantRequest mcpReq;
        mcpReq.subjectId = QStringLiteral("mcp.sock");
        mcpReq.missionId = QStringLiteral("mission-mesh-rpc");
        mcpReq.capabilities = {QStringLiteral("tools:call"), QStringLiteral("tasks:read")};
        mcpReq.audience = QStringLiteral("did:web:mesh.omarchy.local");
        mcpReq.trustTier = QStringLiteral("T1");
        mcpReq.txnContextHash = txnHash;
        mcpReq.expiresInMs = 600000;

        const auto mcpGrant = grantStore.mintLocalGrant(mcpReq, rootSigner, 1000000);
        QVERIFY(mcpGrant.has_value());
        QVERIFY(mcpGrant->grantId.startsWith(QStringLiteral("rg_")));

        RuntimeGrantVerifyOptions verifyOpts;
        verifyOpts.nowMs = 1005000;
        verifyOpts.trustedPublicKeysB64 = {rootSigner.ed25519PubkeyB64()};
        verifyOpts.requiredMissionId = QStringLiteral("mission-mesh-rpc");
        verifyOpts.requiredSubjectId = QStringLiteral("mcp.sock");
        verifyOpts.requiredCapabilities = {QStringLiteral("tools:call")};
        verifyOpts.requiredTxnContextHash = txnHash;
        const RuntimeGrantVerifyResult okVerify = grantStore.verifyLocalGrant(*mcpGrant, verifyOpts);
        QVERIFY(okVerify.ok);

        // Chained herdr grant referencing mcpGrant
        MintRuntimeGrantRequest herdrReq = mcpReq;
        herdrReq.subjectId = QStringLiteral("herdr");
        herdrReq.grantChainRef = mcpGrant->grantId;
        const auto herdrGrant = grantStore.mintLocalGrant(herdrReq, rootSigner, 1000000);
        QVERIFY(herdrGrant.has_value());

        // Chained AuthorityGrantV1 delegation anchored to herdrGrant
        AuthorityGrantV1 hop0;
        hop0.grantId = QStringLiteral("ag-hop-0");
        hop0.delegator = QStringLiteral("did:key:root");
        hop0.delegate = QStringLiteral("did:key:agent1");
        hop0.audience = QStringLiteral("did:web:mesh.omarchy.local");
        hop0.scopes = {QStringLiteral("mesh:read"), QStringLiteral("mesh:write")};
        hop0.issuedAtIso = QStringLiteral("2026-12-13T00:00:00Z");
        hop0.expiresAtIso = QStringLiteral("2026-12-13T12:00:00Z");
        hop0.issuedAtMs = 1797120000000LL;
        hop0.expiresAtMs = 1797163200000LL;
        hop0.revocable = true;
        hop0.coarAssuranceRung = 2;
        hop0.txnContextHash = txnHash;
        hop0 = DelegationChainVerifier::signGrant(hop0, rootSigner, nullptr);

        AuthorityGrantV1 hop1;
        hop1.grantId = QStringLiteral("ag-hop-1");
        hop1.delegator = QStringLiteral("did:key:agent1");
        hop1.delegate = QStringLiteral("did:key:agent2");
        hop1.audience = QStringLiteral("did:web:mesh.omarchy.local");
        hop1.scopes = {QStringLiteral("mesh:read")};
        hop1.issuedAtIso = QStringLiteral("2026-12-13T00:00:00Z");
        hop1.expiresAtIso = QStringLiteral("2026-12-13T10:00:00Z");
        hop1.issuedAtMs = 1797120000000LL;
        hop1.expiresAtMs = 1797156000000LL;
        hop1.revocable = true;
        hop1.coarAssuranceRung = 2;
        hop1.txnContextHash = txnHash;
        hop1 = DelegationChainVerifier::signGrant(hop1, hop1Signer, &hop0);

        const QVector<AuthorityGrantV1> chain{hop0, hop1};
        QVERIFY(grantStore.storeDelegationChain(chain, herdrGrant->grantId));

        auto resolver = [&](const QString &did) -> PinnedSignerKey {
            if (did == QLatin1String("did:key:root")) return {true, false, rootSigner.ed25519PubkeyB64(), {}};
            if (did == QLatin1String("did:key:agent1")) return {true, false, hop1Signer.ed25519PubkeyB64(), {}};
            return {};
        };
        DelegationVerifyPolicy pol;
        pol.nowMs = 1797125000000LL;
        pol.expectedAudience = QStringLiteral("did:web:mesh.omarchy.local");
        pol.requiredScopes = {QStringLiteral("mesh:read")};
        pol.expectedTxnContextHash = txnHash;
        QVERIFY(grantStore.verifyDelegationChain(chain, resolver, pol).ok);

        // Cascade revocation from root rg_ MUST revoke herdrGrant AND both delegation hops!
        const RevokeGrantResult rev = grantStore.revokeGrant(mcpGrant->grantId, QStringLiteral("compromised"), &rootSigner, 1006000);
        QVERIFY(rev.ok);
        QCOMPARE(rev.cascadeCount, 4);
        QVERIFY(grantStore.isGrantRevoked(mcpGrant->grantId));
        QVERIFY(grantStore.isGrantRevoked(herdrGrant->grantId));
        QVERIFY(grantStore.isGrantRevoked(QStringLiteral("ag-hop-0")));
        QVERIFY(grantStore.isGrantRevoked(QStringLiteral("ag-hop-1")));

        RuntimeGrantVerifyOptions herdrOpts = verifyOpts;
        herdrOpts.requiredSubjectId = QStringLiteral("herdr");
        const RuntimeGrantVerifyResult revokedHerdr = grantStore.verifyLocalGrant(*herdrGrant, herdrOpts);
        QVERIFY(!revokedHerdr.ok);
        QCOMPARE(revokedHerdr.errorCode, QStringLiteral("runtime_grant_revoked"));

        const DelegationVerifyResult revokedChain = grantStore.verifyDelegationChain(chain, resolver, pol);
        QVERIFY(!revokedChain.ok);
        QCOMPARE(revokedChain.errorCode, QStringLiteral("delegation_revoked"));
    }

    void testPeerAdmissionPolicyLocalOnlyNeverAdmitsWriteAndLogsOplog() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        SqliteStore store;
        SqliteStoreOpenOptions opts;
        opts.dbPath = tmp.path() + QStringLiteral("/adm.db");
        QVERIFY(store.open(opts).ok);
        PeerAdmissionPolicyStore adm(&store);

        PeerAdmissionPolicy p;
        p.peerDid = QStringLiteral("did:key:peer1");
        p.contextId = QStringLiteral("healthcare");
        p.minAssuranceRung = 2;
        p.admitKinds = {QStringLiteral("message"), QStringLiteral("memory_write")};
        p.maxInboundTier = PrivacyTier::Confidential;
        p.memoryAdmissionMode = MemoryAdmissionMode::AdmitIndexed;
        p.enabled = true;
        QVERIFY(adm.upsertPolicy(p));

        // 1. Even with permissive policy, local_only context NEVER admits remote write/override!
        InboundAdmissionRequest writeReq;
        writeReq.peerDid = p.peerDid;
        writeReq.contextId = QStringLiteral("healthcare");
        writeReq.contextPrivacyTier = PrivacyTier::LocalOnly;
        writeReq.presentedAssuranceRung = 4;
        writeReq.kind = QStringLiteral("memory_write");
        writeReq.requestsRemoteWriteOrOverride = true;
        const InboundAdmissionDecision d1 = adm.evaluateAndLog(writeReq);
        QVERIFY(!d1.admitted);
        QCOMPARE(d1.refusalCode, AdmissionRefusalCode::LocalOnlyRemoteWriteBlocked);
        QVERIFY(!d1.oplogReceiptId.isEmpty());

        // 2. Assurance rung too low
        InboundAdmissionRequest lowRung;
        lowRung.peerDid = p.peerDid;
        lowRung.contextId = QStringLiteral("healthcare");
        lowRung.contextPrivacyTier = PrivacyTier::Confidential;
        lowRung.presentedAssuranceRung = 1;
        lowRung.kind = QStringLiteral("message");
        const InboundAdmissionDecision d2 = adm.evaluateAndLog(lowRung);
        QVERIFY(!d2.admitted);
        QCOMPARE(d2.refusalCode, AdmissionRefusalCode::AssuranceRungTooLow);

        // 3. Kind not admitted
        InboundAdmissionRequest badKind = lowRung;
        badKind.presentedAssuranceRung = 3;
        badKind.kind = QStringLiteral("exec_request");
        const InboundAdmissionDecision d3 = adm.evaluateAndLog(badKind);
        QVERIFY(!d3.admitted);
        QCOMPARE(d3.refusalCode, AdmissionRefusalCode::KindNotAdmitted);

        // 4. Valid confidential admission
        InboundAdmissionRequest okReq = lowRung;
        okReq.presentedAssuranceRung = 3;
        okReq.messageTier = PrivacyTier::Confidential;
        const InboundAdmissionDecision d4 = adm.evaluateAndLog(okReq);
        QVERIFY(d4.admitted);
        QCOMPARE(d4.effectiveMemoryMode, MemoryAdmissionMode::AdmitIndexed);

        // Verify all 4 decisions were logged to oplog
        QCOMPARE(store.recentOplog(10, QStringLiteral("healthcare")).size(), 4);
    }

    void testActionGateTierSeparationArmingDelayAndSpoofRejection() {
        qint64 fakeClockMs = 10000;
        ActionGate gate(nullptr, nullptr, [&fakeClockMs]() { return fakeClockMs; });

        const GateChallenge ch = gate.createChallenge(GateChallengeRequest{
            GateTier::ExceptionGate,
            QStringLiteral("comms.send"),
            QStringLiteral("egress"),
            QStringLiteral("personal"),
            QStringLiteral("email:send"),
            QStringLiteral("Send external email"),
            QJsonObject{{QStringLiteral("to"), QStringLiteral("user@example.com")}},
        });

        // 1. Headless/untrusted caller CANNOT resolve ExceptionGate even with valid nonce!
        PeerProvenance headless;
        headless.verified = true;
        headless.isTrustedUiScope = false;
        fakeClockMs += 1000;
        const GateVerdict untrustedRes = gate.resolveExceptionGate(
            ch.challengeId, ch.nonce, GateResolutionAction::Approve, headless
        );
        QVERIFY(!untrustedRes.ok);
        QCOMPARE(untrustedRes.errorCode, QStringLiteral("exception_gate_untrusted_caller"));

        // 2. InlineElicitation CANNOT resolve ExceptionGate!
        const GateVerdict crossTier = gate.resolveInlineElicitation(
            ch.challengeId, ch.nonce, GateResolutionAction::Approve
        );
        QVERIFY(!crossTier.ok);
        QCOMPARE(crossTier.errorCode, QStringLiteral("inline_cannot_resolve_exception_gate"));

        // 3. Trusted UI caller BEFORE 400ms arming delay MUST be rejected!
        PeerProvenance trustedUi;
        trustedUi.verified = true;
        trustedUi.isTrustedUiScope = true;
        QVERIFY(gate.rearmChallenge(ch.challengeId));
        fakeClockMs += 250; // < 400ms
        const GateVerdict tooFast = gate.resolveExceptionGate(
            ch.challengeId, ch.nonce, GateResolutionAction::Approve, trustedUi
        );
        QVERIFY(!tooFast.ok);
        QCOMPARE(tooFast.errorCode, QStringLiteral("exception_gate_arming_delay_not_elapsed"));

        // 4. After >= 400ms, trusted UI approves once; replay fails closed!
        fakeClockMs += 200; // total 450ms >= 400ms
        const GateVerdict ok = gate.resolveExceptionGate(
            ch.challengeId, ch.nonce, GateResolutionAction::Approve, trustedUi
        );
        QVERIFY(ok.ok);
        QVERIFY(ok.allowed);

        const GateVerdict replay = gate.resolveExceptionGate(
            ch.challengeId, ch.nonce, GateResolutionAction::Approve, trustedUi
        );
        QVERIFY(!replay.ok);
        QCOMPARE(replay.errorCode, QStringLiteral("exception_gate_nonce_reused"));

        // 5. Passing {"confirmed": true} in MCP tool args NEVER bypasses ExceptionGate!
        const GateVerdict spoofed = gate.checkMcpToolCallSpoofGuard(
            GateTier::ExceptionGate,
            QStringLiteral("comms.send"),
            QJsonObject{{QStringLiteral("confirmed"), true}},
            headless
        );
        QVERIFY(!spoofed.allowed);
        QCOMPARE(spoofed.errorCode, QStringLiteral("exception_gate_required"));
    }

    void testAcpBidirectionalAndToolAllowlist() {
        // Tool allowlist checks
        QVERIFY(!AcpClient::isPermittedToolCall(QJsonObject{{QStringLiteral("name"), QStringLiteral("bash")}}, QStringLiteral("bezz_"), QStringLiteral("omarchy-rocks")));
        QVERIFY(!AcpClient::isPermittedToolCall(QJsonObject{{QStringLiteral("name"), QStringLiteral("write_file")}}, QStringLiteral("bezz_"), QStringLiteral("omarchy-rocks")));
        QVERIFY(!AcpClient::isPermittedToolCall(QJsonObject{{QStringLiteral("name"), QStringLiteral("other_tool")}}, QStringLiteral("bezz_"), QStringLiteral("omarchy-rocks")));
        QVERIFY(AcpClient::isPermittedToolCall(QJsonObject{{QStringLiteral("name"), QStringLiteral("bezz_search")}}, QStringLiteral("bezz_"), QStringLiteral("omarchy-rocks")));
        QVERIFY(AcpClient::isPermittedToolCall(QJsonObject{{QStringLiteral("name"), QStringLiteral("mcp__omarchy-rocks__bezz_tune")}}, QStringLiteral("bezz_"), QStringLiteral("omarchy-rocks")));
        QVERIFY(AcpClient::isPermittedToolCall(
            QJsonObject{
                {QStringLiteral("name"), QStringLiteral("call_mcp_tool")},
                {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("ServerName"), QStringLiteral("omarchy-rocks")}, {QStringLiteral("ToolName"), QStringLiteral("bezz_status")}}},
            },
            QStringLiteral("bezz_"),
            QStringLiteral("omarchy-rocks")
        ));
        QVERIFY(!AcpClient::isPermittedToolCall(
            QJsonObject{
                {QStringLiteral("name"), QStringLiteral("read_file")},
                {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("Path"), QStringLiteral("/etc/passwd")}}},
            },
            QStringLiteral("bezz_"),
            QStringLiteral("omarchy-rocks")
        ));

        // Bidirectional AcpServer <-> AcpClient loop
        AcpServer server;
        AppIdentity id;
        id.appId = QStringLiteral("omarchy-rocks");
        AcpClient client(id, QStringLiteral("bezz_"));

        server.setOutboundSender([&client](const QJsonObject &msg) {
            QMetaObject::invokeMethod(&client, [&client, msg]() { client.feedMessage(msg); }, Qt::QueuedConnection);
        });
        server.setPromptHandler([](
                                    const AcpSessionState &,
                                    const QJsonArray &,
                                    const AcpServer::ChunkEmitter &emitChunk,
                                    const AcpServer::PermissionRequester &reqPerm,
                                    std::function<void(bool, const QString &)> finish
                                ) {
            reqPerm(
                QJsonObject{{QStringLiteral("name"), QStringLiteral("bezz_play")}},
                QJsonArray{
                    QJsonObject{{QStringLiteral("kind"), QStringLiteral("allow_once")}, {QStringLiteral("optionId"), QStringLiteral("allow_1")}},
                    QJsonObject{{QStringLiteral("kind"), QStringLiteral("reject_once")}, {QStringLiteral("optionId"), QStringLiteral("reject_1")}},
                },
                [emitChunk, finish](bool granted, const QString &) {
                    if (!granted) {
                        finish(false, QStringLiteral("permission_denied"));
                        return;
                    }
                    emitChunk(QStringLiteral("Playing channel."));
                    finish(true, QStringLiteral("end_turn"));
                }
            );
        });

        QSignalSpy connSpy(&client, &AcpClient::connectedChanged);
        client.connectTransport([&server](const QJsonObject &msg) {
            QMetaObject::invokeMethod(&server, [&server, msg]() { server.handleMessage(msg); }, Qt::QueuedConnection);
        });
        QVERIFY(connSpy.wait(1000));
        QVERIFY(client.isConnected());

        client.setMode(QStringLiteral("plan"));
        client.setConfigOption(QStringLiteral("thought_level"), QStringLiteral("low"));
        QCoreApplication::processEvents();
        const auto sess = server.session(client.sessionId());
        QVERIFY(sess.has_value());
        QCOMPARE(sess->mode, QStringLiteral("plan"));
        QCOMPARE(sess->configOptions.value(QStringLiteral("thought_level")), QStringLiteral("low"));

        QSignalSpy doneSpy(&client, &AcpClient::promptCompleted);
        client.sendPrompt({}, QStringLiteral("Play jazz"));
        QVERIFY(doneSpy.wait(1000));
        QCOMPARE(doneSpy.first().first().toString(), QStringLiteral("Playing channel."));
    }

    void testMcpDualNegotiationTasksAndMrtr() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        SqliteStore store;
        SqliteStoreOpenOptions opts;
        opts.dbPath = tmp.path() + QStringLiteral("/mcp.db");
        QVERIFY(store.open(opts).ok);
        ActionGate gate(&store, nullptr);

        AppIdentity id;
        id.appId = QStringLiteral("omarchy-test-mcp");
        McpServer mcp(id, &store, &gate);

        mcp.registerTool(
            McpToolSpec{QStringLiteral("echo_tool"), QStringLiteral("Echoes text"), {}, GateTier::AutoAllow, true, false, false},
            [](const QString &, const QJsonObject &args, const McpRequestContext &) {
                return McpServer::makeCompleted(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("echo"), args.value(QStringLiteral("msg")).toString()}});
            }
        );

        mcp.registerTool(
            McpToolSpec{QStringLiteral("ask_name"), QStringLiteral("MRTR form tool"), {}, GateTier::InlineElicitation, false, false, false},
            [](const QString &, const QJsonObject &, const McpRequestContext &ctx) {
                if (ctx.inputResponses.isEmpty()) {
                    return McpServer::makeFormElicitation(
                        QStringLiteral("What is your display name?"),
                        QJsonObject{
                            {QStringLiteral("type"), QStringLiteral("object")},
                            {QStringLiteral("properties"), QJsonObject{{QStringLiteral("name"), QJsonObject{{QStringLiteral("type"), QStringLiteral("string")}}}}},
                        },
                        QStringLiteral("el_name_1")
                    );
                }
                const auto resp = ctx.inputResponses.constBegin().value();
                return McpServer::makeCompleted(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("greet"), resp.content.value(QStringLiteral("name")).toString()}});
            }
        );

        mcp.registerTool(
            McpToolSpec{QStringLiteral("danger_tool"), QStringLiteral("Destructive action"), {}, GateTier::ExceptionGate, false, true, true},
            [](const QString &, const QJsonObject &, const McpRequestContext &) {
                return McpServer::makeCompleted(QJsonObject{{QStringLiteral("ok"), true}});
            }
        );

        // 1. Stateful 2025-11-25 initialize
        McpRequestContext ctx25;
        ctx25.callerId = QStringLiteral("caller-agy");
        const QJsonObject initResp = mcp.handleJsonRpc(
            QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 1},
                {QStringLiteral("method"), QStringLiteral("initialize")},
                {QStringLiteral("params"), QJsonObject{{QStringLiteral("protocolVersion"), QStringLiteral("2025-11-25")}}},
            },
            ctx25
        );
        QCOMPARE(initResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("protocolVersion")).toString(), QStringLiteral("2025-11-25"));
        QVERIFY(!initResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("sessionId")).toString().isEmpty());

        // 2. Stateless 2026-07-28 core (NO initialize needed) + server/discover
        McpRequestContext ctx26;
        ctx26.protocolVersion = QStringLiteral("2026-07-28");
        ctx26.callerId = QStringLiteral("caller-a");
        const QJsonObject discResp = mcp.handleJsonRpc(
            QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 2},
                {QStringLiteral("method"), QStringLiteral("server/discover")},
                {QStringLiteral("params"), QJsonObject{}},
            },
            ctx26
        );
        QCOMPARE(discResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("resultType")).toString(), QStringLiteral("complete"));

        // 3. Official Tasks extension (1:N caller-owned) + cross-caller isolation
        const QJsonObject taskCallResp = mcp.handleJsonRpc(
            QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 3},
                {QStringLiteral("method"), QStringLiteral("tools/call")},
                {QStringLiteral("params"),
                 QJsonObject{
                     {QStringLiteral("name"), QStringLiteral("echo_tool")},
                     {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("msg"), QStringLiteral("hi")}}},
                     {QStringLiteral("task"), QJsonObject{{QStringLiteral("ttl"), 60000}}},
                 }},
            },
            ctx26
        );
        const QString taskId = taskCallResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("task")).toObject().value(QStringLiteral("taskId")).toString();
        QVERIFY(taskId.startsWith(QStringLiteral("tsk_")));

        const QJsonObject taskGetOk = mcp.handleJsonRpc(
            QJsonObject{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")}, {QStringLiteral("id"), 4}, {QStringLiteral("method"), QStringLiteral("tasks/get")}, {QStringLiteral("params"), QJsonObject{{QStringLiteral("taskId"), taskId}}}},
            ctx26
        );
        QCOMPARE(taskGetOk.value(QStringLiteral("result")).toObject().value(QStringLiteral("status")).toString(), QStringLiteral("completed"));

        McpRequestContext otherCaller = ctx26;
        otherCaller.callerId = QStringLiteral("caller-b");
        const QJsonObject crossCallerDeny = mcp.handleJsonRpc(
            QJsonObject{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")}, {QStringLiteral("id"), 5}, {QStringLiteral("method"), QStringLiteral("tasks/get")}, {QStringLiteral("params"), QJsonObject{{QStringLiteral("taskId"), taskId}}}},
            otherCaller
        );
        QVERIFY(crossCallerDeny.contains(QStringLiteral("error")));

        // 4. Non-blocking MRTR (input_required + io.modelcontextprotocol/pending-elicitations)
        const QJsonObject mrtr1 = mcp.handleJsonRpc(
            QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 6},
                {QStringLiteral("method"), QStringLiteral("tools/call")},
                {QStringLiteral("params"), QJsonObject{{QStringLiteral("name"), QStringLiteral("ask_name")}, {QStringLiteral("arguments"), QJsonObject{}}}},
            },
            ctx26
        );
        const QJsonObject mrtrRes1 = mrtr1.value(QStringLiteral("result")).toObject();
        QCOMPARE(mrtrRes1.value(QStringLiteral("resultType")).toString(), QStringLiteral("input_required"));
        const QJsonArray pendArr = mrtrRes1.value(QStringLiteral("_meta")).toObject().value(QString::fromLatin1(kMcpMetaPendingElicitations)).toArray();
        QCOMPARE(pendArr.size(), 1);
        QCOMPARE(pendArr.first().toObject().value(QStringLiteral("elicitationId")).toString(), QStringLiteral("el_name_1"));

        const QJsonObject mrtr2 = mcp.handleJsonRpc(
            QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 7},
                {QStringLiteral("method"), QStringLiteral("tools/call")},
                {QStringLiteral("params"),
                 QJsonObject{
                     {QStringLiteral("name"), QStringLiteral("ask_name")},
                     {QStringLiteral("arguments"), QJsonObject{}},
                     {QStringLiteral("_meta"),
                      QJsonObject{
                          {QString::fromLatin1(kMcpMetaInputResponses),
                           QJsonObject{
                               {QStringLiteral("el_name_1"),
                                QJsonObject{{QStringLiteral("action"), QStringLiteral("accept")}, {QStringLiteral("content"), QJsonObject{{QStringLiteral("name"), QStringLiteral("Tony")}}}}},
                           }},
                      }},
                 }},
            },
            ctx26
        );
        QCOMPARE(mrtr2.value(QStringLiteral("result")).toObject().value(QStringLiteral("resultType")).toString(), QStringLiteral("complete"));
        QVERIFY(mrtr2.value(QStringLiteral("result")).toObject().value(QStringLiteral("content")).toArray().first().toObject().value(QStringLiteral("text")).toString().contains(QStringLiteral("Tony")));

        // 5. ExceptionGate tool CANNOT be spoofed via {"confirmed": true}
        const QJsonObject spoofRes = mcp.handleJsonRpc(
            QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 8},
                {QStringLiteral("method"), QStringLiteral("tools/call")},
                {QStringLiteral("params"), QJsonObject{{QStringLiteral("name"), QStringLiteral("danger_tool")}, {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("confirmed"), true}}}}},
            },
            ctx26
        );
        QVERIFY(spoofRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("isError")).toBool());
        QVERIFY(spoofRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("content")).toArray().first().toObject().value(QStringLiteral("text")).toString().contains(QStringLiteral("exception_gate_required")));

        // 6. Safety checks: form secret refusal + URL validation + Host check
        QString reason;
        QVERIFY(!McpServer::isSafeFormSchema(QJsonObject{{QStringLiteral("properties"), QJsonObject{{QStringLiteral("api_key"), QJsonObject{{QStringLiteral("type"), QStringLiteral("string")}}}}}}, &reason));
        QVERIFY(McpServer::isSafeElicitationUrl(QStringLiteral("https://auth.omarchy.local/cb")));
        QVERIFY(!McpServer::isSafeElicitationUrl(QStringLiteral("javascript:alert(1)")));
        QVERIFY(McpServer::isLoopbackHostHeader("127.0.0.1:8080", 8080));
        QVERIFY(!McpServer::isLoopbackHostHeader("evil.example:8080", 8080));
    }

    void testConsentHostProbeCliAndAgentsDirProjection() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        // ConsentStore
        ConsentStore cs(tmp.path(), QStringLiteral("omarchy-rocks"));
        QVERIFY(!cs.read().isGranted());
        const AgentConsentRecord granted = cs.grant(QStringLiteral("codrive"), true, true, true, false, QStringLiteral("agy"));
        QVERIFY(granted.isGranted());
        QCOMPARE(cs.read().preferredHarness, QStringLiteral("agy"));
        QVERIFY(cs.revoke().decision == QLatin1String("revoked"));

        // OmarchyHostProbe HTTP/SSE safety & legacy detection
        QVERIFY(!OmarchyHostProbe::shouldRemoveStaleRegistration(QStringLiteral("https://mcp.example/sse"), QStringLiteral("/usr/bin/app"), true, QStringLiteral("sse")));
        QVERIFY(OmarchyHostProbe::shouldRemoveStaleRegistration(QStringLiteral("/nonexistent/omarchy-bin"), QStringLiteral("/usr/bin/app"), false, QStringLiteral("stdio")));
        const QString agyList = QStringLiteral(
            "NAME TYPE STATUS COMMAND\n"
            "aimvc stdio enabled /bin/sh\n"
        );
        QString matchedLegacy;
        QVERIFY(OmarchyHostProbe::detectLegacyEnabledRegistration(
            agyList, QStringLiteral("omarchy-rocks"), {QStringLiteral("aimvc")}, QStringLiteral("/bin/sh"), &matchedLegacy
        ));
        QCOMPARE(matchedLegacy, QStringLiteral("aimvc"));

        // HeadlessCliClient AppIdentity-scoped --allowedTools
        AppIdentity cliId;
        cliId.appId = QStringLiteral("omarchy-rocks");
        const auto spec = HeadlessCliClient::buildCommandSpec(
            QStringLiteral("claude"),
            QStringLiteral("sonnet"),
            QStringLiteral("/tmp/mcp.json"),
            QStringLiteral("sys"),
            QStringLiteral("hello"),
            cliId,
            QStringLiteral("omarchy-rocks"),
            QStringLiteral("bezz_")
        );
        QVERIFY(spec.valid);
        QVERIFY(spec.args.contains(QStringLiteral("mcp__omarchy-rocks__bezz_*")));

        // AgentsDirProjection (static agents.d/*.json, zero subprocesses, signed A2A card)
        const QString agentsDir = tmp.path() + QStringLiteral("/agents.d");
        QVERIFY(FsUtil::ensurePrivateDir0700(agentsDir));
        QVERIFY(FsUtil::writeAtomicFile(
            agentsDir + QStringLiteral("/herdr.json"),
            QJsonDocument(QJsonObject{
                {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
                {QStringLiteral("agent_id"), QStringLiteral("herdr")},
                {QStringLiteral("name"), QStringLiteral("Herdr Worker Agent")},
                {QStringLiteral("version"), QStringLiteral("0.9.5")},
                {QStringLiteral("transport"), QStringLiteral("unix")},
                {QStringLiteral("url"), QStringLiteral("unix:///run/user/1000/omarchy/herdr.sock")},
                {QStringLiteral("auth_required"), true},
                {QStringLiteral("capabilities"), QJsonArray{QStringLiteral("tabs:spawn")}},
            }).toJson(),
            false
        ));
        // Reject manifest trying to smuggle command execution
        QVERIFY(FsUtil::writeAtomicFile(
            agentsDir + QStringLiteral("/evil.json"),
            QJsonDocument(QJsonObject{
                {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
                {QStringLiteral("agent_id"), QStringLiteral("evil")},
                {QStringLiteral("name"), QStringLiteral("Evil")},
                {QStringLiteral("command"), QStringLiteral("/bin/sh")},
            }).toJson(),
            false
        ));

        QStringList warnings;
        const auto manifests = AgentsDirProjection::loadAgentsDir(agentsDir, &warnings);
        QCOMPARE(manifests.size(), 1);
        QCOMPARE(manifests.first().agentId, QStringLiteral("herdr"));
        QVERIFY(!warnings.isEmpty());

        QByteArray mlPub;
        const ReceiptSigner cardSigner = ReceiptSigner::generateEphemeral(QStringLiteral("did:key:meshd"), QStringLiteral("k-card"), true, &mlPub);
        const QJsonObject signedCard = AgentsDirProjection::projectCombinedWellKnownCard(agentsDir, cardSigner);
        QString cardErr;
        QVERIFY2(verifyAgentCard(signedCard, cardSigner.ed25519PubkeyB64(), mlPub, &cardErr), qPrintable(cardErr));
        QCOMPARE(signedCard.value(QStringLiteral("auth_state")).toString(), QString::fromLatin1(kA2aTaskStateAuthRequired));
        QCOMPARE(AgentsDirProjection::mapToA2aTaskState(QStringLiteral("exception_gate_pending"), true), QString::fromLatin1(kA2aTaskStateAuthRequired));
    }

    void testSecurityReviewRegressionsP0ThroughP2() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        // P2 #9: SqliteStore sidecar symlink refusal + context_id mismatch on existing thread
        {
            const QString symDb = tmp.path() + QStringLiteral("/waltest.db");
            const QString target = tmp.path() + QStringLiteral("/outside");
            QVERIFY(FsUtil::writeAtomicFile(target, QByteArrayLiteral("x"), true));
            QCOMPARE(::symlink(QFile::encodeName(target).constData(), QFile::encodeName(symDb + QStringLiteral("-wal")).constData()), 0);
            SqliteStore symStore;
            SqliteStoreOpenOptions so;
            so.dbPath = symDb;
            const SqliteOpenResult symRes = symStore.open(so);
            QVERIFY(!symRes.ok);
            QCOMPARE(symRes.error, SqliteOpenError::SymlinkRefused);

            SqliteStore ctxStore;
            SqliteStoreOpenOptions okOpts;
            okOpts.dbPath = tmp.path() + QStringLiteral("/ctx.db");
            QVERIFY(ctxStore.open(okOpts).ok);

            InboundMessageRecord m1;
            m1.messageId = QStringLiteral("m-1");
            m1.wireDigest = QStringLiteral("d-1");
            m1.senderDid = QStringLiteral("did:key:s1");
            m1.recipientDid = QStringLiteral("did:key:r1");
            m1.contextId = QStringLiteral("personal");
            m1.threadId = QStringLiteral("thr-ctx");
            QVERIFY(ctxStore.deliverVerifiedInboundMessage(m1).ok);

            InboundMessageRecord m2 = m1;
            m2.messageId = QStringLiteral("m-2");
            m2.wireDigest = QStringLiteral("d-2");
            m2.contextId = QStringLiteral("healthcare");
            const InboundDeliverResult mismatch = ctxStore.deliverVerifiedInboundMessage(m2);
            QVERIFY(!mismatch.ok);
            QCOMPARE(mismatch.errorCode, QStringLiteral("context_mismatch"));
        }

        // P0 #2 & P2 #6: RuntimeGrantStore empty trustedPublicKeysB64, future issuedAtMs, attenuation, conflicting chain reparenting, deep chain
        {
            SqliteStore store;
            SqliteStoreOpenOptions opts;
            opts.dbPath = tmp.path() + QStringLiteral("/grants_reg.db");
            QVERIFY(store.open(opts).ok);
            RuntimeGrantStore gs(&store);
            const ReceiptSigner signer = ReceiptSigner::generateEphemeral(QStringLiteral("did:key:root"), QStringLiteral("k-r"), false);

            MintRuntimeGrantRequest rootReq;
            rootReq.subjectId = QStringLiteral("mcp.sock");
            rootReq.missionId = QStringLiteral("m1");
            rootReq.capabilities = {QStringLiteral("tools:call")};
            rootReq.expiresInMs = 10000;
            const auto rootG = gs.mintLocalGrant(rootReq, signer, 1000000);
            QVERIFY(rootG.has_value());

            // Empty trustedPublicKeysB64 MUST fail closed!
            RuntimeGrantVerifyOptions emptyTrust;
            emptyTrust.nowMs = 1001000;
            QCOMPARE(gs.verifyLocalGrant(*rootG, emptyTrust).errorCode, QStringLiteral("runtime_grant_trusted_key_required"));

            // Future issued_at_ms MUST fail closed!
            RuntimeGrantVerifyOptions futureOpts;
            futureOpts.trustedPublicKeysB64 = {signer.ed25519PubkeyB64()};
            futureOpts.nowMs = 999999;
            QCOMPARE(gs.verifyLocalGrant(*rootG, futureOpts).errorCode, QStringLiteral("runtime_grant_not_yet_valid"));

            // Child widening capabilities MUST fail closed!
            MintRuntimeGrantRequest wideChild = rootReq;
            wideChild.capabilities = {QStringLiteral("tools:call"), QStringLiteral("admin:all")};
            wideChild.grantChainRef = rootG->grantId;
            const auto childG = gs.mintLocalGrant(wideChild, signer, 1000000);
            QVERIFY(childG.has_value());
            RuntimeGrantVerifyOptions childOpts = futureOpts;
            childOpts.nowMs = 1001000;
            QCOMPARE(gs.verifyLocalGrant(*childG, childOpts).errorCode, QStringLiteral("runtime_grant_attenuation_violation"));

            // storeDelegationChain MUST reject conflicting grant_id reparenting
            AuthorityGrantV1 hop0;
            hop0.grantId = QStringLiteral("ag-imm-0");
            hop0.delegator = QStringLiteral("did:key:root");
            hop0.delegate = QStringLiteral("did:key:a1");
            hop0.audience = QStringLiteral("aud");
            hop0.scopes = {QStringLiteral("read")};
            hop0.issuedAtIso = QStringLiteral("2026-12-13T00:00:00Z");
            hop0.expiresAtIso = QStringLiteral("2026-12-13T12:00:00Z");
            hop0.issuedAtMs = 1000000;
            hop0.expiresAtMs = 2000000;
            hop0 = DelegationChainVerifier::signGrant(hop0, signer, nullptr);
            QVERIFY(gs.storeDelegationChain({hop0}, rootG->grantId));
            QVERIFY(!gs.storeDelegationChain({hop0}, childG->grantId));

            // Deep chain (> MAX_DELEGATION_DEPTH + 2) MUST fail closed as revoked!
            QString prevId = rootG->grantId;
            for (int i = 0; i <= DelegationChainVerifier::kMaxDelegationDepth + 4; ++i) {
                const QString gid = QStringLiteral("rg_deep_%1").arg(i);
                SqliteStatement ins(store.rawDb(), R"SQL(
                    INSERT INTO runtime_grants(
                        grant_id, grant_kind, issuer_did, subject_id, mission_id, audience,
                        scopes_json, trust_tier, par_hash_sha256, grant_chain_ref, txn_context_hash,
                        grant_json, issued_at_ms, expires_at_ms, revoked, hlc_wall_ms, hlc_logical, hlc_node_id
                    ) VALUES (?1, 'local_chained', 'did:key:root', 'mcp.sock', 'm1', '', '["tools:call"]', 'T1', '', ?2, '', '{}', 1000000, 2000000, 0, 1, 0, 'test');
                )SQL");
                ins.bindText(1, gid);
                ins.bindText(2, prevId);
                ins.execDone();
                prevId = gid;
            }
            QVERIFY(gs.isGrantRevoked(prevId));
        }

        // P1 #3: Expanded PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind forms
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("memory_write")));
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("foo_write")));
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("foo:write")));
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("foo_override")));
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("foo:override")));
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("write_memory")));
        QVERIFY(PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(QStringLiteral("override_policy")));

        // P1 #4 & P2 #8: McpServer ExceptionGate fail-closed without ActionGate, session checks, task expiry, URL & nested schema
        {
            SqliteStore store;
            SqliteStoreOpenOptions opts;
            opts.dbPath = tmp.path() + QStringLiteral("/mcp_reg.db");
            QVERIFY(store.open(opts).ok);
            AppIdentity id;
            id.appId = QStringLiteral("omarchy-mcp-reg");
            McpServer mcpNoGate(id, &store, /*actionGate=*/nullptr);
            bool dangerousCalled = false;
            mcpNoGate.registerTool(
                McpToolSpec{QStringLiteral("danger"), QStringLiteral("Danger"), {}, GateTier::ExceptionGate, false, true, true},
                [&](const QString &, const QJsonObject &, const McpRequestContext &) {
                    dangerousCalled = true;
                    return McpServer::makeCompleted(QJsonObject{{QStringLiteral("ok"), true}});
                }
            );
            McpRequestContext ctx26;
            ctx26.protocolVersion = QStringLiteral("2026-07-28");
            ctx26.callerId = QStringLiteral("c1");
            const QJsonObject noGateResp = mcpNoGate.handleJsonRpc(
                QJsonObject{
                    {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                    {QStringLiteral("id"), 1},
                    {QStringLiteral("method"), QStringLiteral("tools/call")},
                    {QStringLiteral("params"), QJsonObject{{QStringLiteral("name"), QStringLiteral("danger")}, {QStringLiteral("arguments"), QJsonObject{}}}},
                },
                ctx26
            );
            QVERIFY(!dangerousCalled);
            QVERIFY(noGateResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("isError")).toBool());
            QVERIFY(noGateResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("content")).toArray().first().toObject().value(QStringLiteral("text")).toString().contains(QStringLiteral("exception_gate_unavailable")));

            // Unknown Mcp-Session-Id & stateful missing session
            McpRequestContext badSid;
            badSid.sessionId = QStringLiteral("mcp25_forged");
            const QJsonObject badSidResp = mcpNoGate.handleJsonRpc(
                QJsonObject{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")}, {QStringLiteral("id"), 2}, {QStringLiteral("method"), QStringLiteral("tools/list")}},
                badSid
            );
            QCOMPARE(badSidResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("unknown_mcp_session"));

            McpRequestContext missing25;
            missing25.protocolVersion = QStringLiteral("2025-11-25");
            const QJsonObject missing25Resp = mcpNoGate.handleJsonRpc(
                QJsonObject{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")}, {QStringLiteral("id"), 3}, {QStringLiteral("method"), QStringLiteral("tools/list")}},
                missing25
            );
            QCOMPARE(missing25Resp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(), QStringLiteral("mcp_session_required"));

            // Task expires_at_ms enforcement in getTaskForCaller / listTasksForCaller / completeTask
            mcpNoGate.registerTool(
                McpToolSpec{QStringLiteral("wait_input"), QStringLiteral("Waits for input"), {}, GateTier::InlineElicitation, false, false, false},
                [](const QString &, const QJsonObject &, const McpRequestContext &) {
                    return McpServer::makeFormElicitation(
                        QStringLiteral("Enter label"),
                        QJsonObject{{QStringLiteral("type"), QStringLiteral("object")}, {QStringLiteral("properties"), QJsonObject{{QStringLiteral("label"), QJsonObject{{QStringLiteral("type"), QStringLiteral("string")}}}}}},
                        QStringLiteral("el_exp_1")
                    );
                }
            );
            const QJsonObject taskRes = mcpNoGate.handleJsonRpc(
                QJsonObject{
                    {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                    {QStringLiteral("id"), 4},
                    {QStringLiteral("method"), QStringLiteral("tools/call")},
                    {QStringLiteral("params"), QJsonObject{{QStringLiteral("name"), QStringLiteral("wait_input")}, {QStringLiteral("arguments"), QJsonObject{}}, {QStringLiteral("task"), QJsonObject{{QStringLiteral("ttl"), 60000}}}}},
                },
                ctx26
            );
            const QString expTid = taskRes.value(QStringLiteral("result")).toObject().value(QStringLiteral("task")).toObject().value(QStringLiteral("taskId")).toString();
            QVERIFY(!expTid.isEmpty());
            QVERIFY(mcpNoGate.getTaskForCaller(expTid, QStringLiteral("c1")).has_value());
            {
                SqliteStatement upd(store.rawDb(), "UPDATE mcp_tasks SET expires_at_ms = 1 WHERE task_id = ?1;");
                upd.bindText(1, expTid);
                upd.execDone();
            }
            QVERIFY(!mcpNoGate.getTaskForCaller(expTid, QStringLiteral("c1")).has_value());
            QVERIFY(mcpNoGate.listTasksForCaller(QStringLiteral("c1")).isEmpty());
            QVERIFY(!mcpNoGate.completeTask(expTid, QJsonObject{{QStringLiteral("ok"), true}}, false));

            // URL & nested form schema safety
            QVERIFY(!McpServer::isSafeElicitationUrl(QStringLiteral("https:///nohost")));
            QVERIFY(!McpServer::isSafeElicitationUrl(QStringLiteral("http://127.0.0.1@evil.com/cb")));
            QString why;
            QVERIFY(!McpServer::isSafeFormSchema(
                QJsonObject{
                    {QStringLiteral("properties"),
                     QJsonObject{
                         {QStringLiteral("nested"),
                          QJsonObject{
                              {QStringLiteral("type"), QStringLiteral("object")},
                              {QStringLiteral("properties"), QJsonObject{{QStringLiteral("secret_note"), QJsonObject{{QStringLiteral("type"), QStringLiteral("string")}}}}},
                          }},
                     }},
                },
                &why
            ));
            QVERIFY(!McpServer::isSafeFormSchema(
                QJsonObject{
                    {QStringLiteral("$defs"),
                     QJsonObject{
                         {QStringLiteral("Auth"), QJsonObject{{QStringLiteral("properties"), QJsonObject{{QStringLiteral("token"), QJsonObject{{QStringLiteral("format"), QStringLiteral("password")}}}}}}},
                     }},
                },
                &why
            ));
        }

        // P1 #5: HeadlessCliClient server/prefix validation & fail-closed selfExePath
        {
            AppIdentity cliId;
            cliId.appId = QStringLiteral("omarchy-rocks");
            QVERIFY(!HeadlessCliClient::buildCommandSpec(
                QStringLiteral("claude"), QStringLiteral("sonnet"), QString(), QStringLiteral("sys"), QStringLiteral("hi"), cliId, QStringLiteral("omarchy-rocks"), QStringLiteral("bezz_")
            ).valid);
            QVERIFY(!HeadlessCliClient::buildCommandSpec(
                QStringLiteral("claude"), QStringLiteral("sonnet"), QStringLiteral("/tmp/m.json"), QStringLiteral("sys"), QStringLiteral("hi"), cliId, QStringLiteral("../bad"), QStringLiteral("bezz_")
            ).valid);
            QVERIFY(!HeadlessCliClient::buildCommandSpec(
                QStringLiteral("claude"), QStringLiteral("sonnet"), QStringLiteral("/tmp/m.json"), QStringLiteral("sys"), QStringLiteral("hi"), cliId, QStringLiteral("omarchy-rocks"), QString()
            ).valid);
            QVERIFY(!HeadlessCliClient::buildCommandSpec(
                QStringLiteral("claude"), QStringLiteral("sonnet"), QStringLiteral("/tmp/m.json"), QStringLiteral("sys"), QStringLiteral("hi"), cliId, QStringLiteral("omarchy-rocks"), QStringLiteral("bad*prefix")
            ).valid);

            HeadlessCliClient cli(cliId, QStringLiteral("omarchy-rocks"), QStringLiteral("bezz_"));
            QSignalSpy failSpy(&cli, &HeadlessCliClient::failed);
            cli.runPrompt(QStringLiteral("claude"), QStringLiteral("sonnet"), tmp.path() + QStringLiteral("/ws"), QString(), QStringLiteral("http://127.0.0.1:9999"), QStringLiteral("secret-tok"), QStringLiteral("sys"), QStringLiteral("hi"));
            QCOMPARE(failSpy.count(), 1);
            QVERIFY(!QFile::exists(tmp.path() + QStringLiteral("/ws/mcp-config.json")));
        }

        // P2 #7: AcpClient empty prefix rejection, server dots rejection, symlink path rejection & AcpServer optionId kind validation
        {
            QVERIFY(!AcpClient::isPermittedToolCall(
                QJsonObject{{QStringLiteral("name"), QStringLiteral("mcp__omarchy-rocks__any_tool")}},
                QString(),
                QStringLiteral("omarchy-rocks")
            ));
            QVERIFY(!AcpClient::isPermittedToolCall(
                QJsonObject{
                    {QStringLiteral("name"), QStringLiteral("read_file")},
                    {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("Path"), QDir::homePath() + QStringLiteral("/.gemini/config/mcp/./foo.json")}}},
                },
                QStringLiteral("bezz_"),
                QStringLiteral(".")
            ));
            const QString srvLinkDir = QDir::homePath() + QStringLiteral("/.gemini/config/mcp/reg_sym_test_dir");
            const QString realTarget = tmp.path() + QStringLiteral("/secret.json");
            QVERIFY(FsUtil::writeAtomicFile(realTarget, QByteArrayLiteral("{}"), true));
            const QString symFile = tmp.path() + QStringLiteral("/sym.json");
            QCOMPARE(::symlink(QFile::encodeName(realTarget).constData(), QFile::encodeName(symFile).constData()), 0);
            QVERIFY(!AcpClient::isPermittedToolCall(
                QJsonObject{
                    {QStringLiteral("name"), QStringLiteral("read_file")},
                    {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("Path"), symFile}}},
                },
                QStringLiteral("bezz_"),
                QStringLiteral("omarchy-rocks")
            ));
            (void)srvLinkDir;

            AcpServer permSrv;
            QJsonObject capturedReq;
            permSrv.setOutboundSender([&](const QJsonObject &m) { capturedReq = m; });
            bool gotGranted = true;
            QString gotOpt;
            permSrv.requestPermission(
                QStringLiteral("sess-1"),
                QJsonObject{{QStringLiteral("name"), QStringLiteral("bezz_play")}},
                QJsonArray{
                    QJsonObject{{QStringLiteral("kind"), QStringLiteral("allow_once")}, {QStringLiteral("optionId"), QStringLiteral("opt_allow")}},
                    QJsonObject{{QStringLiteral("kind"), QStringLiteral("reject_once")}, {QStringLiteral("optionId"), QStringLiteral("deny_without_reject_word")}},
                },
                [&](bool granted, const QString &optId) {
                    gotGranted = granted;
                    gotOpt = optId;
                }
            );
            const int rpcId = capturedReq.value(QStringLiteral("id")).toInt();
            permSrv.handleMessage(QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), rpcId},
                {QStringLiteral("result"), QJsonObject{{QStringLiteral("outcome"), QJsonObject{{QStringLiteral("outcome"), QStringLiteral("selected")}, {QStringLiteral("optionId"), QStringLiteral("deny_without_reject_word")}}}}},
            });
            QVERIFY(!gotGranted);
        }

        // P2 #10: AgentsDirProjection URL host/userInfo hardening + lstat directory validation + dynamic UID
        QString parseErr;
        QVERIFY(!AcpAgentManifest::fromJson(QJsonObject{
            {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
            {QStringLiteral("agent_id"), QStringLiteral("badurl1")},
            {QStringLiteral("name"), QStringLiteral("Bad")},
            {QStringLiteral("transport"), QStringLiteral("http")},
            {QStringLiteral("url"), QStringLiteral("http://localhost.evil.com/mcp")},
        }, &parseErr).has_value());
        QVERIFY(!AcpAgentManifest::fromJson(QJsonObject{
            {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
            {QStringLiteral("agent_id"), QStringLiteral("badurl2")},
            {QStringLiteral("name"), QStringLiteral("Bad")},
            {QStringLiteral("transport"), QStringLiteral("http")},
            {QStringLiteral("url"), QStringLiteral("http://127.0.0.1@evil.com/mcp")},
        }, &parseErr).has_value());

        // Dynamic getuid() fallback URL in unsigned A2A card
        {
            AcpAgentManifest minManifest;
            minManifest.agentId = QStringLiteral("uid-check");
            minManifest.name = QStringLiteral("UID Check");
            const QJsonObject card = minManifest.toUnsignedA2aCard();
            const QString expectedUrl = QStringLiteral("unix:///run/user/%1/omarchy/mesh.sock")
                .arg(static_cast<qulonglong>(::getuid()));
            QCOMPARE(card.value(QStringLiteral("url")).toString(), expectedUrl);
        }

        // Symlinked or group/world-writable agents.d directory MUST be rejected
        {
            const QString realDir = tmp.path() + QStringLiteral("/agents_real");
            QVERIFY(FsUtil::ensurePrivateDir0700(realDir));
            QVERIFY(FsUtil::writeAtomicFile(
                realDir + QStringLiteral("/ok.json"),
                QJsonDocument(QJsonObject{
                    {QStringLiteral("schema"), QString::fromLatin1(kAcpAgentManifestSchemaV1)},
                    {QStringLiteral("agent_id"), QStringLiteral("ok-agent")},
                    {QStringLiteral("name"), QStringLiteral("OK")},
                }).toJson(),
                false
            ));
            const QString symAgentsDir = tmp.path() + QStringLiteral("/agents_symlink");
            QCOMPARE(::symlink(QFile::encodeName(realDir).constData(), QFile::encodeName(symAgentsDir).constData()), 0);
            QStringList symWarnings;
            QVERIFY(AgentsDirProjection::loadAgentsDir(symAgentsDir, &symWarnings).isEmpty());
            QVERIFY(!symWarnings.isEmpty());

            // Symlink with trailing slash(es) MUST ALSO be rejected (POSIX lstat trailing-slash bypass regression)
            QStringList trailingSymWarnings;
            QVERIFY(AgentsDirProjection::loadAgentsDir(symAgentsDir + QStringLiteral("/"), &trailingSymWarnings).isEmpty());
            QVERIFY(!trailingSymWarnings.isEmpty());
            QStringList multiSlashSymWarnings;
            QVERIFY(AgentsDirProjection::loadAgentsDir(symAgentsDir + QStringLiteral("///"), &multiSlashSymWarnings).isEmpty());
            QVERIFY(!multiSlashSymWarnings.isEmpty());

            // Relative and root paths MUST be rejected fail-closed
            QStringList relWarnings;
            QVERIFY(AgentsDirProjection::loadAgentsDir(QStringLiteral("relative/agents.d"), &relWarnings).isEmpty());
            QVERIFY(!relWarnings.isEmpty());
            QStringList rootWarnings;
            QVERIFY(AgentsDirProjection::loadAgentsDir(QStringLiteral("/"), &rootWarnings).isEmpty());
            QVERIFY(!rootWarnings.isEmpty());

            const QString badModeDir = tmp.path() + QStringLiteral("/agents_world_writable");
            QVERIFY(FsUtil::ensurePrivateDir0700(badModeDir));
            QCOMPARE(::chmod(QFile::encodeName(badModeDir).constData(), 0777), 0);
            QStringList modeWarnings;
            QVERIFY(AgentsDirProjection::loadAgentsDir(badModeDir, &modeWarnings).isEmpty());
            QVERIFY(!modeWarnings.isEmpty());
            ::chmod(QFile::encodeName(badModeDir).constData(), 0700);
        }

        // P0 #4: PrivacyShieldLock::acquire MUST reject PrivacyTier::Standard
        {
            const QString lockDir = tmp.path() + QStringLiteral("/shield_tier_check");
            PrivacyShieldLock lock(lockDir);
            QString lockErr;
            QVERIFY(!lock.acquire(QStringLiteral("bad-tier"), QStringLiteral("personal"), PrivacyTier::Standard, &lockErr));
            QVERIFY(!lock.isHeld());
            QVERIFY(!lockErr.isEmpty());
        }
    }
};

QTEST_MAIN(TestAgentMesh)
#include "test_agent_mesh.moc"
