// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/playlist_review_trust.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QtTest/QtTest>

using namespace OmarchyKit;
using namespace OmarchyKit::AgentMesh;
using Op = ReviewOperation;

namespace {

Crypto::PlaylistHandoffV1 proposal() {
    Crypto::PlaylistHandoffItemV1 item;
    item.assetSha256 = QString(64, 'a');
    item.sizeBytes = 123456;
    item.durationSec = 2267.125;
    item.title = "Selection 1";
    item.inMs = 90000;
    item.outMs = 150000;
    Crypto::PlaylistHandoffV1 h;
    h.handoffId = "pho_0123456789abcdef0123456789abcdef";
    h.idempotencyKey = "idem_" + h.handoffId.mid(4);
    h.createdAtUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    h.sourceApp = "omarchy-rocks";
    h.sourceAgent = "bezz";
    h.targetApp = "squircle";
    h.targetAgent = "nabu";
    h.intentBrief = "Inspect the selected range only. Rights pending. No transfer or execution.";
    h.playlist.id = "pl_" + Crypto::sha256Hex(Crypto::JcsCanonicalizer::canonicalizeOrThrow(item.toJson()));
    h.playlist.title = "Local review";
    h.playlist.itemCount = 1;
    h.playlist.totalBytes = item.sizeBytes;
    h.playlist.items.append(item);
    return h;
}

struct Fixture {
    QTemporaryDir root;
    SqliteStore db;
    SqliteStoreOpenOptions options;
    RuntimeGrantStore grants{&db};
    PeerAdmissionPolicyStore policies{&db};
    PeerAdmissionPolicy policy;
    ReviewContext ctx;
    Crypto::ReceiptSigner issuer, peer;
    const QByteArray wire = proposal().canonicalJsonBytes();
    QString error;

    bool start(bool hybrid = false) {
        if (!root.isValid() || wire.isEmpty()) return false;
        ctx.peerDid = "did:example:bezz";
        ctx.issuerDid = "did:example:issuer";
        ctx.operatorId = "local-operator";
        ctx.contextId = "djreview";
        ctx.lockDir = root.path();
        ctx.playlistRevision = 3;
        ctx.exportSha256 = QString(64, 'f');
        ctx.itemId = "fixture";
        ctx.sameHost = ctx.contextVisible = true;
        ctx.hostTier = ctx.threadTier = ctx.messageTier = Core::PrivacyTier::Standard;
        peer = Crypto::ReceiptSigner::generateEphemeral(ctx.peerDid, "key:peer", hybrid, &ctx.peerMlDsa65PubPem);
        issuer = Crypto::ReceiptSigner::generateEphemeral(ctx.issuerDid, "key:issuer", false);
        ctx.peerKeyB64 = peer.ed25519PubkeyB64();
        ctx.issuerKeyB64 = issuer.ed25519PubkeyB64();
        options.dbPath = root.filePath("private.db");
        options.contextId = ctx.contextId;
        policy.peerDid = ctx.peerDid;
        policy.contextId = ctx.contextId;
        policy.minAssuranceRung = 1;
        policy.admitKinds = {"playlist_handoff"};
        return db.open(options).ok && policies.upsertPolicy(policy, &error);
    }

    std::optional<RuntimeGrant> mint(const QList<Op> &ops = {Op::Stage}, qint64 ttl = 60000) {
        return mintReviewGrant(wire, ctx, ops, grants, issuer, ttl, &error);
    }

    std::optional<Crypto::TrustBundle> sign(const RuntimeGrant &grant, Op op = Op::Stage) {
        return signReviewOperation(wire, ctx, grant, op, peer, &error);
    }

    std::optional<ReviewAccess> verify(const RuntimeGrant &grant, const Crypto::TrustBundle &proof, Op op = Op::Stage) {
        return verifyReviewOperation(wire, ctx, grant.grantId, op, proof, policies, grants, &error);
    }
};

} // namespace

class TestPlaylistReviewTrust : public QObject {
    Q_OBJECT

private slots:
    void sameGrantAcrossReopenAndOperations() {
        Fixture f;
        QVERIFY(f.start());
        const QList<Op> ops{Op::Stage, Op::LoadCopy, Op::Cancel, Op::Decline, Op::Undo,
                            Op::OpenCopy, Op::InspectState, Op::ImportProject, Op::UndoProject};
        const auto grant = f.mint(ops);
        QVERIFY2(grant, qPrintable(f.error));
        f.db.close();
        QVERIFY(f.db.open(f.options).ok);
        for (const auto op : ops) {
            const auto proof = f.sign(*grant, op);
            QVERIFY2(proof, qPrintable(f.error));
            const auto received = Crypto::TrustBundle::fromJson(proof->toJson());
            QVERIFY(received);
            const auto access = f.verify(*grant, *received, op);
            QVERIFY2(access, qPrintable(f.error));
            QCOMPARE(access->principal, f.ctx.peerDid);
            QCOMPARE(access->operatorId, f.ctx.operatorId);
            QCOMPARE(access->playlistRevision, f.ctx.playlistRevision);
            QCOMPARE(access->grantId, grant->grantId);
            QCOMPARE(access->payloadSha256, Crypto::sha256Hex(f.wire));
            QCOMPARE(access->expiresUtcMs, *grant->expiresAtMs);
            QVERIFY(!QJsonDocument(received->toJson()).toJson().contains(f.root.path().toUtf8()));
            QVERIFY(f.verify(*grant, *received, op));
            QVERIFY(!f.verify(*grant, *received, op == Op::Stage ? Op::LoadCopy : Op::Stage));
        }
        QCOMPARE(f.grants.listGrants().size(), 1);
    }

    void noItemLocatorInReceiptOrGrant() {
        Fixture f;
        QVERIFY(f.start());
        f.ctx.itemId = QStringLiteral("file:///tmp/Private recording \u266B/rare-name.mp4");
        const auto grant = f.mint();
        QVERIFY(grant);
        const auto receipt = f.sign(*grant);
        QVERIFY(receipt && f.verify(*grant, *receipt));
        QCOMPARE(receipt->bodyCommon.value("item_id_sha256").toString(),
                 Crypto::sha256Hex(f.ctx.itemId.toUtf8()));
        QVERIFY(!receipt->bodyCommon.contains("item_id"));
        for (const auto &json : {grant->toJson(), receipt->toJson()}) {
            const auto bytes = QJsonDocument(json).toJson();
            QVERIFY(!bytes.contains("rare-name") && !bytes.contains("file:///") && !bytes.contains("Private recording"));
        }
        f.ctx.itemId += "-different";
        QVERIFY(!f.verify(*grant, *receipt));
        f.ctx.itemId.clear();
        QVERIFY(!f.mint());
    }

    void denyChangedContextAndSubstitution() {
        Fixture f;
        QVERIFY(f.start());
        const auto grant = f.mint();
        const auto other = f.mint();
        QVERIFY(grant && other);
        const auto receipt = f.sign(*grant);
        QVERIFY(receipt);
        QVERIFY(!f.verify(*other, *receipt));
        QVERIFY(!f.sign(*grant, Op::ImportProject));
        QVERIFY(!f.verify(*grant, *receipt, Op::LoadCopy));
        QVERIFY(!f.sign(*grant, static_cast<Op>(99)));
        const auto anotherPeer = Crypto::ReceiptSigner::generateEphemeral(f.ctx.peerDid, "key:peer", false);
        QVERIFY(!signReviewOperation(f.wire, f.ctx, *grant, Op::Stage, anotherPeer));
        const auto impostor = anotherPeer.sign(receipt->bodyCommon, receipt->bodyPayload,
                                              receipt->envelope.issuedAtMs, receipt->envelope.receiptId);
        QVERIFY(!f.verify(*grant, impostor));
        const auto original = f.ctx;
        const auto denied = [&] {
            const bool result = !f.verify(*grant, *receipt);
            f.ctx = original;
            return result;
        };
        f.ctx.operatorId += "-other"; QVERIFY(denied());
        f.ctx.contextId = "other"; QVERIFY(denied());
        f.ctx.issuerDid += "-other"; QVERIFY(denied());
        f.ctx.issuerKeyB64 = anotherPeer.ed25519PubkeyB64(); QVERIFY(denied());
        f.ctx.peerDid += "-other"; QVERIFY(denied());
        f.ctx.peerKeyB64 = anotherPeer.ed25519PubkeyB64(); QVERIFY(denied());
        f.ctx.itemId += "-other"; QVERIFY(denied());
        f.ctx.exportSha256.fill('e'); QVERIFY(denied());
        f.ctx.playlistRevision++; QVERIFY(denied());
        f.ctx.sameHost = false; QVERIFY(denied());
        f.ctx.contextVisible = false; QVERIFY(denied());
        f.ctx.hostTier = Core::PrivacyTier::LocalOnly; QVERIFY(denied());
        f.ctx.threadTier = Core::PrivacyTier::Confidential; QVERIFY(denied());
        f.ctx.messageTier = Core::PrivacyTier::LocalOnly; QVERIFY(denied());
        QTemporaryDir otherRoot;
        QVERIFY(otherRoot.isValid());
        f.ctx.lockDir = otherRoot.path(); QVERIFY(denied());
        f.ctx.lockDir.clear(); QVERIFY(denied());
        QVERIFY(f.verify(*grant, *receipt));
    }

    void tamperingAndHybridPin() {
        Fixture f;
        QVERIFY(f.start(true));
        const auto grant = f.mint();
        QVERIFY(grant);
        const auto receipt = f.sign(*grant);
        QVERIFY(receipt && receipt->pqcCosignature);
        QVERIFY(f.verify(*grant, *receipt));
        auto changed = *receipt;
        changed.envelope.issuedAtMs--;
        QVERIFY(!f.verify(*grant, changed));
        changed = *receipt;
        changed.envelope.receiptId = "rc-" + QString(32, 'c');
        QVERIFY(!f.verify(*grant, changed));
        changed = *receipt;
        changed.envelope.signerKeyRef = "key:other";
        QVERIFY(!f.verify(*grant, changed));
        changed = *receipt;
        changed.bodyPayload.insert("approved", true);
        QVERIFY(!f.verify(*grant, changed));
        changed = *receipt;
        changed.envelope.signatureB64.clear();
        QVERIFY(!f.verify(*grant, changed));
        changed = *receipt;
        changed.pqcCosignature.reset();
        QVERIFY(!f.verify(*grant, changed));
        f.ctx.peerMlDsa65PubPem.clear();
        QVERIFY(!f.verify(*grant, changed));
    }

    void policyShieldRevocationAndMissingStore() {
        Fixture f;
        QVERIFY(f.start());
        const auto grant = f.mint();
        QVERIFY(grant);
        const auto receipt = f.sign(*grant);
        QVERIFY(receipt);
        PrivacyShieldLock shield(f.ctx.lockDir);
        QVERIFY(shield.acquire("test", f.ctx.contextId));
        QVERIFY(!f.mint());
        QVERIFY(!f.sign(*grant));
        QVERIFY(!f.verify(*grant, *receipt));
        shield.release();
        f.policy.enabled = false;
        QVERIFY(f.policies.upsertPolicy(f.policy));
        QVERIFY(!f.verify(*grant, *receipt));
        f.policy.enabled = true;
        f.policy.minAssuranceRung = 2;
        QVERIFY(f.policies.upsertPolicy(f.policy));
        QVERIFY(!f.verify(*grant, *receipt));
        f.policy.minAssuranceRung = 1;
        f.policy.admitKinds = {"message"};
        QVERIFY(f.policies.upsertPolicy(f.policy));
        QVERIFY(!f.verify(*grant, *receipt));
        f.policy.admitKinds = {"playlist_handoff"};
        for (const auto mode : {MemoryAdmissionMode::EphemeralTurn, MemoryAdmissionMode::AdmitIndexed}) {
            f.policy.memoryAdmissionMode = mode;
            QVERIFY(f.policies.upsertPolicy(f.policy));
            QVERIFY(!f.verify(*grant, *receipt));
        }
        f.policy.memoryAdmissionMode = MemoryAdmissionMode::QuarantineUntrusted;
        QVERIFY(f.policies.upsertPolicy(f.policy));
        QVERIFY(f.verify(*grant, *receipt));
        QVERIFY(f.grants.revokeGrant(grant->grantId, "fixture", &f.issuer).ok);
        QVERIFY(!f.verify(*grant, *receipt));
        f.db.close();
        QVERIFY(!f.mint());
        QVERIFY(!f.verify(*grant, *receipt));
        QVERIFY(f.db.open(f.options).ok);
        QVERIFY(!f.verify(*grant, *receipt));
    }

    void onlyCanonicalRocksProjection() {
        Fixture f;
        QVERIFY(f.start());
        const auto mint = [&](const QByteArray &bytes) {
            return mintReviewGrant(bytes, f.ctx, {Op::Stage}, f.grants, f.issuer, 60000);
        };
        QVERIFY(!mint(f.wire + '\n'));
        auto h = proposal();
        h.targetAgent = "different";
        QVERIFY(!mint(h.canonicalJsonBytes()));
        h = proposal();
        h.playlist.description = "/private";
        QVERIFY(!mint(h.canonicalJsonBytes()));
        h = proposal();
        h.playlist.items[0].localPath = "/private/movie.mp4";
        const auto local = h.canonicalJsonBytes(nullptr, Crypto::PlaylistHandoffHost::SameHost);
        QVERIFY(!local.isEmpty());
        QVERIFY(!mint(local));
        h = proposal();
        h.playlist.items[0].outMs = 2500000;
        QVERIFY(!mint(h.canonicalJsonBytes()));
        h = proposal();
        h.playlist.items[0].assetSha256.fill('b');
        QVERIFY(!mint(h.canonicalJsonBytes()));
        const auto grant = f.mint();
        QVERIFY(grant);
        const auto proof = f.sign(*grant);
        QVERIFY(proof);
        h = proposal();
        h.handoffId.fill('b', 32);
        h.handoffId.prepend("pho_");
        h.idempotencyKey = "idem_" + h.handoffId.mid(4);
        const auto different = h.canonicalJsonBytes();
        QVERIFY(mint(different));
        QVERIFY(!verifyReviewOperation(different, f.ctx, grant->grantId, Op::Stage, *proof, f.policies, f.grants));
    }

    void lifetimeAndInvalidGrantRequests() {
        Fixture f;
        QVERIFY(f.start());
        QVERIFY(!f.mint({}));
        QVERIFY(!f.mint({Op::Stage, Op::Stage}));
        QVERIFY(!f.mint({static_cast<Op>(-1)}));
        QVERIFY(!f.mint({Op::Stage}, 0));
        QVERIFY(!f.mint({Op::Stage}, 86400001));
        QVERIFY(!mintReviewGrant(f.wire, f.ctx, {Op::Stage}, f.grants, f.peer, 60000));
        QVERIFY(f.grants.listGrants().isEmpty());
        const auto grant = f.mint({Op::Stage}, 500);
        QVERIFY(grant);
        const auto receipt = f.sign(*grant);
        QVERIFY(receipt);
        auto altered = *grant;
        altered.scope.capabilities.append("playlist:review:import-project");
        QVERIFY(!f.sign(altered, Op::ImportProject));
        QTest::qWait(505);
        QVERIFY(!f.sign(*grant));
        QVERIFY(!f.verify(*grant, *receipt));
    }

    void multiItemOpenCreatorStudioVelaAndScreeningMarkers() {
        Fixture f;
        QVERIFY(f.start());

        Crypto::PlaylistHandoffItemV1 item1;
        item1.assetSha256 = QString(64, '1');
        item1.sizeBytes = 512000000;
        item1.durationSec = 3600.0;
        item1.title = QStringLiteral("DJ Set 01 - Sunset Vinyl");
        item1.mediaType = QStringLiteral("video");
        item1.resolution = QStringLiteral("1920x1080");
        item1.videoCodec = QStringLiteral("h264");
        item1.audioCodec = QStringLiteral("aac");
        item1.screeningVerdict = QStringLiteral("approved");
        item1.inMs = 4000;
        item1.outMs = 3596000;
        Crypto::PlaylistHandoffMarkerV1 mk1;
        mk1.markerId = QStringLiteral("mk_001");
        mk1.positionMs = 12000;
        mk1.rangeEndMs = 18000;
        mk1.category = QStringLiteral("highlight");
        mk1.verdict = QStringLiteral("approved");
        mk1.note = QStringLiteral("Clean beat drop for 5s pre-roll bumper.");
        item1.screeningMarkers = QVector<Crypto::PlaylistHandoffMarkerV1>{mk1};

        Crypto::PlaylistHandoffItemV1 item2;
        item2.assetSha256 = QString(64, '2');
        item2.sizeBytes = 640000000;
        item2.durationSec = 3612.5;
        item2.title = QStringLiteral("DJ Set 02 - Midnight Club");
        item2.mediaType = QStringLiteral("video");
        item2.screeningVerdict = QStringLiteral("needs_fix");
        item2.inMs = 0;
        item2.outMs = 3612500;

        Crypto::PlaylistHandoffV1 batch;
        batch.handoffId = QStringLiteral("pho_11111111111111111111111111111111");
        batch.idempotencyKey = QStringLiteral("idem_djmix_round1_batch_01");
        batch.createdAtUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        batch.sourceApp = QStringLiteral("omarchy-rocks");
        batch.sourceAgent = QStringLiteral("bezz");
        batch.targetApp = QStringLiteral("open-creator-studio");
        batch.targetAgent = QStringLiteral("vela");
        batch.specialistIntent = QStringLiteral("master_video_dj_set");
        batch.intentBrief = QStringLiteral("Finish 2 curated 1-hour DJ video sets with pre/post bumpers.");
        batch.playlist.id = QStringLiteral("pl_djmix_round1_batch");
        batch.playlist.title = QStringLiteral("DJ Mix Round 1 Sets");
        batch.playlist.description = QStringLiteral("Approved 1-hour sets for finishing.");
        batch.playlist.itemCount = 2;
        batch.playlist.totalBytes = item1.sizeBytes + item2.sizeBytes;
        batch.playlist.items = {item1, item2};

        const QByteArray batchWire = batch.canonicalJsonBytes();
        QVERIFY(!batchWire.isEmpty());

        const QList<Op> batchOps{Op::Stage, Op::LoadAndOpenProject, Op::UndoBatch};
        const auto grant = mintReviewGrant(batchWire, f.ctx, batchOps, f.grants, f.issuer, 60000, &f.error);
        QVERIFY2(grant.has_value(), qPrintable(f.error));
        QCOMPARE(grant->scope.audience, QStringLiteral("open-creator-studio:vela"));

        for (const Op op : batchOps) {
            const auto proof = signReviewOperation(batchWire, f.ctx, *grant, op, f.peer, &f.error);
            QVERIFY2(proof.has_value(), qPrintable(f.error));
            const auto access = verifyReviewOperation(batchWire, f.ctx, grant->grantId, op, *proof, f.policies, f.grants, &f.error);
            QVERIFY2(access.has_value(), qPrintable(f.error));
        }

        // Legacy OCS agent alias `co-drive` also accepted cleanly
        batch.targetAgent = QStringLiteral("co-drive");
        const QByteArray legacyWire = batch.canonicalJsonBytes();
        QVERIFY(!legacyWire.isEmpty());
        const auto legacyGrant = mintReviewGrant(legacyWire, f.ctx, {Op::LoadAndOpenProject}, f.grants, f.issuer, 60000, &f.error);
        QVERIFY2(legacyGrant.has_value(), qPrintable(f.error));
        QCOMPARE(legacyGrant->scope.audience, QStringLiteral("open-creator-studio:co-drive"));

        // Path disclosure inside marker note or playlist title MUST fail closed
        batch.playlist.items[0].screeningMarkers->first().note = QStringLiteral("Check file:///home/tony/secret.mp4");
        const QByteArray leakyWire = batch.canonicalJsonBytes();
        QVERIFY(!leakyWire.isEmpty());
        QVERIFY(!mintReviewGrant(leakyWire, f.ctx, {Op::Stage}, f.grants, f.issuer, 60000, &f.error).has_value());

        batch.playlist.items[0].screeningMarkers->first().note = QStringLiteral("Clean beat drop.");
        batch.playlist.title = QStringLiteral("/mnt/bridge/private-sets");
        const QByteArray leakyTitleWire = batch.canonicalJsonBytes();
        QVERIFY(!leakyTitleWire.isEmpty());
        QVERIFY(!mintReviewGrant(leakyTitleWire, f.ctx, {Op::Stage}, f.grants, f.issuer, 60000, &f.error).has_value());
    }
};

QTEST_GUILESS_MAIN(TestPlaylistReviewTrust)
#include "test_playlist_review_trust.moc"
