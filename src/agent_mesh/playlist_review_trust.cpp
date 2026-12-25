// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/playlist_review_trust.hpp"

#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QMap>
#include <QRegularExpression>

#include <algorithm>
#include <cmath>
#include <exception>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {
namespace {

using Crypto::JcsCanonicalizer;
using Crypto::ReceiptSigner;
using Crypto::TrustBundle;

constexpr qint64 maxLifetimeMs = 24LL * 60 * 60 * 1000;
const QString issuerKind = QStringLiteral("omarchy-playlist-review");
const QMap<ReviewOperation, QString> capabilities{
    {ReviewOperation::Stage, "playlist:review:stage"},
    {ReviewOperation::LoadCopy, "playlist:review:load-copy"},
    {ReviewOperation::Decline, "playlist:review:decline"},
    {ReviewOperation::Cancel, "playlist:review:cancel"},
    {ReviewOperation::Undo, "playlist:review:undo"},
    {ReviewOperation::OpenCopy, "playlist:review:open-copy"},
    {ReviewOperation::InspectState, "playlist:review:inspect-state"},
    {ReviewOperation::ImportProject, "playlist:review:import-project"},
    {ReviewOperation::UndoProject, "playlist:review:undo-project"},
    {ReviewOperation::LoadAndOpenProject, "playlist:review:load-and-open-project"},
    {ReviewOperation::UndoBatch, "playlist:review:undo-batch"}
};

bool isAllowedSourcePair(const QString &app, const QString &agent) {
    if (app == QLatin1String("omarchy-rocks")) return agent == QLatin1String("bezz");
    if (app == QLatin1String("squircle")) return agent == QLatin1String("nabu");
    if (app == QLatin1String("open-creator-studio")) {
        return agent == QLatin1String("vela") || agent == QLatin1String("co-drive");
    }
    return false;
}

bool isAllowedTargetPair(const QString &app, const QString &agent) {
    if (app == QLatin1String("squircle")) return agent == QLatin1String("nabu");
    if (app == QLatin1String("open-creator-studio")) {
        return agent == QLatin1String("vela") || agent == QLatin1String("co-drive");
    }
    return false;
}

bool looksLikePathDisclosure(const QString &text) {
    const QString t = text.trimmed();
    if (t.isEmpty()) return false;
    return t.startsWith(QLatin1Char('/'))
        || t.startsWith(QLatin1String("~/"))
        || t.contains(QLatin1String("file://"), Qt::CaseInsensitive)
        || t.contains(QLatin1String("../"))
        || t.contains(QLatin1String("/home/"))
        || t.contains(QLatin1String("/mnt/"));
}

bool opaqueId(const QString &id) {
    static const QRegularExpression re(R"(\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z)");
    return re.match(id).hasMatch();
}

std::nullopt_t deny(QString *error, const QString &reason) {
    if (error) *error = reason;
    return std::nullopt;
}

bool validPublicKey(const QString &encoded) {
    const auto bytes = QByteArray::fromBase64(encoded.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    return bytes.size() == 32 && QString::fromLatin1(bytes.toBase64()) == encoded;
}

bool privateAndClear(const ReviewContext &ctx) {
    if (!ctx.sameHost || !ctx.contextVisible || ctx.hostTier != Core::PrivacyTier::Standard
        || ctx.threadTier != Core::PrivacyTier::Standard || ctx.messageTier != Core::PrivacyTier::Standard)
        return false;
    // The host selects its own shield directory, never a wire or environment override.
    const auto &path = ctx.lockDir;
    struct stat info {};
    if (!QDir::isAbsolutePath(path) || path != path.trimmed() || path.contains(QChar::Null)
        || QFileInfo(path).canonicalFilePath() != path || ::lstat(QFile::encodeName(path).constData(), &info) != 0
        || !S_ISDIR(info.st_mode) || info.st_uid != ::geteuid() || (info.st_mode & 0777) != 0700)
        return false;
    const auto locks = PrivacyShieldLock::inspectLockDir(path, false);
    return !locks.shieldActive && !locks.dirInvalidOrUnreadable && locks.errors.isEmpty();
}

struct Binding {
    QJsonObject scope;
    QString hash;
    QString handoffId;
    QString digest;
    QString audience;
};

std::optional<Binding> bindReview(const QByteArray &wire, const ReviewContext &ctx, QString *error) {
    if (error) error->clear();
    static const QRegularExpression did(R"(\Adid:[a-z0-9]+:[A-Za-z0-9._:-]{1,192}\z)");
    if (!privateAndClear(ctx) || !did.match(ctx.peerDid).hasMatch() || !did.match(ctx.issuerDid).hasMatch()
        || ctx.issuerDid == ctx.peerDid || ctx.issuerKeyB64 == ctx.peerKeyB64
        || !validPublicKey(ctx.peerKeyB64) || !validPublicKey(ctx.issuerKeyB64)
        || !opaqueId(ctx.operatorId) || ctx.itemId.size() > 4096 || ctx.itemId.trimmed().isEmpty()
        || !ctx.itemId.isValidUtf16() || ctx.itemId.contains(QChar::Null)
        || !Crypto::isLowerHex64(ctx.exportSha256) || ctx.contextId.trimmed() != ctx.contextId
        || !PeerAdmissionPolicyStore::isValidContextSlug(ctx.contextId)
        || ctx.playlistRevision <= 0 || ctx.playlistRevision > JcsCanonicalizer::kMaxSafeInteger)
        return deny(error, "review_context_denied");

    // Accept canonical same-host PlaylistHandoffV1 projections (single-item or multi-item
    // batches up to kPlaylistHandoffMaxItems) for trusted desktop studio pairs while
    // strictly refusing local filesystem paths and path-disclosure strings.
    const auto h = Crypto::PlaylistHandoffV1::fromJsonBytes(wire);
    if (!h || h->canonicalJsonBytes() != wire
        || !isAllowedSourcePair(h->sourceApp, h->sourceAgent)
        || !isAllowedTargetPair(h->targetApp, h->targetAgent)
        || h->playlist.items.isEmpty()
        || h->playlist.items.size() > Crypto::kPlaylistHandoffMaxItems
        || !opaqueId(h->playlist.id)
        || looksLikePathDisclosure(h->playlist.title)
        || looksLikePathDisclosure(h->intentBrief)
        || (h->playlist.description && looksLikePathDisclosure(*h->playlist.description)))
        return deny(error, "review_wire_denied");

    // If playlist.id uses the content-addressed `pl_<64-hex>` format, verify exact commitment.
    if (h->playlist.id.startsWith(QLatin1String("pl_"))
        && h->playlist.id.size() == 67
        && Crypto::isLowerHex64(h->playlist.id.mid(3))) {
        bool hashMatched = false;
        if (h->playlist.items.size() == 1) {
            const QString singleHash = QStringLiteral("pl_")
                + Crypto::sha256Hex(JcsCanonicalizer::canonicalizeOrThrow(h->playlist.items.first().toJson()));
            hashMatched = (h->playlist.id == singleHash);
        }
        if (!hashMatched) {
            QJsonArray itemsArr;
            for (const auto &it : h->playlist.items) {
                itemsArr.append(it.toJson());
            }
            const QString batchHash = QStringLiteral("pl_")
                + Crypto::sha256Hex(JcsCanonicalizer::canonicalizeOrThrow(itemsArr));
            hashMatched = (h->playlist.id == batchHash);
        }
        if (!hashMatched) {
            return deny(error, "review_selection_denied");
        }
    }

    for (const auto &item : h->playlist.items) {
        const qint64 durationMs = std::llround(item.durationSec * 1000.0);
        if (item.localPath || item.sidecarPath
            || item.sizeBytes <= 0
            || durationMs < 0
            || (item.mediaType != QLatin1String("video") && item.mediaType != QLatin1String("audio"))
            || looksLikePathDisclosure(item.title)) {
            return deny(error, "review_selection_denied");
        }
        if (item.inMs && (*item.inMs < 0 || *item.inMs > durationMs)) {
            return deny(error, "review_selection_denied");
        }
        if (item.outMs && (*item.outMs <= 0 || *item.outMs > durationMs)) {
            return deny(error, "review_selection_denied");
        }
        if (item.inMs && item.outMs && *item.inMs >= *item.outMs) {
            return deny(error, "review_selection_denied");
        }
        if (item.screeningMarkers) {
            if (item.screeningMarkers->size() > Crypto::kPlaylistHandoffMaxMarkersPerItem) {
                return deny(error, "review_selection_denied");
            }
            for (const auto &mk : *item.screeningMarkers) {
                if (looksLikePathDisclosure(mk.note)
                    || mk.positionMs < 0
                    || (durationMs > 0 && mk.positionMs > durationMs)
                    || (mk.rangeEndMs && (*mk.rangeEndMs <= mk.positionMs || (durationMs > 0 && *mk.rangeEndMs > durationMs)))) {
                    return deny(error, "review_selection_denied");
                }
            }
        }
    }

    const QString targetAudience = h->targetApp + QLatin1Char(':') + h->targetAgent;
    const QString digest = Crypto::sha256Hex(wire);
    const QJsonObject scope{
        {"schema", "omarchy.playlist-review-operation/v1"},
        {"export_sha256", ctx.exportSha256}, {"item_id_sha256", Crypto::sha256Hex(ctx.itemId.toUtf8())},
        {"payload_sha256", digest}, {"handoff_id", h->handoffId}, {"playlist_id", h->playlist.id},
        {"playlist_revision", ctx.playlistRevision}, {"source_app", h->sourceApp},
        {"source_agent", h->sourceAgent}, {"target_app", h->targetApp}, {"target_agent", h->targetAgent},
        {"peer_did", ctx.peerDid}, {"issuer_did", ctx.issuerDid}, {"operator_id", ctx.operatorId},
        {"peer_key_b64", ctx.peerKeyB64}, {"issuer_key_b64", ctx.issuerKeyB64},
        {"peer_pqc_sha256", ctx.peerMlDsa65PubPem.isEmpty() ? QString{} : Crypto::sha256Hex(ctx.peerMlDsa65PubPem)},
        {"context_id", ctx.contextId}, {"same_host", true}, {"privacy_tier", "standard"}
    };
    // A directory change cannot detach the grant from its shield. The path remains local.
    const auto local = QJsonObject{{"scope", scope}, {"shield_directory", ctx.lockDir}};
    return Binding{scope, Crypto::sha256Hex(JcsCanonicalizer::canonicalizeOrThrow(local)), h->handoffId, digest, targetAudience};
}

bool checkGrant(const RuntimeGrant &grant, const Binding &binding, const ReviewContext &ctx,
                ReviewOperation op, const RuntimeGrantStore &grants) {
    const auto cap = capabilities.value(op);
    if (cap.isEmpty() || !grant.grantChainRef.isEmpty() || grant.scope.trustTier != "T1"
        || grant.issuer.kind != issuerKind || grant.issuer.workspace != ctx.contextId || !opaqueId(grant.issuer.keyId)
        || grant.issuer.publicKeyB64 != ctx.issuerKeyB64 || !grant.expiresAtMs || grant.issuedAtMs <= 0
        || *grant.expiresAtMs <= grant.issuedAtMs || *grant.expiresAtMs - grant.issuedAtMs > maxLifetimeMs)
        return false;
    QStringList seen;
    for (const auto &candidate : grant.scope.capabilities) {
        if (std::find(capabilities.cbegin(), capabilities.cend(), candidate) == capabilities.cend()
            || seen.contains(candidate)) return false;
        seen.append(candidate);
    }
    RuntimeGrantVerifyOptions options;
    options.requiredAudience = binding.audience;
    options.requiredMissionId = binding.handoffId;
    options.requiredSubjectId = ctx.peerDid;
    options.requiredTxnContextHash = binding.hash;
    options.requiredCapabilities = {cap};
    options.trustedPublicKeysB64 = {ctx.issuerKeyB64};
    return grants.verifyLocalGrant(grant, options).ok;
}

std::optional<RuntimeGrant> storedGrant(const QString &id, const Binding &binding,
                                       const ReviewContext &ctx, ReviewOperation op, RuntimeGrantStore &grants) {
    const auto row = grants.getGrant(id);
    if (!row || row->grantId != id || row->grantKind != "local_root" || row->issuerDid != ctx.issuerDid
        || row->revoked || row->revokedAtMs || !row->grantChainRef.isEmpty()) return std::nullopt;
    const auto grant = RuntimeGrant::fromJson(row->grantJson);
    if (!grant || grant->grantId != id || grant->toJson() != row->grantJson || grant->issuedAtMs != row->issuedAtMs
        || grant->expiresAtMs != row->expiresAtMs || grant->scope.capabilities != row->scopes
        || grant->scope.txnContextHash != row->txnContextHash || grant->scope.trustTier != row->trustTier
        || grant->scope.missionId != row->missionId || grant->scope.audience != row->audience
        || grant->subject.id != row->subjectId || !checkGrant(*grant, binding, ctx, op, grants))
        return std::nullopt;
    return grant;
}

// ReceiptSigner signs its body. Include all decision-relevant envelope metadata
// in that body, then reconstruct and compare both sections on verification.
QJsonObject operationPayload(const RuntimeGrant &grant, ReviewOperation op,
                             const QString &id, qint64 issuedAtMs, const QString &keyRef) {
    return {{"operation", capabilities.value(op)}, {"receipt_id", id}, {"issued_at_ms", issuedAtMs},
            {"signer_key_ref", keyRef}, {"grant_id", grant.grantId}, {"expires_at_ms", *grant.expiresAtMs},
            {"grant_sha256", Crypto::sha256Hex(JcsCanonicalizer::canonicalizeOrThrow(grant.toJson()))}};
}

} // namespace

std::optional<RuntimeGrant> mintReviewGrant(
    const QByteArray &wire, const ReviewContext &ctx, const QList<ReviewOperation> &operations,
    RuntimeGrantStore &grants, const ReceiptSigner &issuer, qint64 ttlMs, QString *error) try {
    const auto binding = bindReview(wire, ctx, error);
    if (!binding) return std::nullopt;
    if (!issuer.isValid() || issuer.signerDid() != ctx.issuerDid || issuer.ed25519PubkeyB64() != ctx.issuerKeyB64
        || !opaqueId(issuer.signerKeyRef()) || ttlMs <= 0 || ttlMs > maxLifetimeMs || operations.isEmpty())
        return deny(error, "review_issuer_or_scope_invalid");

    MintRuntimeGrantRequest req;
    req.issuerKind = issuerKind;
    req.workspace = ctx.contextId;
    req.subjectId = ctx.peerDid;
    req.missionId = binding->handoffId;
    req.audience = binding->audience;
    req.txnContextHash = binding->hash;
    req.expiresInMs = ttlMs;
    for (const auto op : operations) {
        const auto cap = capabilities.value(op);
        if (cap.isEmpty() || req.capabilities.contains(cap)) return deny(error, "review_operation_invalid");
        req.capabilities.append(cap);
    }
    const auto grant = grants.mintLocalGrant(req, issuer);
    if (!grant || !storedGrant(grant->grantId, *binding, ctx, operations.first(), grants))
        return deny(error, "review_grant_not_stored");
    return grant;
} catch (const std::exception &) {
    return deny(error, "review_mint_failed");
}

std::optional<TrustBundle> signReviewOperation(
    const QByteArray &wire, const ReviewContext &ctx, const RuntimeGrant &grant,
    ReviewOperation op, const ReceiptSigner &peer, QString *error) try {
    const auto binding = bindReview(wire, ctx, error);
    if (!binding) return std::nullopt;
    // The peer can validate the public grant offline. Only the host can check live revocation.
    if (!peer.isValid() || peer.signerDid() != ctx.peerDid || peer.ed25519PubkeyB64() != ctx.peerKeyB64
        || !opaqueId(peer.signerKeyRef()) || peer.hasPqcCosigner() != !ctx.peerMlDsa65PubPem.isEmpty()
        || (peer.hasPqcCosigner() && peer.mlDsa65PubFingerprint() != Crypto::sha256Hex(ctx.peerMlDsa65PubPem))
        || !checkGrant(grant, *binding, ctx, op, RuntimeGrantStore(nullptr)))
        return deny(error, "review_signer_or_scope_invalid");

    const auto id = "rc-" + QString::fromLatin1(Crypto::randomBytes(16).toHex());
    const auto now = QDateTime::currentMSecsSinceEpoch();
    return peer.sign(binding->scope, operationPayload(grant, op, id, now, peer.signerKeyRef()), now, id);
} catch (const std::exception &) {
    return deny(error, "review_sign_failed");
}

std::optional<ReviewAccess> verifyReviewOperation(
    const QByteArray &wire, const ReviewContext &ctx, const QString &grantId,
    ReviewOperation op, const TrustBundle &receipt,
    PeerAdmissionPolicyStore &policies, RuntimeGrantStore &grants, QString *error) try {
    const auto binding = bindReview(wire, ctx, error);
    if (!binding) return std::nullopt;
    const auto grant = storedGrant(grantId, *binding, ctx, op, grants);
    if (!grant) return deny(error, "review_grant_denied");
    const auto &env = receipt.envelope;
    static const QRegularExpression idPattern(R"(\Arc-[0-9a-f]{32}\z)");
    if (!idPattern.match(env.receiptId).hasMatch() || env.issuedAtMs < grant->issuedAtMs
        || env.issuedAtMs > QDateTime::currentMSecsSinceEpoch() || !opaqueId(env.signerKeyRef)
        || receipt.bodyCommon != binding->scope
        || receipt.bodyPayload != operationPayload(*grant, op, env.receiptId, env.issuedAtMs, env.signerKeyRef)
        || receipt.pqcCosignature.has_value() != !ctx.peerMlDsa65PubPem.isEmpty()
        || (receipt.pqcCosignature &&
            receipt.pqcCosignature->pubkeyFingerprintSha256 != Crypto::sha256Hex(ctx.peerMlDsa65PubPem))
        || !Crypto::verifyTrustBundle(receipt, ctx.peerKeyB64, ctx.peerDid, ctx.peerMlDsa65PubPem))
        return deny(error, "review_receipt_denied");

    InboundAdmissionRequest request;
    request.peerDid = ctx.peerDid;
    request.contextId = ctx.contextId;
    request.contextPrivacyTier = ctx.hostTier;
    request.messageTier = ctx.messageTier;
    request.presentedAssuranceRung = 1;
    request.kind = "playlist_handoff";
    const auto admission = policies.evaluateAndLog(request);
    // Require the stored policy itself to quarantine handoffs, even on hosts
    // that downgrade a more permissive memory mode for this message kind.
    const auto policy = policies.getPolicy(ctx.peerDid, ctx.contextId);
    if (!admission.admitted || admission.oplogReceiptId.isEmpty()
        || admission.effectiveMemoryMode != MemoryAdmissionMode::QuarantineUntrusted
        || !policy || !policy->enabled || policy->memoryAdmissionMode != MemoryAdmissionMode::QuarantineUntrusted)
        return deny(error, "review_admission_denied");
    if (!privateAndClear(ctx) || !storedGrant(grantId, *binding, ctx, op, grants))
        return deny(error, "review_authority_changed");
    return ReviewAccess{ctx.peerDid, ctx.operatorId, grantId, binding->digest, *grant->expiresAtMs, ctx.playlistRevision};
} catch (const std::exception &) {
    return deny(error, "review_verify_failed");
}

} // namespace OmarchyKit::AgentMesh
