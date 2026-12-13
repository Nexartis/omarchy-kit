// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/peer_key_store.hpp"

#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QRegularExpression>
#include <QUuid>

#include <algorithm>
#include <cmath>

namespace OmarchyKit::Crypto {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

std::optional<QByteArray> decodeBase64Strict(const QString &b64) {
    if (b64.isEmpty()) {
        return std::nullopt;
    }
    const auto res = QByteArray::fromBase64Encoding(
        b64.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!res) {
        return std::nullopt;
    }
    return res.decoded;
}

bool verifyEventSignatures(
    const KeyRotationEventV1 &event,
    const QString &edPubB64,
    const QByteArray &mlDsaPubPem,
    bool requirePqc,
    QString *errorOut
) {
    const std::optional<QByteArray> edPubRaw = decodeBase64Strict(edPubB64);
    const std::optional<QByteArray> edSigRaw = decodeBase64Strict(event.signatureEd25519B64);
    if (!edPubRaw.has_value() || edPubRaw->size() != 32 || !edSigRaw.has_value() || edSigRaw->size() != 64) {
        setErr(errorOut, QStringLiteral("malformed Ed25519 key or signature in key event"));
        return false;
    }
    QString jcsErr;
    const std::optional<QByteArray> canonical = JcsCanonicalizer::canonicalize(
        QJsonValue(event.signableObject()),
        &jcsErr
    );
    if (!canonical.has_value()) {
        setErr(errorOut, jcsErr);
        return false;
    }
    if (!verifyEd25519Raw(*edPubRaw, *canonical, *edSigRaw)) {
        setErr(errorOut, QStringLiteral("key event Ed25519 signature verification failed"));
        return false;
    }
    if (!mlDsaPubPem.isEmpty()) {
        if (event.signatureMlDsa65B64.isEmpty()) {
            // Whenever ML-DSA-65 public key is bound, fail closed on missing PQC signature (no downgrade).
            setErr(errorOut, QStringLiteral("key event missing required ML-DSA-65 signature"));
            return false;
        }
        const std::optional<QByteArray> pqcSig = decodeBase64Strict(event.signatureMlDsa65B64);
        if (!pqcSig.has_value() || !verifyMlDsa65Pem(mlDsaPubPem, *canonical, *pqcSig)) {
            setErr(errorOut, QStringLiteral("key event ML-DSA-65 signature verification failed"));
            return false;
        }
    } else if (requirePqc) {
        setErr(errorOut, QStringLiteral("ML-DSA-65 public key required for PQC key event"));
        return false;
    }
    return true;
}

} // namespace

QJsonObject KeyRotationEventV1::signableObject() const {
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("event_type"), eventType},
        {QStringLiteral("peer_did"), peerDid},
        {QStringLiteral("seq"), static_cast<qint64>(seq)},
        {QStringLiteral("prev_event_digest"), prevEventDigest},
        {QStringLiteral("ed25519_pubkey_b64"), ed25519PubkeyB64},
        {QStringLiteral("next_key_commitment_sha256"), nextKeyCommitmentSha256},
    };
    if (!mlDsa65PubPem.isEmpty()) {
        obj.insert(QStringLiteral("mldsa65_pub_pem"), QString::fromUtf8(mlDsa65PubPem));
    }
    return obj;
}

QJsonObject KeyRotationEventV1::toJson() const {
    QJsonObject obj = signableObject();
    obj.insert(QStringLiteral("signature_ed25519_b64"), signatureEd25519B64);
    if (!signatureMlDsa65B64.isEmpty()) {
        obj.insert(QStringLiteral("signature_mldsa65_b64"), signatureMlDsa65B64);
    }
    return obj;
}

QString KeyRotationEventV1::eventDigestSha256() const {
    const std::optional<QByteArray> canonical = JcsCanonicalizer::canonicalize(QJsonValue(toJson()));
    return canonical.has_value() ? sha256Hex(*canonical) : QString();
}

std::optional<KeyRotationEventV1> KeyRotationEventV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String("omarchy.keri-key-event/v1")) {
        setErr(errorOut, QStringLiteral("invalid keri-key-event schema"));
        return std::nullopt;
    }
    const QString eventType = obj.value(QStringLiteral("event_type")).toString().trimmed();
    if (eventType != QLatin1String("inception")
        && eventType != QLatin1String("rotation")
        && eventType != QLatin1String("revocation")) {
        setErr(errorOut, QStringLiteral("invalid keri-key-event event_type"));
        return std::nullopt;
    }
    const QJsonValue seqVal = obj.value(QStringLiteral("seq"));
    const double seqD = seqVal.toDouble(-1.0);
    if (!seqVal.isDouble() || !std::isfinite(seqD) || seqD < 0.0
        || seqD > static_cast<double>(JcsCanonicalizer::kMaxSafeInteger)
        || std::floor(seqD) != seqD) {
        setErr(errorOut, QStringLiteral("invalid keri-key-event seq"));
        return std::nullopt;
    }

    KeyRotationEventV1 ev;
    ev.eventType = eventType;
    ev.peerDid = obj.value(QStringLiteral("peer_did")).toString().trimmed();
    ev.seq = static_cast<quint64>(seqD);
    ev.prevEventDigest = obj.value(QStringLiteral("prev_event_digest")).toString().trimmed();
    ev.ed25519PubkeyB64 = obj.value(QStringLiteral("ed25519_pubkey_b64")).toString().trimmed();
    ev.mlDsa65PubPem = obj.value(QStringLiteral("mldsa65_pub_pem")).toString().toUtf8();
    ev.nextKeyCommitmentSha256 = obj.value(QStringLiteral("next_key_commitment_sha256")).toString().trimmed();
    ev.signatureEd25519B64 = obj.value(QStringLiteral("signature_ed25519_b64")).toString().trimmed();
    ev.signatureMlDsa65B64 = obj.value(QStringLiteral("signature_mldsa65_b64")).toString().trimmed();
    if (ev.peerDid.isEmpty() || ev.signatureEd25519B64.isEmpty()) {
        setErr(errorOut, QStringLiteral("keri-key-event missing peer_did or signature"));
        return std::nullopt;
    }
    return ev;
}

PeerKeyStore::PeerKeyStore(
    ClockFn clockMs,
    qint64 spkRetentionMs,
    int opkLowWaterMark,
    QObject *parent
)
    : QObject(parent),
      clockMs_(std::move(clockMs)),
      spkRetentionMs_(std::max(spkRetentionMs, kMinSpkRetentionMs)),
      opkLowWaterMark_(std::max(1, opkLowWaterMark)) {}

PeerKeyStore::~PeerKeyStore() {
    std::lock_guard<std::mutex> lock(mutex_);
    // Drop shared_ptr slots cleanly without in-place cleanse(); ~KeyPair() cleanses on refcount 0.
    localSpks_.clear();
    localOpks_.clear();
}

qint64 PeerKeyStore::nowMs() const {
    return clockMs_ ? clockMs_() : QDateTime::currentMSecsSinceEpoch();
}

QString PeerKeyStore::computePreRotationCommitment(
    const QString &nextEd25519PubkeyB64,
    const QByteArray &nextMlDsa65PubPem
) {
    QJsonObject obj{
        {QStringLiteral("ed25519_pubkey_b64"), nextEd25519PubkeyB64.trimmed()},
        {QStringLiteral("mldsa65_pubkey_fp_sha256"),
         nextMlDsa65PubPem.isEmpty() ? QString() : mlDsa65FingerprintSha256(nextMlDsa65PubPem)},
    };
    const QByteArray canonical = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(obj));
    return sha256Hex(canonical);
}

bool PeerKeyStore::isValidSpkKid(const QString &kid) {
    static const QRegularExpression kRe(QStringLiteral(R"(\Aspk-[0-9]+\z)"));
    return kRe.match(kid).hasMatch();
}

bool PeerKeyStore::isValidOpkKid(const QString &kid) {
    static const QRegularExpression kRe(QStringLiteral(R"(\Aopk-[a-z0-9_-]+-[0-9a-f-]{8,64}\z)"));
    return kRe.match(kid).hasMatch();
}

bool PeerKeyStore::applyKeyEvent(
    const KeyRotationEventV1 &event,
    bool requirePqcSignature,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    const QString peerDid = event.peerDid.trimmed();
    if (peerDid.isEmpty()) {
        setErr(errorOut, QStringLiteral("peer_did must not be empty"));
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const auto existingIt = peers_.find(peerDid);

    if (event.eventType == QLatin1String("inception")) {
        if (existingIt != peers_.end()) {
            setErr(errorOut, QStringLiteral("peer already has inception record"));
            return false;
        }
        if (event.seq != 0 || !event.prevEventDigest.isEmpty()) {
            setErr(errorOut, QStringLiteral("inception event must have seq=0 and empty prev_event_digest"));
            return false;
        }
        if (!isLowerHex64(event.nextKeyCommitmentSha256)) {
            setErr(errorOut, QStringLiteral("inception requires 64-hex next_key_commitment_sha256"));
            return false;
        }
        if (!verifyEventSignatures(event, event.ed25519PubkeyB64, event.mlDsa65PubPem, requirePqcSignature, errorOut)) {
            return false;
        }
        PeerIdentityRecord rec;
        rec.peerDid = peerDid;
        rec.status = PeerIdentityStatus::Active;
        rec.seq = 0;
        rec.latestEventDigest = event.eventDigestSha256();
        rec.currentEd25519PubkeyB64 = event.ed25519PubkeyB64.trimmed();
        rec.currentMlDsa65PubPem = event.mlDsa65PubPem;
        rec.nextKeyCommitmentSha256 = event.nextKeyCommitmentSha256;
        peers_.insert(peerDid, std::move(rec));
        return true;
    }

    if (existingIt == peers_.end()) {
        setErr(errorOut, QStringLiteral("unknown peer_did for rotation/revocation"));
        return false;
    }

    PeerIdentityRecord &rec = existingIt.value();
    if (rec.status == PeerIdentityStatus::Revoked) {
        // Fail closed permanently once revoked.
        setErr(errorOut, QStringLiteral("peer identity is revoked; further key events rejected"));
        return false;
    }
    if (event.seq != rec.seq + 1) {
        setErr(errorOut, QStringLiteral("key event sequence mismatch"));
        return false;
    }
    if (!constantTimeEquals(event.prevEventDigest.toUtf8(), rec.latestEventDigest.toUtf8())) {
        setErr(errorOut, QStringLiteral("prev_event_digest mismatch"));
        return false;
    }

    if (event.eventType == QLatin1String("rotation")) {
        if (!isLowerHex64(event.nextKeyCommitmentSha256)) {
            setErr(errorOut, QStringLiteral("rotation requires 64-hex next_key_commitment_sha256"));
            return false;
        }
        const QString presentedCommitment = computePreRotationCommitment(
            event.ed25519PubkeyB64,
            event.mlDsa65PubPem
        );
        if (!constantTimeEquals(presentedCommitment.toUtf8(), rec.nextKeyCommitmentSha256.toUtf8())) {
            setErr(errorOut, QStringLiteral("pre-rotation commitment mismatch"));
            return false;
        }
        if (!verifyEventSignatures(event, event.ed25519PubkeyB64, event.mlDsa65PubPem, requirePqcSignature, errorOut)) {
            return false;
        }
        rec.seq = event.seq;
        rec.latestEventDigest = event.eventDigestSha256();
        rec.currentEd25519PubkeyB64 = event.ed25519PubkeyB64.trimmed();
        rec.currentMlDsa65PubPem = event.mlDsa65PubPem;
        rec.nextKeyCommitmentSha256 = event.nextKeyCommitmentSha256;
        return true;
    }

    if (event.eventType == QLatin1String("revocation")) {
        // Allow revocation signed either by the current key or by the pre-rotated recovery key.
        const bool matchesCurrent = constantTimeEquals(
            event.ed25519PubkeyB64.trimmed().toUtf8(),
            rec.currentEd25519PubkeyB64.toUtf8()
        );
        const QString commitment = computePreRotationCommitment(event.ed25519PubkeyB64, event.mlDsa65PubPem);
        const bool matchesPreRotated = constantTimeEquals(
            commitment.toUtf8(),
            rec.nextKeyCommitmentSha256.toUtf8()
        );
        if (!matchesCurrent && !matchesPreRotated) {
            setErr(errorOut, QStringLiteral("revocation key matches neither current key nor pre-rotation commitment"));
            return false;
        }
        const QByteArray pqcPubForVerify = matchesCurrent ? rec.currentMlDsa65PubPem : event.mlDsa65PubPem;
        if (!verifyEventSignatures(event, event.ed25519PubkeyB64, pqcPubForVerify, requirePqcSignature, errorOut)) {
            return false;
        }
        rec.status = PeerIdentityStatus::Revoked;
        rec.seq = event.seq;
        rec.latestEventDigest = event.eventDigestSha256();
        rec.activeSpkKid.clear();
        rec.activeSpkXWingPub1216.clear();
        rec.remoteOpks.clear();
        return true;
    }

    setErr(errorOut, QStringLiteral("unsupported key event type"));
    return false;
}

std::optional<PeerIdentityRecord> PeerKeyStore::peerRecord(const QString &peerDid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peers_.constFind(peerDid.trimmed());
    if (it == peers_.cend()) {
        return std::nullopt;
    }
    return it.value();
}

bool PeerKeyStore::isPeerRevoked(const QString &peerDid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peers_.constFind(peerDid.trimmed());
    return it != peers_.cend() && it->status == PeerIdentityStatus::Revoked;
}

bool PeerKeyStore::setPeerPrekeys(const PrekeyBundleV1 &bundle, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peers_.find(bundle.peerDid.trimmed());
    if (it == peers_.end()) {
        setErr(errorOut, QStringLiteral("unknown peer_did"));
        return false;
    }
    if (it->status == PeerIdentityStatus::Revoked) {
        setErr(errorOut, QStringLiteral("cannot update prekeys for revoked peer"));
        return false;
    }
    if (!isValidSpkKid(bundle.spkKid) || bundle.spkXWingPub1216.size() != XWingKem::kPublicKeyBytes) {
        setErr(errorOut, QStringLiteral("invalid SPK kid or X-Wing public key length"));
        return false;
    }
    for (const PrekeyBundleV1::OpkEntry &opk : bundle.opks) {
        if (!isValidOpkKid(opk.kid) || opk.xwingPub1216.size() != XWingKem::kPublicKeyBytes) {
            setErr(errorOut, QStringLiteral("invalid OPK kid or X-Wing public key length: %1").arg(opk.kid));
            return false;
        }
    }

    it->activeSpkKid = bundle.spkKid;
    it->activeSpkXWingPub1216 = bundle.spkXWingPub1216;
    it->activeSpkExpiresAtMs = bundle.spkExpiresAtMs;
    it->remoteOpks = bundle.opks;
    return true;
}

PrekeySelectionResult PeerKeyStore::selectPrekeyForSend(
    const QString &peerDid,
    const QString &preferredContext
) {
    PrekeySelectionResult res;
    bool shouldEmitReplenish = false;
    int emitRemaining = 0;
    const QString cleanDid = peerDid.trimmed();

    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = peers_.find(cleanDid);
        if (it == peers_.end()) {
            res.errorCode = QStringLiteral("peer_unknown");
            res.error = QStringLiteral("unknown peer_did");
            return res;
        }
        if (it->status == PeerIdentityStatus::Revoked) {
            res.errorCode = QStringLiteral("peer_revoked");
            res.error = QStringLiteral("peer identity is revoked");
            return res;
        }

        if (!it->remoteOpks.isEmpty()) {
            qsizetype chosenIdx = 0;
            if (!preferredContext.trimmed().isEmpty()) {
                const QString ctxPrefix = QStringLiteral("opk-%1-").arg(preferredContext.trimmed().toLower());
                for (qsizetype i = 0; i < it->remoteOpks.size(); ++i) {
                    if (it->remoteOpks.at(i).kid.startsWith(ctxPrefix)) {
                        chosenIdx = i;
                        break;
                    }
                }
            }
            const PrekeyBundleV1::OpkEntry entry = it->remoteOpks.takeAt(chosenIdx);
            res.ok = true;
            res.kid = entry.kid;
            res.xwingPub1216 = entry.xwingPub1216;
            res.usedOpk = true;
            res.usedSpkFallback = false;
            res.remainingOpks = static_cast<int>(it->remoteOpks.size());
            res.needsReplenish = (res.remainingOpks <= opkLowWaterMark_);
            shouldEmitReplenish = res.needsReplenish;
            emitRemaining = res.remainingOpks;
        } else {
            if (it->activeSpkKid.isEmpty() || it->activeSpkXWingPub1216.size() != XWingKem::kPublicKeyBytes) {
                res.errorCode = QStringLiteral("no_peer_prekeys");
                res.error = QStringLiteral("peer has no OPKs and no active SPK");
                return res;
            }
            const qint64 now = nowMs();
            if (it->activeSpkExpiresAtMs > 0 && now > it->activeSpkExpiresAtMs) {
                res.errorCode = QStringLiteral("peer_spk_expired");
                res.error = QStringLiteral("peer active SPK is expired");
                return res;
            }
            res.ok = true;
            res.kid = it->activeSpkKid;
            res.xwingPub1216 = it->activeSpkXWingPub1216;
            res.usedOpk = false;
            res.usedSpkFallback = true;
            res.needsReplenish = true;
            res.remainingOpks = 0;
            shouldEmitReplenish = true;
            emitRemaining = 0;
        }
    }

    if (shouldEmitReplenish) {
        emit remoteOpkReplenishNeeded(cleanDid, emitRemaining);
    }
    return res;
}

QString PeerKeyStore::rotateLocalSpk(qint64 expiresInMs, QByteArray *pub1216Out) {
    if (expiresInMs <= 0) {
        return {};
    }
    XWingKem::KeyPair rawKp = XWingKem::generate();
    if (!rawKp.isValid()) {
        return {};
    }
    auto kpPtr = std::make_shared<XWingKem::KeyPair>(std::move(rawKp));
    const QByteArray pub1216 = kpPtr->publicKey1216();
    if (pub1216Out) {
        *pub1216Out = pub1216;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = nowMs();
    for (LocalSpkSlot &slot : localSpks_) {
        if (slot.active) {
            slot.active = false;
            slot.retiredAtMs = now;
        }
    }

    const QString kid = QStringLiteral("spk-%1").arg(nextSpkSeq_++);
    LocalSpkSlot newSlot;
    newSlot.kid = kid;
    newSlot.keyPair = std::move(kpPtr);
    newSlot.createdAtMs = now;
    newSlot.expiresAtMs = now + expiresInMs;
    newSlot.active = true;
    localSpks_.append(std::move(newSlot));

    // Prune only SPKs whose >= 7d retention window after retirement has elapsed.
    // Remove shared_ptr without in-place cleanse() so concurrent readers finish safely before ~KeyPair().
    for (qsizetype i = localSpks_.size() - 1; i >= 0; --i) {
        const LocalSpkSlot &slot = localSpks_.at(i);
        if (!slot.active && (now - slot.retiredAtMs) >= spkRetentionMs_) {
            retiredOrConsumedKids_.insert(slot.kid, now);
            localSpks_.removeAt(i);
        }
    }
    return kid;
}

void PeerKeyStore::pruneRetiredLocalSpks() {
    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = nowMs();
    for (qsizetype i = localSpks_.size() - 1; i >= 0; --i) {
        const LocalSpkSlot &slot = localSpks_.at(i);
        if (!slot.active && (now - slot.retiredAtMs) >= spkRetentionMs_) {
            retiredOrConsumedKids_.insert(slot.kid, now);
            localSpks_.removeAt(i);
        }
    }
}

QVector<PrekeyBundleV1::OpkEntry> PeerKeyStore::generateLocalOpks(const QString &contextSlug, int count) {
    QVector<PrekeyBundleV1::OpkEntry> generated;
    const QString cleanCtx = contextSlug.trimmed().toLower();
    static const QRegularExpression kCtxRe(QStringLiteral(R"(\A[a-z0-9_-]{1,32}\z)"));
    if (!kCtxRe.match(cleanCtx).hasMatch() || count <= 0 || count > 256) {
        return generated;
    }

    QVector<LocalOpkSlot> newSlots;
    newSlots.reserve(count);
    generated.reserve(count);
    const qint64 now = nowMs();

    for (int i = 0; i < count; ++i) {
        XWingKem::KeyPair kp = XWingKem::generate();
        if (!kp.isValid()) {
            continue;
        }
        const QString uuidStr = QUuid::createUuid().toString(QUuid::WithoutBraces).toLower();
        const QString kid = QStringLiteral("opk-%1-%2").arg(cleanCtx, uuidStr);
        auto kpPtr = std::make_shared<XWingKem::KeyPair>(std::move(kp));

        PrekeyBundleV1::OpkEntry pubEntry;
        pubEntry.kid = kid;
        pubEntry.xwingPub1216 = kpPtr->publicKey1216();
        generated.append(std::move(pubEntry));

        LocalOpkSlot slot;
        slot.kid = kid;
        slot.contextSlug = cleanCtx;
        slot.keyPair = std::move(kpPtr);
        slot.createdAtMs = now;
        newSlots.append(std::move(slot));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (LocalOpkSlot &slot : newSlots) {
        localOpks_.insert(slot.kid, std::move(slot));
    }
    return generated;
}

int PeerKeyStore::localOpkCount(const QString &contextSlug) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (contextSlug.trimmed().isEmpty()) {
        return static_cast<int>(localOpks_.size());
    }
    const QString cleanCtx = contextSlug.trimmed().toLower();
    int n = 0;
    for (auto it = localOpks_.cbegin(); it != localOpks_.cend(); ++it) {
        if (it->contextSlug == cleanCtx) {
            ++n;
        }
    }
    return n;
}

int PeerKeyStore::localRetainedSpkCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<int>(localSpks_.size());
}

std::optional<QByteArray> PeerKeyStore::localPublicKeyForKid(const QString &kid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto opkIt = localOpks_.constFind(kid);
    if (opkIt != localOpks_.cend() && opkIt->keyPair) {
        return opkIt->keyPair->publicKey1216();
    }
    for (const LocalSpkSlot &slot : localSpks_) {
        if (slot.kid == kid && slot.keyPair) {
            return slot.keyPair->publicKey1216();
        }
    }
    return std::nullopt;
}

void PeerKeyStore::pruneReplayAndExpiredCachesLocked(qint64 now) {
    for (auto it = seenWireDigests_.begin(); it != seenWireDigests_.end();) {
        if (it->expiresAtMs > 0 && now > it->expiresAtMs) {
            it = seenWireDigests_.erase(it);
        } else {
            ++it;
        }
    }
}

OpenEnvelopeResult PeerKeyStore::openAndVerifyEnvelope(
    const RelayEnvelopeV1 &envelope,
    const QString &expectedLocalRecipientDid,
    bool requirePqcSenderSig
) {
    OpenEnvelopeResult result;
    const qint64 now = nowMs();

    QString envErr;
    const auto validEnvOpt = RelayEnvelopeV1::fromJson(envelope.toJson(), &envErr);
    if (!validEnvOpt.has_value()) {
        result.status = OpenEnvelopeStatus::InvalidEnvelope;
        result.unseal.errorCode = QStringLiteral("invalid_relay_envelope");
        result.unseal.error = envErr;
        return result;
    }
    const RelayEnvelopeV1 &validEnv = *validEnvOpt;

    std::shared_ptr<XWingKem::KeyPair> localKeyPtr;
    bool isOpk = false;
    QString opkContext;
    qint64 spkExpiryBoundaryMs = 0;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        pruneReplayAndExpiredCachesLocked(now);

        // 1. Check wire_digest replay BEFORE key lookup so replayed messages whose OPKs
        // were already atomically purged are still accurately classified as ReplayDetected.
        if (seenWireDigests_.contains(validEnv.wireDigest)) {
            result.status = OpenEnvelopeStatus::ReplayDetected;
            result.unseal.wireDigest = validEnv.wireDigest;
            result.unseal.recipientKid = validEnv.recipientKid;
            result.unseal.errorCode = QStringLiteral("wire_digest_replay");
            result.unseal.error = QStringLiteral("duplicate wire_digest detected (replay rejected)");
            return result;
        }

        // 2. Locate local X-Wing keypair WITHOUT removing OPK yet!
        const auto opkIt = localOpks_.constFind(validEnv.recipientKid);
        if (opkIt != localOpks_.cend()) {
            localKeyPtr = opkIt->keyPair;
            isOpk = true;
            opkContext = opkIt->contextSlug;
        } else {
            for (const LocalSpkSlot &slot : localSpks_) {
                if (slot.kid == validEnv.recipientKid) {
                    if (!slot.active && (now - slot.retiredAtMs) >= spkRetentionMs_) {
                        result.status = OpenEnvelopeStatus::KeyExpired;
                        result.unseal.errorCode = QStringLiteral("prekey_expired");
                        result.unseal.error = QStringLiteral("retired SPK retention window elapsed");
                        return result;
                    }
                    if (slot.expiresAtMs <= 0 || now > slot.expiresAtMs) {
                        result.status = OpenEnvelopeStatus::KeyExpired;
                        result.unseal.errorCode = QStringLiteral("prekey_expired");
                        result.unseal.error = slot.active
                            ? QStringLiteral("active SPK expired")
                            : QStringLiteral("retired SPK expired");
                        return result;
                    }
                    localKeyPtr = slot.keyPair;
                    spkExpiryBoundaryMs = slot.expiresAtMs + spkRetentionMs_;
                    break;
                }
            }
        }

        if (!localKeyPtr) {
            if (retiredOrConsumedKids_.contains(validEnv.recipientKid)) {
                result.status = OpenEnvelopeStatus::KeyExpired;
                result.unseal.errorCode = QStringLiteral("prekey_expired_or_consumed");
                result.unseal.error = QStringLiteral("recipient_kid already consumed or expired");
            } else {
                result.status = OpenEnvelopeStatus::UnknownKeyId;
                result.unseal.errorCode = QStringLiteral("unknown_recipient_kid");
                result.unseal.error = QStringLiteral("unknown recipient_kid");
            }
            return result;
        }
    }

    // 3. Perform X-Wing decapsulation + AES-256-GCM AEAD decryption to recover inner signer_did.
    const SealedBoxV1 &box = validEnv.sealedBox;
    const auto kemCt = decodeBase64Strict(box.kemCtB64);
    const auto nonce = decodeBase64Strict(box.nonceB64);
    const auto ct = decodeBase64Strict(box.ciphertextB64);
    const auto tag = decodeBase64Strict(box.tagB64);
    if (!kemCt.has_value() || kemCt->size() != XWingKem::kCiphertextBytes
        || !nonce.has_value() || nonce->size() != 12
        || !ct.has_value()
        || !tag.has_value() || tag->size() != 16) {
        result.status = OpenEnvelopeStatus::CryptoFailed;
        result.unseal.errorCode = QStringLiteral("malformed_sealed_box_fields");
        result.unseal.error = QStringLiteral("malformed base64 ciphertext/nonce/tag");
        return result;
    }

    XWingKem::DecapResult decap = XWingKem::decapsulate(*localKeyPtr, *kemCt);
    if (!decap.ok) {
        result.status = OpenEnvelopeStatus::CryptoFailed;
        result.unseal.errorCode = QStringLiteral("xwing_decapsulate_failed");
        result.unseal.error = decap.error;
        return result;
    }

    const QByteArray aadBytes = box.canonicalAadBytes();
    const QByteArray salt = sha256(aadBytes);
    QByteArray dek = hkdfSha256(decap.sharedSecret32, salt, QByteArrayLiteral("omarchy.sealed-box/v1"), 32);
    SecretByteArrayGuard dekGuard(dek);

    QString aeadErr;
    std::optional<QByteArray> ptOpt = decryptAes256GcmParts(dek, *nonce, *ct, *tag, aadBytes, &aeadErr);
    if (!ptOpt.has_value()) {
        result.status = OpenEnvelopeStatus::CryptoFailed;
        result.unseal.errorCode = QStringLiteral("aead_auth_failed");
        result.unseal.error = aeadErr;
        return result;
    }
    QByteArray pt = std::move(*ptOpt);
    SecretByteArrayGuard ptGuard(pt);

    QString jsonErr;
    const std::optional<QJsonDocument> innerDoc = JcsCanonicalizer::parseStrictJson(pt, &jsonErr);
    if (!innerDoc.has_value() || !innerDoc->isObject()) {
        result.status = OpenEnvelopeStatus::InvalidEnvelope;
        result.unseal.errorCode = QStringLiteral("invalid_signed_payload_json");
        result.unseal.error = jsonErr;
        return result;
    }

    const auto spOpt = SignedPayloadV1::fromJson(innerDoc->object(), &jsonErr);
    if (!spOpt.has_value()) {
        result.status = OpenEnvelopeStatus::InvalidEnvelope;
        result.unseal.errorCode = QStringLiteral("invalid_signed_payload_schema");
        result.unseal.error = jsonErr;
        return result;
    }
    const SignedPayloadV1 &sp = *spOpt;

    if (sp.payload.senderDid != sp.signerDid) {
        result.status = OpenEnvelopeStatus::SignatureFailed;
        result.unseal.errorCode = QStringLiteral("inner_sender_did_mismatch");
        result.unseal.error = QStringLiteral("payload.sender_did does not match signer_did");
        return result;
    }
    if (!expectedLocalRecipientDid.trimmed().isEmpty()
        && sp.payload.recipientDid != expectedLocalRecipientDid.trimmed()) {
        result.status = OpenEnvelopeStatus::InvalidEnvelope;
        result.unseal.errorCode = QStringLiteral("recipient_did_mismatch");
        result.unseal.error = QStringLiteral("payload.recipient_did does not match expected recipient");
        return result;
    }

    // 4. Lookup pinned sender keys from PeerKeyStore (fail closed if unknown or Revoked!).
    std::optional<PeerIdentityRecord> senderRec = peerRecord(sp.signerDid);
    if (!senderRec.has_value()) {
        result.status = OpenEnvelopeStatus::PeerUnknown;
        result.unseal.errorCode = QStringLiteral("peer_unknown");
        result.unseal.error = QStringLiteral("sender DID not registered in PeerKeyStore");
        return result;
    }
    if (senderRec->status == PeerIdentityStatus::Revoked) {
        result.status = OpenEnvelopeStatus::PeerRevoked;
        result.unseal.errorCode = QStringLiteral("peer_revoked");
        result.unseal.error = QStringLiteral("sender DID has been revoked");
        return result;
    }

    // 5. Verify sender signature strictly against pinned key bytes BEFORE checking expiry/consuming OPK!
    if (!constantTimeEquals(sp.signerEd25519PubkeyB64.toUtf8(), senderRec->currentEd25519PubkeyB64.toUtf8())) {
        result.status = OpenEnvelopeStatus::SignatureFailed;
        result.unseal.errorCode = QStringLiteral("signer_pubkey_untrusted");
        result.unseal.error = QStringLiteral("signed payload Ed25519 key does not match pinned sender key");
        return result;
    }
    const auto pinnedEdRaw = decodeBase64Strict(senderRec->currentEd25519PubkeyB64);
    const auto edSigRaw = decodeBase64Strict(sp.ed25519SigB64);
    if (!pinnedEdRaw.has_value() || pinnedEdRaw->size() != 32 || !edSigRaw.has_value() || edSigRaw->size() != 64) {
        result.status = OpenEnvelopeStatus::SignatureFailed;
        result.unseal.errorCode = QStringLiteral("ed25519_signature_malformed");
        result.unseal.error = QStringLiteral("malformed Ed25519 key or signature");
        return result;
    }

    const std::optional<QByteArray> canonicalPayload = JcsCanonicalizer::canonicalize(
        QJsonValue(sp.payload.toJson()),
        &jsonErr
    );
    if (!canonicalPayload.has_value()) {
        result.status = OpenEnvelopeStatus::InvalidEnvelope;
        result.unseal.errorCode = QStringLiteral("payload_canonicalization_failed");
        result.unseal.error = jsonErr;
        return result;
    }
    if (!constantTimeEquals(sha256Hex(*canonicalPayload).toUtf8(), sp.payloadSha256.toUtf8())) {
        result.status = OpenEnvelopeStatus::SignatureFailed;
        result.unseal.errorCode = QStringLiteral("payload_hash_mismatch");
        result.unseal.error = QStringLiteral("payload_sha256 mismatch");
        return result;
    }
    if (!verifyEd25519Raw(*pinnedEdRaw, *canonicalPayload, *edSigRaw)) {
        result.status = OpenEnvelopeStatus::SignatureFailed;
        result.unseal.errorCode = QStringLiteral("ed25519_signature_mismatch");
        result.unseal.error = QStringLiteral("Ed25519 signature verification failed");
        return result;
    }

    const bool hasPqcSig = !sp.mldsa65SigB64.isEmpty();
    bool pqcVerified = false;
    if (requirePqcSenderSig || !senderRec->currentMlDsa65PubPem.isEmpty()) {
        if (senderRec->currentMlDsa65PubPem.isEmpty()) {
            result.status = OpenEnvelopeStatus::SignatureFailed;
            result.unseal.errorCode = QStringLiteral("pqc_pubkey_missing");
            result.unseal.error = QStringLiteral("required ML-DSA-65 sender pubkey missing");
            return result;
        }
        if (!hasPqcSig) {
            result.status = OpenEnvelopeStatus::SignatureFailed;
            result.unseal.errorCode = QStringLiteral("pqc_signature_missing");
            result.unseal.error = QStringLiteral("required ML-DSA-65 co-signature missing");
            return result;
        }
        const QString expectedPqcFp = sha256Hex(senderRec->currentMlDsa65PubPem);
        if (!sp.mldsa65PubkeyFpSha256.isEmpty()
            && !constantTimeEquals(sp.mldsa65PubkeyFpSha256.toUtf8(), expectedPqcFp.toUtf8())) {
            result.status = OpenEnvelopeStatus::SignatureFailed;
            result.unseal.errorCode = QStringLiteral("pqc_fingerprint_mismatch");
            result.unseal.error = QStringLiteral("ML-DSA-65 fingerprint mismatch");
            return result;
        }
        const auto pqcSigRaw = decodeBase64Strict(sp.mldsa65SigB64);
        if (!pqcSigRaw.has_value()
            || !verifyMlDsa65Pem(senderRec->currentMlDsa65PubPem, *canonicalPayload, *pqcSigRaw)) {
            result.status = OpenEnvelopeStatus::SignatureFailed;
            result.unseal.errorCode = QStringLiteral("pqc_signature_mismatch");
            result.unseal.error = QStringLiteral("ML-DSA-65 signature verification failed");
            return result;
        }
        pqcVerified = true;
    }

    // 6. Enforce mandatory bounded expires_at_ms (> 0) and message expiry AFTER authentication.
    if (sp.payload.expiresAtMs <= 0) {
        result.status = OpenEnvelopeStatus::InvalidEnvelope;
        result.unseal.wireDigest = validEnv.wireDigest;
        result.unseal.recipientKid = validEnv.recipientKid;
        result.unseal.senderDid = sp.signerDid;
        result.unseal.errorCode = QStringLiteral("missing_expires_at_ms");
        result.unseal.error = QStringLiteral("authenticated payload must specify positive expires_at_ms");
        return result;
    }
    if (now > sp.payload.expiresAtMs) {
        result.status = OpenEnvelopeStatus::MessageExpired;
        result.unseal.wireDigest = validEnv.wireDigest;
        result.unseal.recipientKid = validEnv.recipientKid;
        result.unseal.senderDid = sp.signerDid;
        result.unseal.errorCode = QStringLiteral("message_expired");
        result.unseal.error = QStringLiteral("authenticated payload has expired");
        return result;
    }

    // 7. Atomic post-verify OPK purge + wire_digest replay commit under mutex.
    bool shouldEmitLocalReplenish = false;
    int remainingInCtx = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (seenWireDigests_.contains(validEnv.wireDigest)) {
            result.status = OpenEnvelopeStatus::ReplayDetected;
            result.unseal.wireDigest = validEnv.wireDigest;
            result.unseal.recipientKid = validEnv.recipientKid;
            result.unseal.errorCode = QStringLiteral("wire_digest_replay");
            result.unseal.error = QStringLiteral("duplicate wire_digest detected");
            return result;
        }

        if (isOpk) {
            auto opkIt = localOpks_.find(validEnv.recipientKid);
            if (opkIt == localOpks_.end()) {
                result.status = OpenEnvelopeStatus::KeyExpired;
                result.unseal.errorCode = QStringLiteral("prekey_already_consumed");
                result.unseal.error = QStringLiteral("OPK was concurrently consumed");
                return result;
            }
            // Erase slot without in-place cleanse(); localKeyPtr / ~KeyPair() cleanses when refcount == 0.
            localOpks_.erase(opkIt);
            retiredOrConsumedKids_.insert(validEnv.recipientKid, now);
            result.opkConsumed = true;

            for (auto it = localOpks_.cbegin(); it != localOpks_.cend(); ++it) {
                if (it->contextSlug == opkContext) {
                    ++remainingInCtx;
                }
            }
            result.remainingLocalOpks = remainingInCtx;
            result.needsOpkReplenish = (remainingInCtx <= opkLowWaterMark_);
            shouldEmitLocalReplenish = result.needsOpkReplenish;
        }

        const qint64 replayExpiresAt = isOpk
            ? std::max(sp.payload.expiresAtMs, now + kDefaultReplayWindowMs)
            : std::max({sp.payload.expiresAtMs, spkExpiryBoundaryMs, now + kDefaultReplayWindowMs});
        seenWireDigests_.insert(validEnv.wireDigest, SeenDigestEntry{now, replayExpiresAt});
    }

    if (shouldEmitLocalReplenish) {
        emit localOpkReplenishNeeded(opkContext, remainingInCtx);
    }

    result.status = OpenEnvelopeStatus::Ok;
    result.unseal.ok = true;
    result.unseal.payload = sp.payload;
    result.unseal.signedPayload = sp;
    result.unseal.wireDigest = validEnv.wireDigest;
    result.unseal.recipientKid = validEnv.recipientKid;
    result.unseal.senderDid = sp.signerDid;
    result.unseal.pqcSigned = hasPqcSig;
    result.unseal.pqcVerified = pqcVerified;
    return result;
}

} // namespace OmarchyKit::Crypto
