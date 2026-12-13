// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QJsonArray>

#include <cmath>
#include <stdexcept>

namespace OmarchyKit::Crypto {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

QByteArray toBase64UrlBytes(const QByteArray &raw) {
    return raw.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}

std::optional<QByteArray> decodeBase64UrlStrict(const QString &encoded) {
    if (encoded.isEmpty()) {
        return std::nullopt;
    }
    const auto decoded = QByteArray::fromBase64Encoding(
        encoded.toLatin1(),
        QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!decoded) {
        return std::nullopt;
    }
    return decoded.decoded;
}

std::optional<QByteArray> decodeBase64Flexible(const QString &encoded) {
    if (encoded.isEmpty()) {
        return std::nullopt;
    }
    const auto stdDec = QByteArray::fromBase64Encoding(
        encoded.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (stdDec) {
        return stdDec.decoded;
    }
    return decodeBase64UrlStrict(encoded);
}

} // namespace

QJsonObject PqcCoSignature::toJson() const {
    return QJsonObject{
        {QStringLiteral("alg"), alg},
        {QStringLiteral("pubkey_fingerprint_sha256"), pubkeyFingerprintSha256},
        {QStringLiteral("signature_b64"), signatureB64},
    };
}

std::optional<PqcCoSignature> PqcCoSignature::fromJson(const QJsonObject &obj) {
    const QString alg = obj.value(QStringLiteral("alg")).toString().trimmed();
    const QString sig = obj.value(QStringLiteral("signature_b64")).toString().trimmed();
    const QString fp = obj.value(QStringLiteral("pubkey_fingerprint_sha256")).toString().trimmed();
    if (alg != QLatin1String("ml-dsa-65") || sig.isEmpty()) {
        return std::nullopt;
    }
    PqcCoSignature out;
    out.alg = alg;
    out.pubkeyFingerprintSha256 = fp;
    out.signatureB64 = sig;
    return out;
}

QJsonObject ReceiptEnvelopeV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("schema_version"), schemaVersion},
        {QStringLiteral("receipt_id"), receiptId},
        {QStringLiteral("issued_at_ms"), issuedAtMs},
        {QStringLiteral("signer_did"), signerDid},
        {QStringLiteral("signer_pubkey_b64"), signerPubkeyB64},
        {QStringLiteral("signer_key_ref"), signerKeyRef},
        {QStringLiteral("payload_hash_alg"), payloadHashAlg},
        {QStringLiteral("payload_hash"), payloadHash},
        {QStringLiteral("signature_alg"), signatureAlg},
        {QStringLiteral("signature_b64"), signatureB64},
    };
}

std::optional<ReceiptEnvelopeV1> ReceiptEnvelopeV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    const QJsonValue sv = obj.value(QStringLiteral("schema_version"));
    if (!sv.isDouble() || sv.toDouble() != 1.0) {
        setErr(errorOut, QStringLiteral("schema_version must be 1"));
        return std::nullopt;
    }
    const QString receiptId = obj.value(QStringLiteral("receipt_id")).toString().trimmed();
    if (!receiptId.startsWith(QLatin1String("rc-")) || receiptId.size() < 4) {
        setErr(errorOut, QStringLiteral("receipt_id must be a non-empty rc- identifier"));
        return std::nullopt;
    }
    const QJsonValue tsVal = obj.value(QStringLiteral("issued_at_ms"));
    const double tsDouble = tsVal.toDouble(-1.0);
    if (!tsVal.isDouble() || !std::isfinite(tsDouble) || tsDouble < 0.0
        || tsDouble > static_cast<double>(JcsCanonicalizer::kMaxSafeInteger)
        || std::floor(tsDouble) != tsDouble) {
        setErr(errorOut, QStringLiteral("issued_at_ms must be a non-negative safe integer"));
        return std::nullopt;
    }
    const QString signerDid = obj.value(QStringLiteral("signer_did")).toString().trimmed();
    const QString signerPub = obj.value(QStringLiteral("signer_pubkey_b64")).toString().trimmed();
    const QString signerKeyRef = obj.value(QStringLiteral("signer_key_ref")).toString().trimmed();
    const QString hashAlg = obj.value(QStringLiteral("payload_hash_alg")).toString().trimmed();
    const QString payloadHash = obj.value(QStringLiteral("payload_hash")).toString().trimmed();
    const QString sigAlg = obj.value(QStringLiteral("signature_alg")).toString().trimmed();
    const QString sigB64 = obj.value(QStringLiteral("signature_b64")).toString().trimmed();

    if (signerDid.isEmpty() || signerPub.isEmpty() || signerKeyRef.isEmpty() || sigB64.isEmpty()) {
        setErr(errorOut, QStringLiteral("missing required envelope signer or signature fields"));
        return std::nullopt;
    }
    if (hashAlg != QLatin1String("sha256") || !isLowerHex64(payloadHash)) {
        setErr(errorOut, QStringLiteral("invalid payload_hash_alg or payload_hash"));
        return std::nullopt;
    }
    if (sigAlg != QLatin1String("ed25519")) {
        setErr(errorOut, QStringLiteral("signature_alg must be ed25519"));
        return std::nullopt;
    }

    ReceiptEnvelopeV1 env;
    env.schemaVersion = 1;
    env.receiptId = receiptId;
    env.issuedAtMs = static_cast<qint64>(tsVal.toDouble());
    env.signerDid = signerDid;
    env.signerPubkeyB64 = signerPub;
    env.signerKeyRef = signerKeyRef;
    env.payloadHashAlg = hashAlg;
    env.payloadHash = payloadHash;
    env.signatureAlg = sigAlg;
    env.signatureB64 = sigB64;
    return env;
}

QJsonObject TrustBundle::bodyDoc() const {
    return QJsonObject{
        {QStringLiteral("common"), bodyCommon},
        {QStringLiteral("payload"), bodyPayload},
    };
}

QJsonObject TrustBundle::toJson() const {
    QJsonObject out{
        {QStringLiteral("body"), bodyDoc()},
        {QStringLiteral("envelope"), envelope.toJson()},
    };
    if (pqcCosignature.has_value() && pqcCosignature->isPresent()) {
        out.insert(QStringLiteral("pqc_cosignature"), pqcCosignature->toJson());
    }
    return out;
}

std::optional<TrustBundle> TrustBundle::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!obj.value(QStringLiteral("body")).isObject() || !obj.value(QStringLiteral("envelope")).isObject()) {
        setErr(errorOut, QStringLiteral("bundle must contain body and envelope objects"));
        return std::nullopt;
    }
    const QJsonObject body = obj.value(QStringLiteral("body")).toObject();
    if (!body.value(QStringLiteral("common")).isObject() || !body.value(QStringLiteral("payload")).isObject()) {
        setErr(errorOut, QStringLiteral("bundle body must contain common and payload objects"));
        return std::nullopt;
    }
    const auto env = ReceiptEnvelopeV1::fromJson(obj.value(QStringLiteral("envelope")).toObject(), errorOut);
    if (!env.has_value()) {
        return std::nullopt;
    }

    TrustBundle b;
    b.bodyCommon = body.value(QStringLiteral("common")).toObject();
    b.bodyPayload = body.value(QStringLiteral("payload")).toObject();
    b.envelope = *env;
    if (obj.contains(QStringLiteral("pqc_cosignature")) && !obj.value(QStringLiteral("pqc_cosignature")).isNull()) {
        if (!obj.value(QStringLiteral("pqc_cosignature")).isObject()) {
            setErr(errorOut, QStringLiteral("pqc_cosignature must be a JSON object"));
            return std::nullopt;
        }
        const auto pqc = PqcCoSignature::fromJson(obj.value(QStringLiteral("pqc_cosignature")).toObject());
        if (!pqc.has_value()) {
            setErr(errorOut, QStringLiteral("malformed pqc_cosignature extension"));
            return std::nullopt;
        }
        b.pqcCosignature = *pqc;
    }
    return b;
}

ReceiptSigner::ReceiptSigner(
    const QString &signerDid,
    const QString &signerKeyRef,
    const QByteArray &ed25519Seed32,
    const QByteArray &mlDsa65PrivPem,
    const QString &mlDsa65PubFingerprint
)
    : signerDid_(signerDid.trimmed()),
      signerKeyRef_(signerKeyRef.trimmed().isEmpty() ? QStringLiteral("omarchy:vault") : signerKeyRef.trimmed()),
      ed25519Seed32_(ed25519Seed32),
      mlDsa65PrivPem_(mlDsa65PrivPem),
      mlDsa65PubFingerprint_(mlDsa65PubFingerprint.trimmed()) {
    if (ed25519Seed32_.size() == 32) {
        const QByteArray pub32 = ed25519PublicFromSeed(ed25519Seed32_);
        ed25519PubkeyB64_ = QString::fromLatin1(pub32.toBase64());
    }
}

ReceiptSigner::~ReceiptSigner() {
    cleanse();
}

ReceiptSigner::ReceiptSigner(ReceiptSigner &&other) noexcept
    : signerDid_(std::move(other.signerDid_)),
      signerKeyRef_(std::move(other.signerKeyRef_)),
      ed25519Seed32_(std::move(other.ed25519Seed32_)),
      ed25519PubkeyB64_(std::move(other.ed25519PubkeyB64_)),
      mlDsa65PrivPem_(std::move(other.mlDsa65PrivPem_)),
      mlDsa65PubFingerprint_(std::move(other.mlDsa65PubFingerprint_)) {}

ReceiptSigner &ReceiptSigner::operator=(ReceiptSigner &&other) noexcept {
    if (this != &other) {
        cleanse();
        signerDid_ = std::move(other.signerDid_);
        signerKeyRef_ = std::move(other.signerKeyRef_);
        ed25519Seed32_ = std::move(other.ed25519Seed32_);
        ed25519PubkeyB64_ = std::move(other.ed25519PubkeyB64_);
        mlDsa65PrivPem_ = std::move(other.mlDsa65PrivPem_);
        mlDsa65PubFingerprint_ = std::move(other.mlDsa65PubFingerprint_);
    }
    return *this;
}

void ReceiptSigner::cleanse() {
    cleanseByteArray(ed25519Seed32_);
    cleanseByteArray(mlDsa65PrivPem_);
}

ReceiptSigner ReceiptSigner::generateEphemeral(
    const QString &signerDid,
    const QString &signerKeyRef,
    bool withMlDsa65,
    QByteArray *mlDsa65PubPemOut
) {
    Ed25519KeyPairRaw ed = generateEd25519KeypairRaw();
    QByteArray pqcPriv;
    QString pqcFp;
    if (withMlDsa65) {
        KeyPairPem pqc = generateMlDsa65KeypairPem();
        if (pqc.ok) {
            pqcPriv = std::move(pqc.privateKeyPem);
            pqcFp = std::move(pqc.fingerprintSha256);
            if (mlDsa65PubPemOut) {
                *mlDsa65PubPemOut = pqc.publicKeyPem;
            }
        }
    }
    SecretByteArrayGuard pqcPrivGuard(pqcPriv);
    return ReceiptSigner(signerDid, signerKeyRef, ed.seed32, pqcPriv, pqcFp);
}

QByteArray ReceiptSigner::signRawEd25519(const QByteArray &canonicalBytes) const {
    if (!isValid()) {
        throw std::runtime_error("ReceiptSigner is not initialized with a valid 32-byte Ed25519 seed");
    }
    return signEd25519Raw(ed25519Seed32_, canonicalBytes);
}

QByteArray ReceiptSigner::signRawMlDsa65(const QByteArray &canonicalBytes) const {
    if (mlDsa65PrivPem_.isEmpty()) {
        return {};
    }
    return signMlDsa65Pem(mlDsa65PrivPem_, canonicalBytes);
}

TrustBundle ReceiptSigner::sign(
    const QJsonObject &common,
    const QJsonObject &payload,
    qint64 issuedAtMs,
    const QString &explicitReceiptId
) const {
    if (!isValid()) {
        throw std::runtime_error("ReceiptSigner is not initialized with a valid 32-byte Ed25519 seed");
    }

    const qint64 ts = issuedAtMs > 0 ? issuedAtMs : QDateTime::currentMSecsSinceEpoch();
    const QString rid = !explicitReceiptId.trimmed().isEmpty()
        ? explicitReceiptId.trimmed()
        : (QStringLiteral("rc-") + QString::fromLatin1(randomBytes(16).toHex()));
    if (!rid.startsWith(QLatin1String("rc-"))) {
        throw std::invalid_argument("receipt_id must start with rc-");
    }

    TrustBundle bundle;
    bundle.bodyCommon = common;
    bundle.bodyPayload = payload;

    const QByteArray canonicalBody = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(bundle.bodyDoc()));
    const QString hashHex = sha256Hex(canonicalBody);
    const QByteArray edSig = signEd25519Raw(ed25519Seed32_, canonicalBody);

    bundle.envelope.schemaVersion = 1;
    bundle.envelope.receiptId = rid;
    bundle.envelope.issuedAtMs = ts;
    bundle.envelope.signerDid = signerDid_;
    bundle.envelope.signerPubkeyB64 = ed25519PubkeyB64_;
    bundle.envelope.signerKeyRef = signerKeyRef_;
    bundle.envelope.payloadHashAlg = QStringLiteral("sha256");
    bundle.envelope.payloadHash = hashHex;
    bundle.envelope.signatureAlg = QStringLiteral("ed25519");
    bundle.envelope.signatureB64 = QString::fromLatin1(edSig.toBase64());

    if (!mlDsa65PrivPem_.isEmpty()) {
        const QByteArray pqcSig = signMlDsa65Pem(mlDsa65PrivPem_, canonicalBody);
        PqcCoSignature cosig;
        cosig.alg = QStringLiteral("ml-dsa-65");
        cosig.pubkeyFingerprintSha256 = mlDsa65PubFingerprint_;
        cosig.signatureB64 = QString::fromLatin1(pqcSig.toBase64());
        bundle.pqcCosignature = cosig;
    }

    return bundle;
}

QJsonObject ReceiptSigner::signAgentCard(
    const QJsonObject &agentCard,
    const QString &keyId,
    qint64 issuedAtMs
) const {
    if (!isValid()) {
        throw std::runtime_error("ReceiptSigner is not initialized with a valid 32-byte Ed25519 seed");
    }
    QJsonObject cardBody = agentCard;
    cardBody.remove(QStringLiteral("signatures"));

    const QByteArray canonicalCard = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(cardBody));
    const QByteArray payloadB64Url = toBase64UrlBytes(canonicalCard);
    const QString kid = keyId.trimmed().isEmpty() ? signerKeyRef_ : keyId.trimmed();
    const qint64 ts = issuedAtMs > 0 ? issuedAtMs : QDateTime::currentMSecsSinceEpoch();

    QJsonArray signatures;

    {
        const QJsonObject hdr{
            {QStringLiteral("alg"), QStringLiteral("EdDSA")},
            {QStringLiteral("issued_at_ms"), ts},
            {QStringLiteral("jcs"), true},
            {QStringLiteral("kid"), kid},
            {QStringLiteral("signer_did"), signerDid_},
            {QStringLiteral("typ"), QStringLiteral("a2a-agent-card+json")},
        };
        const QByteArray protB64Url = toBase64UrlBytes(JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(hdr)));
        const QByteArray signingInput = protB64Url + '.' + payloadB64Url;
        const QByteArray sig = signEd25519Raw(ed25519Seed32_, signingInput);
        signatures.append(QJsonObject{
            {QStringLiteral("protected"), QString::fromLatin1(protB64Url)},
            {QStringLiteral("signature"), QString::fromLatin1(toBase64UrlBytes(sig))},
            {QStringLiteral("header"), QJsonObject{
                {QStringLiteral("alg"), QStringLiteral("EdDSA")},
                {QStringLiteral("kid"), kid},
                {QStringLiteral("signer_pubkey_b64"), ed25519PubkeyB64_},
            }},
        });
    }

    if (!mlDsa65PrivPem_.isEmpty()) {
        const QJsonObject hdr{
            {QStringLiteral("alg"), QStringLiteral("ML-DSA-65")},
            {QStringLiteral("issued_at_ms"), ts},
            {QStringLiteral("jcs"), true},
            {QStringLiteral("kid"), kid},
            {QStringLiteral("pubkey_fingerprint_sha256"), mlDsa65PubFingerprint_},
            {QStringLiteral("signer_did"), signerDid_},
            {QStringLiteral("typ"), QStringLiteral("a2a-agent-card+json")},
        };
        const QByteArray protB64Url = toBase64UrlBytes(JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(hdr)));
        const QByteArray signingInput = protB64Url + '.' + payloadB64Url;
        const QByteArray pqcSig = signMlDsa65Pem(mlDsa65PrivPem_, signingInput);
        signatures.append(QJsonObject{
            {QStringLiteral("protected"), QString::fromLatin1(protB64Url)},
            {QStringLiteral("signature"), QString::fromLatin1(toBase64UrlBytes(pqcSig))},
            {QStringLiteral("header"), QJsonObject{
                {QStringLiteral("alg"), QStringLiteral("ML-DSA-65")},
                {QStringLiteral("kid"), kid},
                {QStringLiteral("pubkey_fingerprint_sha256"), mlDsa65PubFingerprint_},
            }},
        });
    }

    cardBody.insert(QStringLiteral("signatures"), signatures);
    return cardBody;
}

bool verifyTrustBundle(
    const TrustBundle &bundle,
    const QString &pinnedEd25519PubkeyB64,
    const QString &expectedSignerDid,
    const QByteArray &pinnedMlDsa65PubPem,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    const QString cleanPinnedPub = pinnedEd25519PubkeyB64.trimmed();
    if (cleanPinnedPub.isEmpty()) {
        setErr(errorOut, QStringLiteral("pinned_pubkey_required"));
        return false;
    }
    if (bundle.envelope.schemaVersion != 1 || bundle.envelope.payloadHashAlg != QLatin1String("sha256")
        || bundle.envelope.signatureAlg != QLatin1String("ed25519")
        || !bundle.envelope.receiptId.startsWith(QLatin1String("rc-"))) {
        setErr(errorOut, QStringLiteral("envelope_shape_invalid"));
        return false;
    }
    if (!expectedSignerDid.trimmed().isEmpty()
        && bundle.envelope.signerDid != expectedSignerDid.trimmed()) {
        setErr(errorOut, QStringLiteral("signer_did_mismatch"));
        return false;
    }

    if (!constantTimeEquals(bundle.envelope.signerPubkeyB64.toUtf8(), cleanPinnedPub.toUtf8())) {
        setErr(errorOut, QStringLiteral("signer_pubkey_untrusted"));
        return false;
    }

    QString jcsErr;
    const std::optional<QByteArray> canonicalBody = JcsCanonicalizer::canonicalize(
        QJsonValue(bundle.bodyDoc()),
        &jcsErr
    );
    if (!canonicalBody.has_value()) {
        setErr(errorOut, jcsErr);
        return false;
    }

    const QString actualHashHex = sha256Hex(*canonicalBody);
    if (!constantTimeEquals(actualHashHex.toUtf8(), bundle.envelope.payloadHash.toUtf8())) {
        setErr(errorOut, QStringLiteral("payload_hash_mismatch"));
        return false;
    }

    const std::optional<QByteArray> decodedPub = decodeBase64Flexible(cleanPinnedPub);
    const std::optional<QByteArray> decodedSig = decodeBase64Flexible(bundle.envelope.signatureB64);
    if (!decodedPub.has_value() || decodedPub->size() != 32 || !decodedSig.has_value() || decodedSig->size() != 64) {
        setErr(errorOut, QStringLiteral("receipt_signature_invalid"));
        return false;
    }

    if (!verifyEd25519Raw(*decodedPub, *canonicalBody, *decodedSig)) {
        setErr(errorOut, QStringLiteral("ed25519_signature_mismatch"));
        return false;
    }

    if (!pinnedMlDsa65PubPem.isEmpty()) {
        if (!bundle.pqcCosignature.has_value() || !bundle.pqcCosignature->isPresent()
            || bundle.pqcCosignature->alg != QLatin1String("ml-dsa-65")) {
            setErr(errorOut, QStringLiteral("pqc_cosignature_missing"));
            return false;
        }
        const QString expectedPqcFp = sha256Hex(pinnedMlDsa65PubPem);
        if (!bundle.pqcCosignature->pubkeyFingerprintSha256.trimmed().isEmpty()
            && !constantTimeEquals(
                bundle.pqcCosignature->pubkeyFingerprintSha256.trimmed().toUtf8(),
                expectedPqcFp.toUtf8()
            )) {
            setErr(errorOut, QStringLiteral("pqc_pubkey_fingerprint_mismatch"));
            return false;
        }
        const std::optional<QByteArray> decodedPqcSig = decodeBase64Flexible(bundle.pqcCosignature->signatureB64);
        if (!decodedPqcSig.has_value()
            || !verifyMlDsa65Pem(pinnedMlDsa65PubPem, *canonicalBody, *decodedPqcSig)) {
            setErr(errorOut, QStringLiteral("pqc_cosignature_mismatch"));
            return false;
        }
    }

    return true;
}

bool verifyAgentCard(
    const QJsonObject &signedAgentCard,
    const QString &pinnedEd25519PubkeyB64,
    const QByteArray &pinnedMlDsa65PubPem,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    const QString cleanPinnedPub = pinnedEd25519PubkeyB64.trimmed();
    if (cleanPinnedPub.isEmpty()) {
        setErr(errorOut, QStringLiteral("pinned_pubkey_required"));
        return false;
    }
    const std::optional<QByteArray> edPub = decodeBase64Flexible(cleanPinnedPub);
    if (!edPub.has_value() || edPub->size() != 32) {
        setErr(errorOut, QStringLiteral("invalid_pinned_ed25519_pubkey"));
        return false;
    }

    const QJsonValue sigsVal = signedAgentCard.value(QStringLiteral("signatures"));
    if (!sigsVal.isArray() || sigsVal.toArray().isEmpty()) {
        setErr(errorOut, QStringLiteral("agent_card_signatures_missing"));
        return false;
    }

    QJsonObject cardWithoutSigs = signedAgentCard;
    cardWithoutSigs.remove(QStringLiteral("signatures"));
    QString jcsErr;
    const std::optional<QByteArray> canonicalCard = JcsCanonicalizer::canonicalize(
        QJsonValue(cardWithoutSigs),
        &jcsErr
    );
    if (!canonicalCard.has_value()) {
        setErr(errorOut, jcsErr);
        return false;
    }
    const QByteArray payloadB64Url = toBase64UrlBytes(*canonicalCard);

    bool edVerified = false;
    bool pqcVerified = false;
    const QString expectedPqcFp = pinnedMlDsa65PubPem.isEmpty() ? QString() : sha256Hex(pinnedMlDsa65PubPem);

    const QJsonArray sigs = sigsVal.toArray();
    for (const QJsonValue &entryVal : sigs) {
        if (!entryVal.isObject()) {
            continue;
        }
        const QJsonObject entry = entryVal.toObject();
        const QString protStr = entry.value(QStringLiteral("protected")).toString();
        const QString sigStr = entry.value(QStringLiteral("signature")).toString();
        const std::optional<QByteArray> protBytes = decodeBase64UrlStrict(protStr);
        const std::optional<QByteArray> sigBytes = decodeBase64UrlStrict(sigStr);
        if (!protBytes.has_value() || !sigBytes.has_value()) {
            continue;
        }
        const std::optional<QJsonDocument> protDoc = JcsCanonicalizer::parseStrictJson(*protBytes);
        if (!protDoc.has_value() || !protDoc->isObject()) {
            continue;
        }
        const QJsonObject protObj = protDoc->object();
        // RFC 7515 §4.1.11: reject any critical extension parameter (none are supported here).
        if (protObj.contains(QStringLiteral("crit"))) {
            setErr(errorOut, QStringLiteral("agent_card_unsupported_crit_header"));
            return false;
        }
        if (protObj.value(QStringLiteral("typ")).toString() != QLatin1String("a2a-agent-card+json")) {
            setErr(errorOut, QStringLiteral("agent_card_invalid_jws_typ"));
            return false;
        }
        if (!protObj.value(QStringLiteral("jcs")).isBool() || !protObj.value(QStringLiteral("jcs")).toBool(false)) {
            setErr(errorOut, QStringLiteral("agent_card_jcs_required"));
            return false;
        }
        const QString alg = protObj.value(QStringLiteral("alg")).toString();
        const QByteArray signingInput = protStr.toLatin1() + '.' + payloadB64Url;

        if (alg == QLatin1String("EdDSA")) {
            if (verifyEd25519Raw(*edPub, signingInput, *sigBytes)) {
                edVerified = true;
            } else {
                setErr(errorOut, QStringLiteral("agent_card_ed25519_signature_invalid"));
                return false;
            }
        } else if (alg == QLatin1String("ML-DSA-65") && !pinnedMlDsa65PubPem.isEmpty()) {
            const QString fp = protObj.value(QStringLiteral("pubkey_fingerprint_sha256")).toString().trimmed();
            if (!fp.isEmpty() && !constantTimeEquals(fp.toUtf8(), expectedPqcFp.toUtf8())) {
                setErr(errorOut, QStringLiteral("agent_card_pqc_fingerprint_mismatch"));
                return false;
            }
            if (verifyMlDsa65Pem(pinnedMlDsa65PubPem, signingInput, *sigBytes)) {
                pqcVerified = true;
            } else {
                setErr(errorOut, QStringLiteral("agent_card_pqc_signature_invalid"));
                return false;
            }
        }
    }

    if (!edVerified) {
        setErr(errorOut, QStringLiteral("agent_card_ed25519_signature_missing"));
        return false;
    }
    if (!pinnedMlDsa65PubPem.isEmpty() && !pqcVerified) {
        setErr(errorOut, QStringLiteral("agent_card_pqc_signature_missing"));
        return false;
    }
    return true;
}

} // namespace OmarchyKit::Crypto
