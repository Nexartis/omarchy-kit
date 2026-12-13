// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/sealed_box.hpp"

#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QSet>

#include <cmath>

namespace OmarchyKit::Crypto {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

bool readSafeInt64(const QJsonObject &obj, const QString &key, qint64 &out, bool required) {
    if (!obj.contains(key)) {
        out = 0;
        return !required;
    }
    const QJsonValue v = obj.value(key);
    if (!v.isDouble()) {
        return false;
    }
    const qint64 i0 = v.toInteger(0);
    const qint64 i1 = v.toInteger(1);
    if (i0 == i1) {
        if (i0 < 0 || i0 > JcsCanonicalizer::kMaxSafeInteger) {
            return false;
        }
        out = i0;
        return true;
    }
    const double d = v.toDouble(-1.0);
    if (!std::isfinite(d) || d < 0.0 || d > static_cast<double>(JcsCanonicalizer::kMaxSafeInteger) || std::floor(d) != d) {
        return false;
    }
    out = static_cast<qint64>(d);
    return true;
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

} // namespace

QJsonObject MeshPayloadV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("message_id"), messageId},
        {QStringLiteral("sender_did"), senderDid},
        {QStringLiteral("recipient_did"), recipientDid},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("body"), body},
    };
    if (!threadId.isEmpty()) {
        obj.insert(QStringLiteral("thread_id"), threadId);
    }
    if (!capability.isEmpty()) {
        obj.insert(QStringLiteral("capability"), capability);
    }
    if (expiresAtMs > 0) {
        obj.insert(QStringLiteral("expires_at_ms"), expiresAtMs);
    }
    return obj;
}

std::optional<MeshPayloadV1> MeshPayloadV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kMeshPayloadSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid mesh payload schema"));
        return std::nullopt;
    }
    const QString msgId = obj.value(QStringLiteral("message_id")).toString().trimmed();
    const QString senderDid = obj.value(QStringLiteral("sender_did")).toString().trimmed();
    const QString recipientDid = obj.value(QStringLiteral("recipient_did")).toString().trimmed();
    if (msgId.isEmpty() || senderDid.isEmpty() || recipientDid.isEmpty() || !obj.value(QStringLiteral("body")).isObject()) {
        setErr(errorOut, QStringLiteral("mesh payload missing required fields"));
        return std::nullopt;
    }
    qint64 createdAt = 0;
    qint64 expiresAt = 0;
    if (!readSafeInt64(obj, QStringLiteral("created_at_ms"), createdAt, true)
        || !readSafeInt64(obj, QStringLiteral("expires_at_ms"), expiresAt, false)) {
        setErr(errorOut, QStringLiteral("mesh payload has invalid timestamp"));
        return std::nullopt;
    }

    MeshPayloadV1 p;
    p.schema = QString::fromLatin1(kMeshPayloadSchemaV1);
    p.messageId = msgId;
    p.senderDid = senderDid;
    p.recipientDid = recipientDid;
    p.threadId = obj.value(QStringLiteral("thread_id")).toString();
    p.capability = obj.value(QStringLiteral("capability")).toString();
    p.createdAtMs = createdAt;
    p.expiresAtMs = expiresAt;
    p.body = obj.value(QStringLiteral("body")).toObject();
    return p;
}

QJsonObject SignedPayloadV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("payload"), payload.toJson()},
        {QStringLiteral("payload_sha256"), payloadSha256},
        {QStringLiteral("signer_did"), signerDid},
        {QStringLiteral("signer_key_ref"), signerKeyRef},
        {QStringLiteral("signer_ed25519_pubkey_b64"), signerEd25519PubkeyB64},
        {QStringLiteral("ed25519_sig_b64"), ed25519SigB64},
    };
    if (!mldsa65SigB64.isEmpty()) {
        obj.insert(QStringLiteral("mldsa65_pubkey_fp_sha256"), mldsa65PubkeyFpSha256);
        obj.insert(QStringLiteral("mldsa65_sig_b64"), mldsa65SigB64);
    }
    return obj;
}

std::optional<SignedPayloadV1> SignedPayloadV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kSignedPayloadSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid signed payload schema"));
        return std::nullopt;
    }
    if (!obj.value(QStringLiteral("payload")).isObject()) {
        setErr(errorOut, QStringLiteral("signed payload missing payload object"));
        return std::nullopt;
    }
    const auto inner = MeshPayloadV1::fromJson(obj.value(QStringLiteral("payload")).toObject(), errorOut);
    if (!inner.has_value()) {
        return std::nullopt;
    }
    const QString hashHex = obj.value(QStringLiteral("payload_sha256")).toString().trimmed();
    const QString signerDid = obj.value(QStringLiteral("signer_did")).toString().trimmed();
    const QString signerKeyRef = obj.value(QStringLiteral("signer_key_ref")).toString().trimmed();
    const QString signerPub = obj.value(QStringLiteral("signer_ed25519_pubkey_b64")).toString().trimmed();
    const QString edSig = obj.value(QStringLiteral("ed25519_sig_b64")).toString().trimmed();
    if (!isLowerHex64(hashHex) || signerDid.isEmpty() || signerKeyRef.isEmpty() || signerPub.isEmpty() || edSig.isEmpty()) {
        setErr(errorOut, QStringLiteral("signed payload missing required signer/signature fields"));
        return std::nullopt;
    }

    SignedPayloadV1 sp;
    sp.schema = QString::fromLatin1(kSignedPayloadSchemaV1);
    sp.payload = *inner;
    sp.payloadSha256 = hashHex;
    sp.signerDid = signerDid;
    sp.signerKeyRef = signerKeyRef;
    sp.signerEd25519PubkeyB64 = signerPub;
    sp.ed25519SigB64 = edSig;
    sp.mldsa65PubkeyFpSha256 = obj.value(QStringLiteral("mldsa65_pubkey_fp_sha256")).toString().trimmed();
    sp.mldsa65SigB64 = obj.value(QStringLiteral("mldsa65_sig_b64")).toString().trimmed();
    return sp;
}

QJsonObject SealedBoxV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("v"), v},
        {QStringLiteral("suite"), suite},
        {QStringLiteral("recipient_kid"), recipientKid},
        {QStringLiteral("kem_ct_b64"), kemCtB64},
        {QStringLiteral("nonce_b64"), nonceB64},
        {QStringLiteral("ciphertext_b64"), ciphertextB64},
        {QStringLiteral("tag_b64"), tagB64},
    };
}

std::optional<SealedBoxV1> SealedBoxV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    static const QSet<QString> kAllowedKeys = {
        QStringLiteral("schema"),
        QStringLiteral("v"),
        QStringLiteral("suite"),
        QStringLiteral("recipient_kid"),
        QStringLiteral("kem_ct_b64"),
        QStringLiteral("nonce_b64"),
        QStringLiteral("ciphertext_b64"),
        QStringLiteral("tag_b64"),
    };
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        if (!kAllowedKeys.contains(it.key())) {
            setErr(errorOut, QStringLiteral("sealed_box contains disallowed extra key: %1").arg(it.key()));
            return std::nullopt;
        }
    }

    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kSealedBoxSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid sealed box schema"));
        return std::nullopt;
    }
    const QJsonValue vVal = obj.value(QStringLiteral("v"));
    if (!vVal.isDouble() || vVal.toDouble() != 1.0) {
        setErr(errorOut, QStringLiteral("unsupported sealed box version"));
        return std::nullopt;
    }
    const QString suite = obj.value(QStringLiteral("suite")).toString().trimmed();
    if (suite != QLatin1String(kSealedBoxSuiteXWingV1)) {
        setErr(errorOut, QStringLiteral("unsupported sealed box suite"));
        return std::nullopt;
    }
    const QString kid = obj.value(QStringLiteral("recipient_kid")).toString().trimmed();
    if (!SealedBox::isOpaqueRecipientKid(kid)) {
        setErr(errorOut, QStringLiteral("invalid or non-opaque recipient_kid"));
        return std::nullopt;
    }
    const QString kemCt = obj.value(QStringLiteral("kem_ct_b64")).toString().trimmed();
    const QString nonce = obj.value(QStringLiteral("nonce_b64")).toString().trimmed();
    const QString ct = obj.value(QStringLiteral("ciphertext_b64")).toString().trimmed();
    const QString tag = obj.value(QStringLiteral("tag_b64")).toString().trimmed();
    if (kemCt.isEmpty() || nonce.isEmpty() || ct.isEmpty() || tag.isEmpty()) {
        setErr(errorOut, QStringLiteral("sealed box missing encrypted payload fields"));
        return std::nullopt;
    }

    SealedBoxV1 box;
    box.schema = QString::fromLatin1(kSealedBoxSchemaV1);
    box.v = 1;
    box.suite = suite;
    box.recipientKid = kid;
    box.kemCtB64 = kemCt;
    box.nonceB64 = nonce;
    box.ciphertextB64 = ct;
    box.tagB64 = tag;
    return box;
}

QByteArray SealedBoxV1::canonicalAadBytes() const {
    return SealedBox::buildAadBytes(schema, v, suite, recipientKid);
}

QString SealedBoxV1::wireDigestSha256() const {
    const std::optional<QByteArray> canonical = JcsCanonicalizer::canonicalize(QJsonValue(toJson()));
    if (!canonical.has_value()) {
        return {};
    }
    return sha256Hex(*canonical);
}

QJsonObject RelayEnvelopeV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("v"), v},
        {QStringLiteral("recipient_kid"), recipientKid},
        {QStringLiteral("sealed_box"), sealedBox.toJson()},
        {QStringLiteral("wire_digest"), wireDigest},
    };
}

std::optional<RelayEnvelopeV1> RelayEnvelopeV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    // Enforce strict metadata stripping on outer relay envelope: zero DIDs, threads, or capabilities.
    static const QSet<QString> kAllowedKeys = {
        QStringLiteral("schema"),
        QStringLiteral("v"),
        QStringLiteral("recipient_kid"),
        QStringLiteral("sealed_box"),
        QStringLiteral("wire_digest"),
    };
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        if (!kAllowedKeys.contains(it.key())) {
            setErr(errorOut, QStringLiteral("outer relay envelope contains disallowed metadata key: %1").arg(it.key()));
            return std::nullopt;
        }
    }

    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kRelayEnvelopeSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid relay envelope schema"));
        return std::nullopt;
    }
    const QJsonValue vVal = obj.value(QStringLiteral("v"));
    if (!vVal.isDouble() || vVal.toDouble() != 1.0) {
        setErr(errorOut, QStringLiteral("unsupported relay envelope version"));
        return std::nullopt;
    }
    const QString kid = obj.value(QStringLiteral("recipient_kid")).toString().trimmed();
    if (!SealedBox::isOpaqueRecipientKid(kid)) {
        setErr(errorOut, QStringLiteral("invalid or non-opaque recipient_kid in relay envelope"));
        return std::nullopt;
    }
    if (!obj.value(QStringLiteral("sealed_box")).isObject()) {
        setErr(errorOut, QStringLiteral("relay envelope missing sealed_box object"));
        return std::nullopt;
    }
    const auto box = SealedBoxV1::fromJson(obj.value(QStringLiteral("sealed_box")).toObject(), errorOut);
    if (!box.has_value()) {
        return std::nullopt;
    }
    if (box->recipientKid != kid) {
        setErr(errorOut, QStringLiteral("recipient_kid mismatch between relay envelope and sealed_box"));
        return std::nullopt;
    }
    const QString wireDigest = obj.value(QStringLiteral("wire_digest")).toString().trimmed();
    const QString expectedDigest = box->wireDigestSha256();
    if (!isLowerHex64(wireDigest) || !constantTimeEquals(wireDigest.toUtf8(), expectedDigest.toUtf8())) {
        setErr(errorOut, QStringLiteral("relay envelope wire_digest mismatch"));
        return std::nullopt;
    }

    RelayEnvelopeV1 env;
    env.schema = QString::fromLatin1(kRelayEnvelopeSchemaV1);
    env.v = 1;
    env.recipientKid = kid;
    env.sealedBox = *box;
    env.wireDigest = wireDigest;
    return env;
}

QByteArray SealedBox::buildAadBytes(
    const QString &schema,
    int version,
    const QString &suite,
    const QString &recipientKid
) {
    const QJsonObject aadObj{
        {QStringLiteral("recipient_kid"), recipientKid},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("suite"), suite},
        {QStringLiteral("v"), version},
    };
    return JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(aadObj));
}

bool SealedBox::isOpaqueRecipientKid(const QString &kid) {
    if (kid.isEmpty() || kid.size() > 128) {
        return false;
    }
    if (kid.startsWith(QLatin1String("did:"), Qt::CaseInsensitive)) {
        return false;
    }
    for (const QChar ch : kid) {
        const ushort u = ch.unicode();
        const bool ok = (u >= 'a' && u <= 'z')
            || (u >= 'A' && u <= 'Z')
            || (u >= '0' && u <= '9')
            || u == '-'
            || u == '_'
            || u == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

SealResult SealedBox::seal(
    const MeshPayloadV1 &payload,
    const ReceiptSigner &senderSigner,
    const QByteArray &recipientXWingPub1216,
    const QString &recipientKid,
    const QByteArray &explicitEphemeralSeed64,
    const QByteArray &explicitNonce12
) {
    SealResult res;
    if (!senderSigner.isValid()) {
        res.error = QStringLiteral("sender signer is not initialized");
        return res;
    }
    if (payload.messageId.trimmed().isEmpty()
        || payload.senderDid.trimmed().isEmpty()
        || payload.recipientDid.trimmed().isEmpty()) {
        res.error = QStringLiteral("mesh payload missing required message_id/sender_did/recipient_did");
        return res;
    }
    if (payload.senderDid.trimmed() != senderSigner.signerDid()) {
        res.error = QStringLiteral("mesh payload sender_did does not match signer DID");
        return res;
    }
    if (!isOpaqueRecipientKid(recipientKid)) {
        res.error = QStringLiteral("recipient_kid must be a non-empty opaque identifier without DIDs");
        return res;
    }
    if (recipientXWingPub1216.size() != XWingKem::kPublicKeyBytes) {
        res.error = QStringLiteral("recipient X-Wing public key must be 1216 bytes");
        return res;
    }

    QString jcsErr;
    const std::optional<QByteArray> canonicalInner = JcsCanonicalizer::canonicalize(
        QJsonValue(payload.toJson()),
        &jcsErr
    );
    if (!canonicalInner.has_value()) {
        res.error = jcsErr;
        return res;
    }

    SignedPayloadV1 signedPayload;
    signedPayload.payload = payload;
    signedPayload.payloadSha256 = sha256Hex(*canonicalInner);
    signedPayload.signerDid = senderSigner.signerDid();
    signedPayload.signerKeyRef = senderSigner.signerKeyRef();
    signedPayload.signerEd25519PubkeyB64 = senderSigner.ed25519PubkeyB64();
    signedPayload.ed25519SigB64 = QString::fromLatin1(senderSigner.signRawEd25519(*canonicalInner).toBase64());
    if (senderSigner.hasPqcCosigner()) {
        signedPayload.mldsa65PubkeyFpSha256 = senderSigner.mlDsa65PubFingerprint();
        signedPayload.mldsa65SigB64 = QString::fromLatin1(senderSigner.signRawMlDsa65(*canonicalInner).toBase64());
    }

    const std::optional<QByteArray> signedPlaintextOpt = JcsCanonicalizer::canonicalize(
        QJsonValue(signedPayload.toJson()),
        &jcsErr
    );
    if (!signedPlaintextOpt.has_value()) {
        res.error = jcsErr;
        return res;
    }
    QByteArray signedPlaintext = *signedPlaintextOpt;
    SecretByteArrayGuard ptGuard(signedPlaintext);

    XWingKem::EncapResult kem = explicitEphemeralSeed64.isEmpty()
        ? XWingKem::encapsulate(recipientXWingPub1216)
        : XWingKem::encapsulateDeterministic(recipientXWingPub1216, explicitEphemeralSeed64);
    if (!kem.ok) {
        res.error = kem.error;
        return res;
    }

    const QString schemaStr = QString::fromLatin1(kSealedBoxSchemaV1);
    const QString suiteStr = QString::fromLatin1(kSealedBoxSuiteXWingV1);
    const QByteArray aadBytes = buildAadBytes(schemaStr, 1, suiteStr, recipientKid);
    const QByteArray salt = sha256(aadBytes);
    QByteArray dek = hkdfSha256(
        kem.sharedSecret32,
        salt,
        QByteArrayLiteral("omarchy.sealed-box/v1"),
        32
    );
    SecretByteArrayGuard dekGuard(dek);

    const AesGcmParts aead = encryptAes256GcmParts(dek, signedPlaintext, aadBytes, explicitNonce12);
    if (!aead.ok) {
        res.error = aead.error;
        return res;
    }

    SealedBoxV1 box;
    box.schema = schemaStr;
    box.v = 1;
    box.suite = suiteStr;
    box.recipientKid = recipientKid;
    box.kemCtB64 = QString::fromLatin1(kem.ciphertext1120.toBase64());
    box.nonceB64 = QString::fromLatin1(aead.nonce12.toBase64());
    box.ciphertextB64 = QString::fromLatin1(aead.ciphertext.toBase64());
    box.tagB64 = QString::fromLatin1(aead.tag16.toBase64());

    const QString wireDigest = box.wireDigestSha256();
    if (!isLowerHex64(wireDigest)) {
        res.error = QStringLiteral("failed to compute sealed box wire_digest");
        return res;
    }

    RelayEnvelopeV1 env;
    env.schema = QString::fromLatin1(kRelayEnvelopeSchemaV1);
    env.v = 1;
    env.recipientKid = recipientKid;
    env.sealedBox = box;
    env.wireDigest = wireDigest;

    res.ok = true;
    res.envelope = std::move(env);
    res.wireDigest = wireDigest;
    return res;
}

UnsealResult SealedBox::open(
    const RelayEnvelopeV1 &envelope,
    const XWingKem::KeyPair &recipientXWingKey,
    const QString &pinnedSenderEd25519PubkeyB64,
    const QString &expectedSenderDid,
    const QByteArray &pinnedSenderMlDsa65PubPem,
    const QString &expectedRecipientDid,
    qint64 nowMs
) {
    UnsealResult res;
    auto fail = [&](const QString &code, const QString &msg) -> UnsealResult {
        res.ok = false;
        res.errorCode = code;
        res.error = msg;
        return res;
    };

    const QString cleanPinnedEd = pinnedSenderEd25519PubkeyB64.trimmed();
    if (cleanPinnedEd.isEmpty()) {
        return fail(QStringLiteral("pinned_pubkey_required"), QStringLiteral("pinned sender Ed25519 pubkey is required"));
    }

    // Re-validate outer envelope shape and metadata-stripping invariants.
    QString valErr;
    const auto validatedEnv = RelayEnvelopeV1::fromJson(envelope.toJson(), &valErr);
    if (!validatedEnv.has_value()) {
        return fail(QStringLiteral("invalid_relay_envelope"), valErr);
    }

    const SealedBoxV1 &box = validatedEnv->sealedBox;
    const std::optional<QByteArray> kemCt = decodeBase64Strict(box.kemCtB64);
    const std::optional<QByteArray> nonce = decodeBase64Strict(box.nonceB64);
    const std::optional<QByteArray> ct = decodeBase64Strict(box.ciphertextB64);
    const std::optional<QByteArray> tag = decodeBase64Strict(box.tagB64);
    if (!kemCt.has_value() || kemCt->size() != XWingKem::kCiphertextBytes
        || !nonce.has_value() || nonce->size() != 12
        || !ct.has_value()
        || !tag.has_value() || tag->size() != 16) {
        return fail(QStringLiteral("malformed_sealed_box_fields"), QStringLiteral("malformed base64 ciphertext/nonce/tag"));
    }

    XWingKem::DecapResult decap = XWingKem::decapsulate(recipientXWingKey, *kemCt);
    if (!decap.ok) {
        return fail(QStringLiteral("xwing_decapsulate_failed"), decap.error);
    }

    const QByteArray aadBytes = box.canonicalAadBytes();
    const QByteArray salt = sha256(aadBytes);
    QByteArray dek = hkdfSha256(
        decap.sharedSecret32,
        salt,
        QByteArrayLiteral("omarchy.sealed-box/v1"),
        32
    );
    SecretByteArrayGuard dekGuard(dek);

    QString aeadErr;
    std::optional<QByteArray> ptOpt = decryptAes256GcmParts(dek, *nonce, *ct, *tag, aadBytes, &aeadErr);
    if (!ptOpt.has_value()) {
        return fail(QStringLiteral("aead_auth_failed"), aeadErr);
    }
    QByteArray pt = std::move(*ptOpt);
    SecretByteArrayGuard ptGuard(pt);

    QString jsonErr;
    const std::optional<QJsonDocument> innerDoc = JcsCanonicalizer::parseStrictJson(pt, &jsonErr);
    if (!innerDoc.has_value() || !innerDoc->isObject()) {
        return fail(QStringLiteral("invalid_signed_payload_json"), jsonErr);
    }

    const auto spOpt = SignedPayloadV1::fromJson(innerDoc->object(), &jsonErr);
    if (!spOpt.has_value()) {
        return fail(QStringLiteral("invalid_signed_payload_schema"), jsonErr);
    }
    const SignedPayloadV1 &sp = *spOpt;

    if (!expectedSenderDid.trimmed().isEmpty() && sp.signerDid != expectedSenderDid.trimmed()) {
        return fail(QStringLiteral("sender_did_mismatch"), QStringLiteral("signer_did does not match expected sender"));
    }
    if (sp.payload.senderDid != sp.signerDid) {
        return fail(QStringLiteral("inner_sender_did_mismatch"), QStringLiteral("payload.sender_did does not match signer_did"));
    }
    if (!expectedRecipientDid.trimmed().isEmpty() && sp.payload.recipientDid != expectedRecipientDid.trimmed()) {
        return fail(QStringLiteral("recipient_did_mismatch"), QStringLiteral("payload.recipient_did does not match expected recipient"));
    }

    // Verify sender signature strictly using caller's pinned key bytes BEFORE checking expiry.
    if (!constantTimeEquals(sp.signerEd25519PubkeyB64.toUtf8(), cleanPinnedEd.toUtf8())) {
        return fail(QStringLiteral("signer_pubkey_untrusted"), QStringLiteral("signed payload pubkey does not match pinned sender key"));
    }
    const std::optional<QByteArray> pinnedEdRaw = decodeBase64Strict(cleanPinnedEd);
    const std::optional<QByteArray> edSigRaw = decodeBase64Strict(sp.ed25519SigB64);
    if (!pinnedEdRaw.has_value() || pinnedEdRaw->size() != 32 || !edSigRaw.has_value() || edSigRaw->size() != 64) {
        return fail(QStringLiteral("ed25519_signature_malformed"), QStringLiteral("malformed Ed25519 key or signature"));
    }

    const std::optional<QByteArray> canonicalPayload = JcsCanonicalizer::canonicalize(
        QJsonValue(sp.payload.toJson()),
        &jsonErr
    );
    if (!canonicalPayload.has_value()) {
        return fail(QStringLiteral("payload_canonicalization_failed"), jsonErr);
    }
    const QString actualSha = sha256Hex(*canonicalPayload);
    if (!constantTimeEquals(actualSha.toUtf8(), sp.payloadSha256.toUtf8())) {
        return fail(QStringLiteral("payload_hash_mismatch"), QStringLiteral("payload_sha256 mismatch"));
    }
    if (!verifyEd25519Raw(*pinnedEdRaw, *canonicalPayload, *edSigRaw)) {
        return fail(QStringLiteral("ed25519_signature_mismatch"), QStringLiteral("Ed25519 signature verification failed"));
    }

    const bool hasPqcSig = !sp.mldsa65SigB64.isEmpty();
    bool pqcVerified = false;
    if (!pinnedSenderMlDsa65PubPem.isEmpty()) {
        if (!hasPqcSig) {
            return fail(QStringLiteral("pqc_signature_missing"), QStringLiteral("expected ML-DSA-65 co-signature is missing"));
        }
        const QString expectedPqcFp = sha256Hex(pinnedSenderMlDsa65PubPem);
        if (!sp.mldsa65PubkeyFpSha256.isEmpty()
            && !constantTimeEquals(sp.mldsa65PubkeyFpSha256.toUtf8(), expectedPqcFp.toUtf8())) {
            return fail(QStringLiteral("pqc_fingerprint_mismatch"), QStringLiteral("ML-DSA-65 public key fingerprint mismatch"));
        }
        const std::optional<QByteArray> pqcSigRaw = decodeBase64Strict(sp.mldsa65SigB64);
        if (!pqcSigRaw.has_value()
            || !verifyMlDsa65Pem(pinnedSenderMlDsa65PubPem, *canonicalPayload, *pqcSigRaw)) {
            return fail(QStringLiteral("pqc_signature_mismatch"), QStringLiteral("ML-DSA-65 signature verification failed"));
        }
        pqcVerified = true;
    }

    const qint64 effectiveNow = nowMs > 0 ? nowMs : QDateTime::currentMSecsSinceEpoch();
    if (sp.payload.expiresAtMs > 0 && effectiveNow > sp.payload.expiresAtMs) {
        return fail(QStringLiteral("message_expired"), QStringLiteral("mesh payload has expired"));
    }

    res.ok = true;
    res.payload = sp.payload;
    res.signedPayload = sp;
    res.wireDigest = validatedEnv->wireDigest;
    res.recipientKid = validatedEnv->recipientKid;
    res.senderDid = sp.signerDid;
    res.pqcSigned = hasPqcSig;
    res.pqcVerified = pqcVerified;
    return res;
}

} // namespace OmarchyKit::Crypto
