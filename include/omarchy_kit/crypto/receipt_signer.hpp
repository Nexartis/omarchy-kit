// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Crypto {

struct PqcCoSignature {
    QString alg = QStringLiteral("ml-dsa-65");
    QString pubkeyFingerprintSha256;
    QString signatureB64;

    bool isPresent() const { return !signatureB64.isEmpty(); }
    QJsonObject toJson() const;
    static std::optional<PqcCoSignature> fromJson(const QJsonObject &obj);
};

struct ReceiptEnvelopeV1 {
    int schemaVersion = 1;
    QString receiptId;         // "rc-<id>"
    qint64 issuedAtMs = 0;
    QString signerDid;
    QString signerPubkeyB64;   // standard base64 of raw 32-byte Ed25519 pubkey
    QString signerKeyRef;
    QString payloadHashAlg = QStringLiteral("sha256");
    QString payloadHash;       // 64 lowercase hex sha256(JCS(body))
    QString signatureAlg = QStringLiteral("ed25519");
    QString signatureB64;      // standard base64 of 64-byte Ed25519 signature over JCS(body)

    QJsonObject toJson() const;
    static std::optional<ReceiptEnvelopeV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct TrustBundle {
    QJsonObject bodyCommon;
    QJsonObject bodyPayload;
    ReceiptEnvelopeV1 envelope;
    std::optional<PqcCoSignature> pqcCosignature;

    QJsonObject bodyDoc() const;
    QJsonObject toJson() const;
    static std::optional<TrustBundle> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

// Ed25519 (required) + optional ML-DSA-65 hybrid JCS receipt & A2A Agent Card signer.
// Automatically OPENSSL_cleanse()s all private key material on destruction.
class ReceiptSigner {
public:
    ReceiptSigner() = default;
    ReceiptSigner(
        const QString &signerDid,
        const QString &signerKeyRef,
        const QByteArray &ed25519Seed32,
        const QByteArray &mlDsa65PrivPem = {},
        const QString &mlDsa65PubFingerprint = {}
    );
    ~ReceiptSigner();

    ReceiptSigner(const ReceiptSigner &) = delete;
    ReceiptSigner &operator=(const ReceiptSigner &) = delete;
    ReceiptSigner(ReceiptSigner &&other) noexcept;
    ReceiptSigner &operator=(ReceiptSigner &&other) noexcept;

    static ReceiptSigner generateEphemeral(
        const QString &signerDid,
        const QString &signerKeyRef = QStringLiteral("omarchy:ephemeral"),
        bool withMlDsa65 = true,
        QByteArray *mlDsa65PubPemOut = nullptr
    );

    bool isValid() const { return ed25519Seed32_.size() == 32 && !signerDid_.isEmpty(); }
    QString signerDid() const { return signerDid_; }
    QString signerKeyRef() const { return signerKeyRef_; }
    QString ed25519PubkeyB64() const { return ed25519PubkeyB64_; }
    bool hasPqcCosigner() const { return !mlDsa65PrivPem_.isEmpty(); }
    QString mlDsa65PubFingerprint() const { return mlDsa65PubFingerprint_; }

    QByteArray signRawEd25519(const QByteArray &canonicalBytes) const;
    QByteArray signRawMlDsa65(const QByteArray &canonicalBytes) const;

    TrustBundle sign(
        const QJsonObject &common,
        const QJsonObject &payload,
        qint64 issuedAtMs = 0,
        const QString &explicitReceiptId = {}
    ) const;

    // A2A Signed Agent Card helper: signs JCS-canonicalized card (excluding "signatures")
    // using RFC 7515 JWS-compatible protected.payload signing input and embeds
    // Ed25519 ("EdDSA") + optional ML-DSA-65 ("ML-DSA-65") entries in "signatures".
    QJsonObject signAgentCard(
        const QJsonObject &agentCard,
        const QString &keyId = {},
        qint64 issuedAtMs = 0
    ) const;

private:
    void cleanse();

    QString signerDid_;
    QString signerKeyRef_;
    QByteArray ed25519Seed32_;
    QString ed25519PubkeyB64_;
    QByteArray mlDsa65PrivPem_;
    QString mlDsa65PubFingerprint_;
};

// Offline fail-closed verifier for TrustBundle receipts.
// SECURITY: NEVER trusts self-reported envelope.signer_pubkey_b64 alone; caller MUST
// supply out-of-band pinned expectedEd25519PubkeyB64.
bool verifyTrustBundle(
    const TrustBundle &bundle,
    const QString &pinnedEd25519PubkeyB64,
    const QString &expectedSignerDid = {},
    const QByteArray &pinnedMlDsa65PubPem = {},
    QString *errorOut = nullptr
);

// Offline fail-closed verifier for A2A Signed Agent Cards.
bool verifyAgentCard(
    const QJsonObject &signedAgentCard,
    const QString &pinnedEd25519PubkeyB64,
    const QByteArray &pinnedMlDsa65PubPem = {},
    QString *errorOut = nullptr
);

} // namespace OmarchyKit::Crypto
