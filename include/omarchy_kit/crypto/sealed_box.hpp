// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/receipt_signer.hpp"
#include "omarchy_kit/crypto/xwing_kem.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QString>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Crypto {

inline constexpr const char *kMeshPayloadSchemaV1 = "omarchy.mesh-payload/v1";
inline constexpr const char *kSignedPayloadSchemaV1 = "omarchy.signed-payload/v1";
inline constexpr const char *kSealedBoxSchemaV1 = "omarchy.sealed-box/v1";
inline constexpr const char *kRelayEnvelopeSchemaV1 = "omarchy.relay-envelope/v1";
inline constexpr const char *kSealedBoxSuiteXWingV1 = "X-Wing+HKDF-SHA256+AES-256-GCM";
inline constexpr const char *kSealedBoxHkdfInfoV1 = "omarchy.sealed-box/v1";

struct MeshPayloadV1 {
    QString schema = QString::fromLatin1(kMeshPayloadSchemaV1);
    QString messageId;
    QString senderDid;
    QString recipientDid;
    QString threadId;
    QString capability;
    qint64 createdAtMs = 0;
    qint64 expiresAtMs = 0;
    QJsonObject body;

    QJsonObject toJson() const;
    static std::optional<MeshPayloadV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct SignedPayloadV1 {
    QString schema = QString::fromLatin1(kSignedPayloadSchemaV1);
    MeshPayloadV1 payload;
    QString payloadSha256;
    QString signerDid;
    QString signerKeyRef;
    QString signerEd25519PubkeyB64;
    QString ed25519SigB64;
    QString mldsa65PubkeyFpSha256;
    QString mldsa65SigB64;

    QJsonObject toJson() const;
    static std::optional<SignedPayloadV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct SealedBoxV1 {
    QString schema = QString::fromLatin1(kSealedBoxSchemaV1);
    int v = 1;
    QString suite = QString::fromLatin1(kSealedBoxSuiteXWingV1);
    QString recipientKid;
    QString kemCtB64;
    QString nonceB64;
    QString ciphertextB64;
    QString tagB64;

    QJsonObject toJson() const;
    static std::optional<SealedBoxV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
    QByteArray canonicalAadBytes() const;
    QString wireDigestSha256() const;
};

// Metadata-stripped outer relay envelope: carries ONLY schema, v, opaque recipient_kid,
// sealed_box, and wire_digest. Zero DIDs, thread IDs, or capability tags permitted.
struct RelayEnvelopeV1 {
    QString schema = QString::fromLatin1(kRelayEnvelopeSchemaV1);
    int v = 1;
    QString recipientKid;
    SealedBoxV1 sealedBox;
    QString wireDigest;

    QJsonObject toJson() const;
    static std::optional<RelayEnvelopeV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct SealResult {
    bool ok = false;
    RelayEnvelopeV1 envelope;
    QString wireDigest;
    QString error;
};

struct UnsealResult {
    bool ok = false;
    MeshPayloadV1 payload;
    SignedPayloadV1 signedPayload;
    QString wireDigest;
    QString recipientKid;
    QString senderDid;
    bool pqcSigned = false;
    bool pqcVerified = false;
    QString errorCode;
    QString error;
};

// Sign-then-Encrypt-then-Authenticate pipeline:
// omarchy.mesh-payload/v1 -> omarchy.signed-payload/v1 -> omarchy.sealed-box/v1 -> omarchy.relay-envelope/v1
class SealedBox {
public:
    static QByteArray buildAadBytes(
        const QString &schema,
        int version,
        const QString &suite,
        const QString &recipientKid
    );

    static bool isOpaqueRecipientKid(const QString &kid);

    static SealResult seal(
        const MeshPayloadV1 &payload,
        const ReceiptSigner &senderSigner,
        const QByteArray &recipientXWingPub1216,
        const QString &recipientKid,
        const QByteArray &explicitEphemeralSeed64 = {},
        const QByteArray &explicitNonce12 = {}
    );

    static UnsealResult open(
        const RelayEnvelopeV1 &envelope,
        const XWingKem::KeyPair &recipientXWingKey,
        const QString &pinnedSenderEd25519PubkeyB64,
        const QString &expectedSenderDid = {},
        const QByteArray &pinnedSenderMlDsa65PubPem = {},
        const QString &expectedRecipientDid = {},
        qint64 nowMs = 0
    );
};

} // namespace OmarchyKit::Crypto
