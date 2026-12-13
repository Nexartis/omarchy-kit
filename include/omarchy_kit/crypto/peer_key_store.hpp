// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/receipt_signer.hpp"
#include "omarchy_kit/crypto/sealed_box.hpp"
#include "omarchy_kit/crypto/xwing_kem.hpp"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QSet>
#include <QString>
#include <QVector>

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>

namespace OmarchyKit::Crypto {

enum class PeerIdentityStatus {
    Active,
    Revoked,
};

struct KeyRotationEventV1 {
    QString schema = QStringLiteral("omarchy.keri-key-event/v1");
    QString eventType; // "inception" | "rotation" | "revocation"
    QString peerDid;
    quint64 seq = 0;
    QString prevEventDigest;
    QString ed25519PubkeyB64;
    QByteArray mlDsa65PubPem;
    QString nextKeyCommitmentSha256; // sha256Hex(JCS({"ed25519_pubkey_b64":..., "mldsa65_pubkey_fp_sha256":...}))
    QString signatureEd25519B64;
    QString signatureMlDsa65B64;

    QJsonObject signableObject() const;
    QJsonObject toJson() const;
    QString eventDigestSha256() const;
    static std::optional<KeyRotationEventV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct PrekeyBundleV1 {
    QString peerDid;
    QString spkKid; // e.g. "spk-1"
    QByteArray spkXWingPub1216;
    qint64 spkCreatedAtMs = 0;
    qint64 spkExpiresAtMs = 0;

    struct OpkEntry {
        QString kid; // "opk-<ctx>-<uuid>"
        QByteArray xwingPub1216;
    };
    QVector<OpkEntry> opks;
};

struct PeerIdentityRecord {
    QString peerDid;
    PeerIdentityStatus status = PeerIdentityStatus::Active;
    quint64 seq = 0;
    QString latestEventDigest;
    QString currentEd25519PubkeyB64;
    QByteArray currentMlDsa65PubPem;
    QString nextKeyCommitmentSha256;

    QString activeSpkKid;
    QByteArray activeSpkXWingPub1216;
    qint64 activeSpkExpiresAtMs = 0;
    QVector<PrekeyBundleV1::OpkEntry> remoteOpks;
};

struct PrekeySelectionResult {
    bool ok = false;
    QString kid;
    QByteArray xwingPub1216;
    bool usedOpk = false;
    bool usedSpkFallback = false;
    bool needsReplenish = false;
    int remainingOpks = 0;
    QString errorCode;
    QString error;
};

enum class OpenEnvelopeStatus {
    Ok,
    ReplayDetected,
    MessageExpired,
    KeyExpired,
    UnknownKeyId,
    PeerRevoked,
    PeerUnknown,
    CryptoFailed,
    SignatureFailed,
    InvalidEnvelope,
};

struct OpenEnvelopeResult {
    OpenEnvelopeStatus status = OpenEnvelopeStatus::InvalidEnvelope;
    UnsealResult unseal;
    bool opkConsumed = false;
    bool needsOpkReplenish = false;
    int remainingLocalOpks = 0;
};

class PeerKeyStore : public QObject {
    Q_OBJECT

public:
    static constexpr qint64 kMinSpkRetentionMs = 7LL * 24 * 3600 * 1000; // >= 7 days
    static constexpr qint64 kDefaultReplayWindowMs = 7LL * 24 * 3600 * 1000;
    static constexpr int kDefaultOpkLowWaterMark = 4;

    using ClockFn = std::function<qint64()>;

    explicit PeerKeyStore(
        ClockFn clockMs = {},
        qint64 spkRetentionMs = kMinSpkRetentionMs,
        int opkLowWaterMark = kDefaultOpkLowWaterMark,
        QObject *parent = nullptr
    );
    ~PeerKeyStore() override;

    static QString computePreRotationCommitment(
        const QString &nextEd25519PubkeyB64,
        const QByteArray &nextMlDsa65PubPem = {}
    );
    static bool isValidSpkKid(const QString &kid);
    static bool isValidOpkKid(const QString &kid);

    qint64 spkRetentionMs() const { return spkRetentionMs_; }

    // KERI-style key inception, pre-rotated rotation, and fail-closed revocation.
    bool applyKeyEvent(
        const KeyRotationEventV1 &event,
        bool requirePqcSignature = false,
        QString *errorOut = nullptr
    );
    std::optional<PeerIdentityRecord> peerRecord(const QString &peerDid) const;
    bool isPeerRevoked(const QString &peerDid) const;

    // Remote peer prekeys (SPK + OPKs).
    bool setPeerPrekeys(const PrekeyBundleV1 &bundle, QString *errorOut = nullptr);
    PrekeySelectionResult selectPrekeyForSend(
        const QString &peerDid,
        const QString &preferredContext = {}
    );

    // Local own X-Wing SPK rotation (>= 7d retention of previous SPKs) & OPK generation.
    QString rotateLocalSpk(qint64 expiresInMs = 30LL * 24 * 3600 * 1000, QByteArray *pub1216Out = nullptr);
    void pruneRetiredLocalSpks();
    QVector<PrekeyBundleV1::OpkEntry> generateLocalOpks(const QString &contextSlug, int count);
    int localOpkCount(const QString &contextSlug = {}) const;
    int localRetainedSpkCount() const;
    std::optional<QByteArray> localPublicKeyForKid(const QString &kid) const;

    // Atomic decrypt + verify + post-verify OPK purge + wire_digest replay/expiry differentiation.
    OpenEnvelopeResult openAndVerifyEnvelope(
        const RelayEnvelopeV1 &envelope,
        const QString &expectedLocalRecipientDid = {},
        bool requirePqcSenderSig = false
    );

signals:
    void remoteOpkReplenishNeeded(const QString &peerDid, int remainingCount);
    void localOpkReplenishNeeded(const QString &contextSlug, int remainingCount);

private:
    qint64 nowMs() const;
    void pruneReplayAndExpiredCachesLocked(qint64 now);

    struct LocalSpkSlot {
        QString kid;
        std::shared_ptr<XWingKem::KeyPair> keyPair;
        qint64 createdAtMs = 0;
        qint64 expiresAtMs = 0;
        bool active = false;
        qint64 retiredAtMs = 0;
    };

    struct LocalOpkSlot {
        QString kid;
        QString contextSlug;
        std::shared_ptr<XWingKem::KeyPair> keyPair;
        qint64 createdAtMs = 0;
    };

    struct SeenDigestEntry {
        qint64 acceptedAtMs = 0;
        qint64 expiresAtMs = 0;
    };

    ClockFn clockMs_;
    qint64 spkRetentionMs_ = kMinSpkRetentionMs;
    int opkLowWaterMark_ = kDefaultOpkLowWaterMark;
    mutable std::mutex mutex_;

    QHash<QString, PeerIdentityRecord> peers_;

    quint64 nextSpkSeq_ = 1;
    QVector<LocalSpkSlot> localSpks_;
    QHash<QString, LocalOpkSlot> localOpks_;
    QHash<QString, qint64> retiredOrConsumedKids_; // kid -> expired/consumed timestamp
    QHash<QString, SeenDigestEntry> seenWireDigests_; // wire_digest -> timestamps
};

} // namespace OmarchyKit::Crypto
