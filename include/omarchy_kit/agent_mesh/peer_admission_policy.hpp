// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <array>
#include <optional>

namespace OmarchyKit::AgentMesh {

enum class MemoryAdmissionMode {
    QuarantineUntrusted,
    EphemeralTurn,
    AdmitIndexed,
};

QString memoryAdmissionModeToString(MemoryAdmissionMode mode);
std::optional<MemoryAdmissionMode> parseMemoryAdmissionMode(const QString &raw);

enum class AdmissionRefusalCode {
    None,
    InvalidContext,
    InvalidKind,
    PolicyNotFound,
    PolicyDisabled,
    AssuranceRungTooLow,
    KindNotAdmitted,
    TierExceedsCeiling,
    LocalOnlyRemoteWriteBlocked,
};

QString admissionRefusalCodeToString(AdmissionRefusalCode code);

struct PeerAdmissionPolicy {
    QString peerDid;
    QString contextId;
    int minAssuranceRung = 0; // 0..4
    QStringList admitKinds;
    Core::PrivacyTier maxInboundTier = Core::PrivacyTier::Standard;
    MemoryAdmissionMode memoryAdmissionMode = MemoryAdmissionMode::QuarantineUntrusted;
    bool enabled = true;
    QString updatedAt;

    QJsonObject toJson() const;
};

struct InboundAdmissionRequest {
    QString peerDid;
    QString contextId;
    Core::PrivacyTier contextPrivacyTier = Core::PrivacyTier::Standard;
    int presentedAssuranceRung = 0;
    QString kind;
    Core::PrivacyTier messageTier = Core::PrivacyTier::Standard;
    bool requestsRemoteWriteOrOverride = false;
};

struct InboundAdmissionDecision {
    bool admitted = false;
    AdmissionRefusalCode refusalCode = AdmissionRefusalCode::None;
    QString refusalCodeString;
    QString reason;
    MemoryAdmissionMode effectiveMemoryMode = MemoryAdmissionMode::QuarantineUntrusted;
    QString oplogReceiptId;

    QJsonObject toJson() const;
};

// Explicit safe read-only message kinds permitted to enter a `local_only` context
// (still downgraded to `quarantine_untrusted` memory mode). All other/mutation kinds
// (e.g. "patch_config", "execute_tool", "delete", "upsert") are rejected fail-closed.
inline constexpr std::array<const char *, 7> kLocalOnlySafeReadKinds = {
    "message",
    "notification",
    "status",
    "note",
    "ack",
    "summary",
    "presence",
};

// Strict inbound mesh payload schema filter:
// - Enforces per-kind allowed keys, stripping all unknown keys into `strippedKeysOut`.
// - Enforces payload byte size (`maxBytes`) and per-string length limits.
// - Sanitizes all string values through Core::PrivacyRedactor::escapeUntrustedTags()
//   (stripping invisible/BiDi/Unicode Tag smuggling controls and escaping `<untrusted>` tags).
class InboundSchemaFilter {
public:
    static constexpr int kDefaultMaxPayloadBytes = 16384;
    static constexpr int kMinMaxPayloadBytes = 256;
    static constexpr int kMaxAllowedPayloadBytes = 262144;
    static constexpr int kMaxStringChars = 4096;
    static constexpr int kMaxMetadataStringChars = 512;
    static constexpr int kMaxMetadataKeys = 16;
    static constexpr int kMaxArrayItems = 32;

    static QStringList allowedKeysForKind(const QString &kind);

    static QJsonObject filterPayload(
        const QString &kind,
        const QJsonObject &payload,
        QStringList *strippedKeysOut = nullptr,
        int maxBytes = kDefaultMaxPayloadBytes
    );
};

// Per-peer, per-context inbound shaping backed by `peer_admission_policies`
// with closed refusal taxonomy logged to `oplog`.
// SECURITY INVARIANT: `local_only` contexts NEVER admit remote write or override,
// and ONLY permit kinds listed in `kLocalOnlySafeReadKinds`.
class PeerAdmissionPolicyStore {
public:
    explicit PeerAdmissionPolicyStore(SqliteStore *store);

    static bool isLocalOnlySafeReadKind(const QString &kind);
    static bool isRemoteWriteOrOverrideKind(const QString &kind);
    static bool isValidContextSlug(const QString &contextId);

    bool upsertPolicy(const PeerAdmissionPolicy &policy, QString *errorOut = nullptr);
    std::optional<PeerAdmissionPolicy> getPolicy(const QString &peerDid, const QString &contextId) const;
    QVector<PeerAdmissionPolicy> listPolicies(const QString &contextIdFilter = {}) const;

    InboundAdmissionDecision evaluateAndLog(
        const InboundAdmissionRequest &req,
        const Crypto::ReceiptSigner *signer = nullptr
    );

private:
    SqliteStore *store_ = nullptr; // non-owning
};

} // namespace OmarchyKit::AgentMesh
