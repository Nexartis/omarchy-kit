// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/crypto/delegation_chain_verifier.hpp"
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>

namespace OmarchyKit::AgentMesh {

inline constexpr const char *kRuntimeGrantSchemaV1 = "ozzydev-runtime-grant/v1";
inline constexpr const char *kRuntimeGrantEventType = "authority_grant";
inline constexpr const char *kRuntimeGrantIdPrefix = "rg_";

struct RuntimeGrantIssuer {
    QString kind = QStringLiteral("omarchy-meshd");
    QString workspace;
    QString keyId;
    QString publicKeyB64;

    QJsonObject toJson() const;
    static std::optional<RuntimeGrantIssuer> fromJson(const QJsonObject &obj);
};

struct RuntimeGrantSubject {
    QString kind = QStringLiteral("runtime");
    QString id; // e.g. "mcp.sock", "herdr"

    QJsonObject toJson() const;
    static std::optional<RuntimeGrantSubject> fromJson(const QJsonObject &obj);
};

struct RuntimeGrantScope {
    QString missionId;
    QStringList capabilities;
    QString audience;
    QString trustTier = QStringLiteral("T1"); // Monotonic trust tier: T0 (highest) .. T4 (lowest); child rank >= parent rank
    QString txnContextHash;                   // Optional WIMSE 64-hex SHA-256

    QJsonObject toJson() const;
    static std::optional<RuntimeGrantScope> fromJson(const QJsonObject &obj);
};

struct RuntimeGrant {
    QString schema = QString::fromLatin1(kRuntimeGrantSchemaV1);
    QString eventType = QString::fromLatin1(kRuntimeGrantEventType);
    QString grantId; // "rg_..." or "rg-..."
    qint64 issuedAtMs = 0;
    std::optional<qint64> expiresAtMs;
    RuntimeGrantIssuer issuer;
    RuntimeGrantSubject subject;
    RuntimeGrantScope scope;
    QString grantChainRef; // Optional parent grant_id or chain reference
    QString signatureB64;

    QJsonObject bodyObject() const;
    QJsonObject toJson() const;
    static std::optional<RuntimeGrant> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct MintRuntimeGrantRequest {
    QString explicitGrantId;
    QString workspace;
    QString issuerKind = QStringLiteral("omarchy-meshd");
    QString subjectId; // e.g. "mcp.sock" or "herdr"
    QString missionId;
    QStringList capabilities;
    QString audience;
    QString trustTier = QStringLiteral("T1");
    QString txnContextHash;
    QString grantChainRef;
    std::optional<qint64> expiresInMs = 3600LL * 1000; // Default 1 hour; nullopt for non-expiring
    int maxOps = 0; // 0 = unbounded legacy grant; > 0 = bounded Tier 1 batch budget
};

struct MintHandbackGrantRequest {
    QString grantId;             // Optional; auto-generated "ag_<hex>" when empty
    QString delegatorDid;        // Defaults to signer.signerDid()
    QString delegateDid;         // Required target agent/peer DID
    QString audience;            // Required target audience (e.g. "open-creator-studio:vela")
    QStringList scopes;          // Required non-empty capabilities
    qint64 ttlMs = 900000;       // Positive bounded TTL (<= 24h)
    int maxOps = 1;              // Positive Tier 1 batch budget
    int coarAssuranceRung = 2;   // 0..4
    bool revocable = true;
    QString txnContextHash;      // Optional WIMSE 64-hex SHA-256
    QString rootGrantRef;        // Optional parent/root grant_id
    std::optional<Crypto::AuthorityGrantV1> parentGrant; // Optional parent hop for monotonic attenuation
};

struct RuntimeGrantVerifyOptions {
    qint64 nowMs = 0;
    QStringList trustedPublicKeysB64;
    QString requiredMissionId;
    QString requiredSubjectId;
    QString requiredAudience;
    QStringList requiredCapabilities;
    QString requiredTxnContextHash;
};

struct RuntimeGrantVerifyResult {
    bool ok = false;
    QString errorCode;
    QString reason;
    QString grantId;
    QString subjectId;
    QString missionId;
    QStringList capabilities;
    bool signatureValid = false;

    QJsonObject toJson() const;
};

struct StoredGrantRecord {
    QString grantId;
    QString grantKind; // "local_root" | "delegation_hop"
    QString issuerDid;
    QString subjectId;
    QString missionId;
    QString audience;
    QStringList scopes;
    QString trustTier;
    QString parHashSha256;
    QString grantChainRef;
    QString txnContextHash;
    QJsonObject grantJson;
    qint64 issuedAtMs = 0;
    std::optional<qint64> expiresAtMs;
    bool revoked = false;
    qint64 revokedAtMs = 0;
    QString revocationReason;
    QString revocationReceiptId;
    int maxOps = 0;
    int usedOps = 0;

    QJsonObject toJson() const;
};

struct RevokeGrantResult {
    bool ok = false;
    QString grantId;
    int cascadeCount = 0;
    QStringList revokedGrantIds;
    QString receiptId;
    QString error;
};

// SQLite-backed RuntimeGrant store + local root `rg_` mint/verify/revoke
// (for `mcp.sock` and `herdr` 0.9.5) + chained `DelegationChainVerifier` integration
// with cascade revocation and optional WIMSE `txn_context_hash`.
//
// Chain monotonicity invariants across `grantChainRef`:
// - Trust tier ordering: `T0` (highest, rank 0) .. `T4` (lowest, rank 4).
//   Child grants MUST satisfy `trustTierRank(child) >= trustTierRank(parent)` (no escalation).
// - Subject continuity: `child.subject.id == parent.subject.id`, EXCEPT the explicit
//   narrowing transition `"mcp.sock" -> "herdr"`.
class RuntimeGrantStore {
public:
    explicit RuntimeGrantStore(SqliteStore *store);

    static bool isValidGrantId(const QString &grantId);
    static bool isValidTrustTier(const QString &tier);
    // Returns 0 for T0 (highest trust) through 4 for T4 (lowest trust), or -1 if invalid.
    static int trustTierRank(const QString &tier);
    // Returns true iff childSubjectId == parentSubjectId OR ("mcp.sock" -> "herdr").
    static bool isAllowedSubjectTransition(const QString &parentSubjectId, const QString &childSubjectId);

    std::optional<RuntimeGrant> mintLocalGrant(
        const MintRuntimeGrantRequest &req,
        const Crypto::ReceiptSigner &signer,
        qint64 nowMs = 0,
        QString *errorOut = nullptr
    );

    RuntimeGrantVerifyResult verifyLocalGrant(
        const RuntimeGrant &grant,
        const RuntimeGrantVerifyOptions &options = {}
    ) const;

    bool storeDelegationChain(
        const QVector<Crypto::AuthorityGrantV1> &chain,
        const QString &rootGrantRef = {},
        QString *errorOut = nullptr,
        int maxOps = 0
    );

    // Mints a signed, monotonically attenuated AuthorityGrantV1 handback and persists it
    // with bounded `max_ops` budget for Tier 1 SessionBatchGrant enforcement.
    std::optional<Crypto::AuthorityGrantV1> mintAttenuatedHandbackGrant(
        const MintHandbackGrantRequest &req,
        const Crypto::ReceiptSigner &signer,
        qint64 nowMs = 0,
        QString *errorOut = nullptr
    );

    // Atomically consumes 1 operation from a bounded grant's budget:
    // enforces `used_ops < max_ops AND revoked = 0 AND expires_at_ms > nowMs`,
    // ancestor revocation check, and `sqlite3_changes() == 1` (fail-closed at equality `now >= expires_at_ms`).
    bool consumeGrantBudget(
        const QString &grantId,
        qint64 nowMs = 0,
        QString *errorOut = nullptr,
        int *remainingOpsOut = nullptr
    );

    Crypto::DelegationVerifyResult verifyDelegationChain(
        const QVector<Crypto::AuthorityGrantV1> &chain,
        const Crypto::DelegationChainVerifier::KeyResolver &keyResolver,
        const Crypto::DelegationVerifyPolicy &policy = {}
    ) const;

    RevokeGrantResult revokeGrant(
        const QString &grantId,
        const QString &reason = QStringLiteral("operator_revoked"),
        const Crypto::ReceiptSigner *signer = nullptr,
        qint64 nowMs = 0
    );

    bool isGrantRevoked(const QString &grantId) const;
    std::optional<StoredGrantRecord> getGrant(const QString &grantId) const;
    QVector<StoredGrantRecord> listGrants(
        bool includeRevoked = false,
        int limit = 100,
        bool includeExpired = false,
        qint64 nowMsOverride = 0
    ) const;

private:
    SqliteStore *store_ = nullptr; // non-owning
};

} // namespace OmarchyKit::AgentMesh
