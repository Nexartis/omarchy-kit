// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/core/peer_provenance.hpp"
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <functional>
#include <mutex>
#include <optional>

namespace OmarchyKit::AgentMesh {

enum class GateTier {
    AutoAllow,
    InlineElicitation,
    SessionBatchGrant,
    ExceptionGate,
};

QString gateTierToString(GateTier tier);
std::optional<GateTier> parseGateTier(const QString &raw);

enum class GateResolutionAction {
    Approve,
    Deny,
    Cancel,
};

struct GateChallengeRequest {
    GateTier tier = GateTier::ExceptionGate;
    QString actionKind;
    QString riskClass = QStringLiteral("destructive");
    QString contextId = QStringLiteral("personal");
    QString scope;
    QString summary;
    QJsonObject payload;
    qint64 ttlMs = 300000;
    int maxOps = 0;
    QStringList scopes;
    QString audience;
    QString txnContextHash;
    QString originApp;
    QString targetApp;
};

struct GateChallenge {
    QString challengeId;
    QString nonce;
    GateTier tier = GateTier::ExceptionGate;
    QString actionKind;
    QString riskClass;
    QString contextId;
    QString scope;
    QString summary;
    QString proposalDigest;
    qint64 createdAtMs = 0;
    qint64 armedAtMs = 0;
    qint64 expiresAtMs = 0;
    QString status = QStringLiteral("pending"); // pending | approved | denied | cancelled | expired
    QString authMethod;
    int maxOps = 0;
    QStringList scopes;
    QString audience;
    QString txnContextHash;
    QString originApp;
    QString targetApp;

    QJsonObject toPublicJson() const; // Never includes single-use secret nonce unless explicitly needed
};

struct GateVerdict {
    bool ok = false;
    bool allowed = false;
    QString errorCode;
    QString reason;
    QString challengeId;
    QString proposalDigest;
    QString receiptId;

    QJsonObject toJson() const;
};

// Non-spoofable tiered ActionGate strictly separating InlineElicitation vs ExceptionGate:
// - ExceptionGate REQUIRES PeerProvenance::verified && PeerProvenance::isTrustedUiScope == true
//   (headless/MCP/CLI callers can NEVER self-approve or spoof "confirmed": true)
// - Enforces >= 400ms arming delay (resettable on window activation / focus gain)
// - Single-use cryptographic nonces and bounded TTLs
class ActionGate {
public:
    static constexpr qint64 kMinArmingDelayMs = 400;
    static constexpr qint64 kDefaultChallengeTtlMs = 300000;
    static constexpr qint64 kMaxChallengeTtlMs = 3600000;

    using SteadyClockMsFn = std::function<qint64()>;

    explicit ActionGate(
        SqliteStore *oplogStore = nullptr,
        const Crypto::ReceiptSigner *signer = nullptr,
        SteadyClockMsFn clockMs = {}
    );

    void attachOplog(SqliteStore *oplogStore, const Crypto::ReceiptSigner *signer);

    GateChallenge createChallenge(const GateChallengeRequest &req);
    // Change the presentation and rotate its nonce atomically, preserving the immutable proposal.
    bool transferApproval(const ApprovalRequestRow &row, qint64 generation, const QString &doorId,
                          const QString &appId, const QString &epoch);
    bool rearmChallenge(const QString &challengeId, QString *errorOut = nullptr);
    bool invalidateChallenge(
        const QString &challengeId,
        const QString &reasonStatus = QStringLiteral("revoked")
    );
    std::optional<GateChallenge> getChallenge(const QString &challengeId) const;
    QVector<GateChallenge> listPendingChallenges(int limit = 100) const;

    // Resolves an ExceptionGate ONLY if callerProvenance.verified && callerProvenance.isTrustedUiScope,
    // nonce matches in constant time, challenge is unexpired, and >= 400ms elapsed since armedAtMs.
    GateVerdict resolveExceptionGate(
        const QString &challengeId,
        const QString &nonce,
        GateResolutionAction action,
        const Core::PeerProvenance &callerProvenance,
        const QString &authMethod = QStringLiteral("trusted_ui")
    );

    // Resolves a Tier 1 SessionBatchGrant. Requires verified non-sandboxed caller with
    // isTrustedUiScope == true (or allowCliOptIn == true for Tier 1 CLI fallback ONLY;
    // NEVER resolves Tier 2 ExceptionGate), constant-time single-use nonce, and >= 400ms arming on approve.
    GateVerdict resolveSessionBatchGrant(
        const QString &challengeId,
        const QString &nonce,
        GateResolutionAction action,
        const Core::PeerProvenance &callerProvenance,
        const QString &authMethod = QStringLiteral("trusted_ui"),
        bool allowCliOptIn = false
    );

    // Resolves a benign InlineElicitation. Strictly refuses ExceptionGate challenges.
    GateVerdict resolveInlineElicitation(
        const QString &challengeId,
        const QString &nonce,
        GateResolutionAction action,
        const QJsonObject &responseContent = {}
    );

    // Helper for MCP / CLI tool paths: evaluates whether an incoming tool call can proceed
    // inline or must be gated. Passing `{"confirmed": true}` in args NEVER satisfies ExceptionGate!
    // Optionally verifies a pre-approved ExceptionGate challenge bound to `expectedProposalDigest`
    // (single-use redemption: transitions `approved -> consumed`).
    GateVerdict checkMcpToolCallSpoofGuard(
        GateTier requiredTier,
        const QString &actionKind,
        const QJsonObject &toolArgs,
        const Core::PeerProvenance &callerProvenance,
        const QString &approvedChallengeId = {},
        const QString &expectedProposalDigest = {}
    );

    // Prunes expired challenges and consumed nonces from memory and backing SqliteStore (if attached).
    int pruneExpired(qint64 nowMsOverride = 0);

private:
    struct SteadyTiming {
        qint64 armedAtSteadyMs = 0;
        qint64 expiresAtSteadyMs = 0;
    };

    qint64 steadyNowMs() const;
    qint64 wallNowMs() const;
    GateChallenge *findOrLoadChallengeLocked(const QString &challengeId);
    std::optional<GateChallenge> loadChallengeFromStoreLocked(const QString &challengeId) const;
    bool isNonceConsumedLocked(const QString &nonce) const;
    void recordConsumedNonceLocked(const QString &nonce, const QString &challengeId, qint64 expiresAtMs, qint64 wallNow);
    void persistChallengeLocked(const GateChallenge &ch);
    void logDecisionLocked(
        const GateChallenge &ch,
        const GateVerdict &verdict,
        const QString &action
    );

    SqliteStore *oplogStore_ = nullptr;
    const Crypto::ReceiptSigner *signer_ = nullptr;
    SteadyClockMsFn clockMs_;
    bool customClock_ = false;
    mutable std::mutex mutex_;
    QHash<QString, GateChallenge> challenges_;
    QHash<QString, SteadyTiming> steadyTimings_;
    QHash<QString, qint64> consumedNonces_;
};

} // namespace OmarchyKit::AgentMesh
