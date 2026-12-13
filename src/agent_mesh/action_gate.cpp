// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/action_gate.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QJsonDocument>

#include <algorithm>
#include <chrono>

namespace OmarchyKit::AgentMesh {

namespace {

qint64 defaultSteadyMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()
           )
        .count();
}

} // namespace

QString gateTierToString(GateTier tier) {
    switch (tier) {
    case GateTier::AutoAllow:
        return QStringLiteral("auto_allow");
    case GateTier::InlineElicitation:
        return QStringLiteral("inline_elicitation");
    case GateTier::ExceptionGate:
        return QStringLiteral("exception_gate");
    }
    return QStringLiteral("exception_gate");
}

std::optional<GateTier> parseGateTier(const QString &raw) {
    const QString s = raw.trimmed().toLower();
    if (s == QLatin1String("auto_allow")) return GateTier::AutoAllow;
    if (s == QLatin1String("inline_elicitation")) return GateTier::InlineElicitation;
    if (s == QLatin1String("exception_gate")) return GateTier::ExceptionGate;
    return std::nullopt;
}

QJsonObject GateChallenge::toPublicJson() const {
    return QJsonObject{
        {QStringLiteral("challenge_id"), challengeId},
        {QStringLiteral("tier"), gateTierToString(tier)},
        {QStringLiteral("action_kind"), actionKind},
        {QStringLiteral("risk_class"), riskClass},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("scope"), scope},
        {QStringLiteral("summary"), summary},
        {QStringLiteral("proposal_digest"), proposalDigest},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("armed_at_ms"), armedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs},
        {QStringLiteral("status"), status},
        {QStringLiteral("auth_method"), authMethod},
    };
}

QJsonObject GateVerdict::toJson() const {
    return QJsonObject{
        {QStringLiteral("ok"), ok},
        {QStringLiteral("allowed"), allowed},
        {QStringLiteral("error_code"), errorCode},
        {QStringLiteral("reason"), reason},
        {QStringLiteral("challenge_id"), challengeId},
        {QStringLiteral("proposal_digest"), proposalDigest},
        {QStringLiteral("receipt_id"), receiptId},
    };
}

ActionGate::ActionGate(SqliteStore *oplogStore, const Crypto::ReceiptSigner *signer, SteadyClockMsFn clockMs)
    : oplogStore_(oplogStore),
      signer_(signer),
      clockMs_(std::move(clockMs)) {
    if (!clockMs_) {
        clockMs_ = &defaultSteadyMs;
    }
}

void ActionGate::attachOplog(SqliteStore *oplogStore, const Crypto::ReceiptSigner *signer) {
    std::lock_guard<std::mutex> lock(mutex_);
    oplogStore_ = oplogStore;
    signer_ = signer;
}

qint64 ActionGate::nowMs() const {
    return clockMs_();
}

void ActionGate::logDecisionLocked(
    const GateChallenge &ch,
    const GateVerdict &verdict,
    const QString &action
) {
    if (!oplogStore_ || !oplogStore_->isOpen()) {
        return;
    }
    const OplogRecord op = oplogStore_->appendOplog(
        ch.contextId.isEmpty() ? QStringLiteral("personal") : ch.contextId,
        action,
        ch.challengeId,
        verdict.allowed ? QStringLiteral("allowed") : QStringLiteral("denied"),
        verdict.errorCode,
        QJsonObject{
            {QStringLiteral("tier"), gateTierToString(ch.tier)},
            {QStringLiteral("action_kind"), ch.actionKind},
            {QStringLiteral("risk_class"), ch.riskClass},
            {QStringLiteral("proposal_digest"), ch.proposalDigest},
            {QStringLiteral("reason"), verdict.reason},
        },
        signer_
    );
    (void)op;
}

GateChallenge ActionGate::createChallenge(const GateChallengeRequest &req) {
    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = nowMs();
    const qint64 boundedTtl = std::clamp(req.ttlMs > 0 ? req.ttlMs : kDefaultChallengeTtlMs, qint64(1000), kMaxChallengeTtlMs);

    GateChallenge ch;
    ch.challengeId = (req.tier == GateTier::InlineElicitation ? QStringLiteral("el_") : QStringLiteral("eg_"))
        + QString::fromLatin1(Crypto::randomBytes(12).toHex());
    ch.nonce = QString::fromLatin1(Crypto::randomBytes(24).toHex());
    ch.tier = req.tier;
    ch.actionKind = req.actionKind.trimmed();
    ch.riskClass = req.riskClass.trimmed();
    ch.contextId = req.contextId.trimmed().isEmpty() ? QStringLiteral("personal") : req.contextId.trimmed();
    ch.scope = req.scope.trimmed();
    ch.summary = req.summary;
    ch.createdAtMs = now;
    ch.armedAtMs = now;
    ch.expiresAtMs = now + boundedTtl;
    ch.status = QStringLiteral("pending");

    const QJsonObject proposalObj{
        {QStringLiteral("challenge_id"), ch.challengeId},
        {QStringLiteral("tier"), gateTierToString(ch.tier)},
        {QStringLiteral("action_kind"), ch.actionKind},
        {QStringLiteral("risk_class"), ch.riskClass},
        {QStringLiteral("context_id"), ch.contextId},
        {QStringLiteral("scope"), ch.scope},
        {QStringLiteral("payload"), req.payload},
    };
    const auto canon = Crypto::JcsCanonicalizer::canonicalize(QJsonValue(proposalObj));
    ch.proposalDigest = canon.has_value() ? Crypto::sha256Hex(*canon) : QString();

    challenges_.insert(ch.challengeId, ch);
    return ch;
}

bool ActionGate::rearmChallenge(const QString &challengeId, QString *errorOut) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = challenges_.find(challengeId.trimmed());
    if (it == challenges_.end()) {
        if (errorOut) *errorOut = QStringLiteral("challenge_not_found");
        return false;
    }
    if (it->status != QLatin1String("pending")) {
        if (errorOut) *errorOut = QStringLiteral("challenge_already_resolved");
        return false;
    }
    it->armedAtMs = nowMs();
    return true;
}

std::optional<GateChallenge> ActionGate::getChallenge(const QString &challengeId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = challenges_.constFind(challengeId.trimmed());
    if (it == challenges_.constEnd()) {
        return std::nullopt;
    }
    return *it;
}

GateVerdict ActionGate::resolveExceptionGate(
    const QString &challengeId,
    const QString &nonce,
    GateResolutionAction action,
    const Core::PeerProvenance &callerProvenance,
    const QString &authMethod
) {
    std::lock_guard<std::mutex> lock(mutex_);
    GateVerdict v;
    v.challengeId = challengeId.trimmed();

    auto it = challenges_.find(v.challengeId);
    if (it == challenges_.end()) {
        v.errorCode = QStringLiteral("exception_gate_not_found");
        v.reason = QStringLiteral("Challenge not found");
        return v;
    }
    v.proposalDigest = it->proposalDigest;

    if (it->tier != GateTier::ExceptionGate) {
        v.errorCode = QStringLiteral("exception_gate_tier_mismatch");
        v.reason = QStringLiteral("Challenge is not an ExceptionGate");
        logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }

    // NON-SPOOFABLE INVARIANT: ExceptionGate REQUIRES kernel-verified Trusted UI Scope!
    // Headless MCP/CLI callers ALWAYS have isTrustedUiScope == false and can NEVER approve or spoof.
    if (!callerProvenance.verified || !callerProvenance.isTrustedUiScope) {
        v.errorCode = QStringLiteral("exception_gate_untrusted_caller");
        v.reason = QStringLiteral("ExceptionGate requires kernel-verified isTrustedUiScope == true");
        logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }

    const QString trimmedNonce = nonce.trimmed();
    if (trimmedNonce.isEmpty() || consumedNonces_.contains(trimmedNonce)) {
        v.errorCode = QStringLiteral("exception_gate_nonce_reused");
        v.reason = QStringLiteral("Single-use nonce missing or already consumed");
        logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }
    if (!Core::FsUtil::constantTimeEquals(trimmedNonce.toUtf8(), it->nonce.toUtf8())) {
        v.errorCode = QStringLiteral("exception_gate_invalid_nonce");
        v.reason = QStringLiteral("Challenge nonce mismatch");
        logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }
    if (it->status != QLatin1String("pending")) {
        v.errorCode = QStringLiteral("exception_gate_already_resolved");
        v.reason = QStringLiteral("Challenge already resolved");
        return v;
    }

    const qint64 now = nowMs();
    if (now >= it->expiresAtMs) {
        it->status = QStringLiteral("expired");
        consumedNonces_.insert(trimmedNonce);
        v.errorCode = QStringLiteral("exception_gate_expired");
        v.reason = QStringLiteral("ExceptionGate challenge expired");
        logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }

    if (action == GateResolutionAction::Approve) {
        const qint64 elapsed = now - it->armedAtMs;
        if (elapsed < kMinArmingDelayMs) {
            v.errorCode = QStringLiteral("exception_gate_arming_delay_not_elapsed");
            v.reason = QStringLiteral("400ms ExceptionGate arming delay has not elapsed (%1ms)").arg(elapsed);
            logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
            return v;
        }
    }

    // Consume single-use nonce on valid resolution.
    consumedNonces_.insert(trimmedNonce);
    it->authMethod = authMethod.trimmed().isEmpty() ? QStringLiteral("trusted_ui") : authMethod.trimmed();
    if (action == GateResolutionAction::Approve) {
        it->status = QStringLiteral("approved");
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("ExceptionGate approved by trusted UI scope");
    } else if (action == GateResolutionAction::Deny) {
        it->status = QStringLiteral("denied");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("exception_gate_denied");
        v.reason = QStringLiteral("ExceptionGate denied by operator");
    } else {
        it->status = QStringLiteral("cancelled");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("exception_gate_cancelled");
        v.reason = QStringLiteral("ExceptionGate cancelled");
    }

    logDecisionLocked(*it, v, QStringLiteral("action_gate.exception_resolve"));
    return v;
}

GateVerdict ActionGate::resolveInlineElicitation(
    const QString &challengeId,
    const QString &nonce,
    GateResolutionAction action,
    const QJsonObject &responseContent
) {
    (void)responseContent;
    std::lock_guard<std::mutex> lock(mutex_);
    GateVerdict v;
    v.challengeId = challengeId.trimmed();

    auto it = challenges_.find(v.challengeId);
    if (it == challenges_.end()) {
        v.errorCode = QStringLiteral("inline_elicitation_not_found");
        v.reason = QStringLiteral("Elicitation challenge not found");
        return v;
    }
    v.proposalDigest = it->proposalDigest;

    // STRICT SEPARATION: InlineElicitation can NEVER resolve an ExceptionGate!
    if (it->tier == GateTier::ExceptionGate) {
        v.errorCode = QStringLiteral("inline_cannot_resolve_exception_gate");
        v.reason = QStringLiteral("ExceptionGate cannot be resolved through InlineElicitation");
        logDecisionLocked(*it, v, QStringLiteral("action_gate.inline_resolve"));
        return v;
    }

    const QString trimmedNonce = nonce.trimmed();
    if (trimmedNonce.isEmpty() || consumedNonces_.contains(trimmedNonce)) {
        v.errorCode = QStringLiteral("inline_elicitation_nonce_reused");
        v.reason = QStringLiteral("Single-use nonce missing or already consumed");
        return v;
    }
    if (!Core::FsUtil::constantTimeEquals(trimmedNonce.toUtf8(), it->nonce.toUtf8())) {
        v.errorCode = QStringLiteral("inline_elicitation_invalid_nonce");
        v.reason = QStringLiteral("Challenge nonce mismatch");
        return v;
    }
    if (it->status != QLatin1String("pending")) {
        v.errorCode = QStringLiteral("inline_elicitation_already_resolved");
        v.reason = QStringLiteral("Elicitation already resolved");
        return v;
    }

    const qint64 now = nowMs();
    if (now >= it->expiresAtMs) {
        it->status = QStringLiteral("expired");
        consumedNonces_.insert(trimmedNonce);
        v.errorCode = QStringLiteral("inline_elicitation_expired");
        v.reason = QStringLiteral("InlineElicitation challenge expired");
        return v;
    }

    consumedNonces_.insert(trimmedNonce);
    if (action == GateResolutionAction::Approve) {
        it->status = QStringLiteral("approved");
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("InlineElicitation accepted");
    } else if (action == GateResolutionAction::Deny) {
        it->status = QStringLiteral("denied");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("inline_elicitation_declined");
        v.reason = QStringLiteral("InlineElicitation declined");
    } else {
        it->status = QStringLiteral("cancelled");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("inline_elicitation_cancelled");
        v.reason = QStringLiteral("InlineElicitation cancelled");
    }

    logDecisionLocked(*it, v, QStringLiteral("action_gate.inline_resolve"));
    return v;
}

GateVerdict ActionGate::checkMcpToolCallSpoofGuard(
    GateTier requiredTier,
    const QString &actionKind,
    const QJsonObject &toolArgs,
    const Core::PeerProvenance &callerProvenance
) {
    GateVerdict v;
    if (requiredTier == GateTier::AutoAllow) {
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("Auto-allowed read-only tool");
        return v;
    }
    if (requiredTier == GateTier::ExceptionGate) {
        // Passing `"confirmed": true` in toolArgs MUST NEVER bypass ExceptionGate!
        if (!callerProvenance.verified || !callerProvenance.isTrustedUiScope) {
            v.ok = false;
            v.allowed = false;
            v.errorCode = QStringLiteral("exception_gate_required");
            v.reason = QStringLiteral("Action '%1' requires trusted UI ExceptionGate approval; caller confirmation parameters ignored")
                           .arg(actionKind);
            return v;
        }
        // Even for UI processes, direct tool args bypass is not enough; challenge/nonce flow is required.
        if (toolArgs.value(QStringLiteral("confirmed")).toBool(false)) {
            v.ok = false;
            v.allowed = false;
            v.errorCode = QStringLiteral("exception_gate_challenge_required");
            v.reason = QStringLiteral("Action '%1' requires a single-use ExceptionGate challenge resolution")
                           .arg(actionKind);
            return v;
        }
    }
    v.ok = false;
    v.allowed = false;
    v.errorCode = QStringLiteral("inline_elicitation_required");
    v.reason = QStringLiteral("Action '%1' requires user elicitation").arg(actionKind);
    return v;
}

} // namespace OmarchyKit::AgentMesh
