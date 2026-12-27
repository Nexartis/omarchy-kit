// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/action_gate.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>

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
    case GateTier::SessionBatchGrant:
        return QStringLiteral("session_batch_grant");
    case GateTier::ExceptionGate:
        return QStringLiteral("exception_gate");
    }
    return QStringLiteral("exception_gate");
}

std::optional<GateTier> parseGateTier(const QString &raw) {
    const QString s = raw.trimmed().toLower();
    if (s == QLatin1String("auto_allow")) return GateTier::AutoAllow;
    if (s == QLatin1String("inline_elicitation")) return GateTier::InlineElicitation;
    if (s == QLatin1String("session_batch_grant")) return GateTier::SessionBatchGrant;
    if (s == QLatin1String("exception_gate")) return GateTier::ExceptionGate;
    return std::nullopt;
}

QJsonObject GateChallenge::toPublicJson() const {
    QJsonObject obj{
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
    if (maxOps > 0) {
        obj.insert(QStringLiteral("max_ops"), maxOps);
    }
    if (!scopes.isEmpty()) {
        obj.insert(QStringLiteral("scopes"), QJsonArray::fromStringList(scopes));
    }
    if (!audience.isEmpty()) {
        obj.insert(QStringLiteral("audience"), audience);
    }
    if (!txnContextHash.isEmpty()) {
        obj.insert(QStringLiteral("txn_context_hash"), txnContextHash);
    }
    if (!originApp.isEmpty()) {
        obj.insert(QStringLiteral("origin_app"), originApp);
    }
    if (!targetApp.isEmpty()) {
        obj.insert(QStringLiteral("target_app"), targetApp);
    }
    return obj;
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
      clockMs_(std::move(clockMs)),
      customClock_(static_cast<bool>(clockMs_)) {
    if (!clockMs_) {
        clockMs_ = &defaultSteadyMs;
    }
}

void ActionGate::attachOplog(SqliteStore *oplogStore, const Crypto::ReceiptSigner *signer) {
    std::lock_guard<std::mutex> lock(mutex_);
    oplogStore_ = oplogStore;
    signer_ = signer;
}

qint64 ActionGate::steadyNowMs() const {
    return clockMs_();
}

qint64 ActionGate::wallNowMs() const {
    return customClock_ ? clockMs_() : QDateTime::currentMSecsSinceEpoch();
}

std::optional<GateChallenge> ActionGate::loadChallengeFromStoreLocked(const QString &challengeId) const {
    if (!oplogStore_ || !oplogStore_->isOpen()) {
        return std::nullopt;
    }
    const auto row = oplogStore_->getGateChallenge(challengeId);
    if (!row.has_value()) {
        return std::nullopt;
    }
    GateChallenge ch;
    ch.challengeId = row->challengeId;
    ch.nonce = row->nonce;
    ch.tier = parseGateTier(row->tier).value_or(GateTier::ExceptionGate);
    ch.actionKind = row->actionKind;
    ch.riskClass = row->riskClass;
    ch.contextId = row->contextId;
    ch.scope = row->scope;
    ch.summary = row->summary;
    ch.proposalDigest = row->proposalDigest;
    ch.createdAtMs = row->createdAtMs;
    ch.armedAtMs = row->armedAtMs;
    ch.expiresAtMs = row->expiresAtMs;
    ch.status = row->status;
    ch.authMethod = row->authMethod;
    ch.maxOps = row->maxOps;
    ch.scopes = row->scopes;
    ch.audience = row->audience;
    ch.txnContextHash = row->txnContextHash;
    ch.originApp = row->originApp;
    ch.targetApp = row->targetApp;
    return ch;
}

GateChallenge *ActionGate::findOrLoadChallengeLocked(const QString &challengeId) {
    const QString cid = challengeId.trimmed();
    auto it = challenges_.find(cid);
    if (it != challenges_.end()) {
        return &it.value();
    }
    const auto loaded = loadChallengeFromStoreLocked(cid);
    if (!loaded.has_value()) {
        return nullptr;
    }
    const qint64 steadyNow = steadyNowMs();
    const qint64 wallNow = wallNowMs();
    const qint64 remainingMs = loaded->expiresAtMs - wallNow;
    const qint64 sinceArmedMs = (loaded->armedAtMs > 0 && wallNow >= loaded->armedAtMs)
        ? (wallNow - loaded->armedAtMs)
        : 0;
    steadyTimings_.insert(cid, SteadyTiming{steadyNow - sinceArmedMs, steadyNow + remainingMs});
    auto inserted = challenges_.insert(cid, *loaded);
    return &inserted.value();
}

bool ActionGate::isNonceConsumedLocked(const QString &nonce) const {
    if (consumedNonces_.contains(nonce)) {
        return true;
    }
    if (oplogStore_ && oplogStore_->isOpen()) {
        return oplogStore_->isNonceConsumed(nonce);
    }
    return false;
}

void ActionGate::recordConsumedNonceLocked(
    const QString &nonce,
    const QString &challengeId,
    qint64 expiresAtMs,
    qint64 wallNow
) {
    const qint64 effectiveExpiry = expiresAtMs > 0 ? expiresAtMs : (wallNow + 24LL * 3600LL * 1000LL);
    consumedNonces_.insert(nonce, effectiveExpiry);
    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->consumeNonce(nonce, challengeId, expiresAtMs, wallNow);
        (void)oplogStore_->pruneExpiredNonces(wallNow);
    }
}

void ActionGate::persistChallengeLocked(const GateChallenge &ch) {
    if (!oplogStore_ || !oplogStore_->isOpen()) {
        return;
    }
    GateChallengeRow row;
    row.challengeId = ch.challengeId;
    row.nonce = ch.nonce;
    row.tier = gateTierToString(ch.tier);
    row.actionKind = ch.actionKind;
    row.riskClass = ch.riskClass;
    row.contextId = ch.contextId;
    row.scope = ch.scope;
    row.summary = ch.summary;
    row.proposalDigest = ch.proposalDigest;
    row.createdAtMs = ch.createdAtMs;
    row.armedAtMs = ch.armedAtMs;
    row.expiresAtMs = ch.expiresAtMs;
    row.status = ch.status;
    row.authMethod = ch.authMethod;
    row.maxOps = ch.maxOps;
    row.scopes = ch.scopes;
    row.audience = ch.audience;
    row.txnContextHash = ch.txnContextHash;
    row.originApp = ch.originApp;
    row.targetApp = ch.targetApp;
    (void)oplogStore_->upsertGateChallenge(row);
}

int ActionGate::pruneExpired(qint64 nowMsOverride) {
    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 wallNow = nowMsOverride > 0 ? nowMsOverride : wallNowMs();
    const qint64 steadyNow = nowMsOverride > 0 ? nowMsOverride : steadyNowMs();
    int removed = 0;
    for (auto it = challenges_.begin(); it != challenges_.end();) {
        bool expired = false;
        if (nowMsOverride > 0) {
            expired = (it->expiresAtMs > 0 && wallNow >= it->expiresAtMs);
        } else {
            const auto sit = steadyTimings_.constFind(it.key());
            expired = (sit != steadyTimings_.constEnd() && steadyNow >= sit->expiresAtSteadyMs)
                || (it->expiresAtMs > 0 && wallNow >= it->expiresAtMs);
        }
        if (expired) {
            steadyTimings_.remove(it.key());
            it = challenges_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    for (auto it = consumedNonces_.begin(); it != consumedNonces_.end();) {
        if (it.value() > 0 && it.value() <= wallNow) {
            it = consumedNonces_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    constexpr int kMaxConsumedNonces = 10000;
    if (consumedNonces_.size() > kMaxConsumedNonces) {
        QVector<QPair<qint64, QString>> entries;
        entries.reserve(consumedNonces_.size());
        for (auto it = consumedNonces_.constBegin(); it != consumedNonces_.constEnd(); ++it) {
            entries.append({it.value(), it.key()});
        }
        std::sort(entries.begin(), entries.end(), [](const auto &a, const auto &b) {
            return a.first < b.first;
        });
        const int excess = consumedNonces_.size() - kMaxConsumedNonces;
        for (int i = 0; i < excess; ++i) {
            consumedNonces_.remove(entries.at(i).second);
            ++removed;
        }
    }
    if (oplogStore_ && oplogStore_->isOpen()) {
        removed += oplogStore_->pruneExpiredNonces(wallNow);
        removed += oplogStore_->pruneExpiredGateChallenges(wallNow);
    }
    return removed;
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
    const qint64 steadyNow = steadyNowMs();
    const qint64 wallNow = wallNowMs();
    const qint64 boundedTtl = std::clamp(req.ttlMs > 0 ? req.ttlMs : kDefaultChallengeTtlMs, qint64(1000), kMaxChallengeTtlMs);

    GateChallenge ch;
    const QString prefix = (req.tier == GateTier::InlineElicitation)
        ? QStringLiteral("el_")
        : (req.tier == GateTier::SessionBatchGrant ? QStringLiteral("sb_") : QStringLiteral("eg_"));
    ch.challengeId = prefix + QString::fromLatin1(Crypto::randomBytes(12).toHex());
    ch.nonce = QString::fromLatin1(Crypto::randomBytes(24).toHex());
    ch.tier = req.tier;
    ch.actionKind = req.actionKind.trimmed();
    ch.riskClass = req.riskClass.trimmed();
    ch.contextId = req.contextId.trimmed().isEmpty() ? QStringLiteral("personal") : req.contextId.trimmed();
    ch.scope = req.scope.trimmed();
    ch.summary = req.summary;
    ch.createdAtMs = wallNow;
    ch.armedAtMs = wallNow;
    ch.expiresAtMs = wallNow + boundedTtl;
    ch.status = QStringLiteral("pending");
    ch.maxOps = req.maxOps > 0 ? req.maxOps : (req.tier == GateTier::SessionBatchGrant ? 1 : 0);
    ch.scopes = req.scopes;
    ch.audience = req.audience.trimmed();
    ch.txnContextHash = req.txnContextHash.trimmed();
    ch.originApp = req.originApp.trimmed();
    ch.targetApp = req.targetApp.trimmed();

    QJsonObject proposalObj{
        {QStringLiteral("challenge_id"), ch.challengeId},
        {QStringLiteral("tier"), gateTierToString(ch.tier)},
        {QStringLiteral("action_kind"), ch.actionKind},
        {QStringLiteral("risk_class"), ch.riskClass},
        {QStringLiteral("context_id"), ch.contextId},
        {QStringLiteral("scope"), ch.scope},
        {QStringLiteral("payload"), req.payload},
    };
    if (ch.tier == GateTier::SessionBatchGrant) {
        proposalObj.insert(QStringLiteral("max_ops"), ch.maxOps);
        if (!ch.scopes.isEmpty()) {
            proposalObj.insert(QStringLiteral("scopes"), QJsonArray::fromStringList(ch.scopes));
        }
        if (!ch.audience.isEmpty()) {
            proposalObj.insert(QStringLiteral("audience"), ch.audience);
        }
        if (!ch.txnContextHash.isEmpty()) {
            proposalObj.insert(QStringLiteral("txn_context_hash"), ch.txnContextHash);
        }
        if (!ch.originApp.isEmpty()) {
            proposalObj.insert(QStringLiteral("origin_app"), ch.originApp);
        }
        if (!ch.targetApp.isEmpty()) {
            proposalObj.insert(QStringLiteral("target_app"), ch.targetApp);
        }
    }
    const auto canon = Crypto::JcsCanonicalizer::canonicalize(QJsonValue(proposalObj));
    ch.proposalDigest = canon.has_value() ? Crypto::sha256Hex(*canon) : QString();

    challenges_.insert(ch.challengeId, ch);
    steadyTimings_.insert(ch.challengeId, SteadyTiming{steadyNow, steadyNow + boundedTtl});
    persistChallengeLocked(ch);
    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->pruneExpiredNonces(wallNow);
    }
    return ch;
}

bool ActionGate::transferApproval(const ApprovalRequestRow &row, qint64 generation, const QString &doorId,
                                  const QString &appId, const QString &epoch) {
    std::lock_guard lock(mutex_);
    if (!oplogStore_) return false;
    auto *ch = findOrLoadChallengeLocked(row.challengeId);
    const auto steady = steadyNowMs();
    const auto now = wallNowMs();
    auto timing = steadyTimings_.find(row.challengeId);
    if (!ch || ch->status != QLatin1String("pending") || ch->proposalDigest != row.proposalDigest
        || ch->expiresAtMs <= now || timing == steadyTimings_.end() || timing->expiresAtSteadyMs <= steady) {
        return false;
    }
    const auto nonce = QString::fromLatin1(Crypto::randomBytes(24).toHex());
    if (!oplogStore_->transferApproval(row, generation, doorId, appId, epoch, nonce, now)) return false;
    ch->nonce = nonce;
    ch->armedAtMs = now;
    timing->armedAtSteadyMs = steadyNowMs();
    return true;
}

bool ActionGate::rearmChallenge(const QString &challengeId, QString *errorOut) {
    std::lock_guard<std::mutex> lock(mutex_);
    GateChallenge *ch = findOrLoadChallengeLocked(challengeId);
    if (!ch) {
        if (errorOut) *errorOut = QStringLiteral("challenge_not_found");
        return false;
    }
    if (ch->status != QLatin1String("pending")) {
        if (errorOut) *errorOut = QStringLiteral("challenge_already_resolved");
        return false;
    }
    const qint64 steadyNow = steadyNowMs();
    const qint64 wallNow = wallNowMs();
    ch->armedAtMs = wallNow;
    auto sit = steadyTimings_.find(ch->challengeId);
    if (sit != steadyTimings_.end()) {
        sit->armedAtSteadyMs = steadyNow;
    } else {
        steadyTimings_.insert(ch->challengeId, SteadyTiming{steadyNow, steadyNow + (ch->expiresAtMs - wallNow)});
    }
    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->updateGateChallengeArmedAt(ch->challengeId, ch->armedAtMs);
    }
    return true;
}

bool ActionGate::invalidateChallenge(const QString &challengeId, const QString &reasonStatus) {
    std::lock_guard<std::mutex> lock(mutex_);
    GateChallenge *ch = findOrLoadChallengeLocked(challengeId);
    if (!ch) {
        return false;
    }
    const QString status = reasonStatus.trimmed().isEmpty() ? QStringLiteral("revoked") : reasonStatus.trimmed();
    ch->status = status;
    recordConsumedNonceLocked(ch->nonce, ch->challengeId, ch->expiresAtMs, wallNowMs());
    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status, ch->authMethod);
    }
    return true;
}

std::optional<GateChallenge> ActionGate::getChallenge(const QString &challengeId) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const QString cid = challengeId.trimmed();
    const auto it = challenges_.constFind(cid);
    if (it != challenges_.constEnd()) {
        return *it;
    }
    return loadChallengeFromStoreLocked(cid);
}

QVector<GateChallenge> ActionGate::listPendingChallenges(int limit) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 wallNow = wallNowMs();
    const qint64 steadyNow = steadyNowMs();
    const int capped = std::clamp(limit, 1, 500);
    QVector<GateChallenge> out;
    QSet<QString> seen;

    auto maybeAdd = [&](const GateChallenge &ch) {
        if (seen.contains(ch.challengeId) || ch.status != QLatin1String("pending")) {
            return;
        }
        if (ch.expiresAtMs > 0 && wallNow >= ch.expiresAtMs) {
            return;
        }
        const auto sit = steadyTimings_.constFind(ch.challengeId);
        if (sit != steadyTimings_.constEnd() && steadyNow >= sit->expiresAtSteadyMs) {
            return;
        }
        seen.insert(ch.challengeId);
        out.append(ch);
    };

    for (auto it = challenges_.constBegin(); it != challenges_.constEnd(); ++it) {
        maybeAdd(it.value());
    }
    if (oplogStore_ && oplogStore_->isOpen()) {
        const auto rows = oplogStore_->listGateChallenges(QStringLiteral("pending"), capped);
        for (const auto &row : rows) {
            GateChallenge ch;
            ch.challengeId = row.challengeId;
            ch.nonce = row.nonce;
            ch.tier = parseGateTier(row.tier).value_or(GateTier::ExceptionGate);
            ch.actionKind = row.actionKind;
            ch.riskClass = row.riskClass;
            ch.contextId = row.contextId;
            ch.scope = row.scope;
            ch.summary = row.summary;
            ch.proposalDigest = row.proposalDigest;
            ch.createdAtMs = row.createdAtMs;
            ch.armedAtMs = row.armedAtMs;
            ch.expiresAtMs = row.expiresAtMs;
            ch.status = row.status;
            ch.authMethod = row.authMethod;
            ch.maxOps = row.maxOps;
            ch.scopes = row.scopes;
            ch.audience = row.audience;
            ch.txnContextHash = row.txnContextHash;
            ch.originApp = row.originApp;
            ch.targetApp = row.targetApp;
            maybeAdd(ch);
        }
    }

    std::sort(out.begin(), out.end(), [](const GateChallenge &a, const GateChallenge &b) {
        if (a.createdAtMs != b.createdAtMs) {
            return a.createdAtMs > b.createdAtMs;
        }
        return a.challengeId < b.challengeId;
    });
    if (out.size() > capped) {
        out.resize(capped);
    }
    return out;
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

    GateChallenge *ch = findOrLoadChallengeLocked(v.challengeId);
    if (!ch) {
        v.errorCode = QStringLiteral("exception_gate_not_found");
        v.reason = QStringLiteral("Challenge not found");
        return v;
    }
    v.proposalDigest = ch->proposalDigest;

    if (ch->tier != GateTier::ExceptionGate) {
        v.errorCode = QStringLiteral("exception_gate_tier_mismatch");
        v.reason = QStringLiteral("Challenge is not an ExceptionGate");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }

    // NON-SPOOFABLE INVARIANT: ExceptionGate REQUIRES kernel-verified Trusted UI Scope!
    // Headless MCP/CLI callers ALWAYS have isTrustedUiScope == false and can NEVER approve or spoof.
    if (!callerProvenance.verified || !callerProvenance.isTrustedUiScope) {
        v.errorCode = QStringLiteral("exception_gate_untrusted_caller");
        v.reason = QStringLiteral("ExceptionGate requires kernel-verified isTrustedUiScope == true");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }

    const QString trimmedNonce = nonce.trimmed();
    if (trimmedNonce.isEmpty() || isNonceConsumedLocked(trimmedNonce)) {
        v.errorCode = QStringLiteral("exception_gate_nonce_reused");
        v.reason = QStringLiteral("Single-use nonce missing or already consumed");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }
    if (!Core::FsUtil::constantTimeEquals(trimmedNonce.toUtf8(), ch->nonce.toUtf8())) {
        v.errorCode = QStringLiteral("exception_gate_invalid_nonce");
        v.reason = QStringLiteral("Challenge nonce mismatch");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }
    if (ch->status != QLatin1String("pending")) {
        v.errorCode = QStringLiteral("exception_gate_already_resolved");
        v.reason = QStringLiteral("Challenge already resolved");
        return v;
    }

    const qint64 steadyNow = steadyNowMs();
    const qint64 wallNow = wallNowMs();
    const SteadyTiming timing = steadyTimings_.value(
        ch->challengeId,
        SteadyTiming{steadyNow, steadyNow + (ch->expiresAtMs - wallNow)}
    );
    if (steadyNow >= timing.expiresAtSteadyMs || (ch->expiresAtMs > 0 && wallNow >= ch->expiresAtMs)) {
        ch->status = QStringLiteral("expired");
        recordConsumedNonceLocked(trimmedNonce, ch->challengeId, ch->expiresAtMs, wallNow);
        if (oplogStore_ && oplogStore_->isOpen()) {
            (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status);
        }
        v.errorCode = QStringLiteral("exception_gate_expired");
        v.reason = QStringLiteral("ExceptionGate challenge expired");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
        return v;
    }

    if (action == GateResolutionAction::Approve) {
        const qint64 elapsed = steadyNow - timing.armedAtSteadyMs;
        if (elapsed < kMinArmingDelayMs) {
            v.errorCode = QStringLiteral("exception_gate_arming_delay_not_elapsed");
            v.reason = QStringLiteral("400ms ExceptionGate arming delay has not elapsed (%1ms)").arg(elapsed);
            logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
            return v;
        }
    }

    // Consume single-use nonce on valid resolution.
    recordConsumedNonceLocked(trimmedNonce, ch->challengeId, ch->expiresAtMs, wallNow);
    ch->authMethod = authMethod.trimmed().isEmpty() ? QStringLiteral("trusted_ui") : authMethod.trimmed();
    if (action == GateResolutionAction::Approve) {
        ch->status = QStringLiteral("approved");
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("ExceptionGate approved by trusted UI scope");
    } else if (action == GateResolutionAction::Deny) {
        ch->status = QStringLiteral("denied");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("exception_gate_denied");
        v.reason = QStringLiteral("ExceptionGate denied by operator");
    } else {
        ch->status = QStringLiteral("cancelled");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("exception_gate_cancelled");
        v.reason = QStringLiteral("ExceptionGate cancelled");
    }

    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status, ch->authMethod);
    }
    logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_resolve"));
    return v;
}

GateVerdict ActionGate::resolveSessionBatchGrant(
    const QString &challengeId,
    const QString &nonce,
    GateResolutionAction action,
    const Core::PeerProvenance &callerProvenance,
    const QString &authMethod,
    bool allowCliOptIn
) {
    std::lock_guard<std::mutex> lock(mutex_);
    GateVerdict v;
    v.challengeId = challengeId.trimmed();

    GateChallenge *ch = findOrLoadChallengeLocked(v.challengeId);
    if (!ch) {
        v.errorCode = QStringLiteral("session_batch_grant_not_found");
        v.reason = QStringLiteral("SessionBatchGrant challenge not found");
        return v;
    }
    v.proposalDigest = ch->proposalDigest;

    if (ch->tier != GateTier::SessionBatchGrant) {
        v.errorCode = QStringLiteral("session_batch_grant_tier_mismatch");
        v.reason = QStringLiteral("Challenge is not a Tier 1 SessionBatchGrant");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
        return v;
    }

    if (!callerProvenance.verified
        || callerProvenance.isSandboxProcess
        || callerProvenance.isBrowserOrigin
        || (!callerProvenance.isTrustedUiScope && !allowCliOptIn)) {
        v.errorCode = QStringLiteral("session_batch_grant_untrusted_caller");
        v.reason = QStringLiteral("SessionBatchGrant requires kernel-verified Trusted UI or opted-in local CLI door");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
        return v;
    }

    const QString trimmedNonce = nonce.trimmed();
    if (trimmedNonce.isEmpty() || isNonceConsumedLocked(trimmedNonce)) {
        v.errorCode = QStringLiteral("session_batch_grant_nonce_reused");
        v.reason = QStringLiteral("Single-use nonce missing or already consumed");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
        return v;
    }
    if (!Core::FsUtil::constantTimeEquals(trimmedNonce.toUtf8(), ch->nonce.toUtf8())) {
        v.errorCode = QStringLiteral("session_batch_grant_invalid_nonce");
        v.reason = QStringLiteral("Challenge nonce mismatch");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
        return v;
    }
    if (ch->status != QLatin1String("pending")) {
        v.errorCode = QStringLiteral("session_batch_grant_already_resolved");
        v.reason = QStringLiteral("Challenge already resolved");
        return v;
    }

    const qint64 steadyNow = steadyNowMs();
    const qint64 wallNow = wallNowMs();
    const SteadyTiming timing = steadyTimings_.value(
        ch->challengeId,
        SteadyTiming{steadyNow, steadyNow + (ch->expiresAtMs - wallNow)}
    );
    if (steadyNow >= timing.expiresAtSteadyMs || (ch->expiresAtMs > 0 && wallNow >= ch->expiresAtMs)) {
        ch->status = QStringLiteral("expired");
        recordConsumedNonceLocked(trimmedNonce, ch->challengeId, ch->expiresAtMs, wallNow);
        if (oplogStore_ && oplogStore_->isOpen()) {
            (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status);
        }
        v.errorCode = QStringLiteral("session_batch_grant_expired");
        v.reason = QStringLiteral("SessionBatchGrant challenge expired");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
        return v;
    }

    if (action == GateResolutionAction::Approve) {
        const qint64 elapsed = steadyNow - timing.armedAtSteadyMs;
        if (elapsed < kMinArmingDelayMs) {
            v.errorCode = QStringLiteral("session_batch_grant_arming_delay_not_elapsed");
            v.reason = QStringLiteral("400ms arming delay has not elapsed (%1ms)").arg(elapsed);
            logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
            return v;
        }
    }

    recordConsumedNonceLocked(trimmedNonce, ch->challengeId, ch->expiresAtMs, wallNow);
    ch->authMethod = authMethod.trimmed().isEmpty()
        ? (callerProvenance.isTrustedUiScope ? QStringLiteral("trusted_ui") : QStringLiteral("cli_tier1"))
        : authMethod.trimmed();
    if (action == GateResolutionAction::Approve) {
        ch->status = QStringLiteral("approved");
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("SessionBatchGrant approved");
    } else if (action == GateResolutionAction::Deny) {
        ch->status = QStringLiteral("denied");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("session_batch_grant_denied");
        v.reason = QStringLiteral("SessionBatchGrant denied by operator");
    } else {
        ch->status = QStringLiteral("cancelled");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("session_batch_grant_cancelled");
        v.reason = QStringLiteral("SessionBatchGrant cancelled");
    }

    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status, ch->authMethod);
    }
    logDecisionLocked(*ch, v, QStringLiteral("action_gate.session_batch_resolve"));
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

    GateChallenge *ch = findOrLoadChallengeLocked(v.challengeId);
    if (!ch) {
        v.errorCode = QStringLiteral("inline_elicitation_not_found");
        v.reason = QStringLiteral("Elicitation challenge not found");
        return v;
    }
    v.proposalDigest = ch->proposalDigest;

    // STRICT SEPARATION: InlineElicitation can NEVER resolve an ExceptionGate or SessionBatchGrant!
    if (ch->tier == GateTier::ExceptionGate || ch->tier == GateTier::SessionBatchGrant) {
        v.errorCode = QStringLiteral("inline_cannot_resolve_exception_gate");
        v.reason = QStringLiteral("Security approval tiers cannot be resolved through InlineElicitation");
        logDecisionLocked(*ch, v, QStringLiteral("action_gate.inline_resolve"));
        return v;
    }

    const QString trimmedNonce = nonce.trimmed();
    if (trimmedNonce.isEmpty() || isNonceConsumedLocked(trimmedNonce)) {
        v.errorCode = QStringLiteral("inline_elicitation_nonce_reused");
        v.reason = QStringLiteral("Single-use nonce missing or already consumed");
        return v;
    }
    if (!Core::FsUtil::constantTimeEquals(trimmedNonce.toUtf8(), ch->nonce.toUtf8())) {
        v.errorCode = QStringLiteral("inline_elicitation_invalid_nonce");
        v.reason = QStringLiteral("Challenge nonce mismatch");
        return v;
    }
    if (ch->status != QLatin1String("pending")) {
        v.errorCode = QStringLiteral("inline_elicitation_already_resolved");
        v.reason = QStringLiteral("Elicitation already resolved");
        return v;
    }

    const qint64 steadyNow = steadyNowMs();
    const qint64 wallNow = wallNowMs();
    const SteadyTiming timing = steadyTimings_.value(
        ch->challengeId,
        SteadyTiming{steadyNow, steadyNow + (ch->expiresAtMs - wallNow)}
    );
    if (steadyNow >= timing.expiresAtSteadyMs || (ch->expiresAtMs > 0 && wallNow >= ch->expiresAtMs)) {
        ch->status = QStringLiteral("expired");
        recordConsumedNonceLocked(trimmedNonce, ch->challengeId, ch->expiresAtMs, wallNow);
        if (oplogStore_ && oplogStore_->isOpen()) {
            (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status);
        }
        v.errorCode = QStringLiteral("inline_elicitation_expired");
        v.reason = QStringLiteral("InlineElicitation challenge expired");
        return v;
    }

    recordConsumedNonceLocked(trimmedNonce, ch->challengeId, ch->expiresAtMs, wallNow);
    if (action == GateResolutionAction::Approve) {
        ch->status = QStringLiteral("approved");
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("InlineElicitation accepted");
    } else if (action == GateResolutionAction::Deny) {
        ch->status = QStringLiteral("denied");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("inline_elicitation_declined");
        v.reason = QStringLiteral("InlineElicitation declined");
    } else {
        ch->status = QStringLiteral("cancelled");
        v.ok = true;
        v.allowed = false;
        v.errorCode = QStringLiteral("inline_elicitation_cancelled");
        v.reason = QStringLiteral("InlineElicitation cancelled");
    }

    if (oplogStore_ && oplogStore_->isOpen()) {
        (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status);
    }
    logDecisionLocked(*ch, v, QStringLiteral("action_gate.inline_resolve"));
    return v;
}

GateVerdict ActionGate::checkMcpToolCallSpoofGuard(
    GateTier requiredTier,
    const QString &actionKind,
    const QJsonObject &toolArgs,
    const Core::PeerProvenance &callerProvenance,
    const QString &approvedChallengeId,
    const QString &expectedProposalDigest
) {
    (void)toolArgs;
    GateVerdict v;
    if (requiredTier == GateTier::AutoAllow) {
        v.ok = true;
        v.allowed = true;
        v.reason = QStringLiteral("Auto-allowed read-only tool");
        return v;
    }
    if (requiredTier == GateTier::ExceptionGate) {
        const QString cleanCid = approvedChallengeId.trimmed();
        if (!cleanCid.isEmpty()) {
            std::lock_guard<std::mutex> lock(mutex_);
            v.challengeId = cleanCid;
            GateChallenge *ch = findOrLoadChallengeLocked(cleanCid);
            if (!ch) {
                v.errorCode = QStringLiteral("exception_gate_challenge_required");
                v.reason = QStringLiteral("Pre-approved ExceptionGate challenge not found");
                return v;
            }
            v.proposalDigest = ch->proposalDigest;
            const QString cleanDigest = expectedProposalDigest.trimmed();
            const qint64 steadyNow = steadyNowMs();
            const qint64 wallNow = wallNowMs();
            const SteadyTiming timing = steadyTimings_.value(
                ch->challengeId,
                SteadyTiming{steadyNow, steadyNow + (ch->expiresAtMs - wallNow)}
            );
            if (ch->tier != GateTier::ExceptionGate) {
                v.errorCode = QStringLiteral("exception_gate_challenge_required");
                v.reason = QStringLiteral("Referenced challenge is not an ExceptionGate challenge");
                return v;
            }
            if (ch->status != QLatin1String("approved")) {
                v.errorCode = QStringLiteral("exception_gate_challenge_required");
                v.reason = QStringLiteral("ExceptionGate challenge is not in approved state (status=%1)").arg(ch->status);
                return v;
            }
            if (steadyNow >= timing.expiresAtSteadyMs || (ch->expiresAtMs > 0 && wallNow >= ch->expiresAtMs)) {
                ch->status = QStringLiteral("expired");
                if (oplogStore_ && oplogStore_->isOpen()) {
                    (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status);
                }
                v.errorCode = QStringLiteral("exception_gate_challenge_required");
                v.reason = QStringLiteral("Pre-approved ExceptionGate challenge expired");
                return v;
            }
            if (cleanDigest.isEmpty()
                || ch->proposalDigest.isEmpty()
                || !Core::FsUtil::constantTimeEquals(ch->proposalDigest.toUtf8(), cleanDigest.toUtf8())) {
                v.errorCode = QStringLiteral("exception_gate_challenge_required");
                v.reason = QStringLiteral("Pre-approved ExceptionGate proposal_digest mismatch");
                return v;
            }
            if (!actionKind.trimmed().isEmpty()
                && !ch->actionKind.isEmpty()
                && ch->actionKind != actionKind.trimmed()) {
                v.errorCode = QStringLiteral("exception_gate_challenge_required");
                v.reason = QStringLiteral("Pre-approved ExceptionGate action_kind mismatch");
                return v;
            }

            // Single-use redemption: consume approved challenge so it cannot be replayed.
            ch->status = QStringLiteral("consumed");
            if (oplogStore_ && oplogStore_->isOpen()) {
                (void)oplogStore_->updateGateChallengeResolution(ch->challengeId, ch->status, ch->authMethod);
            }
            v.ok = true;
            v.allowed = true;
            v.reason = QStringLiteral("Pre-approved ExceptionGate challenge verified and consumed");
            logDecisionLocked(*ch, v, QStringLiteral("action_gate.exception_redeem"));
            return v;
        }

        // Passing `"confirmed": true` in toolArgs MUST NEVER bypass ExceptionGate!
        if (!callerProvenance.verified || !callerProvenance.isTrustedUiScope) {
            v.ok = false;
            v.allowed = false;
            v.errorCode = QStringLiteral("exception_gate_required");
            v.reason = QStringLiteral("Action '%1' requires trusted UI ExceptionGate approval; caller confirmation parameters ignored")
                           .arg(actionKind);
            return v;
        }
        // Even for trusted UI processes, direct tool invocation without a resolved challenge
        // MUST ALWAYS return "exception_gate_challenge_required" (never fall through to inline_elicitation_required).
        v.ok = false;
        v.allowed = false;
        v.errorCode = QStringLiteral("exception_gate_challenge_required");
        v.reason = QStringLiteral("Action '%1' requires a single-use ExceptionGate challenge resolution")
                       .arg(actionKind);
        return v;
    }
    v.ok = false;
    v.allowed = false;
    v.errorCode = QStringLiteral("inline_elicitation_required");
    v.reason = QStringLiteral("Action '%1' requires user elicitation").arg(actionKind);
    return v;
}

} // namespace OmarchyKit::AgentMesh
