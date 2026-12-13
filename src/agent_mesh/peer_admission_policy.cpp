// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/peer_admission_policy.hpp"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QTimeZone>

#include <algorithm>

namespace OmarchyKit::AgentMesh {

namespace {

int privacyTierRank(Core::PrivacyTier tier) {
    switch (tier) {
    case Core::PrivacyTier::Standard:
        return 0;
    case Core::PrivacyTier::Confidential:
        return 1;
    case Core::PrivacyTier::LocalOnly:
        return 2;
    }
    return 2;
}

QString toCompactJsonArray(const QStringList &items) {
    QJsonArray arr;
    for (const QString &s : items) {
        arr.append(s);
    }
    return QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));
}

QStringList parseJsonStringArray(const QString &raw) {
    QStringList out;
    const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
    if (doc.isArray()) {
        for (const QJsonValue &v : doc.array()) {
            const QString s = v.toString().trimmed();
            if (!s.isEmpty()) {
                out.append(s);
            }
        }
    }
    return out;
}

} // namespace

QString memoryAdmissionModeToString(MemoryAdmissionMode mode) {
    switch (mode) {
    case MemoryAdmissionMode::QuarantineUntrusted:
        return QStringLiteral("quarantine_untrusted");
    case MemoryAdmissionMode::EphemeralTurn:
        return QStringLiteral("ephemeral_turn");
    case MemoryAdmissionMode::AdmitIndexed:
        return QStringLiteral("admit_indexed");
    }
    return QStringLiteral("quarantine_untrusted");
}

std::optional<MemoryAdmissionMode> parseMemoryAdmissionMode(const QString &raw) {
    const QString s = raw.trimmed().toLower();
    if (s == QLatin1String("quarantine_untrusted")) return MemoryAdmissionMode::QuarantineUntrusted;
    if (s == QLatin1String("ephemeral_turn")) return MemoryAdmissionMode::EphemeralTurn;
    if (s == QLatin1String("admit_indexed")) return MemoryAdmissionMode::AdmitIndexed;
    return std::nullopt;
}

QString admissionRefusalCodeToString(AdmissionRefusalCode code) {
    switch (code) {
    case AdmissionRefusalCode::None:
        return QString();
    case AdmissionRefusalCode::InvalidContext:
        return QStringLiteral("admission_invalid_context");
    case AdmissionRefusalCode::InvalidKind:
        return QStringLiteral("admission_invalid_kind");
    case AdmissionRefusalCode::PolicyNotFound:
        return QStringLiteral("admission_policy_missing");
    case AdmissionRefusalCode::PolicyDisabled:
        return QStringLiteral("admission_policy_disabled");
    case AdmissionRefusalCode::AssuranceRungTooLow:
        return QStringLiteral("admission_assurance_rung_too_low");
    case AdmissionRefusalCode::KindNotAdmitted:
        return QStringLiteral("admission_kind_denied");
    case AdmissionRefusalCode::TierExceedsCeiling:
        return QStringLiteral("admission_tier_exceeds_ceiling");
    case AdmissionRefusalCode::LocalOnlyRemoteWriteBlocked:
        return QStringLiteral("admission_local_only_remote_write_blocked");
    }
    return QStringLiteral("admission_refused");
}

QJsonObject PeerAdmissionPolicy::toJson() const {
    QJsonArray kinds;
    for (const QString &k : admitKinds) {
        kinds.append(k);
    }
    return QJsonObject{
        {QStringLiteral("peer_did"), peerDid},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("min_assurance_rung"), minAssuranceRung},
        {QStringLiteral("admit_kinds"), kinds},
        {QStringLiteral("max_inbound_tier"), Core::privacyTierToString(maxInboundTier)},
        {QStringLiteral("memory_admission_mode"), memoryAdmissionModeToString(memoryAdmissionMode)},
        {QStringLiteral("enabled"), enabled},
        {QStringLiteral("updated_at"), updatedAt},
    };
}

QJsonObject InboundAdmissionDecision::toJson() const {
    return QJsonObject{
        {QStringLiteral("admitted"), admitted},
        {QStringLiteral("refusal_code"), refusalCodeString},
        {QStringLiteral("reason"), reason},
        {QStringLiteral("effective_memory_mode"), memoryAdmissionModeToString(effectiveMemoryMode)},
        {QStringLiteral("oplog_receipt_id"), oplogReceiptId},
    };
}

PeerAdmissionPolicyStore::PeerAdmissionPolicyStore(SqliteStore *store)
    : store_(store) {}

bool PeerAdmissionPolicyStore::isValidContextSlug(const QString &contextId) {
    static const QRegularExpression kSlugRe(QStringLiteral("\\A[a-z0-9][a-z0-9_-]{0,47}\\z"));
    return kSlugRe.match(contextId.trimmed()).hasMatch();
}

bool PeerAdmissionPolicyStore::isRemoteWriteOrOverrideKind(const QString &kind) {
    const QString k = kind.trimmed().toLower();
    return k == QLatin1String("write")
        || k == QLatin1String("override")
        || k == QLatin1String("memory_write")
        || k == QLatin1String("memory.write")
        || k == QLatin1String("context_override")
        || k == QLatin1String("policy_override")
        || k == QLatin1String("config_override")
        || k.startsWith(QLatin1String("write:"))
        || k.startsWith(QLatin1String("override:"))
        || k.startsWith(QLatin1String("write_"))
        || k.startsWith(QLatin1String("override_"))
        || k.startsWith(QLatin1String("write."))
        || k.startsWith(QLatin1String("override."))
        || k.endsWith(QLatin1String(".write"))
        || k.endsWith(QLatin1String("_write"))
        || k.endsWith(QLatin1String(":write"))
        || k.endsWith(QLatin1String(".override"))
        || k.endsWith(QLatin1String("_override"))
        || k.endsWith(QLatin1String(":override"));
}

bool PeerAdmissionPolicyStore::upsertPolicy(const PeerAdmissionPolicy &policy, QString *errorOut) {
    if (!store_ || !store_->isOpen()) {
        if (errorOut) *errorOut = QStringLiteral("SqliteStore is not open");
        return false;
    }
    const QString peer = policy.peerDid.trimmed();
    const QString ctx = policy.contextId.trimmed();
    if (peer.isEmpty() || !isValidContextSlug(ctx)) {
        if (errorOut) *errorOut = QStringLiteral("invalid peer_did or context_id");
        return false;
    }
    if (policy.minAssuranceRung < 0 || policy.minAssuranceRung > 4) {
        if (errorOut) *errorOut = QStringLiteral("min_assurance_rung must be between 0 and 4");
        return false;
    }

    QStringList normKinds;
    for (const QString &k : policy.admitKinds) {
        const QString t = k.trimmed();
        if (!t.isEmpty() && !normKinds.contains(t)) {
            normKinds.append(t);
        }
    }

    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteTransaction tx(store_->rawDb());
        const HlcTimestamp hlc = store_->tickHlc();
        const QString nowIso = QDateTime::fromMSecsSinceEpoch(hlc.wallMs, QTimeZone::utc()).toString(Qt::ISODate);
        SqliteStatement st(store_->rawDb(), R"SQL(
            INSERT INTO peer_admission_policies(
                peer_did, context_id, min_assurance_rung, admit_kinds_json,
                max_inbound_tier, memory_admission_mode, enabled,
                hlc_wall_ms, hlc_logical, hlc_node_id, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(peer_did, context_id) DO UPDATE SET
                min_assurance_rung = excluded.min_assurance_rung,
                admit_kinds_json = excluded.admit_kinds_json,
                max_inbound_tier = excluded.max_inbound_tier,
                memory_admission_mode = excluded.memory_admission_mode,
                enabled = excluded.enabled,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id,
                updated_at = excluded.updated_at;
        )SQL");
        st.bindText(1, peer);
        st.bindText(2, ctx);
        st.bindInt(3, policy.minAssuranceRung);
        st.bindText(4, toCompactJsonArray(normKinds));
        st.bindText(5, Core::privacyTierToString(policy.maxInboundTier));
        st.bindText(6, memoryAdmissionModeToString(policy.memoryAdmissionMode));
        st.bindInt(7, policy.enabled ? 1 : 0);
        st.bindInt64(8, hlc.wallMs);
        st.bindInt64(9, hlc.logical);
        st.bindText(10, hlc.nodeId);
        st.bindText(11, nowIso);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<PeerAdmissionPolicy> PeerAdmissionPolicyStore::getPolicy(
    const QString &peerDid,
    const QString &contextId
) const {
    if (!store_ || !store_->isOpen()) {
        return std::nullopt;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteStatement st(store_->rawDb(), R"SQL(
            SELECT peer_did, context_id, min_assurance_rung, admit_kinds_json,
                   max_inbound_tier, memory_admission_mode, enabled, updated_at
            FROM peer_admission_policies WHERE peer_did = ?1 AND context_id = ?2;
        )SQL");
        st.bindText(1, peerDid.trimmed());
        st.bindText(2, contextId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        PeerAdmissionPolicy p;
        p.peerDid = st.colText(0);
        p.contextId = st.colText(1);
        p.minAssuranceRung = st.colInt(2);
        p.admitKinds = parseJsonStringArray(st.colText(3));
        p.maxInboundTier = Core::parsePrivacyTier(st.colText(4));
        p.memoryAdmissionMode = parseMemoryAdmissionMode(st.colText(5)).value_or(MemoryAdmissionMode::QuarantineUntrusted);
        p.enabled = (st.colInt(6) != 0);
        p.updatedAt = st.colText(7);
        return p;
    } catch (...) {
        return std::nullopt;
    }
}

QVector<PeerAdmissionPolicy> PeerAdmissionPolicyStore::listPolicies(const QString &contextIdFilter) const {
    QVector<PeerAdmissionPolicy> out;
    if (!store_ || !store_->isOpen()) {
        return out;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        const bool hasFilter = !contextIdFilter.trimmed().isEmpty();
        SqliteStatement st(
            store_->rawDb(),
            hasFilter
                ? "SELECT peer_did, context_id, min_assurance_rung, admit_kinds_json, max_inbound_tier, memory_admission_mode, enabled, updated_at FROM peer_admission_policies WHERE context_id = ?1 ORDER BY peer_did ASC;"
                : "SELECT peer_did, context_id, min_assurance_rung, admit_kinds_json, max_inbound_tier, memory_admission_mode, enabled, updated_at FROM peer_admission_policies ORDER BY context_id ASC, peer_did ASC;"
        );
        if (hasFilter) {
            st.bindText(1, contextIdFilter.trimmed());
        }
        while (st.stepRow()) {
            PeerAdmissionPolicy p;
            p.peerDid = st.colText(0);
            p.contextId = st.colText(1);
            p.minAssuranceRung = st.colInt(2);
            p.admitKinds = parseJsonStringArray(st.colText(3));
            p.maxInboundTier = Core::parsePrivacyTier(st.colText(4));
            p.memoryAdmissionMode = parseMemoryAdmissionMode(st.colText(5)).value_or(MemoryAdmissionMode::QuarantineUntrusted);
            p.enabled = (st.colInt(6) != 0);
            p.updatedAt = st.colText(7);
            out.append(p);
        }
    } catch (...) {
    }
    return out;
}

InboundAdmissionDecision PeerAdmissionPolicyStore::evaluateAndLog(
    const InboundAdmissionRequest &req,
    const Crypto::ReceiptSigner *signer
) {
    auto recordAndReturn = [&](InboundAdmissionDecision decision) -> InboundAdmissionDecision {
        decision.refusalCodeString = admissionRefusalCodeToString(decision.refusalCode);
        if (store_ && store_->isOpen()) {
            const OplogRecord rec = store_->appendOplog(
                isValidContextSlug(req.contextId) ? req.contextId.trimmed() : QStringLiteral("invalid"),
                QStringLiteral("peer_admission.evaluate"),
                req.peerDid.trimmed(),
                decision.admitted ? QStringLiteral("admitted") : QStringLiteral("refused"),
                decision.refusalCodeString,
                QJsonObject{
                    {QStringLiteral("kind"), req.kind.trimmed()},
                    {QStringLiteral("presented_rung"), req.presentedAssuranceRung},
                    {QStringLiteral("context_tier"), Core::privacyTierToString(req.contextPrivacyTier)},
                    {QStringLiteral("message_tier"), Core::privacyTierToString(req.messageTier)},
                    {QStringLiteral("requests_remote_write_or_override"), req.requestsRemoteWriteOrOverride},
                    {QStringLiteral("effective_memory_mode"), memoryAdmissionModeToString(decision.effectiveMemoryMode)},
                    {QStringLiteral("reason"), decision.reason},
                },
                signer
            );
            decision.oplogReceiptId = rec.receiptId;
        }
        return decision;
    };

    auto refuse = [&](AdmissionRefusalCode code, const QString &reason) -> InboundAdmissionDecision {
        InboundAdmissionDecision d;
        d.admitted = false;
        d.refusalCode = code;
        d.reason = reason;
        return recordAndReturn(d);
    };

    if (!isValidContextSlug(req.contextId)) {
        return refuse(AdmissionRefusalCode::InvalidContext, QStringLiteral("Invalid context slug"));
    }
    const QString kind = req.kind.trimmed();
    if (kind.isEmpty()) {
        return refuse(AdmissionRefusalCode::InvalidKind, QStringLiteral("Message kind cannot be empty"));
    }

    // HARD SECURITY INVARIANT: local_only contexts NEVER admit remote write or override!
    if (req.contextPrivacyTier == Core::PrivacyTier::LocalOnly
        && (req.requestsRemoteWriteOrOverride || isRemoteWriteOrOverrideKind(kind))) {
        return refuse(
            AdmissionRefusalCode::LocalOnlyRemoteWriteBlocked,
            QStringLiteral("local_only context never admits remote write or override")
        );
    }

    const std::optional<PeerAdmissionPolicy> pol = getPolicy(req.peerDid, req.contextId);
    if (!pol.has_value()) {
        return refuse(AdmissionRefusalCode::PolicyNotFound, QStringLiteral("No admission policy configured for peer/context"));
    }
    if (!pol->enabled) {
        return refuse(AdmissionRefusalCode::PolicyDisabled, QStringLiteral("Peer admission policy is disabled"));
    }
    if (req.presentedAssuranceRung < pol->minAssuranceRung) {
        return refuse(
            AdmissionRefusalCode::AssuranceRungTooLow,
            QStringLiteral("Presented assurance rung %1 < required %2")
                .arg(req.presentedAssuranceRung)
                .arg(pol->minAssuranceRung)
        );
    }
    if (!pol->admitKinds.contains(kind)) {
        return refuse(
            AdmissionRefusalCode::KindNotAdmitted,
            QStringLiteral("Message kind '%1' is not in peer admit_kinds allowlist").arg(kind)
        );
    }
    if (privacyTierRank(req.messageTier) > privacyTierRank(pol->maxInboundTier)) {
        return refuse(
            AdmissionRefusalCode::TierExceedsCeiling,
            QStringLiteral("Message privacy tier exceeds policy max_inbound_tier")
        );
    }

    InboundAdmissionDecision ok;
    ok.admitted = true;
    ok.refusalCode = AdmissionRefusalCode::None;
    ok.reason = QStringLiteral("Inbound message admitted under peer admission policy");
    ok.effectiveMemoryMode = pol->memoryAdmissionMode;
    // Even for read/notification messages reaching local_only, never index untrusted remote content.
    if (req.contextPrivacyTier == Core::PrivacyTier::LocalOnly
        && ok.effectiveMemoryMode == MemoryAdmissionMode::AdmitIndexed) {
        ok.effectiveMemoryMode = MemoryAdmissionMode::QuarantineUntrusted;
    }
    return recordAndReturn(ok);
}

} // namespace OmarchyKit::AgentMesh
