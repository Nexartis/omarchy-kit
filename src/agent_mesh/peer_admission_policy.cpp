// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/peer_admission_policy.hpp"

#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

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

QString sanitizeBoundedString(const QString &raw, int maxChars) {
    // First bound raw length to avoid quadratic work on huge inputs, then escape & re-bound.
    const int preLimit = std::max(64, maxChars * 2);
    const QString clipped = raw.size() > preLimit ? raw.left(preLimit) : raw;
    QString escaped = Core::PrivacyRedactor::escapeUntrustedTags(clipped);
    if (escaped.size() > maxChars) {
        escaped.truncate(maxChars);
        // Avoid leaving a dangling high surrogate at the end.
        if (!escaped.isEmpty() && escaped.at(escaped.size() - 1).isHighSurrogate()) {
            escaped.chop(1);
        }
    }
    return escaped;
}

QJsonValue sanitizeNestedValue(const QJsonValue &val, int depth, int maxStrChars) {
    if (val.isString()) {
        return QJsonValue(sanitizeBoundedString(val.toString(), maxStrChars));
    }
    if (val.isBool() || val.isDouble() || val.isNull()) {
        return val;
    }
    if (depth >= 2) {
        return QJsonValue(QJsonValue::Undefined);
    }
    if (val.isArray()) {
        QJsonArray out;
        const QJsonArray arr = val.toArray();
        const qsizetype limit = std::min<qsizetype>(arr.size(), InboundSchemaFilter::kMaxArrayItems);
        for (qsizetype i = 0; i < limit; ++i) {
            const QJsonValue sv = sanitizeNestedValue(arr.at(i), depth + 1, maxStrChars);
            if (!sv.isUndefined()) {
                out.append(sv);
            }
        }
        return out;
    }
    if (val.isObject()) {
        QJsonObject out;
        const QJsonObject obj = val.toObject();
        QStringList keys = obj.keys();
        std::sort(keys.begin(), keys.end());
        int kept = 0;
        for (const QString &k : keys) {
            if (kept >= InboundSchemaFilter::kMaxMetadataKeys) {
                break;
            }
            const QString cleanKey = sanitizeBoundedString(k.trimmed(), 64);
            if (cleanKey.isEmpty()) {
                continue;
            }
            const QJsonValue sv = sanitizeNestedValue(obj.value(k), depth + 1, maxStrChars);
            if (!sv.isUndefined()) {
                out.insert(cleanKey, sv);
                ++kept;
            }
        }
        return out;
    }
    return QJsonValue(QJsonValue::Undefined);
}

QString truncateStringToFitBytes(const QJsonObject &base, const QString &key, const QString &value, int maxBytes) {
    int lo = 0;
    int hi = static_cast<int>(value.size());
    QString best;
    while (lo <= hi) {
        const int mid = lo + (hi - lo) / 2;
        QString candidate = value.left(mid);
        if (!candidate.isEmpty() && candidate.at(candidate.size() - 1).isHighSurrogate()) {
            candidate.chop(1);
        }
        QJsonObject probe = base;
        probe.insert(key, candidate);
        const qsizetype bytes = QJsonDocument(probe).toJson(QJsonDocument::Compact).size();
        if (bytes <= maxBytes) {
            best = candidate;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return best;
}

} // namespace

QStringList InboundSchemaFilter::allowedKeysForKind(const QString &kind) {
    const QString k = kind.trimmed().toLower();
    if (k == QLatin1String("message")) {
        return {
            QStringLiteral("msg"),
            QStringLiteral("body"),
            QStringLiteral("text"),
            QStringLiteral("subject"),
            QStringLiteral("topic"),
            QStringLiteral("summary"),
            QStringLiteral("thread_title"),
            QStringLiteral("metadata"),
            QStringLiteral("id"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("notification")) {
        return {
            QStringLiteral("title"),
            QStringLiteral("body"),
            QStringLiteral("text"),
            QStringLiteral("summary"),
            QStringLiteral("level"),
            QStringLiteral("category"),
            QStringLiteral("id"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("status")) {
        return {
            QStringLiteral("state"),
            QStringLiteral("status"),
            QStringLiteral("message"),
            QStringLiteral("summary"),
            QStringLiteral("progress"),
            QStringLiteral("id"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("note")) {
        return {
            QStringLiteral("title"),
            QStringLiteral("body"),
            QStringLiteral("text"),
            QStringLiteral("summary"),
            QStringLiteral("tags"),
            QStringLiteral("id"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("ack")) {
        return {
            QStringLiteral("message_id"),
            QStringLiteral("id"),
            QStringLiteral("status"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("summary")) {
        return {
            QStringLiteral("title"),
            QStringLiteral("summary"),
            QStringLiteral("text"),
            QStringLiteral("body"),
            QStringLiteral("id"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("presence")) {
        return {
            QStringLiteral("state"),
            QStringLiteral("status"),
            QStringLiteral("activity"),
            QStringLiteral("timestamp"),
        };
    }
    if (k == QLatin1String("vault_pointer")) {
        return {
            QStringLiteral("bundle_id"),
            QStringLiteral("chunk_size_bytes"),
            QStringLiteral("cipher_suite"),
            QStringLiteral("ciphertext_merkle_sha256"),
            QStringLiteral("cubi_domain"),
            QStringLiteral("expires_at"),
            QStringLiteral("grant_url"),
            QStringLiteral("item_count"),
            QStringLiteral("manifest_sha256"),
            QStringLiteral("ocme_private_ref"),
            QStringLiteral("schema"),
            QStringLiteral("summary_label"),
            QStringLiteral("total_chunks"),
            QStringLiteral("total_ciphertext_bytes"),
            QStringLiteral("vault_scope"),
            QStringLiteral("wrapped_dek_b64"),
        };
    }
    if (k == QLatin1String("playlist_handoff")) {
        return {
            QStringLiteral("created_at_utc"),
            QStringLiteral("cubicle_thread_id"),
            QStringLiteral("handoff_id"),
            QStringLiteral("handover_uri"),
            QStringLiteral("idempotency_key"),
            QStringLiteral("intent_brief"),
            QStringLiteral("playlist"),
            QStringLiteral("schema_version"),
            QStringLiteral("source_agent"),
            QStringLiteral("source_app"),
            QStringLiteral("specialist_intent"),
            QStringLiteral("target_agent"),
            QStringLiteral("target_app"),
            QStringLiteral("target_destination"),
        };
    }
    return {
        QStringLiteral("text"),
        QStringLiteral("summary"),
        QStringLiteral("id"),
        QStringLiteral("timestamp"),
    };
}

QJsonObject InboundSchemaFilter::filterPayload(
    const QString &kind,
    const QJsonObject &payload,
    QStringList *strippedKeysOut,
    int maxBytes
) {
    if (strippedKeysOut) {
        strippedKeysOut->clear();
    }
    if (kind.trimmed().toLower() == QLatin1String("playlist_handoff")) {
        // Dedicated fail-closed PlaylistHandoffV1 validator (<=64 KiB, <=100 items,
        // <=20 markers/item, recursive escapeUntrustedTags at all depths — NOT depth-2 truncated).
        const auto validated = Crypto::PlaylistHandoffV1::fromJson(payload);
        if (!validated.has_value()) {
            if (strippedKeysOut) {
                QStringList allKeys = payload.keys();
                std::sort(allKeys.begin(), allKeys.end());
                *strippedKeysOut = allKeys;
            }
            return QJsonObject{};
        }
        return validated->toJson();
    }
    const int budget = std::clamp(
        maxBytes > 0 ? maxBytes : kDefaultMaxPayloadBytes,
        kMinMaxPayloadBytes,
        kMaxAllowedPayloadBytes
    );
    const int strCap = std::min(kMaxStringChars, budget);
    const QStringList allowed = allowedKeysForKind(kind);

    QStringList keys = payload.keys();
    std::sort(keys.begin(), keys.end());

    QJsonObject out;
    for (const QString &key : keys) {
        if (!allowed.contains(key)) {
            if (strippedKeysOut) {
                strippedKeysOut->append(key);
            }
            continue;
        }

        const QJsonValue rawVal = payload.value(key);
        QJsonValue sanitized;
        if (key == QLatin1String("metadata")) {
            if (!rawVal.isObject()) {
                if (strippedKeysOut) {
                    strippedKeysOut->append(key);
                }
                continue;
            }
            sanitized = sanitizeNestedValue(rawVal, 1, std::min(kMaxMetadataStringChars, strCap));
        } else if (key == QLatin1String("tags")) {
            if (!rawVal.isArray()) {
                if (strippedKeysOut) {
                    strippedKeysOut->append(key);
                }
                continue;
            }
            QJsonArray cleanTags;
            const QJsonArray arr = rawVal.toArray();
            const qsizetype limit = std::min<qsizetype>(arr.size(), kMaxArrayItems);
            for (qsizetype i = 0; i < limit; ++i) {
                if (arr.at(i).isString()) {
                    cleanTags.append(sanitizeBoundedString(arr.at(i).toString(), std::min(128, strCap)));
                }
            }
            sanitized = cleanTags;
        } else if (rawVal.isString()) {
            sanitized = QJsonValue(sanitizeBoundedString(rawVal.toString(), strCap));
        } else if (rawVal.isBool() || rawVal.isDouble() || rawVal.isNull()) {
            sanitized = rawVal;
        } else {
            // Non-primitive unexpected nested structures on scalar fields are stripped fail-closed.
            if (strippedKeysOut) {
                strippedKeysOut->append(key);
            }
            continue;
        }

        if (sanitized.isUndefined()) {
            if (strippedKeysOut) {
                strippedKeysOut->append(key);
            }
            continue;
        }

        QJsonObject probe = out;
        probe.insert(key, sanitized);
        if (QJsonDocument(probe).toJson(QJsonDocument::Compact).size() <= budget) {
            out = std::move(probe);
        } else if (sanitized.isString()) {
            const QString fitted = truncateStringToFitBytes(out, key, sanitized.toString(), budget);
            QJsonObject fittedProbe = out;
            fittedProbe.insert(key, fitted);
            if (!fitted.isEmpty() && QJsonDocument(fittedProbe).toJson(QJsonDocument::Compact).size() <= budget) {
                out = std::move(fittedProbe);
            } else if (strippedKeysOut) {
                strippedKeysOut->append(key);
            }
        } else if (strippedKeysOut) {
            strippedKeysOut->append(key);
        }
    }

    return out;
}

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

bool PeerAdmissionPolicyStore::isLocalOnlySafeReadKind(const QString &kind) {
    const QString k = kind.trimmed().toLower();
    for (const char *safe : kLocalOnlySafeReadKinds) {
        if (k == QLatin1String(safe)) {
            return true;
        }
    }
    return false;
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

    // HARD SECURITY INVARIANT: local_only contexts NEVER admit remote write, override,
    // or any kind outside the explicit `kLocalOnlySafeReadKinds` allowlist!
    if (req.contextPrivacyTier == Core::PrivacyTier::LocalOnly
        && (req.requestsRemoteWriteOrOverride
            || isRemoteWriteOrOverrideKind(kind)
            || !isLocalOnlySafeReadKind(kind))) {
        return refuse(
            AdmissionRefusalCode::LocalOnlyRemoteWriteBlocked,
            QStringLiteral("local_only context only admits safe read-only kinds and never admits remote write or override")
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
    // Vault pointers carry untrusted labels/URLs and are always quarantined from direct LLM memory.
    // Playlist handoffs ALWAYS carry untrusted multi-depth metadata and are ALWAYS QuarantineUntrusted.
    if (kind == QLatin1String("playlist_handoff")) {
        ok.effectiveMemoryMode = MemoryAdmissionMode::QuarantineUntrusted;
    } else if ((req.contextPrivacyTier == Core::PrivacyTier::LocalOnly
                || kind == QLatin1String("vault_pointer"))
               && ok.effectiveMemoryMode == MemoryAdmissionMode::AdmitIndexed) {
        ok.effectiveMemoryMode = MemoryAdmissionMode::QuarantineUntrusted;
    }
    return recordAndReturn(ok);
}

} // namespace OmarchyKit::AgentMesh
