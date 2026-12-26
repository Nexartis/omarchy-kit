// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/collab_metadata.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"

#include <QJsonArray>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <cmath>
#include <initializer_list>

namespace OmarchyKit::AgentMesh {
namespace {

constexpr auto profileSchema = "omarchy.agent-collab-profile/v1";
constexpr auto catalogSchema = "omarchy.toolbench-catalog/v1";
constexpr auto bannerSchema = "omarchy.cubicle-thread-banner/v1";
constexpr int maxInstructions = 4096;
constexpr int maxItems = 100;

std::nullopt_t invalid(QString *errorOut, const char *field) {
    if (errorOut) *errorOut = QStringLiteral("Invalid collaboration metadata: ") + QLatin1String(field);
    return std::nullopt;
}

bool exactKeys(const QJsonObject &obj, std::initializer_list<const char *> fields) {
    return obj.size() == static_cast<qsizetype>(fields.size())
        && std::all_of(fields.begin(), fields.end(), [&](const char *key) {
            return obj.contains(QLatin1String(key));
        });
}

bool matches(const QString &value, std::initializer_list<const char *> allowed) {
    return std::any_of(allowed.begin(), allowed.end(), [&](const char *option) {
        return value == QLatin1String(option);
    });
}

bool targetApp(const QString &value) {
    return matches(value, {"squircle", "open-creator-studio", "showrunner-media-studio", "omarchy-rocks"});
}

bool identifier(const QString &value, int limit) {
    static const QRegularExpression pattern(QStringLiteral(R"(\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z)"));
    return value.size() <= limit && pattern.match(value).hasMatch();
}

// Agent OS v1 measures UTF-16 units before and after escaping. Its invisible
// set includes all of U+2060..U+206F and it escapes nested delimiters separately.
bool readText(const QJsonValue &value, QString &out, int limit, bool multiline = false, bool allowEmpty = false) {
    if (!value.isString()) return false;
    const QString raw = value.toString();
    if (raw.size() > limit || !raw.isValidUtf16()) return false;
    for (const QChar c : raw) {
        const auto code = c.unicode();
        if (multiline && (code == 9 || code == 10 || code == 13)) continue;
        if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return false;
    }

    static const QRegularExpression invisible(QStringLiteral("[\u2060-\u206f]"));
    // Agent OS uses ECMAScript /i without /u. Unicode case folding would also
    // rewrite text containing a long s (U+017F), unlike either v1 owner.
    static const QString tag = QStringLiteral(
        R"(<(?:[\s\p{Z}]*(/))?[\s\p{Z}]*[uU][nN][tT][rR][uU][sS][tT][eE][dD]\b)");
    static const QRegularExpression closed(tag + QStringLiteral("([^<>]*)>"));
    static const QRegularExpression fragment(tag);
    out = Core::PrivacyRedactor::stripInvisibleControls(raw)
        .remove(invisible)
        .replace(closed, QStringLiteral("&lt;\\1untrusted\\2&gt;"))
        .replace(fragment, QStringLiteral("&lt;\\1untrusted"));
    return out.size() <= limit && (allowEmpty || !out.trimmed().isEmpty());
}

std::optional<QJsonValue> cleanOverride(const QJsonValue &value, int depth) {
    if (depth > 4) return std::nullopt;
    if (value.isNull() || value.isBool() || (value.isDouble() && std::isfinite(value.toDouble()))) {
        return value;
    }
    if (value.isString()) {
        QString clean;
        if (!readText(value, clean, maxInstructions, true, true)) return std::nullopt;
        return QJsonValue(clean);
    }
    if (value.isArray()) {
        const auto items = value.toArray();
        if (items.size() > 64) return std::nullopt;
        QJsonArray result;
        for (const auto &item : items) {
            const auto clean = cleanOverride(item, depth + 1);
            if (!clean) return std::nullopt;
            result.append(*clean);
        }
        return QJsonValue(result);
    }
    if (!value.isObject()) return std::nullopt;
    const auto fields = value.toObject();
    if (fields.size() > 64) return std::nullopt;
    QJsonObject result;
    for (auto it = fields.constBegin(); it != fields.constEnd(); ++it) {
        const QString key = it.key();
        QString checked;
        if (matches(key, {"__proto__", "constructor", "prototype"})
            || !readText(key, checked, 128) || checked != key) return std::nullopt;
        const auto clean = cleanOverride(it.value(), depth + 1);
        if (!clean) return std::nullopt;
        result.insert(key, *clean);
    }
    return QJsonValue(result);
}

bool readTool(const QJsonObject &obj, ToolbenchToolV1 &tool) {
    if (!exactKeys(obj, {"name", "label", "group", "description", "risk_tier",
                         "supports_dry_run", "enabled", "taint_blocked"})) return false;
    tool.name = obj.value("name").toString();
    tool.group = obj.value("group").toString();
    tool.riskTier = obj.value("risk_tier").toString();
    if (!identifier(tool.name, 128) || !identifier(tool.group, 64)
        || !matches(tool.riskTier, {"read", "write", "publish", "system"})
        || !readText(obj.value("label"), tool.label, 160)
        || !readText(obj.value("description"), tool.description, 1024, true)
        || !obj.value("supports_dry_run").isBool() || !obj.value("enabled").isBool()
        || !obj.value("taint_blocked").isBool()) return false;
    tool.supportsDryRun = obj.value("supports_dry_run").toBool();
    tool.enabled = obj.value("enabled").toBool();
    tool.taintBlocked = obj.value("taint_blocked").toBool();
    return true;
}

bool readSummary(QJsonObject obj, CubiclePendingHandoffSummaryV1 &summary) {
    static const QRegularExpression id(QStringLiteral(R"(\Apho_[a-f0-9]{32}\z)"));
    static const QRegularExpression uri(QStringLiteral(R"(\Aauris://handover/ho_[a-f0-9]{32}\z)"));
    if (obj.contains("handover_uri")) {
        const QString value = obj.take("handover_uri").toString();
        if (!uri.match(value).hasMatch()) return false;
        summary.handoverUri = value;
    }
    if (!exactKeys(obj, {"handoff_id", "source_app", "source_agent", "playlist_title", "item_count",
                         "total_bytes", "specialist_intent", "untrusted"})) return false;
    summary.handoffId = obj.value("handoff_id").toString();
    summary.sourceApp = obj.value("source_app").toString();
    summary.sourceAgent = obj.value("source_agent").toString();
    summary.specialistIntent = obj.value("specialist_intent").toString();
    summary.itemCount = obj.value("item_count").toInteger(-1);
    summary.totalBytes = obj.value("total_bytes").toInteger(-1);
    return obj.value("untrusted").toBool() && id.match(summary.handoffId).hasMatch()
        && targetApp(summary.sourceApp) && identifier(summary.sourceAgent, 64)
        && readText(obj.value("playlist_title"), summary.playlistTitle, 256)
        && summary.itemCount >= 0 && summary.itemCount <= maxItems
        && summary.totalBytes >= 0 && summary.totalBytes <= Crypto::JcsCanonicalizer::kMaxSafeInteger
        && matches(summary.specialistIntent, {"master_video_dj_set", "trim_and_bumper",
            "generate_visuals_and_covers", "prepare_creator_upload", "assemble_show_wheel", "custom_review"});
}

} // namespace

std::optional<AgentCollabProfileV1> AgentCollabProfileV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!exactKeys(obj, {"schema_version", "app_id", "persona_id", "persona_label", "role_preset",
                         "autonomy_level", "privacy_level", "receipt_depth", "harness_id", "model_id",
                         "reasoning_effort", "communication", "custom_instructions", "workspace_overrides"})
        || obj.value("schema_version").toString() != QLatin1String(profileSchema)) {
        return invalid(errorOut, "agent_collab_profile schema");
    }

    AgentCollabProfileV1 profile;
    profile.appId = obj.value("app_id").toString();
    profile.personaId = obj.value("persona_id").toString();
    profile.rolePreset = obj.value("role_preset").toString();
    profile.autonomyLevel = obj.value("autonomy_level").toString();
    profile.privacyLevel = obj.value("privacy_level").toString();
    profile.receiptDepth = obj.value("receipt_depth").toString();
    profile.harnessId = obj.value("harness_id").toString();
    profile.modelId = obj.value("model_id").toString();
    profile.reasoningEffort = obj.value("reasoning_effort").toString();
    if (!targetApp(profile.appId) || !identifier(profile.personaId, 128)
        || !identifier(profile.harnessId, 128) || !identifier(profile.modelId, 128)
        || !matches(profile.rolePreset, {"curator", "mastering_engineer", "creative_director",
                                         "showrunner", "reviewer", "operator", "custom"})
        || !matches(profile.autonomyLevel, {"observe", "codrive", "autopilot"})
        || !matches(profile.privacyLevel, {"strict", "standard", "permissive"})
        || !matches(profile.receiptDepth, {"L1", "L2", "L3"})
        || !matches(profile.reasoningEffort, {"low", "medium", "high", "xhigh"})
        || !readText(obj.value("persona_label"), profile.personaLabel, 160)
        || !readText(obj.value("custom_instructions"), profile.customInstructions, maxInstructions, true, true)) {
        return invalid(errorOut, "agent_collab_profile");
    }

    const auto comm = obj.value("communication").toObject();
    auto &fields = profile.communication;
    if (!exactKeys(comm, {"technical_depth", "detail_level", "evidence_detail", "tone", "action_style"})
        || !readText(comm.value("technical_depth"), fields.technicalDepth, 64)
        || !readText(comm.value("detail_level"), fields.detailLevel, 64)
        || !readText(comm.value("evidence_detail"), fields.evidenceDetail, 64)
        || !readText(comm.value("tone"), fields.tone, 64)
        || !readText(comm.value("action_style"), fields.actionStyle, 64)) {
        return invalid(errorOut, "communication");
    }

    const auto overrides = obj.value("workspace_overrides");
    if (!overrides.isObject()) return invalid(errorOut, "workspace_overrides");
    const auto clean = cleanOverride(overrides, 0);
    if (!clean) return invalid(errorOut, "workspace_overrides");
    profile.workspaceOverrides = clean->toObject();
    return profile;
}

std::optional<ToolbenchCatalogV1> ToolbenchCatalogV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    ToolbenchCatalogV1 catalog;
    catalog.appId = obj.value("app_id").toString();
    catalog.agentId = obj.value("agent_id").toString();
    const auto entries = obj.value("tools").toArray();
    if (!exactKeys(obj, {"schema_version", "app_id", "agent_id", "specialty_title", "tools"})
        || obj.value("schema_version").toString() != QLatin1String(catalogSchema)
        || !targetApp(catalog.appId) || !identifier(catalog.agentId, 64)
        || !readText(obj.value("specialty_title"), catalog.specialtyTitle, 256)
        || !obj.value("tools").isArray() || entries.size() > 256) {
        return invalid(errorOut, "toolbench_catalog");
    }

    QSet<QString> names;
    for (const auto &entry : entries) {
        ToolbenchToolV1 tool;
        if (!readTool(entry.toObject(), tool) || names.contains(tool.name)) {
            return invalid(errorOut, "tools");
        }
        names.insert(tool.name);
        catalog.tools.append(tool);
    }
    return catalog;
}

std::optional<CubicleThreadBannerV1> CubicleThreadBannerV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    static const QRegularExpression thread(QStringLiteral(R"(\Athr_[A-Za-z0-9_-]{8,64}\z)"));
    CubicleThreadBannerV1 banner;
    banner.threadId = obj.value("thread_id").toString();
    banner.contextSlug = obj.value("context_slug").toString();
    banner.attentionLevel = obj.value("attention_level").toString();
    banner.privacyTier = obj.value("privacy_tier").toString();
    const auto pending = obj.value("pending_handoffs").toArray();
    if (!exactKeys(obj, {"schema_version", "thread_id", "context_slug", "attention_level",
                         "privacy_tier", "pending_handoffs"})
        || obj.value("schema_version").toString() != QLatin1String(bannerSchema)
        || !thread.match(banner.threadId).hasMatch() || !identifier(banner.contextSlug, 64)
        || !matches(banner.attentionLevel, {"T0", "T1", "T2", "T3"})
        || !matches(banner.privacyTier, {"standard", "confidential", "local_only", "existence_hidden"})
        || !obj.value("pending_handoffs").isArray() || pending.size() > maxItems
        || (!pending.isEmpty() && !matches(banner.privacyTier, {"standard", "confidential"}))) {
        return invalid(errorOut, "cubicle_thread_banner");
    }

    QSet<QString> ids;
    for (const auto &entry : pending) {
        CubiclePendingHandoffSummaryV1 summary;
        if (!readSummary(entry.toObject(), summary) || ids.contains(summary.handoffId)) {
            return invalid(errorOut, "pending_handoffs");
        }
        ids.insert(summary.handoffId);
        banner.pendingHandoffs.append(summary);
    }
    return banner;
}

QJsonObject AgentCollabCommunicationV1::toJson() const {
    return {{"technical_depth", technicalDepth}, {"detail_level", detailLevel},
            {"evidence_detail", evidenceDetail}, {"tone", tone}, {"action_style", actionStyle}};
}

QJsonObject AgentCollabProfileV1::toJson() const {
    return {{"schema_version", profileSchema}, {"app_id", appId}, {"persona_id", personaId},
            {"persona_label", personaLabel}, {"role_preset", rolePreset}, {"autonomy_level", autonomyLevel},
            {"privacy_level", privacyLevel}, {"receipt_depth", receiptDepth}, {"harness_id", harnessId},
            {"model_id", modelId}, {"reasoning_effort", reasoningEffort}, {"communication", communication.toJson()},
            {"custom_instructions", customInstructions}, {"workspace_overrides", workspaceOverrides}};
}

QJsonObject ToolbenchToolV1::toJson() const {
    return {{"name", name}, {"label", label}, {"group", group}, {"description", description},
            {"risk_tier", riskTier}, {"supports_dry_run", supportsDryRun},
            {"enabled", enabled}, {"taint_blocked", taintBlocked}};
}

QJsonObject ToolbenchCatalogV1::toJson() const {
    QJsonArray entries;
    for (const auto &tool : tools) entries.append(tool.toJson());
    return {{"schema_version", catalogSchema}, {"app_id", appId}, {"agent_id", agentId},
            {"specialty_title", specialtyTitle}, {"tools", entries}};
}

QJsonObject CubiclePendingHandoffSummaryV1::toJson() const {
    QJsonObject obj{{"handoff_id", handoffId}, {"source_app", sourceApp}, {"source_agent", sourceAgent},
                    {"playlist_title", playlistTitle}, {"item_count", itemCount}, {"total_bytes", totalBytes},
                    {"specialist_intent", specialistIntent}, {"untrusted", untrusted}};
    if (handoverUri) obj.insert("handover_uri", *handoverUri);
    return obj;
}

QJsonObject CubicleThreadBannerV1::toJson() const {
    QJsonArray entries;
    for (const auto &summary : pendingHandoffs) entries.append(summary.toJson());
    return {{"schema_version", bannerSchema}, {"thread_id", threadId}, {"context_slug", contextSlug},
            {"attention_level", attentionLevel}, {"privacy_tier", privacyTier}, {"pending_handoffs", entries}};
}

} // namespace OmarchyKit::AgentMesh
