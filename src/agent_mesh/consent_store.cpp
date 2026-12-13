// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/consent_store.hpp"

#include "omarchy_kit/core/fs_util.hpp"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>

namespace OmarchyKit::AgentMesh {

QVariantMap AgentConsentRecord::toVariantMap() const {
    return {
        {QStringLiteral("version"), version},
        {QStringLiteral("decision"), decision},
        {QStringLiteral("defaultMode"), defaultMode},
        {QStringLiteral("preferredHarness"), preferredHarness},
        {QStringLiteral("preferredModel"), preferredModel},
        {QStringLiteral("scopeOsAgentAcp"), scopeOsAgentAcp},
        {QStringLiteral("scopeExternalMcpRegister"), scopeExternalMcpRegister},
        {QStringLiteral("scopeLiveTelemetrySpotlight"), scopeLiveTelemetrySpotlight},
        {QStringLiteral("scopeSafeLocalWrites"), scopeSafeLocalWrites},
        {QStringLiteral("mcpServerName"), mcpServerName},
        {QStringLiteral("mcpRegistered"), mcpRegistered},
        {QStringLiteral("updatedAt"), updatedAt},
    };
}

ConsentStore::ConsentStore(const QString &configDir, const QString &defaultMcpServerName)
    : filePath_(configDir + QStringLiteral("/agent-os-consent.json")),
      defaultMcpServerName_(defaultMcpServerName.trimmed().isEmpty() ? QStringLiteral("omarchy-app") : defaultMcpServerName.trimmed()) {}

AgentConsentRecord ConsentStore::read() const {
    AgentConsentRecord rec;
    rec.mcpServerName = defaultMcpServerName_;
    const auto raw = Core::FsUtil::readOwnedFileStrict(filePath_, /*requireOwnerOnlyMode=*/true, 256 * 1024);
    if (!raw.has_value()) {
        return rec;
    }
    const QJsonObject obj = QJsonDocument::fromJson(*raw).object();
    if (obj.isEmpty()) {
        return rec;
    }

    rec.version = 1;
    rec.decision = obj.value(QStringLiteral("decision")).toString(QStringLiteral("pending"));
    rec.defaultMode = obj.value(QStringLiteral("defaultMode")).toString(QStringLiteral("codrive"));
    rec.preferredHarness = obj.value(QStringLiteral("preferredHarness")).toString();
    rec.preferredModel = obj.value(QStringLiteral("preferredModel")).toString();
    const QJsonObject scopes = obj.value(QStringLiteral("scopes")).toObject();
    rec.scopeOsAgentAcp = scopes.value(QStringLiteral("os_agent_acp")).toBool(false);
    rec.scopeExternalMcpRegister = scopes.value(QStringLiteral("external_mcp_register")).toBool(false);
    rec.scopeLiveTelemetrySpotlight = scopes.value(QStringLiteral("live_telemetry_spotlight")).toBool(false);
    rec.scopeSafeLocalWrites = scopes.value(QStringLiteral("safe_local_writes")).toBool(false);
    rec.mcpServerName = obj.value(QStringLiteral("mcpServerName")).toString(defaultMcpServerName_);
    rec.mcpRegistered = obj.value(QStringLiteral("mcpRegistered")).toBool(false);
    rec.updatedAt = obj.value(QStringLiteral("updatedAt")).toString();
    return rec;
}

AgentConsentRecord ConsentStore::write(AgentConsentRecord record) const {
    record.version = 1;
    if (record.mcpServerName.trimmed().isEmpty()) {
        record.mcpServerName = defaultMcpServerName_;
    }
    record.updatedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);

    QJsonObject scopes{
        {QStringLiteral("os_agent_acp"), record.scopeOsAgentAcp},
        {QStringLiteral("external_mcp_register"), record.scopeExternalMcpRegister},
        {QStringLiteral("live_telemetry_spotlight"), record.scopeLiveTelemetrySpotlight},
        {QStringLiteral("safe_local_writes"), record.scopeSafeLocalWrites},
    };

    QJsonObject root{
        {QStringLiteral("version"), record.version},
        {QStringLiteral("decision"), record.decision},
        {QStringLiteral("defaultMode"), record.defaultMode},
        {QStringLiteral("preferredHarness"), record.preferredHarness},
        {QStringLiteral("preferredModel"), record.preferredModel},
        {QStringLiteral("scopes"), scopes},
        {QStringLiteral("mcpServerName"), record.mcpServerName},
        {QStringLiteral("mcpRegistered"), record.mcpRegistered},
        {QStringLiteral("updatedAt"), record.updatedAt},
    };

    Core::FsUtil::writeAtomicFile(filePath_, QJsonDocument(root).toJson(QJsonDocument::Indented), /*ownerOnly=*/true);
    return record;
}

AgentConsentRecord ConsentStore::grant(
    const QString &defaultMode,
    bool scopeAcp,
    bool scopeMcp,
    bool scopeTelemetry,
    bool scopeSafeWrites,
    const QString &preferredHarness,
    bool mcpRegistered,
    const QString &preferredModel,
    const QString &mcpServerName
) const {
    AgentConsentRecord rec = read();
    rec.decision = QStringLiteral("granted");
    rec.defaultMode = defaultMode.isEmpty() ? QStringLiteral("codrive") : defaultMode;
    rec.scopeOsAgentAcp = scopeAcp;
    rec.scopeExternalMcpRegister = scopeMcp;
    rec.scopeLiveTelemetrySpotlight = scopeTelemetry;
    rec.scopeSafeLocalWrites = scopeSafeWrites;
    if (!preferredHarness.isEmpty()) {
        rec.preferredHarness = preferredHarness;
    }
    if (!preferredModel.isEmpty()) {
        rec.preferredModel = preferredModel;
    }
    if (!mcpServerName.isEmpty()) {
        rec.mcpServerName = mcpServerName;
    }
    rec.mcpRegistered = mcpRegistered;
    return write(rec);
}

AgentConsentRecord ConsentStore::setLocalOnly() const {
    AgentConsentRecord rec;
    rec.mcpServerName = defaultMcpServerName_;
    rec.decision = QStringLiteral("local_only");
    rec.defaultMode = QStringLiteral("observe");
    return write(rec);
}

AgentConsentRecord ConsentStore::revoke() const {
    AgentConsentRecord rec;
    rec.mcpServerName = defaultMcpServerName_;
    rec.decision = QStringLiteral("revoked");
    rec.defaultMode = QStringLiteral("observe");
    rec.mcpRegistered = false;
    return write(rec);
}

} // namespace OmarchyKit::AgentMesh
