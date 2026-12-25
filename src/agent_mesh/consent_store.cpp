// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/consent_store.hpp"

#include "omarchy_kit/core/fs_util.hpp"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>

namespace OmarchyKit::AgentMesh {

namespace {

bool isValidDecision(const QString &d) {
    return d == QLatin1String("pending")
        || d == QLatin1String("granted")
        || d == QLatin1String("local_only")
        || d == QLatin1String("revoked");
}

bool isValidMode(const QString &m) {
    return m == QLatin1String("observe")
        || m == QLatin1String("codrive")
        || m == QLatin1String("autopilot");
}

bool readStrictBoolField(const QJsonObject &obj, const QString &key, bool &out, bool defaultVal = false) {
    if (!obj.contains(key)) {
        out = defaultVal;
        return true;
    }
    const QJsonValue v = obj.value(key);
    if (!v.isBool()) {
        return false;
    }
    out = v.toBool();
    return true;
}

bool readStrictOptionalStringField(const QJsonObject &obj, const QString &key, QString &out, const QString &defaultVal = {}) {
    if (!obj.contains(key)) {
        out = defaultVal;
        return true;
    }
    const QJsonValue v = obj.value(key);
    if (!v.isString()) {
        return false;
    }
    out = v.toString();
    return true;
}

AgentConsentRecord makeSafeDenyDefault(const QString &defaultMcpServerName) {
    AgentConsentRecord rec;
    rec.version = 1;
    rec.decision = QStringLiteral("pending");
    rec.defaultMode = QStringLiteral("observe");
    rec.mcpServerName = defaultMcpServerName;
    rec.mcpRegistered = false;
    return rec;
}

} // namespace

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
    const AgentConsentRecord safeDefault = makeSafeDenyDefault(defaultMcpServerName_);
    const auto raw = Core::FsUtil::readOwnedFileStrict(filePath_, /*requireOwnerOnlyMode=*/true, 256 * 1024);
    if (!raw.has_value()) {
        return safeDefault;
    }

    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(*raw, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        return safeDefault;
    }
    const QJsonObject obj = doc.object();
    if (obj.isEmpty()) {
        return safeDefault;
    }

    // Strict schema version check (must be exact integer 1).
    const QJsonValue verVal = obj.value(QStringLiteral("version"));
    if (!verVal.isDouble() || verVal.toDouble(-1.0) != 1.0) {
        return safeDefault;
    }

    const QJsonValue decVal = obj.value(QStringLiteral("decision"));
    const QJsonValue modeVal = obj.value(QStringLiteral("defaultMode"));
    const QJsonValue scopesVal = obj.value(QStringLiteral("scopes"));
    if (!decVal.isString() || !modeVal.isString() || !scopesVal.isObject()) {
        return safeDefault;
    }
    const QString decision = decVal.toString();
    const QString defaultMode = modeVal.toString();
    if (!isValidDecision(decision) || !isValidMode(defaultMode)) {
        return safeDefault;
    }

    AgentConsentRecord rec = safeDefault;
    rec.version = 1;
    rec.decision = decision;
    rec.defaultMode = defaultMode;

    const QJsonObject scopes = scopesVal.toObject();
    if (!readStrictBoolField(scopes, QStringLiteral("os_agent_acp"), rec.scopeOsAgentAcp)
        || !readStrictBoolField(scopes, QStringLiteral("external_mcp_register"), rec.scopeExternalMcpRegister)
        || !readStrictBoolField(scopes, QStringLiteral("live_telemetry_spotlight"), rec.scopeLiveTelemetrySpotlight)
        || !readStrictBoolField(scopes, QStringLiteral("safe_local_writes"), rec.scopeSafeLocalWrites)) {
        return safeDefault;
    }

    if (!readStrictOptionalStringField(obj, QStringLiteral("preferredHarness"), rec.preferredHarness)
        || !readStrictOptionalStringField(obj, QStringLiteral("preferredModel"), rec.preferredModel)
        || !readStrictOptionalStringField(obj, QStringLiteral("mcpServerName"), rec.mcpServerName, defaultMcpServerName_)
        || !readStrictBoolField(obj, QStringLiteral("mcpRegistered"), rec.mcpRegistered, false)
        || !readStrictOptionalStringField(obj, QStringLiteral("updatedAt"), rec.updatedAt)) {
        return safeDefault;
    }

    if (rec.mcpServerName.trimmed().isEmpty()) {
        rec.mcpServerName = defaultMcpServerName_;
    }

    // Defense-in-depth: non-granted records never expose active scopes.
    if (rec.decision != QLatin1String("granted")) {
        rec.scopeOsAgentAcp = false;
        rec.scopeExternalMcpRegister = false;
        rec.scopeLiveTelemetrySpotlight = false;
        rec.scopeSafeLocalWrites = false;
    }
    return rec;
}

std::optional<AgentConsentRecord> ConsentStore::tryWrite(AgentConsentRecord record, QString *errorOut) const {
    record.version = 1;
    if (!isValidDecision(record.decision)) {
        record.decision = QStringLiteral("pending");
    }
    if (!isValidMode(record.defaultMode)) {
        record.defaultMode = QStringLiteral("observe");
    }
    if (record.decision != QLatin1String("granted")) {
        record.scopeOsAgentAcp = false;
        record.scopeExternalMcpRegister = false;
        record.scopeLiveTelemetrySpotlight = false;
        record.scopeSafeLocalWrites = false;
    }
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

    QString writeErr;
    if (!Core::FsUtil::writeAtomicFile(
            filePath_,
            QJsonDocument(root).toJson(QJsonDocument::Indented),
            /*ownerOnly=*/true,
            &writeErr)) {
        if (errorOut) {
            *errorOut = writeErr.isEmpty() ? QStringLiteral("consent_write_failed") : writeErr;
        }
        return std::nullopt;
    }
    return record;
}

AgentConsentRecord ConsentStore::write(AgentConsentRecord record, bool *okOut, QString *errorOut) const {
    const auto written = tryWrite(std::move(record), errorOut);
    if (!written.has_value()) {
        if (okOut) *okOut = false;
        return makeSafeDenyDefault(defaultMcpServerName_);
    }
    if (okOut) *okOut = true;
    return *written;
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
    rec.defaultMode = isValidMode(defaultMode) ? defaultMode : QStringLiteral("observe");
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
    AgentConsentRecord rec = makeSafeDenyDefault(defaultMcpServerName_);
    rec.decision = QStringLiteral("local_only");
    rec.defaultMode = QStringLiteral("observe");
    return write(rec);
}

AgentConsentRecord ConsentStore::revoke() const {
    AgentConsentRecord rec = makeSafeDenyDefault(defaultMcpServerName_);
    rec.decision = QStringLiteral("revoked");
    rec.defaultMode = QStringLiteral("observe");
    rec.mcpRegistered = false;
    return write(rec);
}

} // namespace OmarchyKit::AgentMesh
