// SPDX-License-Identifier: MIT
#pragma once

#include <QString>
#include <QVariantMap>

#include <optional>

namespace OmarchyKit::AgentMesh {

struct AgentConsentRecord {
    int version = 1;
    QString decision = QStringLiteral("pending");    // "pending" | "granted" | "local_only" | "revoked"
    QString defaultMode = QStringLiteral("observe"); // "observe" | "codrive" | "autopilot"
    QString preferredHarness;
    QString preferredModel;
    bool scopeOsAgentAcp = false;
    bool scopeExternalMcpRegister = false;
    bool scopeLiveTelemetrySpotlight = false;
    bool scopeSafeLocalWrites = false;
    QString mcpServerName;
    bool mcpRegistered = false;
    QString updatedAt;

    bool isGranted() const { return decision == QLatin1String("granted"); }
    bool isDecided() const { return decision != QLatin1String("pending"); }
    QVariantMap toVariantMap() const;
};

class ConsentStore {
public:
    explicit ConsentStore(
        const QString &configDir,
        const QString &defaultMcpServerName = QStringLiteral("omarchy-app")
    );

    QString filePath() const { return filePath_; }
    AgentConsentRecord read() const;
    std::optional<AgentConsentRecord> tryWrite(AgentConsentRecord record, QString *errorOut = nullptr) const;
    AgentConsentRecord write(AgentConsentRecord record, bool *okOut = nullptr, QString *errorOut = nullptr) const;
    AgentConsentRecord grant(
        const QString &defaultMode,
        bool scopeAcp,
        bool scopeMcp,
        bool scopeTelemetry,
        bool scopeSafeWrites,
        const QString &preferredHarness = {},
        bool mcpRegistered = false,
        const QString &preferredModel = {},
        const QString &mcpServerName = {}
    ) const;
    AgentConsentRecord setLocalOnly() const;
    AgentConsentRecord revoke() const;

private:
    QString filePath_;
    QString defaultMcpServerName_;
};

} // namespace OmarchyKit::AgentMesh
