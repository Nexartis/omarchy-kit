// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/app_identity.hpp"

#include <QFileSystemWatcher>
#include <QList>
#include <QObject>
#include <QPair>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantMap>

namespace OmarchyKit::AgentMesh {

struct HarnessDescriptor {
    QString id;        // "agy", "opencode", "claude", "codex", "pi", "local"
    QString label;
    QString transport; // "acp", "cli", "local"
    bool installed = false;
    bool mcpSupported = false;

    QVariantMap toVariantMap() const;
};

struct OmarchyHostInfo {
    bool isOmarchy = false;
    QString defaultAgent;
    QString defaultLocalModel;
    QStringList installedAgents;
    QStringList acpCapableAgents;
    QList<HarnessDescriptor> harnesses;
    QString dictationBackend;
    QStringList localModels;
    bool mcpCliAvailable = false;
    bool mcpRegistered = false;
    bool legacyMcpRegistered = false;
    QString legacyMcpServerName;

    QVariantMap toVariantMap() const;
};

class OmarchyHostProbe {
public:
    static OmarchyHostInfo probe(
        const Core::AppIdentity &identity = {},
        const QStringList &legacyAppIds = {},
        const QString &mcpServerName = {},
        bool mockMode = false
    );
    static QString readDefaultAgentFile(const QString &path = {});
    static QString harnessDisplayName(const QString &harnessId);
    static QString harnessTransport(const QString &harnessId);

    static QPair<bool, QString> registerMcpServer(
        const QString &selfExecutablePath,
        const Core::AppIdentity &identity = {},
        const QString &mcpServerName = {},
        bool mockMode = false
    );
    static QPair<bool, QString> unregisterMcpServer(
        const Core::AppIdentity &identity = {},
        const QString &mcpServerName = {},
        bool mockMode = false
    );
    static QPair<bool, QString> unregisterStaleMcpServer(
        const QString &serverName,
        bool mockMode = false,
        bool allowCanonicalSelfMatch = false
    );
    static bool shouldRemoveStaleRegistration(
        const QString &registeredCommand,
        const QString &selfExecutablePath,
        bool allowCanonicalSelfMatch = false,
        const QString &transportType = {}
    );
    static bool detectLegacyEnabledRegistration(
        const QString &listOutput,
        const QString &canonicalServerName,
        const QStringList &legacyAppIds,
        const QString &selfExecutablePath,
        QString *legacyServerNameOut = nullptr
    );
    static bool parseAgyMcpListEntry(
        const QString &listOutput,
        const QString &serverName,
        bool *enabledOut = nullptr,
        QString *commandOut = nullptr,
        QString *typeOut = nullptr
    );
};

class OmarchyAgentWatcher : public QObject {
    Q_OBJECT

public:
    explicit OmarchyAgentWatcher(const QString &defaultsDir = {}, QObject *parent = nullptr);

    QString defaultAgent() const { return defaultAgent_; }
    QString defaultLocalModel() const { return defaultLocalModel_; }

signals:
    void changed();

private:
    void reload();

    QString defaultsDir_;
    QString defaultAgent_;
    QString defaultLocalModel_;
    QFileSystemWatcher watcher_;
    QTimer debounce_;
};

} // namespace OmarchyKit::AgentMesh
