// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/app_identity.hpp"
#include "omarchy_kit/core/pidfd_process_guard.hpp"
#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QDeadlineTimer>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QVariantList>

#include <functional>

namespace OmarchyKit::AgentMesh {

// Bidirectional JSON-RPC 2.0 ACP v1 client with strict toolPrefix + kDeniedTools
// permission allowlist (ported cleanly from omarchy-rocks).
class AcpClient : public QObject {
    Q_OBJECT

public:
    using OutboundSender = std::function<void(const QJsonObject &msg)>;

    explicit AcpClient(
        const Core::AppIdentity &identity = {},
        const QString &toolPrefix = {},
        const QStringList &legacyServerNames = {},
        QObject *parent = nullptr
    );
    ~AcpClient() override;

    bool isConnected() const { return connected_; }
    int protocolVersion() const { return protocolVersion_; }
    QString sessionId() const { return sessionId_; }
    QString activeHarness() const { return activeHarness_; }
    QString agentName() const { return agentName_; }
    QString agentVersion() const { return agentVersion_; }
    QString tierName() const { return tierName_; }
    QString modelId() const { return modelId_; }
    QString activeMode() const { return modeId_; }
    QVariantList availableModels() const { return availableModels_; }

    // Connect over an external process (`<harness> acp`).
    void connectAsync(
        const QString &harness,
        const QString &workspaceDir,
        const QString &selfExePath,
        const QString &liveOrigin,
        const QString &bearerToken,
        bool mcpAlreadyRegistered,
        const QString &preferredModel = {},
        bool mockMode = false
    );

    // Connect over an in-memory/custom JSON-RPC transport (for AcpServer or Unix sockets).
    void connectTransport(
        OutboundSender sender,
        const QString &workspaceDir = QStringLiteral("."),
        int preferredProtocolVersion = 1
    );

    void feedMessage(const QJsonObject &msg);

    void setModel(const QString &modelId);
    void setMode(const QString &modeId);
    void setConfigOption(const QString &configId, const QString &value);
    void setAllowedHarnesses(const QStringList &harnesses);
    QStringList allowedHarnesses() const { return allowedHarnesses_; }
    void setPrivacyPolicy(
        Core::PrivacyTier tier,
        const QString &privacyLockDir = {},
        bool redactContacts = false
    );
    void cancel();
    void disconnectClient();
    // May shorten the two-minute limit for subsequent prompts.
    void setPromptTimeoutMs(int timeoutMs);
    void sendPrompt(const QString &systemContext, const QString &userMessage);

    // Strict security boundary helper: denies kDeniedTools (run_command, bash, shell, exec,
    // terminal, write_file, edit_file, delete_file, patch_file, run_workflow, invoke_subagent,
    // swarm), rejects untrusted title fallback and dangerous ACP kinds, validates all arg
    // containers/locations/nested MCP server overrides, restricts direct/namespaced tools &
    // call_mcp_tool wrappers to toolPrefix + allowed server names, and anchors read_file
    // exclusively to canonical regular files under MCP schema roots.
    static bool isPermittedToolCall(
        const QJsonObject &toolCall,
        const QString &toolPrefix,
        const QString &mcpServerName,
        const QStringList &legacyServerNames = {}
    );

    static const QStringList &deniedToolNames();

signals:
    void connectedChanged();
    void chunkReceived(const QString &delta);
    void thoughtChunkReceived(const QString &delta);
    void toolCallStarted(const QString &toolTitle);
    void toolCallUpdated(const QJsonObject &update);
    void planUpdated(const QJsonObject &plan);
    void sessionInfoUpdated(const QJsonObject &info);
    void promptCompleted(const QString &fullText);
    // Terminal after dispatch. Clear local turn state without retrying.
    void promptInterrupted(const QString &reason);
    void promptFailed(const QString &error);
    void modeChanged(const QString &modeId);
    void configOptionChanged(const QString &configId, const QString &value);

private:
    using RpcCallback = std::function<void(bool ok, const QJsonValue &result, const QString &error)>;

    void sendRpc(const QString &method, const QJsonObject &params, RpcCallback cb, int timeoutMs = 20000);
    void writeJsonObject(const QJsonObject &obj);
    void handleStdout();
    void handleMessage(const QJsonObject &msg);
    void handleSessionUpdate(const QJsonObject &params);
    void handlePermissionRequest(const QJsonValue &id, const QJsonObject &params);
    void performInitialize(
        const QString &workspaceDir,
        const QString &selfExePath,
        const QString &liveOrigin,
        const QString &bearerToken,
        bool mcpAlreadyRegistered,
        const QString &preferredModel,
        int preferredProtocolVersion
    );

    Core::AppIdentity identity_;
    QString toolPrefix_;
    QStringList legacyServerNames_;
    QStringList allowedHarnesses_{
        QStringLiteral("agy"),
        QStringLiteral("opencode"),
        QStringLiteral("claude"),
        QStringLiteral("codex"),
        QStringLiteral("pi"),
    };
    Core::PrivacyTier privacyTier_ = Core::PrivacyTier::Standard;
    QString privacyLockDir_;
    bool redactContacts_ = false;
    Core::PidfdProcessGuard processGuard_;
    QProcess *proc_ = nullptr;
    OutboundSender customSender_;
    QByteArray readBuf_;
    int nextId_ = 1;
    QHash<int, RpcCallback> pending_;
    int promptTimeoutMs_ = 120000;
    int activePromptId_ = 0;
    int cancelledThroughId_ = 0;
    QDeadlineTimer permissionDeadline_;
    bool connected_ = false;
    bool mockMode_ = false;
    int protocolVersion_ = 0;
    QString sessionId_;
    QString activeHarness_;
    QString agentName_;
    QString agentVersion_;
    QString tierName_;
    QString modelId_;
    QString modeId_ = QStringLiteral("default");
    QVariantList availableModels_;
    QString accumulatedText_;
};

} // namespace OmarchyKit::AgentMesh
