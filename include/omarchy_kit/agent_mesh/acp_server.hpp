// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/cancellation_registry.hpp"

#include <QDeadlineTimer>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QObject>
#include <QString>
#include <QStringList>

#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>

class QIODevice;

namespace OmarchyKit::AgentMesh {

struct AcpSessionState {
    QString sessionId;
    QString cwd;
    QString mode = QStringLiteral("default");
    QString modelId = QStringLiteral("default");
    QHash<QString, QString> configOptions;
    QJsonArray mcpServers;
    int protocolVersion = 1;
};

struct AcpServerInfo {
    QString name = QStringLiteral("omarchy-acp-agent");
    QString version = QStringLiteral("0.1.0");
    QString title = QStringLiteral("Omarchy ACP Agent");
    QStringList supportedModes{QStringLiteral("default"), QStringLiteral("plan"), QStringLiteral("auto")};
    QStringList availableModels{QStringLiteral("default")};
    int permissionTimeoutMs = 120000;
};

// Bidirectional JSON-RPC 2.0 ACP v1 Server.
// Supports `initialize`, `session/new`, `session/prompt`, `session/set_mode`,
// `session/set_config_option`, `session/set_model`, `session/cancel`, plus
// server->client `session/update` notifications and `session/request_permission`.
class AcpServer : public QObject {
    Q_OBJECT

public:
    using ChunkEmitter = std::function<void(const QString &textChunk)>;
    using PermissionRequester = std::function<void(
        const QJsonObject &toolCall,
        const QJsonArray &options,
        std::function<void(bool granted, const QString &optionId)> callback
    )>;
    using PromptHandler = std::function<void(
        const AcpSessionState &session,
        const QJsonArray &promptBlocks,
        const ChunkEmitter &emitChunk,
        const PermissionRequester &requestPermission,
        std::function<void(bool ok, const QString &stopReasonOrError)> finish
    )>;
    using CancellablePromptHandler = std::function<void(
        const AcpSessionState &session,
        const QJsonArray &promptBlocks,
        std::stop_token stopToken,
        const ChunkEmitter &emitChunk,
        const PermissionRequester &requestPermission,
        std::function<void(bool ok, const QString &stopReasonOrError)> finish
    )>;
    using RichUpdateEmitter = std::function<void(
        const QString &sessionId,
        const QString &kind,
        const QJsonObject &payload
    )>;
    using OutboundSender = std::function<void(const QJsonObject &msg)>;

    explicit AcpServer(const AcpServerInfo &info = {}, QObject *parent = nullptr);
    ~AcpServer() override;

    void setPromptHandler(PromptHandler handler);
    void setCancellablePromptHandler(CancellablePromptHandler handler);
    void setRichUpdateEmitter(RichUpdateEmitter emitter);
    void setOutboundSender(OutboundSender sender);
    void attachIoDevices(QIODevice *inputDevice, QIODevice *outputDevice);

    Core::CancellationRegistry &cancellationRegistry() { return cancellationRegistry_; }

    std::optional<AcpSessionState> session(const QString &sessionId) const;
    int negotiatedProtocolVersion() const { return negotiatedProtocolVersion_; }

    // Feed a raw JSON-RPC 2.0 line or parsed object.
    void feedLine(const QByteArray &jsonLine);
    void handleMessage(const QJsonObject &msg);

    // Server -> Client helpers
    void sendSessionUpdate(const QString &sessionId, const QString &kind, const QJsonObject &fields);
    bool sendTypedSessionUpdate(const QString &sessionId, const QString &kind, const QJsonObject &payload);
    void requestPermission(
        const QString &sessionId,
        const QJsonObject &toolCall,
        const QJsonArray &options,
        std::function<void(bool granted, const QString &optionId)> callback
    );

signals:
    void outboundJson(const QJsonObject &msg);
    void sessionCreated(const QString &sessionId);
    void sessionModeChanged(const QString &sessionId, const QString &modeId);
    void sessionConfigChanged(const QString &sessionId, const QString &configId, const QString &value);
    void sessionCancelled(const QString &sessionId);

private:
    struct PendingClientCall {
        QString sessionId;
        QString turnKey;
        QDeadlineTimer deadline;
        std::function<void(bool ok, const QJsonValue &result)> callback;
    };
    struct ActivePromptTurn {
        QString sessionId;
        QJsonValue requestId;
        std::shared_ptr<std::atomic<bool>> finished;
    };

    void sendJson(const QJsonObject &obj);
    void sendResult(const QJsonValue &id, const QJsonValue &result);
    void sendError(const QJsonValue &id, int code, const QString &message);
    void handleInitialize(const QJsonValue &id, const QJsonObject &params);
    void handleSessionNew(const QJsonValue &id, const QJsonObject &params);
    void handleSessionPrompt(const QJsonValue &id, const QJsonObject &params);
    void handleSessionSetMode(const QJsonValue &id, const QJsonObject &params);
    void handleSessionSetConfigOption(const QJsonValue &id, const QJsonObject &params);
    void handleSessionSetModel(const QJsonValue &id, const QJsonObject &params);
    void handleSessionCancel(const QJsonValue &id, const QJsonObject &params);
    void handleCancelRequest(const QJsonValue &id, const QJsonObject &params);
    void finishPromptTurns(const QStringList &turnKeys, bool ok, const QString &reason,
                           const QString &cancelSession = {});
    void requestTurnPermission(
        const QString &sessionId, const QString &turnKey, const QJsonObject &toolCall,
        const QJsonArray &options, std::function<void(bool, const QString &)> callback
    );

    AcpServerInfo info_;
    Core::CancellationRegistry cancellationRegistry_;
    PromptHandler promptHandler_;
    CancellablePromptHandler cancellablePromptHandler_;
    RichUpdateEmitter richUpdateEmitter_;
    OutboundSender outboundSender_;
    QIODevice *inputDevice_ = nullptr;
    QIODevice *outputDevice_ = nullptr;
    QByteArray readBuf_;
    int negotiatedProtocolVersion_ = 0;
    int nextOutboundId_ = 1;
    qint64 nextTurnSeq_ = 1;
    QHash<QString, AcpSessionState> sessions_;
    QHash<int, PendingClientCall> pendingClientCalls_;
    QHash<QString, ActivePromptTurn> activeTurns_;
    QHash<QString, QString> requestKeyToTurnKey_;
};

} // namespace OmarchyKit::AgentMesh
