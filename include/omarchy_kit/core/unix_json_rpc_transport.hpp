// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/cancellation_registry.hpp"
#include "omarchy_kit/core/peer_provenance.hpp"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QJsonValue>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QPointer>
#include <QSocketNotifier>
#include <QString>
#include <QTimer>

#include <atomic>
#include <functional>
#include <memory>
#include <stop_token>

namespace OmarchyKit::Core {

inline constexpr qsizetype kDefaultMaxJsonRpcFrameBytes = 1024 * 1024; // 1 MiB
inline constexpr int kMaxFramesPerTick = 32;
inline constexpr int kJsonRpcParseError = -32700;
inline constexpr int kJsonRpcInvalidRequest = -32600;
inline constexpr int kJsonRpcMethodNotFound = -32601;
inline constexpr int kJsonRpcInvalidParams = -32602;
inline constexpr int kJsonRpcInternalError = -32603;
inline constexpr int kJsonRpcAccessDenied = -32001;
inline constexpr int kJsonRpcBackpressure = -32029;

QJsonObject makeJsonRpcResult(const QJsonValue &id, const QJsonValue &result);
QJsonObject makeJsonRpcError(
    const QJsonValue &id,
    int code,
    const QString &message,
    const QJsonValue &data = QJsonValue::Undefined
);

class UnixJsonRpcServer;

// Move-only, single-shot asynchronous reply handle for UnixJsonRpcServer.
// Safe to move across threads: replies and notifications marshal onto the server's
// Qt thread via QPointer<UnixJsonRpcServer> + std::weak_ptr<ClientState>.
class RpcResponder {
public:
    RpcResponder() = default;
    ~RpcResponder();

    RpcResponder(const RpcResponder &) = delete;
    RpcResponder &operator=(const RpcResponder &) = delete;
    RpcResponder(RpcResponder &&other) noexcept;
    RpcResponder &operator=(RpcResponder &&other) noexcept;

    bool isValid() const;
    bool hasReplied() const;
    quint64 connectionId() const;
    std::stop_token stopToken() const;

    bool sendReply(const QJsonObject &response);
    bool sendNotification(const QString &method, const QJsonObject &params = {});

private:
    friend class UnixJsonRpcServer;
    struct Impl;
    explicit RpcResponder(std::shared_ptr<Impl> impl);
    void finalizeIfNeeded();

    std::shared_ptr<Impl> impl_;
};

class UnixJsonRpcServer : public QObject {
    Q_OBJECT

public:
    struct Options {
        qsizetype maxFrameBytes = kDefaultMaxJsonRpcFrameBytes;
        int maxClients = 128;
        int maxConnectionsPerPid = 16;
        int maxFramesPerTick = kMaxFramesPerTick;
        qsizetype maxWriteBufferBytes = 4 * 1024 * 1024;
        int maxInFlightPerClient = 32;
        int idleTimeoutMs = 600000;
    };

    using RequestHandler = std::function<QJsonObject(
        const QString &method,
        const QJsonValue &params,
        const QJsonValue &id,
        const PeerProvenance &peer
    )>;

    using AsyncRequestHandler = std::function<void(
        const QString &method,
        const QJsonObject &params,
        const QJsonValue &id,
        const PeerProvenance &peer,
        quint64 connectionId,
        RpcResponder responder
    )>;

    explicit UnixJsonRpcServer(
        qsizetype maxFrameBytes = kDefaultMaxJsonRpcFrameBytes,
        QObject *parent = nullptr
    );
    explicit UnixJsonRpcServer(const Options &options, QObject *parent = nullptr);
    ~UnixJsonRpcServer() override;

    void setRequestHandler(RequestHandler handler);
    void setAsyncRequestHandler(AsyncRequestHandler handler);
    void setOptions(const Options &options);
    Options options() const { return options_; }
    void setExtraTrustedUiBinaries(const QStringList &binaries);
    qsizetype maxFrameBytes() const { return options_.maxFrameBytes; }

    bool listen(const QString &socketPath, QString *errorOut = nullptr);
    bool listenSocketDescriptor(qintptr socketDescriptor, QString *errorOut = nullptr);
    void stop();

    bool isListening() const;
    QString socketPath() const { return socketPath_; }

    bool sendNotification(
        quint64 connectionId,
        const QString &method,
        const QJsonObject &params = {}
    );
    bool cancelConnectionRequests(quint64 connectionId);
    CancellationRegistry &cancellationRegistry() { return *cancellationRegistry_; }

signals:
    void clientConnected(const OmarchyKit::Core::PeerProvenance &peer);

private:
    friend class RpcResponder;

    struct ClientState;
    struct ServerLifecycle;

    void onNewConnection();
    void onAdoptedAcceptReady();
    void attachClientSocket(QLocalSocket *sock);
    void handleReadyRead(QLocalSocket *socket);
    void drainClientFrames(const std::shared_ptr<ClientState> &state);
    void dispatchFrame(const std::shared_ptr<ClientState> &state, const QByteArray &line);
    void handleDisconnected(QLocalSocket *socket);
    void rejectOversizedAndClose(const std::shared_ptr<ClientState> &state);
    void cleanupClient(const std::shared_ptr<ClientState> &state);
    bool tryWriteLine(
        const std::shared_ptr<ClientState> &state,
        const QJsonObject &obj,
        bool allowBackpressureFallback = false,
        const QJsonValue &fallbackId = QJsonValue::Undefined
    );
    void writeRawLineUnchecked(QLocalSocket *socket, const QJsonObject &obj);
    void deliverAsyncReplyOnServerThread(
        const std::shared_ptr<ClientState> &state,
        const QJsonValue &idVal,
        bool hasId,
        QJsonObject response
    );
    void startIdleTimerIfNeeded();
    void stopIdleTimer();
    void sweepIdleClients();
    void initLifecycle();

    Options options_;
    RequestHandler handler_;
    AsyncRequestHandler asyncHandler_;
    QStringList extraTrustedUiBinaries_;
    QLocalServer *server_ = nullptr;
    int adoptedListenFd_ = -1;
    std::unique_ptr<QSocketNotifier> adoptedNotifier_;
    QTimer *idleTimer_ = nullptr;
    QString socketPath_;
    bool ownsSocketFile_ = false;
    quint64 nextConnectionId_ = 0;
    quint64 nextRequestSeq_ = 0;
    std::shared_ptr<CancellationRegistry> cancellationRegistry_;
    std::shared_ptr<ServerLifecycle> lifecycle_;
    QHash<QLocalSocket *, std::shared_ptr<ClientState>> clients_;
    QHash<quint64, std::shared_ptr<ClientState>> connectionsById_;
    QHash<int64_t, int> pidConnectionCounts_;
};

class UnixJsonRpcClient {
public:
    static QJsonObject call(
        const QString &socketPath,
        const QString &method,
        const QJsonValue &params = QJsonObject{},
        int timeoutMs = 3000,
        qsizetype maxFrameBytes = kDefaultMaxJsonRpcFrameBytes,
        QString *errorOut = nullptr
    );
};

} // namespace OmarchyKit::Core
