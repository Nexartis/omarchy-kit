// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/peer_provenance.hpp"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QJsonValue>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QString>

#include <functional>

namespace OmarchyKit::Core {

inline constexpr qsizetype kDefaultMaxJsonRpcFrameBytes = 1024 * 1024; // 1 MiB
inline constexpr int kJsonRpcParseError = -32700;
inline constexpr int kJsonRpcInvalidRequest = -32600;
inline constexpr int kJsonRpcMethodNotFound = -32601;
inline constexpr int kJsonRpcInvalidParams = -32602;
inline constexpr int kJsonRpcInternalError = -32603;
inline constexpr int kJsonRpcAccessDenied = -32001;

QJsonObject makeJsonRpcResult(const QJsonValue &id, const QJsonValue &result);
QJsonObject makeJsonRpcError(
    const QJsonValue &id,
    int code,
    const QString &message,
    const QJsonValue &data = QJsonValue::Undefined
);

class UnixJsonRpcServer : public QObject {
    Q_OBJECT

public:
    using RequestHandler = std::function<QJsonObject(
        const QString &method,
        const QJsonValue &params,
        const QJsonValue &id,
        const PeerProvenance &peer
    )>;

    explicit UnixJsonRpcServer(
        qsizetype maxFrameBytes = kDefaultMaxJsonRpcFrameBytes,
        QObject *parent = nullptr
    );
    ~UnixJsonRpcServer() override;

    void setRequestHandler(RequestHandler handler);
    void setExtraTrustedUiBinaries(const QStringList &binaries);
    qsizetype maxFrameBytes() const { return maxFrameBytes_; }

    bool listen(const QString &socketPath, QString *errorOut = nullptr);
    bool listenSocketDescriptor(qintptr socketDescriptor, QString *errorOut = nullptr);
    void stop();

    bool isListening() const;
    QString socketPath() const { return socketPath_; }

signals:
    void clientConnected(const OmarchyKit::Core::PeerProvenance &peer);

private:
    void onNewConnection();
    void handleReadyRead(QLocalSocket *socket);
    void handleDisconnected(QLocalSocket *socket);
    void rejectOversizedAndClose(QLocalSocket *socket);
    void writeLine(QLocalSocket *socket, const QJsonObject &obj);

    struct ClientState {
        QByteArray buffer;
        PeerProvenance provenance;
    };

    qsizetype maxFrameBytes_ = kDefaultMaxJsonRpcFrameBytes;
    RequestHandler handler_;
    QStringList extraTrustedUiBinaries_;
    QLocalServer *server_ = nullptr;
    QString socketPath_;
    bool ownsSocketFile_ = false;
    QHash<QLocalSocket *, ClientState> clients_;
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
