// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>

#include <cstdint>
#include <functional>
#include <memory>

namespace OmarchyKit::AgentMesh {

struct LoopbackWsBridgeOptions {
    QString pinnedExtensionId;
    QString bridgeStatePath; // e.g. /run/user/$UID/omarchy/browser-bridge.json (0600)
    quint16 port = 0;        // 0 = ephemeral 127.0.0.1 port (refuses 9222)
    int handshakeTimeoutMs = 3000;
    qsizetype maxFrameBytes = 1024 * 1024; // 1 MiB
};

struct BridgeCallResult {
    bool ok = false;
    QString errorCode;
    QString errorMessage;
    QJsonObject result;
};

// Hardened RFC 6455 loopback-only WebSocket server (zero Qt6::WebSockets dependency):
// - Binds strictly to 127.0.0.1 (refuses port 9222)
// - Enforces exact Origin: chrome-extension://<pinnedExtensionId> during HTTP 101 Upgrade
// - Enforces RFC 6455 §5.1 client-to-server masking & 1 MiB frame size cap
// - Requires constant-time 256-bit per-boot bearer token + wallet-airgap assertion in first `bridge.hello` frame
// - Never processes pre-auth frames; cleanses token memory on stop/destruction.
class LoopbackWsBridge : public QObject {
    Q_OBJECT

public:
    using CallCallback = std::function<void(const BridgeCallResult &)>;
    using EventHandler = std::function<void(const QString &eventType, const QJsonObject &payload)>;

    explicit LoopbackWsBridge(QObject *parent = nullptr);
    ~LoopbackWsBridge() override;

    bool start(const LoopbackWsBridgeOptions &options, QString *errorOut = nullptr);
    void stop();

    bool isListening() const;
    bool isBridgeConnected() const;
    quint16 port() const;
    QString pinnedExtensionId() const { return options_.pinnedExtensionId; }
    QString bridgeStatePath() const { return options_.bridgeStatePath; }
    QString bearerTokenHex() const; // Used by tests / state projection; never log!

    void setEventHandler(EventHandler handler);

    void sendBridgeCall(
        const QString &method,
        const QJsonObject &params,
        int timeoutMs,
        CallCallback callback
    );

    // Fire-and-forget notification (e.g. lease.release_all on PrivacyShieldLock).
    bool sendBridgeNotification(const QString &method, const QJsonObject &params = {});

    // RFC 6455 Sec-WebSocket-Accept helper (exposed for unit tests).
    static QByteArray computeWebSocketAccept(const QByteArray &secWebSocketKey);

signals:
    void bridgeConnected(const QString &extensionId);
    void bridgeDisconnected(const QString &reason);
    void bridgeRejected(const QString &reason);

private:
    struct PendingCall {
        QString id;
        CallCallback callback;
        QTimer *timer = nullptr;
    };

    struct ConnState {
        QTcpSocket *socket = nullptr;
        bool upgraded = false;
        bool authenticated = false;
        QByteArray readBuf;
        QByteArray fragBuf;
        quint8 fragOpcode = 0;
        QTimer *authTimer = nullptr;
    };

    void onNewConnection();
    void onSocketReadyRead(QTcpSocket *sock);
    void onSocketDisconnected(QTcpSocket *sock);
    void handleHttpUpgrade(const std::shared_ptr<ConnState> &conn);
    void rejectPendingHttpUpgrade(const std::shared_ptr<ConnState> &conn, const QByteArray &statusLine, const QByteArray &body);
    void drainWsFrames(const std::shared_ptr<ConnState> &conn);
    void handleTextPayload(const std::shared_ptr<ConnState> &conn, const QByteArray &utf8);
    void handleHelloFrame(const std::shared_ptr<ConnState> &conn, const QJsonObject &msg);
    void sendWsFrame(QTcpSocket *sock, quint8 opcode, const QByteArray &payload);
    void sendCloseAndAbort(const std::shared_ptr<ConnState> &conn, quint16 closeCode, const QString &reason);
    void failAllPendingCalls(const QString &code, const QString &message);
    void writeStateFile(QString *errorOut);
    void removeStateFile();
    void cleanseToken();

    LoopbackWsBridgeOptions options_;
    QByteArray bearerTokenHex_;
    QTcpServer *server_ = nullptr;
    QHash<QTcpSocket *, std::shared_ptr<ConnState>> pendingConns_;
    std::shared_ptr<ConnState> activeConn_;
    QHash<QString, PendingCall> pendingCalls_;
    quint64 nextCallSeq_ = 0;
    EventHandler eventHandler_;
};

} // namespace OmarchyKit::AgentMesh
