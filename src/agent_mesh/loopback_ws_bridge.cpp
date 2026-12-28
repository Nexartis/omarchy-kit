// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/loopback_ws_bridge.hpp"

#include "omarchy_kit/agent_mesh/browser_scope.hpp"
#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <cstring>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

constexpr qsizetype kMaxUpgradeHeaderBytes = 8192;
constexpr const char *kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

bool isValidWsKey(const QByteArray &key) {
    if (key.size() != 24) {
        return false;
    }
    const QByteArray decoded = QByteArray::fromBase64(key, QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors);
    return decoded.size() == 16;
}

void writeHttpErrorAndClose(QTcpSocket *sock, const char *statusLine, const char *body) {
    if (!sock) return;
    const QByteArray bodyBytes(body);
    QByteArray resp;
    resp.append("HTTP/1.1 ");
    resp.append(statusLine);
    resp.append("\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: ");
    resp.append(QByteArray::number(bodyBytes.size()));
    resp.append("\r\n\r\n");
    resp.append(bodyBytes);
    sock->write(resp);
    sock->flush();
    sock->disconnectFromHost();
}

} // namespace

LoopbackWsBridge::LoopbackWsBridge(QObject *parent)
    : QObject(parent) {}

LoopbackWsBridge::~LoopbackWsBridge() {
    stop();
}

QByteArray LoopbackWsBridge::computeWebSocketAccept(const QByteArray &secWebSocketKey) {
    QByteArray concat = secWebSocketKey.trimmed();
    concat.append(kWsGuid);
    unsigned char digest[20]{};
    unsigned int digestLen = 0;
    if (EVP_Digest(concat.constData(), static_cast<size_t>(concat.size()), digest, &digestLen, EVP_sha1(), nullptr) != 1
        || digestLen != 20) {
        return {};
    }
    return QByteArray(reinterpret_cast<const char *>(digest), 20).toBase64();
}

bool LoopbackWsBridge::start(const LoopbackWsBridgeOptions &options, QString *errorOut) {
    stop();
    options_ = options;

    if (options_.pinnedExtensionId.trimmed().isEmpty()) {
        options_.pinnedExtensionId = QString::fromLatin1(kDefaultPinnedExtensionId);
    }
    if (!isValidBrowserExtensionId(options_.pinnedExtensionId)) {
        if (errorOut) *errorOut = QStringLiteral("invalid pinnedExtensionId");
        return false;
    }
    if (options_.port == 9222) {
        if (errorOut) *errorOut = QStringLiteral("refusing forbidden port 9222");
        return false;
    }
    if (options_.maxFrameBytes < 4096 || options_.maxFrameBytes > 4 * 1024 * 1024) {
        options_.maxFrameBytes = 1024 * 1024;
    }

    bearerTokenHex_ = Crypto::randomBytes(32).toHex();
    if (bearerTokenHex_.size() != 64) {
        if (errorOut) *errorOut = QStringLiteral("failed to generate bearer token");
        cleanseToken();
        return false;
    }

    server_ = new QTcpServer(this);
    connect(server_, &QTcpServer::newConnection, this, &LoopbackWsBridge::onNewConnection);
    if (!server_->listen(QHostAddress::LocalHost, options_.port)) {
        if (errorOut) *errorOut = QStringLiteral("LoopbackWsBridge listen failed: ") + server_->errorString();
        stop();
        return false;
    }

    if (!options_.bridgeStatePath.trimmed().isEmpty()) {
        QString stateErr;
        writeStateFile(&stateErr);
        if (!stateErr.isEmpty()) {
            if (errorOut) *errorOut = stateErr;
            stop();
            return false;
        }
    }
    return true;
}

void LoopbackWsBridge::stop() {
    failAllPendingCalls(QStringLiteral("bridge_stopped"), QStringLiteral("WebSocket bridge stopped"));

    if (activeConn_) {
        auto conn = activeConn_;
        activeConn_.reset();
        if (conn->authTimer) {
            conn->authTimer->stop();
            conn->authTimer->deleteLater();
            conn->authTimer = nullptr;
        }
        if (conn->socket) {
            conn->socket->disconnect(this);
            conn->socket->abort();
            conn->socket->deleteLater();
            conn->socket = nullptr;
        }
    }

    const auto pending = pendingConns_.values();
    pendingConns_.clear();
    for (const auto &conn : pending) {
        if (conn->authTimer) {
            conn->authTimer->stop();
            conn->authTimer->deleteLater();
            conn->authTimer = nullptr;
        }
        if (conn->socket) {
            conn->socket->disconnect(this);
            conn->socket->abort();
            conn->socket->deleteLater();
            conn->socket = nullptr;
        }
    }

    if (server_) {
        server_->close();
        server_->deleteLater();
        server_ = nullptr;
    }

    removeStateFile();
    cleanseToken();
}

bool LoopbackWsBridge::isListening() const {
    return server_ && server_->isListening();
}

bool LoopbackWsBridge::isBridgeConnected() const {
    return activeConn_ && activeConn_->authenticated && activeConn_->socket
        && activeConn_->socket->state() == QAbstractSocket::ConnectedState;
}

quint16 LoopbackWsBridge::port() const {
    return server_ ? server_->serverPort() : 0;
}

QString LoopbackWsBridge::bearerTokenHex() const {
    return QString::fromLatin1(bearerTokenHex_);
}

void LoopbackWsBridge::setEventHandler(EventHandler handler) {
    eventHandler_ = std::move(handler);
}

void LoopbackWsBridge::sendBridgeCall(
    const QString &method,
    const QJsonObject &params,
    int timeoutMs,
    CallCallback callback
) {
    if (!isBridgeConnected()) {
        if (callback) {
            callback({false, QStringLiteral("bridge_disconnected"), QStringLiteral("Cubicle Browser Bridge is not connected"), {}});
        }
        return;
    }

    const QString callId = QStringLiteral("bc_%1").arg(++nextCallSeq_);
    PendingCall pc;
    pc.id = callId;
    pc.callback = std::move(callback);
    pc.timer = new QTimer(this);
    pc.timer->setSingleShot(true);
    const int boundedMs = std::clamp(timeoutMs, 250, 120000);
    connect(pc.timer, &QTimer::timeout, this, [this, callId]() {
        auto it = pendingCalls_.find(callId);
        if (it == pendingCalls_.end()) return;
        auto cb = std::move(it->callback);
        if (it->timer) it->timer->deleteLater();
        pendingCalls_.erase(it);
        if (cb) {
            cb({false, QStringLiteral("bridge_timeout"), QStringLiteral("Browser bridge request timed out"), {}});
        }
    });
    pc.timer->start(boundedMs);
    pendingCalls_.insert(callId, std::move(pc));

    const QJsonObject frame{
        {QStringLiteral("type"), QStringLiteral("bridge.request")},
        {QStringLiteral("id"), callId},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    };
    sendWsFrame(activeConn_->socket, 0x1, QJsonDocument(frame).toJson(QJsonDocument::Compact));
}

bool LoopbackWsBridge::sendBridgeNotification(const QString &method, const QJsonObject &params) {
    if (!isBridgeConnected()) {
        return false;
    }
    const QJsonObject frame{
        {QStringLiteral("type"), QStringLiteral("bridge.notify")},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    };
    sendWsFrame(activeConn_->socket, 0x1, QJsonDocument(frame).toJson(QJsonDocument::Compact));
    return true;
}

void LoopbackWsBridge::onNewConnection() {
    while (server_ && server_->hasPendingConnections()) {
        QTcpSocket *sock = server_->nextPendingConnection();
        if (!sock) continue;

        // Strictly require IPv4 127.0.0.1 loopback peer.
        const QHostAddress peerAddr = sock->peerAddress();
        if (peerAddr != QHostAddress::LocalHost && peerAddr != QHostAddress(QStringLiteral("::ffff:127.0.0.1"))) {
            sock->abort();
            sock->deleteLater();
            emit bridgeRejected(QStringLiteral("non_loopback_peer"));
            continue;
        }

        // Bound pending unauthenticated handshakes to avoid FD exhaustion.
        if (pendingConns_.size() >= 8) {
            writeHttpErrorAndClose(sock, "503 Service Unavailable", "too many pending connections");
            sock->deleteLater();
            continue;
        }

        auto conn = std::make_shared<ConnState>();
        conn->socket = sock;
        conn->authTimer = new QTimer(this);
        conn->authTimer->setSingleShot(true);
        connect(conn->authTimer, &QTimer::timeout, this, [this, sock]() {
            auto it = pendingConns_.find(sock);
            if (it == pendingConns_.end()) return;
            auto c = it.value();
            if (!c->authenticated) {
                emit bridgeRejected(QStringLiteral("auth_timeout"));
                sendCloseAndAbort(c, 4001, QStringLiteral("auth_timeout"));
            }
        });
        conn->authTimer->start(std::clamp(options_.handshakeTimeoutMs, 500, 10000));

        pendingConns_.insert(sock, conn);
        connect(sock, &QTcpSocket::readyRead, this, [this, sock]() { onSocketReadyRead(sock); });
        connect(sock, &QTcpSocket::disconnected, this, [this, sock]() { onSocketDisconnected(sock); });
    }
}

void LoopbackWsBridge::onSocketReadyRead(QTcpSocket *sock) {
    std::shared_ptr<ConnState> conn;
    if (activeConn_ && activeConn_->socket == sock) {
        conn = activeConn_;
    } else if (pendingConns_.contains(sock)) {
        conn = pendingConns_.value(sock);
    }
    if (!conn || !conn->socket) {
        return;
    }

    while (conn->socket && conn->socket->bytesAvailable() > 0) {
        const qsizetype maxBuf = conn->upgraded ? (options_.maxFrameBytes + 64) : (kMaxUpgradeHeaderBytes + 64);
        const qsizetype remaining = maxBuf - conn->readBuf.size();
        if (remaining <= 0) {
            if (!conn->upgraded) {
                emit bridgeRejected(QStringLiteral("upgrade_header_too_large"));
                rejectPendingHttpUpgrade(conn, "431 Request Header Fields Too Large", "header too large");
            } else {
                emit bridgeRejected(QStringLiteral("frame_too_large"));
                sendCloseAndAbort(conn, 1009, QStringLiteral("frame_too_large"));
            }
            return;
        }
        const QByteArray chunk = conn->socket->read(remaining);
        if (chunk.isEmpty()) {
            break;
        }
        conn->readBuf.append(chunk);

        if (!conn->upgraded) {
            handleHttpUpgrade(conn);
            if (!conn->upgraded || !conn->socket) {
                return;
            }
        }
        drainWsFrames(conn);
        if (!conn->socket || (activeConn_ != conn && !pendingConns_.contains(sock))) {
            return;
        }
    }
}

void LoopbackWsBridge::onSocketDisconnected(QTcpSocket *sock) {
    if (pendingConns_.contains(sock)) {
        auto conn = pendingConns_.take(sock);
        if (conn->authTimer) {
            conn->authTimer->stop();
            conn->authTimer->deleteLater();
            conn->authTimer = nullptr;
        }
        conn->socket = nullptr;
    }
    if (activeConn_ && activeConn_->socket == sock) {
        auto conn = activeConn_;
        activeConn_.reset();
        if (conn->authTimer) {
            conn->authTimer->stop();
            conn->authTimer->deleteLater();
            conn->authTimer = nullptr;
        }
        conn->socket = nullptr;
        failAllPendingCalls(QStringLiteral("bridge_disconnected"), QStringLiteral("Browser bridge disconnected"));
        emit bridgeDisconnected(QStringLiteral("socket_closed"));
    }
    sock->deleteLater();
}

void LoopbackWsBridge::rejectPendingHttpUpgrade(
    const std::shared_ptr<ConnState> &conn,
    const QByteArray &statusLine,
    const QByteArray &body
) {
    if (!conn) return;
    if (conn->authTimer) {
        conn->authTimer->stop();
        conn->authTimer->deleteLater();
        conn->authTimer = nullptr;
    }
    if (conn->socket) {
        QTcpSocket *sock = conn->socket;
        pendingConns_.remove(sock);
        conn->socket = nullptr;
        writeHttpErrorAndClose(sock, statusLine, body);
    }
}

void LoopbackWsBridge::handleHttpUpgrade(const std::shared_ptr<ConnState> &conn) {
    const qsizetype headerEnd = conn->readBuf.indexOf("\r\n\r\n");
    if (headerEnd < 0) {
        if (conn->readBuf.size() > kMaxUpgradeHeaderBytes) {
            emit bridgeRejected(QStringLiteral("upgrade_header_too_large"));
            rejectPendingHttpUpgrade(conn, "431 Request Header Fields Too Large", "header too large");
        }
        return;
    }
    if (headerEnd > kMaxUpgradeHeaderBytes) {
        emit bridgeRejected(QStringLiteral("upgrade_header_too_large"));
        rejectPendingHttpUpgrade(conn, "431 Request Header Fields Too Large", "header too large");
        return;
    }

    const QByteArray headerBlock = conn->readBuf.left(headerEnd);
    conn->readBuf.remove(0, headerEnd + 4);

    const QList<QByteArray> lines = headerBlock.split('\n');
    if (lines.isEmpty()) {
        rejectPendingHttpUpgrade(conn, "400 Bad Request", "empty request");
        return;
    }

    const QByteArray reqLine = lines.first().trimmed();
    if (reqLine != "GET /bridge HTTP/1.1") {
        emit bridgeRejected(QStringLiteral("invalid_upgrade_path"));
        rejectPendingHttpUpgrade(conn, "404 Not Found", "invalid path");
        return;
    }

    QHash<QByteArray, QByteArray> headers;
    for (int i = 1; i < lines.size(); ++i) {
        const QByteArray line = lines.at(i).trimmed();
        if (line.isEmpty()) continue;
        const qsizetype colon = line.indexOf(':');
        if (colon <= 0) {
            rejectPendingHttpUpgrade(conn, "400 Bad Request", "malformed header");
            return;
        }
        const QByteArray name = line.left(colon).trimmed().toLower();
        const QByteArray val = line.mid(colon + 1).trimmed();
        if (headers.contains(name)) {
            emit bridgeRejected(QStringLiteral("duplicate_header"));
            rejectPendingHttpUpgrade(conn, "400 Bad Request", "duplicate header");
            return;
        }
        headers.insert(name, val);
    }

    const QByteArray expectedOrigin = QByteArray("chrome-extension://") + options_.pinnedExtensionId.toLatin1();
    if (headers.value("origin") != expectedOrigin) {
        emit bridgeRejected(QStringLiteral("origin_mismatch"));
        rejectPendingHttpUpgrade(conn, "403 Forbidden", "forbidden origin");
        return;
    }

    const QByteArray upgrade = headers.value("upgrade").toLower();
    const QByteArray connection = headers.value("connection").toLower();
    const QByteArray wsVer = headers.value("sec-websocket-version");
    const QByteArray wsKey = headers.value("sec-websocket-key");
    if (upgrade != "websocket" || !connection.contains("upgrade") || wsVer != "13" || !isValidWsKey(wsKey)) {
        emit bridgeRejected(QStringLiteral("invalid_websocket_headers"));
        rejectPendingHttpUpgrade(conn, "400 Bad Request", "invalid websocket upgrade");
        return;
    }

    const QByteArray accept = computeWebSocketAccept(wsKey);
    if (accept.isEmpty()) {
        rejectPendingHttpUpgrade(conn, "500 Internal Server Error", "handshake error");
        return;
    }

    QByteArray resp;
    resp.append("HTTP/1.1 101 Switching Protocols\r\n");
    resp.append("Upgrade: websocket\r\n");
    resp.append("Connection: Upgrade\r\n");
    resp.append("Sec-WebSocket-Accept: ");
    resp.append(accept);
    resp.append("\r\n\r\n");
    conn->socket->write(resp);
    conn->socket->flush();
    conn->upgraded = true;
}

void LoopbackWsBridge::drainWsFrames(const std::shared_ptr<ConnState> &conn) {
    while (conn->socket && conn->readBuf.size() >= 2) {
        const auto *b = reinterpret_cast<const unsigned char *>(conn->readBuf.constData());
        const bool fin = (b[0] & 0x80u) != 0;
        const quint8 rsv = static_cast<quint8>(b[0] & 0x70u);
        const quint8 opcode = static_cast<quint8>(b[0] & 0x0Fu);
        const bool masked = (b[1] & 0x80u) != 0;
        quint64 payloadLen = static_cast<quint64>(b[1] & 0x7Fu);

        if (rsv != 0) {
            emit bridgeRejected(QStringLiteral("nonzero_rsv_bits"));
            sendCloseAndAbort(conn, 1002, QStringLiteral("protocol_error"));
            return;
        }
        // RFC 6455 §5.1: client-to-server frames MUST be masked.
        if (!masked) {
            emit bridgeRejected(QStringLiteral("unmasked_client_frame"));
            sendCloseAndAbort(conn, 1002, QStringLiteral("unmasked_frame"));
            return;
        }

        qsizetype headerLen = 2;
        if (payloadLen == 126) {
            if (conn->readBuf.size() < 4) return;
            payloadLen = (static_cast<quint64>(b[2]) << 8) | static_cast<quint64>(b[3]);
            headerLen = 4;
        } else if (payloadLen == 127) {
            if (conn->readBuf.size() < 10) return;
            payloadLen = 0;
            for (int i = 0; i < 8; ++i) {
                payloadLen = (payloadLen << 8) | static_cast<quint64>(b[2 + i]);
            }
            if ((b[2] & 0x80u) != 0) {
                emit bridgeRejected(QStringLiteral("invalid_64bit_length"));
                sendCloseAndAbort(conn, 1002, QStringLiteral("protocol_error"));
                return;
            }
            headerLen = 10;
        }

        if (payloadLen > static_cast<quint64>(options_.maxFrameBytes)) {
            emit bridgeRejected(QStringLiteral("frame_too_large"));
            sendCloseAndAbort(conn, 1009, QStringLiteral("message_too_big"));
            return;
        }

        const qsizetype totalLen = headerLen + 4 + static_cast<qsizetype>(payloadLen);
        if (conn->readBuf.size() < totalLen) {
            return;
        }

        unsigned char maskKey[4];
        std::memcpy(maskKey, b + headerLen, 4);

        QByteArray payload(static_cast<qsizetype>(payloadLen), Qt::Uninitialized);
        const auto *src = b + headerLen + 4;
        for (qsizetype i = 0; i < static_cast<qsizetype>(payloadLen); ++i) {
            payload[i] = static_cast<char>(src[i] ^ maskKey[i & 3]);
        }
        conn->readBuf.remove(0, totalLen);

        // Control frames (0x8..0xF) must not be fragmented and <= 125 bytes.
        if (opcode >= 0x8) {
            if (!fin || payloadLen > 125) {
                sendCloseAndAbort(conn, 1002, QStringLiteral("invalid_control_frame"));
                return;
            }
            if (opcode == 0x8) { // Close
                sendWsFrame(conn->socket, 0x8, {});
                conn->socket->disconnectFromHost();
                return;
            }
            if (opcode == 0x9) { // Ping -> Pong
                sendWsFrame(conn->socket, 0xA, payload);
                continue;
            }
            if (opcode == 0xA) { // Pong
                continue;
            }
            sendCloseAndAbort(conn, 1002, QStringLiteral("unsupported_control_opcode"));
            return;
        }

        if (opcode == 0x0) { // Continuation
            if (conn->fragOpcode == 0) {
                sendCloseAndAbort(conn, 1002, QStringLiteral("unexpected_continuation"));
                return;
            }
            if (conn->fragBuf.size() + payload.size() > options_.maxFrameBytes) {
                sendCloseAndAbort(conn, 1009, QStringLiteral("message_too_big"));
                return;
            }
            conn->fragBuf.append(payload);
            if (fin) {
                const QByteArray full = std::move(conn->fragBuf);
                conn->fragBuf.clear();
                conn->fragOpcode = 0;
                handleTextPayload(conn, full);
            }
        } else if (opcode == 0x1) { // Text
            if (conn->fragOpcode != 0) {
                sendCloseAndAbort(conn, 1002, QStringLiteral("interleaved_data_frame"));
                return;
            }
            if (fin) {
                handleTextPayload(conn, payload);
            } else {
                conn->fragOpcode = 0x1;
                conn->fragBuf = payload;
            }
        } else {
            // Binary and reserved opcodes are unsupported.
            emit bridgeRejected(QStringLiteral("unsupported_opcode"));
            sendCloseAndAbort(conn, 1003, QStringLiteral("unsupported_data"));
            return;
        }
    }
}

void LoopbackWsBridge::handleTextPayload(const std::shared_ptr<ConnState> &conn, const QByteArray &utf8) {
    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(utf8, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        emit bridgeRejected(QStringLiteral("invalid_json_frame"));
        sendCloseAndAbort(conn, 1007, QStringLiteral("invalid_json"));
        return;
    }

    const QJsonObject msg = doc.object();
    if (!conn->authenticated) {
        handleHelloFrame(conn, msg);
        return;
    }

    const QString type = msg.value(QStringLiteral("type")).toString();
    if (type == QLatin1String("bridge.response")) {
        const QString id = msg.value(QStringLiteral("id")).toString();
        auto it = pendingCalls_.find(id);
        if (it == pendingCalls_.end()) {
            return;
        }
        auto cb = std::move(it->callback);
        if (it->timer) {
            it->timer->stop();
            it->timer->deleteLater();
        }
        pendingCalls_.erase(it);

        BridgeCallResult res;
        res.ok = msg.value(QStringLiteral("ok")).toBool(false);
        if (res.ok) {
            res.result = msg.value(QStringLiteral("result")).toObject();
        } else {
            const QJsonObject errObj = msg.value(QStringLiteral("error")).toObject();
            res.errorCode = errObj.value(QStringLiteral("code")).toString(QStringLiteral("bridge_error"));
            res.errorMessage = errObj.value(QStringLiteral("message")).toString(QStringLiteral("Bridge operation failed"));
        }
        if (cb) cb(res);
        return;
    }

    if (type == QLatin1String("bridge.event")) {
        const QString eventType = msg.value(QStringLiteral("event")).toString().trimmed();
        const QJsonObject payload = msg.value(QStringLiteral("payload")).toObject();
        if (eventHandler_ && !eventType.isEmpty()) {
            eventHandler_(eventType, payload);
        }
        return;
    }
}

void LoopbackWsBridge::handleHelloFrame(const std::shared_ptr<ConnState> &conn, const QJsonObject &msg) {
    if (msg.value(QStringLiteral("type")).toString() != QLatin1String("bridge.hello")) {
        emit bridgeRejected(QStringLiteral("pre_auth_command_rejected"));
        sendCloseAndAbort(conn, 4003, QStringLiteral("hello_required"));
        return;
    }

    const QByteArray presentedToken = msg.value(QStringLiteral("token")).toString().toLatin1();
    if (!Core::FsUtil::constantTimeEquals(presentedToken, bearerTokenHex_)) {
        emit bridgeRejected(QStringLiteral("invalid_bearer_token"));
        sendCloseAndAbort(conn, 4003, QStringLiteral("unauthorized"));
        return;
    }

    const QString extId = msg.value(QStringLiteral("extension_id")).toString().trimmed();
    if (extId != options_.pinnedExtensionId) {
        emit bridgeRejected(QStringLiteral("extension_id_mismatch"));
        sendCloseAndAbort(conn, 4003, QStringLiteral("extension_id_mismatch"));
        return;
    }

    // INV-BB-01: Refuse Default profile or any detected crypto wallet extension.
    if (msg.value(QStringLiteral("profile_is_default")).toBool(true)) {
        emit bridgeRejected(QStringLiteral("default_profile_refused"));
        sendCloseAndAbort(conn, 4003, QStringLiteral("default_profile_refused"));
        return;
    }

    QStringList reportedExts;
    for (const QJsonValue &v : msg.value(QStringLiteral("wallet_extensions")).toArray()) {
        if (!v.toString().trimmed().isEmpty()) {
            emit bridgeRejected(QStringLiteral("wallet_extension_detected"));
            sendCloseAndAbort(conn, 4003, QStringLiteral("wallet_extension_detected"));
            return;
        }
    }
    for (const QJsonValue &v : msg.value(QStringLiteral("installed_extension_ids")).toArray()) {
        reportedExts.append(v.toString());
    }
    QString matchedWallet;
    if (containsForbiddenWalletExtension(reportedExts, &matchedWallet)) {
        emit bridgeRejected(QStringLiteral("wallet_extension_detected:") + matchedWallet);
        sendCloseAndAbort(conn, 4003, QStringLiteral("wallet_extension_detected"));
        return;
    }

    // Promote connection to sole active authenticated bridge.
    if (conn->authTimer) {
        conn->authTimer->stop();
        conn->authTimer->deleteLater();
        conn->authTimer = nullptr;
    }
    pendingConns_.remove(conn->socket);

    if (activeConn_ && activeConn_ != conn) {
        auto old = activeConn_;
        activeConn_.reset();
        failAllPendingCalls(QStringLiteral("bridge_replaced"), QStringLiteral("Replaced by new authenticated bridge session"));
        if (old->socket) {
            old->socket->disconnect(this);
            sendWsFrame(old->socket, 0x8, {});
            old->socket->disconnectFromHost();
            old->socket->deleteLater();
            old->socket = nullptr;
        }
    }

    conn->authenticated = true;
    activeConn_ = conn;

    const QJsonObject ack{
        {QStringLiteral("type"), QStringLiteral("bridge.hello_ack")},
        {QStringLiteral("ok"), true},
        {QStringLiteral("extension_id"), options_.pinnedExtensionId},
    };
    sendWsFrame(conn->socket, 0x1, QJsonDocument(ack).toJson(QJsonDocument::Compact));
    emit bridgeConnected(options_.pinnedExtensionId);
}

void LoopbackWsBridge::sendWsFrame(QTcpSocket *sock, quint8 opcode, const QByteArray &payload) {
    if (!sock || sock->state() != QAbstractSocket::ConnectedState) {
        return;
    }
    QByteArray frame;
    frame.reserve(payload.size() + 10);
    frame.append(static_cast<char>(0x80u | (opcode & 0x0Fu)));

    const quint64 len = static_cast<quint64>(payload.size());
    if (len <= 125) {
        frame.append(static_cast<char>(len));
    } else if (len <= 65535) {
        frame.append(static_cast<char>(126));
        frame.append(static_cast<char>((len >> 8) & 0xFFu));
        frame.append(static_cast<char>(len & 0xFFu));
    } else {
        frame.append(static_cast<char>(127));
        for (int shift = 56; shift >= 0; shift -= 8) {
            frame.append(static_cast<char>((len >> shift) & 0xFFu));
        }
    }
    frame.append(payload);
    sock->write(frame);
    sock->flush();
}

void LoopbackWsBridge::sendCloseAndAbort(const std::shared_ptr<ConnState> &conn, quint16 closeCode, const QString &reason) {
    if (!conn || !conn->socket) return;
    if (conn->authTimer) {
        conn->authTimer->stop();
        conn->authTimer->deleteLater();
        conn->authTimer = nullptr;
    }
    QTcpSocket *sock = conn->socket;
    pendingConns_.remove(sock);
    const bool wasActive = (activeConn_ == conn);
    if (wasActive) {
        activeConn_.reset();
    }
    if (conn->upgraded && sock->state() == QAbstractSocket::ConnectedState) {
        QByteArray closePayload;
        closePayload.append(static_cast<char>((closeCode >> 8) & 0xFFu));
        closePayload.append(static_cast<char>(closeCode & 0xFFu));
        closePayload.append(reason.toUtf8().left(120));
        sendWsFrame(sock, 0x8, closePayload);
    }
    conn->socket = nullptr;
    sock->disconnectFromHost();
    if (wasActive) {
        failAllPendingCalls(QStringLiteral("bridge_protocol_error"), reason);
        emit bridgeDisconnected(reason);
    }
}

void LoopbackWsBridge::failAllPendingCalls(const QString &code, const QString &message) {
    auto calls = std::move(pendingCalls_);
    pendingCalls_.clear();
    for (auto it = calls.begin(); it != calls.end(); ++it) {
        if (it->timer) {
            it->timer->stop();
            it->timer->deleteLater();
        }
        if (it->callback) {
            it->callback({false, code, message, {}});
        }
    }
}

void LoopbackWsBridge::writeStateFile(QString *errorOut) {
    const QFileInfo fi(options_.bridgeStatePath);
    if (!Core::FsUtil::ensurePrivateDir0700(fi.absolutePath(), errorOut)) {
        return;
    }
    const QJsonObject state{
        {QStringLiteral("schema"), QString::fromLatin1(kBrowserBridgeStateSchemaV1)},
        {QStringLiteral("port"), static_cast<int>(port())},
        {QStringLiteral("ws_url"), QStringLiteral("ws://127.0.0.1:%1/bridge").arg(port())},
        {QStringLiteral("token"), QString::fromLatin1(bearerTokenHex_)},
        {QStringLiteral("pinned_extension_id"), options_.pinnedExtensionId},
        {QStringLiteral("pid"), static_cast<qint64>(::getpid())},
    };
    QByteArray bytes = QJsonDocument(state).toJson(QJsonDocument::Compact) + '\n';
    Core::FsUtil::writeAtomicFile(options_.bridgeStatePath, bytes, /*ownerOnly=*/true, errorOut);
    if (!bytes.isEmpty()) {
        OPENSSL_cleanse(bytes.data(), static_cast<size_t>(bytes.size()));
    }
}

void LoopbackWsBridge::removeStateFile() {
    if (!options_.bridgeStatePath.trimmed().isEmpty()) {
        QFile::remove(options_.bridgeStatePath);
    }
}

void LoopbackWsBridge::cleanseToken() {
    if (!bearerTokenHex_.isEmpty()) {
        OPENSSL_cleanse(bearerTokenHex_.data(), static_cast<size_t>(bearerTokenHex_.size()));
        bearerTokenHex_.clear();
    }
}

} // namespace OmarchyKit::AgentMesh
