// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"

#include "omarchy_kit/core/fs_util.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <limits>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace OmarchyKit::Core {

namespace {

struct ScopedFd {
    int fd = -1;
    explicit ScopedFd(int handle = -1) : fd(handle) {}
    ~ScopedFd() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;
};

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

int remainingMs(const std::chrono::steady_clock::time_point &deadline) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (ms <= 0) {
        return 1;
    }
    if (ms > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(ms);
}

bool waitPoll(int fd, short events, const std::chrono::steady_clock::time_point &deadline, QString *errorOut) {
    for (;;) {
        const int rem = remainingMs(deadline);
        if (rem <= 0) {
            setErr(errorOut, QStringLiteral("Unix JSON-RPC call timed out"));
            return false;
        }
        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = events;
        const int rc = ::poll(&pfd, 1, rem);
        if (rc > 0) {
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & events) == 0) {
                setErr(errorOut, QStringLiteral("Unix JSON-RPC socket closed or errored"));
                return false;
            }
            return true;
        }
        if (rc == 0) {
            setErr(errorOut, QStringLiteral("Unix JSON-RPC call timed out"));
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        setErr(errorOut, QStringLiteral("poll failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
}

} // namespace

QJsonObject makeJsonRpcResult(const QJsonValue &id, const QJsonValue &result) {
    return QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("result"), result},
    };
}

QJsonObject makeJsonRpcError(
    const QJsonValue &id,
    int code,
    const QString &message,
    const QJsonValue &data
) {
    QJsonObject errObj{
        {QStringLiteral("code"), code},
        {QStringLiteral("message"), message},
    };
    if (!data.isUndefined()) {
        errObj.insert(QStringLiteral("data"), data);
    }
    return QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("error"), errObj},
    };
}

UnixJsonRpcServer::UnixJsonRpcServer(qsizetype maxFrameBytes, QObject *parent)
    : QObject(parent),
      maxFrameBytes_(maxFrameBytes > 0 ? maxFrameBytes : kDefaultMaxJsonRpcFrameBytes) {}

UnixJsonRpcServer::~UnixJsonRpcServer() {
    stop();
}

void UnixJsonRpcServer::setRequestHandler(RequestHandler handler) {
    handler_ = std::move(handler);
}

void UnixJsonRpcServer::setExtraTrustedUiBinaries(const QStringList &binaries) {
    extraTrustedUiBinaries_ = binaries;
}

bool UnixJsonRpcServer::listen(const QString &socketPath, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    if (isListening()) {
        return true;
    }
    const QString cleaned = QDir::cleanPath(socketPath.trimmed());
    if (cleaned.isEmpty()) {
        setErr(errorOut, QStringLiteral("socket path cannot be empty"));
        return false;
    }
    const QString parentDir = QFileInfo(cleaned).absolutePath();
    if (!FsUtil::ensurePrivateDir0700(parentDir, errorOut)) {
        return false;
    }

    const QByteArray sockRaw = QFile::encodeName(cleaned);
    struct stat st {};
    if (::lstat(sockRaw.constData(), &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            setErr(errorOut, QStringLiteral("refusing symlink at socket path: %1").arg(cleaned));
            return false;
        }
        (void)QLocalServer::removeServer(cleaned);
        if (QFile::exists(cleaned)) {
            (void)::unlink(sockRaw.constData());
        }
    }

    if (!server_) {
        server_ = new QLocalServer(this);
        connect(server_, &QLocalServer::newConnection, this, &UnixJsonRpcServer::onNewConnection);
    }
    server_->setSocketOptions(QLocalServer::UserAccessOption);
    if (!server_->listen(cleaned)) {
        setErr(errorOut, server_->errorString());
        return false;
    }
    if (::chmod(sockRaw.constData(), 0600) != 0) {
        setErr(errorOut, QStringLiteral("chmod(0600) failed on socket %1").arg(cleaned));
        stop();
        return false;
    }
    socketPath_ = cleaned;
    ownsSocketFile_ = true;
    return true;
}

bool UnixJsonRpcServer::listenSocketDescriptor(qintptr socketDescriptor, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    if (isListening()) {
        return true;
    }
    if (socketDescriptor < 0) {
        setErr(errorOut, QStringLiteral("invalid socket descriptor"));
        return false;
    }
    if (!server_) {
        server_ = new QLocalServer(this);
        connect(server_, &QLocalServer::newConnection, this, &UnixJsonRpcServer::onNewConnection);
    }
    if (!server_->listen(socketDescriptor)) {
        setErr(errorOut, server_->errorString());
        return false;
    }
    socketPath_ = server_->fullServerName();
    ownsSocketFile_ = false;
    return true;
}

void UnixJsonRpcServer::stop() {
    const QList<QLocalSocket *> keys = clients_.keys();
    clients_.clear();
    for (QLocalSocket *sock : keys) {
        if (sock) {
            sock->disconnect(this);
            sock->close();
            sock->deleteLater();
        }
    }
    if (server_) {
        if (server_->isListening()) {
            server_->close();
        }
        server_->deleteLater();
        server_ = nullptr;
    }
    if (ownsSocketFile_ && !socketPath_.isEmpty()) {
        (void)QLocalServer::removeServer(socketPath_);
    }
    socketPath_.clear();
    ownsSocketFile_ = false;
}

bool UnixJsonRpcServer::isListening() const {
    return server_ != nullptr && server_->isListening();
}

void UnixJsonRpcServer::onNewConnection() {
    if (!server_) {
        return;
    }
    while (server_->hasPendingConnections()) {
        QLocalSocket *sock = server_->nextPendingConnection();
        if (!sock) {
            continue;
        }
        const qintptr fd = sock->socketDescriptor();
        const PeerProvenance prov = PeerProvenance::inspectUnixPeer(static_cast<int>(fd), extraTrustedUiBinaries_);
        if (!prov.verified) {
            sock->abort();
            sock->deleteLater();
            continue;
        }
        ClientState state;
        state.provenance = prov;
        clients_.insert(sock, std::move(state));
        connect(sock, &QLocalSocket::readyRead, this, [this, sock]() {
            handleReadyRead(sock);
        });
        connect(sock, &QLocalSocket::disconnected, this, [this, sock]() {
            handleDisconnected(sock);
        });
        emit clientConnected(prov);
    }
}

void UnixJsonRpcServer::handleReadyRead(QLocalSocket *socket) {
    auto it = clients_.find(socket);
    if (!socket || it == clients_.end()) {
        return;
    }
    QByteArray &buf = it.value().buffer;
    const PeerProvenance peer = it.value().provenance;

    while (socket->bytesAvailable() > 0 || buf.contains('\n')) {
        if (socket->bytesAvailable() > 0) {
            const qsizetype remainingAllowed = (maxFrameBytes_ + 1) - buf.size();
            if (remainingAllowed <= 0) {
                writeLine(socket, makeJsonRpcError(QJsonValue::Null, kJsonRpcInvalidRequest, QStringLiteral("frame exceeds maximum size")));
                socket->disconnectFromServer();
                return;
            }
            const qsizetype toRead = std::min<qsizetype>({socket->bytesAvailable(), remainingAllowed, 65536});
            buf.append(socket->read(toRead));
        }

        while (true) {
            const qsizetype nlIdx = buf.indexOf('\n');
            if (nlIdx < 0) {
                if (buf.size() > maxFrameBytes_) {
                    writeLine(socket, makeJsonRpcError(QJsonValue::Null, kJsonRpcInvalidRequest, QStringLiteral("frame exceeds maximum size")));
                    socket->disconnectFromServer();
                    return;
                }
                break;
            }
            if (nlIdx > maxFrameBytes_) {
                writeLine(socket, makeJsonRpcError(QJsonValue::Null, kJsonRpcInvalidRequest, QStringLiteral("frame exceeds maximum size")));
                socket->disconnectFromServer();
                return;
            }
            const QByteArray line = buf.left(nlIdx).trimmed();
            buf.remove(0, nlIdx + 1);
            if (line.isEmpty()) {
                continue;
            }

            QJsonParseError parseErr {};
            const QJsonDocument doc = QJsonDocument::fromJson(line, &parseErr);
            if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
                writeLine(socket, makeJsonRpcError(QJsonValue::Null, kJsonRpcParseError, QStringLiteral("invalid JSON-RPC frame")));
                continue;
            }

            const QJsonObject req = doc.object();
            const bool hasId = req.contains(QStringLiteral("id"));
            const QJsonValue idVal = hasId ? req.value(QStringLiteral("id")) : QJsonValue::Undefined;
            if (hasId && !(idVal.isString() || idVal.isDouble() || idVal.isNull())) {
                writeLine(socket, makeJsonRpcError(QJsonValue::Null, kJsonRpcInvalidRequest, QStringLiteral("invalid request id type")));
                continue;
            }

            if (req.value(QStringLiteral("jsonrpc")).toString() != QLatin1String("2.0")) {
                if (hasId) {
                    writeLine(socket, makeJsonRpcError(idVal, kJsonRpcInvalidRequest, QStringLiteral("jsonrpc must be '2.0'")));
                }
                continue;
            }
            const QJsonValue methodVal = req.value(QStringLiteral("method"));
            if (!methodVal.isString() || methodVal.toString().trimmed().isEmpty()) {
                if (hasId) {
                    writeLine(socket, makeJsonRpcError(idVal, kJsonRpcInvalidRequest, QStringLiteral("missing or invalid method")));
                }
                continue;
            }
            const QString method = methodVal.toString();
            const QJsonValue paramsVal = req.contains(QStringLiteral("params"))
                ? req.value(QStringLiteral("params"))
                : QJsonObject{};
            if (!(paramsVal.isObject() || paramsVal.isArray() || paramsVal.isNull() || paramsVal.isUndefined())) {
                if (hasId) {
                    writeLine(socket, makeJsonRpcError(idVal, kJsonRpcInvalidParams, QStringLiteral("params must be object or array")));
                }
                continue;
            }

            if (!handler_) {
                if (hasId) {
                    writeLine(socket, makeJsonRpcError(idVal, kJsonRpcMethodNotFound, QStringLiteral("no handler registered")));
                }
                continue;
            }

            QJsonObject resp = handler_(method, paramsVal, hasId ? idVal : QJsonValue::Null, peer);
            if (hasId) {
                if (!resp.contains(QStringLiteral("jsonrpc"))) {
                    resp.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
                }
                if (!resp.contains(QStringLiteral("id"))) {
                    resp.insert(QStringLiteral("id"), idVal);
                }
                writeLine(socket, resp);
            }
        }
    }
}

void UnixJsonRpcServer::handleDisconnected(QLocalSocket *socket) {
    clients_.remove(socket);
    if (socket) {
        socket->deleteLater();
    }
}

void UnixJsonRpcServer::writeLine(QLocalSocket *socket, const QJsonObject &obj) {
    if (!socket || socket->state() != QLocalSocket::ConnectedState) {
        return;
    }
    const QByteArray bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact) + '\n';
    socket->write(bytes);
    socket->flush();
}

QJsonObject UnixJsonRpcClient::call(
    const QString &socketPath,
    const QString &method,
    const QJsonValue &params,
    int timeoutMs,
    qsizetype maxFrameBytes,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    const QString cleanPath = QDir::cleanPath(socketPath.trimmed());
    const QByteArray pathUtf8 = QFile::encodeName(cleanPath);
    if (pathUtf8.isEmpty() || static_cast<std::size_t>(pathUtf8.size()) >= sizeof(sockaddr_un::sun_path)) {
        setErr(errorOut, QStringLiteral("invalid AF_UNIX socket path"));
        return {};
    }
    if (method.trimmed().isEmpty()) {
        setErr(errorOut, QStringLiteral("RPC method must not be empty"));
        return {};
    }

    const qsizetype frameCap = maxFrameBytes > 0 ? maxFrameBytes : kDefaultMaxJsonRpcFrameBytes;
    const int effTimeout = timeoutMs > 0 ? timeoutMs : 3000;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(effTimeout);

    const int rawFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (rawFd < 0) {
        setErr(errorOut, QStringLiteral("socket(AF_UNIX) failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return {};
    }
    ScopedFd sock(rawFd);

    sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, pathUtf8.constData(), static_cast<std::size_t>(pathUtf8.size()) + 1);

    const int connRc = ::connect(
        sock.fd,
        reinterpret_cast<const sockaddr *>(&addr),
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + static_cast<std::size_t>(pathUtf8.size()) + 1)
    );
    if (connRc < 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            setErr(errorOut, QStringLiteral("connect failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
            return {};
        }
        if (!waitPoll(sock.fd, POLLOUT, deadline, errorOut)) {
            return {};
        }
        int soErr = 0;
        socklen_t soLen = sizeof(soErr);
        if (::getsockopt(sock.fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) != 0 || soErr != 0) {
            setErr(errorOut, QStringLiteral("connect failed: %1").arg(QString::fromLocal8Bit(std::strerror(soErr))));
            return {};
        }
    }

    struct ucred cred {};
    socklen_t credLen = sizeof(cred);
    if (::getsockopt(sock.fd, SOL_SOCKET, SO_PEERCRED, &cred, &credLen) != 0
        || credLen != sizeof(cred)
        || cred.uid != ::geteuid()) {
        setErr(errorOut, QStringLiteral("server SO_PEERCRED UID mismatch"));
        return {};
    }

    const QJsonObject req{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), 1},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    };
    const QByteArray payload = QJsonDocument(req).toJson(QJsonDocument::Compact) + '\n';
    if (payload.size() - 1 > frameCap) {
        setErr(errorOut, QStringLiteral("outbound JSON-RPC frame exceeds cap"));
        return {};
    }

    qsizetype sent = 0;
    while (sent < payload.size()) {
        if (!waitPoll(sock.fd, POLLOUT, deadline, errorOut)) {
            return {};
        }
        const ssize_t n = ::send(sock.fd, payload.constData() + sent, static_cast<std::size_t>(payload.size() - sent), MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            setErr(errorOut, QStringLiteral("send failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
            return {};
        }
        sent += static_cast<qsizetype>(n);
    }

    QByteArray replyBuf;
    char buf[8192];
    for (;;) {
        const qsizetype nl = replyBuf.indexOf('\n');
        if (nl >= 0) {
            if (nl > frameCap) {
                setErr(errorOut, QStringLiteral("JSON-RPC reply exceeded frame cap"));
                return {};
            }
            const QByteArray line = replyBuf.left(nl).trimmed();
            QJsonParseError parseErr {};
            const QJsonDocument doc = QJsonDocument::fromJson(line, &parseErr);
            if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
                setErr(errorOut, QStringLiteral("invalid JSON-RPC response frame"));
                return {};
            }
            return doc.object();
        }
        if (replyBuf.size() > frameCap) {
            setErr(errorOut, QStringLiteral("JSON-RPC reply exceeded frame cap"));
            return {};
        }
        if (!waitPoll(sock.fd, POLLIN, deadline, errorOut)) {
            return {};
        }
        const ssize_t n = ::recv(sock.fd, buf, sizeof(buf), 0);
        if (n == 0) {
            setErr(errorOut, QStringLiteral("peer closed connection before newline"));
            return {};
        }
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            setErr(errorOut, QStringLiteral("recv failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
            return {};
        }
        if (replyBuf.size() + static_cast<qsizetype>(n) > frameCap + 1) {
            setErr(errorOut, QStringLiteral("JSON-RPC reply exceeded frame cap"));
            return {};
        }
        replyBuf.append(buf, static_cast<qsizetype>(n));
    }
}

} // namespace OmarchyKit::Core
