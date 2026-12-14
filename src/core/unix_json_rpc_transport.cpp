// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"

#include "omarchy_kit/core/fs_util.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QList>
#include <QMetaObject>
#include <QThread>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <mutex>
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

UnixJsonRpcServer::Options normalizeOptions(UnixJsonRpcServer::Options opts) {
    if (opts.maxFrameBytes <= 0) {
        opts.maxFrameBytes = kDefaultMaxJsonRpcFrameBytes;
    }
    if (opts.maxClients <= 0) {
        opts.maxClients = 128;
    }
    if (opts.maxConnectionsPerPid <= 0) {
        opts.maxConnectionsPerPid = 16;
    }
    if (opts.maxFramesPerTick <= 0) {
        opts.maxFramesPerTick = kMaxFramesPerTick;
    }
    if (opts.maxWriteBufferBytes <= 0) {
        opts.maxWriteBufferBytes = 4 * 1024 * 1024;
    }
    if (opts.maxInFlightPerClient <= 0) {
        opts.maxInFlightPerClient = 32;
    }
    return opts;
}

QJsonObject makeBackpressureError(const QJsonValue &id, qint64 limit, const QString &message) {
    return makeJsonRpcError(
        id,
        kJsonRpcBackpressure,
        message,
        QJsonObject{
            {QStringLiteral("code"), QStringLiteral("backpressure")},
            {QStringLiteral("limit"), limit},
        }
    );
}

} // namespace

struct UnixJsonRpcServer::ServerLifecycle {
    std::mutex mutex;
    UnixJsonRpcServer *server = nullptr;
};

struct UnixJsonRpcServer::ClientState {
    quint64 connectionId = 0;
    QPointer<QLocalSocket> socket;
    QByteArray buffer;
    PeerProvenance provenance;
    QString connCancelId;
    std::atomic<int> inFlightCount{0};
    qint64 lastActivityMs = 0;
    bool pidCounted = false;
    bool closed = false;
    bool drainScheduled = false;
    bool oversizedRejected = false;
};

struct RpcResponder::Impl {
    QPointer<UnixJsonRpcServer> server;
    std::shared_ptr<UnixJsonRpcServer::ServerLifecycle> lifecycle;
    std::shared_ptr<CancellationRegistry> cancellationRegistry;
    std::weak_ptr<UnixJsonRpcServer::ClientState> client;
    quint64 connectionId = 0;
    QJsonValue requestId;
    bool hasId = false;
    QString reqCancelId;
    std::stop_token stopToken;
    std::atomic<bool> replied{false};
    std::atomic<bool> finalized{false};

    ~Impl() {
        finalize();
    }

    void finalize() {
        if (finalized.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        if (auto st = client.lock()) {
            const int prev = st->inFlightCount.fetch_sub(1, std::memory_order_acq_rel);
            if (prev <= 0) {
                st->inFlightCount.store(0, std::memory_order_release);
            }
        }
        if (cancellationRegistry && !reqCancelId.isEmpty()) {
            cancellationRegistry->unregister(reqCancelId);
        }
    }
};

RpcResponder::RpcResponder(std::shared_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

RpcResponder::~RpcResponder() {
    finalizeIfNeeded();
}

RpcResponder::RpcResponder(RpcResponder &&other) noexcept
    : impl_(std::move(other.impl_)) {}

RpcResponder &RpcResponder::operator=(RpcResponder &&other) noexcept {
    if (this != &other) {
        finalizeIfNeeded();
        impl_ = std::move(other.impl_);
    }
    return *this;
}

void RpcResponder::finalizeIfNeeded() {
    if (impl_ && !impl_->replied.load(std::memory_order_acquire)) {
        impl_->finalize();
    }
}

bool RpcResponder::isValid() const {
    return impl_ != nullptr && !impl_->client.expired();
}

bool RpcResponder::hasReplied() const {
    return impl_ != nullptr && impl_->replied.load(std::memory_order_acquire);
}

quint64 RpcResponder::connectionId() const {
    return impl_ ? impl_->connectionId : 0;
}

std::stop_token RpcResponder::stopToken() const {
    return impl_ ? impl_->stopToken : std::stop_token{};
}

bool RpcResponder::sendReply(const QJsonObject &response) {
    if (!impl_) {
        return false;
    }
    if (impl_->replied.exchange(true, std::memory_order_acq_rel)) {
        return false;
    }

    auto impl = impl_;
    if (!impl->lifecycle) {
        impl->finalize();
        return false;
    }

    std::unique_lock<std::mutex> lock(impl->lifecycle->mutex);
    UnixJsonRpcServer *srv = impl->lifecycle->server;
    if (!srv) {
        lock.unlock();
        impl->finalize();
        return false;
    }

    if (QThread::currentThread() == srv->thread()) {
        QPointer<UnixJsonRpcServer> guardedSrv = impl->server;
        lock.unlock();
        bool sent = false;
        if (guardedSrv) {
            if (auto st = impl->client.lock()) {
                if (!st->closed) {
                    guardedSrv->deliverAsyncReplyOnServerThread(st, impl->requestId, impl->hasId, response);
                    sent = true;
                }
            }
        }
        impl->finalize();
        return sent;
    }

    // Hold lifecycle->mutex across QMetaObject::invokeMethod so ~UnixJsonRpcServer()
    // cannot destroy the QObject concurrently.
    const bool queued = QMetaObject::invokeMethod(
        srv,
        [impl, response]() {
            if (impl->server) {
                if (auto st = impl->client.lock()) {
                    if (!st->closed) {
                        impl->server->deliverAsyncReplyOnServerThread(st, impl->requestId, impl->hasId, response);
                    }
                }
            }
            impl->finalize();
        },
        Qt::QueuedConnection
    );
    lock.unlock();
    if (!queued) {
        impl->finalize();
    }
    return queued;
}

bool RpcResponder::sendNotification(const QString &method, const QJsonObject &params) {
    if (!impl_ || !impl_->lifecycle || method.trimmed().isEmpty()) {
        return false;
    }

    auto impl = impl_;
    std::unique_lock<std::mutex> lock(impl->lifecycle->mutex);
    UnixJsonRpcServer *srv = impl->lifecycle->server;
    if (!srv) {
        return false;
    }

    if (QThread::currentThread() == srv->thread()) {
        QPointer<UnixJsonRpcServer> guardedSrv = impl->server;
        lock.unlock();
        if (!guardedSrv) {
            return false;
        }
        return guardedSrv->sendNotification(impl->connectionId, method, params);
    }

    const bool queued = QMetaObject::invokeMethod(
        srv,
        [impl, method, params]() {
            if (impl->server) {
                (void)impl->server->sendNotification(impl->connectionId, method, params);
            }
        },
        Qt::QueuedConnection
    );
    return queued;
}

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
    : QObject(parent) {
    Options opts;
    opts.maxFrameBytes = maxFrameBytes > 0 ? maxFrameBytes : kDefaultMaxJsonRpcFrameBytes;
    options_ = normalizeOptions(opts);
    initLifecycle();
}

UnixJsonRpcServer::UnixJsonRpcServer(const Options &options, QObject *parent)
    : QObject(parent),
      options_(normalizeOptions(options)) {
    initLifecycle();
}

void UnixJsonRpcServer::initLifecycle() {
    cancellationRegistry_ = std::make_shared<CancellationRegistry>();
    lifecycle_ = std::make_shared<ServerLifecycle>();
    std::lock_guard<std::mutex> lock(lifecycle_->mutex);
    lifecycle_->server = this;
}

UnixJsonRpcServer::~UnixJsonRpcServer() {
    if (lifecycle_) {
        std::lock_guard<std::mutex> lock(lifecycle_->mutex);
        lifecycle_->server = nullptr;
    }
    stop();
}

void UnixJsonRpcServer::setRequestHandler(RequestHandler handler) {
    handler_ = std::move(handler);
    asyncHandler_ = nullptr;
}

void UnixJsonRpcServer::setAsyncRequestHandler(AsyncRequestHandler handler) {
    asyncHandler_ = std::move(handler);
    handler_ = nullptr;
}

void UnixJsonRpcServer::setOptions(const Options &options) {
    options_ = normalizeOptions(options);
    if (isListening()) {
        stopIdleTimer();
        startIdleTimerIfNeeded();
    }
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
    startIdleTimerIfNeeded();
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

    const int fd = static_cast<int>(socketDescriptor);
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        setErr(errorOut, QStringLiteral("failed to set O_NONBLOCK on adopted listening descriptor"));
        return false;
    }
    const int fdFlags = ::fcntl(fd, F_GETFD, 0);
    if (fdFlags >= 0) {
        (void)::fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC);
    }

    sockaddr_un un {};
    socklen_t unLen = sizeof(un);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&un), &unLen) == 0 && un.sun_family == AF_UNIX) {
        const qsizetype pathOffset = static_cast<qsizetype>(offsetof(sockaddr_un, sun_path));
        if (static_cast<qsizetype>(unLen) > pathOffset && un.sun_path[0] != '\0') {
            const qsizetype rawLen = static_cast<qsizetype>(unLen) - pathOffset;
            const qsizetype nulIdx = QByteArray::fromRawData(un.sun_path, rawLen).indexOf('\0');
            const qsizetype len = (nulIdx >= 0) ? nulIdx : rawLen;
            socketPath_ = QFile::decodeName(QByteArray(un.sun_path, len));
        }
    }

    // Do NOT adopt systemd LISTEN_FDS through QLocalServer::listen(qintptr):
    // Qt 6's QLocalServerPrivate::closeServer() calls QFile::remove(fullServerName),
    // which would unlink the systemd-managed socket path on service stop/restart.
    adoptedListenFd_ = fd;
    ownsSocketFile_ = false;
    adoptedNotifier_ = std::make_unique<QSocketNotifier>(adoptedListenFd_, QSocketNotifier::Read, this);
    connect(adoptedNotifier_.get(), &QSocketNotifier::activated, this, &UnixJsonRpcServer::onAdoptedAcceptReady);
    startIdleTimerIfNeeded();
    return true;
}

void UnixJsonRpcServer::stop() {
    stopIdleTimer();
    if (adoptedNotifier_) {
        adoptedNotifier_->setEnabled(false);
        adoptedNotifier_.reset();
    }
    if (adoptedListenFd_ >= 0) {
        ::close(adoptedListenFd_);
        adoptedListenFd_ = -1;
    }
    const QList<std::shared_ptr<ClientState>> states = clients_.values();
    clients_.clear();
    connectionsById_.clear();
    pidConnectionCounts_.clear();
    for (const std::shared_ptr<ClientState> &state : states) {
        if (!state) {
            continue;
        }
        state->closed = true;
        state->pidCounted = false;
        if (cancellationRegistry_ && !state->connCancelId.isEmpty()) {
            (void)cancellationRegistry_->cancel(state->connCancelId);
            cancellationRegistry_->unregister(state->connCancelId);
        }
        if (state->socket) {
            state->socket->disconnect(this);
            state->socket->close();
            state->socket->deleteLater();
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
    return (server_ != nullptr && server_->isListening()) || adoptedListenFd_ >= 0;
}

bool UnixJsonRpcServer::sendNotification(
    quint64 connectionId,
    const QString &method,
    const QJsonObject &params
) {
    if (connectionId == 0 || method.trimmed().isEmpty()) {
        return false;
    }
    const auto it = connectionsById_.constFind(connectionId);
    if (it == connectionsById_.cend() || !it.value()) {
        return false;
    }
    const std::shared_ptr<ClientState> state = it.value();
    if (state->closed || !state->socket || state->socket->state() != QLocalSocket::ConnectedState) {
        return false;
    }

    const QJsonObject notif{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    };
    return tryWriteLine(state, notif, /*allowBackpressureFallback=*/false);
}

bool UnixJsonRpcServer::cancelConnectionRequests(quint64 connectionId) {
    if (connectionId == 0 || !cancellationRegistry_) {
        return false;
    }
    const auto it = connectionsById_.constFind(connectionId);
    if (it == connectionsById_.cend() || !it.value()) {
        return false;
    }
    return cancellationRegistry_->cancel(it.value()->connCancelId);
}

void UnixJsonRpcServer::startIdleTimerIfNeeded() {
    if (options_.idleTimeoutMs <= 0) {
        return;
    }
    if (!idleTimer_) {
        idleTimer_ = new QTimer(this);
        connect(idleTimer_, &QTimer::timeout, this, &UnixJsonRpcServer::sweepIdleClients);
    }
    const int intervalMs = std::clamp(options_.idleTimeoutMs / 4, 50, 30000);
    idleTimer_->start(intervalMs);
}

void UnixJsonRpcServer::stopIdleTimer() {
    if (idleTimer_) {
        idleTimer_->stop();
        idleTimer_->deleteLater();
        idleTimer_ = nullptr;
    }
}

void UnixJsonRpcServer::sweepIdleClients() {
    if (options_.idleTimeoutMs <= 0 || clients_.isEmpty()) {
        return;
    }
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    const QList<std::shared_ptr<ClientState>> snapshot = clients_.values();
    for (const std::shared_ptr<ClientState> &state : snapshot) {
        if (!state || state->closed) {
            continue;
        }
        if (state->inFlightCount.load(std::memory_order_acquire) > 0) {
            continue;
        }
        if (nowMs - state->lastActivityMs >= static_cast<qint64>(options_.idleTimeoutMs)) {
            QPointer<QLocalSocket> sock = state->socket;
            cleanupClient(state);
            if (sock) {
                sock->disconnectFromServer();
                sock->deleteLater();
            }
        }
    }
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
        attachClientSocket(sock);
    }
}

void UnixJsonRpcServer::onAdoptedAcceptReady() {
    if (adoptedListenFd_ < 0) {
        return;
    }
    for (;;) {
        const int clientFd = ::accept4(adoptedListenFd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (clientFd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        auto *sock = new QLocalSocket(this);
        if (!sock->setSocketDescriptor(clientFd, QLocalSocket::ConnectedState, QIODevice::ReadWrite)) {
            sock->deleteLater();
            ::close(clientFd);
            continue;
        }
        attachClientSocket(sock);
    }
}

void UnixJsonRpcServer::attachClientSocket(QLocalSocket *sock) {
    if (!sock) {
        return;
    }
    if (clients_.size() >= options_.maxClients) {
        sock->abort();
        sock->deleteLater();
        return;
    }

    const qintptr fd = sock->socketDescriptor();
    const PeerProvenance prov = PeerProvenance::inspectUnixPeer(static_cast<int>(fd), extraTrustedUiBinaries_);
    if (!prov.verified) {
        sock->abort();
        sock->deleteLater();
        return;
    }

    const int currentPidCount = pidConnectionCounts_.value(prov.pid, 0);
    if (currentPidCount >= options_.maxConnectionsPerPid) {
        sock->abort();
        sock->deleteLater();
        return;
    }

    auto state = std::make_shared<ClientState>();
    state->connectionId = ++nextConnectionId_;
    state->socket = sock;
    state->provenance = prov;
    state->connCancelId = QStringLiteral("conn:%1").arg(state->connectionId);
    state->lastActivityMs = QDateTime::currentMSecsSinceEpoch();
    state->pidCounted = true;
    pidConnectionCounts_.insert(prov.pid, currentPidCount + 1);

    if (cancellationRegistry_) {
        (void)cancellationRegistry_->registerToken(state->connCancelId);
    }

    clients_.insert(sock, state);
    connectionsById_.insert(state->connectionId, state);

    connect(sock, &QLocalSocket::readyRead, this, [this, sock]() {
        handleReadyRead(sock);
    });
    connect(sock, &QLocalSocket::disconnected, this, [this, sock]() {
        handleDisconnected(sock);
    });
    emit clientConnected(prov);
}

void UnixJsonRpcServer::handleReadyRead(QLocalSocket *socket) {
    auto it = clients_.find(socket);
    if (!socket || it == clients_.end() || !it.value()) {
        return;
    }
    const std::shared_ptr<ClientState> state = it.value();
    if (state->closed || state->oversizedRejected) {
        return;
    }
    state->lastActivityMs = QDateTime::currentMSecsSinceEpoch();
    drainClientFrames(state);
}

void UnixJsonRpcServer::drainClientFrames(const std::shared_ptr<ClientState> &state) {
    if (!state || state->closed || state->oversizedRejected || !state->socket) {
        return;
    }

    QList<QByteArray> extractedFrames;
    const int tickCap = std::max(1, options_.maxFramesPerTick);
    extractedFrames.reserve(std::min(tickCap, 32));

    while (extractedFrames.size() < tickCap) {
        if (!state->socket || state->closed || state->oversizedRejected) {
            return;
        }

        const qsizetype nlIdx = state->buffer.indexOf('\n');
        if (nlIdx >= 0) {
            if (nlIdx > options_.maxFrameBytes) {
                rejectOversizedAndClose(state);
                return;
            }
            const QByteArray line = state->buffer.left(nlIdx).trimmed();
            state->buffer.remove(0, nlIdx + 1);
            if (!line.isEmpty()) {
                extractedFrames.append(line);
            }
            continue;
        }

        if (state->buffer.size() > options_.maxFrameBytes) {
            rejectOversizedAndClose(state);
            return;
        }

        const qint64 avail = state->socket->bytesAvailable();
        if (avail <= 0) {
            break;
        }

        const qsizetype remainingAllowed = (options_.maxFrameBytes + 1) - state->buffer.size();
        if (remainingAllowed <= 0) {
            rejectOversizedAndClose(state);
            return;
        }
        const qsizetype toRead = std::min<qsizetype>({
            static_cast<qsizetype>(avail),
            remainingAllowed,
            65536
        });
        state->buffer.append(state->socket->read(toRead));
    }

    const bool moreRemaining = !state->closed
        && !state->oversizedRejected
        && state->socket
        && (state->buffer.contains('\n') || state->socket->bytesAvailable() > 0);
    if (moreRemaining && !state->drainScheduled) {
        state->drainScheduled = true;
        std::weak_ptr<ClientState> weakState = state;
        QTimer::singleShot(0, this, [this, weakState]() {
            if (auto st = weakState.lock()) {
                st->drainScheduled = false;
                if (!st->closed && !st->oversizedRejected) {
                    drainClientFrames(st);
                }
            }
        });
    }

    QPointer<UnixJsonRpcServer> selfGuard(this);
    for (const QByteArray &line : extractedFrames) {
        if (!selfGuard || state->closed || state->oversizedRejected || !state->socket) {
            break;
        }
        dispatchFrame(state, line);
    }
}

void UnixJsonRpcServer::dispatchFrame(const std::shared_ptr<ClientState> &state, const QByteArray &line) {
    if (!state || state->closed || !state->socket) {
        return;
    }

    QJsonParseError parseErr {};
    const QJsonDocument doc = QJsonDocument::fromJson(line, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        (void)tryWriteLine(state, makeJsonRpcError(QJsonValue::Null, kJsonRpcParseError, QStringLiteral("invalid JSON-RPC frame")));
        return;
    }

    const QJsonObject req = doc.object();
    const bool hasId = req.contains(QStringLiteral("id"));
    const QJsonValue idVal = hasId ? req.value(QStringLiteral("id")) : QJsonValue::Undefined;
    if (hasId && !(idVal.isString() || idVal.isDouble() || idVal.isNull())) {
        (void)tryWriteLine(state, makeJsonRpcError(QJsonValue::Null, kJsonRpcInvalidRequest, QStringLiteral("invalid request id type")));
        return;
    }

    if (req.value(QStringLiteral("jsonrpc")).toString() != QLatin1String("2.0")) {
        if (hasId) {
            (void)tryWriteLine(state, makeJsonRpcError(idVal, kJsonRpcInvalidRequest, QStringLiteral("jsonrpc must be '2.0'")));
        }
        return;
    }
    const QJsonValue methodVal = req.value(QStringLiteral("method"));
    if (!methodVal.isString() || methodVal.toString().trimmed().isEmpty()) {
        if (hasId) {
            (void)tryWriteLine(state, makeJsonRpcError(idVal, kJsonRpcInvalidRequest, QStringLiteral("missing or invalid method")));
        }
        return;
    }
    const QString method = methodVal.toString();
    const QJsonValue paramsVal = req.contains(QStringLiteral("params"))
        ? req.value(QStringLiteral("params"))
        : QJsonObject{};
    if (!(paramsVal.isObject() || paramsVal.isArray() || paramsVal.isNull() || paramsVal.isUndefined())) {
        if (hasId) {
            (void)tryWriteLine(state, makeJsonRpcError(idVal, kJsonRpcInvalidParams, QStringLiteral("params must be object or array")));
        }
        return;
    }

    if (!handler_ && !asyncHandler_) {
        if (hasId) {
            (void)tryWriteLine(state, makeJsonRpcError(idVal, kJsonRpcMethodNotFound, QStringLiteral("no handler registered")));
        }
        return;
    }

    // Backpressure: write buffer saturation check before accepting more work.
    if (options_.maxWriteBufferBytes > 0 && state->socket->bytesToWrite() >= options_.maxWriteBufferBytes) {
        if (hasId && state->socket->bytesToWrite() <= options_.maxWriteBufferBytes + 4096) {
            writeRawLineUnchecked(
                state->socket,
                makeBackpressureError(
                    idVal,
                    static_cast<qint64>(options_.maxWriteBufferBytes),
                    QStringLiteral("client write buffer saturated")
                )
            );
        }
        return;
    }

    // Backpressure: in-flight request cap per client.
    if (options_.maxInFlightPerClient > 0
        && state->inFlightCount.load(std::memory_order_acquire) >= options_.maxInFlightPerClient) {
        if (hasId) {
            (void)tryWriteLine(
                state,
                makeBackpressureError(
                    idVal,
                    static_cast<qint64>(options_.maxInFlightPerClient),
                    QStringLiteral("in-flight request limit exceeded")
                )
            );
        }
        return;
    }

    const PeerProvenance peer = state->provenance;

    if (asyncHandler_) {
        if (paramsVal.isArray()) {
            if (hasId) {
                (void)tryWriteLine(state, makeJsonRpcError(idVal, kJsonRpcInvalidParams, QStringLiteral("params must be an object")));
            }
            return;
        }

        const QJsonObject paramsObj = paramsVal.isObject() ? paramsVal.toObject() : QJsonObject{};
        state->inFlightCount.fetch_add(1, std::memory_order_acq_rel);

        auto impl = std::make_shared<RpcResponder::Impl>();
        impl->server = this;
        impl->lifecycle = lifecycle_;
        impl->cancellationRegistry = cancellationRegistry_;
        impl->client = state;
        impl->connectionId = state->connectionId;
        impl->requestId = hasId ? idVal : QJsonValue::Null;
        impl->hasId = hasId;
        impl->reqCancelId = QStringLiteral("conn:%1:req:%2").arg(state->connectionId).arg(++nextRequestSeq_);
        if (cancellationRegistry_) {
            impl->stopToken = cancellationRegistry_->registerToken(impl->reqCancelId, state->connCancelId);
        }

        RpcResponder responder(std::move(impl));
        asyncHandler_(method, paramsObj, hasId ? idVal : QJsonValue::Null, peer, state->connectionId, std::move(responder));
        return;
    }

    // Legacy synchronous handler wrapper (100% compatible with 0.1.x).
    state->inFlightCount.fetch_add(1, std::memory_order_acq_rel);
    QJsonObject resp = handler_(method, paramsVal, hasId ? idVal : QJsonValue::Null, peer);
    const int prevInFlight = state->inFlightCount.fetch_sub(1, std::memory_order_acq_rel);
    if (prevInFlight <= 0) {
        state->inFlightCount.store(0, std::memory_order_release);
    }

    if (hasId && !state->closed) {
        if (!resp.contains(QStringLiteral("jsonrpc"))) {
            resp.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
        }
        if (!resp.contains(QStringLiteral("id"))) {
            resp.insert(QStringLiteral("id"), idVal);
        }
        (void)tryWriteLine(state, resp, /*allowBackpressureFallback=*/true, idVal);
    }
}

void UnixJsonRpcServer::deliverAsyncReplyOnServerThread(
    const std::shared_ptr<ClientState> &state,
    const QJsonValue &idVal,
    bool hasId,
    QJsonObject response
) {
    if (!hasId || !state || state->closed || !state->socket) {
        return;
    }
    if (!response.contains(QStringLiteral("jsonrpc"))) {
        response.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    }
    if (!response.contains(QStringLiteral("id"))) {
        response.insert(QStringLiteral("id"), idVal);
    }
    (void)tryWriteLine(state, response, /*allowBackpressureFallback=*/true, idVal);
}

void UnixJsonRpcServer::cleanupClient(const std::shared_ptr<ClientState> &state) {
    if (!state) {
        return;
    }
    state->closed = true;
    if (state->socket) {
        clients_.remove(state->socket.data());
    }
    connectionsById_.remove(state->connectionId);
    if (state->pidCounted) {
        state->pidCounted = false;
        const int prev = pidConnectionCounts_.value(state->provenance.pid, 0);
        if (prev <= 1) {
            pidConnectionCounts_.remove(state->provenance.pid);
        } else {
            pidConnectionCounts_.insert(state->provenance.pid, prev - 1);
        }
    }
    if (cancellationRegistry_ && !state->connCancelId.isEmpty()) {
        (void)cancellationRegistry_->cancel(state->connCancelId);
        cancellationRegistry_->unregister(state->connCancelId);
    }
}

void UnixJsonRpcServer::rejectOversizedAndClose(const std::shared_ptr<ClientState> &state) {
    if (!state || state->oversizedRejected) {
        return;
    }
    state->oversizedRejected = true;
    QPointer<QLocalSocket> socket = state->socket;
    cleanupClient(state);
    if (!socket) {
        return;
    }
    disconnect(socket, &QLocalSocket::readyRead, this, nullptr);
    writeRawLineUnchecked(
        socket,
        makeJsonRpcError(QJsonValue::Null, kJsonRpcInvalidRequest, QStringLiteral("frame exceeds maximum size"))
    );
    socket->flush();
    socket->disconnectFromServer();
}

void UnixJsonRpcServer::handleDisconnected(QLocalSocket *socket) {
    auto it = clients_.find(socket);
    if (it != clients_.end()) {
        const std::shared_ptr<ClientState> state = it.value();
        cleanupClient(state);
    }
    if (socket) {
        socket->deleteLater();
    }
}

bool UnixJsonRpcServer::tryWriteLine(
    const std::shared_ptr<ClientState> &state,
    const QJsonObject &obj,
    bool allowBackpressureFallback,
    const QJsonValue &fallbackId
) {
    if (!state || state->closed || !state->socket || state->socket->state() != QLocalSocket::ConnectedState) {
        return false;
    }
    const QByteArray bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact) + '\n';
    if (options_.maxWriteBufferBytes > 0
        && state->socket->bytesToWrite() + bytes.size() > options_.maxWriteBufferBytes) {
        if (allowBackpressureFallback && !fallbackId.isUndefined()
            && state->socket->bytesToWrite() <= options_.maxWriteBufferBytes + 4096) {
            writeRawLineUnchecked(
                state->socket,
                makeBackpressureError(
                    fallbackId,
                    static_cast<qint64>(options_.maxWriteBufferBytes),
                    QStringLiteral("write buffer cap exceeded")
                )
            );
        }
        return false;
    }
    state->socket->write(bytes);
    state->socket->flush();
    state->lastActivityMs = QDateTime::currentMSecsSinceEpoch();
    return true;
}

void UnixJsonRpcServer::writeRawLineUnchecked(QLocalSocket *socket, const QJsonObject &obj) {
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
