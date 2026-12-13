// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/single_instance.hpp"

#include "omarchy_kit/core/fs_util.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLocalSocket>
#include <QTimer>

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::Core {

namespace {

constexpr qsizetype kMaxIpcPayloadBytes = 256 * 1024;
constexpr int kClientIdleTimeoutMs = 3000;

} // namespace

SingleInstance::SingleInstance(const QString &serverName, QObject *parent) : QObject(parent) {
    const QString name = serverName.trimmed().isEmpty() ? QStringLiteral("omarchy-ipc") : serverName.trimmed();
    if (QDir::isAbsolutePath(name)) {
        socketPath_ = QDir::cleanPath(name);
        lockPath_ = socketPath_ + QStringLiteral(".lock");
    } else {
        const QString base = FsUtil::xdgRuntimeDir(QStringLiteral("omarchy"));
        socketPath_ = base + QLatin1Char('/') + name;
        lockPath_ = base + QLatin1Char('/') + name + QStringLiteral(".lock");
    }
}

SingleInstance::~SingleInstance() {
    stop();
}

bool SingleInstance::tryNotifyExisting(const QString &command, int timeoutMs) {
    QLocalSocket socket;
    socket.connectToServer(socketPath_, QIODevice::WriteOnly);
    if (!socket.waitForConnected(timeoutMs > 0 ? timeoutMs : 250)) {
        return false;
    }
    const qintptr fd = socket.socketDescriptor();
    if (fd >= 0) {
        struct ucred cred {};
        socklen_t credLen = sizeof(cred);
        if (::getsockopt(static_cast<int>(fd), SOL_SOCKET, SO_PEERCRED, &cred, &credLen) != 0
            || credLen != sizeof(cred)
            || cred.uid != ::geteuid()) {
            socket.abort();
            return false;
        }
    }
    socket.write((command.trimmed() + QLatin1Char('\n')).toUtf8());
    socket.flush();
    socket.waitForBytesWritten(300);
    socket.disconnectFromServer();
    return true;
}

bool SingleInstance::listen(QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    if (server_.isListening()) {
        return true;
    }

    const QString parentDir = QFileInfo(socketPath_).absolutePath();
    if (!FsUtil::ensurePrivateDir0700(parentDir, errorOut)) {
        return false;
    }

    lockFile_ = std::make_unique<QLockFile>(lockPath_);
    lockFile_->setStaleLockTime(0);
    if (!lockFile_->tryLock(50)) {
        if (errorOut) {
            *errorOut = QStringLiteral("single-instance lock held by active instance: %1").arg(lockPath_);
        }
        return false;
    }

    // Stale-socket recovery after acquiring QLockFile: refuse symlink, remove stale socket cleanly.
    const QByteArray sockRaw = QFile::encodeName(socketPath_);
    struct stat st {};
    if (::lstat(sockRaw.constData(), &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            if (errorOut) {
                *errorOut = QStringLiteral("refusing symlink at socket path: %1").arg(socketPath_);
            }
            lockFile_->unlock();
            return false;
        }
        (void)QLocalServer::removeServer(socketPath_);
        if (QFile::exists(socketPath_)) {
            (void)::unlink(sockRaw.constData());
        }
    }

    server_.setSocketOptions(QLocalServer::UserAccessOption);
    if (!server_.listen(socketPath_)) {
        if (errorOut) {
            *errorOut = server_.errorString();
        }
        lockFile_->unlock();
        return false;
    }
    (void)::chmod(sockRaw.constData(), 0600);

    connect(&server_, &QLocalServer::newConnection, this, [this] {
        while (auto *client = server_.nextPendingConnection()) {
            const qintptr fd = client->socketDescriptor();
            struct ucred cred {};
            socklen_t credLen = sizeof(cred);
            if (fd < 0
                || ::getsockopt(static_cast<int>(fd), SOL_SOCKET, SO_PEERCRED, &cred, &credLen) != 0
                || credLen != sizeof(cred)
                || cred.uid != ::geteuid()) {
                client->abort();
                client->deleteLater();
                continue;
            }

            struct ClientConnState {
                QByteArray buf;
                bool emitted = false;
            };
            auto state = std::make_shared<ClientConnState>();
            auto *idleTimer = new QTimer(client);
            idleTimer->setSingleShot(true);
            idleTimer->setInterval(kClientIdleTimeoutMs);
            connect(idleTimer, &QTimer::timeout, client, [client, state] {
                state->emitted = true;
                client->disconnectFromServer();
            });
            idleTimer->start();

            auto flushCommand = [this, client, state]() {
                if (state->emitted) {
                    return;
                }
                const QString cmd = QString::fromUtf8(state->buf).trimmed();
                if (!cmd.isEmpty()) {
                    state->emitted = true;
                    emit commandReceived(cmd);
                }
                client->disconnectFromServer();
            };

            connect(client, &QLocalSocket::readyRead, this, [client, state, idleTimer, flushCommand] {
                idleTimer->start();
                const qsizetype remaining = kMaxIpcPayloadBytes - state->buf.size();
                if (remaining <= 0) {
                    state->emitted = true;
                    client->disconnectFromServer();
                    return;
                }
                state->buf.append(client->read(remaining));
                const qsizetype nl = state->buf.indexOf('\n');
                if (nl >= 0) {
                    state->buf.truncate(nl);
                    flushCommand();
                }
            });
            connect(client, &QLocalSocket::disconnected, this, [client, flushCommand] {
                flushCommand();
                client->deleteLater();
            });
        }
    });
    return true;
}

void SingleInstance::stop() {
    if (server_.isListening()) {
        server_.close();
    }
    if (!socketPath_.isEmpty()) {
        (void)QLocalServer::removeServer(socketPath_);
    }
    if (lockFile_) {
        lockFile_->unlock();
        lockFile_.reset();
    }
}

} // namespace OmarchyKit::Core
