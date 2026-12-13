// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/hyprland_ipc.hpp"

#include <QDir>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>
#include <QRegularExpression>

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
    explicit ScopedFd(int handle) : fd(handle) {}
    ~ScopedFd() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;
};

void setError(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

QString errnoMessage(const QString &prefix, int errNum) {
    return QStringLiteral("%1: %2").arg(prefix, QString::fromLocal8Bit(std::strerror(errNum)));
}

int remainingTimeoutMs(const std::chrono::steady_clock::time_point &deadline) {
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

bool waitForEvents(
    int fd,
    short events,
    const std::chrono::steady_clock::time_point &deadline,
    short *reventsOut,
    QString *errorOut
) {
    for (;;) {
        const int remMs = remainingTimeoutMs(deadline);
        if (remMs <= 0) {
            setError(errorOut, QStringLiteral("Hyprland IPC operation timed out"));
            return false;
        }

        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;

        const int rc = ::poll(&pfd, 1, remMs);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            setError(errorOut, errnoMessage(QStringLiteral("poll failed"), errno));
            return false;
        }
        if (rc == 0) {
            setError(errorOut, QStringLiteral("Hyprland IPC operation timed out"));
            return false;
        }
        if (reventsOut) {
            *reventsOut = pfd.revents;
        }
        return true;
    }
}

bool hasControlLineBreakOrNull(const QString &value) {
    for (const QChar ch : value) {
        if (ch == QLatin1Char('\r') || ch == QLatin1Char('\n') || ch == QChar(u'\0')) {
            return true;
        }
    }
    return false;
}

bool isValidDispatcherName(const QString &dispatcher) {
    if (dispatcher.isEmpty()) {
        return false;
    }
    for (const QChar ch : dispatcher) {
        if (ch == QLatin1Char('\r') || ch == QLatin1Char('\n') || ch == QChar(u'\0') || ch.isSpace()) {
            return false;
        }
    }
    return true;
}

} // namespace

HyprlandIpc::HyprlandIpc(const QString &socketPathOverride, int timeoutMs)
    : socketPathOverride_(socketPathOverride),
      timeoutMs_(timeoutMs > 0 ? timeoutMs : kDefaultHyprlandTimeoutMs) {}

bool HyprlandIpc::isValidInstanceSignature(const QString &signature) {
    if (signature.isEmpty()
        || signature == QLatin1String(".")
        || signature == QLatin1String("..")
        || signature.contains(QStringLiteral(".."))) {
        return false;
    }
    static const QRegularExpression kSigRe(QStringLiteral(R"(\A[A-Za-z0-9._-]+\z)"));
    return kSigRe.match(signature).hasMatch();
}

QString HyprlandIpc::resolveSocketPath(const QString &runtimeDir, const QString &instanceSignature) {
    if (runtimeDir.isEmpty() || !QDir::isAbsolutePath(runtimeDir)) {
        return {};
    }
    if (!isValidInstanceSignature(instanceSignature)) {
        return {};
    }
    return QDir::cleanPath(runtimeDir)
        + QStringLiteral("/hypr/")
        + instanceSignature
        + QStringLiteral("/.socket.sock");
}

QString HyprlandIpc::socketPath() const {
    if (!socketPathOverride_.isEmpty()) {
        return socketPathOverride_;
    }
    const QString runtimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR");
    const QString instanceSig = qEnvironmentVariable("HYPRLAND_INSTANCE_SIGNATURE");
    return resolveSocketPath(runtimeDir, instanceSig);
}

bool HyprlandIpc::isAvailable() const {
    const QString path = socketPath();
    if (path.isEmpty()) {
        return false;
    }
    const QByteArray utf8 = path.toUtf8();
    if (utf8.isEmpty() || static_cast<std::size_t>(utf8.size()) >= sizeof(sockaddr_un::sun_path)) {
        return false;
    }
    struct stat st {};
    if (::stat(utf8.constData(), &st) != 0) {
        return false;
    }
    return S_ISSOCK(st.st_mode);
}

QByteArray HyprlandIpc::rawCommand(const QByteArray &cmd, QString *errorOut) const {
    if (errorOut) {
        errorOut->clear();
    }
    if (cmd.isEmpty()) {
        setError(errorOut, QStringLiteral("Hyprland IPC command must not be empty"));
        return {};
    }

    const QString path = socketPath();
    if (path.isEmpty()) {
        setError(errorOut, QStringLiteral("Hyprland IPC socket path is not configured or invalid"));
        return {};
    }

    const QByteArray pathUtf8 = path.toUtf8();
    if (pathUtf8.isEmpty() || static_cast<std::size_t>(pathUtf8.size()) >= sizeof(sockaddr_un::sun_path)) {
        setError(errorOut, QStringLiteral("Hyprland IPC socket path exceeds AF_UNIX sun_path limit"));
        return {};
    }

    const int rawFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (rawFd < 0) {
        setError(errorOut, errnoMessage(QStringLiteral("socket(AF_UNIX) failed"), errno));
        return {};
    }
    ScopedFd sock(rawFd);

    sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, pathUtf8.constData(), static_cast<std::size_t>(pathUtf8.size()) + 1);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs_);

    const int connectRc = ::connect(
        sock.fd,
        reinterpret_cast<const sockaddr *>(&addr),
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + static_cast<std::size_t>(pathUtf8.size()) + 1)
    );
    if (connectRc < 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            setError(errorOut, errnoMessage(QStringLiteral("connect to Hyprland IPC socket failed"), errno));
            return {};
        }
        short revents = 0;
        if (!waitForEvents(sock.fd, POLLOUT, deadline, &revents, errorOut)) {
            return {};
        }
        int soErr = 0;
        socklen_t soLen = sizeof(soErr);
        if (::getsockopt(sock.fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen) < 0) {
            setError(errorOut, errnoMessage(QStringLiteral("getsockopt(SO_ERROR) failed"), errno));
            return {};
        }
        if (soErr != 0) {
            setError(errorOut, errnoMessage(QStringLiteral("connect to Hyprland IPC socket failed"), soErr));
            return {};
        }
    }

    struct ucred cred {};
    socklen_t credLen = sizeof(cred);
    if (::getsockopt(sock.fd, SOL_SOCKET, SO_PEERCRED, &cred, &credLen) != 0
        || credLen != sizeof(cred)
        || cred.uid != ::geteuid()) {
        setError(errorOut, QStringLiteral("Hyprland IPC peer UID mismatch"));
        return {};
    }

    qsizetype totalWritten = 0;
    while (totalWritten < cmd.size()) {
        short revents = 0;
        if (!waitForEvents(sock.fd, POLLOUT, deadline, &revents, errorOut)) {
            return {};
        }
        if ((revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (revents & POLLOUT) == 0) {
            setError(errorOut, QStringLiteral("Hyprland IPC socket closed while writing command"));
            return {};
        }
        const ssize_t n = ::send(
            sock.fd,
            cmd.constData() + totalWritten,
            static_cast<std::size_t>(cmd.size() - totalWritten),
            MSG_NOSIGNAL
        );
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            setError(errorOut, errnoMessage(QStringLiteral("send to Hyprland IPC socket failed"), errno));
            return {};
        }
        totalWritten += static_cast<qsizetype>(n);
    }

    QByteArray reply;
    char buf[16384];
    for (;;) {
        short revents = 0;
        if (!waitForEvents(sock.fd, POLLIN, deadline, &revents, errorOut)) {
            return {};
        }
        if ((revents & POLLERR) != 0 && (revents & POLLIN) == 0) {
            setError(errorOut, QStringLiteral("Hyprland IPC socket reported read error"));
            return {};
        }
        const ssize_t n = ::recv(sock.fd, buf, sizeof(buf), 0);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            setError(errorOut, errnoMessage(QStringLiteral("recv from Hyprland IPC socket failed"), errno));
            return {};
        }
        const qsizetype chunkLen = static_cast<qsizetype>(n);
        if (reply.size() + chunkLen > kMaxHyprlandReplyBytes) {
            setError(errorOut, QStringLiteral("Hyprland IPC response exceeded 2 MiB safety cap"));
            return {};
        }
        reply.append(buf, chunkLen);
    }

    return reply;
}

QJsonObject HyprlandIpc::activeWindow(QString *errorOut) const {
    if (errorOut) {
        errorOut->clear();
    }
    QString rawErr;
    const QByteArray raw = rawCommand(QByteArrayLiteral("j/activewindow"), &rawErr);
    if (!rawErr.isEmpty()) {
        setError(errorOut, rawErr);
        return {};
    }
    QJsonParseError parseErr {};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        setError(errorOut, QStringLiteral("failed to parse j/activewindow JSON"));
        return {};
    }
    return doc.object();
}

QJsonArray HyprlandIpc::workspaces(QString *errorOut) const {
    if (errorOut) {
        errorOut->clear();
    }
    QString rawErr;
    const QByteArray raw = rawCommand(QByteArrayLiteral("j/workspaces"), &rawErr);
    if (!rawErr.isEmpty()) {
        setError(errorOut, rawErr);
        return {};
    }
    QJsonParseError parseErr {};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isArray()) {
        setError(errorOut, QStringLiteral("failed to parse j/workspaces JSON"));
        return {};
    }
    return doc.array();
}

QJsonArray HyprlandIpc::clients(QString *errorOut) const {
    if (errorOut) {
        errorOut->clear();
    }
    QString rawErr;
    const QByteArray raw = rawCommand(QByteArrayLiteral("j/clients"), &rawErr);
    if (!rawErr.isEmpty()) {
        setError(errorOut, rawErr);
        return {};
    }
    QJsonParseError parseErr {};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isArray()) {
        setError(errorOut, QStringLiteral("failed to parse j/clients JSON"));
        return {};
    }
    return doc.array();
}

QJsonObject HyprlandIpc::desktopSnapshot() const {
    QJsonObject activeWinObj{
        {QStringLiteral("class"), QString()},
        {QStringLiteral("title"), QString()},
        {QStringLiteral("workspace"), QString()},
    };

    if (!isAvailable()) {
        return QJsonObject{
            {QStringLiteral("available"), false},
            {QStringLiteral("active_window"), activeWinObj},
            {QStringLiteral("workspace_count"), 0},
            {QStringLiteral("client_count"), 0},
        };
    }

    QString awErr;
    QString wsErr;
    QString clErr;
    const QJsonObject aw = activeWindow(&awErr);
    const QJsonArray ws = workspaces(&wsErr);
    const QJsonArray cl = clients(&clErr);

    const bool ok = awErr.isEmpty() || wsErr.isEmpty() || clErr.isEmpty();
    if (awErr.isEmpty()) {
        activeWinObj.insert(QStringLiteral("class"), aw.value(QStringLiteral("class")).toString());
        activeWinObj.insert(QStringLiteral("title"), aw.value(QStringLiteral("title")).toString());

        QString workspaceName;
        const QJsonValue wsVal = aw.value(QStringLiteral("workspace"));
        if (wsVal.isObject()) {
            const QJsonObject wsObj = wsVal.toObject();
            workspaceName = wsObj.value(QStringLiteral("name")).toString();
            if (workspaceName.isEmpty() && wsObj.contains(QStringLiteral("id"))) {
                workspaceName = QString::number(wsObj.value(QStringLiteral("id")).toInt());
            }
        } else if (wsVal.isString()) {
            workspaceName = wsVal.toString();
        } else if (wsVal.isDouble()) {
            workspaceName = QString::number(wsVal.toInt());
        }
        activeWinObj.insert(QStringLiteral("workspace"), workspaceName);
    }

    return QJsonObject{
        {QStringLiteral("available"), ok},
        {QStringLiteral("active_window"), activeWinObj},
        {QStringLiteral("workspace_count"), wsErr.isEmpty() ? static_cast<int>(ws.size()) : 0},
        {QStringLiteral("client_count"), clErr.isEmpty() ? static_cast<int>(cl.size()) : 0},
    };
}

bool HyprlandIpc::dispatch(const QString &dispatcher, const QString &arg, QString *errorOut) const {
    if (errorOut) {
        errorOut->clear();
    }
    if (!isValidDispatcherName(dispatcher)) {
        setError(errorOut, QStringLiteral("invalid Hyprland dispatcher name"));
        return false;
    }
    if (hasControlLineBreakOrNull(arg)) {
        setError(errorOut, QStringLiteral("Hyprland dispatch argument contains disallowed control characters"));
        return false;
    }

    QByteArray cmd = QByteArrayLiteral("dispatch ") + dispatcher.toUtf8();
    if (!arg.isEmpty()) {
        cmd.append(' ');
        cmd.append(arg.toUtf8());
    }

    QString rawErr;
    const QByteArray reply = rawCommand(cmd, &rawErr);
    if (!rawErr.isEmpty()) {
        setError(errorOut, rawErr);
        return false;
    }

    const QByteArray trimmed = reply.trimmed();
    if (trimmed == "ok") {
        return true;
    }

    setError(
        errorOut,
        trimmed.isEmpty()
            ? QStringLiteral("Hyprland dispatch returned empty reply")
            : QString::fromUtf8(trimmed)
    );
    return false;
}

} // namespace OmarchyKit::Core
