// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/posix_listen_fds.hpp"

#include <QByteArrayList>

#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::Core {

namespace {

bool parseStrictPositiveInt64(const QByteArray &raw, qint64 &out) {
    const QByteArray trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    qint64 val = 0;
    const char *begin = trimmed.constData();
    const char *end = begin + trimmed.size();
    const auto [ptr, ec] = std::from_chars(begin, end, val);
    if (ec != std::errc() || ptr != end || val <= 0) {
        return false;
    }
    out = val;
    return true;
}

bool parseStrictNonNegInt(const QByteArray &raw, int &out) {
    const QByteArray trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    int val = 0;
    const char *begin = trimmed.constData();
    const char *end = begin + trimmed.size();
    const auto [ptr, ec] = std::from_chars(begin, end, val);
    if (ec != std::errc() || ptr != end || val < 0) {
        return false;
    }
    out = val;
    return true;
}

} // namespace

int ListenFdsResult::findFdByName(const QString &name) const {
    for (const ListenFdEntry &e : fds) {
        if (e.name == name) {
            return e.fd;
        }
    }
    return -1;
}

ListenFdsResult PosixListenFds::parseFromEnvironment(
    bool unsetEnvironment,
    bool setCloexec,
    pid_t expectedPid
) {
    const QByteArray pidEnv = qgetenv("LISTEN_PID");
    const QByteArray fdsEnv = qgetenv("LISTEN_FDS");
    const QByteArray namesEnv = qgetenv("LISTEN_FDNAMES");

    const pid_t targetPid = expectedPid > 0 ? expectedPid : ::getpid();
    ListenFdsResult res = parse(pidEnv, fdsEnv, namesEnv, targetPid, setCloexec);

    if (unsetEnvironment) {
        qunsetenv("LISTEN_PID");
        qunsetenv("LISTEN_FDS");
        qunsetenv("LISTEN_FDNAMES");
    }
    return res;
}

ListenFdsResult PosixListenFds::parse(
    const QByteArray &listenPidEnv,
    const QByteArray &listenFdsEnv,
    const QByteArray &listenFdNamesEnv,
    pid_t expectedPid,
    bool setCloexec
) {
    ListenFdsResult res;

    if (listenPidEnv.trimmed().isEmpty() && listenFdsEnv.trimmed().isEmpty()) {
        res.activated = false;
        res.valid = true;
        return res;
    }

    if (listenPidEnv.trimmed().isEmpty() || listenFdsEnv.trimmed().isEmpty()) {
        res.valid = false;
        res.error = QStringLiteral("incomplete systemd socket activation env (LISTEN_PID/LISTEN_FDS)");
        return res;
    }

    qint64 envPid = 0;
    if (!parseStrictPositiveInt64(listenPidEnv, envPid)) {
        res.valid = false;
        res.error = QStringLiteral("invalid LISTEN_PID value");
        return res;
    }
    const pid_t targetPid = expectedPid > 0 ? expectedPid : ::getpid();
    if (envPid != static_cast<qint64>(targetPid)) {
        // Per sd_listen_fds(3), mismatched LISTEN_PID means activation env is not for this process.
        res.activated = false;
        res.valid = true;
        return res;
    }

    int count = 0;
    if (!parseStrictNonNegInt(listenFdsEnv, count) || count > kMaxListenFds) {
        res.valid = false;
        res.error = QStringLiteral("invalid LISTEN_FDS count");
        return res;
    }

    if (count == 0) {
        res.activated = false;
        res.valid = true;
        return res;
    }

    const QByteArrayList rawNames = listenFdNamesEnv.isEmpty()
        ? QByteArrayList{}
        : listenFdNamesEnv.split(':');

    res.fds.reserve(count);
    for (int i = 0; i < count; ++i) {
        const int fd = kStartFd + i;
        const int flags = ::fcntl(fd, F_GETFD);
        if (flags < 0) {
            res.valid = false;
            res.fds.clear();
            res.error = QStringLiteral("activated fd %1 is not open: %2")
                .arg(fd)
                .arg(QString::fromLocal8Bit(std::strerror(errno)));
            return res;
        }
        if (setCloexec && (flags & FD_CLOEXEC) == 0) {
            if (::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0) {
                res.valid = false;
                res.fds.clear();
                res.error = QStringLiteral("fcntl(FD_CLOEXEC) failed on fd %1").arg(fd);
                return res;
            }
        }

        ListenFdEntry entry;
        entry.fd = fd;
        if (i < rawNames.size() && !rawNames.at(i).trimmed().isEmpty()) {
            entry.name = QString::fromUtf8(rawNames.at(i).trimmed());
        } else {
            entry.name = QStringLiteral("unknown");
        }

        struct stat st {};
        if (::fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
            entry.isSocket = true;
            sockaddr_storage ss {};
            socklen_t ssLen = sizeof(ss);
            if (::getsockname(fd, reinterpret_cast<sockaddr *>(&ss), &ssLen) == 0) {
                entry.socketFamily = ss.ss_family;
            }
        }
        res.fds.append(entry);
    }

    res.activated = true;
    res.valid = true;
    return res;
}

} // namespace OmarchyKit::Core
