// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QString>
#include <QVector>

#include <sys/types.h>

namespace OmarchyKit::Core {

struct ListenFdEntry {
    int fd = -1;
    QString name;
    bool isSocket = false;
    int socketFamily = -1;
};

struct ListenFdsResult {
    bool activated = false;
    bool valid = true;
    QString error;
    QVector<ListenFdEntry> fds;

    int findFdByName(const QString &name) const;
};

// Pure-POSIX systemd socket-activation parser for LISTEN_PID / LISTEN_FDS / LISTEN_FDNAMES
// without linking libsystemd.
class PosixListenFds {
public:
    static constexpr int kStartFd = 3;
    static constexpr int kMaxListenFds = 4096;

    static ListenFdsResult parseFromEnvironment(
        bool unsetEnvironment = true,
        bool setCloexec = true,
        pid_t expectedPid = 0
    );

    static ListenFdsResult parse(
        const QByteArray &listenPidEnv,
        const QByteArray &listenFdsEnv,
        const QByteArray &listenFdNamesEnv,
        pid_t expectedPid,
        bool setCloexec = true
    );
};

} // namespace OmarchyKit::Core
