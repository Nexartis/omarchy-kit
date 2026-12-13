// SPDX-License-Identifier: MIT
#pragma once

#include <QObject>
#include <QProcess>
#include <QtTypes>

#include <sys/types.h>

namespace OmarchyKit::Core {

// Safe Linux subprocess-group + pidfd lifecycle guard for QProcess.
// - Installs async-signal-safe setChildProcessModifier calling setpgid(0, 0) and
//   optional prctl(PR_SET_PDEATHSIG, SIGKILL).
// - Pins the child via pidfd_open() (immune to PID reuse) and signals the entire
//   process group via pidfd_send_signal(PIDFD_SIGNAL_PROCESS_GROUP) with safe fallback.
// - Schedules non-blocking SIGKILL escalation via QTimer::singleShot (zero waitForFinished).
class PidfdProcessGuard {
public:
    PidfdProcessGuard() = default;
    ~PidfdProcessGuard();

    PidfdProcessGuard(const PidfdProcessGuard &) = delete;
    PidfdProcessGuard &operator=(const PidfdProcessGuard &) = delete;
    PidfdProcessGuard(PidfdProcessGuard &&other) noexcept;
    PidfdProcessGuard &operator=(PidfdProcessGuard &&other) noexcept;

    static void installChildModifier(QProcess &process, bool killOnParentDeath = true);

    bool attach(qint64 pid);
    bool terminateGroupGracefully(QObject *context = nullptr, int sigkillDelayMs = 500);
    void killGroupNow();

    quint64 pidfdInode() const { return pidfdInode_; }
    bool isAttached() const { return fd_ >= 0; }
    qint64 pid() const { return static_cast<qint64>(pid_); }
    qint64 pgid() const { return static_cast<qint64>(pgid_); }
    void reset();

private:
    int fd_ = -1;
    pid_t pid_ = -1;
    pid_t pgid_ = -1;
    quint64 pidfdInode_ = 0;
};

} // namespace OmarchyKit::Core
