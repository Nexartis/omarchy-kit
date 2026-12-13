// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/pidfd_process_guard.hpp"

#include <QTimer>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<sys/pidfd.h>)
#include <sys/pidfd.h>
#endif
#endif

#ifndef PIDFD_SIGNAL_PROCESS_GROUP
#define PIDFD_SIGNAL_PROCESS_GROUP (1U << 2)
#endif

namespace OmarchyKit::Core {

namespace {

struct ScopedDupFd {
    int fd = -1;
    pid_t pid = -1;
    pid_t pgid = -1;

    ScopedDupFd(int duplicatedFd, pid_t targetPid, pid_t groupPgid)
        : fd(duplicatedFd), pid(targetPid), pgid(groupPgid) {}

    ~ScopedDupFd() {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }

    ScopedDupFd(const ScopedDupFd &) = delete;
    ScopedDupFd &operator=(const ScopedDupFd &) = delete;
};

// Sends `sig` to the process group pinned by `pidfd`, ONLY after live verification
// that the target lives in both a distinct session (::getsid(pid) != ::getsid(0))
// and a distinct process group (::getpgid(pid) != ::getpgrp()). If either live check
// fails (or returns -1), falls back strictly to signaling the single `pidfd` without
// PIDFD_SIGNAL_PROCESS_GROUP and never invokes kill(-pgid, ...) against our own group.
bool sendGroupSignal(int pidfd, pid_t pid, pid_t pgid, int sig) {
    if (pidfd < 0) {
        return false;
    }

    const pid_t selfPgrp = ::getpgrp();
    const pid_t selfSid = ::getsid(0);
    const pid_t liveSid = (pid > 0) ? ::getsid(pid) : static_cast<pid_t>(-1);
    const pid_t livePgid = (pid > 0) ? ::getpgid(pid) : static_cast<pid_t>(-1);
    const bool separateGroup = (pgid > 0 && pgid != selfPgrp)
        && (selfSid > 0 && liveSid > 0 && liveSid != selfSid)
        && (livePgid > 0 && livePgid != selfPgrp);

#ifdef SYS_pidfd_send_signal
    if (separateGroup) {
        const long rc = ::syscall(
            SYS_pidfd_send_signal,
            pidfd,
            sig,
            nullptr,
            static_cast<unsigned int>(PIDFD_SIGNAL_PROCESS_GROUP)
        );
        if (rc == 0) {
            return true;
        }
        const int err = errno;
        if (err == ESRCH) {
            return false;
        }
        if (err != EINVAL && err != ENOSYS && err != EOPNOTSUPP) {
            return false;
        }
        // Kernel predates PIDFD_SIGNAL_PROCESS_GROUP (Linux < 6.9):
        // Fall back to kill(-livePgid, sig) only against the live-verified separate group.
        return ::kill(-livePgid, sig) == 0;
    }

    const long rc = ::syscall(SYS_pidfd_send_signal, pidfd, sig, nullptr, 0U);
    return rc == 0;
#else
    if (separateGroup) {
        return ::kill(-livePgid, sig) == 0;
    }
    return false;
#endif
}

} // namespace

PidfdProcessGuard::~PidfdProcessGuard() {
    reset();
}

PidfdProcessGuard::PidfdProcessGuard(PidfdProcessGuard &&other) noexcept
    : fd_(other.fd_),
      pid_(other.pid_),
      pgid_(other.pgid_),
      pidfdInode_(other.pidfdInode_) {
    other.fd_ = -1;
    other.pid_ = -1;
    other.pgid_ = -1;
    other.pidfdInode_ = 0;
}

PidfdProcessGuard &PidfdProcessGuard::operator=(PidfdProcessGuard &&other) noexcept {
    if (this != &other) {
        reset();
        fd_ = other.fd_;
        pid_ = other.pid_;
        pgid_ = other.pgid_;
        pidfdInode_ = other.pidfdInode_;
        other.fd_ = -1;
        other.pid_ = -1;
        other.pgid_ = -1;
        other.pidfdInode_ = 0;
    }
    return *this;
}

void PidfdProcessGuard::installChildModifier(QProcess &process, bool killOnParentDeath) {
    process.setChildProcessModifier([killOnParentDeath]() noexcept {
        // Strictly async-signal-safe syscalls only.
        // Place the child in a new session (and its own process group) so it cannot
        // call setpgid(0, parent_pgid) to rejoin our process group.
        if (::setsid() < 0) {
            (void)::setpgid(0, 0);
        }
        if (killOnParentDeath) {
            (void)::prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        }
    });
}

bool PidfdProcessGuard::attach(qint64 pid) {
    reset();
    if (pid <= 0 || pid > static_cast<qint64>(std::numeric_limits<pid_t>::max())) {
        return false;
    }

#ifdef SYS_pidfd_open
    const pid_t targetPid = static_cast<pid_t>(pid);
    const long rawFd = ::syscall(SYS_pidfd_open, targetPid, 0U);
    if (rawFd < 0) {
        // Handles ENOSYS, ESRCH, EINVAL, EPERM cleanly.
        return false;
    }

    const int openedFd = static_cast<int>(rawFd);
    struct stat st {};
    if (::fstat(openedFd, &st) != 0) {
        ::close(openedFd);
        return false;
    }

    pid_t resolvedPgid = ::getpgid(targetPid);
    if (resolvedPgid <= 0) {
        resolvedPgid = targetPid;
    }

    fd_ = openedFd;
    pid_ = targetPid;
    pgid_ = resolvedPgid;
    pidfdInode_ = static_cast<quint64>(st.st_ino);
    return true;
#else
    return false;
#endif
}

bool PidfdProcessGuard::terminateGroupGracefully(QObject *context, int sigkillDelayMs) {
    if (fd_ < 0) {
        return false;
    }

    const bool delivered = sendGroupSignal(fd_, pid_, pgid_, SIGTERM);
    if (!delivered) {
        return false;
    }

    // Duplicate the pidfd so the non-blocking escalation timer never dangles
    // even if this PidfdProcessGuard is reset or destroyed before the timer fires.
    const int dupFd = ::fcntl(fd_, F_DUPFD_CLOEXEC, 3);
    if (dupFd < 0) {
        return true;
    }

    const int delayMs = std::max(0, sigkillDelayMs);
    auto handle = std::make_shared<ScopedDupFd>(dupFd, pid_, pgid_);
    auto escalate = [handle]() {
        if (!handle || handle->fd < 0) {
            return;
        }
        const pid_t selfPgrp = ::getpgrp();
        const pid_t selfSid = ::getsid(0);
        const pid_t liveSid = (handle->pid > 0) ? ::getsid(handle->pid) : static_cast<pid_t>(-1);
        const pid_t livePgid = (handle->pid > 0) ? ::getpgid(handle->pid) : static_cast<pid_t>(-1);
        const bool separateGroup = (handle->pgid > 0 && handle->pgid != selfPgrp)
            && (selfSid > 0 && liveSid > 0 && liveSid != selfSid)
            && (livePgid > 0 && livePgid != selfPgrp);
        if (!separateGroup) {
            pollfd pfd {};
            pfd.fd = handle->fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) != 0) {
                return;
            }
        }
        (void)sendGroupSignal(handle->fd, handle->pid, handle->pgid, SIGKILL);
    };

    if (context) {
        QTimer::singleShot(delayMs, context, std::move(escalate));
    } else {
        QTimer::singleShot(delayMs, std::move(escalate));
    }
    return true;
}

void PidfdProcessGuard::killGroupNow() {
    if (fd_ < 0) {
        return;
    }
    (void)sendGroupSignal(fd_, pid_, pgid_, SIGKILL);
}

void PidfdProcessGuard::reset() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    pid_ = -1;
    pgid_ = -1;
    pidfdInode_ = 0;
}

} // namespace OmarchyKit::Core
