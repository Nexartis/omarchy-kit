// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Core {

enum class PeerAuthChannel {
    Unknown = 0,
    KernelUnixPeer,
    LoopbackBearerToken,
    DbusCredentials,
};

QString peerAuthChannelToString(PeerAuthChannel channel);

// Kernel-verified caller provenance for AF_UNIX sockets (SO_PEERCRED + SO_PEERPIDFD +
// /proc/<pid>/stat starttime + host init-userns 3-namespace user/pid/mnt verification).
//
// SECURITY INVARIANTS:
// - ZERO /proc/<pid>/cmdline or /proc/<pid>/status Name: (comm) trust fallback!
// - SO_PEERPIDFD (or borrowed D-Bus ProcessFD) is held open only across /proc inspection,
//   fstat()'d for pidfdInode, poll(POLLIN)-checked for liveness, and closed before return,
//   so pidfd is always -1 on returned structs and callers can never leak file descriptors.
// - If /proc/<pid>/exe or /proc/<pid>/ns/{user,pid,mnt} cannot be verified against host
//   init-userns (e.g. EACCES for dumpable=0 or sandboxed child ns), exePath remains empty
//   and isTrustedUiScope MUST remain false.
struct PeerProvenance {
    bool verified = false;
    uint32_t uid = 0;
    uint32_t gid = 0;
    int64_t pid = -1;
    int pidfd = -1;
    uint64_t pidfdInode = 0;
    uint64_t startTimeTicks = 0;
    QString exePath;
    QString cgroupUnit;
    QString userNs;
    QString pidNs;
    QString mntNs;
    bool inInitUserNs = false;
    bool isBrowserOrigin = false;
    bool isSandboxProcess = false;
    bool isTrustedUiScope = false;
    QString callerLabel;
    PeerAuthChannel authChannel = PeerAuthChannel::Unknown;
    bool noNewPrivs = false;
    int seccompMode = 0;

    QJsonObject toJson() const;
    bool matchesSameProcess(const PeerProvenance &other) const;

    static PeerProvenance inspectUnixPeer(
        int sockFd,
        const QStringList &extraTrustedUiBinaries = {}
    );

    static PeerProvenance inspectPid(
        int64_t pid,
        uint32_t expectedUid,
        int borrowedPidfd = -1,
        uint32_t knownGid = 0,
        bool hasKnownGid = false,
        const QStringList &extraTrustedUiBinaries = {}
    );

    static bool isPidAlive(int64_t pid);
    static std::optional<int64_t> readPidfdTargetPid(int pidfd);
    static std::optional<uint64_t> readProcStartTimeTicks(int64_t pid, char *stateOut = nullptr);
    static QString readProcExePath(int64_t pid);
    static QString readProcCgroupUnitName(int64_t pid);
    static bool isInitUserNamespaceUidMap(const QString &uidMapPath);

    static bool isSandboxNamespaceMismatch(
        const QString &selfUserNs,
        const QString &peerUserNs,
        const QString &selfPidNs,
        const QString &peerPidNs,
        const QString &selfMntNs,
        const QString &peerMntNs,
        int selfNsPidDepth,
        int peerNsPidDepth
    );

    static bool isSandboxPeerNamespaces(
        bool selfInInitUserNs,
        bool peerInInitUserNs,
        const QString &selfUserNs,
        const QString &peerUserNs,
        const QString &selfPidNs,
        const QString &peerPidNs,
        const QString &selfMntNs,
        const QString &peerMntNs,
        int selfNsPidDepth,
        int peerNsPidDepth
    );

    static bool isTrustedUiExePath(
        const QString &exePath,
        const QString &cgroupUnit,
        bool isBrowserOrigin,
        bool isSandboxProcess,
        const QStringList &extraTrustedUiBinaries = {}
    );
};

} // namespace OmarchyKit::Core
