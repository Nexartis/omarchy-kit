// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/peer_provenance.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStringList>

#include <array>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <limits>
#include <limits.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::Core {

namespace {

class ScopedFd {
public:
    ScopedFd() = default;
    explicit ScopedFd(int fd) : fd_(fd) {}
    ~ScopedFd() { closeNow(); }

    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

    void reset(int fd) {
        closeNow();
        fd_ = fd;
    }

    int get() const { return fd_; }
    bool valid() const { return fd_ >= 0; }

    void closeNow() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_ = -1;
};

bool isSafePidRange(int64_t pid) {
    return pid > 0 && pid <= static_cast<int64_t>(std::numeric_limits<pid_t>::max());
}

QString readLinkPath(const QString &path) {
    const QByteArray linkPath = path.toUtf8();
    std::array<char, PATH_MAX + 1> buf{};
    const ssize_t n = ::readlink(linkPath.constData(), buf.data(), buf.size() - 1);
    if (n <= 0) {
        return {};
    }
    buf[static_cast<size_t>(n)] = '\0';
    return QString::fromUtf8(buf.data(), static_cast<qsizetype>(n));
}

QString extractSystemdUnitFromPath(const QString &cgroupPath) {
    const QStringList segments = cgroupPath.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (segments.isEmpty()) {
        return {};
    }
    for (qsizetype i = segments.size() - 1; i >= 0; --i) {
        const QString &seg = segments.at(i);
        if (seg.endsWith(QStringLiteral(".scope")) || seg.endsWith(QStringLiteral(".service"))) {
            return seg;
        }
    }
    return segments.last();
}

struct ProcStatusInfo {
    bool ok = false;
    bool hasEffectiveUid = false;
    uint32_t effectiveUid = 0;
    bool hasEffectiveGid = false;
    uint32_t effectiveGid = 0;
    int nsPidDepth = 0;
    bool noNewPrivs = false;
    int seccompMode = 0;
};

ProcStatusInfo readProcStatus(const QString &statusPath) {
    ProcStatusInfo info;
    QFile f(statusPath);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return info;
    }
    // /proc/<pid>/status reports st_size == 0 on Linux, so readAll() is required.
    const QByteArray content = f.readAll();
    if (content.isEmpty()) {
        return info;
    }
    info.ok = true;
    static const QRegularExpression kWsRe(QStringLiteral("\\s+"));
    const QList<QByteArray> lines = content.split('\n');
    for (const QByteArray &rawLine : lines) {
        const QString line = QString::fromUtf8(rawLine).trimmed();
        if (line.startsWith(QStringLiteral("Uid:"))) {
            const QStringList parts = line.mid(4).trimmed().split(kWsRe, Qt::SkipEmptyParts);
            // Format: Real Effective Saved Filesystem
            if (parts.size() >= 2) {
                bool ok = false;
                const uint val = parts.at(1).toUInt(&ok);
                if (ok) {
                    info.hasEffectiveUid = true;
                    info.effectiveUid = static_cast<uint32_t>(val);
                }
            }
        } else if (line.startsWith(QStringLiteral("Gid:"))) {
            const QStringList parts = line.mid(4).trimmed().split(kWsRe, Qt::SkipEmptyParts);
            if (parts.size() >= 2) {
                bool ok = false;
                const uint val = parts.at(1).toUInt(&ok);
                if (ok) {
                    info.hasEffectiveGid = true;
                    info.effectiveGid = static_cast<uint32_t>(val);
                }
            }
        } else if (line.startsWith(QStringLiteral("NSpid:"))) {
            const QStringList parts = line.mid(6).trimmed().split(kWsRe, Qt::SkipEmptyParts);
            info.nsPidDepth = static_cast<int>(parts.size());
        } else if (line.startsWith(QStringLiteral("NoNewPrivs:"))) {
            bool ok = false;
            const int val = line.mid(11).trimmed().toInt(&ok);
            if (ok) {
                info.noNewPrivs = (val != 0);
            }
        } else if (line.startsWith(QStringLiteral("Seccomp:"))) {
            bool ok = false;
            const int val = line.mid(8).trimmed().toInt(&ok);
            if (ok) {
                info.seccompMode = val;
            }
        }
    }
    return info;
}

QString normalizedExeBase(const QString &exePath) {
    QString clean = exePath.trimmed();
    if (clean.endsWith(QStringLiteral(" (deleted)"))) {
        clean.chop(10);
        clean = clean.trimmed();
    }
    return QFileInfo(clean).fileName().toLower();
}

bool matchesExeToken(const QString &exeBase, const QString &token) {
    if (exeBase.isEmpty() || token.isEmpty()) {
        return false;
    }
    if (exeBase == token) {
        return true;
    }
    if (exeBase.startsWith(token + QLatin1Char('-'))
        || exeBase.startsWith(token + QLatin1Char('.'))
        || exeBase.startsWith(token + QLatin1Char('_'))) {
        return true;
    }
    return false;
}

bool matchesUnitToken(const QString &unitLower, const QString &token) {
    if (unitLower.isEmpty() || token.isEmpty()) {
        return false;
    }
    QString stem = unitLower;
    if (stem.endsWith(QStringLiteral(".scope"))) {
        stem.chop(6);
    } else if (stem.endsWith(QStringLiteral(".service"))) {
        stem.chop(8);
    }
    if (stem == token
        || stem.startsWith(QStringLiteral("app-") + token + QLatin1Char('-'))
        || stem.startsWith(QStringLiteral("app-") + token + QLatin1Char('@'))
        || stem.startsWith(QStringLiteral("app-") + token + QLatin1Char('.'))
        || stem.contains(QLatin1Char('-') + token + QLatin1Char('-'))
        || stem.contains(QLatin1Char('-') + token + QLatin1Char('@'))
        || stem.endsWith(QLatin1Char('-') + token)) {
        return true;
    }
    return false;
}

bool populateProcMetadataAndClassify(
    PeerProvenance &prov,
    const QStringList &extraTrustedUiBinaries
) {
    char statState = '\0';
    const std::optional<uint64_t> startTicks1 = PeerProvenance::readProcStartTimeTicks(prov.pid, &statState);
    if (!startTicks1.has_value()
        || statState == 'Z'
        || statState == 'X'
        || statState == 'x') {
        return false;
    }
    prov.startTimeTicks = *startTicks1;

    const ProcStatusInfo selfStatus = readProcStatus(QStringLiteral("/proc/self/status"));
    const ProcStatusInfo peerStatus = readProcStatus(QStringLiteral("/proc/%1/status").arg(prov.pid));
    if (!peerStatus.ok
        || !peerStatus.hasEffectiveUid
        || peerStatus.effectiveUid != static_cast<uint32_t>(::geteuid())) {
        return false;
    }
    if (prov.gid == 0 && peerStatus.hasEffectiveGid) {
        prov.gid = peerStatus.effectiveGid;
    }
    // Telemetry ONLY: NEVER set isSandboxProcess from NoNewPrivs == 1 because
    // systemd --user services legitimately run with NoNewPrivileges=yes.
    prov.noNewPrivs = peerStatus.noNewPrivs;
    prov.seccompMode = peerStatus.seccompMode;

    const bool selfInInitUserNs = PeerProvenance::isInitUserNamespaceUidMap(QStringLiteral("/proc/self/uid_map"));
    const bool peerInInitUserNs = PeerProvenance::isInitUserNamespaceUidMap(QStringLiteral("/proc/%1/uid_map").arg(prov.pid));
    prov.inInitUserNs = peerInInitUserNs;
    prov.cgroupUnit = PeerProvenance::readProcCgroupUnitName(prov.pid);

    // Kernel /proc/<pid>/exe ONLY — ZERO cmdline or comm trust fallback.
    prov.exePath = PeerProvenance::readProcExePath(prov.pid);

    const QString selfUserNs = readLinkPath(QStringLiteral("/proc/self/ns/user"));
    const QString peerUserNs = readLinkPath(QStringLiteral("/proc/%1/ns/user").arg(prov.pid));
    const QString selfPidNs = readLinkPath(QStringLiteral("/proc/self/ns/pid"));
    const QString peerPidNs = readLinkPath(QStringLiteral("/proc/%1/ns/pid").arg(prov.pid));
    const QString selfMntNs = readLinkPath(QStringLiteral("/proc/self/ns/mnt"));
    const QString peerMntNs = readLinkPath(QStringLiteral("/proc/%1/ns/mnt").arg(prov.pid));
    prov.userNs = peerUserNs;
    prov.pidNs = peerPidNs;
    prov.mntNs = peerMntNs;

    // Host init-userns 3-namespace (user/pid/mnt) check.
    if (PeerProvenance::isSandboxPeerNamespaces(
            selfInInitUserNs,
            peerInInitUserNs,
            selfUserNs,
            peerUserNs,
            selfPidNs,
            peerPidNs,
            selfMntNs,
            peerMntNs,
            selfStatus.nsPidDepth,
            peerStatus.nsPidDepth
        )) {
        prov.isSandboxProcess = true;
    }

    const QString exeBase = normalizedExeBase(prov.exePath);
    const QString unitLower = prov.cgroupUnit.toLower();

    static const QStringList kBrowserTokens = {
        QStringLiteral("chromium"),
        QStringLiteral("chrome"),
        QStringLiteral("google-chrome"),
        QStringLiteral("firefox"),
        QStringLiteral("brave"),
        QStringLiteral("zen"),
        QStringLiteral("vivaldi"),
        QStringLiteral("librewolf"),
        QStringLiteral("epiphany"),
        QStringLiteral("xdg-desktop-portal"),
    };
    static const QStringList kSandboxTokens = {
        QStringLiteral("bwrap"),
        QStringLiteral("voyager-sandbox"),
    };

    for (const QString &tok : kBrowserTokens) {
        if (matchesExeToken(exeBase, tok) || matchesUnitToken(unitLower, tok)) {
            prov.isBrowserOrigin = true;
            break;
        }
    }
    for (const QString &tok : kSandboxTokens) {
        if (matchesExeToken(exeBase, tok) || matchesUnitToken(unitLower, tok)) {
            prov.isSandboxProcess = true;
            break;
        }
    }

    // Never grant trusted UI scope unless kernel /proc/<pid>/exe was readable AND 3-namespace check passed.
    prov.isTrustedUiScope = !prov.exePath.isEmpty()
        && PeerProvenance::isTrustedUiExePath(
            prov.exePath,
            prov.cgroupUnit,
            prov.isBrowserOrigin,
            prov.isSandboxProcess,
            extraTrustedUiBinaries
        );

    if (!exeBase.isEmpty()) {
        prov.callerLabel = exeBase;
    } else if (!prov.cgroupUnit.isEmpty()) {
        prov.callerLabel = prov.cgroupUnit;
    } else if (prov.pid > 0) {
        prov.callerLabel = QStringLiteral("pid:%1").arg(prov.pid);
    }

    // Re-read /proc/<pid>/stat starttime after all /proc inspections to defeat PID-reuse races.
    char statState2 = '\0';
    const std::optional<uint64_t> startTicks2 = PeerProvenance::readProcStartTimeTicks(prov.pid, &statState2);
    if (!startTicks2.has_value()
        || *startTicks2 != *startTicks1
        || statState2 == 'Z'
        || statState2 == 'X'
        || statState2 == 'x') {
        return false;
    }

    return true;
}

} // namespace

std::optional<uint64_t> PeerProvenance::readProcStartTimeTicks(int64_t pid, char *stateOut) {
    if (!isSafePidRange(pid)) {
        return std::nullopt;
    }
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    const QByteArray raw = f.read(4096);
    // Format: "<pid> (<comm>) <state> <ppid> ... <starttime>"
    // Locate the LAST ')' because comm may contain ')' or spaces.
    const qsizetype closeParen = raw.lastIndexOf(')');
    if (closeParen < 0 || closeParen + 2 >= raw.size()) {
        return std::nullopt;
    }
    const QByteArray rest = raw.mid(closeParen + 1).trimmed();
    const QList<QByteArray> fields = rest.split(' ');
    // fields[0] = field 3 (state), ..., fields[19] = field 22 (starttime).
    if (fields.size() <= 19 || fields.at(0).isEmpty()) {
        return std::nullopt;
    }
    if (stateOut) {
        *stateOut = fields.at(0).at(0);
    }
    const QByteArray startField = fields.at(19);
    uint64_t ticks = 0;
    const char *begin = startField.constData();
    const char *end = begin + startField.size();
    const auto [ptr, ec] = std::from_chars(begin, end, ticks);
    if (ec != std::errc() || ptr != end) {
        return std::nullopt;
    }
    return ticks;
}

QString PeerProvenance::readProcExePath(int64_t pid) {
    if (!isSafePidRange(pid)) {
        return {};
    }
    return readLinkPath(QStringLiteral("/proc/%1/exe").arg(pid));
}

QString PeerProvenance::readProcCgroupUnitName(int64_t pid) {
    if (!isSafePidRange(pid)) {
        return {};
    }
    QFile f(QStringLiteral("/proc/%1/cgroup").arg(pid));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }
    const QByteArray content = f.readAll();
    const QList<QByteArray> lines = content.split('\n');
    QString fallbackUnit;
    for (const QByteArray &rawLine : lines) {
        const QString line = QString::fromUtf8(rawLine).trimmed();
        if (line.isEmpty()) {
            continue;
        }
        const qsizetype firstColon = line.indexOf(QLatin1Char(':'));
        if (firstColon < 0) {
            continue;
        }
        const qsizetype secondColon = line.indexOf(QLatin1Char(':'), firstColon + 1);
        if (secondColon < 0) {
            continue;
        }
        const QString hierarchy = line.left(firstColon);
        const QString controllers = line.mid(firstColon + 1, secondColon - firstColon - 1);
        const QString cgPath = line.mid(secondColon + 1).trimmed();
        const QString unit = extractSystemdUnitFromPath(cgPath);
        if (unit.isEmpty()) {
            continue;
        }
        if ((hierarchy == QLatin1String("0") && controllers.isEmpty())
            || controllers == QLatin1String("name=systemd")) {
            return unit;
        }
        if (fallbackUnit.isEmpty()) {
            fallbackUnit = unit;
        }
    }
    return fallbackUnit;
}

bool PeerProvenance::isInitUserNamespaceUidMap(const QString &uidMapPath) {
    QFile f(uidMapPath);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return false;
    }
    const QByteArray raw = f.read(1024);
    static const QRegularExpression kWsRe(QStringLiteral("\\s+"));
    const QList<QByteArray> lines = raw.split('\n');
    for (const QByteArray &rawLine : lines) {
        const QString line = QString::fromUtf8(rawLine).trimmed();
        if (line.isEmpty()) {
            continue;
        }
        const QStringList parts = line.split(kWsRe, Qt::SkipEmptyParts);
        if (parts.size() >= 3
            && parts.at(0) == QLatin1String("0")
            && (parts.at(1) == QLatin1String("0") || parts.at(1) == QLatin1String("4294967295"))) {
            bool ok = false;
            const qulonglong span = parts.at(2).toULongLong(&ok);
            if (ok && span >= 65536ULL) {
                return true;
            }
        }
    }
    return false;
}

bool PeerProvenance::isSandboxNamespaceMismatch(
    const QString &selfUserNs,
    const QString &peerUserNs,
    const QString &selfPidNs,
    const QString &peerPidNs,
    const QString &selfMntNs,
    const QString &peerMntNs,
    int selfNsPidDepth,
    int peerNsPidDepth
) {
    if (selfUserNs.isEmpty() || peerUserNs.isEmpty() || peerUserNs != selfUserNs) {
        return true;
    }
    if (selfPidNs.isEmpty() || peerPidNs.isEmpty() || peerPidNs != selfPidNs) {
        return true;
    }
    if (selfMntNs.isEmpty() || peerMntNs.isEmpty() || peerMntNs != selfMntNs) {
        return true;
    }
    if (selfNsPidDepth <= 0 || peerNsPidDepth <= 0 || peerNsPidDepth > selfNsPidDepth) {
        return true;
    }
    return false;
}

bool PeerProvenance::isSandboxPeerNamespaces(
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
) {
    if (!selfInInitUserNs || !peerInInitUserNs) {
        return true;
    }
    return isSandboxNamespaceMismatch(
        selfUserNs,
        peerUserNs,
        selfPidNs,
        peerPidNs,
        selfMntNs,
        peerMntNs,
        selfNsPidDepth,
        peerNsPidDepth
    );
}

bool PeerProvenance::isTrustedUiExePath(
    const QString &exePath,
    const QString &cgroupUnit,
    bool isBrowserOrigin,
    bool isSandboxProcess,
    const QStringList &extraTrustedUiBinaries
) {
    if (isBrowserOrigin || isSandboxProcess || exePath.isEmpty()) {
        return false;
    }
    if (exePath.endsWith(QStringLiteral(" (deleted)"))
        || exePath.startsWith(QStringLiteral("memfd:"))
        || exePath.contains(QStringLiteral("/memfd:"))
        || !exePath.startsWith(QLatin1Char('/'))) {
        return false;
    }
    const QStringList segments = exePath.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (segments.isEmpty() || segments.contains(QStringLiteral("..")) || segments.contains(QStringLiteral("."))) {
        return false;
    }
    if (QDir::cleanPath(exePath) != exePath) {
        return false;
    }

    QStringList allowedPrefixes = {
        QStringLiteral("/usr/bin/"),
        QStringLiteral("/opt/voyager/bin/"),
    };
    const QString homeClean = QDir::cleanPath(QDir::homePath());
    if (!homeClean.isEmpty() && homeClean.startsWith(QLatin1Char('/')) && homeClean != QLatin1String("/")) {
        allowedPrefixes.append(homeClean + QStringLiteral("/.local/bin/"));
    }

    QString matchedPrefix;
    for (const QString &prefix : allowedPrefixes) {
        if (exePath.startsWith(prefix)) {
            const QString remainder = exePath.mid(prefix.size());
            if (!remainder.isEmpty() && !remainder.contains(QLatin1Char('/'))) {
                matchedPrefix = prefix;
                break;
            }
        }
    }
    if (matchedPrefix.isEmpty()) {
        return false;
    }

    // Verify parent directory & on-disk binary are regular, owned by root or effective UID,
    // and not group/world-writable.
    struct stat dirSt {};
    QString dirPath = matchedPrefix;
    if (dirPath.endsWith(QLatin1Char('/'))) {
        dirPath.chop(1);
    }
    if (::lstat(QFile::encodeName(dirPath).constData(), &dirSt) != 0
        || !S_ISDIR(dirSt.st_mode)
        || (dirSt.st_uid != 0 && dirSt.st_uid != ::geteuid())
        || (dirSt.st_mode & 0022) != 0) {
        return false;
    }

    struct stat st {};
    if (::lstat(QFile::encodeName(exePath).constData(), &st) != 0
        || !S_ISREG(st.st_mode)
        || (st.st_uid != 0 && st.st_uid != ::geteuid())
        || (st.st_mode & 0022) != 0) {
        return false;
    }

    const QString base = segments.last();
    static const QStringList kDefaultTrustedBinaries = {
        QStringLiteral("auris-mail"),
        QStringLiteral("voyager-mail"),
        QStringLiteral("voyager-approvals"),
        QStringLiteral("auris-core"),
        QStringLiteral("aurisd"),
        QStringLiteral("cubicle-open"),
        QStringLiteral("voyager"),
        QStringLiteral("aimvc"),
        QStringLiteral("omarchy-rocks"),
        QStringLiteral("squircle"),
        QStringLiteral("open-creator-studio"),
        QStringLiteral("showrunner-media-studio"),
        QStringLiteral("qs"),
        QStringLiteral("quickshell"),
        QStringLiteral("omarchy-mesh-ui"),
    };
    if (kDefaultTrustedBinaries.contains(base) || extraTrustedUiBinaries.contains(base)) {
        return true;
    }
    if (exePath == QLatin1String("/usr/bin/busctl")
        && cgroupUnit == QLatin1String("voyager-overlay.service")) {
        return true;
    }
    return false;
}

QString peerAuthChannelToString(PeerAuthChannel channel) {
    switch (channel) {
    case PeerAuthChannel::KernelUnixPeer:
        return QStringLiteral("kernel_unix_peer");
    case PeerAuthChannel::LoopbackBearerToken:
        return QStringLiteral("loopback_bearer_token");
    case PeerAuthChannel::DbusCredentials:
        return QStringLiteral("dbus_credentials");
    case PeerAuthChannel::Unknown:
    default:
        return QStringLiteral("unknown");
    }
}

QJsonObject PeerProvenance::toJson() const {
    return QJsonObject{
        {QStringLiteral("verified"), verified},
        {QStringLiteral("uid"), static_cast<qint64>(uid)},
        {QStringLiteral("gid"), static_cast<qint64>(gid)},
        {QStringLiteral("pid"), static_cast<qint64>(pid)},
        {QStringLiteral("pidfd_inode"), QString::number(pidfdInode)},
        {QStringLiteral("start_time_ticks"), QString::number(startTimeTicks)},
        {QStringLiteral("exe_path"), exePath},
        {QStringLiteral("cgroup_unit"), cgroupUnit},
        {QStringLiteral("user_ns"), userNs},
        {QStringLiteral("pid_ns"), pidNs},
        {QStringLiteral("mnt_ns"), mntNs},
        {QStringLiteral("in_init_user_ns"), inInitUserNs},
        {QStringLiteral("is_browser_origin"), isBrowserOrigin},
        {QStringLiteral("is_sandbox_process"), isSandboxProcess},
        {QStringLiteral("is_trusted_ui_scope"), isTrustedUiScope},
        {QStringLiteral("caller_label"), callerLabel},
        {QStringLiteral("auth_channel"), peerAuthChannelToString(authChannel)},
        {QStringLiteral("no_new_privs"), noNewPrivs},
        {QStringLiteral("seccomp_mode"), seccompMode},
    };
}

bool PeerProvenance::matchesSameProcess(const PeerProvenance &other) const {
    if (!verified || !other.verified) {
        return false;
    }
    if (pid <= 0 || pid != other.pid || uid != other.uid) {
        return false;
    }
    if (startTimeTicks == 0 || other.startTimeTicks == 0 || startTimeTicks != other.startTimeTicks) {
        return false;
    }
    if (pidfdInode != 0 && other.pidfdInode != 0 && pidfdInode != other.pidfdInode) {
        return false;
    }
    return true;
}

PeerProvenance PeerProvenance::inspectPid(
    int64_t pid,
    uint32_t expectedUid,
    int borrowedPidfd,
    uint32_t knownGid,
    bool hasKnownGid,
    const QStringList &extraTrustedUiBinaries
) {
    PeerProvenance out;
    out.pidfd = -1;
    if (!isSafePidRange(pid) || expectedUid != static_cast<uint32_t>(::geteuid())) {
        return out;
    }

    out.uid = expectedUid;
    out.pid = pid;
    if (hasKnownGid) {
        out.gid = knownGid;
    }

    if (borrowedPidfd >= 0) {
        struct stat pfdSt {};
        if (::fstat(borrowedPidfd, &pfdSt) != 0) {
            return out;
        }
        out.pidfdInode = static_cast<uint64_t>(pfdSt.st_ino);
    }

    if (!populateProcMetadataAndClassify(out, extraTrustedUiBinaries)) {
        out.verified = false;
        out.isTrustedUiScope = false;
        out.pidfd = -1;
        return out;
    }

    if (borrowedPidfd >= 0) {
        pollfd pfd {};
        pfd.fd = borrowedPidfd;
        pfd.events = POLLIN;
        const int prc = ::poll(&pfd, 1, 0);
        if (prc < 0 || (pfd.revents & (POLLIN | POLLERR | POLLNVAL)) != 0) {
            out.verified = false;
            out.isTrustedUiScope = false;
            out.pidfd = -1;
            return out;
        }
    } else if (!isPidAlive(out.pid)) {
        out.verified = false;
        out.isTrustedUiScope = false;
        out.pidfd = -1;
        return out;
    }

    out.pidfd = -1;
    out.verified = true;
    return out;
}

std::optional<int64_t> PeerProvenance::readPidfdTargetPid(int pidfd) {
    if (pidfd < 0) {
        return std::nullopt;
    }
    QFile f(QStringLiteral("/proc/self/fdinfo/%1").arg(pidfd));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return std::nullopt;
    }
    const QByteArray raw = f.readAll();
    const QList<QByteArray> lines = raw.split('\n');
    for (const QByteArray &rawLine : lines) {
        const QString line = QString::fromUtf8(rawLine).trimmed();
        if (line.startsWith(QStringLiteral("Pid:"))) {
            bool ok = false;
            const qint64 parsedPid = line.mid(4).trimmed().toLongLong(&ok);
            if (ok && parsedPid > 0) {
                return static_cast<int64_t>(parsedPid);
            }
            return std::nullopt;
        }
    }
    return std::nullopt;
}

PeerProvenance PeerProvenance::inspectUnixPeer(
    int sockFd,
    const QStringList &extraTrustedUiBinaries
) {
    PeerProvenance out;
    out.pidfd = -1;
    if (sockFd < 0) {
        return out;
    }

    struct ucred cred {};
    socklen_t credLen = sizeof(cred);
    if (::getsockopt(sockFd, SOL_SOCKET, SO_PEERCRED, &cred, &credLen) != 0
        || credLen != sizeof(cred)
        || cred.pid <= 0) {
        return out;
    }

    if (static_cast<uint32_t>(cred.uid) != static_cast<uint32_t>(::geteuid())) {
        return out;
    }

    ScopedFd peerPidfd;
#ifdef SO_PEERPIDFD
    {
        int rawPidfd = -1;
        socklen_t pfdLen = sizeof(rawPidfd);
        if (::getsockopt(sockFd, SOL_SOCKET, SO_PEERPIDFD, &rawPidfd, &pfdLen) == 0 && rawPidfd >= 0) {
            peerPidfd.reset(rawPidfd);
            const std::optional<int64_t> fdInfoPid = readPidfdTargetPid(peerPidfd.get());
            if (!fdInfoPid.has_value() || *fdInfoPid != static_cast<int64_t>(cred.pid)) {
                return out;
            }
        }
    }
#endif

    PeerProvenance res = inspectPid(
        static_cast<int64_t>(cred.pid),
        static_cast<uint32_t>(cred.uid),
        peerPidfd.get(),
        static_cast<uint32_t>(cred.gid),
        true,
        extraTrustedUiBinaries
    );
    if (res.verified) {
        res.authChannel = PeerAuthChannel::KernelUnixPeer;
    }
    return res;
}

bool PeerProvenance::isPidAlive(int64_t pid) {
    if (!isSafePidRange(pid)) {
        return false;
    }
    if (::kill(static_cast<pid_t>(pid), 0) != 0 && errno != EPERM) {
        return false;
    }
    char procState = '\0';
    if (!readProcStartTimeTicks(pid, &procState).has_value()
        || procState == 'Z'
        || procState == 'X'
        || procState == 'x') {
        return false;
    }
    const ProcStatusInfo st = readProcStatus(QStringLiteral("/proc/%1/status").arg(pid));
    if (!st.ok || !st.hasEffectiveUid || st.effectiveUid != static_cast<uint32_t>(::geteuid())) {
        return false;
    }
    return true;
}

} // namespace OmarchyKit::Core
