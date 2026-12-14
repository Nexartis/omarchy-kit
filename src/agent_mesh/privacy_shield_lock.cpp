// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/peer_provenance.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QRegularExpression>

#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

bool writeAllFd(int fd, const QByteArray &data) {
    if (::ftruncate(fd, 0) != 0 || ::lseek(fd, 0, SEEK_SET) != 0) {
        return false;
    }
    const char *ptr = data.constData();
    qsizetype rem = data.size();
    while (rem > 0) {
        const ssize_t n = ::write(fd, ptr, static_cast<size_t>(rem));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        ptr += n;
        rem -= n;
    }
    return ::fsync(fd) == 0;
}

QByteArray readSmallFd(int fd, qsizetype maxBytes = 64 * 1024) {
    QByteArray out;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (out.size() + n > maxBytes) {
                return {};
            }
            out.append(buf, static_cast<qsizetype>(n));
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        }
        return {};
    }
    return out;
}

} // namespace

QJsonObject ActiveShieldLockInfo::toJson() const {
    return QJsonObject{
        {QStringLiteral("shield_id"), shieldId},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("tier"), tier},
        {QStringLiteral("pid"), pid},
        {QStringLiteral("start_time_ticks"), startTimeTicks},
        {QStringLiteral("lock_file"), lockFile},
        {QStringLiteral("flock_held"), flockHeld},
    };
}

PrivacyShieldLock::PrivacyShieldLock(const QString &lockDirOverride)
    : lockDir_(lockDirOverride.trimmed().isEmpty() ? defaultLockDir() : QDir::cleanPath(lockDirOverride.trimmed())) {}

PrivacyShieldLock::~PrivacyShieldLock() {
    release();
}

QString PrivacyShieldLock::defaultLockDir() {
    return QStringLiteral("/run/user/%1/omarchy/privacy-shield.d").arg(static_cast<qulonglong>(::getuid()));
}

bool PrivacyShieldLock::isValidLockId(const QString &shieldId) {
    static const QRegularExpression kValidIdRe(QStringLiteral("\\A[A-Za-z0-9._-]{1,96}\\z"));
    return kValidIdRe.match(shieldId).hasMatch()
        && shieldId != QLatin1String(".")
        && shieldId != QLatin1String("..")
        && !shieldId.contains(QLatin1String(".."));
}

bool PrivacyShieldLock::acquire(
    const QString &shieldId,
    const QString &contextId,
    Core::PrivacyTier tier,
    QString *errorOut
) {
    if (tier != Core::PrivacyTier::LocalOnly && tier != Core::PrivacyTier::Confidential) {
        setErr(errorOut, QStringLiteral("Privacy shield lock requires tier local_only or confidential"));
        return false;
    }

    const QString cleanShieldId = shieldId.trimmed();
    if (!isValidLockId(cleanShieldId)) {
        setErr(errorOut, QStringLiteral("Invalid shield_id for lock filename"));
        return false;
    }
    if (contextId.trimmed().isEmpty()) {
        setErr(errorOut, QStringLiteral("contextId cannot be empty"));
        return false;
    }

    release();
    if (!Core::FsUtil::ensurePrivateDir0700(lockDir_, errorOut)) {
        return false;
    }

    const QString fileName = cleanShieldId + QStringLiteral(".lock");
    const QString filePath = lockDir_ + QLatin1Char('/') + fileName;
    const QByteArray rawPath = QFile::encodeName(filePath);

    const int fd = ::open(rawPath.constData(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        setErr(errorOut, QStringLiteral("Failed to open shield lock file: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }

    if (!Core::FsUtil::verifyOwnedRegularFileFd(fd, ::geteuid(), /*requireOwnerOnlyMode=*/false, 64 * 1024, errorOut)) {
        ::close(fd);
        return false;
    }
    if (::fchmod(fd, 0600) != 0) {
        setErr(errorOut, QStringLiteral("fchmod(0600) failed on shield lock file"));
        ::close(fd);
        return false;
    }

    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int savedErr = errno;
        setErr(
            errorOut,
            savedErr == EWOULDBLOCK
                ? QStringLiteral("Privacy shield lock is already held by another process")
                : QStringLiteral("flock failed: %1").arg(QString::fromLocal8Bit(std::strerror(savedErr)))
        );
        ::close(fd);
        return false;
    }

    const qint64 pid = static_cast<qint64>(::getpid());
    const QString startTicks = QString::number(Core::PeerProvenance::readProcStartTimeTicks(pid).value_or(0));
    const QString activatedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    const QString tierStr = Core::privacyTierToString(tier);

    const QJsonObject payload{
        {QStringLiteral("schema"), QString::fromLatin1(kPrivacyShieldLockSchemaV1)},
        {QStringLiteral("shield_id"), cleanShieldId},
        {QStringLiteral("context_id"), contextId.trimmed()},
        {QStringLiteral("tier"), tierStr},
        {QStringLiteral("pid"), pid},
        {QStringLiteral("start_time_ticks"), startTicks},
        {QStringLiteral("activated_at"), activatedAt},
    };
    const QByteArray bytes = QJsonDocument(payload).toJson(QJsonDocument::Compact) + '\n';
    if (!writeAllFd(fd, bytes)) {
        setErr(errorOut, QStringLiteral("Failed to write shield lock payload"));
        ::flock(fd, LOCK_UN);
        ::close(fd);
        return false;
    }

    fd_ = fd;
    lockFilePath_ = filePath;
    info_ = ActiveShieldLockInfo{
        cleanShieldId,
        contextId.trimmed(),
        tierStr,
        pid,
        startTicks,
        activatedAt,
        fileName,
        true,
    };
    return true;
}

bool PrivacyShieldLock::updateHeld(
    const QString &contextId,
    Core::PrivacyTier tier,
    QString *errorOut
) {
    if (fd_ < 0 || !info_.flockHeld) {
        setErr(errorOut, QStringLiteral("Privacy shield lock is not currently held"));
        return false;
    }
    if (tier != Core::PrivacyTier::LocalOnly && tier != Core::PrivacyTier::Confidential) {
        setErr(errorOut, QStringLiteral("Privacy shield lock requires tier local_only or confidential"));
        return false;
    }
    const QString cleanCtx = contextId.trimmed();
    if (cleanCtx.isEmpty()) {
        setErr(errorOut, QStringLiteral("contextId cannot be empty"));
        return false;
    }

    const qint64 pid = static_cast<qint64>(::getpid());
    const QString startTicks = QString::number(Core::PeerProvenance::readProcStartTimeTicks(pid).value_or(0));
    const QString activatedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    const QString tierStr = Core::privacyTierToString(tier);

    const QJsonObject payload{
        {QStringLiteral("schema"), QString::fromLatin1(kPrivacyShieldLockSchemaV1)},
        {QStringLiteral("shield_id"), info_.shieldId},
        {QStringLiteral("context_id"), cleanCtx},
        {QStringLiteral("tier"), tierStr},
        {QStringLiteral("pid"), pid},
        {QStringLiteral("start_time_ticks"), startTicks},
        {QStringLiteral("activated_at"), activatedAt},
    };
    const QByteArray bytes = QJsonDocument(payload).toJson(QJsonDocument::Compact) + '\n';
    if (!writeAllFd(fd_, bytes)) {
        setErr(errorOut, QStringLiteral("Failed to update shield lock payload"));
        return false;
    }

    info_.contextId = cleanCtx;
    info_.tier = tierStr;
    info_.pid = pid;
    info_.startTimeTicks = startTicks;
    info_.activatedAt = activatedAt;
    return true;
}

void PrivacyShieldLock::release() {
    if (fd_ >= 0) {
        if (!lockFilePath_.isEmpty()) {
            const QByteArray rawPath = QFile::encodeName(lockFilePath_);
            (void)::unlink(rawPath.constData());
        }
        (void)::flock(fd_, LOCK_UN);
        ::close(fd_);
        fd_ = -1;
    }
    lockFilePath_.clear();
    info_ = ActiveShieldLockInfo{};
}

LockDirInspection PrivacyShieldLock::inspectLockDir(const QString &lockDir, bool unlinkStale) {
    LockDirInspection out;
    out.lockDir = lockDir.trimmed().isEmpty() ? defaultLockDir() : QDir::cleanPath(lockDir.trimmed());
    const QByteArray dirBytes = QFile::encodeName(out.lockDir);

    struct stat dirSt {};
    if (::lstat(dirBytes.constData(), &dirSt) != 0) {
        if (errno == ENOENT) {
            out.shieldActive = false;
            out.reason = QStringLiteral("clear");
            return out;
        }
        // Directory cannot be inspected -> fail closed
        out.shieldActive = true;
        out.dirInvalidOrUnreadable = true;
        out.reason = QStringLiteral("lock_dir_unreadable");
        out.errors.append(QString::fromLocal8Bit(std::strerror(errno)));
        return out;
    }
    if (!S_ISDIR(dirSt.st_mode) || S_ISLNK(dirSt.st_mode) || dirSt.st_uid != ::geteuid()) {
        out.shieldActive = true;
        out.dirInvalidOrUnreadable = true;
        out.reason = QStringLiteral("lock_dir_invalid");
        out.errors.append(QStringLiteral("lock_dir is not a real directory owned by current user"));
        return out;
    }

    const int dirFd = ::open(dirBytes.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirFd < 0) {
        out.shieldActive = true;
        out.dirInvalidOrUnreadable = true;
        out.reason = QStringLiteral("lock_dir_unreadable");
        out.errors.append(QString::fromLocal8Bit(std::strerror(errno)));
        return out;
    }
    struct stat dirFdSt {};
    if (::fstat(dirFd, &dirFdSt) != 0 || !S_ISDIR(dirFdSt.st_mode) || dirFdSt.st_uid != ::geteuid()) {
        ::close(dirFd);
        out.shieldActive = true;
        out.dirInvalidOrUnreadable = true;
        out.reason = QStringLiteral("lock_dir_invalid");
        out.errors.append(QStringLiteral("lock_dir failed ownership check after open"));
        return out;
    }

    DIR *dp = ::fdopendir(dirFd);
    if (!dp) {
        ::close(dirFd);
        out.shieldActive = true;
        out.dirInvalidOrUnreadable = true;
        out.reason = QStringLiteral("lock_dir_unreadable");
        return out;
    }

    QStringList lockNames;
    while (struct dirent *ent = ::readdir(dp)) {
        const QString name = QFile::decodeName(ent->d_name);
        if (name.endsWith(QLatin1String(".lock"))) {
            lockNames.append(name);
        }
    }
    ::closedir(dp);
    lockNames.sort();

    for (const QString &name : lockNames) {
        const QString fullPath = out.lockDir + QLatin1Char('/') + name;
        const QByteArray rawFile = QFile::encodeName(fullPath);
        const int fd = ::open(rawFile.constData(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            if (errno == ENOENT) {
                continue;
            }
            out.errors.append(name + QStringLiteral(": ") + QString::fromLocal8Bit(std::strerror(errno)));
            ActiveShieldLockInfo fallback;
            fallback.lockFile = name;
            fallback.shieldId = name.left(name.size() - 5);
            fallback.tier = QStringLiteral("local_only");
            fallback.flockHeld = true;
            out.activeLocks.append(fallback);
            continue;
        }

        struct stat st {};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid()) {
            ::close(fd);
            out.errors.append(name + QStringLiteral(": not a regular file owned by current user"));
            ActiveShieldLockInfo fallback;
            fallback.lockFile = name;
            fallback.shieldId = name.left(name.size() - 5);
            fallback.tier = QStringLiteral("local_only");
            fallback.flockHeld = true;
            out.activeLocks.append(fallback);
            continue;
        }

        if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                const QByteArray raw = readSmallFd(fd);
                ::close(fd);
                const QJsonObject obj = QJsonDocument::fromJson(raw).object();
                ActiveShieldLockInfo info;
                info.lockFile = name;
                info.flockHeld = true;
                info.shieldId = obj.value(QStringLiteral("shield_id")).toString(name.left(name.size() - 5));
                info.contextId = obj.value(QStringLiteral("context_id")).toString(QStringLiteral("personal"));
                info.tier = obj.value(QStringLiteral("tier")).toString(QStringLiteral("local_only"));
                info.pid = obj.value(QStringLiteral("pid")).toInteger(-1);
                info.startTimeTicks = obj.value(QStringLiteral("start_time_ticks")).toString();
                info.activatedAt = obj.value(QStringLiteral("activated_at")).toString();
                out.activeLocks.append(info);
            } else {
                out.errors.append(name + QStringLiteral(": flock error"));
                ::close(fd);
                ActiveShieldLockInfo fallback;
                fallback.lockFile = name;
                fallback.shieldId = name.left(name.size() - 5);
                fallback.tier = QStringLiteral("local_only");
                fallback.flockHeld = true;
                out.activeLocks.append(fallback);
            }
        } else {
            // Acquired flock immediately -> stale lock file from dead process.
            // Unlink while still holding LOCK_EX (after inode verification) to avoid unlinking a concurrent acquirer's lock.
            out.staleLocks.append(name);
            if (unlinkStale) {
                struct stat fdSt {};
                struct stat pathSt {};
                if (::fstat(fd, &fdSt) == 0
                    && ::lstat(rawFile.constData(), &pathSt) == 0
                    && fdSt.st_dev == pathSt.st_dev
                    && fdSt.st_ino == pathSt.st_ino) {
                    (void)::unlink(rawFile.constData());
                }
            }
            (void)::flock(fd, LOCK_UN);
            ::close(fd);
        }
    }

    out.shieldActive = !out.activeLocks.isEmpty() || out.dirInvalidOrUnreadable;
    if (!out.errors.isEmpty()) {
        out.reason = QStringLiteral("lock_unreadable");
    } else if (!out.activeLocks.isEmpty()) {
        out.reason = QStringLiteral("live_flock");
    } else {
        out.reason = QStringLiteral("clear");
    }
    return out;
}

} // namespace OmarchyKit::AgentMesh
