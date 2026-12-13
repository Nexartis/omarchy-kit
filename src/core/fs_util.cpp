// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/fs_util.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace OmarchyKit::Core::FsUtil {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) : fd_(fd) {}
    ~ScopedFd() { reset(); }
    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

    int get() const { return fd_; }
    bool valid() const { return fd_ >= 0; }
    void reset(int newFd = -1) {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = newFd;
    }

private:
    int fd_ = -1;
};

bool isCleanAppSlug(const QString &name) {
    if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String("..")) {
        return false;
    }
    return !name.contains(QLatin1Char('/')) && !name.contains(QLatin1Char('\\')) && !name.contains(QChar(u'\0'));
}

bool isSafeRelativeEntry(const QString &entry) {
    if (entry.isEmpty() || QDir::isAbsolutePath(entry) || entry.contains(QChar(u'\0'))) {
        return false;
    }
    const QStringList parts = entry.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (parts.isEmpty()) {
        return false;
    }
    for (const QString &part : parts) {
        if (part == QLatin1String(".") || part == QLatin1String("..")) {
            return false;
        }
    }
    return true;
}

bool writeAtomicWithMode(
    const QString &filePath,
    const QByteArray &data,
    mode_t mode,
    QString *errorOut
) {
    const QString cleaned = QDir::cleanPath(filePath.trimmed());
    if (cleaned.isEmpty()) {
        setErr(errorOut, QStringLiteral("file path cannot be empty"));
        return false;
    }

    const QFileInfo fi(cleaned);
    const QString dirPath = fi.absolutePath();
    if (!QDir().mkpath(dirPath)) {
        setErr(errorOut, QStringLiteral("failed to create parent directory: %1").arg(dirPath));
        return false;
    }

    const QByteArray dirUtf8 = QFile::encodeName(dirPath);
    const QByteArray finalUtf8 = QFile::encodeName(fi.absoluteFilePath());

    // Refuse overwriting a symlink at destination.
    struct stat dstSt {};
    if (::lstat(finalUtf8.constData(), &dstSt) == 0 && S_ISLNK(dstSt.st_mode)) {
        setErr(errorOut, QStringLiteral("refusing to overwrite symlink at destination: %1").arg(cleaned));
        return false;
    }

    std::string tmpl(dirUtf8.constData(), static_cast<size_t>(dirUtf8.size()));
    tmpl += "/.omarchy-tmp-XXXXXX";
    std::vector<char> tmplBuf(tmpl.begin(), tmpl.end());
    tmplBuf.push_back('\0');

    // mkstemp atomically creates the temp file with 0600 permissions.
    const int rawFd = ::mkstemp(tmplBuf.data());
    if (rawFd < 0) {
        setErr(errorOut, QStringLiteral("mkstemp failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    ScopedFd fd(rawFd);

    if (::fchmod(fd.get(), mode) != 0) {
        setErr(errorOut, QStringLiteral("fchmod failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        ::unlink(tmplBuf.data());
        return false;
    }

    const char *ptr = data.constData();
    qsizetype remaining = data.size();
    while (remaining > 0) {
        const ssize_t n = ::write(fd.get(), ptr, static_cast<size_t>(remaining));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            setErr(errorOut, QStringLiteral("write failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
            ::unlink(tmplBuf.data());
            return false;
        }
        ptr += n;
        remaining -= n;
    }

    if (::fsync(fd.get()) != 0) {
        setErr(errorOut, QStringLiteral("fsync failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        ::unlink(tmplBuf.data());
        return false;
    }
    fd.reset();

    if (::rename(tmplBuf.data(), finalUtf8.constData()) != 0) {
        setErr(errorOut, QStringLiteral("rename failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        ::unlink(tmplBuf.data());
        return false;
    }

    const int dirFd = ::open(dirUtf8.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirFd >= 0) {
        (void)::fsync(dirFd);
        ::close(dirFd);
    }

    return true;
}

bool migrateSingleRegularFd(
    int srcFd,
    const struct stat &srcSt,
    const QString &dstPath,
    QString *errorOut,
    bool *migratedOut
) {
    *migratedOut = false;
    if (srcSt.st_uid != ::geteuid()) {
        setErr(errorOut, QStringLiteral("refusing legacy file not owned by current user"));
        return false;
    }

    const QByteArray dstBytes = QFile::encodeName(dstPath);
    struct stat dstSt {};
    if (::lstat(dstBytes.constData(), &dstSt) == 0) {
        if (S_ISLNK(dstSt.st_mode)) {
            setErr(errorOut, QStringLiteral("refusing destination symlink: %1").arg(dstPath));
            return false;
        }
        // Destination entry already exists (do not clobber newer files in populated dir).
        return true;
    }

    constexpr off_t kMaxMigrateBytes = 64 * 1024 * 1024;
    if (srcSt.st_size < 0 || srcSt.st_size > kMaxMigrateBytes) {
        setErr(errorOut, QStringLiteral("legacy file exceeds 64 MiB safety limit"));
        return false;
    }

    QByteArray data;
    data.reserve(static_cast<qsizetype>(srcSt.st_size));
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(srcFd, buf, sizeof(buf));
        if (n > 0) {
            if (data.size() + static_cast<qsizetype>(n) > static_cast<qsizetype>(kMaxMigrateBytes)) {
                setErr(errorOut, QStringLiteral("legacy file read exceeded 64 MiB limit"));
                return false;
            }
            data.append(buf, static_cast<qsizetype>(n));
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        }
        setErr(errorOut, QStringLiteral("read legacy file failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }

    // Preserve 0600 strictly for owner-only source files; otherwise mask out group/world write bits (0644).
    const bool sourceOwnerOnly = (srcSt.st_mode & 0077) == 0;
    const mode_t dstMode = sourceOwnerOnly ? static_cast<mode_t>(0600) : static_cast<mode_t>(srcSt.st_mode & 0644);
    if (!writeAtomicWithMode(dstPath, data, dstMode == 0 ? 0600 : dstMode, errorOut)) {
        return false;
    }
    *migratedOut = true;
    return true;
}

} // namespace

// Recursive entry migration using ::dup() before ::fdopendir() so ScopedFd never double-closes.
static bool migrateEntryPath(
    const QString &srcPath,
    const QString &dstPath,
    QString *errorOut,
    int &migratedCount
) {
    const QByteArray srcBytes = QFile::encodeName(srcPath);
    ScopedFd fd(::open(srcBytes.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (!fd.valid()) {
        if (errno == ENOENT) {
            return true;
        }
        setErr(errorOut, QStringLiteral("open(%1) failed: %2").arg(srcPath, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) {
        setErr(errorOut, QStringLiteral("fstat(%1) failed: %2").arg(srcPath, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        setErr(errorOut, QStringLiteral("refusing legacy entry not owned by current user: %1").arg(srcPath));
        return false;
    }

    if (S_ISREG(st.st_mode)) {
        bool didMigrate = false;
        if (!migrateSingleRegularFd(fd.get(), st, dstPath, errorOut, &didMigrate)) {
            return false;
        }
        if (didMigrate) {
            ++migratedCount;
        }
        return true;
    }

    if (S_ISDIR(st.st_mode)) {
        if ((st.st_mode & 0077) == 0) {
            if (!ensurePrivateDir0700(dstPath, errorOut)) {
                return false;
            }
        } else {
            const QByteArray dstBytes = QFile::encodeName(dstPath);
            struct stat dstSt {};
            if (::lstat(dstBytes.constData(), &dstSt) == 0) {
                if (S_ISLNK(dstSt.st_mode) || !S_ISDIR(dstSt.st_mode) || dstSt.st_uid != ::geteuid()) {
                    setErr(errorOut, QStringLiteral("destination subdir invalid or symlinked: %1").arg(dstPath));
                    return false;
                }
            } else if (!QDir().mkpath(dstPath)) {
                setErr(errorOut, QStringLiteral("failed to create destination subdir: %1").arg(dstPath));
                return false;
            } else if (::lstat(dstBytes.constData(), &dstSt) != 0
                       || S_ISLNK(dstSt.st_mode) || !S_ISDIR(dstSt.st_mode) || dstSt.st_uid != ::geteuid()) {
                setErr(errorOut, QStringLiteral("destination subdir invalid or symlinked after create: %1").arg(dstPath));
                return false;
            }
        }

        const int dupFd = ::dup(fd.get());
        if (dupFd < 0) {
            setErr(errorOut, QStringLiteral("dup failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
            return false;
        }
        DIR *d = ::fdopendir(dupFd);
        if (!d) {
            ::close(dupFd);
            setErr(errorOut, QStringLiteral("fdopendir failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
            return false;
        }
        struct DirGuard {
            DIR *ptr = nullptr;
            ~DirGuard() {
                if (ptr) {
                    ::closedir(ptr);
                }
            }
        } guard{d};

        while (dirent *ent = ::readdir(d)) {
            if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            const QString childName = QFile::decodeName(ent->d_name);
            if (!migrateEntryPath(
                    srcPath + QLatin1Char('/') + childName,
                    dstPath + QLatin1Char('/') + childName,
                    errorOut,
                    migratedCount
                )) {
                return false;
            }
        }
        return true;
    }

    setErr(errorOut, QStringLiteral("refusing non-regular, non-directory legacy entry: %1").arg(srcPath));
    return false;
}

QString xdgConfigDir(const QString &appFolder) {
    const QString env = qEnvironmentVariable("XDG_CONFIG_HOME").trimmed();
    const QString base = env.isEmpty()
        ? QStandardPaths::writableLocation(QStandardPaths::ConfigLocation)
        : env;
    const QString effectiveBase = base.isEmpty() ? (QDir::homePath() + QStringLiteral("/.config")) : base;
    if (appFolder.isEmpty()) {
        return effectiveBase;
    }
    if (!isCleanAppSlug(appFolder)) {
        return {};
    }
    return effectiveBase + QLatin1Char('/') + appFolder;
}

QString xdgDataDir(const QString &appId) {
    const QString env = qEnvironmentVariable("XDG_DATA_HOME").trimmed();
    const QString base = env.isEmpty() ? (QDir::homePath() + QStringLiteral("/.local/share")) : env;
    if (appId.isEmpty()) {
        return base;
    }
    if (!isCleanAppSlug(appId)) {
        return {};
    }
    return base + QLatin1Char('/') + appId;
}

QString xdgStateDir(const QString &appId) {
    const QString env = qEnvironmentVariable("XDG_STATE_HOME").trimmed();
    const QString base = env.isEmpty() ? (QDir::homePath() + QStringLiteral("/.local/state")) : env;
    if (appId.isEmpty()) {
        return base;
    }
    if (!isCleanAppSlug(appId)) {
        return {};
    }
    return base + QLatin1Char('/') + appId;
}

QString xdgRuntimeDir(const QString &subDir) {
    QString base = qEnvironmentVariable("XDG_RUNTIME_DIR").trimmed();
    if (base.isEmpty()) {
        base = QDir::tempPath() + QStringLiteral("/omarchy-%1").arg(static_cast<qulonglong>(::geteuid()));
    }
    if (subDir.isEmpty()) {
        return base;
    }
    if (!isCleanAppSlug(subDir)) {
        return {};
    }
    return base + QLatin1Char('/') + subDir;
}

bool ensurePrivateDir0700(const QString &dirPath, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    const QString cleaned = QDir::cleanPath(dirPath.trimmed());
    if (cleaned.isEmpty()) {
        setErr(errorOut, QStringLiteral("private directory path cannot be empty"));
        return false;
    }

    const QByteArray raw = QFile::encodeName(cleaned);
    const QString tempRoot = QDir::cleanPath(QDir::tempPath());
    const QString parent = QFileInfo(cleaned).path();
    const bool underTemp = (!tempRoot.isEmpty()
                            && (parent == tempRoot || parent.startsWith(tempRoot + QLatin1Char('/'))));
    if (underTemp && parent != tempRoot && parent != cleaned) {
        if (!ensurePrivateDir0700(parent, errorOut)) {
            return false;
        }
    }

    if (::mkdir(raw.constData(), 0700) != 0 && errno != EEXIST) {
        if (errno == ENOENT) {
            if (!parent.isEmpty() && parent != cleaned) {
                (void)QDir().mkpath(parent);
            }
            if (::mkdir(raw.constData(), 0700) != 0 && errno != EEXIST) {
                setErr(errorOut, QStringLiteral("mkdir(%1) failed: %2").arg(cleaned, QString::fromLocal8Bit(std::strerror(errno))));
                return false;
            }
        } else {
            setErr(errorOut, QStringLiteral("mkdir(%1) failed: %2").arg(cleaned, QString::fromLocal8Bit(std::strerror(errno))));
            return false;
        }
    }

    struct stat st {};
    if (::lstat(raw.constData(), &st) != 0) {
        setErr(errorOut, QStringLiteral("lstat(%1) failed: %2").arg(cleaned, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) {
        setErr(errorOut, QStringLiteral("refusing non-directory or symlink private path: %1").arg(cleaned));
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        setErr(errorOut, QStringLiteral("private directory %1 is not owned by current user").arg(cleaned));
        return false;
    }

    const int rawFd = ::open(raw.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rawFd < 0) {
        setErr(errorOut, QStringLiteral("open(O_NOFOLLOW|O_DIRECTORY) failed on %1: %2").arg(cleaned, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    ScopedFd fd(rawFd);
    struct stat fstatBuf {};
    const bool ok = (::fstat(fd.get(), &fstatBuf) == 0)
        && S_ISDIR(fstatBuf.st_mode)
        && (fstatBuf.st_uid == ::geteuid())
        && (::fchmod(fd.get(), 0700) == 0);
    if (!ok) {
        setErr(errorOut, QStringLiteral("failed to verify ownership or apply 0700 on %1").arg(cleaned));
    }
    return ok;
}

bool writeAtomicFile(
    const QString &filePath,
    const QByteArray &data,
    bool ownerOnly,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    return writeAtomicWithMode(filePath, data, ownerOnly ? static_cast<mode_t>(0600) : static_cast<mode_t>(0644), errorOut);
}

bool verifyOwnedRegularFileFd(
    int fd,
    uid_t expectedUid,
    bool requireOwnerOnlyMode,
    qint64 maxBytes,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    if (fd < 0) {
        setErr(errorOut, QStringLiteral("invalid file descriptor"));
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        setErr(errorOut, QStringLiteral("fstat failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        setErr(errorOut, QStringLiteral("file descriptor is not a regular file"));
        return false;
    }
    if (st.st_uid != expectedUid) {
        setErr(errorOut, QStringLiteral("file owner mismatch (uid=%1, expected=%2)").arg(st.st_uid).arg(expectedUid));
        return false;
    }
    if (requireOwnerOnlyMode && (st.st_mode & 0077) != 0) {
        setErr(errorOut, QStringLiteral("file permissions exceed owner-only 0600"));
        return false;
    }
    if (maxBytes >= 0 && st.st_size > maxBytes) {
        setErr(errorOut, QStringLiteral("file size (%1) exceeds cap (%2)").arg(st.st_size).arg(maxBytes));
        return false;
    }
    return true;
}

std::optional<QByteArray> readOwnedFileStrict(
    const QString &filePath,
    bool requireOwnerOnlyMode,
    qint64 maxBytes,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    const QString cleaned = QDir::cleanPath(filePath.trimmed());
    if (cleaned.isEmpty()) {
        setErr(errorOut, QStringLiteral("file path is empty"));
        return std::nullopt;
    }
    const QByteArray rawPath = QFile::encodeName(cleaned);
    const int rawFd = ::open(rawPath.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (rawFd < 0) {
        setErr(errorOut, QStringLiteral("open(%1, O_NOFOLLOW) failed: %2").arg(cleaned, QString::fromLocal8Bit(std::strerror(errno))));
        return std::nullopt;
    }
    ScopedFd fd(rawFd);

    if (!verifyOwnedRegularFileFd(fd.get(), ::geteuid(), requireOwnerOnlyMode, maxBytes, errorOut)) {
        return std::nullopt;
    }

    QByteArray out;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
            if (maxBytes >= 0 && static_cast<qint64>(out.size() + n) > maxBytes) {
                setErr(errorOut, QStringLiteral("file exceeded maximum read cap"));
                return std::nullopt;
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
        setErr(errorOut, QStringLiteral("read(%1) failed: %2").arg(cleaned, QString::fromLocal8Bit(std::strerror(errno))));
        return std::nullopt;
    }
    return out;
}

bool migrateLegacyFiles(
    const QString &oldDir,
    const QString &newDir,
    const QStringList &entries,
    const QString &markerPath,
    QString *errorOut,
    int *migratedCountOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    if (migratedCountOut) {
        *migratedCountOut = 0;
    }

    const QString cleanOld = QDir::cleanPath(oldDir.trimmed());
    const QString cleanNew = QDir::cleanPath(newDir.trimmed());
    const QString cleanMarker = QDir::cleanPath(markerPath.trimmed());
    if (cleanOld.isEmpty() || cleanNew.isEmpty() || cleanMarker.isEmpty()) {
        setErr(errorOut, QStringLiteral("oldDir, newDir, and markerPath must not be empty"));
        return false;
    }

    const QByteArray markerRaw = QFile::encodeName(cleanMarker);
    struct stat markerSt {};
    if (::lstat(markerRaw.constData(), &markerSt) == 0) {
        if (S_ISLNK(markerSt.st_mode) || !S_ISREG(markerSt.st_mode) || markerSt.st_uid != ::geteuid()) {
            setErr(errorOut, QStringLiteral("invalid migration marker path: %1").arg(cleanMarker));
            return false;
        }
        return true; // Already migrated.
    }

    // Never skip migration merely because newDir already exists or is already populated!
    const QByteArray newRaw = QFile::encodeName(cleanNew);
    struct stat newSt {};
    if (::lstat(newRaw.constData(), &newSt) == 0) {
        if (S_ISLNK(newSt.st_mode) || !S_ISDIR(newSt.st_mode) || newSt.st_uid != ::geteuid()) {
            setErr(errorOut, QStringLiteral("newDir is invalid, symlinked, or not owned by current user: %1").arg(cleanNew));
            return false;
        }
    } else if (!QDir().mkpath(cleanNew)) {
        setErr(errorOut, QStringLiteral("failed to create newDir: %1").arg(cleanNew));
        return false;
    } else if (::lstat(newRaw.constData(), &newSt) != 0
               || S_ISLNK(newSt.st_mode) || !S_ISDIR(newSt.st_mode) || newSt.st_uid != ::geteuid()) {
        setErr(errorOut, QStringLiteral("newDir invalid or symlinked after create: %1").arg(cleanNew));
        return false;
    }

    int migratedCount = 0;
    const QByteArray oldRaw = QFile::encodeName(cleanOld);
    struct stat oldSt {};
    if (::lstat(oldRaw.constData(), &oldSt) == 0) {
        if (S_ISLNK(oldSt.st_mode) || !S_ISDIR(oldSt.st_mode) || oldSt.st_uid != ::geteuid()) {
            setErr(errorOut, QStringLiteral("oldDir is invalid, symlinked, or not owned by current user: %1").arg(cleanOld));
            return false;
        }

        for (const QString &entry : entries) {
            if (!isSafeRelativeEntry(entry)) {
                setErr(errorOut, QStringLiteral("unsafe legacy migration entry: %1").arg(entry));
                return false;
            }
            const QString srcPath = cleanOld + QLatin1Char('/') + entry;
            const QString dstPath = cleanNew + QLatin1Char('/') + entry;
            // Walk and verify every intermediate directory segment under cleanNew is non-symlink & owned.
            const QStringList relParts = entry.split(QLatin1Char('/'), Qt::SkipEmptyParts);
            QString curDir = cleanNew;
            for (qsizetype p = 0; p + 1 < relParts.size(); ++p) {
                curDir += QLatin1Char('/') + relParts.at(p);
                const QByteArray curBytes = QFile::encodeName(curDir);
                struct stat segSt {};
                if (::lstat(curBytes.constData(), &segSt) == 0) {
                    if (S_ISLNK(segSt.st_mode) || !S_ISDIR(segSt.st_mode) || segSt.st_uid != ::geteuid()) {
                        setErr(errorOut, QStringLiteral("destination directory segment is symlinked, non-dir, or foreign-owned: %1").arg(curDir));
                        return false;
                    }
                } else if (errno == ENOENT) {
                    if (::mkdir(curBytes.constData(), 0700) != 0 && errno != EEXIST) {
                        setErr(errorOut, QStringLiteral("failed to create destination directory: %1").arg(curDir));
                        return false;
                    }
                    if (::lstat(curBytes.constData(), &segSt) != 0
                        || S_ISLNK(segSt.st_mode) || !S_ISDIR(segSt.st_mode) || segSt.st_uid != ::geteuid()) {
                        setErr(errorOut, QStringLiteral("failed to verify destination directory segment: %1").arg(curDir));
                        return false;
                    }
                } else {
                    setErr(errorOut, QStringLiteral("lstat(%1) failed: %2").arg(curDir, QString::fromLocal8Bit(std::strerror(errno))));
                    return false;
                }
            }
            if (!migrateEntryPath(srcPath, dstPath, errorOut, migratedCount)) {
                return false;
            }
        }
    } else if (errno != ENOENT) {
        setErr(errorOut, QStringLiteral("lstat(%1) failed: %2").arg(cleanOld, QString::fromLocal8Bit(std::strerror(errno))));
        return false;
    }

    const QJsonObject markerDoc{
        {QStringLiteral("schema"), QStringLiteral("omarchy.migration-marker/v1")},
        {QStringLiteral("migrated_count"), migratedCount},
        {QStringLiteral("completed_at"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
    };
    const QByteArray markerBytes = QJsonDocument(markerDoc).toJson(QJsonDocument::Compact) + '\n';
    if (!writeAtomicFile(cleanMarker, markerBytes, /*ownerOnly=*/true, errorOut)) {
        return false;
    }
    if (migratedCountOut) {
        *migratedCountOut = migratedCount;
    }
    return true;
}

bool constantTimeEquals(const QByteArray &a, const QByteArray &b) {
    if (a.size() != b.size()) {
        return false;
    }
    volatile unsigned char diff = 0;
    for (qsizetype i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a.at(i) ^ b.at(i));
    }
    return diff == 0;
}

} // namespace OmarchyKit::Core::FsUtil
