// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <optional>
#include <sys/types.h>

namespace OmarchyKit::Core::FsUtil {

QString xdgConfigDir(const QString &appFolder);
QString xdgDataDir(const QString &appId);
QString xdgStateDir(const QString &appId);
QString xdgRuntimeDir(const QString &subDir = {});

bool ensurePrivateDir0700(const QString &dirPath, QString *errorOut = nullptr);

// Atomically writes `data` via mkstemp() (born 0600) + fchmod + fsync + rename + dir fsync.
// When `ownerOnly` is true, guarantees the file never exists with permissions looser than 0600.
bool writeAtomicFile(
    const QString &filePath,
    const QByteArray &data,
    bool ownerOnly = false,
    QString *errorOut = nullptr
);

// Verifies an already-open file descriptor via fstat(): regular file, owned by `expectedUid`,
// optionally requiring 0600-strict `(st_mode & 0077) == 0`, and optional size cap.
bool verifyOwnedRegularFileFd(
    int fd,
    uid_t expectedUid,
    bool requireOwnerOnlyMode = false,
    qint64 maxBytes = -1,
    QString *errorOut = nullptr
);

// Opens `filePath` with O_RDONLY | O_NOFOLLOW | O_CLOEXEC, checks fstat() ownership/mode/size,
// and reads the contents safely.
std::optional<QByteArray> readOwnedFileStrict(
    const QString &filePath,
    bool requireOwnerOnlyMode = false,
    qint64 maxBytes = 16 * 1024 * 1024,
    QString *errorOut = nullptr
);

// Migrates named relative `entries` (files or subdirectories) from `oldDir` to `newDir`
// only if `markerPath` does not already exist. Never skips migration merely because
// `newDir` already contains other files; skips individual entries only if already present
// at destination; preserves 0600 owner-only permissions on sensitive files; and atomically
// writes `markerPath` (0600) upon completion.
bool migrateLegacyFiles(
    const QString &oldDir,
    const QString &newDir,
    const QStringList &entries,
    const QString &markerPath,
    QString *errorOut = nullptr,
    int *migratedCountOut = nullptr
);

// Constant-time byte comparison (zero OpenSSL dependency in Core).
bool constantTimeEquals(const QByteArray &a, const QByteArray &b);

} // namespace OmarchyKit::Core::FsUtil
