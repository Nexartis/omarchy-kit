// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

namespace OmarchyKit::AgentMesh {

inline constexpr const char *kPrivacyShieldLockSchemaV1 = "omarchy.privacy-shield-lock/v1";

struct ActiveShieldLockInfo {
    QString shieldId;
    QString contextId;
    QString tier = QStringLiteral("local_only");
    qint64 pid = -1;
    QString startTimeTicks;
    QString activatedAt;
    QString lockFile;
    bool flockHeld = false;

    QJsonObject toJson() const;
};

struct LockDirInspection {
    bool shieldActive = false;
    bool dirInvalidOrUnreadable = false;
    QString reason = QStringLiteral("clear"); // "clear" | "live_flock" | "lock_dir_invalid" | ...
    QString lockDir;
    QVector<ActiveShieldLockInfo> activeLocks;
    QStringList staleLocks;
    QStringList errors;
};

// Kernel-backed privacy shield lock compatible with oma-use's PR 4 shield check:
// - Lock directory: /run/user/<uid>/omarchy/privacy-shield.d (mode 0700)
// - Lock file: <shieldId>.lock (mode 0600, O_NOFOLLOW, flock(LOCK_EX | LOCK_NB))
// - Automatically released by kernel on process exit/SIGKILL; stale files never wedge.
class PrivacyShieldLock {
public:
    explicit PrivacyShieldLock(const QString &lockDirOverride = {});
    ~PrivacyShieldLock();

    PrivacyShieldLock(const PrivacyShieldLock &) = delete;
    PrivacyShieldLock &operator=(const PrivacyShieldLock &) = delete;

    static QString defaultLockDir();
    static bool isValidLockId(const QString &shieldId);

    bool acquire(
        const QString &shieldId,
        const QString &contextId,
        Core::PrivacyTier tier = Core::PrivacyTier::LocalOnly,
        QString *errorOut = nullptr
    );
    bool updateHeld(
        const QString &contextId,
        Core::PrivacyTier tier,
        QString *errorOut = nullptr
    );
    void release();

    bool isHeld() const { return fd_ >= 0; }
    QString lockDir() const { return lockDir_; }
    QString lockFilePath() const { return lockFilePath_; }
    ActiveShieldLockInfo info() const { return info_; }

    static LockDirInspection inspectLockDir(
        const QString &lockDir = {},
        bool unlinkStale = false
    );

private:
    QString lockDir_;
    int fd_ = -1;
    QString lockFilePath_;
    ActiveShieldLockInfo info_;
};

} // namespace OmarchyKit::AgentMesh
