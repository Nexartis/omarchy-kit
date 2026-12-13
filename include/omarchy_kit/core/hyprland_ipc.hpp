// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>

namespace OmarchyKit::Core {

inline constexpr int kDefaultHyprlandTimeoutMs = 1500;
inline constexpr qsizetype kMaxHyprlandReplyBytes = 2 * 1024 * 1024; // 2 MiB

class HyprlandIpc {
public:
    explicit HyprlandIpc(
        const QString &socketPathOverride = {},
        int timeoutMs = kDefaultHyprlandTimeoutMs
    );

    static bool isValidInstanceSignature(const QString &signature);
    static QString resolveSocketPath(const QString &runtimeDir, const QString &instanceSignature);

    QString socketPath() const;
    int timeoutMs() const { return timeoutMs_; }

    bool isAvailable() const;

    QByteArray rawCommand(const QByteArray &cmd, QString *errorOut = nullptr) const;
    QJsonObject activeWindow(QString *errorOut = nullptr) const;
    QJsonArray workspaces(QString *errorOut = nullptr) const;
    QJsonArray clients(QString *errorOut = nullptr) const;
    QJsonObject desktopSnapshot() const;
    bool dispatch(const QString &dispatcher, const QString &arg, QString *errorOut = nullptr) const;

private:
    QString socketPathOverride_;
    int timeoutMs_ = kDefaultHyprlandTimeoutMs;
};

} // namespace OmarchyKit::Core
