// SPDX-License-Identifier: MIT
#pragma once

#include <QObject>
#include <QString>

class QDBusServiceWatcher;

namespace OmarchyKit::PlatformGui {

class IdleInhibitor : public QObject {
    Q_OBJECT

public:
    explicit IdleInhibitor(
        const QString &appName = QStringLiteral("Omarchy Application"),
        const QString &reason = QStringLiteral("Active playback"),
        QObject *parent = nullptr
    );
    ~IdleInhibitor() override;

    void setActive(bool active);
    bool isActive() const { return active_; }

private:
    void acquire();
    void release();

    QString appName_;
    QString reason_;
    bool active_ = false;
    bool hasCookie_ = false;
    bool acquiring_ = false;
    quint32 cookie_ = 0;
    QDBusServiceWatcher *watcher_ = nullptr;
};

} // namespace OmarchyKit::PlatformGui
