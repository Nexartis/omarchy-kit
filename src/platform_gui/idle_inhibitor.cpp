// SPDX-License-Identifier: MIT
#include "omarchy_kit/platform_gui/idle_inhibitor.hpp"

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>

namespace OmarchyKit::PlatformGui {

namespace {
constexpr auto kService = "org.freedesktop.ScreenSaver";
constexpr auto kPath = "/org/freedesktop/ScreenSaver";
constexpr auto kInterface = "org.freedesktop.ScreenSaver";
} // namespace

IdleInhibitor::IdleInhibitor(const QString &appName, const QString &reason, QObject *parent)
    : QObject(parent), appName_(appName), reason_(reason) {
    auto bus = QDBusConnection::sessionBus();
    if (bus.isConnected()) {
        watcher_ = new QDBusServiceWatcher(
            QString::fromLatin1(kService),
            bus,
            QDBusServiceWatcher::WatchForUnregistration | QDBusServiceWatcher::WatchForRegistration,
            this
        );
        connect(watcher_, &QDBusServiceWatcher::serviceUnregistered, this, [this] {
            hasCookie_ = false;
            cookie_ = 0;
        });
        connect(watcher_, &QDBusServiceWatcher::serviceRegistered, this, [this] {
            if (active_ && !hasCookie_ && !acquiring_) {
                acquire();
            }
        });
    }
}

IdleInhibitor::~IdleInhibitor() {
    release();
}

void IdleInhibitor::setActive(bool active) {
    if (active_ == active && (!active || hasCookie_ || acquiring_)) {
        return;
    }
    active_ = active;
    if (active) {
        acquire();
    } else {
        release();
    }
}

void IdleInhibitor::acquire() {
    if (hasCookie_ || acquiring_) {
        return;
    }
    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        return;
    }

    acquiring_ = true;
    QDBusMessage msg = QDBusMessage::createMethodCall(
        QString::fromLatin1(kService),
        QString::fromLatin1(kPath),
        QString::fromLatin1(kInterface),
        QStringLiteral("Inhibit")
    );
    msg << appName_ << reason_;
    auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(msg, 3000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher] {
        acquiring_ = false;
        QDBusPendingReply<quint32> reply = *watcher;
        watcher->deleteLater();
        if (!reply.isValid()) {
            return;
        }
        cookie_ = reply.value();
        hasCookie_ = true;
        if (!active_) {
            release();
        }
    });
}

void IdleInhibitor::release() {
    if (!hasCookie_) {
        return;
    }
    const quint32 cookie = cookie_;
    hasCookie_ = false;
    cookie_ = 0;
    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        return;
    }
    QDBusMessage msg = QDBusMessage::createMethodCall(
        QString::fromLatin1(kService),
        QString::fromLatin1(kPath),
        QString::fromLatin1(kInterface),
        QStringLiteral("UnInhibit")
    );
    msg << cookie;
    bus.asyncCall(msg, 1500);
}

} // namespace OmarchyKit::PlatformGui
