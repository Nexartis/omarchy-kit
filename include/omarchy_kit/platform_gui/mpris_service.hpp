// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/app_identity.hpp"

#include <QDBusObjectPath>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantMap>

namespace OmarchyKit::PlatformGui {

class MprisService : public QObject {
    Q_OBJECT

public:
    explicit MprisService(const Core::AppIdentity &identity = {}, QObject *parent = nullptr);
    ~MprisService() override;

    bool registerOnSessionBus();
    bool isRegistered() const { return registered_; }

    void setPlaybackState(
        const QString &status,
        const QString &trackId,
        const QString &title,
        const QString &subtitle,
        bool canNavigate,
        const QString &artUrl = {},
        qint64 durationUs = 0,
        bool canSeek = false
    );
    void setPositionUs(qint64 positionUs, bool emitSeeked = false);
    void setPlaybackRate(double rate);
    void setVolume(double volume);

    const Core::AppIdentity &identity() const { return identity_; }
    QString playbackStatus() const { return playbackStatus_; }
    QVariantMap metadata() const { return metadata_; }
    double volume() const { return volume_; }
    double rate() const { return rate_; }
    qint64 positionUs() const { return positionUs_; }
    bool canSeek() const { return canSeek_; }
    bool canGoNext() const { return canNavigate_; }
    bool canGoPrevious() const { return canNavigate_; }

signals:
    void playRequested();
    void pauseRequested();
    void playPauseRequested();
    void nextRequested();
    void previousRequested();
    void stopRequested();
    void raiseRequested();
    void quitRequested();
    void volumeChangeRequested(double volume);
    void seekRequested(qint64 offsetUs);
    void setPositionRequested(qint64 positionUs);
    void rateChangeRequested(double rate);

private:
    void emitPropertiesChanged(const QString &interfaceName, const QVariantMap &changed);
    void emitSeeked(qint64 positionUs);

    Core::AppIdentity identity_;
    bool registered_ = false;
    QString serviceName_;
    QString playbackStatus_ = QStringLiteral("Stopped");
    QVariantMap metadata_;
    double volume_ = 1.0;
    double rate_ = 1.0;
    qint64 positionUs_ = 0;
    bool canSeek_ = false;
    bool canNavigate_ = false;
};

} // namespace OmarchyKit::PlatformGui
