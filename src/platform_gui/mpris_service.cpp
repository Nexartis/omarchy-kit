// SPDX-License-Identifier: MIT
#include "omarchy_kit/platform_gui/mpris_service.hpp"

#include <QCoreApplication>
#include <QDBusAbstractAdaptor>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QRegularExpression>

namespace OmarchyKit::PlatformGui {

namespace {

class MprisRootAdaptor : public QDBusAbstractAdaptor {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.mpris.MediaPlayer2")
    Q_PROPERTY(bool CanQuit READ canQuit CONSTANT)
    Q_PROPERTY(bool CanRaise READ canRaise CONSTANT)
    Q_PROPERTY(bool HasTrackList READ hasTrackList CONSTANT)
    Q_PROPERTY(QString Identity READ identity CONSTANT)
    Q_PROPERTY(QString DesktopEntry READ desktopEntry CONSTANT)
    Q_PROPERTY(QStringList SupportedUriSchemes READ supportedUriSchemes CONSTANT)
    Q_PROPERTY(QStringList SupportedMimeTypes READ supportedMimeTypes CONSTANT)

public:
    explicit MprisRootAdaptor(MprisService *service) : QDBusAbstractAdaptor(service), service_(service) {}

    bool canQuit() const { return true; }
    bool canRaise() const { return true; }
    bool hasTrackList() const { return false; }
    QString identity() const { return service_->identity().displayName; }
    QString desktopEntry() const { return service_->identity().appId; }
    QStringList supportedUriSchemes() const { return {QStringLiteral("http"), QStringLiteral("https")}; }
    QStringList supportedMimeTypes() const {
        return {QStringLiteral("application/vnd.apple.mpegurl"), QStringLiteral("video/mp4")};
    }

public slots:
    void Raise() { emit service_->raiseRequested(); }
    void Quit() { emit service_->quitRequested(); }

private:
    MprisService *service_;
};

class MprisPlayerAdaptor : public QDBusAbstractAdaptor {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.mpris.MediaPlayer2.Player")
    Q_PROPERTY(QString PlaybackStatus READ playbackStatus)
    Q_PROPERTY(double Rate READ rate WRITE setRate)
    Q_PROPERTY(QVariantMap Metadata READ metadata)
    Q_PROPERTY(double Volume READ volume WRITE setVolume)
    Q_PROPERTY(qlonglong Position READ position)
    Q_PROPERTY(double MinimumRate READ minimumRate CONSTANT)
    Q_PROPERTY(double MaximumRate READ maximumRate CONSTANT)
    Q_PROPERTY(bool CanGoNext READ canGoNext)
    Q_PROPERTY(bool CanGoPrevious READ canGoPrevious)
    Q_PROPERTY(bool CanPlay READ canPlay CONSTANT)
    Q_PROPERTY(bool CanPause READ canPause CONSTANT)
    Q_PROPERTY(bool CanSeek READ canSeek)
    Q_PROPERTY(bool CanControl READ canControl CONSTANT)

public:
    explicit MprisPlayerAdaptor(MprisService *service) : QDBusAbstractAdaptor(service), service_(service) {}

    QString playbackStatus() const { return service_->playbackStatus(); }
    double rate() const { return service_->rate(); }
    void setRate(double r) { emit service_->rateChangeRequested(qBound(0.5, r, 2.0)); }
    QVariantMap metadata() const { return service_->metadata(); }
    double volume() const { return service_->volume(); }
    void setVolume(double v) { emit service_->volumeChangeRequested(qBound(0.0, v, 1.0)); }
    qlonglong position() const { return service_->positionUs(); }
    double minimumRate() const { return 0.5; }
    double maximumRate() const { return 2.0; }
    bool canGoNext() const { return service_->canGoNext(); }
    bool canGoPrevious() const { return service_->canGoPrevious(); }
    bool canPlay() const { return true; }
    bool canPause() const { return true; }
    bool canSeek() const { return service_->canSeek(); }
    bool canControl() const { return true; }

public slots:
    void Next() { emit service_->nextRequested(); }
    void Previous() { emit service_->previousRequested(); }
    void Pause() { emit service_->pauseRequested(); }
    void PlayPause() { emit service_->playPauseRequested(); }
    void Stop() { emit service_->stopRequested(); }
    void Play() { emit service_->playRequested(); }
    void Seek(qlonglong offsetUs) {
        if (service_->canSeek()) {
            emit service_->seekRequested(offsetUs);
        }
    }
    void SetPosition(const QDBusObjectPath &trackId, qlonglong positionUs) {
        if (!service_->canSeek()) {
            return;
        }
        const QVariant currentTrack = service_->metadata().value(QStringLiteral("mpris:trackid"));
        if (currentTrack.canConvert<QDBusObjectPath>()
            && currentTrack.value<QDBusObjectPath>().path() != trackId.path()) {
            return;
        }
        emit service_->setPositionRequested(qMax<qint64>(0, positionUs));
    }
    void OpenUri(const QString &) {}

signals:
    void Seeked(qlonglong Position);

private:
    MprisService *service_;
};

QString sanitizeTrackSegment(const QString &raw) {
    QString s = raw;
    static const QRegularExpression bad(QStringLiteral("[^A-Za-z0-9_]"));
    s.replace(bad, QStringLiteral("_"));
    return s.isEmpty() ? QStringLiteral("live") : s;
}

} // namespace

MprisService::MprisService(const Core::AppIdentity &identity, QObject *parent)
    : QObject(parent), identity_(identity) {
    new MprisRootAdaptor(this);
    new MprisPlayerAdaptor(this);
}

MprisService::~MprisService() {
    if (registered_) {
        auto bus = QDBusConnection::sessionBus();
        bus.unregisterObject(QStringLiteral("/org/mpris/MediaPlayer2"));
        bus.unregisterService(serviceName_);
    }
}

bool MprisService::registerOnSessionBus() {
    if (registered_) {
        return true;
    }
    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        return false;
    }

    const QString base = QStringLiteral("org.mpris.MediaPlayer2.") + sanitizeTrackSegment(identity_.appId);
    serviceName_ = base;
    if (!bus.registerService(serviceName_)) {
        serviceName_ = QStringLiteral("%1.instance%2").arg(base).arg(QCoreApplication::applicationPid());
        if (!bus.registerService(serviceName_)) {
            return false;
        }
    }
    if (!bus.registerObject(QStringLiteral("/org/mpris/MediaPlayer2"), this)) {
        bus.unregisterService(serviceName_);
        return false;
    }
    registered_ = true;
    return true;
}

void MprisService::setPlaybackState(
    const QString &status,
    const QString &trackId,
    const QString &title,
    const QString &subtitle,
    bool canNavigate,
    const QString &artUrl,
    qint64 durationUs,
    bool canSeek
) {
    QVariantMap changed;
    if (playbackStatus_ != status) {
        playbackStatus_ = status;
        changed.insert(QStringLiteral("PlaybackStatus"), playbackStatus_);
    }
    if (canNavigate_ != canNavigate) {
        canNavigate_ = canNavigate;
        changed.insert(QStringLiteral("CanGoNext"), canNavigate_);
        changed.insert(QStringLiteral("CanGoPrevious"), canNavigate_);
    }
    if (canSeek_ != canSeek) {
        canSeek_ = canSeek;
        changed.insert(QStringLiteral("CanSeek"), canSeek_);
    }

    QVariantMap nextMeta;
    if (!title.isEmpty()) {
        nextMeta.insert(
            QStringLiteral("mpris:trackid"),
            QVariant::fromValue(QDBusObjectPath(
                QStringLiteral("/org/%1/track/%2")
                    .arg(sanitizeTrackSegment(identity_.appId), sanitizeTrackSegment(trackId))
            ))
        );
        nextMeta.insert(QStringLiteral("xesam:title"), title);
        if (!subtitle.isEmpty()) {
            nextMeta.insert(QStringLiteral("xesam:artist"), QStringList{subtitle});
        }
        if (!artUrl.isEmpty()) {
            nextMeta.insert(QStringLiteral("mpris:artUrl"), artUrl);
        }
        if (durationUs > 0) {
            nextMeta.insert(QStringLiteral("mpris:length"), QVariant::fromValue<qlonglong>(durationUs));
        }
    }
    if (metadata_ != nextMeta) {
        metadata_ = nextMeta;
        changed.insert(QStringLiteral("Metadata"), metadata_);
    }
    if (!changed.isEmpty()) {
        emitPropertiesChanged(QStringLiteral("org.mpris.MediaPlayer2.Player"), changed);
    }
}

void MprisService::setPositionUs(qint64 positionUs, bool emitSeekedFlag) {
    positionUs_ = qMax<qint64>(0, positionUs);
    if (emitSeekedFlag) {
        emitSeeked(positionUs_);
    }
}

void MprisService::setPlaybackRate(double rate) {
    const double clamped = qBound(0.5, rate, 2.0);
    if (qFuzzyCompare(rate_ + 1.0, clamped + 1.0)) {
        return;
    }
    rate_ = clamped;
    emitPropertiesChanged(
        QStringLiteral("org.mpris.MediaPlayer2.Player"),
        {{QStringLiteral("Rate"), rate_}}
    );
}

void MprisService::emitSeeked(qint64 positionUs) {
    if (!registered_) {
        return;
    }
    QDBusMessage signal = QDBusMessage::createSignal(
        QStringLiteral("/org/mpris/MediaPlayer2"),
        QStringLiteral("org.mpris.MediaPlayer2.Player"),
        QStringLiteral("Seeked")
    );
    signal << static_cast<qlonglong>(positionUs);
    QDBusConnection::sessionBus().send(signal);
}

void MprisService::setVolume(double volume) {
    const double clamped = qBound(0.0, volume, 1.0);
    if (qFuzzyCompare(volume_ + 1.0, clamped + 1.0)) {
        return;
    }
    volume_ = clamped;
    emitPropertiesChanged(
        QStringLiteral("org.mpris.MediaPlayer2.Player"),
        {{QStringLiteral("Volume"), volume_}}
    );
}

void MprisService::emitPropertiesChanged(const QString &interfaceName, const QVariantMap &changed) {
    if (!registered_) {
        return;
    }
    QDBusMessage signal = QDBusMessage::createSignal(
        QStringLiteral("/org/mpris/MediaPlayer2"),
        QStringLiteral("org.freedesktop.DBus.Properties"),
        QStringLiteral("PropertiesChanged")
    );
    signal << interfaceName << changed << QStringList{};
    QDBusConnection::sessionBus().send(signal);
}

} // namespace OmarchyKit::PlatformGui

#include "mpris_service.moc"
