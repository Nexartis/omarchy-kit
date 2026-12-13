// SPDX-License-Identifier: MIT
#include "omarchy_kit/platform_gui/desktop_window_controller.hpp"

#include "omarchy_kit/core/hyprland_ipc.hpp"

#include <QCoreApplication>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPointer>
#include <QRegularExpression>
#include <QScreen>
#include <QtMath>

#include <utility>

namespace OmarchyKit::PlatformGui {

namespace {

constexpr int kMinCompactW = 260;
constexpr int kMinCompactH = 146;
constexpr int kMinExpandedW = 440;
constexpr int kMinExpandedH = 340;
constexpr int kMinContextualW = 680;
constexpr int kMinContextualH = 560;
constexpr int kMonitorMargin = 12;

bool hasTag(const QStringList &tags, const QString &name) {
    for (const QString &raw : tags) {
        QString cleaned = raw.trimmed();
        if (cleaned.endsWith(QLatin1Char('*'))) {
            cleaned.chop(1);
        }
        if (cleaned == name) {
            return true;
        }
    }
    return false;
}

bool batchSucceeded(const QByteArray &reply) {
    if (reply.isEmpty()) {
        return false;
    }
    const QByteArray trimmed = reply.trimmed();
    return trimmed == "ok" || trimmed.startsWith("ok\n") || trimmed.contains("\nok");
}

} // namespace

DesktopWindowController::DesktopWindowController(const QStringList &preferredWindowClasses, QObject *parent)
    : QObject(parent), preferredWindowClasses_(preferredWindowClasses) {
    dispatchTimer_.setSingleShot(true);
    dispatchTimer_.setInterval(16);
    connect(&dispatchTimer_, &QTimer::timeout, this, [this] {
        auto fn = std::exchange(pendingDispatch_, nullptr);
        if (fn) {
            fn();
        }
    });
}

bool DesktopWindowController::isSafeHyprAddress(const QString &address) {
    static const QRegularExpression re(QStringLiteral("\\A0x[0-9a-fA-F]{4,20}\\z"));
    return re.match(address).hasMatch();
}

QString DesktopWindowController::hyprSocketPath() const {
    return Core::HyprlandIpc().socketPath();
}

bool DesktopWindowController::hyprlandAvailable() const {
    return Core::HyprlandIpc().isAvailable();
}

QByteArray DesktopWindowController::queryHyprland(const QByteArray &command) const {
    return Core::HyprlandIpc().rawCommand(command);
}

DesktopWindowController::HyprClientInfo DesktopWindowController::querySelfClient() const {
    HyprClientInfo fallback;
    const QByteArray raw = queryHyprland(QByteArrayLiteral("j/clients"));
    if (raw.isEmpty()) {
        return fallback;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(raw);
    if (!doc.isArray()) {
        return fallback;
    }

    const qint64 myPid = QCoreApplication::applicationPid();
    for (const QJsonValue &v : doc.array()) {
        const QJsonObject obj = v.toObject();
        if (obj.value(QStringLiteral("pid")).toInteger() != myPid) {
            continue;
        }
        const QString addr = obj.value(QStringLiteral("address")).toString().trimmed();
        if (!isSafeHyprAddress(addr)) {
            continue;
        }
        const QJsonArray at = obj.value(QStringLiteral("at")).toArray();
        const QJsonArray sz = obj.value(QStringLiteral("size")).toArray();
        if (at.size() < 2 || sz.size() < 2) {
            continue;
        }

        HyprClientInfo info;
        info.valid = true;
        info.address = addr;
        info.desktopRect = QRect(at.at(0).toInt(), at.at(1).toInt(), sz.at(0).toInt(), sz.at(1).toInt());
        info.floating = obj.value(QStringLiteral("floating")).toBool();
        info.mapped = obj.value(QStringLiteral("mapped")).toBool(true);
        info.monitorId = obj.value(QStringLiteral("monitor")).toInt(0);
        for (const QJsonValue &tv : obj.value(QStringLiteral("tags")).toArray()) {
            info.tags.append(tv.toString());
        }

        const QString cls = obj.value(QStringLiteral("class")).toString().toLower();
        const QString initCls = obj.value(QStringLiteral("initialClass")).toString().toLower();
        bool matchesPreferred = false;
        for (const QString &p : preferredWindowClasses_) {
            const QString pl = p.toLower();
            if (cls == pl || initCls == pl) {
                matchesPreferred = true;
                break;
            }
        }
        if (info.mapped && matchesPreferred) {
            return info;
        }
        if (!fallback.valid || (info.mapped && !fallback.mapped)) {
            fallback = info;
        }
    }
    return fallback;
}

QRect DesktopWindowController::computeMonitorWorkAreaFromJson(const QJsonObject &chosen) {
    const double scale = qMax(0.5, chosen.value(QStringLiteral("scale")).toDouble(1.0));
    const int mx = chosen.value(QStringLiteral("x")).toInt(0);
    const int my = chosen.value(QStringLiteral("y")).toInt(0);
    int mw = qFloor(chosen.value(QStringLiteral("width")).toDouble(1920.0) / scale);
    int mh = qFloor(chosen.value(QStringLiteral("height")).toDouble(1080.0) / scale);
    const int transform = chosen.value(QStringLiteral("transform")).toInt(0);
    if ((transform % 2) != 0) {
        std::swap(mw, mh);
    }
    const QJsonArray res = chosen.value(QStringLiteral("reserved")).toArray();
    const int rL = res.size() > 0 ? res.at(0).toInt(0) : 0;
    const int rT = res.size() > 1 ? res.at(1).toInt(0) : 0;
    const int rR = res.size() > 2 ? res.at(2).toInt(0) : 0;
    const int rB = res.size() > 3 ? res.at(3).toInt(0) : 0;
    return QRect(mx + rL, my + rT, qMax(480, mw - rL - rR), qMax(360, mh - rT - rB));
}

QRect DesktopWindowController::queryMonitorWorkArea(int monitorId) const {
    const QByteArray raw = queryHyprland(QByteArrayLiteral("j/monitors"));
    if (!raw.isEmpty()) {
        const QJsonDocument doc = QJsonDocument::fromJson(raw);
        if (doc.isArray()) {
            const QJsonArray mons = doc.array();
            QJsonObject chosen;
            for (const QJsonValue &v : mons) {
                const QJsonObject m = v.toObject();
                if (m.value(QStringLiteral("id")).toInt(-1) == monitorId) {
                    chosen = m;
                    break;
                }
            }
            if (chosen.isEmpty() && !mons.isEmpty()) {
                chosen = mons.first().toObject();
            }
            if (!chosen.isEmpty()) {
                return computeMonitorWorkAreaFromJson(chosen);
            }
        }
    }
    return lastMonitorWorkArea_;
}

QSize DesktopWindowController::computeContextualShellSize(
    const QSize &savedShell,
    const QSize &playerSize,
    const QRect &monitorWorkArea
) {
    const int maxW = qMax(kMinExpandedW, monitorWorkArea.width() - kMonitorMargin * 2);
    const int maxH = qMax(kMinExpandedH, monitorWorkArea.height() - kMonitorMargin * 2);
    const int floorW = qMin(kMinContextualW, maxW);
    const int floorH = qMin(kMinContextualH, maxH);

    const int desiredW = qMax(savedShell.width(), qMax(floorW, qRound(playerSize.width() * 1.72)));
    const int desiredH = qMax(savedShell.height(), qMax(floorH, playerSize.height() + 340));

    return QSize(qBound(kMinExpandedW, desiredW, maxW), qBound(kMinExpandedH, desiredH, maxH));
}

QRect DesktopWindowController::computeExpandedWindowRect(
    const QRect &playerDesktopRect,
    const QSize &expandedShellSize,
    const QPoint &localTvOffset,
    const QRect &monitorWorkArea
) {
    int x = playerDesktopRect.x() - localTvOffset.x();
    int y = playerDesktopRect.y() - localTvOffset.y();

    const int minX = monitorWorkArea.x() + kMonitorMargin;
    const int minY = monitorWorkArea.y() + kMonitorMargin;
    const int maxX = qMax(minX, monitorWorkArea.x() + monitorWorkArea.width() - expandedShellSize.width() - kMonitorMargin);
    const int maxY = qMax(minY, monitorWorkArea.y() + monitorWorkArea.height() - expandedShellSize.height() - kMonitorMargin);

    x = qBound(minX, x, maxX);
    y = qBound(minY, y, maxY);
    return QRect(x, y, expandedShellSize.width(), expandedShellSize.height());
}

QRect DesktopWindowController::clampCompactPlayerRect(const QRect &desiredRect, const QRect &monitorWorkArea) {
    const int maxW = qMax(kMinCompactW, monitorWorkArea.width() - kMonitorMargin * 2);
    const int maxH = qMax(kMinCompactH, monitorWorkArea.height() - kMonitorMargin * 2);
    const int w = qBound(kMinCompactW, desiredRect.width(), maxW);
    const int h = qBound(kMinCompactH, desiredRect.height(), maxH);

    const int minX = monitorWorkArea.x() + kMonitorMargin;
    const int minY = monitorWorkArea.y() + kMonitorMargin;
    const int maxX = qMax(minX, monitorWorkArea.x() + monitorWorkArea.width() - w - kMonitorMargin);
    const int maxY = qMax(minY, monitorWorkArea.y() + monitorWorkArea.height() - h - kMonitorMargin);

    const int x = qBound(minX, desiredRect.x(), maxX);
    const int y = qBound(minY, desiredRect.y(), maxY);
    return QRect(x, y, w, h);
}

DesktopWindowController::ExpandPlan DesktopWindowController::planExpandTransition(
    bool wasFloatingBeforeCollapse,
    bool currentlyFloating,
    bool onFloatingWorkspace
) {
    ExpandPlan plan;
    if (!wasFloatingBeforeCollapse) {
        if (onFloatingWorkspace) {
            plan.shouldFloat = !currentlyFloating;
            plan.claimOmarchyModeFloat = true;
            plan.applyFloatingRect = true;
        } else {
            plan.shouldTile = currentlyFloating;
        }
        return plan;
    }

    if (currentlyFloating) {
        plan.applyFloatingRect = true;
    }
    return plan;
}

void DesktopWindowController::cancelPendingDispatch() {
    ++opGen_;
    dispatchTimer_.stop();
    pendingDispatch_ = nullptr;
}

void DesktopWindowController::scheduleDispatch(std::function<void()> fn) {
    dispatchTimer_.stop();
    pendingDispatch_ = std::move(fn);
    dispatchTimer_.start();
}

void DesktopWindowController::exitCompactForFullscreen(QWindow *window) {
    cancelPendingDispatch();
    const bool wasCompact = compactShell_;
    if (wasCompact) {
        compactShell_ = false;
        emit compactShellChanged();
    }
    if (window) {
        window->setMinimumSize(QSize(kMinExpandedW, kMinExpandedH));
    }
    if (wasCompact) {
        const HyprClientInfo client = querySelfClient();
        if (client.valid) {
            QString batch = QStringLiteral("[[BATCH]]dispatch hl.dsp.window.tag({ tag = \"-pip\", window = \"address:%1\" })")
                                .arg(client.address);
            if (!wasFloatingBeforeCollapse_ && client.floating && !hasTag(client.tags, QStringLiteral("omarchy-floating-workspace"))) {
                batch += QStringLiteral(";dispatch hl.dsp.window.float({ action = \"off\", window = \"address:%1\" })")
                             .arg(client.address);
            }
            queryHyprland(batch.toUtf8());
        }
    }
}

bool DesktopWindowController::focusWindow() {
    const HyprClientInfo client = querySelfClient();
    if (!client.valid) {
        return false;
    }
    const QString cmd = QStringLiteral("dispatch hl.dsp.window.focus({ window = \"address:%1\" })").arg(client.address);
    return batchSucceeded(queryHyprland(cmd.toUtf8()));
}

QSize DesktopWindowController::contextualExpandedSize(qreal currentPlayerW, qreal currentPlayerH) const {
    const QSize pSz(qMax(kMinCompactW, qRound(currentPlayerW)), qMax(kMinCompactH, qRound(currentPlayerH)));
    return computeContextualShellSize(savedShellSize_, pSz, lastMonitorWorkArea_);
}

bool DesktopWindowController::collapseToPlayer(
    QWindow *window,
    qreal localTvX,
    qreal localTvY,
    qreal localTvW,
    qreal localTvH
) {
    if (compactShell_) {
        return true;
    }

    cancelPendingDispatch();
    const quint64 gen = opGen_;

    const int pw = qMax(kMinCompactW, qRound(localTvW));
    const int ph = qMax(kMinCompactH, qRound(localTvH));
    const int lx = qMax(0, qRound(localTvX));
    const int ly = qMax(0, qRound(localTvY));

    const HyprClientInfo client = querySelfClient();
    if (client.valid) {
        wasFloatingBeforeCollapse_ = client.floating;
        hadOmarchyClaimBeforeCollapse_ = hasTag(client.tags, QStringLiteral("omarchy-mode-floated"));
        savedShellSize_ = client.desktopRect.size();
        savedLocalTvOffset_ = QPoint(lx, ly);
        lastMonitorWorkArea_ = queryMonitorWorkArea(client.monitorId);

        const QRect clamped = clampCompactPlayerRect(
            QRect(client.desktopRect.x() + lx, client.desktopRect.y() + ly, pw, ph),
            lastMonitorWorkArea_
        );

        compactShell_ = true;
        emit compactShellChanged();

        if (window) {
            window->setMinimumSize(QSize(kMinCompactW, kMinCompactH));
            window->resize(clamped.size());
        }

        const QString addr = client.address;
        const bool needsFloatOn = !client.floating;
        QPointer<QWindow> safeWin(window);
        scheduleDispatch([this, gen, safeWin, addr, needsFloatOn, clamped] {
            if (gen != opGen_ || !compactShell_) {
                return;
            }
            QString batch = QStringLiteral("[[BATCH]]");
            batch += QStringLiteral("dispatch hl.dsp.window.tag({ tag = \"+pip\", window = \"address:%1\" });").arg(addr);
            if (needsFloatOn) {
                batch += QStringLiteral("dispatch hl.dsp.window.float({ action = \"on\", window = \"address:%1\" });").arg(addr);
            }
            batch += QStringLiteral(
                         "dispatch hl.dsp.window.resize({ x = %2, y = %3, relative = false, window = \"address:%1\" });"
                         "dispatch hl.dsp.window.move({ x = %4, y = %5, relative = false, window = \"address:%1\" })"
                     )
                         .arg(addr)
                         .arg(clamped.width())
                         .arg(clamped.height())
                         .arg(clamped.x())
                         .arg(clamped.y());
            const QByteArray reply = queryHyprland(batch.toUtf8());
            if (!batchSucceeded(reply)) {
                QString legacy = QStringLiteral("[[BATCH]]");
                if (needsFloatOn) {
                    legacy += QStringLiteral("dispatch setfloating address:%1;").arg(addr);
                }
                legacy += QStringLiteral(
                              "dispatch resizewindowpixel exact %2 %3,address:%1;"
                              "dispatch movewindowpixel exact %4 %5,address:%1"
                          )
                              .arg(addr)
                              .arg(clamped.width())
                              .arg(clamped.height())
                              .arg(clamped.x())
                              .arg(clamped.y());
                if (!batchSucceeded(queryHyprland(legacy.toUtf8()))) {
                    compactShell_ = false;
                    emit compactShellChanged();
                    if (safeWin) {
                        safeWin->setMinimumSize(QSize(kMinExpandedW, kMinExpandedH));
                    }
                }
            }
        });
        return true;
    }

    if (window) {
        wasFloatingBeforeCollapse_ = true;
        savedShellSize_ = window->size();
        savedLocalTvOffset_ = QPoint(lx, ly);
        if (QScreen *scr = window->screen()) {
            lastMonitorWorkArea_ = scr->availableGeometry();
        }
        compactShell_ = true;
        emit compactShellChanged();
        window->setMinimumSize(QSize(kMinCompactW, kMinCompactH));
        const QRect clamped = clampCompactPlayerRect(
            QRect(window->x() + lx, window->y() + ly, pw, ph),
            lastMonitorWorkArea_
        );
        window->setGeometry(clamped);
        return true;
    }

    compactShell_ = true;
    emit compactShellChanged();
    return true;
}

bool DesktopWindowController::expandFromPlayer(
    QWindow *window,
    qreal expectedLocalTvX,
    qreal expectedLocalTvY
) {
    if (!compactShell_) {
        return true;
    }

    cancelPendingDispatch();
    const quint64 gen = opGen_;

    const QPoint localOffset(qRound(expectedLocalTvX), qRound(expectedLocalTvY));
    const HyprClientInfo client = querySelfClient();
    if (client.valid) {
        const QRect mon = queryMonitorWorkArea(client.monitorId);
        lastMonitorWorkArea_ = mon;
        const bool onFloatingWs = hasTag(client.tags, QStringLiteral("omarchy-floating-workspace"));
        const ExpandPlan plan = planExpandTransition(wasFloatingBeforeCollapse_, client.floating, onFloatingWs);
        const QSize expSize = computeContextualShellSize(savedShellSize_, client.desktopRect.size(), mon);
        const QRect targetRect = computeExpandedWindowRect(client.desktopRect, expSize, localOffset, mon);

        compactShell_ = false;
        emit compactShellChanged();

        if (window) {
            window->setMinimumSize(QSize(kMinExpandedW, kMinExpandedH));
            if (plan.applyFloatingRect) {
                window->resize(targetRect.size());
            }
        }

        const QString addr = client.address;
        const bool restoreOmarchyClaim = plan.claimOmarchyModeFloat
            || (hadOmarchyClaimBeforeCollapse_ && onFloatingWs);
        scheduleDispatch([this, gen, addr, plan, restoreOmarchyClaim, targetRect] {
            if (gen != opGen_ || compactShell_) {
                return;
            }
            QString batch = QStringLiteral("[[BATCH]]");
            batch += QStringLiteral("dispatch hl.dsp.window.tag({ tag = \"-pip\", window = \"address:%1\" })").arg(addr);
            if (restoreOmarchyClaim) {
                batch += QStringLiteral(";dispatch hl.dsp.window.tag({ tag = \"+omarchy-mode-floated\", window = \"address:%1\" })").arg(addr);
            }
            if (plan.shouldTile) {
                batch += QStringLiteral(";dispatch hl.dsp.window.float({ action = \"off\", window = \"address:%1\" })").arg(addr);
            } else if (plan.shouldFloat) {
                batch += QStringLiteral(";dispatch hl.dsp.window.float({ action = \"on\", window = \"address:%1\" })").arg(addr);
            }
            if (plan.applyFloatingRect) {
                batch += QStringLiteral(
                             ";dispatch hl.dsp.window.resize({ x = %2, y = %3, relative = false, window = \"address:%1\" })"
                             ";dispatch hl.dsp.window.move({ x = %4, y = %5, relative = false, window = \"address:%1\" })"
                         )
                             .arg(addr)
                             .arg(targetRect.width())
                             .arg(targetRect.height())
                             .arg(targetRect.x())
                             .arg(targetRect.y());
            }
            const QByteArray reply = queryHyprland(batch.toUtf8());
            if (!batchSucceeded(reply)) {
                QString legacy = QStringLiteral("[[BATCH]]");
                if (plan.shouldTile) {
                    legacy += QStringLiteral("dispatch settiled address:%1").arg(addr);
                } else {
                    if (plan.shouldFloat) {
                        legacy += QStringLiteral("dispatch setfloating address:%1;").arg(addr);
                    }
                    if (plan.applyFloatingRect) {
                        legacy += QStringLiteral(
                                      "dispatch resizewindowpixel exact %2 %3,address:%1;"
                                      "dispatch movewindowpixel exact %4 %5,address:%1"
                                  )
                                      .arg(addr)
                                      .arg(targetRect.width())
                                      .arg(targetRect.height())
                                      .arg(targetRect.x())
                                      .arg(targetRect.y());
                    }
                }
                if (legacy != QLatin1String("[[BATCH]]")) {
                    queryHyprland(legacy.toUtf8());
                }
            }
        });
        return true;
    }

    if (window) {
        const QRect mon = window->screen() ? window->screen()->availableGeometry() : lastMonitorWorkArea_;
        const QSize expSize = computeContextualShellSize(savedShellSize_, window->size(), mon);
        const QRect targetRect = computeExpandedWindowRect(window->geometry(), expSize, localOffset, mon);
        compactShell_ = false;
        emit compactShellChanged();
        window->setMinimumSize(QSize(kMinExpandedW, kMinExpandedH));
        window->setGeometry(targetRect);
        return true;
    }

    compactShell_ = false;
    emit compactShellChanged();
    return true;
}

} // namespace OmarchyKit::PlatformGui
