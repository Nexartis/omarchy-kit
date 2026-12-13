// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QObject>
#include <QPoint>
#include <QRect>
#include <QSize>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QWindow>

#include <functional>

namespace OmarchyKit::PlatformGui {

class DesktopWindowController : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool compactShell READ compactShell NOTIFY compactShellChanged)
    Q_PROPERTY(bool hyprlandAvailable READ hyprlandAvailable CONSTANT)

public:
    explicit DesktopWindowController(
        const QStringList &preferredWindowClasses = {},
        QObject *parent = nullptr
    );

    bool compactShell() const { return compactShell_; }
    bool hyprlandAvailable() const;

    Q_INVOKABLE bool collapseToPlayer(
        QWindow *window,
        qreal localTvX,
        qreal localTvY,
        qreal localTvW,
        qreal localTvH
    );
    Q_INVOKABLE bool expandFromPlayer(QWindow *window, qreal expectedLocalTvX, qreal expectedLocalTvY);
    Q_INVOKABLE void cancelPendingDispatch();
    Q_INVOKABLE void exitCompactForFullscreen(QWindow *window);
    Q_INVOKABLE bool focusWindow();
    Q_INVOKABLE QSize contextualExpandedSize(qreal currentPlayerW, qreal currentPlayerH) const;

    struct ExpandPlan {
        bool shouldFloat = false;
        bool shouldTile = false;
        bool claimOmarchyModeFloat = false;
        bool applyFloatingRect = false;
    };

    static QSize computeContextualShellSize(
        const QSize &savedShell,
        const QSize &playerSize,
        const QRect &monitorWorkArea
    );
    static QRect computeExpandedWindowRect(
        const QRect &playerDesktopRect,
        const QSize &expandedShellSize,
        const QPoint &localTvOffset,
        const QRect &monitorWorkArea
    );
    static QRect clampCompactPlayerRect(const QRect &desiredRect, const QRect &monitorWorkArea);
    static QRect computeMonitorWorkAreaFromJson(const QJsonObject &monitorObj);
    static ExpandPlan planExpandTransition(
        bool wasFloatingBeforeCollapse,
        bool currentlyFloating,
        bool onFloatingWorkspace
    );
    static bool isSafeHyprAddress(const QString &address);

signals:
    void compactShellChanged();

private:
    struct HyprClientInfo {
        bool valid = false;
        QString address;
        QRect desktopRect;
        bool floating = false;
        bool mapped = false;
        int monitorId = 0;
        QStringList tags;
    };

    QString hyprSocketPath() const;
    QByteArray queryHyprland(const QByteArray &command) const;
    HyprClientInfo querySelfClient() const;
    QRect queryMonitorWorkArea(int monitorId) const;
    void scheduleDispatch(std::function<void()> fn);

    QStringList preferredWindowClasses_;
    bool compactShell_ = false;
    bool wasFloatingBeforeCollapse_ = false;
    bool hadOmarchyClaimBeforeCollapse_ = false;
    QSize savedShellSize_{1180, 700};
    QPoint savedLocalTvOffset_{40, 260};
    QRect lastMonitorWorkArea_{0, 32, 1512, 950};
    QTimer dispatchTimer_;
    std::function<void()> pendingDispatch_;
    quint64 opGen_ = 0;
};

} // namespace OmarchyKit::PlatformGui
