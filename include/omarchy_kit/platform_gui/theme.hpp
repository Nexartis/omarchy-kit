// SPDX-License-Identifier: MIT
#pragma once

#include <QColor>
#include <QFileSystemWatcher>
#include <QHash>
#include <QLocalSocket>
#include <QObject>
#include <QProcess>
#include <QTimer>
#include <QVariantMap>

namespace OmarchyKit::PlatformGui {

// Follows the Omarchy theme live: colors.toml palette (strict O_NOFOLLOW | O_NONBLOCK
// + fstat st_uid == getuid() + S_ISREG + 256 KiB cap), light/dark mode, Hyprland
// window rounding, and a derived tonal surface ladder.
class Theme : public QObject {
    Q_OBJECT
    Q_PROPERTY(QColor accent READ accent NOTIFY changed)
    Q_PROPERTY(QColor accentForeground READ accentForeground NOTIFY changed)
    Q_PROPERTY(QColor accentSoft READ accentSoft NOTIFY changed)
    Q_PROPERTY(QColor accentGlow READ accentGlow NOTIFY changed)
    Q_PROPERTY(QColor background READ background NOTIFY changed)
    Q_PROPERTY(QColor foreground READ foreground NOTIFY changed)
    Q_PROPERTY(QColor secondaryText READ secondaryText NOTIFY changed)
    Q_PROPERTY(QColor mutedText READ mutedText NOTIFY changed)
    Q_PROPERTY(QColor canvas READ canvas NOTIFY changed)
    Q_PROPERTY(QColor surface1 READ surface1 NOTIFY changed)
    Q_PROPERTY(QColor surface2 READ surface2 NOTIFY changed)
    Q_PROPERTY(QColor surfaceRaised READ surfaceRaised NOTIFY changed)
    Q_PROPERTY(QColor glassFill READ glassFill NOTIFY changed)
    Q_PROPERTY(QColor glassFillStrong READ glassFillStrong NOTIFY changed)
    Q_PROPERTY(QColor glassBorder READ glassBorder NOTIFY changed)
    Q_PROPERTY(QColor hairline READ hairline NOTIFY changed)
    Q_PROPERTY(QColor hairlineStrong READ hairlineStrong NOTIFY changed)
    Q_PROPERTY(QColor chassis READ chassis NOTIFY changed)
    Q_PROPERTY(QColor railBg READ railBg NOTIFY changed)
    Q_PROPERTY(QColor panelBg READ panelBg NOTIFY changed)
    Q_PROPERTY(QColor surfaceHover READ surfaceHover NOTIFY changed)
    Q_PROPERTY(QColor surfacePressed READ surfacePressed NOTIFY changed)
    Q_PROPERTY(QColor borderPanel READ borderPanel NOTIFY changed)
    Q_PROPERTY(QColor borderIdle READ borderIdle NOTIFY changed)
    Q_PROPERTY(QColor inkTitle READ inkTitle NOTIFY changed)
    Q_PROPERTY(QColor inkMeta READ inkMeta NOTIFY changed)
    Q_PROPERTY(QColor inkDomain READ inkDomain NOTIFY changed)
    Q_PROPERTY(QColor accentBright READ accentBright NOTIFY changed)
    Q_PROPERTY(QColor accentDeep READ accentDeep NOTIFY changed)
    Q_PROPERTY(QColor liveColor READ liveColor NOTIFY changed)
    Q_PROPERTY(QColor successColor READ successColor NOTIFY changed)
    Q_PROPERTY(QColor warningColor READ warningColor NOTIFY changed)
    Q_PROPERTY(QVariantMap colors READ colors NOTIFY changed)
    Q_PROPERTY(bool light READ light NOTIFY changed)
    Q_PROPERTY(int radius READ radius NOTIFY changed)
    Q_PROPERTY(int cardRadius READ cardRadius NOTIFY changed)
    Q_PROPERTY(int controlRadius READ controlRadius NOTIFY changed)
    Q_PROPERTY(bool brandPaletteEnabled READ brandPaletteEnabled NOTIFY changed)

public:
    static constexpr qint64 kMaxColorsTomlBytes = 256 * 1024;

    explicit Theme(
        const QString &currentDirectory = {},
        QObject *parent = nullptr,
        const QString &hyprctl = {},
        const QString &hyprlandEvents = {}
    );
    ~Theme() override;

    QColor accent() const { return color(QStringLiteral("accent")); }
    QColor accentForeground() const;
    QColor accentSoft() const;
    QColor accentGlow() const;
    QColor background() const { return color(QStringLiteral("background")); }
    QColor foreground() const { return color(QStringLiteral("foreground")); }
    QColor secondaryText() const;
    QColor mutedText() const;
    QColor canvas() const;
    QColor surface1() const;
    QColor surface2() const;
    QColor surfaceRaised() const;
    QColor glassFill() const;
    QColor glassFillStrong() const;
    QColor glassBorder() const;
    QColor hairline() const;
    QColor hairlineStrong() const;
    QColor chassis() const;
    QColor railBg() const;
    QColor panelBg() const;
    QColor surfaceHover() const;
    QColor surfacePressed() const;
    QColor borderPanel() const;
    QColor borderIdle() const;
    QColor inkTitle() const;
    QColor inkMeta() const;
    QColor inkDomain() const;
    QColor accentBright() const;
    QColor accentDeep() const;
    QColor liveColor() const { return color(QStringLiteral("red")); }
    QColor successColor() const { return color(QStringLiteral("green")); }
    QColor warningColor() const { return color(QStringLiteral("yellow")); }
    QVariantMap colors() const;
    bool light() const;
    int radius() const { return radius_; }
    int cardRadius() const { return radius_ > 0 ? qMin(radius_, 14) : 0; }
    int controlRadius() const { return radius_ > 0 ? qMin(radius_, 8) : 0; }
    bool brandPaletteEnabled() const { return brandPaletteEnabled_; }

    struct Palette {
        QHash<QString, QColor> colors;
        bool light = false;
    };
    void setBrandPalette(const Palette &palette, bool enabled);
    void setBrandPaletteEnabled(bool enabled);
    static Palette readThemeColors(const QString &path);

signals:
    void changed();

private:
    QColor color(const QString &key) const;
    void reload();
    void refreshRounding();

    QString directory_;
    QHash<QString, QColor> colors_;
    bool light_ = false;
    Palette brandPalette_;
    bool brandPaletteEnabled_ = false;
    QFileSystemWatcher watcher_;
    QTimer debounce_;
    QString hyprctl_;
    int radius_ = 0;
    bool roundingAgain_ = false;
    QProcess roundingProcess_;
    QTimer roundingTimeout_;
    QLocalSocket events_;
    QTimer reconnect_;
};

} // namespace OmarchyKit::PlatformGui
