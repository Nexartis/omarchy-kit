// SPDX-License-Identifier: MIT
// Theme watching follows Omacut (MIT, David Heinemeier Hansson).
#include "omarchy_kit/platform_gui/theme.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/hyprland_ipc.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStandardPaths>

#include <cerrno>
#include <cmath>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::PlatformGui {

namespace {

const QHash<QString, QColor> &fallbackColors() {
    static const QHash<QString, QColor> colors{
        {QStringLiteral("accent"), QColor(QStringLiteral("#FFD60A"))},
        {QStringLiteral("background"), QColor(QStringLiteral("#0e0e10"))},
        {QStringLiteral("foreground"), QColor(QStringLiteral("#e6e6e9"))},
        {QStringLiteral("selection"), QColor(QStringLiteral("#3a3a40"))},
        {QStringLiteral("muted"), QColor(QStringLiteral("#5c5c66"))},
        {QStringLiteral("red"), QColor(QStringLiteral("#f7768e"))},
        {QStringLiteral("green"), QColor(QStringLiteral("#9ece6a"))},
        {QStringLiteral("yellow"), QColor(QStringLiteral("#e0af68"))},
        {QStringLiteral("orange"), QColor(QStringLiteral("#ff9e64"))},
        {QStringLiteral("blue"), QColor(QStringLiteral("#7aa2f7"))},
        {QStringLiteral("magenta"), QColor(QStringLiteral("#bb9af7"))},
        {QStringLiteral("cyan"), QColor(QStringLiteral("#7dcfff"))},
    };
    return colors;
}

const QList<QStringList> &aliases() {
    static const QList<QStringList> list{
        {QStringLiteral("background"), QStringLiteral("bg"), QStringLiteral("color0")},
        {QStringLiteral("foreground"), QStringLiteral("fg"), QStringLiteral("color7")},
        {QStringLiteral("red"), QStringLiteral("color1")},
        {QStringLiteral("green"), QStringLiteral("color2")},
        {QStringLiteral("yellow"), QStringLiteral("color3")},
        {QStringLiteral("blue"), QStringLiteral("color4")},
        {QStringLiteral("magenta"), QStringLiteral("color5"), QStringLiteral("purple")},
        {QStringLiteral("cyan"), QStringLiteral("color6")},
        {QStringLiteral("muted"), QStringLiteral("color8"), QStringLiteral("dark_foreground")},
        {QStringLiteral("selection"), QStringLiteral("selection_background"), QStringLiteral("color8"), QStringLiteral("background")},
        {QStringLiteral("orange"), QStringLiteral("yellow")},
    };
    return list;
}

double luminance(const QColor &c) {
    auto linear = [](double v) { return v <= .04045 ? v / 12.92 : std::pow((v + .055) / 1.055, 2.4); };
    return .2126 * linear(c.redF()) + .7152 * linear(c.greenF()) + .0722 * linear(c.blueF());
}

QColor mix(const QColor &base, const QColor &tint, qreal weight) {
    const qreal w = qBound(0.0, weight, 1.0);
    return QColor::fromRgbF(
        base.redF() * (1.0 - w) + tint.redF() * w,
        base.greenF() * (1.0 - w) + tint.greenF() * w,
        base.blueF() * (1.0 - w) + tint.blueF() * w,
        1.0
    );
}

QColor withAlpha(QColor c, qreal alpha) {
    c.setAlphaF(qBound(0.0, alpha, 1.0));
    return c;
}

std::optional<QByteArray> readColorsTomlStrict(const QString &path, qint64 maxBytes) {
    const QString cleaned = QDir::cleanPath(path.trimmed());
    if (cleaned.isEmpty()) {
        return std::nullopt;
    }
    const QByteArray rawPath = QFile::encodeName(cleaned);
    const int fd = ::open(rawPath.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }

    if (!Core::FsUtil::verifyOwnedRegularFileFd(fd, ::getuid(), /*requireOwnerOnlyMode=*/false, maxBytes)) {
        ::close(fd);
        return std::nullopt;
    }

    QByteArray out;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (static_cast<qint64>(out.size() + n) > maxBytes) {
                ::close(fd);
                return std::nullopt;
            }
            out.append(buf, static_cast<qsizetype>(n));
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        }
        ::close(fd);
        return std::nullopt;
    }
    ::close(fd);
    return out;
}

} // namespace

Theme::Theme(
    const QString &directory,
    QObject *parent,
    const QString &hyprctl,
    const QString &hyprlandEvents
)
    : QObject(parent),
      directory_(directory.isEmpty() ? QDir::homePath() + QStringLiteral("/.local/state/omarchy/current") : directory) {
    debounce_.setSingleShot(true);
    debounce_.setInterval(80);
    connect(&watcher_, &QFileSystemWatcher::directoryChanged, this, [this] { debounce_.start(); });
    connect(&watcher_, &QFileSystemWatcher::fileChanged, this, [this] { debounce_.start(); });
    connect(&debounce_, &QTimer::timeout, this, &Theme::reload);

    const QString hyprSig = qEnvironmentVariable("HYPRLAND_INSTANCE_SIGNATURE");
    const bool validHyprSig = Core::HyprlandIpc::isValidInstanceSignature(hyprSig);
    const bool hyprland = directory.isEmpty() && validHyprSig;
    hyprctl_ = !hyprctl.isEmpty() ? hyprctl : (hyprland ? QStandardPaths::findExecutable(QStringLiteral("hyprctl")) : QString());

    roundingTimeout_.setSingleShot(true);
    roundingTimeout_.setInterval(500);
    connect(&roundingTimeout_, &QTimer::timeout, &roundingProcess_, &QProcess::kill);
    connect(&roundingProcess_, &QProcess::errorOccurred, this, [this] { roundingTimeout_.stop(); });
    connect(&roundingProcess_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
        roundingTimeout_.stop();
        const auto value = QJsonDocument::fromJson(roundingProcess_.readAllStandardOutput()).object().value(QStringLiteral("int"));
        if (code == 0 && status == QProcess::NormalExit && value.isDouble() && value.toInt(-1) >= 0
            && value.toInt() != radius_) {
            radius_ = value.toInt();
            emit changed();
        }
        if (roundingAgain_) {
            roundingAgain_ = false;
            refreshRounding();
        }
    });

    const QString runtimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR");
    const QString events = !hyprlandEvents.isEmpty()
        ? hyprlandEvents
        : (hyprland && !runtimeDir.isEmpty() && QDir::isAbsolutePath(runtimeDir))
            ? (QDir::cleanPath(runtimeDir) + QStringLiteral("/hypr/") + hyprSig + QStringLiteral("/.socket2.sock"))
            : QString();

    connect(&events_, &QLocalSocket::readyRead, this, [this] {
        while (events_.canReadLine()) {
            if (events_.readLine().startsWith("configreloaded>>")) {
                refreshRounding();
            }
        }
    });
    connect(&events_, &QLocalSocket::connected, this, [this] {
        reconnect_.setInterval(1000);
        refreshRounding();
    });
    reconnect_.setSingleShot(true);
    reconnect_.setInterval(1000);
    connect(&events_, &QLocalSocket::disconnected, &reconnect_, qOverload<>(&QTimer::start));
    connect(&events_, &QLocalSocket::errorOccurred, &reconnect_, qOverload<>(&QTimer::start));
    connect(&reconnect_, &QTimer::timeout, this, [this, events] {
        reconnect_.setInterval(std::min(reconnect_.interval() * 2, 60000));
        events_.abort();
        events_.connectToServer(events, QIODevice::ReadOnly);
    });
    if (!events.isEmpty()) {
        events_.connectToServer(events, QIODevice::ReadOnly);
    }
    refreshRounding();
    reload();
}

Theme::~Theme() {
    events_.disconnect();
    roundingProcess_.disconnect();
    if (roundingProcess_.state() != QProcess::NotRunning) {
        roundingProcess_.kill();
        roundingProcess_.waitForFinished(1000);
    }
}

void Theme::refreshRounding() {
    if (hyprctl_.isEmpty()) {
        return;
    }
    if (roundingProcess_.state() != QProcess::NotRunning) {
        roundingAgain_ = true;
        return;
    }
    roundingProcess_.start(hyprctl_, {QStringLiteral("-j"), QStringLiteral("getoption"), QStringLiteral("decoration:rounding")});
    roundingTimeout_.start();
}

Theme::Palette Theme::readThemeColors(const QString &path) {
    Palette palette;
    const std::optional<QByteArray> raw = readColorsTomlStrict(path, kMaxColorsTomlBytes);
    if (!raw.has_value()) {
        return palette;
    }

    static const QRegularExpression entry(
        R"re(^\s*([a-z0-9_]+)\s*=\s*(["']?)(#[0-9a-fA-F]{6}|light|dark)\2\s*(#.*)?$)re"
    );
    QHash<QString, QString> modes;
    for (const QByteArray &lineBytes : raw->split('\n')) {
        const auto match = entry.match(QString::fromUtf8(lineBytes).trimmed());
        if (!match.hasMatch()) {
            continue;
        }
        const QString key = match.captured(1);
        const QString value = match.captured(3);
        if (value.startsWith(QLatin1Char('#'))) {
            palette.colors.insert(key, QColor(value));
        } else {
            modes.insert(key, value);
        }
    }
    for (const QStringList &names : aliases()) {
        for (const QString &name : names.mid(1)) {
            if (!palette.colors.contains(names.first()) && palette.colors.contains(name)) {
                palette.colors.insert(names.first(), palette.colors.value(name));
            }
        }
    }

    QString mode = modes.value(QStringLiteral("mode"), modes.value(QStringLiteral("theme_type")));
    const QString lightModePath = QFileInfo(path).absolutePath() + QStringLiteral("/light.mode");
    if (mode.isEmpty() && QFileInfo::exists(lightModePath) && !QFileInfo(lightModePath).isSymLink()) {
        mode = QStringLiteral("light");
    }
    if (mode.isEmpty() && palette.colors.contains(QStringLiteral("background"))) {
        const QColor bg = palette.colors.value(QStringLiteral("background"));
        mode = (bg.red() + bg.green() + bg.blue() > 382) ? QStringLiteral("light") : QStringLiteral("dark");
    }
    palette.light = (mode == QLatin1String("light"));
    return palette;
}

bool Theme::light() const {
    return (brandPaletteEnabled_ && !brandPalette_.colors.isEmpty()) ? brandPalette_.light : light_;
}

void Theme::setBrandPalette(const Palette &palette, bool enabled) {
    brandPalette_ = palette;
    brandPaletteEnabled_ = enabled;
    emit changed();
}

void Theme::setBrandPaletteEnabled(bool enabled) {
    if (brandPaletteEnabled_ == enabled) {
        return;
    }
    brandPaletteEnabled_ = enabled;
    emit changed();
}

QColor Theme::color(const QString &key) const {
    if (brandPaletteEnabled_ && !brandPalette_.colors.isEmpty()) {
        if (const auto it = brandPalette_.colors.constFind(key); it != brandPalette_.colors.constEnd()) {
            return *it;
        }
    }
    if (const auto it = colors_.constFind(key); it != colors_.constEnd()) {
        return *it;
    }
    return fallbackColors().value(key, fallbackColors().value(QStringLiteral("foreground")));
}

QVariantMap Theme::colors() const {
    QVariantMap out;
    for (auto it = fallbackColors().begin(); it != fallbackColors().end(); ++it) {
        out.insert(it.key(), it.value());
    }
    const auto &active = (brandPaletteEnabled_ && !brandPalette_.colors.isEmpty()) ? brandPalette_.colors : colors_;
    for (auto it = active.begin(); it != active.end(); ++it) {
        out.insert(it.key(), it.value());
    }
    return out;
}

QColor Theme::accentForeground() const {
    return luminance(accent()) > .179 ? QColor(QStringLiteral("black")) : QColor(QStringLiteral("white"));
}

QColor Theme::accentSoft() const {
    return withAlpha(accent(), light() ? 0.14 : 0.18);
}

QColor Theme::accentGlow() const {
    return withAlpha(accent(), light() ? 0.24 : 0.34);
}

QColor Theme::secondaryText() const {
    return withAlpha(foreground(), light() ? 0.72 : 0.74);
}

QColor Theme::mutedText() const {
    return withAlpha(foreground(), light() ? 0.65 : 0.64);
}

QColor Theme::canvas() const {
    return light() ? mix(background(), QColor(QStringLiteral("#000000")), 0.04)
                   : mix(background(), QColor(QStringLiteral("#000000")), 0.42);
}

QColor Theme::surface1() const {
    return light() ? mix(background(), QColor(QStringLiteral("#ffffff")), 0.45)
                   : mix(background(), foreground(), 0.045);
}

QColor Theme::surface2() const {
    return light() ? mix(background(), QColor(QStringLiteral("#000000")), 0.04)
                   : mix(background(), foreground(), 0.085);
}

QColor Theme::surfaceRaised() const {
    return light() ? mix(background(), QColor(QStringLiteral("#000000")), 0.08)
                   : mix(background(), foreground(), 0.13);
}

QColor Theme::glassFill() const {
    const QColor base = light() ? mix(background(), QColor(QStringLiteral("#ffffff")), 0.72) : surface1();
    return withAlpha(base, light() ? 0.86 : 0.78);
}

QColor Theme::glassFillStrong() const {
    const QColor base = light() ? mix(background(), QColor(QStringLiteral("#ffffff")), 0.80) : surface1();
    return withAlpha(base, light() ? 0.94 : 0.90);
}

QColor Theme::glassBorder() const {
    return withAlpha(foreground(), light() ? 0.10 : 0.14);
}

QColor Theme::hairline() const {
    return withAlpha(foreground(), light() ? 0.10 : 0.09);
}

QColor Theme::hairlineStrong() const {
    return withAlpha(foreground(), 0.22);
}

QColor Theme::chassis() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("chassis"))) {
        return brandPalette_.colors.value(QStringLiteral("chassis"));
    }
    return light() ? mix(background(), QColor(QStringLiteral("#000000")), 0.03) : background();
}

QColor Theme::railBg() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("railBg"))) {
        return brandPalette_.colors.value(QStringLiteral("railBg"));
    }
    return light() ? mix(background(), QColor(QStringLiteral("#000000")), 0.05)
                   : mix(chassis(), foreground(), 0.015);
}

QColor Theme::panelBg() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("panelBg"))) {
        return brandPalette_.colors.value(QStringLiteral("panelBg"));
    }
    return light() ? mix(background(), QColor(QStringLiteral("#ffffff")), 0.55)
                   : mix(chassis(), foreground(), 0.03);
}

QColor Theme::surfaceHover() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("surfaceHover"))) {
        return brandPalette_.colors.value(QStringLiteral("surfaceHover"));
    }
    return surface1();
}

QColor Theme::surfacePressed() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("surfacePressed"))) {
        return brandPalette_.colors.value(QStringLiteral("surfacePressed"));
    }
    return surface2();
}

QColor Theme::borderPanel() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("borderPanel"))) {
        return brandPalette_.colors.value(QStringLiteral("borderPanel"));
    }
    return hairline();
}

QColor Theme::borderIdle() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("borderIdle"))) {
        return brandPalette_.colors.value(QStringLiteral("borderIdle"));
    }
    return hairlineStrong();
}

QColor Theme::inkTitle() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("inkTitle"))) {
        return brandPalette_.colors.value(QStringLiteral("inkTitle"));
    }
    return mix(foreground(), background(), 0.05);
}

QColor Theme::inkMeta() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("inkMeta"))) {
        return brandPalette_.colors.value(QStringLiteral("inkMeta"));
    }
    return withAlpha(foreground(), light() ? 0.52 : 0.44);
}

QColor Theme::inkDomain() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("inkDomain"))) {
        return brandPalette_.colors.value(QStringLiteral("inkDomain"));
    }
    return withAlpha(foreground(), light() ? 0.46 : 0.38);
}

QColor Theme::accentBright() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("accentBright"))) {
        return brandPalette_.colors.value(QStringLiteral("accentBright"));
    }
    return color(QStringLiteral("cyan"));
}

QColor Theme::accentDeep() const {
    if (brandPaletteEnabled_ && brandPalette_.colors.contains(QStringLiteral("accentDeep"))) {
        return brandPalette_.colors.value(QStringLiteral("accentDeep"));
    }
    return mix(accent(), QColor(QStringLiteral("#000000")), 0.16);
}

void Theme::reload() {
    const auto paths = watcher_.files() + watcher_.directories();
    if (!paths.isEmpty()) {
        watcher_.removePaths(paths);
    }

    QString ancestor = directory_;
    while (!QFileInfo::exists(ancestor) && ancestor != QLatin1String("/")) {
        ancestor = QFileInfo(ancestor).absolutePath();
    }
    QStringList candidates{
        ancestor,
        QFileInfo(ancestor).absolutePath(),
        directory_,
        directory_ + QStringLiteral("/theme"),
        directory_ + QStringLiteral("/theme/colors.toml"),
    };
    candidates.removeDuplicates();
    for (const auto &path : candidates) {
        if (QFileInfo::exists(path)) {
            watcher_.addPath(path);
        }
    }

    const Palette palette = readThemeColors(directory_ + QStringLiteral("/theme/colors.toml"));
    const bool isLight = palette.colors.isEmpty() ? false : palette.light;
    if (palette.colors != colors_ || isLight != light_) {
        colors_ = palette.colors;
        light_ = isLight;
        emit changed();
    }
}

} // namespace OmarchyKit::PlatformGui
