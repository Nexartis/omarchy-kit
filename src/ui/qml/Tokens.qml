// SPDX-License-Identifier: MIT
pragma Singleton
import QtQuick

QtObject {
    id: tokens

    // Optional live OmarchyKit::PlatformGui::Theme instance assigned by host app.
    property var themeSource: null

    // Viewport- and zoom-aware UI scale.
    property real uiScale: 1.0

    function px(basePx) {
        return Math.max(1, Math.round(basePx * uiScale))
    }

    // Fluid spacing scale (px)
    readonly property int spaceXs: px(4)
    readonly property int spaceSm: px(8)
    readonly property int spaceMd: px(12)
    readonly property int spaceLg: px(16)
    readonly property int spaceXl: px(24)
    readonly property int space2xl: px(32)

    // Broadcast / desktop surface radii
    readonly property int radiusPanel: 8
    readonly property int radiusRow: 6
    readonly property int radiusBtn: 4
    readonly property int radiusBadge: 3

    // Fluid typography scale (px)
    readonly property int fontMicro: px(9)
    readonly property int fontMeta: px(10)
    readonly property int fontCaption: px(11)
    readonly property int fontBodySmall: px(12)
    readonly property int fontBody: px(13)
    readonly property int fontSubtitle: px(14)
    readonly property int fontTitle: px(16)
    readonly property int fontHeading: px(20)
    readonly property int fontHeadline: px(24)
    readonly property int fontDisplay: px(36)

    // Typography families
    readonly property string sansFamily: "Poppins"
    readonly property string monoFamily: "JetBrains Mono"
    readonly property string nerdMonoFamily: "JetBrainsMono Nerd Font"

    // Origin & status swatches
    readonly property color cubiColor: "#14b8a6"
    readonly property color aimvColor: "#a855f7"
    readonly property color showrunnerColor: "#3b82f6"
    readonly property color ocmeColor: "#d97706"
    readonly property color ocmeInk: "#f59e0b"
    readonly property color skyColor: "#38bdf8"
    readonly property color liveGreen: "#10b981"
    readonly property color mvsPurple: "#8b5cf6"
    readonly property color mvsCyan: "#06b6d4"

    // Motion durations (ms)
    readonly property int durationMicro: 110
    readonly property int durationFast: 160
    readonly property int durationNormal: 220
    readonly property int durationSlow: 340

    // Canonical CornerFlowController timings & geometry
    readonly property int tapResolveMs: 220
    readonly property int dwellPrimaryMs: 520
    readonly property int dwellSecondaryMs: 740
    readonly property int flowSettleMs: 460
    readonly property int edgeGap: 14
    readonly property int dragThresholdPx: 5

    // Security exception gate arming delay (ms)
    readonly property int exceptionArmingMs: 400

    // Live theme ladder properties (reactively backed by themeSource or Obsidian dark defaults)
    readonly property bool light: themeSource ? Boolean(themeSource.light) : false
    readonly property int radius: themeSource ? Number(themeSource.radius) : 0
    readonly property int cardRadius: themeSource ? Number(themeSource.cardRadius) : 12
    readonly property int controlRadius: themeSource ? Number(themeSource.controlRadius) : 8

    readonly property color accent: themeSource ? themeSource.accent : "#FFD60A"
    readonly property color accentForeground: themeSource ? themeSource.accentForeground : "#09090B"
    readonly property color accentSoft: themeSource ? themeSource.accentSoft : "#2ee0af68"
    readonly property color accentGlow: themeSource ? themeSource.accentGlow : "#55FFD60A"
    readonly property color background: themeSource ? themeSource.background : "#0e0e10"
    readonly property color foreground: themeSource ? themeSource.foreground : "#e6e6e9"
    readonly property color secondaryText: themeSource ? themeSource.secondaryText : "#bde6e6e9"
    readonly property color mutedText: themeSource ? themeSource.mutedText : "#a3e6e6e9"
    readonly property color canvas: themeSource ? themeSource.canvas : "#08080a"
    readonly property color surface1: themeSource ? themeSource.surface1 : "#18181b"
    readonly property color surface2: themeSource ? themeSource.surface2 : "#212126"
    readonly property color surfaceRaised: themeSource ? themeSource.surfaceRaised : "#2a2a31"
    readonly property color glassFill: themeSource ? themeSource.glassFill : "#c718181b"
    readonly property color glassFillStrong: themeSource ? themeSource.glassFillStrong : "#e618181b"
    readonly property color glassBorder: themeSource ? themeSource.glassBorder : "#24e6e6e9"
    readonly property color hairline: themeSource ? themeSource.hairline : "#17e6e6e9"
    readonly property color hairlineStrong: themeSource ? themeSource.hairlineStrong : "#38e6e6e9"
    readonly property color borderPanel: themeSource ? themeSource.borderPanel : "#17e6e6e9"
    readonly property color borderIdle: themeSource ? themeSource.borderIdle : "#38e6e6e9"
    readonly property color inkTitle: themeSource ? themeSource.inkTitle : "#e0e0e4"
    readonly property color inkMeta: themeSource ? themeSource.inkMeta : "#70e6e6e9"
    readonly property color inkDomain: themeSource ? themeSource.inkDomain : "#61e6e6e9"
    readonly property color accentBright: themeSource ? themeSource.accentBright : "#7dcfff"
    readonly property color accentDeep: themeSource ? themeSource.accentDeep : "#d6b408"
    readonly property color liveColor: themeSource ? themeSource.liveColor : "#f7768e"
    readonly property color successColor: themeSource ? themeSource.successColor : "#9ece6a"
    readonly property color warningColor: themeSource ? themeSource.warningColor : "#e0af68"
}
