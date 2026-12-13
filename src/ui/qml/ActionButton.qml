// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Effects
import QtQuick.Layouts

Basic.Button {
    id: control

    property string variant: "subtle" // "primary", "subtle", "ghost", "danger"
    property url iconSource: ""
    property string iconGlyph: ""
    property int iconSize: 15
    property string shortcutHint: ""

    implicitHeight: Math.max(Tokens.px(36), contentRow.implicitHeight + 12)
    leftPadding: Tokens.spaceLg
    rightPadding: Tokens.spaceLg
    topPadding: 0
    bottomPadding: 0
    hoverEnabled: true
    Accessible.role: Accessible.Button
    Accessible.name: control.text.length > 0 ? control.text : control.iconGlyph

    scale: control.down ? 0.97 : 1.0
    Behavior on scale {
        NumberAnimation { duration: Tokens.durationMicro; easing.type: Easing.OutCubic }
    }

    HoverHandler {
        cursorShape: control.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
    }

    readonly property color resolvedTextColor: {
        if (!control.enabled)
            return Tokens.mutedText
        if (control.variant === "primary")
            return Tokens.accentForeground
        if (control.variant === "danger")
            return Tokens.liveColor
        return Tokens.foreground
    }

    background: Rectangle {
        radius: Tokens.controlRadius > 0 ? Tokens.controlRadius : 8
        color: {
            if (!control.enabled)
                return Tokens.surface1
            if (control.variant === "primary")
                return control.down ? Qt.darker(Tokens.accent, 1.12)
                                    : (control.hovered ? Qt.lighter(Tokens.accent, 1.08) : Tokens.accent)
            if (control.variant === "danger")
                return control.hovered
                           ? Qt.rgba(Tokens.liveColor.r, Tokens.liveColor.g, Tokens.liveColor.b, 0.22)
                           : Qt.rgba(Tokens.liveColor.r, Tokens.liveColor.g, Tokens.liveColor.b, 0.12)
            if (control.variant === "ghost")
                return control.down ? Tokens.surfaceRaised : (control.hovered ? Tokens.surface2 : "transparent")
            return control.down ? Tokens.surfaceRaised : (control.hovered ? Tokens.surfaceRaised : Tokens.surface2)
        }
        border.width: control.variant === "primary" ? 0 : 1
        border.color: {
            if (control.activeFocus)
                return Tokens.accent
            if (control.variant === "danger")
                return Qt.rgba(Tokens.liveColor.r, Tokens.liveColor.g, Tokens.liveColor.b, 0.45)
            if (control.variant === "ghost")
                return control.hovered ? Tokens.hairline : "transparent"
            return control.hovered ? Tokens.hairlineStrong : Tokens.hairline
        }

        Behavior on color {
            ColorAnimation { duration: Tokens.durationMicro }
        }
        Behavior on border.color {
            ColorAnimation { duration: Tokens.durationMicro }
        }
    }

    contentItem: RowLayout {
        id: contentRow
        spacing: Tokens.spaceSm

        Item { Layout.fillWidth: true }

        Item {
            visible: control.iconSource.toString().length > 0
            implicitWidth: control.iconSize
            implicitHeight: control.iconSize

            Image {
                id: btnImg
                anchors.fill: parent
                source: control.iconSource
                sourceSize.width: control.iconSize * 2
                sourceSize.height: control.iconSize * 2
                fillMode: Image.PreserveAspectFit
                smooth: true
                visible: false
            }

            MultiEffect {
                anchors.fill: btnImg
                source: btnImg
                colorization: 1.0
                colorizationColor: control.resolvedTextColor
            }
        }

        Text {
            visible: control.iconSource.toString().length === 0 && control.iconGlyph.length > 0
            textFormat: Text.PlainText
            text: control.iconGlyph
            font.family: Tokens.nerdMonoFamily
            font.pixelSize: control.iconSize
            color: control.resolvedTextColor
        }

        Text {
            visible: control.text.length > 0
            Layout.maximumWidth: Math.max(24, control.availableWidth
                                              - ((control.iconSource.toString().length > 0 || control.iconGlyph.length > 0) ? (control.iconSize + Tokens.spaceSm) : 0)
                                              - (control.shortcutHint.length > 0 ? 64 : 0))
            textFormat: Text.PlainText
            text: control.text
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontBody
            font.weight: control.variant === "primary" ? Font.DemiBold : Font.Medium
            color: control.resolvedTextColor
            elide: Text.ElideRight
        }

        Keycap {
            visible: control.shortcutHint.length > 0
            text: control.shortcutHint
            onAccent: control.variant === "primary"
        }

        Item { Layout.fillWidth: true }
    }
}
