// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Effects

Basic.AbstractButton {
    id: control

    property url iconSource: ""
    property string iconGlyph: ""
    property int iconSize: 16
    property int buttonSize: 34
    property string tooltip: ""
    property bool active: false
    property bool prominent: false
    property bool circular: false

    implicitWidth: buttonSize
    implicitHeight: buttonSize
    hoverEnabled: true
    opacity: control.enabled ? 1.0 : 0.38
    Accessible.role: Accessible.Button
    Accessible.name: control.tooltip.length > 0 ? control.tooltip : control.iconGlyph

    scale: control.down ? 0.92 : (control.hovered ? 1.05 : 1.0)
    Behavior on scale {
        NumberAnimation { duration: Tokens.durationMicro; easing.type: Easing.OutCubic }
    }

    HoverHandler {
        cursorShape: control.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
    }

    readonly property color resolvedIconColor: {
        if (control.prominent)
            return Tokens.accentForeground
        if (control.active || control.hovered)
            return control.active ? Tokens.accent : Tokens.foreground
        return Tokens.secondaryText
    }

    background: Rectangle {
        radius: control.circular ? control.width / 2 : (Tokens.controlRadius > 0 ? Tokens.controlRadius : 8)
        color: {
            if (control.prominent)
                return control.down ? Qt.darker(Tokens.accent, 1.12)
                                    : (control.hovered ? Qt.lighter(Tokens.accent, 1.08) : Tokens.accent)
            if (control.active)
                return Tokens.accentSoft
            if (control.down)
                return Tokens.surfaceRaised
            if (control.hovered)
                return Tokens.surface2
            return "transparent"
        }
        border.width: (control.activeFocus || control.active) && !control.prominent ? 1 : 0
        border.color: control.activeFocus ? Tokens.accent : Tokens.accentGlow

        Behavior on color {
            ColorAnimation { duration: Tokens.durationMicro }
        }
    }

    contentItem: Item {
        Item {
            visible: control.iconSource.toString().length > 0
            anchors.centerIn: parent
            width: control.iconSize
            height: control.iconSize

            Image {
                id: glyphImg
                anchors.fill: parent
                source: control.iconSource
                sourceSize.width: control.iconSize * 2
                sourceSize.height: control.iconSize * 2
                fillMode: Image.PreserveAspectFit
                smooth: true
                visible: false
            }

            MultiEffect {
                anchors.fill: glyphImg
                source: glyphImg
                colorization: 1.0
                colorizationColor: control.resolvedIconColor
            }
        }

        Text {
            visible: control.iconSource.toString().length === 0 && control.iconGlyph.length > 0
            anchors.centerIn: parent
            textFormat: Text.PlainText
            text: control.iconGlyph
            font.family: Tokens.nerdMonoFamily
            font.pixelSize: control.iconSize
            color: control.resolvedIconColor
        }
    }

    Basic.ToolTip {
        visible: control.hovered && control.tooltip.length > 0
        delay: 350
        text: control.tooltip
        padding: 8
        contentItem: Text {
            textFormat: Text.PlainText
            text: control.tooltip
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontBodySmall
            color: Tokens.foreground
        }
        background: Rectangle {
            color: Tokens.glassFillStrong
            radius: Tokens.controlRadius > 0 ? Tokens.controlRadius : 6
            border.width: 1
            border.color: Tokens.glassBorder
        }
    }
}
