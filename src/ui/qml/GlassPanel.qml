// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Effects

Item {
    id: root

    property Item backdropSource: null
    property real blurAmount: 0.62
    property real backdropSaturation: 0.24
    property int backdropBlurMax: 44
    property color fillColor: Tokens.glassFill
    property color borderColor: Tokens.glassBorder
    property int cornerRadius: Tokens.cardRadius > 0 ? Tokens.cardRadius : 12
    property bool elevated: true
    property bool liquidRim: true
    property real rimOpacity: Tokens.light ? 0.40 : 0.16

    default property alias content: innerContainer.data

    Rectangle {
        id: shadowSource
        anchors.fill: parent
        radius: root.cornerRadius
        color: "#000000"
        visible: false
        layer.enabled: root.backdropSource !== null && root.cornerRadius > 0
        layer.smooth: true
    }

    MultiEffect {
        anchors.fill: shadowSource
        source: shadowSource
        visible: root.elevated
        shadowEnabled: true
        shadowColor: Tokens.light ? "#16000000" : "#78000000"
        shadowBlur: 0.95
        shadowVerticalOffset: Tokens.light ? 6 : 10
        shadowHorizontalOffset: 0
        opacity: Tokens.light ? 0.55 : 0.80
    }

    Rectangle {
        id: panelClip
        anchors.fill: parent
        radius: root.cornerRadius
        color: root.fillColor
        border.width: 1
        border.color: root.borderColor
        clip: true

        ShaderEffectSource {
            id: capturedBackdrop
            visible: false
            sourceItem: root.backdropSource
            live: root.visible && root.backdropSource !== null && root.opacity > 0.02
            recursive: false
            textureSize: Qt.size(Math.max(1, Math.round(root.width * 0.5)), Math.max(1, Math.round(root.height * 0.5)))
            sourceRect: {
                if (!root.backdropSource) {
                    return Qt.rect(0, 0, 1, 1)
                }
                var _rx = root.x + root.y + root.backdropSource.x + root.backdropSource.y
                    + (root.parent ? (root.parent.x + root.parent.y) : 0)
                void _rx
                var pt = root.mapToItem(root.backdropSource, 0, 0)
                return Qt.rect(pt.x, pt.y, Math.max(1, root.width), Math.max(1, root.height))
            }
        }

        MultiEffect {
            anchors.fill: parent
            source: capturedBackdrop
            visible: root.backdropSource !== null
            blurEnabled: true
            blur: root.blurAmount
            blurMax: root.backdropBlurMax
            saturation: root.backdropSaturation
            maskEnabled: root.cornerRadius > 0
            maskSource: shadowSource
        }

        Rectangle {
            anchors.fill: parent
            radius: root.cornerRadius
            color: root.fillColor
            border.width: 1
            border.color: root.borderColor
            visible: root.backdropSource !== null
        }

        Rectangle {
            visible: root.liquidRim
            anchors.fill: parent
            radius: root.cornerRadius
            gradient: Gradient {
                GradientStop { position: 0.0; color: Qt.rgba(1, 1, 1, root.rimOpacity * 0.42) }
                GradientStop { position: 0.16; color: Qt.rgba(1, 1, 1, 0.0) }
                GradientStop { position: 0.88; color: Qt.rgba(0, 0, 0, 0.0) }
                GradientStop { position: 1.0; color: Qt.rgba(1, 1, 1, root.rimOpacity * 0.18) }
            }
        }

        Rectangle {
            visible: root.liquidRim
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.leftMargin: root.cornerRadius > 0 ? Math.min(parent.width * 0.35, root.cornerRadius * 0.6) : 0
            anchors.rightMargin: root.cornerRadius > 0 ? Math.min(parent.width * 0.35, root.cornerRadius * 0.6) : 0
            height: 1
            color: Qt.rgba(1, 1, 1, root.rimOpacity)
        }

        Item {
            id: innerContainer
            anchors.fill: parent
        }
    }
}
