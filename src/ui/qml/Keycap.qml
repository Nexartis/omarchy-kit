// SPDX-License-Identifier: MIT
import QtQuick

Rectangle {
    id: root

    property string text: ""
    property bool onAccent: false

    visible: root.text !== ""
    implicitWidth: Math.max(20, capLabel.implicitWidth + 10)
    implicitHeight: 19
    radius: Tokens.radius > 0 ? Math.min(4, Tokens.radius) : 3
    color: root.onAccent
        ? Qt.rgba(Tokens.accentForeground.r, Tokens.accentForeground.g, Tokens.accentForeground.b, 0.14)
        : Qt.rgba(Tokens.foreground.r, Tokens.foreground.g, Tokens.foreground.b, Tokens.light ? 0.06 : 0.08)
    border.width: 1
    border.color: root.onAccent
        ? Qt.rgba(Tokens.accentForeground.r, Tokens.accentForeground.g, Tokens.accentForeground.b, 0.24)
        : Qt.rgba(Tokens.foreground.r, Tokens.foreground.g, Tokens.foreground.b, Tokens.light ? 0.14 : 0.16)

    Text {
        id: capLabel
        anchors.centerIn: parent
        text: root.text
        textFormat: Text.PlainText
        font.family: Tokens.nerdMonoFamily
        font.pixelSize: 10
        font.weight: Font.Medium
        color: root.onAccent
            ? Tokens.accentForeground
            : Qt.rgba(Tokens.foreground.r, Tokens.foreground.g, Tokens.foreground.b, 0.78)
    }
}
