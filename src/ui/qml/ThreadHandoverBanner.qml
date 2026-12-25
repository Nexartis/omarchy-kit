// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Layouts
import "Sanitize.js" as Sanitize

// 44px top-of-stage banner for incoming `playlist_handoff` messages.
// Host app connects `acceptRequested` to its 400ms Ctrl+Enter `ExceptionGateSheet` before loading.
Rectangle {
    id: root

    property string handoffId: ""
    property string messageId: ""
    property string sourceApp: ""
    property string sourceAgent: ""
    property string playlistTitle: ""
    property int itemCount: 0
    property real totalBytes: 0
    property string specialistIntent: ""
    property string handoverUri: ""
    property bool untrusted: true
    property string taint: "untrusted_remote"

    signal acceptRequested(string messageId, string handoffId)
    signal inspectRequested(string messageId, string handoffId)
    signal dismissRequested(string messageId, string handoffId)

    function formatBytes(bytes: real): string {
        if (!isFinite(bytes) || bytes <= 0) {
            return "0 B"
        }
        const gib = 1024 * 1024 * 1024
        const mib = 1024 * 1024
        const kib = 1024
        if (bytes >= gib) {
            return (bytes / gib).toFixed(2) + " GiB"
        }
        if (bytes >= mib) {
            return (bytes / mib).toFixed(1) + " MiB"
        }
        if (bytes >= kib) {
            return (bytes / kib).toFixed(0) + " KiB"
        }
        return Math.round(bytes) + " B"
    }

    readonly property string summaryText: {
        const who = Sanitize.plainText(root.sourceAgent.length > 0 ? root.sourceAgent : root.sourceApp, 48)
        const title = Sanitize.plainText(root.playlistTitle, 96)
        const countLabel = root.itemCount === 1 ? qsTr("1 item") : qsTr("%1 items").arg(root.itemCount)
        return qsTr("%1 sent '%2' (%3 · %4)").arg(who.length > 0 ? who : qsTr("Agent"))
            .arg(title.length > 0 ? title : qsTr("Untitled Playlist"))
            .arg(countLabel)
            .arg(root.formatBytes(root.totalBytes))
    }

    implicitWidth: 680
    implicitHeight: Tokens.px(44)
    height: Tokens.px(44)
    radius: Tokens.radiusPanel
    color: Tokens.glassFillStrong
    border.width: 1
    border.color: Qt.rgba(Tokens.warningColor.r, Tokens.warningColor.g, Tokens.warningColor.b, 0.42)

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: Tokens.spaceMd
        anchors.rightMargin: Tokens.spaceSm
        spacing: Tokens.spaceSm

        Rectangle {
            implicitWidth: 8
            implicitHeight: 8
            radius: 4
            color: Tokens.warningColor
        }

        PillBadge {
            text: "<untrusted>"
            variant: "ocme"
            compact: true
        }

        Text {
            Layout.fillWidth: true
            textFormat: Text.PlainText
            text: root.summaryText
            color: Tokens.foreground
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontBodySmall
            font.weight: Font.Medium
            elide: Text.ElideRight
        }

        ActionButton {
            implicitHeight: Tokens.px(28)
            leftPadding: Tokens.spaceSm
            rightPadding: Tokens.spaceSm
            variant: "primary"
            text: qsTr("Accept & Load")
            onClicked: root.acceptRequested(root.messageId, root.handoffId)
        }

        ActionButton {
            implicitHeight: Tokens.px(28)
            leftPadding: Tokens.spaceSm
            rightPadding: Tokens.spaceSm
            variant: "subtle"
            text: qsTr("Inspect")
            onClicked: root.inspectRequested(root.messageId, root.handoffId)
        }

        ActionButton {
            implicitHeight: Tokens.px(28)
            leftPadding: Tokens.spaceSm
            rightPadding: Tokens.spaceSm
            variant: "ghost"
            text: qsTr("Dismiss")
            onClicked: root.dismissRequested(root.messageId, root.handoffId)
        }
    }
}
