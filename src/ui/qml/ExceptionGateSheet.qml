// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Layouts
import QtQuick.Window
import "Sanitize.js" as Sanitize

// Non-spoofable Single-Surface Security Exception Gate Sheet.
// SECURITY INVARIANTS:
// - 400ms arming delay resetting on visibility, challenge change, activeFocus, and window activation
// - Approves ONLY via explicit click when armed OR Ctrl+Enter (NEVER bare Enter / Return)
// - Strictly plainText-escaped rendering of all dynamic metadata
GlassPanel {
    id: root

    property string title: qsTr("Confirm Security Exception")
    property string reason: qsTr("Explicit operator approval is required to proceed.")
    property string exceptionKind: "action_gate" // "action_gate" | "vault_unlock" | "os_auth"
    property string proposalId: ""
    property string nonce: ""
    property string riskClass: "destructive"
    property string gateTier: "exception_gate" // "exception_gate" | "session_batch_grant"
    property string originApp: ""
    property string targetApp: ""
    property int maxOps: 0
    property int ttlSec: 0
    property string targetContext: ""
    property string scopeText: ""
    property string digestShort: ""
    property string errorMessage: ""
    property bool busy: false
    property int armingDelayMs: Tokens.exceptionArmingMs
    property bool armed: false
    property string bareEnterNotice: ""

    signal approved(string proposalId, string nonce, string authMethod)
    signal denied(string proposalId, string nonce)
    signal minimizeRequested()
    signal cancelRequested()

    readonly property color ringColor: errorMessage.length > 0 ? Tokens.liveColor : Tokens.warningColor

    function disarm(): void {
        armTimer.stop()
        armed = false
    }

    function resetArming(): void {
        armed = false
        bareEnterNotice = ""
        armTimer.restart()
    }

    function attemptApprove(authMethod: string): bool {
        if (!armed || busy) {
            return false
        }
        approved(proposalId, nonce, authMethod)
        return true
    }

    implicitWidth: 448
    implicitHeight: col.implicitHeight + 44
    width: implicitWidth
    height: implicitHeight
    cornerRadius: Tokens.cardRadius > 0 ? Tokens.cardRadius : 16
    fillColor: Tokens.glassFillStrong
    borderColor: Qt.rgba(ringColor.r, ringColor.g, ringColor.b, busy ? 0.65 : 0.42)
    focus: true

    onVisibleChanged: {
        if (visible) {
            resetArming()
        } else {
            disarm()
        }
    }
    onProposalIdChanged: if (visible) resetArming()
    onNonceChanged: if (visible) resetArming()
    onActiveFocusChanged: if (visible && activeFocus) resetArming()
    Window.onWindowChanged: {
        if (visible && Window.window && Window.window.active) {
            resetArming()
        } else {
            disarm()
        }
    }

    Connections {
        target: root.Window.window
        ignoreUnknownSignals: true
        function onActiveChanged() {
            if (root.visible && root.Window.window && root.Window.window.active) {
                root.resetArming()
            } else {
                root.disarm()
            }
        }
    }

    Timer {
        id: armTimer
        interval: Math.max(400, root.armingDelayMs)
        repeat: false
        onTriggered: root.armed = true
    }

    Keys.onEscapePressed: function(event) {
        event.accepted = true
        root.cancelRequested()
    }

    Keys.onReturnPressed: function(event) {
        event.accepted = true
        if ((event.modifiers & Qt.ControlModifier) !== 0) {
            root.attemptApprove("ctrl_enter")
        } else {
            root.bareEnterNotice = qsTr("Use Ctrl+Enter or click Approve — bare Enter never authorizes security exceptions.")
        }
    }

    Keys.onEnterPressed: function(event) {
        event.accepted = true
        if ((event.modifiers & Qt.ControlModifier) !== 0) {
            root.attemptApprove("ctrl_enter")
        } else {
            root.bareEnterNotice = qsTr("Use Ctrl+Enter or click Approve — bare Enter never authorizes security exceptions.")
        }
    }

    ColumnLayout {
        id: col
        anchors.fill: parent
        anchors.margins: 22
        spacing: 12

        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            Text {
                textFormat: Text.PlainText
                text: root.gateTier === "session_batch_grant"
                      ? qsTr("SESSION BATCH GRANT · OPERATOR APPROVAL")
                      : qsTr("EXCEPTION GATE · SECURITY APPROVAL")
                color: Tokens.warningColor
                font.family: Tokens.monoFamily
                font.pixelSize: Tokens.fontMeta
                font.weight: Font.Bold
                font.letterSpacing: 1.0
            }

            Item { Layout.fillWidth: true }

            IconButton {
                iconGlyph: "–"
                iconSize: 13
                buttonSize: 26
                circular: true
                tooltip: qsTr("Minimize")
                onClicked: root.minimizeRequested()
            }

            IconButton {
                iconGlyph: "×"
                iconSize: 13
                buttonSize: 26
                circular: true
                tooltip: qsTr("Cancel")
                onClicked: root.cancelRequested()
            }
        }

        // Distinct security shield beacon ring
        Item {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 56
            implicitHeight: 56

            Rectangle {
                anchors.centerIn: parent
                width: 48
                height: 48
                radius: 24
                color: Qt.rgba(root.ringColor.r, root.ringColor.g, root.ringColor.b, 0.12)
                border.width: 2
                border.color: root.ringColor

                Rectangle {
                    anchors.centerIn: parent
                    width: 10
                    height: 10
                    radius: 5
                    color: root.armed ? root.ringColor : Tokens.mutedText
                }
            }
        }

        Text {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            textFormat: Text.PlainText
            text: Sanitize.plainText(root.title, 180)
            color: Tokens.foreground
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontTitle
            font.weight: Font.Bold
            wrapMode: Text.Wrap
        }

        Text {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            textFormat: Text.PlainText
            text: root.errorMessage.length > 0
                  ? Sanitize.plainText(root.errorMessage, 320)
                  : Sanitize.plainText(root.reason, 480)
            color: root.errorMessage.length > 0 ? Tokens.liveColor : Tokens.secondaryText
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontBodySmall
            wrapMode: Text.Wrap
        }

        // Metadata strip
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: metaCol.implicitHeight + 16
            radius: Tokens.radiusRow
            color: Tokens.surface1
            border.width: 1
            border.color: Tokens.hairline

            ColumnLayout {
                id: metaCol
                anchors.fill: parent
                anchors.margins: 8
                spacing: 6

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6

                    PillBadge {
                        text: Sanitize.plainText(root.riskClass || "action", 24).toUpperCase()
                        variant: (root.riskClass === "destructive" || root.riskClass === "egress") ? "danger" : "ocme"
                        pulsing: false
                    }

                    PillBadge {
                        visible: root.gateTier === "session_batch_grant"
                        text: qsTr("TIER 1 BATCH")
                        variant: "accent"
                        pulsing: false
                    }

                    PillBadge {
                        visible: root.targetContext.length > 0
                        text: "CTX · " + Sanitize.plainText(root.targetContext, 32).toUpperCase()
                        variant: "showrunner"
                    }

                    Item { Layout.fillWidth: true }

                    Text {
                        visible: root.digestShort.length > 0
                        textFormat: Text.PlainText
                        text: "JCS #" + Sanitize.plainText(root.digestShort, 20)
                        color: Tokens.inkMeta
                        font.family: Tokens.monoFamily
                        font.pixelSize: Tokens.fontMeta
                    }
                }

                RowLayout {
                    visible: root.originApp.length > 0 || root.targetApp.length > 0 || root.maxOps > 0 || root.ttlSec > 0
                    Layout.fillWidth: true
                    spacing: 6

                    PillBadge {
                        visible: root.originApp.length > 0 || root.targetApp.length > 0
                        text: {
                            const orig = Sanitize.plainText(root.originApp, 28)
                            const tgt = Sanitize.plainText(root.targetApp, 28)
                            if (orig.length > 0 && tgt.length > 0)
                                return orig + " → " + tgt
                            return orig.length > 0 ? ("FROM · " + orig) : ("TO · " + tgt)
                        }
                        variant: "mono"
                        pulsing: false
                    }

                    PillBadge {
                        visible: root.maxOps > 0
                        text: "MAX " + root.maxOps + (root.maxOps === 1 ? " OP" : " OPS")
                        variant: "did"
                        pulsing: false
                    }

                    PillBadge {
                        visible: root.ttlSec > 0
                        text: "TTL " + (root.ttlSec >= 60 ? (Math.floor(root.ttlSec / 60) + "M") : (root.ttlSec + "S"))
                        variant: "subtle"
                        pulsing: false
                    }

                    Item { Layout.fillWidth: true }
                }

                Text {
                    visible: root.scopeText.length > 0
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    text: Sanitize.plainText(root.scopeText, 240)
                    color: Tokens.secondaryText
                    font.family: Tokens.monoFamily
                    font.pixelSize: Tokens.fontMeta
                    elide: Text.ElideRight
                }
            }
        }

        Text {
            visible: root.bareEnterNotice.length > 0
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            textFormat: Text.PlainText
            text: root.bareEnterNotice
            color: Tokens.warningColor
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontCaption
            wrapMode: Text.Wrap
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Tokens.spaceSm

            ActionButton {
                Layout.fillWidth: true
                variant: "primary"
                activeFocusOnTab: false
                enabled: root.armed && !root.busy
                text: root.armed ? qsTr("Approve") : qsTr("Arming…")
                shortcutHint: "Ctrl+↵"
                onClicked: root.attemptApprove("click")
            }

            ActionButton {
                variant: "danger"
                enabled: !root.busy
                text: qsTr("Deny")
                onClicked: root.denied(root.proposalId, root.nonce)
            }
        }
    }
}
