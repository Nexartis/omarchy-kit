// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Layouts
import "Sanitize.js" as Sanitize

// Reusable Agent Collab Drawer for Omarchy desktop apps.
// - Single-row 40px header: [Status Dot + Persona Switcher ▾] [Mode Chip] [Privacy Shield] [⚙] [Collapse]
// - Tabs: Chat | Toolbench | Inbox | Receipts
// - Collapsible Take the Wheel bar (ONLY visible when turnActive || wheelHeld)
// - Honest receipt badges: verified | unverified | none
GlassPanel {
    id: root

    property var profileStore: null
    property var toolbenchModel: null
    property var handoffInboxModel: null

    property string personaLabel: profileStore ? String(profileStore.personaLabel || qsTr("Agent")) : qsTr("Agent")
    property var availablePersonas: []
    property string autonomyLevel: profileStore ? String(profileStore.autonomyLevel || "codrive") : "codrive"
    property string privacyLevel: profileStore ? String(profileStore.privacyLevel || "standard") : "standard"
    property bool privacyShieldActive: false
    property string agentStatus: "ready" // "ready" | "working" | "blocked" | "offline"
    property string activeTab: "chat" // "chat" | "toolbench" | "inbox" | "receipts"
    property bool collapsed: false
    property bool turnActive: false
    property bool wheelHeld: false
    property bool tainted: (handoffInboxModel && Boolean(handoffInboxModel.tainted))
                           || (toolbenchModel && Boolean(toolbenchModel.tainted))
    property var chatMessages: []
    property var receipts: []
    property int pendingHandoffCount: handoffInboxModel ? Number(handoffInboxModel.pendingCount || 0) : 0

    signal personaSelected(string personaId)
    signal modeChangeRequested(string mode)
    signal privacyShieldClicked()
    signal settingsRequested()
    signal collapseToggled(bool collapsed)
    signal takeWheelRequested()
    signal releaseWheelRequested()
    signal sendMessageRequested(string messageText)
    signal invokeToolRequested(string toolName, bool dryRun)
    signal acceptHandoffRequested(string messageId, string handoffId)
    signal inspectHandoffRequested(string messageId, string handoffId)
    signal dismissHandoffRequested(string messageId, string handoffId)

    function modeLabel(level: string): string {
        if (level === "observe") return qsTr("Observe")
        if (level === "autopilot") return qsTr("Auto")
        return qsTr("Co-Drive")
    }

    function nextMode(level: string): string {
        if (level === "observe") return "codrive"
        if (level === "codrive") return "autopilot"
        return "observe"
    }

    function receiptBadgeVariant(status: string): string {
        if (status === "verified") return "did"
        if (status === "unverified") return "ocme"
        return "standby"
    }

    function receiptBadgeLabel(status: string): string {
        if (status === "verified") return qsTr("VERIFIED")
        if (status === "unverified") return qsTr("UNVERIFIED")
        return qsTr("NONE")
    }

    readonly property color statusDotColor: {
        if (root.agentStatus === "working") return Tokens.accent
        if (root.agentStatus === "blocked") return Tokens.liveColor
        if (root.agentStatus === "offline") return Tokens.mutedText
        return Tokens.liveGreen
    }

    implicitWidth: collapsed ? Tokens.px(240) : Tokens.px(380)
    implicitHeight: collapsed ? Tokens.px(40) : Tokens.px(560)
    cornerRadius: Tokens.radiusPanel
    fillColor: Tokens.glassFillStrong
    borderColor: Tokens.glassBorder

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Single-row 40px header
        Rectangle {
            id: headerBar
            Layout.fillWidth: true
            Layout.preferredHeight: Tokens.px(40)
            Layout.minimumHeight: Tokens.px(40)
            Layout.maximumHeight: Tokens.px(40)
            color: Tokens.surface1

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Tokens.spaceSm
                anchors.rightMargin: Tokens.spaceXs
                spacing: Tokens.spaceXs

                // [Status Dot + Persona Switcher ▾]
                Basic.Button {
                    id: personaBtn
                    Layout.fillWidth: true
                    implicitHeight: Tokens.px(28)
                    leftPadding: 6
                    rightPadding: 6
                    hoverEnabled: true
                    onClicked: {
                        if (root.availablePersonas && root.availablePersonas.length > 0) {
                            personaMenu.open()
                        } else {
                            root.settingsRequested()
                        }
                    }
                    background: Rectangle {
                        radius: Tokens.radiusBtn
                        color: personaBtn.hovered ? Tokens.surface2 : "transparent"
                    }
                    contentItem: RowLayout {
                        spacing: 6

                        Rectangle {
                            implicitWidth: 8
                            implicitHeight: 8
                            radius: 4
                            color: root.statusDotColor
                        }

                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: Sanitize.plainText(root.personaLabel, 40)
                            color: Tokens.foreground
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontBodySmall
                            font.weight: Font.DemiBold
                            elide: Text.ElideRight
                        }

                        Text {
                            textFormat: Text.PlainText
                            text: "▾"
                            color: Tokens.mutedText
                            font.pixelSize: Tokens.fontCaption
                        }
                    }

                    Basic.Menu {
                        id: personaMenu
                        y: personaBtn.height + 2
                        Repeater {
                            model: root.availablePersonas
                            Basic.MenuItem {
                                id: pItem
                                required property var modelData
                                text: Sanitize.plainText(
                                    String(pItem.modelData.label || pItem.modelData.personaLabel || pItem.modelData.id || ""),
                                    48
                                )
                                onTriggered: root.personaSelected(String(pItem.modelData.id || pItem.modelData.personaId || ""))
                            }
                        }
                    }
                }

                // [Mode Chip: Observe|Co-Drive|Auto]
                Basic.Button {
                    id: modeChip
                    implicitHeight: Tokens.px(24)
                    leftPadding: 8
                    rightPadding: 8
                    hoverEnabled: true
                    onClicked: {
                        const nxt = root.nextMode(root.autonomyLevel)
                        root.autonomyLevel = nxt
                        root.modeChangeRequested(nxt)
                    }
                    background: Rectangle {
                        radius: Tokens.radiusBadge
                        color: root.autonomyLevel === "autopilot"
                            ? Qt.rgba(Tokens.ocmeColor.r, Tokens.ocmeColor.g, Tokens.ocmeColor.b, 0.18)
                            : Tokens.surface2
                        border.width: 1
                        border.color: modeChip.hovered ? Tokens.hairlineStrong : Tokens.hairline
                    }
                    contentItem: Text {
                        textFormat: Text.PlainText
                        text: root.modeLabel(root.autonomyLevel)
                        color: root.autonomyLevel === "autopilot" ? Tokens.ocmeInk : Tokens.foreground
                        font.family: Tokens.monoFamily
                        font.pixelSize: Tokens.fontMeta
                        font.weight: Font.DemiBold
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                // [Privacy Shield]
                Basic.Button {
                    id: shieldBtn
                    implicitHeight: Tokens.px(24)
                    leftPadding: 6
                    rightPadding: 6
                    hoverEnabled: true
                    onClicked: root.privacyShieldClicked()
                    background: Rectangle {
                        radius: Tokens.radiusBadge
                        color: root.privacyShieldActive
                            ? Qt.rgba(Tokens.liveColor.r, Tokens.liveColor.g, Tokens.liveColor.b, 0.18)
                            : Tokens.surface2
                        border.width: 1
                        border.color: root.privacyShieldActive ? Tokens.liveColor : Tokens.hairline
                    }
                    contentItem: Text {
                        textFormat: Text.PlainText
                        text: root.privacyShieldActive ? qsTr("LOCAL") : root.privacyLevel.toUpperCase()
                        color: root.privacyShieldActive ? Tokens.liveColor : Tokens.secondaryText
                        font.family: Tokens.monoFamily
                        font.pixelSize: Tokens.fontMicro
                        font.weight: Font.Bold
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                // [⚙ Collab Config]
                IconButton {
                    iconGlyph: "⚙"
                    iconSize: 13
                    buttonSize: 26
                    tooltip: qsTr("Collab Config")
                    onClicked: root.settingsRequested()
                }

                // [Collapse]
                IconButton {
                    iconGlyph: root.collapsed ? "▸" : "▾"
                    iconSize: 12
                    buttonSize: 26
                    tooltip: root.collapsed ? qsTr("Expand") : qsTr("Collapse")
                    onClicked: {
                        root.collapsed = !root.collapsed
                        root.collapseToggled(root.collapsed)
                    }
                }
            }
        }

        // Collapsible Take the Wheel bar (ONLY visible when active turn or held)
        Rectangle {
            id: wheelBar
            visible: !root.collapsed && (root.turnActive || root.wheelHeld)
            Layout.fillWidth: true
            Layout.preferredHeight: Tokens.px(36)
            color: root.wheelHeld
                ? Qt.rgba(Tokens.accent.r, Tokens.accent.g, Tokens.accent.b, 0.14)
                : Qt.rgba(Tokens.showrunnerColor.r, Tokens.showrunnerColor.g, Tokens.showrunnerColor.b, 0.14)

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Tokens.spaceSm
                anchors.rightMargin: Tokens.spaceSm
                spacing: Tokens.spaceSm

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    text: root.wheelHeld
                        ? qsTr("Operator holds the wheel — agent paused")
                        : qsTr("Agent turn active")
                    color: Tokens.foreground
                    font.family: Tokens.sansFamily
                    font.pixelSize: Tokens.fontCaption
                    font.weight: Font.Medium
                    elide: Text.ElideRight
                }

                ActionButton {
                    implicitHeight: Tokens.px(24)
                    leftPadding: Tokens.spaceSm
                    rightPadding: Tokens.spaceSm
                    variant: root.wheelHeld ? "subtle" : "primary"
                    text: root.wheelHeld ? qsTr("Release Wheel") : qsTr("Take the Wheel")
                    onClicked: {
                        if (root.wheelHeld) {
                            root.releaseWheelRequested()
                        } else {
                            root.takeWheelRequested()
                        }
                    }
                }
            }
        }

        // Hairline separator
        Rectangle {
            visible: !root.collapsed
            Layout.fillWidth: true
            height: 1
            color: Tokens.hairline
        }

        // Tab strip: Chat | Toolbench | Inbox | Receipts
        RowLayout {
            visible: !root.collapsed
            Layout.fillWidth: true
            Layout.margins: Tokens.spaceXs
            spacing: Tokens.spaceXs

            Repeater {
                model: [
                    { id: "chat", label: qsTr("Chat") },
                    { id: "toolbench", label: qsTr("Toolbench") },
                    { id: "inbox", label: root.pendingHandoffCount > 0 ? qsTr("Inbox (%1)").arg(root.pendingHandoffCount) : qsTr("Inbox") },
                    { id: "receipts", label: qsTr("Receipts") }
                ]

                Basic.Button {
                    id: tabBtn
                    required property var modelData
                    Layout.fillWidth: true
                    implicitHeight: Tokens.px(28)
                    hoverEnabled: true
                    onClicked: root.activeTab = tabBtn.modelData.id
                    background: Rectangle {
                        radius: Tokens.radiusBtn
                        color: root.activeTab === tabBtn.modelData.id ? Tokens.surfaceRaised : "transparent"
                        border.width: root.activeTab === tabBtn.modelData.id ? 1 : 0
                        border.color: Tokens.hairlineStrong
                    }
                    contentItem: Text {
                        textFormat: Text.PlainText
                        text: tabBtn.modelData.label
                        color: root.activeTab === tabBtn.modelData.id ? Tokens.foreground : Tokens.mutedText
                        font.family: Tokens.sansFamily
                        font.pixelSize: Tokens.fontCaption
                        font.weight: root.activeTab === tabBtn.modelData.id ? Font.DemiBold : Font.Normal
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }

        // Body stack
        Item {
            visible: !root.collapsed
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: Tokens.spaceSm

            // CHAT TAB
            ColumnLayout {
                anchors.fill: parent
                visible: root.activeTab === "chat"
                spacing: Tokens.spaceSm

                ListView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    spacing: Tokens.spaceSm
                    model: root.chatMessages

                    delegate: Rectangle {
                        id: msgCard
                        required property var modelData
                        readonly property string receiptState: String(modelData.receiptStatus || "none")
                        width: ListView.view ? ListView.view.width : 320
                        implicitHeight: msgCol.implicitHeight + 16
                        radius: Tokens.radiusRow
                        color: Tokens.surface1
                        border.width: 1
                        border.color: Tokens.hairline

                        ColumnLayout {
                            id: msgCol
                            anchors.fill: parent
                            anchors.margins: 8
                            spacing: 4

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6

                                Text {
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    text: Sanitize.plainText(String(msgCard.modelData.sender || qsTr("Agent")), 48)
                                    color: Tokens.inkTitle
                                    font.family: Tokens.sansFamily
                                    font.pixelSize: Tokens.fontCaption
                                    font.weight: Font.DemiBold
                                    elide: Text.ElideRight
                                }

                                PillBadge {
                                    text: root.receiptBadgeLabel(msgCard.receiptState)
                                    variant: root.receiptBadgeVariant(msgCard.receiptState)
                                    compact: true
                                }
                            }

                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: Sanitize.plainText(String(msgCard.modelData.text || ""), 2048)
                                color: Tokens.foreground
                                font.family: Tokens.sansFamily
                                font.pixelSize: Tokens.fontBodySmall
                                wrapMode: Text.Wrap
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: Tokens.spaceXs

                    Basic.TextField {
                        id: chatInput
                        Layout.fillWidth: true
                        implicitHeight: 34
                        placeholderText: qsTr("Message collaborator…")
                        color: Tokens.foreground
                        font.family: Tokens.sansFamily
                        font.pixelSize: Tokens.fontBodySmall
                        onAccepted: {
                            if (text.trim().length > 0) {
                                root.sendMessageRequested(text)
                                text = ""
                            }
                        }
                        background: Rectangle {
                            radius: Tokens.radiusBtn
                            color: Tokens.surface1
                            border.width: 1
                            border.color: chatInput.activeFocus ? Tokens.accent : Tokens.hairline
                        }
                    }

                    ActionButton {
                        implicitHeight: 34
                        leftPadding: Tokens.spaceMd
                        rightPadding: Tokens.spaceMd
                        variant: "primary"
                        text: qsTr("Send")
                        enabled: chatInput.text.trim().length > 0
                        onClicked: {
                            root.sendMessageRequested(chatInput.text)
                            chatInput.text = ""
                        }
                    }
                }
            }

            // TOOLBENCH TAB
            ToolbenchRail {
                anchors.fill: parent
                visible: root.activeTab === "toolbench"
                toolbenchModel: root.toolbenchModel
                tainted: root.tainted
                onInvokeToolRequested: function(toolName, dryRun) {
                    root.invokeToolRequested(toolName, dryRun)
                }
            }

            // INBOX TAB
            ListView {
                anchors.fill: parent
                visible: root.activeTab === "inbox"
                clip: true
                spacing: Tokens.spaceSm
                model: root.handoffInboxModel

                Text {
                    anchors.centerIn: parent
                    visible: parent.count === 0
                    textFormat: Text.PlainText
                    text: qsTr("No pending playlist handoffs.")
                    color: Tokens.mutedText
                    font.family: Tokens.sansFamily
                    font.pixelSize: Tokens.fontBodySmall
                }

                delegate: Rectangle {
                    id: inboxCard
                    required property string messageId
                    required property string handoffId
                    required property string sourceAgent
                    required property string playlistTitle
                    required property int itemCount
                    required property string intentBrief

                    width: ListView.view ? ListView.view.width : 320
                    implicitHeight: inboxCol.implicitHeight + 16
                    radius: Tokens.radiusRow
                    color: Tokens.surface1
                    border.width: 1
                    border.color: Qt.rgba(Tokens.warningColor.r, Tokens.warningColor.g, Tokens.warningColor.b, 0.4)

                    ColumnLayout {
                        id: inboxCol
                        anchors.fill: parent
                        anchors.margins: 8
                        spacing: 6

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6

                            PillBadge {
                                text: "<untrusted>"
                                variant: "ocme"
                                compact: true
                            }

                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: Sanitize.plainText(inboxCard.playlistTitle, 80)
                                color: Tokens.foreground
                                font.family: Tokens.sansFamily
                                font.pixelSize: Tokens.fontBodySmall
                                font.weight: Font.DemiBold
                                elide: Text.ElideRight
                            }
                        }

                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: qsTr("From %1 · %2 items").arg(Sanitize.plainText(inboxCard.sourceAgent, 48)).arg(inboxCard.itemCount)
                            color: Tokens.inkMeta
                            font.family: Tokens.monoFamily
                            font.pixelSize: Tokens.fontMicro
                        }

                        Text {
                            visible: inboxCard.intentBrief.length > 0
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: Sanitize.plainText(inboxCard.intentBrief, 240)
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                            wrapMode: Text.Wrap
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Tokens.spaceXs

                            ActionButton {
                                implicitHeight: Tokens.px(26)
                                leftPadding: Tokens.spaceSm
                                rightPadding: Tokens.spaceSm
                                variant: "primary"
                                text: qsTr("Accept & Load")
                                onClicked: root.acceptHandoffRequested(inboxCard.messageId, inboxCard.handoffId)
                            }

                            ActionButton {
                                implicitHeight: Tokens.px(26)
                                leftPadding: Tokens.spaceSm
                                rightPadding: Tokens.spaceSm
                                variant: "subtle"
                                text: qsTr("Inspect")
                                onClicked: root.inspectHandoffRequested(inboxCard.messageId, inboxCard.handoffId)
                            }

                            ActionButton {
                                implicitHeight: Tokens.px(26)
                                leftPadding: Tokens.spaceSm
                                rightPadding: Tokens.spaceSm
                                variant: "ghost"
                                text: qsTr("Dismiss")
                                onClicked: root.dismissHandoffRequested(inboxCard.messageId, inboxCard.handoffId)
                            }
                        }
                    }
                }
            }

            // RECEIPTS TAB
            ListView {
                anchors.fill: parent
                visible: root.activeTab === "receipts"
                clip: true
                spacing: Tokens.spaceXs
                model: root.receipts

                Text {
                    anchors.centerIn: parent
                    visible: parent.count === 0
                    textFormat: Text.PlainText
                    text: qsTr("No receipts recorded yet.")
                    color: Tokens.mutedText
                    font.family: Tokens.sansFamily
                    font.pixelSize: Tokens.fontBodySmall
                }

                delegate: Rectangle {
                    id: rcptCard
                    required property var modelData
                    readonly property string rStatus: String(modelData.status || "none")

                    width: ListView.view ? ListView.view.width : 320
                    implicitHeight: rcptCol.implicitHeight + 12
                    radius: Tokens.radiusRow
                    color: Tokens.surface1
                    border.width: 1
                    border.color: Tokens.hairline

                    ColumnLayout {
                        id: rcptCol
                        anchors.fill: parent
                        anchors.margins: 6
                        spacing: 4

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6

                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: Sanitize.plainText(String(rcptCard.modelData.action || qsTr("Action")), 80)
                                color: Tokens.foreground
                                font.family: Tokens.sansFamily
                                font.pixelSize: Tokens.fontCaption
                                font.weight: Font.DemiBold
                                elide: Text.ElideRight
                            }

                            PillBadge {
                                text: root.receiptBadgeLabel(rcptCard.rStatus)
                                variant: root.receiptBadgeVariant(rcptCard.rStatus)
                                compact: true
                            }
                        }

                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: Sanitize.plainText(
                                String(rcptCard.modelData.receiptId || "")
                                + (rcptCard.modelData.digest ? (" · #" + String(rcptCard.modelData.digest).slice(0, 12)) : ""),
                                96
                            )
                            color: Tokens.inkMeta
                            font.family: Tokens.monoFamily
                            font.pixelSize: Tokens.fontMicro
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }
    }
}
