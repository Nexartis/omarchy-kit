// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Layouts
import "Sanitize.js" as Sanitize

// Adapter-derived specialized tool list grouped by `group`, with risk PillBadge,
// dry-run toggle, TaintLatch indicator, and 1-click invoke signal.
Item {
    id: root

    property var toolbenchModel: null
    property var tools: []
    property bool tainted: toolbenchModel ? Boolean(toolbenchModel.tainted) : false
    property bool dryRunEnabled: true
    property string specialtyTitle: toolbenchModel ? String(toolbenchModel.specialtyTitle || "") : ""
    property int _modelRevision: 0

    signal invokeToolRequested(string toolName, bool dryRun)
    signal dryRunToggled(bool enabled)

    function _collectTools(): var {
        const rev = root._modelRevision
        void rev
        const list = []
        if (root.toolbenchModel && typeof root.toolbenchModel.toolAt === "function") {
            const n = Number(root.toolbenchModel.count || 0)
            for (let i = 0; i < n; ++i) {
                const item = root.toolbenchModel.toolAt(i)
                if (item && item.name) {
                    list.push(item)
                }
            }
            return list
        }
        if (Array.isArray(root.tools)) {
            return root.tools
        }
        return list
    }

    readonly property var groupedTools: {
        const flat = root._collectTools()
        const order = []
        const buckets = ({})
        for (let i = 0; i < flat.length; ++i) {
            const t = flat[i]
            const grp = String(t.group || "general")
            if (!Object.prototype.hasOwnProperty.call(buckets, grp)) {
                buckets[grp] = []
                order.push(grp)
            }
            buckets[grp].push(t)
        }
        const out = []
        for (let g = 0; g < order.length; ++g) {
            out.push({ group: order[g], items: buckets[order[g]] })
        }
        return out
    }

    function riskVariant(riskTier: string): string {
        if (riskTier === "system") return "live"
        if (riskTier === "publish") return "ocme"
        if (riskTier === "write") return "showrunner"
        return "subtle"
    }

    Connections {
        target: root.toolbenchModel
        ignoreUnknownSignals: true
        function onCatalogChanged() { root._modelRevision += 1 }
        function onCountChanged() { root._modelRevision += 1 }
        function onTaintedChanged() { root._modelRevision += 1 }
        function onModelReset() { root._modelRevision += 1 }
        function onDataChanged() { root._modelRevision += 1 }
    }

    implicitWidth: 320
    implicitHeight: 360

    ColumnLayout {
        anchors.fill: parent
        spacing: Tokens.spaceSm

        // Top rail bar: specialty title + TaintLatch indicator + Dry-Run toggle
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: railHeader.implicitHeight + 12
            radius: Tokens.radiusRow
            color: Tokens.surface1
            border.width: 1
            border.color: Tokens.hairline

            RowLayout {
                id: railHeader
                anchors.fill: parent
                anchors.margins: 6
                spacing: Tokens.spaceXs

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    text: Sanitize.plainText(
                        root.specialtyTitle.length > 0 ? root.specialtyTitle : qsTr("Toolbench"),
                        64
                    )
                    color: Tokens.inkTitle
                    font.family: Tokens.sansFamily
                    font.pixelSize: Tokens.fontCaption
                    font.weight: Font.DemiBold
                    elide: Text.ElideRight
                }

                PillBadge {
                    text: root.tainted ? qsTr("TAINT LATCHED") : qsTr("CLEAN")
                    variant: root.tainted ? "ocme" : "did"
                    compact: true
                }

                Basic.Button {
                    id: dryRunBtn
                    checkable: true
                    checked: root.dryRunEnabled
                    implicitHeight: Tokens.px(22)
                    leftPadding: 8
                    rightPadding: 8
                    hoverEnabled: true
                    onToggled: {
                        root.dryRunEnabled = checked
                        root.dryRunToggled(checked)
                    }
                    background: Rectangle {
                        radius: Tokens.radiusBtn
                        color: dryRunBtn.checked ? Tokens.accentSoft : Tokens.surface2
                        border.width: 1
                        border.color: dryRunBtn.checked ? Tokens.accent : Tokens.hairline
                    }
                    contentItem: Text {
                        textFormat: Text.PlainText
                        text: dryRunBtn.checked ? qsTr("DRY-RUN ON") : qsTr("LIVE")
                        color: dryRunBtn.checked ? Tokens.accent : Tokens.mutedText
                        font.family: Tokens.monoFamily
                        font.pixelSize: Tokens.fontMicro
                        font.weight: Font.DemiBold
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }

        // Grouped tool list
        Flickable {
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: width
            contentHeight: groupsCol.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            ColumnLayout {
                id: groupsCol
                width: parent.width
                spacing: Tokens.spaceMd

                Text {
                    visible: root.groupedTools.length === 0
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    textFormat: Text.PlainText
                    text: qsTr("No specialized tools registered for this adapter.")
                    color: Tokens.mutedText
                    font.family: Tokens.sansFamily
                    font.pixelSize: Tokens.fontBodySmall
                }

                Repeater {
                    model: root.groupedTools

                    ColumnLayout {
                        id: groupSection
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: Tokens.spaceXs

                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: Sanitize.plainText(String(groupSection.modelData.group || ""), 48).toUpperCase()
                            color: Tokens.inkMeta
                            font.family: Tokens.monoFamily
                            font.pixelSize: Tokens.fontMicro
                            font.weight: Font.Bold
                            font.letterSpacing: 0.8
                        }

                        Repeater {
                            model: groupSection.modelData.items

                            Rectangle {
                                id: toolCard
                                required property var modelData
                                readonly property bool toolEnabled: Boolean(modelData.enabled !== false)
                                readonly property bool taintBlocked: Boolean(modelData.taintBlocked || modelData.taint_blocked)
                                readonly property bool blockedNow: root.tainted && taintBlocked
                                readonly property bool supportsDryRun: Boolean(modelData.supportsDryRun || modelData.supports_dry_run)
                                readonly property string riskTier: String(modelData.riskTier || modelData.risk_tier || "read")

                                Layout.fillWidth: true
                                implicitHeight: cardCol.implicitHeight + 16
                                radius: Tokens.radiusRow
                                color: Tokens.surface1
                                border.width: 1
                                border.color: blockedNow
                                    ? Qt.rgba(Tokens.warningColor.r, Tokens.warningColor.g, Tokens.warningColor.b, 0.45)
                                    : Tokens.hairline

                                ColumnLayout {
                                    id: cardCol
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    spacing: 6

                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 6

                                        Text {
                                            Layout.fillWidth: true
                                            textFormat: Text.PlainText
                                            text: Sanitize.plainText(String(toolCard.modelData.label || toolCard.modelData.name || ""), 96)
                                            color: Tokens.foreground
                                            font.family: Tokens.sansFamily
                                            font.pixelSize: Tokens.fontBodySmall
                                            font.weight: Font.DemiBold
                                            elide: Text.ElideRight
                                        }

                                        PillBadge {
                                            text: toolCard.riskTier.toUpperCase()
                                            variant: root.riskVariant(toolCard.riskTier)
                                            compact: true
                                        }

                                        PillBadge {
                                            visible: toolCard.blockedNow
                                            text: qsTr("TAINT BLOCKED")
                                            variant: "ocme"
                                            compact: true
                                        }
                                    }

                                    Text {
                                        visible: String(toolCard.modelData.description || "").length > 0
                                        Layout.fillWidth: true
                                        textFormat: Text.PlainText
                                        text: Sanitize.plainText(String(toolCard.modelData.description || ""), 220)
                                        color: Tokens.secondaryText
                                        font.family: Tokens.sansFamily
                                        font.pixelSize: Tokens.fontCaption
                                        wrapMode: Text.Wrap
                                    }

                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: Tokens.spaceXs

                                        Text {
                                            Layout.fillWidth: true
                                            textFormat: Text.PlainText
                                            text: Sanitize.plainText(String(toolCard.modelData.name || ""), 80)
                                            color: Tokens.inkMeta
                                            font.family: Tokens.monoFamily
                                            font.pixelSize: Tokens.fontMicro
                                            elide: Text.ElideRight
                                        }

                                        ActionButton {
                                            implicitHeight: Tokens.px(26)
                                            leftPadding: Tokens.spaceSm
                                            rightPadding: Tokens.spaceSm
                                            variant: (toolCard.supportsDryRun && root.dryRunEnabled) ? "subtle" : "primary"
                                            enabled: toolCard.toolEnabled && !toolCard.blockedNow
                                            text: (toolCard.supportsDryRun && root.dryRunEnabled)
                                                ? qsTr("Preview")
                                                : qsTr("Run")
                                            onClicked: root.invokeToolRequested(
                                                String(toolCard.modelData.name || ""),
                                                toolCard.supportsDryRun && root.dryRunEnabled
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
