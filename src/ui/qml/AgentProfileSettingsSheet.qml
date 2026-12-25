// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Layouts
import "Sanitize.js" as Sanitize

// Agent Collab profile configuration sheet:
// persona preset, custom instructions editor, harness/model/reasoning selectors,
// autonomy & privacy tier, receipt depth (L1|L2|L3), and active grants with 1-click Revoke.
GlassPanel {
    id: root

    property var profileStore: null
    property string appId: profileStore ? String(profileStore.appId || "") : ""
    property string personaId: profileStore ? String(profileStore.personaId || "") : ""
    property string personaLabel: profileStore ? String(profileStore.personaLabel || "") : ""
    property string rolePreset: profileStore ? String(profileStore.rolePreset || "operator") : "operator"
    property string autonomyLevel: profileStore ? String(profileStore.autonomyLevel || "codrive") : "codrive"
    property string privacyLevel: profileStore ? String(profileStore.privacyLevel || "standard") : "standard"
    property string receiptDepth: profileStore ? String(profileStore.receiptDepth || "L2") : "L2"
    property string harnessId: profileStore ? String(profileStore.harnessId || "os-default") : "os-default"
    property string modelId: profileStore ? String(profileStore.modelId || "default") : "default"
    property string reasoningEffort: profileStore ? String(profileStore.reasoningEffort || "high") : "high"
    property string customInstructions: profileStore ? String(profileStore.customInstructions || "") : ""
    property var activeGrants: profileStore ? profileStore.activeGrants : []

    property var availableRoles: [
        "curator",
        "mastering_engineer",
        "creative_director",
        "showrunner",
        "reviewer",
        "operator",
        "custom"
    ]
    property var availableHarnesses: ["os-default", "claude", "codex", "gemini", "opencode", "pi"]
    property var availableModels: ["default", "gemini-4-neon-high", "claude-sonnet", "gpt-5.4"]
    property var availableReasoning: ["low", "medium", "high", "xhigh"]

    signal saveRequested(var profilePatch)
    signal revokeGrantRequested(string grantId)
    signal closeRequested()

    function buildPatch(): var {
        return {
            persona_id: root.personaId,
            persona_label: personaLabelField.text,
            role_preset: root.rolePreset,
            autonomy_level: root.autonomyLevel,
            privacy_level: root.privacyLevel,
            receipt_depth: root.receiptDepth,
            harness_id: root.harnessId,
            model_id: root.modelId,
            reasoning_effort: root.reasoningEffort,
            custom_instructions: instructionsArea.text
        }
    }

    implicitWidth: 500
    implicitHeight: Math.min(680, sheetCol.implicitHeight + 36)
    width: implicitWidth
    height: implicitHeight
    cornerRadius: Tokens.cardRadius > 0 ? Tokens.cardRadius : 14
    fillColor: Tokens.glassFillStrong
    borderColor: Tokens.glassBorder

    ColumnLayout {
        id: sheetCol
        anchors.fill: parent
        anchors.margins: 18
        spacing: Tokens.spaceMd

        // Header
        RowLayout {
            Layout.fillWidth: true
            spacing: Tokens.spaceSm

            Text {
                Layout.fillWidth: true
                textFormat: Text.PlainText
                text: qsTr("Agent Collab Configuration")
                color: Tokens.foreground
                font.family: Tokens.sansFamily
                font.pixelSize: Tokens.fontTitle
                font.weight: Font.Bold
                elide: Text.ElideRight
            }

            PillBadge {
                visible: root.appId.length > 0
                text: Sanitize.plainText(root.appId, 32).toUpperCase()
                variant: "showrunner"
                compact: true
            }

            IconButton {
                iconGlyph: "×"
                iconSize: 13
                buttonSize: 28
                circular: true
                tooltip: qsTr("Close")
                onClicked: root.closeRequested()
            }
        }

        Flickable {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.preferredHeight: 480
            contentWidth: width
            contentHeight: formCol.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            ColumnLayout {
                id: formCol
                width: parent.width
                spacing: Tokens.spaceMd

                // Persona Label + Role Preset
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Tokens.spaceSm

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Persona Label")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        Basic.TextField {
                            id: personaLabelField
                            Layout.fillWidth: true
                            implicitHeight: 34
                            text: root.personaLabel
                            color: Tokens.foreground
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontBodySmall
                            onEditingFinished: root.personaLabel = text
                            background: Rectangle {
                                radius: Tokens.radiusBtn
                                color: Tokens.surface1
                                border.width: 1
                                border.color: personaLabelField.activeFocus ? Tokens.accent : Tokens.hairline
                            }
                        }
                    }

                    ColumnLayout {
                        Layout.preferredWidth: 180
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Role Preset")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        Basic.ComboBox {
                            id: roleCombo
                            Layout.fillWidth: true
                            implicitHeight: 34
                            model: root.availableRoles
                            currentIndex: Math.max(0, root.availableRoles.indexOf(root.rolePreset))
                            onActivated: root.rolePreset = String(currentText)
                            background: Rectangle {
                                radius: Tokens.radiusBtn
                                color: Tokens.surface1
                                border.width: 1
                                border.color: roleCombo.activeFocus ? Tokens.accent : Tokens.hairline
                            }
                            contentItem: Text {
                                leftPadding: 8
                                textFormat: Text.PlainText
                                text: roleCombo.displayText
                                color: Tokens.foreground
                                font.family: Tokens.monoFamily
                                font.pixelSize: Tokens.fontCaption
                                verticalAlignment: Text.AlignVCenter
                                elide: Text.ElideRight
                            }
                        }
                    }
                }

                // Harness / Model / Reasoning selectors
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Tokens.spaceSm

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Harness")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        Basic.ComboBox {
                            id: harnessCombo
                            Layout.fillWidth: true
                            implicitHeight: 34
                            model: root.availableHarnesses
                            currentIndex: Math.max(0, root.availableHarnesses.indexOf(root.harnessId))
                            onActivated: root.harnessId = String(currentText)
                            background: Rectangle {
                                radius: Tokens.radiusBtn
                                color: Tokens.surface1
                                border.width: 1
                                border.color: harnessCombo.activeFocus ? Tokens.accent : Tokens.hairline
                            }
                            contentItem: Text {
                                leftPadding: 8
                                textFormat: Text.PlainText
                                text: harnessCombo.displayText
                                color: Tokens.foreground
                                font.family: Tokens.monoFamily
                                font.pixelSize: Tokens.fontCaption
                                verticalAlignment: Text.AlignVCenter
                                elide: Text.ElideRight
                            }
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Model")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        Basic.ComboBox {
                            id: modelCombo
                            Layout.fillWidth: true
                            implicitHeight: 34
                            model: root.availableModels
                            currentIndex: Math.max(0, root.availableModels.indexOf(root.modelId))
                            onActivated: root.modelId = String(currentText)
                            background: Rectangle {
                                radius: Tokens.radiusBtn
                                color: Tokens.surface1
                                border.width: 1
                                border.color: modelCombo.activeFocus ? Tokens.accent : Tokens.hairline
                            }
                            contentItem: Text {
                                leftPadding: 8
                                textFormat: Text.PlainText
                                text: modelCombo.displayText
                                color: Tokens.foreground
                                font.family: Tokens.monoFamily
                                font.pixelSize: Tokens.fontCaption
                                verticalAlignment: Text.AlignVCenter
                                elide: Text.ElideRight
                            }
                        }
                    }

                    ColumnLayout {
                        Layout.preferredWidth: 112
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Reasoning")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        Basic.ComboBox {
                            id: reasoningCombo
                            Layout.fillWidth: true
                            implicitHeight: 34
                            model: root.availableReasoning
                            currentIndex: Math.max(0, root.availableReasoning.indexOf(root.reasoningEffort))
                            onActivated: root.reasoningEffort = String(currentText)
                            background: Rectangle {
                                radius: Tokens.radiusBtn
                                color: Tokens.surface1
                                border.width: 1
                                border.color: reasoningCombo.activeFocus ? Tokens.accent : Tokens.hairline
                            }
                            contentItem: Text {
                                leftPadding: 8
                                textFormat: Text.PlainText
                                text: reasoningCombo.displayText
                                color: Tokens.foreground
                                font.family: Tokens.monoFamily
                                font.pixelSize: Tokens.fontCaption
                                verticalAlignment: Text.AlignVCenter
                                elide: Text.ElideRight
                            }
                        }
                    }
                }

                // Autonomy Level
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 4

                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("Autonomy Level")
                        color: Tokens.secondaryText
                        font.family: Tokens.sansFamily
                        font.pixelSize: Tokens.fontCaption
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Tokens.spaceXs

                        Repeater {
                            model: [
                                { id: "observe", label: qsTr("Observe") },
                                { id: "codrive", label: qsTr("Co-Drive") },
                                { id: "autopilot", label: qsTr("Auto") }
                            ]

                            ActionButton {
                                id: autoBtn
                                required property var modelData
                                Layout.fillWidth: true
                                implicitHeight: 30
                                variant: root.autonomyLevel === autoBtn.modelData.id ? "primary" : "subtle"
                                text: autoBtn.modelData.label
                                onClicked: root.autonomyLevel = autoBtn.modelData.id
                            }
                        }
                    }
                }

                // Privacy Tier + Receipt Depth
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Tokens.spaceSm

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Privacy Tier")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 4

                            Repeater {
                                model: ["strict", "standard", "permissive"]

                                ActionButton {
                                    id: privBtn
                                    required property string modelData
                                    Layout.fillWidth: true
                                    implicitHeight: 28
                                    leftPadding: 6
                                    rightPadding: 6
                                    variant: root.privacyLevel === privBtn.modelData ? "primary" : "subtle"
                                    text: privBtn.modelData.toUpperCase()
                                    onClicked: root.privacyLevel = privBtn.modelData
                                }
                            }
                        }
                    }

                    ColumnLayout {
                        Layout.preferredWidth: 168
                        spacing: 4

                        Text {
                            textFormat: Text.PlainText
                            text: qsTr("Receipt Depth")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 4

                            Repeater {
                                model: ["L1", "L2", "L3"]

                                ActionButton {
                                    id: recBtn
                                    required property string modelData
                                    Layout.fillWidth: true
                                    implicitHeight: 28
                                    leftPadding: 6
                                    rightPadding: 6
                                    variant: root.receiptDepth === recBtn.modelData ? "primary" : "subtle"
                                    text: recBtn.modelData
                                    onClicked: root.receiptDepth = recBtn.modelData
                                }
                            }
                        }
                    }
                }

                // Custom Instructions
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 4

                    RowLayout {
                        Layout.fillWidth: true

                        Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: qsTr("Custom Instructions")
                            color: Tokens.secondaryText
                            font.family: Tokens.sansFamily
                            font.pixelSize: Tokens.fontCaption
                        }

                        Text {
                            textFormat: Text.PlainText
                            text: instructionsArea.text.length + " / 4096"
                            color: instructionsArea.text.length > 4096 ? Tokens.liveColor : Tokens.inkMeta
                            font.family: Tokens.monoFamily
                            font.pixelSize: Tokens.fontMicro
                        }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: 96
                        radius: Tokens.radiusBtn
                        color: Tokens.surface1
                        border.width: 1
                        border.color: instructionsArea.activeFocus ? Tokens.accent : Tokens.hairline

                        Basic.ScrollView {
                            anchors.fill: parent
                            anchors.margins: 6
                            clip: true

                            Basic.TextArea {
                                id: instructionsArea
                                text: root.customInstructions
                                wrapMode: TextEdit.Wrap
                                color: Tokens.foreground
                                font.family: Tokens.sansFamily
                                font.pixelSize: Tokens.fontBodySmall
                                background: null
                                onTextChanged: root.customInstructions = text
                            }
                        }
                    }
                }

                // Active Narrowing-Only Runtime Grants
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: Tokens.spaceXs

                    Text {
                        textFormat: Text.PlainText
                        text: qsTr("ACTIVE SCOPE GRANTS (NARROWING-ONLY)")
                        color: Tokens.inkMeta
                        font.family: Tokens.monoFamily
                        font.pixelSize: Tokens.fontMicro
                        font.weight: Font.Bold
                        font.letterSpacing: 0.8
                    }

                    Text {
                        visible: !root.activeGrants || root.activeGrants.length === 0
                        textFormat: Text.PlainText
                        text: qsTr("No active runtime scope grants.")
                        color: Tokens.mutedText
                        font.family: Tokens.sansFamily
                        font.pixelSize: Tokens.fontCaption
                    }

                    Repeater {
                        model: root.activeGrants

                        Rectangle {
                            id: grantRow
                            required property var modelData
                            Layout.fillWidth: true
                            implicitHeight: grantRowLayout.implicitHeight + 12
                            radius: Tokens.radiusRow
                            color: Tokens.surface1
                            border.width: 1
                            border.color: Tokens.hairline

                            RowLayout {
                                id: grantRowLayout
                                anchors.fill: parent
                                anchors.margins: 6
                                spacing: Tokens.spaceSm

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 2

                                    RowLayout {
                                        spacing: 6

                                        Text {
                                            textFormat: Text.PlainText
                                            text: Sanitize.plainText(String(grantRow.modelData.grantId || ""), 48)
                                            color: Tokens.foreground
                                            font.family: Tokens.monoFamily
                                            font.pixelSize: Tokens.fontCaption
                                            font.weight: Font.DemiBold
                                        }

                                        PillBadge {
                                            text: Sanitize.plainText(String(grantRow.modelData.trustTier || "T1"), 8)
                                            variant: "showrunner"
                                            compact: true
                                        }
                                    }

                                    Text {
                                        Layout.fillWidth: true
                                        textFormat: Text.PlainText
                                        text: Sanitize.plainText(
                                            String(grantRow.modelData.subjectId || "")
                                            + " · "
                                            + (Array.isArray(grantRow.modelData.scopes) ? grantRow.modelData.scopes.join(", ") : ""),
                                            160
                                        )
                                        color: Tokens.inkMeta
                                        font.family: Tokens.monoFamily
                                        font.pixelSize: Tokens.fontMicro
                                        elide: Text.ElideRight
                                    }
                                }

                                ActionButton {
                                    implicitHeight: Tokens.px(26)
                                    leftPadding: Tokens.spaceSm
                                    rightPadding: Tokens.spaceSm
                                    variant: "danger"
                                    text: qsTr("Revoke")
                                    onClicked: {
                                        const gid = String(grantRow.modelData.grantId || "")
                                        if (root.profileStore && typeof root.profileStore.revokeGrant === "function") {
                                            root.profileStore.revokeGrant(gid)
                                        }
                                        root.revokeGrantRequested(gid)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Footer actions
        RowLayout {
            Layout.fillWidth: true
            spacing: Tokens.spaceSm

            ActionButton {
                Layout.fillWidth: true
                variant: "primary"
                enabled: instructionsArea.text.length <= 4096
                text: qsTr("Save Profile")
                onClicked: {
                    const patch = root.buildPatch()
                    if (root.profileStore && typeof root.profileStore.updateProfile === "function") {
                        root.profileStore.updateProfile(patch)
                    }
                    root.saveRequested(patch)
                }
            }

            ActionButton {
                variant: "subtle"
                text: qsTr("Close")
                onClicked: root.closeRequested()
            }
        }
    }
}
