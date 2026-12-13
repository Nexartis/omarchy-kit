// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic as Basic
import QtQuick.Layouts
import "Sanitize.js" as Sanitize

// Benign MCP Form / URL Inline Elicitation Surface.
// Visually distinct from ExceptionGateSheet (calm accent-blue card, no security exception ring).
GlassPanel {
    id: root

    property string elicitationId: ""
    property string mode: "form" // "form" | "url"
    property string title: qsTr("Agent Input Requested")
    property string message: ""
    property var requestedSchema: ({})
    property string url: ""
    property var formValues: ({})
    property bool busy: false

    signal responded(string elicitationId, string action, var content)
    signal openUrlRequested(string url)

    readonly property string safeUrlDisplay: Sanitize.safeDisplayUrl(url)
    readonly property var schemaFields: {
        const props = (requestedSchema && requestedSchema.properties) ? requestedSchema.properties : ({})
        const reqList = (requestedSchema && Array.isArray(requestedSchema.required)) ? requestedSchema.required : []
        const out = []
        const forbidden = ["password", "passphrase", "api_key", "apikey", "access_token", "secret", "credential", "private_key"]
        for (const key in props) {
            if (!Object.prototype.hasOwnProperty.call(props, key)) continue
            const low = String(key).toLowerCase()
            const spec = props[key] || ({})
            const fmt = String(spec.format || "").toLowerCase()
            let blocked = (fmt === "password")
            for (let i = 0; i < forbidden.length; ++i) {
                if (low.indexOf(forbidden[i]) >= 0) blocked = true
            }
            if (blocked) continue
            out.push({
                key: String(key),
                title: Sanitize.plainText(spec.title || key, 80),
                description: Sanitize.plainText(spec.description || "", 160),
                type: String(spec.type || "string"),
                required: reqList.indexOf(key) >= 0,
                defaultValue: spec["default"] !== undefined ? String(spec["default"]) : ""
            })
        }
        return out
    }

    function setFieldValue(key: string, val: string): void {
        const copy = Object.assign({}, formValues)
        copy[key] = val
        formValues = copy
    }

    implicitWidth: 416
    implicitHeight: mainCol.implicitHeight + 36
    width: implicitWidth
    height: implicitHeight
    cornerRadius: Tokens.cardRadius > 0 ? Tokens.cardRadius : 12
    fillColor: Tokens.glassFillStrong
    borderColor: Qt.rgba(Tokens.skyColor.r, Tokens.skyColor.g, Tokens.skyColor.b, 0.36)

    ColumnLayout {
        id: mainCol
        anchors.fill: parent
        anchors.margins: 18
        spacing: Tokens.spaceMd

        RowLayout {
            Layout.fillWidth: true
            spacing: Tokens.spaceSm

            PillBadge {
                text: root.mode === "url" ? qsTr("URL INPUT") : qsTr("FORM INPUT")
                variant: "showrunner"
            }

            Text {
                Layout.fillWidth: true
                textFormat: Text.PlainText
                text: Sanitize.plainText(root.title, 120)
                color: Tokens.foreground
                font.family: Tokens.sansFamily
                font.pixelSize: Tokens.fontSubtitle
                font.weight: Font.DemiBold
                elide: Text.ElideRight
            }
        }

        Text {
            visible: root.message.length > 0
            Layout.fillWidth: true
            textFormat: Text.PlainText
            text: Sanitize.plainText(root.message, 480)
            color: Tokens.secondaryText
            font.family: Tokens.sansFamily
            font.pixelSize: Tokens.fontBodySmall
            wrapMode: Text.Wrap
        }

        // URL mode surface
        Rectangle {
            visible: root.mode === "url"
            Layout.fillWidth: true
            implicitHeight: urlCol.implicitHeight + 16
            radius: Tokens.radiusRow
            color: Tokens.surface1
            border.width: 1
            border.color: Tokens.hairline

            ColumnLayout {
                id: urlCol
                anchors.fill: parent
                anchors.margins: 8
                spacing: 6

                Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    text: root.safeUrlDisplay.length > 0 ? root.safeUrlDisplay : qsTr("Invalid or unsupported URL")
                    color: root.safeUrlDisplay.length > 0 ? Tokens.skyColor : Tokens.liveColor
                    font.family: Tokens.monoFamily
                    font.pixelSize: Tokens.fontCaption
                    elide: Text.ElideMiddle
                }

                ActionButton {
                    visible: root.safeUrlDisplay.length > 0
                    variant: "subtle"
                    text: qsTr("Open Link")
                    onClicked: root.openUrlRequested(root.safeUrlDisplay)
                }
            }
        }

        // Form mode dynamic fields
        ColumnLayout {
            visible: root.mode === "form"
            Layout.fillWidth: true
            spacing: Tokens.spaceSm

            Repeater {
                model: root.schemaFields

                ColumnLayout {
                    id: fieldDelegate
                    required property var modelData
                    Layout.fillWidth: true
                    spacing: 4

                    Text {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: fieldDelegate.modelData.title + (fieldDelegate.modelData.required ? " *" : "")
                        color: Tokens.secondaryText
                        font.family: Tokens.sansFamily
                        font.pixelSize: Tokens.fontCaption
                        font.weight: Font.Medium
                    }

                    Basic.TextField {
                        id: fieldInput
                        Layout.fillWidth: true
                        implicitHeight: 34
                        text: fieldDelegate.modelData.defaultValue
                        placeholderText: fieldDelegate.modelData.description
                        color: Tokens.foreground
                        font.family: Tokens.sansFamily
                        font.pixelSize: Tokens.fontBodySmall
                        background: Rectangle {
                            radius: Tokens.controlRadius > 0 ? Tokens.controlRadius : 6
                            color: Tokens.surface1
                            border.width: 1
                            border.color: fieldInput.activeFocus ? Tokens.skyColor : Tokens.hairline
                        }
                        onTextChanged: root.setFieldValue(fieldDelegate.modelData.key, text)
                        Component.onCompleted: {
                            if (fieldDelegate.modelData.defaultValue.length > 0) {
                                root.setFieldValue(fieldDelegate.modelData.key, fieldDelegate.modelData.defaultValue)
                            }
                        }
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Tokens.spaceSm

            ActionButton {
                Layout.fillWidth: true
                variant: "primary"
                enabled: !root.busy && (root.mode !== "url" || root.safeUrlDisplay.length > 0)
                text: qsTr("Submit")
                onClicked: root.responded(root.elicitationId, "accept", root.mode === "form" ? root.formValues : ({}))
            }

            ActionButton {
                variant: "subtle"
                enabled: !root.busy
                text: qsTr("Decline")
                onClicked: root.responded(root.elicitationId, "decline", ({}))
            }

            ActionButton {
                variant: "ghost"
                enabled: !root.busy
                text: qsTr("Cancel")
                onClicked: root.responded(root.elicitationId, "cancel", ({}))
            }
        }
    }
}
