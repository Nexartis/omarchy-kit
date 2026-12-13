// SPDX-License-Identifier: MIT
import QtQuick

// Accumulates Wayland/libinput fractional pixelDelta and discrete angleDelta
// wheel events into crisp step triggers without jitter.
Item {
    id: root

    property real pixelStep: 48.0
    property real angleStep: 120.0
    property bool invertDirection: false
    property bool acceptHorizontal: false
    property int resetAfterMs: 360

    property real accumulatedY: 0.0
    property real accumulatedX: 0.0

    signal stepTriggered(int stepsY, int stepsX)
    signal rawWheel(real deltaX, real deltaY)

    function reset() {
        accumulatedY = 0.0
        accumulatedX = 0.0
        decayTimer.stop()
    }

    function feedWheel(pixelX, pixelY, angleX, angleY) {
        var normY = 0.0
        var normX = 0.0
        if (Math.abs(pixelY) > 0.001 || Math.abs(pixelX) > 0.001) {
            normY = pixelY / Math.max(1.0, pixelStep)
            normX = pixelX / Math.max(1.0, pixelStep)
        } else {
            normY = angleY / Math.max(1.0, angleStep)
            normX = angleX / Math.max(1.0, angleStep)
        }
        if (invertDirection) {
            normY = -normY
            normX = -normX
        }

        rawWheel(normX, normY)
        accumulatedY += normY
        if (acceptHorizontal) {
            accumulatedX += normX
        }
        decayTimer.restart()

        var stepsY = 0
        while (accumulatedY >= 1.0) {
            stepsY += 1
            accumulatedY -= 1.0
        }
        while (accumulatedY <= -1.0) {
            stepsY -= 1
            accumulatedY += 1.0
        }

        var stepsX = 0
        if (acceptHorizontal) {
            while (accumulatedX >= 1.0) {
                stepsX += 1
                accumulatedX -= 1.0
            }
            while (accumulatedX <= -1.0) {
                stepsX -= 1
                accumulatedX += 1.0
            }
        }

        if (stepsY !== 0 || stepsX !== 0) {
            stepTriggered(stepsY, stepsX)
        }
    }

    Timer {
        id: decayTimer
        interval: root.resetAfterMs
        repeat: false
        onTriggered: {
            root.accumulatedY = 0.0
            root.accumulatedX = 0.0
        }
    }

    WheelHandler {
        id: handler
        acceptedDevices: PointerDevice.Mouse | PointerDevice.TouchPad
        onWheel: function(event) {
            root.feedWheel(event.pixelDelta.x, event.pixelDelta.y, event.angleDelta.x, event.angleDelta.y)
            event.accepted = true
        }
    }
}
