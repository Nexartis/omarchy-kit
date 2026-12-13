// SPDX-License-Identifier: MIT
import QtQuick

// Canonical 5-tier bottom-right corner flow controller:
// - Tier 0: Hidden | Tier 1: Beacon | Tier 2: Whisper Pill | Tier 3: Full Rail | Tier 4: Drawer
// - Honors pinnedTier, fullscreen/zen leanBackGuard, wheelHeld manual override,
//   and bottom-right clearance arbitration across surfaces.
Item {
    id: controller

    property int tier: 1
    property int pinnedTier: 0          // 0 = unpinned, 1..4 = floor tier
    property bool caught: false
    property int flowDirection: 0       // +1 expanding, -1 minimizing, 0 resting

    property bool wakeZoneHovered: false
    property bool primaryHovered: false
    property bool drawerHovered: false
    property bool typingInDrawer: false

    property bool fullscreenMode: false
    property bool zenMode: false
    property bool playing: false
    property bool launchStageActive: false
    property bool wheelHeld: false      // Manual operator override holds current steering

    property int edgeGap: Tokens.edgeGap
    property string ownerTag: "primary"
    property real secondaryReservedWidth: 0
    property real secondaryReservedHeight: 0

    readonly property bool hovered: wakeZoneHovered || primaryHovered || drawerHovered
    readonly property bool drawerOpen: tier >= 4
    readonly property bool isDimmedWhisper: tier === 2 && !primaryHovered && !caught && pinnedTier < 2
    readonly property bool leanBackGuardActive: (fullscreenMode || zenMode) && playing && pinnedTier < 2
    readonly property real bottomRightClearance: edgeGap + (secondaryReservedWidth > 0 ? (secondaryReservedWidth + 8) : 0)

    signal tierChangedByUser(int newTier)
    signal drawerCloseRequested()
    signal drawerOpenRequested()
    signal wheelHoldChanged(bool held)

    function setTierSmooth(nextTier: int, dir: int): void {
        var floorTier = Math.max(0, Math.min(4, pinnedTier))
        var target = Math.max(floorTier, Math.min(4, nextTier))
        if (target === tier) {
            return
        }
        flowDirection = dir
        tier = target
        flowSettleTimer.restart()
        if (target < 4) {
            drawerCloseRequested()
        }
    }

    function wakeFromActivity() {
        if (tier === 0) {
            setTierSmooth(Math.max(1, pinnedTier), 1)
        }
        restartRecedeTimerIfIdle()
    }

    function catchAtCurrentTier() {
        caught = true
        flowDirection = 0
        dwellTimer.stop()
        recedeTimer.stop()
        tierChangedByUser(tier)
    }

    function openToDrawer() {
        caught = true
        flowDirection = 1
        tier = 4
        dwellTimer.stop()
        recedeTimer.stop()
        drawerOpenRequested()
    }

    function collapseFromDrawer() {
        if (pinnedTier >= 4) {
            pinnedTier = 3
        }
        caught = false
        setTierSmooth(Math.max(3, pinnedTier), -1)
        restartRecedeTimerIfIdle()
    }

    function togglePinCurrentTier() {
        if (pinnedTier === tier && pinnedTier > 0) {
            pinnedTier = 0
            caught = false
            restartRecedeTimerIfIdle()
        } else {
            pinnedTier = Math.max(1, tier)
            caught = true
            dwellTimer.stop()
            recedeTimer.stop()
        }
    }

    function engageWheelHold() {
        if (!wheelHeld) {
            wheelHeld = true
            recedeTimer.stop()
            wheelHoldChanged(true)
        }
    }

    function releaseWheelHold() {
        if (wheelHeld) {
            wheelHeld = false
            wheelHoldChanged(false)
            restartRecedeTimerIfIdle()
        }
    }

    function arbitrateCorner(desiredTier: int, requesterTag: string): bool {
        if (requesterTag && requesterTag !== ownerTag && wheelHeld) {
            return false
        }
        if (wheelHeld && desiredTier < tier) {
            return false
        }
        if (leanBackGuardActive && !primaryHovered && desiredTier > 1) {
            setTierSmooth(1, 1)
            return true
        }
        setTierSmooth(desiredTier, desiredTier >= tier ? 1 : -1)
        return true
    }

    function restartRecedeTimerIfIdle() {
        if (hovered || typingInDrawer || caught || wheelHeld) {
            recedeTimer.stop()
            return
        }
        var floorTier = pinnedTier > 0 ? pinnedTier : 0
        if (tier <= floorTier) {
            recedeTimer.stop()
            return
        }
        if (tier === 4) {
            recedeTimer.interval = 4400
        } else if (tier === 3) {
            recedeTimer.interval = 2600
        } else if (tier === 2) {
            recedeTimer.interval = 4200
        } else {
            recedeTimer.interval = playing ? 5800 : 12000
        }
        recedeTimer.restart()
    }

    onHoveredChanged: {
        if (hovered) {
            recedeTimer.stop()
            if (tier === 0) {
                setTierSmooth(Math.max(1, pinnedTier), 1)
            }
            if (tier === 1) {
                if (!leanBackGuardActive || primaryHovered) {
                    dwellTimer.interval = Tokens.dwellPrimaryMs
                    dwellTimer.restart()
                }
            } else if (tier === 2 && !caught) {
                dwellTimer.interval = Tokens.dwellSecondaryMs
                dwellTimer.restart()
            }
        } else {
            dwellTimer.stop()
            if (pinnedTier === 0 && tier < 4 && !wheelHeld) {
                caught = false
            }
            restartRecedeTimerIfIdle()
        }
    }

    onPrimaryHoveredChanged: {
        if (primaryHovered && tier === 1 && !dwellTimer.running) {
            dwellTimer.interval = Tokens.dwellPrimaryMs
            dwellTimer.restart()
        }
    }

    onTypingInDrawerChanged: {
        if (typingInDrawer) {
            recedeTimer.stop()
        } else {
            restartRecedeTimerIfIdle()
        }
    }

    onPlayingChanged: restartRecedeTimerIfIdle()

    Timer {
        id: dwellTimer
        repeat: false
        onTriggered: {
            if (!controller.hovered) {
                return
            }
            if (controller.tier === 1) {
                if (controller.leanBackGuardActive && !controller.primaryHovered) {
                    return
                }
                controller.setTierSmooth(2, 1)
                dwellTimer.interval = Tokens.dwellSecondaryMs
                dwellTimer.restart()
            } else if (controller.tier === 2) {
                controller.setTierSmooth(3, 1)
            }
        }
    }

    Timer {
        id: recedeTimer
        repeat: false
        onTriggered: {
            if (controller.hovered || controller.typingInDrawer || controller.caught || controller.wheelHeld) {
                return
            }
            var floorTier = controller.pinnedTier > 0 ? controller.pinnedTier : 0
            if (controller.tier <= floorTier) {
                return
            }
            if (controller.tier === 4) {
                controller.setTierSmooth(3, -1)
            } else if (controller.tier === 3) {
                controller.setTierSmooth(2, -1)
            } else if (controller.tier === 2) {
                controller.setTierSmooth(1, -1)
            } else if (controller.tier === 1 && !controller.launchStageActive && controller.playing) {
                controller.setTierSmooth(0, -1)
            } else if (controller.tier === 1 && (controller.fullscreenMode || controller.zenMode)) {
                controller.setTierSmooth(0, -1)
            }
            controller.restartRecedeTimerIfIdle()
        }
    }

    Timer {
        id: flowSettleTimer
        interval: Tokens.flowSettleMs
        repeat: false
        onTriggered: controller.flowDirection = 0
    }
}
