// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/action_gate.hpp"
#include "omarchy_kit/core/peer_provenance.hpp"
#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>

namespace OmarchyKit::AgentMesh {

struct DoorRegistration {
    QString doorId;      // Unique door ID (e.g. "door_...")
    QString appId;       // e.g. "omarchy-rocks", "squircle", "open-creator-studio", "auris", "cli"
    QString windowClass; // Hyprland window class
    QString surfaceKind = QStringLiteral("desktop_app"); // "desktop_app" | "overlay" | "cli"
    qint64 pid = -1;
    uint64_t pidfdInode = 0;
    uint64_t startTimeTicks = 0;
    bool isTrustedUiScope = false;
    bool supportsTier1 = true;
    bool supportsTier2 = true; // Forced false for surfaceKind == "cli"
    qint64 registeredAtMs = 0;
    qint64 lastHeartbeatMs = 0;
    qint64 ttlMs = 30000;
    // Local presentation instance. Never taken from request fields or exported by door.list.
    QString epoch;
    qint64 attendedAtMs = 0;
    QStringList supportedActions;
    bool requiresSquircleReview = false;

    QJsonObject toJson() const;
};

struct ActiveWindowInfo {
    bool available = false;
    qint64 pid = -1;
    QString windowClass;
};

struct DoorSelectRequest {
    GateTier tier = GateTier::ExceptionGate;
    QString originApp;
    QString targetApp;
    QString lockDir;
    Core::PrivacyTier activePrivacyTier = Core::PrivacyTier::Standard;
    bool existenceHidden = false;
    bool allowCliFallbackForTier1 = false;
    QString preference; // Empty uses the system route. Named applications and follow are strict.
    QString onlyApp;
    QString actionKind;
    bool isSquircleReview = false;
    bool isBrowserApproval = false;
};

struct DoorSelectionResult {
    bool ok = false;
    QString errorCode; // e.g. "approval_routing_privacy_blocked", "no_eligible_door"
    QString reason;
    QString selectionReason; // "focused_window" | "origin_app" | "fallback_overlay" | "cli_tier1_fallback"
    std::optional<DoorRegistration> door;

    QJsonObject toJson() const;
};

// Active-Door Presence Registry for HITL approval routing:
// - Tracks ephemeral live Trusted UI doors (desktop apps & overlays) and optional Tier-1-only CLI doors.
// - Priority selection: focused Hyprland window (PID/class) -> originating app -> fallback overlay
//   -> CLI fallback (Tier 1 SessionBatchGrant ONLY; NEVER Tier 2 ExceptionGate).
// - Privacy Hard-Stop: hard-refuses with `approval_routing_privacy_blocked` when context is
//   `local_only`, `existence_hidden`, or privacy shield lockDir is active-local_only/unreadable.
class DoorPresenceRegistry {
public:
    static constexpr qint64 kDefaultDoorTtlMs = 30000;
    static constexpr qint64 kMinDoorTtlMs = 5000;
    static constexpr qint64 kMaxDoorTtlMs = 300000;

    using ActiveWindowProvider = std::function<ActiveWindowInfo()>;
    using PidAliveFn = std::function<bool(qint64 pid, uint64_t expectedStartTimeTicks)>;
    using ClockMsFn = std::function<qint64()>;

    explicit DoorPresenceRegistry(
        ActiveWindowProvider activeWindowProvider = {},
        PidAliveFn pidAliveFn = {},
        ClockMsFn clockMsFn = {}
    );

    void setActiveWindowProvider(ActiveWindowProvider provider);
    void setPidAliveFn(PidAliveFn fn);
    void setClockMsFn(ClockMsFn fn);

    static bool isPidAliveDefault(qint64 pid, uint64_t expectedStartTimeTicks = 0);

    std::optional<DoorRegistration> registerDoor(
        const DoorRegistration &reg,
        const Core::PeerProvenance &peer,
        QString *errorOut = nullptr
    );

    bool heartbeat(
        const QString &doorId,
        const Core::PeerProvenance &peer,
        qint64 ttlMs = 0,
        QString *errorOut = nullptr
    );

    bool unregister(
        const QString &doorId,
        const Core::PeerProvenance &peer,
        QString *errorOut = nullptr
    );

    std::optional<DoorRegistration> getDoor(const QString &doorId);
    QVector<DoorRegistration> listDoors(bool pruneStale = true);
    int pruneStaleDoors();
    void clear();
    bool recordAttention(const QString &doorId, const Core::PeerProvenance &peer);

    DoorSelectionResult selectActiveDoor(const DoorSelectRequest &req);

private:
    qint64 nowMsLocked() const;
    int pruneStaleLocked(qint64 nowMs);
    static bool isOverlayDoor(const DoorRegistration &d);
    static bool isDoorEligibleForTier(const DoorRegistration &d, GateTier tier, bool allowCli);

    mutable std::mutex mutex_;
    ActiveWindowProvider activeWindowProvider_;
    PidAliveFn pidAliveFn_;
    ClockMsFn clockMsFn_;
    QHash<QString, DoorRegistration> doors_;
};

} // namespace OmarchyKit::AgentMesh
