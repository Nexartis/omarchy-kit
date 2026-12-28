// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/door_presence_registry.hpp"

#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/core/hyprland_ipc.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QRegularExpression>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

bool isValidDoorToken(const QString &s, int maxLen = 128) {
    static const QRegularExpression re(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    return !s.isEmpty() && s.size() <= maxLen && re.match(s).hasMatch();
}

bool isValidSurfaceKind(const QString &kind) {
    return kind == QLatin1String("desktop_app")
        || kind == QLatin1String("overlay")
        || kind == QLatin1String("cli");
}

ActiveWindowInfo defaultActiveWindow() {
    ActiveWindowInfo info;
    Core::HyprlandIpc ipc;
    if (!ipc.isAvailable()) {
        return info;
    }
    const QJsonObject win = ipc.activeWindow();
    if (win.isEmpty()) {
        return info;
    }
    const qint64 pid = win.value(QStringLiteral("pid")).toInteger(-1);
    const QString cls = win.value(QStringLiteral("class")).toString().trimmed();
    if (pid > 0 || !cls.isEmpty()) {
        info.available = true;
        info.pid = pid;
        info.windowClass = cls;
    }
    return info;
}

bool readProcStat(qint64 pid, char *stateOut, uint64_t *startTimeTicksOut) {
    if (pid <= 0) {
        return false;
    }
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QByteArray raw = f.read(4096);
    const int rparen = raw.lastIndexOf(')');
    if (rparen < 0 || rparen + 2 >= raw.size()) {
        return false;
    }
    const QList<QByteArray> parts = raw.mid(rparen + 2).trimmed().split(' ');
    // parts[0] = field 3 (state), parts[19] = field 22 (starttime)
    if (parts.size() < 20 || parts.at(0).isEmpty()) {
        return false;
    }
    bool ok = false;
    const quint64 ticks = parts.at(19).toULongLong(&ok);
    if (!ok) {
        return false;
    }
    if (stateOut) {
        *stateOut = parts.at(0).at(0);
    }
    if (startTimeTicksOut) {
        *startTimeTicksOut = static_cast<uint64_t>(ticks);
    }
    return true;
}

} // namespace

QJsonObject DoorRegistration::toJson() const {
    return QJsonObject{
        {QStringLiteral("door_id"), doorId},
        {QStringLiteral("app_id"), appId},
        {QStringLiteral("window_class"), windowClass},
        {QStringLiteral("surface_kind"), surfaceKind},
        {QStringLiteral("pid"), pid},
        {QStringLiteral("pidfd_inode"), QString::number(pidfdInode)},
        {QStringLiteral("start_time_ticks"), QString::number(startTimeTicks)},
        {QStringLiteral("is_trusted_ui_scope"), isTrustedUiScope},
        {QStringLiteral("supports_tier1"), supportsTier1},
        {QStringLiteral("supports_tier2"), supportsTier2},
        {QStringLiteral("registered_at_ms"), registeredAtMs},
        {QStringLiteral("last_heartbeat_ms"), lastHeartbeatMs},
        {QStringLiteral("ttl_ms"), ttlMs},
    };
}

QJsonObject DoorSelectionResult::toJson() const {
    QJsonObject obj{
        {QStringLiteral("ok"), ok},
        {QStringLiteral("error_code"), errorCode},
        {QStringLiteral("reason"), reason},
        {QStringLiteral("selection_reason"), selectionReason},
    };
    if (door.has_value()) {
        obj.insert(QStringLiteral("door"), door->toJson());
    }
    return obj;
}

DoorPresenceRegistry::DoorPresenceRegistry(
    ActiveWindowProvider activeWindowProvider,
    PidAliveFn pidAliveFn,
    ClockMsFn clockMsFn
)
    : activeWindowProvider_(std::move(activeWindowProvider)),
      pidAliveFn_(std::move(pidAliveFn)),
      clockMsFn_(std::move(clockMsFn)) {
    if (!activeWindowProvider_) {
        activeWindowProvider_ = &defaultActiveWindow;
    }
    if (!pidAliveFn_) {
        pidAliveFn_ = &DoorPresenceRegistry::isPidAliveDefault;
    }
    if (!clockMsFn_) {
        clockMsFn_ = []() { return QDateTime::currentMSecsSinceEpoch(); };
    }
}

void DoorPresenceRegistry::setActiveWindowProvider(ActiveWindowProvider provider) {
    std::lock_guard<std::mutex> lock(mutex_);
    activeWindowProvider_ = provider ? std::move(provider) : ActiveWindowProvider(&defaultActiveWindow);
}

void DoorPresenceRegistry::setPidAliveFn(PidAliveFn fn) {
    std::lock_guard<std::mutex> lock(mutex_);
    pidAliveFn_ = fn ? std::move(fn) : PidAliveFn(&DoorPresenceRegistry::isPidAliveDefault);
}

void DoorPresenceRegistry::setClockMsFn(ClockMsFn fn) {
    std::lock_guard<std::mutex> lock(mutex_);
    clockMsFn_ = fn ? std::move(fn) : ClockMsFn([]() { return QDateTime::currentMSecsSinceEpoch(); });
}

bool DoorPresenceRegistry::isPidAliveDefault(qint64 pid, uint64_t expectedStartTimeTicks) {
    if (pid <= 0) {
        return false;
    }
    if (::kill(static_cast<pid_t>(pid), 0) != 0 && errno != EPERM) {
        return false;
    }
    char state = '\0';
    uint64_t ticks = 0;
    if (!readProcStat(pid, &state, &ticks)) {
        return false;
    }
    if (state == 'Z' || state == 'X') {
        return false;
    }
    if (expectedStartTimeTicks > 0 && ticks != expectedStartTimeTicks) {
        return false;
    }
    return true;
}

qint64 DoorPresenceRegistry::nowMsLocked() const {
    return clockMsFn_();
}

int DoorPresenceRegistry::pruneStaleLocked(qint64 nowMs) {
    int removed = 0;
    for (auto it = doors_.begin(); it != doors_.end();) {
        const DoorRegistration &d = it.value();
        const bool expired = (d.ttlMs > 0 && nowMs - d.lastHeartbeatMs >= d.ttlMs);
        const bool dead = !pidAliveFn_(d.pid, d.startTimeTicks);
        if (expired || dead) {
            it = doors_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

bool DoorPresenceRegistry::isOverlayDoor(const DoorRegistration &d) {
    if (d.surfaceKind == QLatin1String("overlay")) {
        return true;
    }
    const QString app = d.appId.toLower();
    return app == QLatin1String("auris")
        || app == QLatin1String("auris-mail")
        || app == QLatin1String("voyager")
        || app == QLatin1String("voyager-mail")
        || app == QLatin1String("quickshell")
        || app == QLatin1String("qs");
}

bool DoorPresenceRegistry::isDoorEligibleForTier(const DoorRegistration &d, GateTier tier, bool allowCli) {
    if (tier == GateTier::ExceptionGate) {
        // Tier 2 ExceptionGate ALWAYS requires Trusted UI non-CLI surface.
        return d.isTrustedUiScope && d.supportsTier2 && d.surfaceKind != QLatin1String("cli");
    }
    if (tier == GateTier::SessionBatchGrant) {
        if (!d.supportsTier1) {
            return false;
        }
        if (d.surfaceKind == QLatin1String("cli")) {
            return allowCli;
        }
        return d.isTrustedUiScope;
    }
    return false;
}

std::optional<DoorRegistration> DoorPresenceRegistry::registerDoor(
    const DoorRegistration &reg,
    const Core::PeerProvenance &peer,
    QString *errorOut
) {
    auto fail = [&](const QString &msg) -> std::optional<DoorRegistration> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };

    if (!peer.verified || peer.isSandboxProcess || peer.isBrowserOrigin || peer.pid <= 0) {
        return fail(QStringLiteral("door_registration_peer_denied"));
    }

    const QString appId = reg.appId.trimmed();
    if (!isValidDoorToken(appId, 64)) {
        return fail(QStringLiteral("invalid_door_app_id"));
    }

    const QString surface = reg.surfaceKind.trimmed().isEmpty()
        ? QStringLiteral("desktop_app")
        : reg.surfaceKind.trimmed().toLower();
    if (!isValidSurfaceKind(surface)) {
        return fail(QStringLiteral("invalid_door_surface_kind"));
    }

    // Desktop & overlay doors MUST hold kernel-verified Trusted UI provenance.
    if (surface != QLatin1String("cli") && !peer.isTrustedUiScope) {
        return fail(QStringLiteral("door_trusted_ui_required"));
    }

    QString doorId = reg.doorId.trimmed();
    if (doorId.isEmpty()) {
        doorId = QStringLiteral("door_") + QString::fromLatin1(Crypto::randomBytes(10).toHex());
    } else if (!isValidDoorToken(doorId, 128)) {
        return fail(QStringLiteral("invalid_door_id"));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = nowMsLocked();
    pruneStaleLocked(now);

    if (const auto existing = doors_.constFind(doorId); existing != doors_.constEnd()) {
        // Prevent hijacking another live process's doorId.
        if (existing->pid != peer.pid || existing->startTimeTicks != peer.startTimeTicks) {
            return fail(QStringLiteral("door_id_owned_by_another_process"));
        }
    }

    DoorRegistration stored;
    stored.doorId = doorId;
    stored.appId = appId;
    stored.windowClass = reg.windowClass.trimmed().isEmpty() ? appId : reg.windowClass.trimmed().left(128);
    stored.surfaceKind = surface;
    stored.pid = peer.pid;
    stored.pidfdInode = peer.pidfdInode;
    stored.startTimeTicks = peer.startTimeTicks;
    stored.isTrustedUiScope = (surface == QLatin1String("cli")) ? false : peer.isTrustedUiScope;
    stored.supportsTier1 = reg.supportsTier1;
    stored.supportsTier2 = (surface == QLatin1String("cli")) ? false : (reg.supportsTier2 && peer.isTrustedUiScope);
    stored.supportedActions = reg.supportedActions;
    stored.requiresSquircleReview = reg.requiresSquircleReview;
    stored.epoch = QString::fromLatin1(Crypto::randomBytes(16).toHex());
    stored.registeredAtMs = now;
    stored.lastHeartbeatMs = now;
    stored.ttlMs = std::clamp(reg.ttlMs > 0 ? reg.ttlMs : kDefaultDoorTtlMs, kMinDoorTtlMs, kMaxDoorTtlMs);

    doors_.insert(stored.doorId, stored);
    return stored;
}

bool DoorPresenceRegistry::heartbeat(
    const QString &doorId,
    const Core::PeerProvenance &peer,
    qint64 ttlMs,
    QString *errorOut
) {
    if (!peer.verified || peer.isSandboxProcess || peer.isBrowserOrigin) {
        if (errorOut) *errorOut = QStringLiteral("door_peer_denied");
        return false;
    }
    const QString did = doorId.trimmed();
    if (did.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("door_id_required");
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = nowMsLocked();
    pruneStaleLocked(now);
    auto it = doors_.find(did);
    if (it == doors_.end()) {
        if (errorOut) *errorOut = QStringLiteral("door_not_found");
        return false;
    }
    if (it->pid != peer.pid || it->startTimeTicks != peer.startTimeTicks) {
        if (errorOut) *errorOut = QStringLiteral("door_ownership_mismatch");
        return false;
    }
    it->lastHeartbeatMs = now;
    if (ttlMs > 0) {
        it->ttlMs = std::clamp(ttlMs, kMinDoorTtlMs, kMaxDoorTtlMs);
    }
    return true;
}

bool DoorPresenceRegistry::unregister(
    const QString &doorId,
    const Core::PeerProvenance &peer,
    QString *errorOut
) {
    if (!peer.verified || peer.isSandboxProcess || peer.isBrowserOrigin) {
        if (errorOut) *errorOut = QStringLiteral("door_peer_denied");
        return false;
    }
    const QString did = doorId.trimmed();
    if (did.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("door_id_required");
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = doors_.find(did);
    if (it == doors_.end()) {
        if (errorOut) *errorOut = QStringLiteral("door_not_found");
        return false;
    }
    const bool sameOwner = (it->pid == peer.pid)
        && it->startTimeTicks == peer.startTimeTicks;
    if (!sameOwner) {
        if (errorOut) *errorOut = QStringLiteral("door_ownership_mismatch");
        return false;
    }
    doors_.erase(it);
    return true;
}

std::optional<DoorRegistration> DoorPresenceRegistry::getDoor(const QString &doorId) {
    std::lock_guard<std::mutex> lock(mutex_);
    pruneStaleLocked(nowMsLocked());
    const auto it = doors_.constFind(doorId.trimmed());
    if (it == doors_.constEnd()) {
        return std::nullopt;
    }
    return *it;
}

QVector<DoorRegistration> DoorPresenceRegistry::listDoors(bool pruneStale) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (pruneStale) {
        pruneStaleLocked(nowMsLocked());
    }
    QVector<DoorRegistration> out;
    out.reserve(doors_.size());
    for (auto it = doors_.constBegin(); it != doors_.constEnd(); ++it) {
        out.append(it.value());
    }
    std::sort(out.begin(), out.end(), [](const DoorRegistration &a, const DoorRegistration &b) {
        if (a.lastHeartbeatMs != b.lastHeartbeatMs) {
            return a.lastHeartbeatMs > b.lastHeartbeatMs;
        }
        return a.doorId < b.doorId;
    });
    return out;
}

int DoorPresenceRegistry::pruneStaleDoors() {
    std::lock_guard<std::mutex> lock(mutex_);
    return pruneStaleLocked(nowMsLocked());
}

void DoorPresenceRegistry::clear() {
    std::lock_guard lock(mutex_);
    doors_.clear();
}

bool DoorPresenceRegistry::recordAttention(const QString &doorId, const Core::PeerProvenance &peer) {
    ActiveWindowProvider provider;
    {
        std::lock_guard lock(mutex_);
        provider = activeWindowProvider_;
    }
    const auto active = provider ? provider() : ActiveWindowInfo{};
    if (!peer.verified || !peer.isTrustedUiScope || peer.isSandboxProcess || peer.isBrowserOrigin
        || !active.available || active.pid != peer.pid || active.pid <= 0 || !peer.startTimeTicks) {
        return false;
    }
    std::lock_guard lock(mutex_);
    const auto now = nowMsLocked();
    pruneStaleLocked(now);
    auto it = doors_.find(doorId);
    if (it == doors_.end() || it->pid != peer.pid || it->startTimeTicks != peer.startTimeTicks
        || !it->isTrustedUiScope) {
        return false;
    }
    it->attendedAtMs = now;
    return true;
}

DoorSelectionResult DoorPresenceRegistry::selectActiveDoor(const DoorSelectRequest &req) {
    DoorSelectionResult res;
    auto refusePrivacy = [&](const QString &reason) -> DoorSelectionResult {
        res.ok = false;
        res.errorCode = QStringLiteral("approval_routing_privacy_blocked");
        res.reason = reason;
        return res;
    };

    // PRIVACY HARD-STOP (fail-closed): local_only, existence_hidden, or unreadable/local_only shield dir
    // MUST refuse cross-app approval routing before touching any door metadata!
    if (req.activePrivacyTier == Core::PrivacyTier::LocalOnly) {
        return refusePrivacy(QStringLiteral("Active context is local_only; approval routing refused"));
    }
    if (req.existenceHidden) {
        return refusePrivacy(QStringLiteral("Active context is existence_hidden; approval routing refused"));
    }
    const QString lockDir = req.lockDir.trimmed();
    if (lockDir.isEmpty()
        || !QDir::isAbsolutePath(lockDir)
        || lockDir != QDir::cleanPath(lockDir)
        || lockDir.contains(QChar::Null)) {
        return refusePrivacy(QStringLiteral("Privacy shield lock directory invalid or unspecified; refusing fail-closed"));
    }
    struct stat dirSt {};
    if (::lstat(QFile::encodeName(lockDir).constData(), &dirSt) != 0
        || S_ISLNK(dirSt.st_mode)
        || !S_ISDIR(dirSt.st_mode)
        || dirSt.st_uid != ::geteuid()
        || (dirSt.st_mode & 0777) != 0700) {
        return refusePrivacy(QStringLiteral("Privacy shield lock directory missing, symlinked, or not 0700 owned by current user; refusing fail-closed"));
    }
    const LockDirInspection insp = PrivacyShieldLock::inspectLockDir(lockDir, /*unlinkStale=*/true);
    if (insp.dirInvalidOrUnreadable || !insp.errors.isEmpty()) {
        return refusePrivacy(QStringLiteral("Privacy shield lock directory invalid or unreadable; refusing fail-closed"));
    }
    for (const ActiveShieldLockInfo &lk : insp.activeLocks) {
        if (Core::parsePrivacyTier(lk.tier) == Core::PrivacyTier::LocalOnly) {
            return refusePrivacy(QStringLiteral("Active local_only privacy shield lock blocks approval routing"));
        }
    }

    if (req.tier != GateTier::SessionBatchGrant && req.tier != GateTier::ExceptionGate) {
        res.ok = false;
        res.errorCode = QStringLiteral("invalid_gate_tier");
        res.reason = QStringLiteral("Door routing requires SessionBatchGrant or ExceptionGate tier");
        return res;
    }

    // Fetch active window outside registry mutex so IPC cannot stall concurrent heartbeats.
    ActiveWindowProvider winProvider;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        winProvider = activeWindowProvider_;
    }
    const ActiveWindowInfo activeWin = winProvider ? winProvider() : ActiveWindowInfo{};

    std::lock_guard<std::mutex> lock(mutex_);
    const qint64 now = nowMsLocked();
    pruneStaleLocked(now);

    QVector<DoorRegistration> liveDoors;
    liveDoors.reserve(doors_.size());
    for (auto it = doors_.constBegin(); it != doors_.constEnd(); ++it) {
        if (it->requiresSquircleReview && !req.isSquircleReview && !req.isBrowserApproval) continue;
        if (!it->supportedActions.isEmpty() && !it->supportedActions.contains(req.actionKind)) continue;
        liveDoors.append(it.value());
    }
    if (!req.preference.isEmpty() || !req.onlyApp.isEmpty()) {
        // The verified host signals a user gesture while focused. A heartbeat never extends attention.
        const auto recent = [now](const DoorRegistration &d) {
            return d.attendedAtMs > 0 && now >= d.attendedAtMs && now - d.attendedAtMs < kDefaultDoorTtlMs
                ? d.attendedAtMs : qint64(0);
        };
        std::sort(liveDoors.begin(), liveDoors.end(), [&](const DoorRegistration &a, const DoorRegistration &b) {
            if (recent(a) != recent(b)) return recent(a) > recent(b);
            return a.doorId < b.doorId;
        });
        const bool follow = req.preference == QLatin1String("follow");
        for (const auto &d : liveDoors) {
            if (!isDoorEligibleForTier(d, req.tier, false)
                || (!req.onlyApp.isEmpty() && d.appId != req.onlyApp)
                || (follow ? recent(d) == 0 : (!req.preference.isEmpty() && d.appId != req.preference))) {
                continue;
            }
            res.ok = true;
            res.selectionReason = follow ? QStringLiteral("operator_attention") : QStringLiteral("operator_preference");
            res.door = d;
            return res;
        }
        res.errorCode = QStringLiteral("no_eligible_door");
        res.reason = QStringLiteral("No available door matches the operator policy");
        return res;
    }
    std::sort(liveDoors.begin(), liveDoors.end(), [](const DoorRegistration &a, const DoorRegistration &b) {
        if (a.lastHeartbeatMs != b.lastHeartbeatMs) {
            return a.lastHeartbeatMs > b.lastHeartbeatMs;
        }
        return a.doorId < b.doorId;
    });

    // 1. Currently focused Hyprland window (PID match first, then window class / appId match)
    if (activeWin.available) {
        if (activeWin.pid > 0) {
            for (const auto &d : liveDoors) {
                if (isDoorEligibleForTier(d, req.tier, /*allowCli=*/false) && d.pid == activeWin.pid) {
                    res.ok = true;
                    res.selectionReason = QStringLiteral("focused_window");
                    res.door = d;
                    return res;
                }
            }
        }
        if (!activeWin.windowClass.isEmpty()) {
            for (const auto &d : liveDoors) {
                if (isDoorEligibleForTier(d, req.tier, /*allowCli=*/false)
                    && (d.windowClass.compare(activeWin.windowClass, Qt::CaseInsensitive) == 0
                        || d.appId.compare(activeWin.windowClass, Qt::CaseInsensitive) == 0)) {
                    res.ok = true;
                    res.selectionReason = QStringLiteral("focused_window");
                    res.door = d;
                    return res;
                }
            }
        }
    }

    // 2. Originating app door (if registered & alive)
    const QString origin = req.originApp.trimmed();
    if (!origin.isEmpty()) {
        for (const auto &d : liveDoors) {
            if (isDoorEligibleForTier(d, req.tier, /*allowCli=*/false)
                && d.appId.compare(origin, Qt::CaseInsensitive) == 0) {
                res.ok = true;
                res.selectionReason = QStringLiteral("origin_app");
                res.door = d;
                return res;
            }
        }
    }

    // 3. Fallback desktop overlay door (auris / voyager / quickshell)
    for (const auto &d : liveDoors) {
        if (isDoorEligibleForTier(d, req.tier, /*allowCli=*/false) && isOverlayDoor(d)) {
            res.ok = true;
            res.selectionReason = QStringLiteral("fallback_overlay");
            res.door = d;
            return res;
        }
    }

    // 4. Interactive CLI fallback (Tier 1 SessionBatchGrant ONLY when explicitly opted in; NEVER Tier 2!)
    if (req.tier == GateTier::SessionBatchGrant && req.allowCliFallbackForTier1) {
        for (const auto &d : liveDoors) {
            if (d.surfaceKind == QLatin1String("cli") && isDoorEligibleForTier(d, req.tier, /*allowCli=*/true)) {
                res.ok = true;
                res.selectionReason = QStringLiteral("cli_tier1_fallback");
                res.door = d;
                return res;
            }
        }
    }

    res.ok = false;
    res.errorCode = QStringLiteral("no_eligible_door");
    res.reason = (req.tier == GateTier::ExceptionGate)
        ? QStringLiteral("No live Trusted UI door registered for Tier 2 ExceptionGate")
        : QStringLiteral("No live eligible door registered for Tier 1 SessionBatchGrant");
    return res;
}

} // namespace OmarchyKit::AgentMesh
