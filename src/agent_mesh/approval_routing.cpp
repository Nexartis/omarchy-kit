// SPDX-License-Identifier: MIT
#include "approval_routing.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"

#include <algorithm>
#include <utility>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace Routing {

namespace {

const QStringList kReviewActions = {
    QStringLiteral("playlist:review:stage"),
    QStringLiteral("playlist:review:load-copy"),
    QStringLiteral("playlist:review:open-copy"),
    QStringLiteral("playlist:review:load-and-open-project"),
};

const QStringList kBrowserApprovalActions = {
    QStringLiteral("browser:scope:grant"),
    QStringLiteral("browser:action:exception"),
};

bool isVerifiedInstalledBinary(const QString &exePath) {
    if (exePath.isEmpty() || !exePath.startsWith(QLatin1Char('/'))
        || exePath.endsWith(QStringLiteral(" (deleted)"))
        || exePath.startsWith(QStringLiteral("memfd:"))
        || exePath.contains(QStringLiteral("/memfd:"))
        || QDir::cleanPath(exePath) != exePath) {
        return false;
    }
    const QStringList segments = exePath.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (segments.isEmpty() || segments.contains(QStringLiteral("..")) || segments.contains(QStringLiteral("."))) {
        return false;
    }
    QStringList prefixes = {
        QStringLiteral("/usr/bin/"),
        QStringLiteral("/opt/voyager/bin/"),
    };
    const QString homeClean = QDir::cleanPath(QDir::homePath());
    if (!homeClean.isEmpty() && homeClean.startsWith(QLatin1Char('/')) && homeClean != QLatin1String("/")) {
        prefixes.append(homeClean + QStringLiteral("/.local/bin/"));
    }
    QString matchedPrefix;
    for (const QString &p : prefixes) {
        if (exePath.startsWith(p)) {
            const QString rem = exePath.mid(p.size());
            if (!rem.isEmpty() && !rem.contains(QLatin1Char('/'))) {
                matchedPrefix = p;
                break;
            }
        }
    }
    if (matchedPrefix.isEmpty()) return false;
    QString dirPath = matchedPrefix;
    if (dirPath.endsWith(QLatin1Char('/'))) dirPath.chop(1);
    struct stat dirSt {};
    if (::lstat(QFile::encodeName(dirPath).constData(), &dirSt) != 0
        || !S_ISDIR(dirSt.st_mode)
        || (dirSt.st_uid != 0 && dirSt.st_uid != ::geteuid())
        || (dirSt.st_mode & 0022) != 0) {
        return false;
    }
    struct stat st {};
    return ::lstat(QFile::encodeName(exePath).constData(), &st) == 0
        && S_ISREG(st.st_mode)
        && (st.st_uid == 0 || st.st_uid == ::geteuid())
        && (st.st_mode & 0022) == 0;
}

bool permittedKeys(const QJsonObject &params, const QStringList &keys) {
    for (auto it = params.constBegin(); it != params.constEnd(); ++it) {
        if (!keys.contains(it.key())) return false;
    }
    return true;
}

bool isDestination(const QString &name, const QVector<DoorRegistration> &doors) {
    return std::any_of(doors.begin(), doors.end(), [&](const auto &d) {
        return d.isTrustedUiScope && d.appId == name && (d.supportsTier1 || d.supportsTier2);
    });
}

} // namespace

QString application(const Core::PeerProvenance &peer) {
    if (!peer.verified || !peer.isTrustedUiScope || peer.pid <= 0 || !peer.startTimeTicks
        || peer.isBrowserOrigin || peer.isSandboxProcess || peer.exePath.isEmpty()) return {};
    const auto base = QFileInfo(peer.exePath).fileName();
    if (base == QLatin1String("voyager-approvals")) return QStringLiteral("auris");
    // A generic shell or scripting host cannot claim the identity of a dedicated presenter.
    if (base == QLatin1String("omarchy-rocks") || base == QLatin1String("squircle")
        || base == QLatin1String("open-creator-studio") || base == QLatin1String("showrunner-media-studio")) {
        return base;
    }
    return {};
}

QString requesterApplication(
    const Core::PeerProvenance &peer,
    const QStringList &extraBrowserRequesterBinaries
) {
    const QString trustedApp = application(peer);
    if (!trustedApp.isEmpty()) {
        return trustedApp;
    }
    if (!peer.verified || peer.pid <= 0 || !peer.startTimeTicks
        || peer.isBrowserOrigin || peer.isSandboxProcess || peer.exePath.isEmpty()) {
        return {};
    }
    const QString base = QFileInfo(peer.exePath).fileName();
    if (base == QLatin1String("omarchy-browserd") && isVerifiedInstalledBinary(peer.exePath)) {
        return QStringLiteral("omarchy-browserd");
    }
    // Test-only opt-in requester binary override (empty in production).
    if (!extraBrowserRequesterBinaries.isEmpty() && extraBrowserRequesterBinaries.contains(base)) {
        struct stat st {};
        if (::lstat(QFile::encodeName(peer.exePath).constData(), &st) == 0
            && S_ISREG(st.st_mode)
            && (st.st_uid == 0 || st.st_uid == ::geteuid())
            && (st.st_mode & 0022) == 0) {
            return QStringLiteral("omarchy-browserd");
        }
    }
    return {};
}

bool configureDoor(DoorRegistration &door, const Core::PeerProvenance &peer, const QJsonObject &params) {
    const auto app = application(peer);
    if (app.isEmpty() || app != door.appId) return false;
    if (app == QLatin1String("auris")) {
        if (door.surfaceKind != QLatin1String("overlay")) return false;
        door.requiresSquircleReview = true;
    } else if (door.surfaceKind != QLatin1String("desktop_app")) {
        return false;
    }
    if (params.contains(QStringLiteral("supported_actions"))) {
        const auto list = params.value(QStringLiteral("supported_actions"));
        if (!list.isArray() || list.toArray().size() > 64) return false;
        for (const auto &value : list.toArray()) {
            const auto action = value.toString();
            const bool allowedAurisAction = kReviewActions.contains(action) || kBrowserApprovalActions.contains(action);
            if (action.isEmpty() || action.size() > 128 || door.supportedActions.contains(action)
                || (door.requiresSquircleReview && !allowedAurisAction)) return false;
            door.supportedActions.append(action);
        }
        if (door.supportedActions.isEmpty() && (door.supportsTier1 || door.supportsTier2)) return false;
    }
    if (app == QLatin1String("auris")) {
        // Tier 2 ExceptionGate on auris is strictly gated to explicit browser:action:exception support.
        if (door.supportsTier2 && !door.supportedActions.contains(QStringLiteral("browser:action:exception"))) {
            return false;
        }
    }
    return !door.requiresSquircleReview || (!door.supportsTier1 && !door.supportsTier2) || !door.supportedActions.isEmpty();
}

bool isSquircleReview(const ApprovalRequestRow &row, const QString &requesterApp) {
    static const QRegularExpression workflow(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    return requesterApp == QLatin1String("squircle")
        && row.originApp == QLatin1String("squircle") && row.originAgent == QLatin1String("nabu")
        && row.gateTier == QLatin1String("session_batch_grant")
        && row.targetApp == QLatin1String("squircle") && row.targetAgent == QLatin1String("nabu")
        && row.audience == QLatin1String("squircle:nabu") && row.riskClass == QLatin1String("write")
        && row.maxOps == 1 && workflow.match(row.workflowId).hasMatch() && Crypto::isLowerHex64(row.txnContextHash)
        && kReviewActions.contains(row.actionKind) && row.scopes == QStringList{row.actionKind};
}

bool isBrowserApproval(const ApprovalRequestRow &row, const QString &requesterApp) {
    static const QRegularExpression workflow(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    if (requesterApp != QLatin1String("omarchy-browserd")
        || row.originApp != QLatin1String("omarchy-browserd")
        || row.targetApp != QLatin1String("omarchy-browserd")
        || row.targetAgent != QLatin1String("broker")
        || row.audience != QLatin1String("omarchy-browserd:broker")
        || !workflow.match(row.workflowId).hasMatch()
        || !Crypto::isLowerHex64(row.txnContextHash)
        || row.scopes != QStringList{row.actionKind}) {
        return false;
    }
    if (row.actionKind == QLatin1String("browser:scope:grant")) {
        return row.gateTier == QLatin1String("session_batch_grant")
            && row.riskClass == QLatin1String("write")
            && row.maxOps >= 1 && row.maxOps <= 500;
    }
    if (row.actionKind == QLatin1String("browser:action:exception")) {
        return row.gateTier == QLatin1String("exception_gate")
            && (row.riskClass == QLatin1String("publish") || row.riskClass == QLatin1String("destructive"))
            && row.maxOps == 1;
    }
    return false;
}

} // namespace Routing

bool MeshDaemon::isCurrentPresenter(const ApprovalRequestRow &row, const ApprovalPresentation &binding,
                                    const Core::PeerProvenance &peer) {
    const auto door = doorRegistry_.getDoor(row.routedDoorId);
    if (!door || door->epoch != binding.epoch || door->appId != row.routedDoorApp
        || door->pid != peer.pid || door->startTimeTicks != peer.startTimeTicks
        || door->appId != Routing::application(peer) || !door->isTrustedUiScope
        || row.contextId != options_.activeContextId) return false;
    const auto policy = store_.approvalPolicy(row.contextId);
    return policy && (policy->onlyApp.isEmpty() || policy->onlyApp == door->appId);
}

QJsonObject MeshDaemon::handleApprovalRouting(const QString &method, const QJsonValue &id,
                                              const QJsonObject &p, const Core::PeerProvenance &peer) {
    using namespace Routing;
    const auto deny = [&](const QString &message) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, message);
    };
    const auto invalid = [&]() {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid_routing_parameters"));
    };
    const auto app = application(peer);
    if (app.isEmpty()) return deny(QStringLiteral("trusted_presenter_required"));
    const auto context = options_.activeContextId;
    const auto now = QDateTime::currentMSecsSinceEpoch();
    if (method == QLatin1String("door.attend")) {
        const auto doorId = p.value(QStringLiteral("door_id")).toString();
        const auto door = doorRegistry_.getDoor(doorId);
        if (!door || door->appId != app || !doorRegistry_.recordAttention(doorId, peer)) {
            return deny(QStringLiteral("attention_unverified"));
        }
        return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("ok"), true}});
    }
    auto policy = store_.approvalPolicy(context);
    if (!policy) return deny(QStringLiteral("approval_policy_unavailable"));
    const auto doors = doorRegistry_.listDoors();
    if (method == QLatin1String("approval.inbox")) {
        if (!permittedKeys(p, {"context_id"}) || p.value("context_id") != context) return invalid();
        QJsonArray eligible;
        for (const auto &d : doors) {
            if (!d.isTrustedUiScope || (!d.supportsTier1 && !d.supportsTier2)) continue;
            eligible.append(QJsonObject{
                {QStringLiteral("door_id"), d.doorId},
                {QStringLiteral("door_instance"), d.epoch},
                {QStringLiteral("app_id"), d.appId},
                {QStringLiteral("supports_tier1"), d.supportsTier1},
                {QStringLiteral("supports_tier2"), d.supportsTier2},
            });
        }
        constexpr int cap = 100;
        auto pending = store_.pendingApprovals(context, now, cap + 1);
        if (!pending) return deny(QStringLiteral("approval_inbox_unavailable"));
        const bool truncated = pending->size() > cap;
        if (truncated) pending->removeLast();
        return Core::makeJsonRpcResult(id, QJsonObject{
            {QStringLiteral("schema"), QStringLiteral("omarchy.approval-inbox/v2")},
            {QStringLiteral("context_id"), context},
            {QStringLiteral("default_app"), policy->defaultApp},
            {QStringLiteral("only_app"), policy->onlyApp},
            {QStringLiteral("action_apps"), policy->actionApps},
            {QStringLiteral("revision"), policy->revision},
            {QStringLiteral("doors"), eligible},
            {QStringLiteral("pending"), *pending},
            {QStringLiteral("truncated"), truncated},
        });
    }
    // Operator writes must originate from a live, authenticated native window in this exact context.
    if (p.value(QStringLiteral("context_id")).toString() != context
        || std::none_of(doors.begin(), doors.end(), [&](const auto &d) {
            return d.appId == app && d.isTrustedUiScope && d.pid == peer.pid
                && d.startTimeTicks == peer.startTimeTicks;
        })) return deny(QStringLiteral("active_operator_door_required"));
    if (method == QLatin1String("approval.preferences")) {
        if (!permittedKeys(p, {"revision","context_id","default_app","only_app","action_apps"})
            || !p.value(QStringLiteral("default_app")).isString()) return invalid();
        if (p.value(QStringLiteral("revision")).toInt(-1) != policy->revision) {
            return deny(QStringLiteral("approval_policy_changed"));
        }
        auto target = [&](const QString &next, const QString &previous, bool follow) {
            return next.isEmpty() || (follow && next == QLatin1String("follow"))
                || next == previous || isDestination(next, doors);
        };
        const auto choice = p.value(QStringLiteral("default_app")).toString();
        if (!target(choice, policy->defaultApp, true)) return invalid();
        policy->defaultApp = choice;
        if (p.contains(QStringLiteral("only_app"))) {
            const auto only = p.value(QStringLiteral("only_app"));
            if (!only.isString() || !target(only.toString(), policy->onlyApp, false)) return invalid();
            policy->onlyApp = only.toString();
        }
        if (p.contains(QStringLiteral("action_apps"))) {
            const auto rules = p.value(QStringLiteral("action_apps"));
            if (!rules.isObject() || rules.toObject().size() > 64) return invalid();
            const auto actions = rules.toObject();
            static const QRegularExpression key(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"));
            for (auto it = actions.begin(); it != actions.end(); ++it) {
                const auto next = it.value().toString();
                if (!key.match(it.key()).hasMatch() || next.isEmpty()
                    || !target(next, policy->actionApps.value(it.key()).toString(), true)) return invalid();
            }
            policy->actionApps = actions;
        }
        if (!policy->onlyApp.isEmpty()) {
            const auto allowed = [&](const QString &appId) {
                return appId.isEmpty() || appId == QLatin1String("follow") || appId == policy->onlyApp;
            };
            if (!allowed(policy->defaultApp)) return invalid();
            for (const auto &value : std::as_const(policy->actionApps)) {
                if (!allowed(value.toString())) return invalid();
            }
        }
        if (!store_.saveApprovalPolicy(context, *policy, now)) {
            return deny(QStringLiteral("approval_policy_conflict"));
        }
        const QJsonObject result{{QStringLiteral("ok"), true}, {QStringLiteral("revision"), policy->revision + 1}};
        store_.appendOplog(context, method, app, QStringLiteral("updated"), {}, result, signer_.get());
        return Core::makeJsonRpcResult(id, result);
    }
    if (method != QLatin1String("approval.move") ||
        !permittedKeys(p, {"context_id","approval_id","generation","door_id","door_instance"})) return invalid();
    const auto row = store_.getApprovalRequest(p.value(QStringLiteral("approval_id")).toString());
    const auto door = doorRegistry_.getDoor(p.value(QStringLiteral("door_id")).toString());
    const auto generation = p.value(QStringLiteral("generation")).toInteger(-1);
    if (!row || row->contextId != context || row->status != QLatin1String("pending") || row->expiresAtMs <= now
        || !door || !door->isTrustedUiScope || door->epoch != p.value(QStringLiteral("door_instance")).toString()
        || (!policy->onlyApp.isEmpty() && policy->onlyApp != door->appId)
        || (row->gateTier == QLatin1String("session_batch_grant") ? !door->supportsTier1 : !door->supportsTier2)
        || (!door->supportedActions.isEmpty() && !door->supportedActions.contains(row->actionKind))) {
        return deny(QStringLiteral("approval_destination_unavailable"));
    }
    const auto binding = store_.approvalPresentation(row->approvalId);
    if (!binding || !binding->movable || generation != binding->generation
        || (door->requiresSquircleReview && !isSquircleReview(*row, binding->requesterApp) && !isBrowserApproval(*row, binding->requesterApp))
        || !actionGate_->transferApproval(*row, generation, door->doorId, door->appId, door->epoch)) {
        return deny(QStringLiteral("approval_presentation_changed"));
    }
    const QJsonObject result{{QStringLiteral("ok"), true}, {QStringLiteral("generation"), generation + 1}};
    store_.appendOplog(context, method, row->approvalId, QStringLiteral("moved"), {},
                       QJsonObject{{QStringLiteral("actor"), app}, {QStringLiteral("app"), door->appId},
                                   {QStringLiteral("generation"), generation + 1}}, signer_.get());
    return Core::makeJsonRpcResult(id, result);
}

} // namespace OmarchyKit::AgentMesh
