// SPDX-License-Identifier: MIT
#include "approval_routing.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"

#include <algorithm>
#include <utility>
#include <QDateTime>
#include <QFileInfo>
#include <QRegularExpression>

namespace OmarchyKit::AgentMesh {

namespace Routing {

namespace {

const QStringList kReviewActions = {
    QStringLiteral("playlist:review:stage"),
    QStringLiteral("playlist:review:load-copy"),
    QStringLiteral("playlist:review:open-copy"),
    QStringLiteral("playlist:review:load-and-open-project"),
};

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

bool configureDoor(DoorRegistration &door, const Core::PeerProvenance &peer, const QJsonObject &params) {
    const auto app = application(peer);
    if (app.isEmpty() || app != door.appId) return false;
    if (app == QLatin1String("auris")) {
        // The dedicated viewer currently implements a strict subset of Tier 1.
        if (door.supportsTier2 || door.surfaceKind != QLatin1String("overlay")) return false;
        door.requiresSquircleReview = true;
    } else if (door.surfaceKind != QLatin1String("desktop_app")) {
        return false;
    }
    if (params.contains(QStringLiteral("supported_actions"))) {
        const auto list = params.value(QStringLiteral("supported_actions"));
        if (!list.isArray() || list.toArray().size() > 64) return false;
        for (const auto &value : list.toArray()) {
            const auto action = value.toString();
            if (action.isEmpty() || action.size() > 128 || door.supportedActions.contains(action)
                || (door.requiresSquircleReview && !kReviewActions.contains(action))) return false;
            door.supportedActions.append(action);
        }
        if (door.supportedActions.isEmpty() && (door.supportsTier1 || door.supportsTier2)) return false;
    }
    return !door.requiresSquircleReview || !door.supportsTier1 || !door.supportedActions.isEmpty();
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
        || (door->requiresSquircleReview && !isSquircleReview(*row, binding->requesterApp))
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
