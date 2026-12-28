// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/door_presence_registry.hpp"

#include <QStringList>

namespace OmarchyKit::AgentMesh::Routing {

QString application(const Core::PeerProvenance &peer);
QString requesterApplication(
    const Core::PeerProvenance &peer,
    const QStringList &extraBrowserRequesterBinaries = {}
);
bool configureDoor(DoorRegistration &door, const Core::PeerProvenance &peer, const QJsonObject &params);
bool isSquircleReview(const ApprovalRequestRow &row, const QString &requesterApp);
bool isBrowserApproval(const ApprovalRequestRow &row, const QString &requesterApp);

} // namespace OmarchyKit::AgentMesh::Routing
