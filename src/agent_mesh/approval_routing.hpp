// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/door_presence_registry.hpp"

namespace OmarchyKit::AgentMesh::Routing {

QString application(const Core::PeerProvenance &peer);
bool configureDoor(DoorRegistration &door, const Core::PeerProvenance &peer, const QJsonObject &params);
bool isSquircleReview(const ApprovalRequestRow &row, const QString &requesterApp);

} // namespace OmarchyKit::AgentMesh::Routing
