// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_handoff_inbox.hpp"

namespace OmarchyKit::AgentMesh {

std::optional<MeshHandoffInboxEntry> MeshHandoffInboxEntry::fromPlaylistBytes(
    const QByteArray &bytes, const HandoffInboxRecipient &recipient,
    TaintLatch &turnTaint, QString *errorOut
) {
    const auto handoff = Crypto::PlaylistHandoffV1::fromJsonBytes(bytes, errorOut, recipient.host);
    if (!handoff) return std::nullopt;
    if (handoff->targetApp != recipient.appId || handoff->targetAgent != recipient.agentId) {
        if (errorOut) *errorOut = QStringLiteral("playlist_handoff recipient mismatch");
        return std::nullopt;
    }

    // No receipt or DID has been verified here. Never invent one from metadata.
    turnTaint.observe(ContextTaintLevel::UntrustedQuarantined);
    return MeshHandoffInboxEntry{
        .handoffId = handoff->handoffId,
        .sourceApp = handoff->sourceApp,
        .sourceAgent = handoff->sourceAgent,
        .targetApp = handoff->targetApp,
        .targetAgent = handoff->targetAgent,
        .specialistIntent = handoff->specialistIntent,
        .intentBrief = handoff->intentBrief,
        .cubicleThreadId = handoff->cubicleThreadId,
        .handoverUri = handoff->handoverUri,
        .playlistId = handoff->playlist.id,
        .playlistTitle = handoff->playlist.title,
        .playlistDescription = handoff->playlist.description,
        .itemCount = handoff->playlist.itemCount,
        .totalBytes = handoff->playlist.totalBytes,
    };
}

} // namespace OmarchyKit::AgentMesh
