// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/taint_latch.hpp"
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

namespace OmarchyKit::AgentMesh {

// Supply these from trusted recipient state, never from a mesh message.
struct HandoffInboxRecipient {
    QString appId;
    QString agentId;
    Crypto::PlaylistHandoffHost host = Crypto::PlaylistHandoffHost::Unspecified;
};

// A quarantined, display-only view of one playlist. Keep paths, destinations,
// item data and raw payloads out of this projection even on the same host.
// Parsing neither admits a peer nor verifies a receipt or grants file access.
struct MeshHandoffInboxEntry {
    static constexpr bool untrusted = true;
    QString handoffId, sourceApp, sourceAgent, targetApp, targetAgent;
    QString specialistIntent, intentBrief;
    std::optional<QString> cubicleThreadId, handoverUri;
    QString playlistId, playlistTitle;
    std::optional<QString> playlistDescription;
    qint64 itemCount = 0;
    qint64 totalBytes = 0;

    // Pass the original payload bytes before decoding into a JSON object.
    static std::optional<MeshHandoffInboxEntry> fromPlaylistBytes(
        const QByteArray &bytes, const HandoffInboxRecipient &recipient,
        TaintLatch &turnTaint, QString *errorOut = nullptr);
};

} // namespace OmarchyKit::AgentMesh
