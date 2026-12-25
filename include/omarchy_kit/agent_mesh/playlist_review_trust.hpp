// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/peer_admission_policy.hpp"
#include "omarchy_kit/agent_mesh/runtime_grant_store.hpp"

#include <QList>
#include <optional>

namespace OmarchyKit::AgentMesh {

enum class ReviewOperation {
    Stage, LoadCopy, Decline, Cancel, Undo, OpenCopy, InspectState, ImportProject, UndoProject,
    LoadAndOpenProject, UndoBatch
};

// Resolve afresh from trusted host state, never the message or its accompanying receipt.
// lockDir is the trusted host's private shield directory. The host must report
// the effective privacy tier including any additional workstation-level shield.
// Pin the co-signer's public PEM whenever using a hybrid signer.
struct ReviewContext {
    QString peerDid, peerKeyB64, issuerDid, issuerKeyB64;
    QString operatorId, contextId, lockDir;
    // The exact item ID stays local. Only its UTF-8 SHA-256 enters the signed scope.
    QString exportSha256, itemId;
    QByteArray peerMlDsa65PubPem;
    qint64 playlistRevision = 0;
    bool sameHost = false;
    bool contextVisible = false;
    Core::PrivacyTier hostTier = Core::PrivacyTier::LocalOnly;
    Core::PrivacyTier threadTier = Core::PrivacyTier::LocalOnly;
    Core::PrivacyTier messageTier = Core::PrivacyTier::LocalOnly;
};

struct ReviewAccess {
    QString principal, operatorId, grantId, payloadSha256;
    qint64 expiresUtcMs = 0;
    qint64 playlistRevision = 0;
};

// Only the local issuer may mint a root grant. Keep its ID for this exact
// playlist revision and its explicitly allowed operations (up to 24 hours).
std::optional<RuntimeGrant> mintReviewGrant(
    const QByteArray &wire, const ReviewContext &context, const QList<ReviewOperation> &operations,
    RuntimeGrantStore &grants, const Crypto::ReceiptSigner &issuer, qint64 ttlMs, QString *error = nullptr);

std::optional<Crypto::TrustBundle> signReviewOperation(
    const QByteArray &wire, const ReviewContext &context, const RuntimeGrant &grant,
    ReviewOperation operation, const Crypto::ReceiptSigner &peer, QString *error = nullptr);

// Require an explicit playlist_handoff admission with QuarantineUntrusted.
// Recheck on each access and before committing an effect. Verification may be
// repeated. The recipient must enforce one-shot consent and durable replay
// protection separately. Success grants no file access or execution authority.
std::optional<ReviewAccess> verifyReviewOperation(
    const QByteArray &wire, const ReviewContext &context, const QString &grantId,
    ReviewOperation operation, const Crypto::TrustBundle &receipt,
    PeerAdmissionPolicyStore &policies, RuntimeGrantStore &grants, QString *error = nullptr);

} // namespace OmarchyKit::AgentMesh
