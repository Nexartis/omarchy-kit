// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/action_gate.hpp"
#include "omarchy_kit/agent_mesh/agents_dir_projection.hpp"
#include "omarchy_kit/agent_mesh/door_presence_registry.hpp"
#include "omarchy_kit/agent_mesh/peer_admission_policy.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/agent_mesh/runtime_grant_store.hpp"
#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/core/health_v2.hpp"
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"
#include "omarchy_kit/crypto/device_identity.hpp"
#include "omarchy_kit/crypto/peer_key_store.hpp"

#include <QObject>
#include <QLockFile>
#include <QString>
#include <QStringList>

#include <map>
#include <memory>
#include <mutex>

namespace OmarchyKit::AgentMesh {

struct MeshDaemonOptions {
    QString socketPath; // Empty = $OMARCHY_MESH_SOCK or /run/user/$UID/omarchy/mesh.sock
    QString dbPath;     // Empty = $XDG_STATE_HOME/omarchy-meshd/mesh.db
    QString lockDir;    // Empty = /run/user/$UID/omarchy/privacy-shield.d
    QString agentsDir;  // Empty = $XDG_CONFIG_HOME/omarchy/agents.d
    QString identityDir;
    QString activeContextId = QStringLiteral("personal");
    Core::PrivacyTier activePrivacyTier = Core::PrivacyTier::Standard;
    bool existenceHidden = false;
    QString encryptionKeyHex;
    QStringList extraTrustedUiBinaries;
    QStringList extraBrowserRequesterBinaries;
    bool requireTrustedUiForShieldDisable = true;
};

// Local-only headless mesh broker backing `omarchy-meshd`.
// Supports systemd PosixListenFds activation (`mesh`) or standalone 0600 AF_UNIX socket,
// PeerProvenance verification, PrivacyShieldLock toggling, privacy.status (matching
// spec/vectors/privacy_status_rpc.json 1:1), mesh.send/poll/threads, grants.*,
// ActionGate challenges, and HealthV2.
class MeshDaemon : public QObject {
    Q_OBJECT

public:
    explicit MeshDaemon(QObject *parent = nullptr);
    ~MeshDaemon() override;

    bool start(const MeshDaemonOptions &options, QString *errorOut = nullptr);
    void stop();

    bool isRunning() const;
    QString socketPath() const;
    QString lockDir() const { return options_.lockDir; }

    SqliteStore &store() { return store_; }
    RuntimeGrantStore &grants() { return *grantStore_; }
    PeerAdmissionPolicyStore &admissionPolicies() { return *admissionStore_; }
    ActionGate &actionGate() { return *actionGate_; }
    DoorPresenceRegistry &doorRegistry() { return doorRegistry_; }
    Crypto::PeerKeyStore &peerKeyStore() { return *peerKeyStore_; }
    const Crypto::ReceiptSigner *signer() const { return signer_.get(); }

    Core::HealthV2Report healthReport() const;
    QJsonObject dispatchRpc(
        const QString &method,
        const QJsonValue &params,
        const QJsonValue &id,
        const Core::PeerProvenance &peer
    );

private:
    QJsonObject handlePrivacyStatus(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handlePrivacyShieldEnable(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handlePrivacyShieldDisable(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleMeshSend(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleMeshReceiveEnvelope(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleMeshPoll(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleMeshAck(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleMeshThreads(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleMeshAdmissionUpsert(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleGrantsMint(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleGrantsVerify(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleGrantsRevoke(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleGrantsList(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleGateChallenge(const QJsonValue &id, const QJsonObject &params);
    QJsonObject handleGateList(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleGateResolve(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleDoorRegister(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleDoorHeartbeat(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleDoorUnregister(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleDoorList(const QJsonValue &id);
    QJsonObject handleApprovalCreate(const QJsonValue &id, const QJsonObject &params,
                                     const Core::PeerProvenance &peer, bool movable);
    QJsonObject handleApprovalPoll(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleApprovalResolve(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleApprovalStatus(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer);
    QJsonObject handleApprovalRouting(const QString &method, const QJsonValue &id, const QJsonObject &params,
                                      const Core::PeerProvenance &peer);
    bool isCurrentPresenter(const ApprovalRequestRow &row, const ApprovalPresentation &binding,
                            const Core::PeerProvenance &peer);
    // Serialize compare-and-set moves against decision, polling and door lifecycle changes.
    std::mutex routingMutex_;
    QJsonObject handleAgentsCard(const QJsonValue &id);
    bool isApprovalRoutingPrivacyBlocked(QString *reasonOut = nullptr) const;

    MeshDaemonOptions options_;
    QString bootId_;
    std::unique_ptr<QLockFile> ownership_;
    SqliteStore store_;
    std::unique_ptr<Crypto::DeviceIdentity> deviceIdentity_;
    std::unique_ptr<Crypto::ReceiptSigner> signer_;
    std::unique_ptr<RuntimeGrantStore> grantStore_;
    std::unique_ptr<PeerAdmissionPolicyStore> admissionStore_;
    std::unique_ptr<ActionGate> actionGate_;
    DoorPresenceRegistry doorRegistry_;
    std::unique_ptr<Crypto::PeerKeyStore> peerKeyStore_;
    std::unique_ptr<Core::UnixJsonRpcServer> rpcServer_;
    std::map<QString, std::unique_ptr<PrivacyShieldLock>> heldLocks_;
    QString cachedAgentsCardKey_;
    QJsonObject cachedAgentsCard_;
    bool running_ = false;
};

} // namespace OmarchyKit::AgentMesh
