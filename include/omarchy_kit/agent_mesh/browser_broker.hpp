// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/browser_scope.hpp"
#include "omarchy_kit/agent_mesh/loopback_ws_bridge.hpp"
#include "omarchy_kit/agent_mesh/mesh_client.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/agent_mesh/taint_latch.hpp"
#include "omarchy_kit/core/health_v2.hpp"
#include "omarchy_kit/core/peer_provenance.hpp"
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"
#include "omarchy_kit/crypto/device_identity.hpp"
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QHash>
#include <QLockFile>
#include <QObject>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <memory>
#include <vector>

namespace OmarchyKit::AgentMesh {

struct BrowserBrokerOptions {
    QString socketPath;      // Default: $OMARCHY_BROWSER_SOCK or /run/user/$UID/omarchy/browser.sock
    QString meshSocketPath;  // Default: MeshClient::resolveSocketPath()
    QString dbPath;          // Default: $XDG_STATE_HOME/omarchy-browserd/browser.db
    QString lockDir;         // Default: PrivacyShieldLock::defaultLockDir()
    QString identityDir;     // Default: $XDG_DATA_HOME/omarchy-browserd/identity
    QString bridgeStatePath; // Default: /run/user/$UID/omarchy/browser-bridge.json
    QString profileDir;      // Default: ~/.local/share/nexartis-agent-chrome (refuses Default Chrome)
    QString pinnedExtensionId = QString::fromLatin1(kDefaultPinnedExtensionId);
    QString activeContextId = QStringLiteral("personal");
    QString encryptionKeyHex;
    QStringList extraTrustedUiBinaries;
    QStringList allowedUploadDirs; // Empty => default ~/Work, ~/Media, ~/Pictures, ~/Videos, ~/Downloads, ~/.local/tmp
    quint16 wsPort = 0; // 0 = ephemeral 127.0.0.1 port (refuses 9222)
    bool requireBridgeForExecution = true;
};

struct BrowserTabLease {
    QString leaseId;
    QString sessionId;
    QString grantId;
    QString initialOrigin;
    QString currentOrigin;
    QString groupColor;
    int tabId = -1;
    int groupId = -1;
    Core::PeerProvenance ownerPeer;
    TaintLatch taintLatch;
    QHash<QString, BrowserTargetMetadata> snapshotRefs; // Authoritative ref metadata from last snapshot (never trusted from caller)
    QString state = QStringLiteral("active"); // active | awaiting_human_handoff | frozen | released
    QString handoffId;
    QString handoffReason;
    QString handoffReviewRef;
    qint64 createdAtMs = 0;

    QJsonObject toJson() const;
};

// Headless Omarchy Browser Broker backing `omarchy-browserd` (ZERO Qt6::Gui).
// Enforces INV-BB-01 through INV-BB-10 over 0600 AF_UNIX (PeerProvenance) +
// hardened loopback RFC 6455 bridge + omarchy-meshd approval.create/status.
class BrowserBrokerDaemon : public QObject {
    Q_OBJECT

public:
    explicit BrowserBrokerDaemon(QObject *parent = nullptr);
    ~BrowserBrokerDaemon() override;

    static QString defaultSocketPath();
    static QString resolveSocketPath(const QString &explicitOverride = {});

    bool start(const BrowserBrokerOptions &options, QString *errorOut = nullptr);
    void stop();

    bool isRunning() const { return running_; }
    QString socketPath() const { return options_.socketPath; }
    quint16 bridgePort() const { return wsBridge_ ? wsBridge_->port() : 0; }
    QString bridgeBearerTokenHex() const { return wsBridge_ ? wsBridge_->bearerTokenHex() : QString(); }
    bool isBridgeConnected() const { return wsBridge_ && wsBridge_->isBridgeConnected(); }

    Core::HealthV2Report healthReport() const;

private:
    struct PendingScopeWaiter {
        QString grantId;
        QString approvalId;
        Core::RpcResponder responder;
        QTimer *pollTimer = nullptr;
        QTimer *deadlineTimer = nullptr;
    };

    struct PendingHandoffWaiter {
        QString leaseId;
        QJsonValue requestId;
        Core::RpcResponder responder;
        QTimer *deadlineTimer = nullptr;
    };

    struct PendingExceptionRecord {
        QString approvalId;
        QString leaseId;
        QString proposalDigest;
        QString actionBindDigest;
        QString category;
        qint64 expiresAtMs = 0;
    };

    void handleAsyncRpc(
        const QString &method,
        const QJsonObject &params,
        const QJsonValue &id,
        const Core::PeerProvenance &peer,
        quint64 connectionId,
        Core::RpcResponder responder
    );

    bool checkPrivacyShield(QString *reasonOut = nullptr);
    void freezeAllLeasesForShield();
    static bool constantTimeSecretMatch(const QByteArray &expectedHex, const QString &presentedHex);
    static void cleanseAndEraseSecret(QHash<QString, QByteArray> &map, const QString &key);
    static void cleanseAllSecrets(QHash<QString, QByteArray> &map);
    bool isScopeOwnerOrTrusted(const BrowserScopeV1 &scope, const Core::PeerProvenance &peer, const QJsonObject &params = {}) const;
    bool isLeaseOwnerOrTrusted(const BrowserTabLease &lease, const Core::PeerProvenance &peer, const QJsonObject &params = {}) const;
    QString assignLeaseColor(const QString &sessionId) const;
    QJsonObject wrapUntrustedSnapshot(const QJsonObject &rawResult) const;
    void handleBridgeEvent(const QString &eventType, const QJsonObject &payload);
    void notifyDesktopHandoff(const BrowserTabLease &lease) const;
    bool refreshScopeApprovalStatus(BrowserScopeV1 &scope, QString *decisionOut = nullptr);

    void handleStatus(const QJsonValue &id, Core::RpcResponder responder);
    void handleScopeRequest(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleScopeWait(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleScopeList(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleScopeRevoke(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleLeaseAcquire(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleLeaseRelease(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleNavigate(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleSnapshot(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleAct(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleHandoffWait(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);
    void handleHandoffFocus(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer, Core::RpcResponder responder);

    BrowserBrokerOptions options_;
    QString bootId_;
    std::unique_ptr<QLockFile> ownership_;
    SqliteStore store_;
    std::unique_ptr<Crypto::DeviceIdentity> deviceIdentity_;
    std::unique_ptr<Crypto::ReceiptSigner> signer_;
    std::unique_ptr<MeshClient> meshClient_;
    std::unique_ptr<Core::UnixJsonRpcServer> rpcServer_;
    std::unique_ptr<LoopbackWsBridge> wsBridge_;
    QTimer *shieldMonitorTimer_ = nullptr;

    QHash<QString, BrowserScopeV1> scopes_; // grantId -> scope
    QHash<QString, BrowserTabLease> leases_; // leaseId -> lease
    QHash<QString, QByteArray> grantSecrets_; // grantId -> 64-hex capability secret (never serialized)
    QHash<QString, QByteArray> leaseSecrets_; // leaseId -> 64-hex capability secret (never serialized)
    QHash<QString, PendingExceptionRecord> pendingExceptions_; // approvalId -> record
    QSet<QString> consumedExceptionApprovals_; // single-use redemption set
    std::vector<std::shared_ptr<PendingScopeWaiter>> scopeWaiters_;
    std::vector<std::shared_ptr<PendingHandoffWaiter>> handoffWaiters_;
    bool shieldFrozen_ = false;
    bool running_ = false;
};

} // namespace OmarchyKit::AgentMesh
