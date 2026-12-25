// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/runtime_grant_store.hpp"
#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

#include <QObject>
#include <QString>
#include <QVariantList>
#include <QVariantMap>

#include <optional>

namespace OmarchyKit::AgentMesh {

// SQLite/SQLCipher-backed store for per-app AgentCollabProfileV1 configuration
// plus QML-bindable properties and active RuntimeGrantStore inspection/revocation.
class AgentCollabProfileStore : public QObject {
    Q_OBJECT

    Q_PROPERTY(QString appId READ appId WRITE setAppId NOTIFY profileChanged)
    Q_PROPERTY(QString personaId READ personaId NOTIFY profileChanged)
    Q_PROPERTY(QString personaLabel READ personaLabel NOTIFY profileChanged)
    Q_PROPERTY(QString rolePreset READ rolePreset NOTIFY profileChanged)
    Q_PROPERTY(QString autonomyLevel READ autonomyLevel NOTIFY profileChanged)
    Q_PROPERTY(QString privacyLevel READ privacyLevel NOTIFY profileChanged)
    Q_PROPERTY(QString receiptDepth READ receiptDepth NOTIFY profileChanged)
    Q_PROPERTY(QString harnessId READ harnessId NOTIFY profileChanged)
    Q_PROPERTY(QString modelId READ modelId NOTIFY profileChanged)
    Q_PROPERTY(QString reasoningEffort READ reasoningEffort NOTIFY profileChanged)
    Q_PROPERTY(QString customInstructions READ customInstructions NOTIFY profileChanged)
    Q_PROPERTY(QVariantMap communication READ communication NOTIFY profileChanged)
    Q_PROPERTY(QVariantMap workspaceOverrides READ workspaceOverrides NOTIFY profileChanged)
    Q_PROPERTY(QVariantList activeGrants READ activeGrants NOTIFY grantsChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)

public:
    explicit AgentCollabProfileStore(
        SqliteStore *store,
        RuntimeGrantStore *grantStore = nullptr,
        QObject *parent = nullptr
    );

    void setGrantStore(RuntimeGrantStore *grantStore);
    bool ensureSchema(QString *errorOut = nullptr);

    QString appId() const { return current_.appId; }
    void setAppId(const QString &appId);

    QString personaId() const { return current_.personaId; }
    QString personaLabel() const { return current_.personaLabel; }
    QString rolePreset() const { return current_.rolePreset; }
    QString autonomyLevel() const { return current_.autonomyLevel; }
    QString privacyLevel() const { return current_.privacyLevel; }
    QString receiptDepth() const { return current_.receiptDepth; }
    QString harnessId() const { return current_.harnessId; }
    QString modelId() const { return current_.modelId; }
    QString reasoningEffort() const { return current_.reasoningEffort; }
    QString customInstructions() const { return current_.customInstructions; }
    QVariantMap communication() const;
    QVariantMap workspaceOverrides() const;
    QVariantList activeGrants() const;
    QString lastError() const { return lastError_; }

    Crypto::AgentCollabProfileV1 currentProfile() const { return current_; }

    bool saveProfile(const Crypto::AgentCollabProfileV1 &profile, QString *errorOut = nullptr);
    std::optional<Crypto::AgentCollabProfileV1> loadProfile(const QString &appId) const;
    QVector<Crypto::AgentCollabProfileV1> listProfiles() const;

    Q_INVOKABLE bool loadForApp(const QString &appId);
    Q_INVOKABLE bool updateProfile(const QVariantMap &patch);
    Q_INVOKABLE QVariantMap profileJson() const;
    Q_INVOKABLE QVariantList listActiveGrants() const;
    Q_INVOKABLE bool revokeGrant(
        const QString &grantId,
        const QString &reason = QStringLiteral("operator_revoked")
    );

signals:
    void profileChanged();
    void grantsChanged();
    void lastErrorChanged();

private:
    void setLastError(const QString &err);

    SqliteStore *store_ = nullptr;           // non-owning
    RuntimeGrantStore *grantStore_ = nullptr; // non-owning
    Crypto::AgentCollabProfileV1 current_;
    QString lastError_;
};

} // namespace OmarchyKit::AgentMesh
