// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/mesh_client.hpp"
#include "omarchy_kit/agent_mesh/taint_latch.hpp"
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

#include <QAbstractListModel>
#include <QString>
#include <QVariantMap>
#include <QVector>

namespace OmarchyKit::AgentMesh {

struct PendingPlaylistHandoffEntry {
    QString messageId;
    QString threadId;
    QString senderDid;
    QString taint = QStringLiteral("untrusted_remote");
    bool untrusted = true;
    qint64 receivedAtMs = 0;
    Crypto::PlaylistHandoffV1 handoff;
};

// QAbstractListModel wrapping MeshClient to poll `omarchy-meshd` for `playlist_handoff`
// messages targeting `appId`, enforcing fail-closed validation and TaintLatch observation.
class MeshHandoffInboxModel : public QAbstractListModel {
    Q_OBJECT

    Q_PROPERTY(QString appId READ appId WRITE setAppId NOTIFY appIdChanged)
    Q_PROPERTY(QString contextId READ contextId WRITE setContextId NOTIFY contextIdChanged)
    Q_PROPERTY(QString socketPath READ socketPath WRITE setSocketPath NOTIFY socketPathChanged)
    Q_PROPERTY(QString defaultSenderDid READ defaultSenderDid WRITE setDefaultSenderDid NOTIFY defaultSenderDidChanged)
    Q_PROPERTY(int pendingCount READ pendingCount NOTIFY pendingCountChanged)
    Q_PROPERTY(bool tainted READ tainted NOTIFY taintedChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)

public:
    enum Roles {
        MessageIdRole = Qt::UserRole + 1,
        HandoffIdRole,
        ThreadIdRole,
        SourceAppRole,
        SourceAgentRole,
        TargetAppRole,
        TargetAgentRole,
        SpecialistIntentRole,
        IntentBriefRole,
        PlaylistIdRole,
        PlaylistTitleRole,
        PlaylistDescriptionRole,
        ItemCountRole,
        TotalBytesRole,
        HandoverUriRole,
        UntrustedRole,
        TaintRole,
        PayloadJsonRole,
        ReceivedAtMsRole,
    };
    Q_ENUM(Roles)

    explicit MeshHandoffInboxModel(
        const QString &appId = {},
        const QString &socketPathOverride = {},
        QObject *parent = nullptr
    );

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    QString appId() const { return appId_; }
    void setAppId(const QString &appId);

    QString contextId() const { return contextId_; }
    void setContextId(const QString &contextId);

    QString socketPath() const { return client_.socketPath(); }
    void setSocketPath(const QString &socketPath);

    QString defaultSenderDid() const { return defaultSenderDid_; }
    void setDefaultSenderDid(const QString &senderDid);

    int pendingCount() const { return static_cast<int>(entries_.size()); }
    bool tainted() const { return taintLatch_.blocksPersistentMemoryWrite(); }
    const TaintLatch &taintLatch() const { return taintLatch_; }
    QString lastError() const { return lastError_; }

    Q_INVOKABLE bool refresh();
    Q_INVOKABLE bool acknowledge(const QString &messageId);
    Q_INVOKABLE bool dismiss(const QString &messageId);
    Q_INVOKABLE QVariantMap sendPlaylistHandoff(
        const QString &jsonPayload,
        const QString &senderDid = {},
        const QString &recipientDid = {},
        const QString &threadId = {}
    );
    Q_INVOKABLE QVariantMap itemAt(int index) const;
    Q_INVOKABLE QVariantMap firstPending() const;

signals:
    void appIdChanged();
    void contextIdChanged();
    void socketPathChanged();
    void defaultSenderDidChanged();
    void pendingCountChanged();
    void taintedChanged();
    void lastErrorChanged();
    void handoffAcknowledged(const QString &messageId);
    void handoffDismissed(const QString &messageId);

private:
    bool ackAndRemove(const QString &messageId, bool isDismiss);
    QVariantMap entryToMap(const PendingPlaylistHandoffEntry &e) const;
    void setLastError(const QString &err);

    QString appId_;
    QString contextId_ = QStringLiteral("personal");
    QString defaultSenderDid_;
    MeshClient client_;
    TaintLatch taintLatch_;
    QVector<PendingPlaylistHandoffEntry> entries_;
    QString lastError_;
};

} // namespace OmarchyKit::AgentMesh
