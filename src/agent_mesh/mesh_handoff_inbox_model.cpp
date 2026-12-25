// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_handoff_inbox_model.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace OmarchyKit::AgentMesh {

MeshHandoffInboxModel::MeshHandoffInboxModel(
    const QString &appId,
    const QString &socketPathOverride,
    QObject *parent
)
    : QAbstractListModel(parent),
      appId_(appId.trimmed()),
      client_(socketPathOverride) {}

int MeshHandoffInboxModel::rowCount(const QModelIndex &parent) const {
    if (parent.isValid()) {
        return 0;
    }
    return static_cast<int>(entries_.size());
}

QVariant MeshHandoffInboxModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= entries_.size()) {
        return {};
    }
    const PendingPlaylistHandoffEntry &e = entries_.at(index.row());
    switch (role) {
    case MessageIdRole:
        return e.messageId;
    case HandoffIdRole:
        return e.handoff.handoffId;
    case ThreadIdRole:
        return e.threadId;
    case SourceAppRole:
        return e.handoff.sourceApp;
    case SourceAgentRole:
        return e.handoff.sourceAgent;
    case TargetAppRole:
        return e.handoff.targetApp;
    case TargetAgentRole:
        return e.handoff.targetAgent;
    case SpecialistIntentRole:
        return e.handoff.specialistIntent;
    case IntentBriefRole:
        return e.handoff.intentBrief;
    case PlaylistIdRole:
        return e.handoff.playlist.id;
    case PlaylistTitleRole:
        return e.handoff.playlist.title;
    case PlaylistDescriptionRole:
        return e.handoff.playlist.description;
    case ItemCountRole:
        return static_cast<int>(e.handoff.playlist.itemCount);
    case TotalBytesRole:
        return static_cast<double>(e.handoff.playlist.totalBytes);
    case HandoverUriRole:
        return e.handoff.handoverUri.value_or(QString{});
    case UntrustedRole:
        return true;
    case TaintRole:
        return e.taint;
    case PayloadJsonRole:
        return e.handoff.toJson().toVariantMap();
    case ReceivedAtMsRole:
        return e.receivedAtMs;
    default:
        return {};
    }
}

QHash<int, QByteArray> MeshHandoffInboxModel::roleNames() const {
    return {
        {MessageIdRole, QByteArrayLiteral("messageId")},
        {HandoffIdRole, QByteArrayLiteral("handoffId")},
        {ThreadIdRole, QByteArrayLiteral("threadId")},
        {SourceAppRole, QByteArrayLiteral("sourceApp")},
        {SourceAgentRole, QByteArrayLiteral("sourceAgent")},
        {TargetAppRole, QByteArrayLiteral("targetApp")},
        {TargetAgentRole, QByteArrayLiteral("targetAgent")},
        {SpecialistIntentRole, QByteArrayLiteral("specialistIntent")},
        {IntentBriefRole, QByteArrayLiteral("intentBrief")},
        {PlaylistIdRole, QByteArrayLiteral("playlistId")},
        {PlaylistTitleRole, QByteArrayLiteral("playlistTitle")},
        {PlaylistDescriptionRole, QByteArrayLiteral("playlistDescription")},
        {ItemCountRole, QByteArrayLiteral("itemCount")},
        {TotalBytesRole, QByteArrayLiteral("totalBytes")},
        {HandoverUriRole, QByteArrayLiteral("handoverUri")},
        {UntrustedRole, QByteArrayLiteral("untrusted")},
        {TaintRole, QByteArrayLiteral("taint")},
        {PayloadJsonRole, QByteArrayLiteral("payloadJson")},
        {ReceivedAtMsRole, QByteArrayLiteral("receivedAtMs")},
    };
}

void MeshHandoffInboxModel::setAppId(const QString &appId) {
    const QString trimmed = appId.trimmed();
    if (appId_ != trimmed) {
        appId_ = trimmed;
        emit appIdChanged();
    }
}

void MeshHandoffInboxModel::setContextId(const QString &contextId) {
    const QString trimmed = contextId.trimmed();
    if (contextId_ != trimmed) {
        contextId_ = trimmed;
        emit contextIdChanged();
    }
}

void MeshHandoffInboxModel::setSocketPath(const QString &socketPath) {
    MeshClient next(socketPath);
    if (client_.socketPath() != next.socketPath()) {
        client_ = std::move(next);
        emit socketPathChanged();
    }
}

void MeshHandoffInboxModel::setDefaultSenderDid(const QString &senderDid) {
    const QString trimmed = senderDid.trimmed();
    if (defaultSenderDid_ != trimmed) {
        defaultSenderDid_ = trimmed;
        emit defaultSenderDidChanged();
    }
}

void MeshHandoffInboxModel::setLastError(const QString &err) {
    if (lastError_ != err) {
        lastError_ = err;
        emit lastErrorChanged();
    }
}

bool MeshHandoffInboxModel::refresh() {
    QJsonObject params{
        {QStringLiteral("only_pending"), true},
        {QStringLiteral("limit"), 100},
    };
    if (!contextId_.isEmpty()) {
        params.insert(QStringLiteral("context_id"), contextId_);
    }

    QString rpcErr;
    const QJsonObject resp = client_.meshPoll(params, 2000, &rpcErr);
    if (resp.isEmpty() || resp.contains(QStringLiteral("error"))) {
        const QString errMsg = !rpcErr.isEmpty()
            ? rpcErr
            : resp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(QStringLiteral("mesh.poll failed"));
        setLastError(errMsg);
        return false;
    }

    const QJsonArray msgs = resp.value(QStringLiteral("result")).toObject().value(QStringLiteral("messages")).toArray();
    QVector<PendingPlaylistHandoffEntry> nextEntries;
    const bool wasTainted = tainted();

    for (const QJsonValue &mv : msgs) {
        if (!mv.isObject()) {
            continue;
        }
        const QJsonObject m = mv.toObject();
        if (m.value(QStringLiteral("kind")).toString() != QLatin1String("playlist_handoff")) {
            continue;
        }
        const QJsonObject payloadObj = m.value(QStringLiteral("payload")).toObject();
        const auto parsed = Crypto::PlaylistHandoffV1::fromJson(payloadObj);
        if (!parsed.has_value()) {
            continue;
        }
        if (!appId_.isEmpty() && parsed->targetApp != appId_) {
            continue;
        }

        PendingPlaylistHandoffEntry entry;
        entry.messageId = m.value(QStringLiteral("message_id")).toString();
        entry.threadId = m.value(QStringLiteral("thread_id")).toString();
        entry.senderDid = m.value(QStringLiteral("sender_did")).toString();
        entry.taint = m.value(QStringLiteral("taint")).toString(QStringLiteral("untrusted_remote"));
        if (entry.taint.isEmpty()) {
            entry.taint = QStringLiteral("untrusted_remote");
        }
        entry.untrusted = true;
        entry.receivedAtMs = m.value(QStringLiteral("received_at_ms")).toInteger(0);
        entry.handoff = *parsed;

        taintLatch_.observe(
            ContextTaintLevel::UntrustedQuarantined,
            entry.messageId,
            entry.senderDid
        );
        nextEntries.append(std::move(entry));
    }

    const int oldCount = static_cast<int>(entries_.size());
    beginResetModel();
    entries_ = std::move(nextEntries);
    endResetModel();

    if (oldCount != static_cast<int>(entries_.size())) {
        emit pendingCountChanged();
    }
    if (wasTainted != tainted()) {
        emit taintedChanged();
    }
    setLastError({});
    return true;
}

bool MeshHandoffInboxModel::ackAndRemove(const QString &messageId, bool isDismiss) {
    const QString mid = messageId.trimmed();
    if (mid.isEmpty()) {
        setLastError(QStringLiteral("message_id is required"));
        return false;
    }

    QString rpcErr;
    const QJsonObject resp = client_.meshAck(mid, 2000, &rpcErr);
    if (resp.isEmpty() || resp.contains(QStringLiteral("error"))) {
        const QString errMsg = !rpcErr.isEmpty()
            ? rpcErr
            : resp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(QStringLiteral("mesh.ack failed"));
        setLastError(errMsg);
        return false;
    }

    for (qsizetype i = 0; i < entries_.size(); ++i) {
        if (entries_.at(i).messageId == mid) {
            beginRemoveRows(QModelIndex(), static_cast<int>(i), static_cast<int>(i));
            entries_.removeAt(i);
            endRemoveRows();
            emit pendingCountChanged();
            break;
        }
    }

    setLastError({});
    if (isDismiss) {
        emit handoffDismissed(mid);
    } else {
        emit handoffAcknowledged(mid);
    }
    return true;
}

bool MeshHandoffInboxModel::acknowledge(const QString &messageId) {
    return ackAndRemove(messageId, /*isDismiss=*/false);
}

bool MeshHandoffInboxModel::dismiss(const QString &messageId) {
    return ackAndRemove(messageId, /*isDismiss=*/true);
}

QVariantMap MeshHandoffInboxModel::sendPlaylistHandoff(
    const QString &jsonPayload,
    const QString &senderDid,
    const QString &recipientDid,
    const QString &threadId
) {
    const QByteArray raw = jsonPayload.toUtf8();
    if (raw.size() > Crypto::kPlaylistHandoffMaxBytes) {
        const QString err = QStringLiteral("playlist_handoff payload exceeds 65536 bytes");
        setLastError(err);
        return QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}};
    }

    QJsonParseError parseErr{};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        const QString err = QStringLiteral("invalid JSON payload: ") + parseErr.errorString();
        setLastError(err);
        return QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}};
    }

    QString valErr;
    const auto parsed = Crypto::PlaylistHandoffV1::fromJson(doc.object(), &valErr);
    if (!parsed.has_value()) {
        setLastError(valErr);
        return QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), valErr}};
    }

    const QString resolvedSender = !senderDid.trimmed().isEmpty()
        ? senderDid.trimmed()
        : (!defaultSenderDid_.isEmpty()
               ? defaultSenderDid_
               : (QStringLiteral("did:omarchy:app:") + parsed->sourceApp));
    const QString resolvedRecipient = !recipientDid.trimmed().isEmpty()
        ? recipientDid.trimmed()
        : (QStringLiteral("did:omarchy:app:") + parsed->targetApp);
    const QString resolvedThread = !threadId.trimmed().isEmpty()
        ? threadId.trimmed()
        : parsed->cubicleThreadId.value_or(QStringLiteral("thr_") + parsed->handoffId);

    QJsonObject params{
        {QStringLiteral("sender_did"), resolvedSender},
        {QStringLiteral("recipient_did"), resolvedRecipient},
        {QStringLiteral("context_id"), contextId_.isEmpty() ? QStringLiteral("personal") : contextId_},
        {QStringLiteral("thread_id"), resolvedThread},
        {QStringLiteral("thread_title"), parsed->playlist.title},
        {QStringLiteral("kind"), QStringLiteral("playlist_handoff")},
        {QStringLiteral("payload"), parsed->toJson()},
    };

    QString rpcErr;
    const QJsonObject resp = client_.meshSend(params, 2000, &rpcErr);
    if (resp.isEmpty() || resp.contains(QStringLiteral("error"))) {
        const QString errMsg = !rpcErr.isEmpty()
            ? rpcErr
            : resp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(QStringLiteral("mesh.send failed"));
        setLastError(errMsg);
        return QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), errMsg}};
    }

    setLastError({});
    return resp.value(QStringLiteral("result")).toObject().toVariantMap();
}

QVariantMap MeshHandoffInboxModel::entryToMap(const PendingPlaylistHandoffEntry &e) const {
    return QVariantMap{
        {QStringLiteral("messageId"), e.messageId},
        {QStringLiteral("handoffId"), e.handoff.handoffId},
        {QStringLiteral("threadId"), e.threadId},
        {QStringLiteral("sourceApp"), e.handoff.sourceApp},
        {QStringLiteral("sourceAgent"), e.handoff.sourceAgent},
        {QStringLiteral("targetApp"), e.handoff.targetApp},
        {QStringLiteral("targetAgent"), e.handoff.targetAgent},
        {QStringLiteral("specialistIntent"), e.handoff.specialistIntent},
        {QStringLiteral("intentBrief"), e.handoff.intentBrief},
        {QStringLiteral("playlistId"), e.handoff.playlist.id},
        {QStringLiteral("playlistTitle"), e.handoff.playlist.title},
        {QStringLiteral("playlistDescription"), e.handoff.playlist.description},
        {QStringLiteral("itemCount"), static_cast<int>(e.handoff.playlist.itemCount)},
        {QStringLiteral("totalBytes"), static_cast<double>(e.handoff.playlist.totalBytes)},
        {QStringLiteral("handoverUri"), e.handoff.handoverUri.value_or(QString{})},
        {QStringLiteral("untrusted"), true},
        {QStringLiteral("taint"), e.taint},
        {QStringLiteral("payloadJson"), e.handoff.toJson().toVariantMap()},
        {QStringLiteral("receivedAtMs"), e.receivedAtMs},
    };
}

QVariantMap MeshHandoffInboxModel::itemAt(int index) const {
    if (index < 0 || index >= entries_.size()) {
        return {};
    }
    return entryToMap(entries_.at(index));
}

QVariantMap MeshHandoffInboxModel::firstPending() const {
    if (entries_.isEmpty()) {
        return {};
    }
    return entryToMap(entries_.first());
}

} // namespace OmarchyKit::AgentMesh
