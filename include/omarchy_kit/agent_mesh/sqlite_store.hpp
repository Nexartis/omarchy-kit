// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>

struct sqlite3;
struct sqlite3_stmt;

namespace OmarchyKit::AgentMesh {

struct HlcTimestamp {
    qint64 wallMs = 0;
    qint64 logical = 0;
    QString nodeId;

    QJsonObject toJson() const;
};

enum class SqliteOpenError {
    None,
    SqlCipherRequired,
    InvalidEncryptionKey,
    InvalidPath,
    SymlinkRefused,
    PermissionError,
    OpenFailed,
    KeyVerificationFailed,
    MigrationFailed,
};

struct SqliteStoreOpenOptions {
    QString dbPath;
    QString contextId = QStringLiteral("personal");
    Core::PrivacyTier privacyTier = Core::PrivacyTier::Standard;
    bool existenceHidden = false;
    QString encryptionKeyHex; // 64-char hex raw 256-bit key for SQLCipher
    QString hlcNodeId = QStringLiteral("local");
    bool synchronousFull = false;
};

struct SqliteOpenResult {
    bool ok = false;
    SqliteOpenError error = SqliteOpenError::None;
    QString errorCode;
    QString message;
};

struct ThreadRow {
    QString threadId;
    QString parentThreadId;
    QString contextId;
    QString kind = QStringLiteral("task");
    QString title;
    QString lifecycle = QStringLiteral("active");
    QString privacyTier = QStringLiteral("standard");
    QString signingPubkeyB64;
    qint64 version = 1;
    HlcTimestamp hlc;
    QString createdAt;
    QString updatedAt;

    QJsonObject toJson() const;
};

struct ThreadTurnRow {
    QString turnId;
    QString threadId;
    qint64 seq = 0;
    QString leaseId;
    QJsonObject actor;
    QString intentKind;
    QString status = QStringLiteral("running");
    QString receiptId;
    HlcTimestamp hlc;
    QString startedAt;
    QString endedAt;

    QJsonObject toJson() const;
};

struct ThreadLeaseRow {
    QString leaseId;
    QString threadId;
    QString harnessId;
    QString externalSessionId;
    qint64 pid = -1;
    quint64 pidfdInode = 0;
    QString cgroupUnit;
    QString exePath;
    QString status = QStringLiteral("live");
    HlcTimestamp hlc;
    QString createdAt;
    QString lastSeenAt;
    QString expiresAt;

    QJsonObject toJson() const;
};

struct InboundMessageRecord {
    QString messageId;
    QString wireDigest;
    QString senderDid;
    QString recipientDid;
    QString contextId = QStringLiteral("personal");
    QString threadId;
    QString threadTitle;
    QString threadKind = QStringLiteral("mesh");
    QString kind = QStringLiteral("message");
    QString capability;
    int assuranceRung = 0;
    QString memoryAdmissionMode = QStringLiteral("quarantine_untrusted");
    QJsonObject payload;
    QJsonObject receipt;
    QString jti;
    qint64 expiresAtMs = 0;
    QString status = QStringLiteral("pending");
    HlcTimestamp hlc;
    qint64 receivedAtMs = 0;
    qint64 ackedAtMs = 0;

    QJsonObject toJson() const;
};

enum class InboundDeliverStatus {
    Delivered,
    ReplayDetected,
    InvalidInput,
    DatabaseError,
};

struct InboundDeliverResult {
    bool ok = false;
    InboundDeliverStatus status = InboundDeliverStatus::DatabaseError;
    bool threadCreated = false;
    QString messageId;
    QString threadId;
    QString errorCode;
    QString message;
};

struct OplogRecord {
    qint64 seq = 0;
    QString receiptId;
    QString contextId;
    QString action;
    QString subjectRef;
    QString decision;
    QString refusalCode;
    QString prevHash;
    QString entryHash;
    QJsonObject bundle;
    QJsonObject payload;
    HlcTimestamp hlc;
    qint64 createdAtMs = 0;

    QJsonObject toJson() const;
};

struct PendingElicitationRow {
    QString elicitationId;
    QString taskId;
    QString callerId;
    QString mode = QStringLiteral("form");
    QString message;
    QJsonObject requestedSchema;
    QString url;
    QString status = QStringLiteral("pending"); // pending | accepted | declined | cancelled | expired
    QJsonObject response;
    qint64 createdAtMs = 0;
    qint64 updatedAtMs = 0;
    qint64 expiresAtMs = 0;
    HlcTimestamp hlc;

    QJsonObject toJson() const;
};

struct GateChallengeRow {
    QString challengeId;
    QString nonce;
    QString tier = QStringLiteral("exception_gate");
    QString actionKind;
    QString riskClass = QStringLiteral("destructive");
    QString contextId = QStringLiteral("personal");
    QString scope;
    QString summary;
    QString proposalDigest;
    qint64 createdAtMs = 0;
    qint64 armedAtMs = 0;
    qint64 expiresAtMs = 0;
    QString status = QStringLiteral("pending");
    QString authMethod;
    int maxOps = 0;
    QStringList scopes;
    QString audience;
    QString txnContextHash;
    QString originApp;
    QString targetApp;
    HlcTimestamp hlc;

    QJsonObject toJson() const;
};

// Broker-owned data kept outside the request envelope and client projections.
struct ApprovalPresentation {
    QString epoch;
    qint64 generation = 1;
    QString requesterBoot;
    qint64 requesterPid = -1;
    QString requesterStart;
    QString requesterApp;
    bool movable = false;
};

struct ApprovalPolicy {
    int revision = 0;
    QString defaultApp;
    QString onlyApp;
    QJsonObject actionApps;
};

struct ApprovalRequestRow {
    QString approvalId;
    QString challengeId;
    QString gateTier = QStringLiteral("exception_gate");
    QString status = QStringLiteral("pending"); // pending | approved | denied | cancelled | expired
    QString originApp;
    QString originAgent;
    QString targetApp;
    QString targetAgent;
    QString routedDoorId;
    QString routedDoorApp;
    QString actionKind;
    QString riskClass = QStringLiteral("destructive");
    QString contextId = QStringLiteral("personal");
    QString workflowId;
    QString audience;
    QStringList scopes;
    int maxOps = 1;
    QString txnContextHash;
    QString proposalDigest;
    QString summary;
    QJsonObject requestJson;
    QJsonObject handbackJson;
    QString decision;
    QString decidedByDoorId;
    qint64 decidedByPid = -1;
    qint64 createdAtMs = 0;
    qint64 updatedAtMs = 0;
    qint64 expiresAtMs = 0;
    HlcTimestamp hlc;

    QJsonObject toJson() const;
};

struct TaskGroupRow {
    QString groupId;
    QString parentTaskId;
    QString policy = QStringLiteral("collect_all");
    int maxConcurrency = 4;
    int totalItems = 0;
    int completedItems = 0;
    int failedItems = 0;
    int cancelledItems = 0;
    QString status = QStringLiteral("running"); // running | completed | failed | cancelled
    QJsonObject summary;
    qint64 createdAtMs = 0;
    qint64 updatedAtMs = 0;
    HlcTimestamp hlc;

    QJsonObject toJson() const;
};

struct SqliteTaskRow {
    QString taskId;
    QString callerId;
    qint64 callerPid = -1;
    QString method;
    QString toolName;
    QString status = QStringLiteral("working");
    QString statusMessage;
    QJsonObject request;
    QJsonObject result;
    QJsonObject elicitation;
    qint64 ttlMs = 300000;
    int pollIntervalMs = 250;
    QString idempotencyKey;
    QString parentTaskId;
    QString groupId;
    HlcTimestamp hlc;
    qint64 createdAtMs = 0;
    qint64 updatedAtMs = 0;
    qint64 expiresAtMs = 0;

    QJsonObject toJson() const;
};

class SqliteStatement {
public:
    SqliteStatement(sqlite3 *db, const char *sql);
    ~SqliteStatement();

    SqliteStatement(const SqliteStatement &) = delete;
    SqliteStatement &operator=(const SqliteStatement &) = delete;

    void bindText(int index, const QString &value);
    void bindInt(int index, int value);
    void bindInt64(int index, qint64 value);
    void bindNull(int index);

    bool stepRow();
    void execDone();

    QString colText(int index) const;
    int colInt(int index) const;
    qint64 colInt64(int index) const;
    bool colIsNull(int index) const;

private:
    sqlite3 *db_ = nullptr;
    sqlite3_stmt *stmt_ = nullptr;
};

class SqliteTransaction {
public:
    explicit SqliteTransaction(sqlite3 *db);
    ~SqliteTransaction();

    SqliteTransaction(const SqliteTransaction &) = delete;
    SqliteTransaction &operator=(const SqliteTransaction &) = delete;

    void commit();

private:
    sqlite3 *db_ = nullptr;
    bool committed_ = false;
};

class SqliteStore {
public:
    using ClockFn = std::function<qint64()>;

    explicit SqliteStore(ClockFn clockMs = {});
    ~SqliteStore();

    SqliteStore(const SqliteStore &) = delete;
    SqliteStore &operator=(const SqliteStore &) = delete;

    static bool hasSqlCipherSupport();
    static bool isValidEncryptionKeyHex(const QString &keyHex);
    static QString loadOrProvisionKeyHex(
        const QString &dbPath,
        const QString &credentialName,
        const QString &envVarName,
        QString *errorOut = nullptr
    );

    SqliteOpenResult open(const SqliteStoreOpenOptions &options);
    void close();

    bool isOpen() const;
    QString dbPath() const;
    QString contextId() const;
    Core::PrivacyTier privacyTier() const;
    bool existenceHidden() const;
    int schemaVersion() const;

    sqlite3 *rawDb() const;
    int changes() const;
    std::recursive_mutex &mutex() const;

    HlcTimestamp tickHlc();
    HlcTimestamp observeHlc(qint64 remoteWallMs, qint64 remoteLogical);

    // Thread, turn & lease persistence
    bool upsertThread(const ThreadRow &thread, QString *errorOut = nullptr);
    std::optional<ThreadRow> getThread(const QString &threadId) const;
    QVector<ThreadRow> listThreads(const QString &contextId = {}, int limit = 200) const;

    bool insertTurn(const ThreadTurnRow &turn, QString *errorOut = nullptr);
    bool updateTurnStatus(const QString &turnId, const QString &status, const QString &receiptId = {}, QString *errorOut = nullptr);
    QVector<ThreadTurnRow> listTurns(const QString &threadId, int limit = 200) const;

    bool upsertLease(const ThreadLeaseRow &lease, QString *errorOut = nullptr);
    QVector<ThreadLeaseRow> listLeases(const QString &threadId, bool liveOnly = false) const;

    // Atomic verified inbound message delivery (creates missing thread row in same transaction).
    InboundDeliverResult deliverVerifiedInboundMessage(const InboundMessageRecord &msg);
    QVector<InboundMessageRecord> pollInbox(
        const QString &contextId = {},
        const QString &threadId = {},
        bool onlyPending = true,
        int limit = 100
    ) const;
    bool ackInboxMessage(const QString &messageId, QString *errorOut = nullptr);

    // Prekey & JTI replay persistence
    bool storeLocalPrekey(
        const QString &kid,
        const QString &keyType,
        const QString &contextSlug,
        const QString &publicKeyB64,
        const QString &privateKeyB64,
        qint64 expiresAtMs,
        QString *errorOut = nullptr
    );
    bool markLocalPrekeyState(const QString &kid, const QString &state, qint64 retiredAtMs, QString *errorOut = nullptr);

    // Tamper-evident hash-chained oplog (pre-TX PQC signing outside BEGIN IMMEDIATE)
    OplogRecord appendOplog(
        const QString &contextId,
        const QString &action,
        const QString &subjectRef,
        const QString &decision,
        const QString &refusalCode,
        const QJsonObject &payload,
        const Crypto::ReceiptSigner *signer = nullptr
    );
    QVector<OplogRecord> recentOplog(int limit = 50, const QString &contextIdFilter = {}) const;

    // Schema v2: Durable pending elicitations
    bool upsertPendingElicitation(const PendingElicitationRow &row, QString *errorOut = nullptr);
    std::optional<PendingElicitationRow> getPendingElicitation(const QString &elicitationId) const;
    QVector<PendingElicitationRow> listPendingElicitations(
        const QString &taskId = {},
        bool onlyPending = true,
        int limit = 200
    ) const;
    bool resolvePendingElicitation(
        const QString &elicitationId,
        const QString &status,
        const QJsonObject &response = {},
        QString *errorOut = nullptr
    );
    // Atomically consumes a pending elicitation owned by `callerId` (and optionally bound to `expectedTaskId`),
    // enforcing `sqlite3_changes == 1` and checking caller ownership before status to avoid cross-caller oracles.
    bool consumePendingElicitation(
        const QString &elicitationId,
        const QString &callerId,
        const QString &nextStatus = QStringLiteral("consumed"),
        const QJsonObject &response = {},
        qint64 nowMs = 0,
        const QString &expectedTaskId = {},
        QString *linkedTaskIdOut = nullptr,
        QString *errorOut = nullptr
    );
    int pruneExpiredPendingElicitations(qint64 nowMs = 0);

    // Schema v2: Durable ActionGate challenges & consumed nonces
    bool upsertGateChallenge(const GateChallengeRow &row, QString *errorOut = nullptr);
    std::optional<GateChallengeRow> getGateChallenge(const QString &challengeId) const;
    bool updateGateChallengeArmedAt(const QString &challengeId, qint64 armedAtMs, QString *errorOut = nullptr);
    bool updateGateChallengeResolution(
        const QString &challengeId,
        const QString &status,
        const QString &authMethod = {},
        QString *errorOut = nullptr
    );
    QVector<GateChallengeRow> listGateChallenges(const QString &statusFilter = {}, int limit = 200) const;
    int pruneExpiredGateChallenges(qint64 nowMs = 0);

    bool isNonceConsumed(const QString &nonce) const;
    bool consumeNonce(
        const QString &nonce,
        const QString &challengeId,
        qint64 expiresAtMs,
        qint64 consumedAtMs = 0,
        QString *errorOut = nullptr
    );
    int pruneExpiredNonces(qint64 nowMs = 0);

    // Schema v2: Durable TaskGroup coordination records
    bool upsertTaskGroup(const TaskGroupRow &row, QString *errorOut = nullptr);
    std::optional<TaskGroupRow> getTaskGroup(const QString &groupId) const;
    QVector<TaskGroupRow> listTaskGroups(const QString &statusFilter = {}, int limit = 200) const;

    // Schema v2: MCP task idempotency, group, and parent-child lookups
    std::optional<SqliteTaskRow> findTaskByIdempotencyKey(
        const QString &callerId,
        const QString &idempotencyKey,
        qint64 nowMs = 0
    ) const;
    QVector<SqliteTaskRow> listTasksByGroupId(const QString &groupId, int limit = 200) const;
    QVector<SqliteTaskRow> listChildTasks(const QString &parentTaskId, int limit = 200) const;

    // Schema v3: Durable HITL Active-Door approval requests & handback reconciliation
    bool insertApprovalRequest(const ApprovalRequestRow &row, QString *errorOut = nullptr,
                               const ApprovalPresentation *binding = nullptr);
    std::optional<ApprovalPresentation> approvalPresentation(const QString &approvalId) const;
    std::optional<QJsonArray> pendingApprovals(const QString &contextId, qint64 nowMs, int limit) const;
    bool admitStandaloneChallenge(const QString &challengeId, const QString &contextId);
    bool isStandaloneChallenge(const QString &challengeId, const QString &contextId) const;
    std::optional<QStringList> standaloneChallenges(const QString &contextId, qint64 nowMs, int limit) const;
    std::optional<ApprovalPolicy> approvalPolicy(const QString &contextId) const;
    bool saveApprovalPolicy(const QString &contextId, const ApprovalPolicy &policy, qint64 nowMs);
    bool transferApproval(const ApprovalRequestRow &row, qint64 generation, const QString &doorId,
                          const QString &appId, const QString &epoch, const QString &nonce, qint64 nowMs);
    bool upsertApprovalRequest(const ApprovalRequestRow &row, QString *errorOut = nullptr);
    std::optional<ApprovalRequestRow> getApprovalRequest(const QString &approvalId) const;
    QVector<ApprovalRequestRow> listApprovalRequests(
        const QString &routedDoorId = {},
        const QString &statusFilter = {},
        int limit = 100,
        const QString &contextId = {},
        const QString &doorEpoch = {}
    ) const;
    bool resolveApprovalRequest(
        const QString &approvalId,
        const QString &nextStatus,
        const QString &decision,
        const QString &decidedByDoorId,
        qint64 decidedByPid,
        const QJsonObject &handbackJson,
        QString *errorOut = nullptr
    );
    int pruneExpiredApprovalRequests(qint64 nowMs = 0);

private:
    bool runMigrationsLocked(QString *errorOut);
    QString queryOplogTailHashLocked() const;
    HlcTimestamp tickHlcLocked();
    OplogRecord appendOplogLocked(
        const QString &contextId,
        const QString &action,
        const QString &subjectRef,
        const QString &decision,
        const QString &refusalCode,
        const QJsonObject &payload,
        const Crypto::ReceiptSigner *signer
    );

    ClockFn clockMs_;
    mutable std::recursive_mutex mutex_;
    sqlite3 *db_ = nullptr;
    SqliteStoreOpenOptions options_;
    qint64 lastWallMs_ = 0;
    qint64 lastLogical_ = 0;
    QString tailEntryHash_;
};

} // namespace OmarchyKit::AgentMesh
