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

    // Tamper-evident hash-chained oplog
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

private:
    bool runMigrationsLocked(QString *errorOut);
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
};

} // namespace OmarchyKit::AgentMesh
