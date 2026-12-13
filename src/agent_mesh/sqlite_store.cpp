// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/sqlite_store.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>

#include <openssl/crypto.h>

#if defined(OMARCHYKIT_HAS_SQLCIPHER) && OMARCHYKIT_HAS_SQLCIPHER
#  if __has_include(<sqlcipher/sqlite3.h>)
#    include <sqlcipher/sqlite3.h>
#  else
#    include <sqlite3.h>
#  endif
#else
#  include <sqlite3.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

constexpr int kCurrentSchemaVersion = 1;

QString utcIsoFromMs(qint64 ms) {
    return QDateTime::fromMSecsSinceEpoch(ms, QTimeZone::utc()).toString(Qt::ISODateWithMs);
}

bool execSql(sqlite3 *db, const char *sql, QString *errorOut = nullptr) {
    char *err = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (errorOut) {
            *errorOut = err ? QString::fromUtf8(err) : QString::fromUtf8(sqlite3_errmsg(db));
        }
        if (err) {
            sqlite3_free(err);
        }
        return false;
    }
    if (err) {
        sqlite3_free(err);
    }
    return true;
}

constexpr const char *kMigrationV1Sql = R"SQL(
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    thread_id TEXT PRIMARY KEY,
    parent_thread_id TEXT NOT NULL DEFAULT '',
    context_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'task',
    title TEXT NOT NULL DEFAULT '',
    lifecycle TEXT NOT NULL DEFAULT 'active',
    privacy_tier TEXT NOT NULL DEFAULT 'standard',
    signing_pubkey_b64 TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_threads_context ON threads(context_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS thread_turns (
    turn_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    lease_id TEXT NOT NULL DEFAULT '',
    actor_json TEXT NOT NULL DEFAULT '{}',
    intent_kind TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    receipt_id TEXT NOT NULL DEFAULT '',
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL DEFAULT '',
    UNIQUE(thread_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_thread_turns_thread ON thread_turns(thread_id, seq ASC);

CREATE TABLE IF NOT EXISTS thread_leases (
    lease_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    harness_id TEXT NOT NULL,
    external_session_id TEXT NOT NULL DEFAULT '',
    pid INTEGER NOT NULL DEFAULT -1,
    pidfd_inode INTEGER NOT NULL DEFAULT 0,
    cgroup_unit TEXT NOT NULL DEFAULT '',
    exe_path TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'live',
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_thread_leases_thread ON thread_leases(thread_id, status);

CREATE TABLE IF NOT EXISTS mcp_tasks (
    task_id TEXT PRIMARY KEY,
    caller_id TEXT NOT NULL,
    caller_pid INTEGER NOT NULL DEFAULT -1,
    method TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'working',
    status_message TEXT NOT NULL DEFAULT '',
    request_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    elicitation_json TEXT NOT NULL DEFAULT '{}',
    ttl_ms INTEGER NOT NULL DEFAULT 300000,
    poll_interval_ms INTEGER NOT NULL DEFAULT 250,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_caller ON mcp_tasks(caller_id, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS runtime_grants (
    grant_id TEXT PRIMARY KEY,
    grant_kind TEXT NOT NULL,
    issuer_did TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    mission_id TEXT NOT NULL,
    audience TEXT NOT NULL DEFAULT '',
    scopes_json TEXT NOT NULL DEFAULT '[]',
    trust_tier TEXT NOT NULL DEFAULT 'T1',
    par_hash_sha256 TEXT NOT NULL DEFAULT '',
    grant_chain_ref TEXT NOT NULL DEFAULT '',
    txn_context_hash TEXT NOT NULL DEFAULT '',
    grant_json TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms INTEGER,
    revocation_reason TEXT NOT NULL DEFAULT '',
    revocation_receipt_id TEXT NOT NULL DEFAULT '',
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runtime_grants_chain ON runtime_grants(grant_chain_ref);
CREATE INDEX IF NOT EXISTS idx_runtime_grants_subject ON runtime_grants(subject_id, revoked);

CREATE TABLE IF NOT EXISTS peer_admission_policies (
    peer_did TEXT NOT NULL,
    context_id TEXT NOT NULL,
    min_assurance_rung INTEGER NOT NULL DEFAULT 0,
    admit_kinds_json TEXT NOT NULL DEFAULT '[]',
    max_inbound_tier TEXT NOT NULL DEFAULT 'standard',
    memory_admission_mode TEXT NOT NULL DEFAULT 'quarantine_untrusted',
    enabled INTEGER NOT NULL DEFAULT 1,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(peer_did, context_id)
);

CREATE TABLE IF NOT EXISTS mesh_inbox (
    message_id TEXT PRIMARY KEY,
    wire_digest TEXT NOT NULL UNIQUE,
    sender_did TEXT NOT NULL,
    recipient_did TEXT NOT NULL,
    context_id TEXT NOT NULL,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    capability TEXT NOT NULL DEFAULT '',
    assurance_rung INTEGER NOT NULL DEFAULT 0,
    memory_admission_mode TEXT NOT NULL DEFAULT 'quarantine_untrusted',
    payload_json TEXT NOT NULL DEFAULT '{}',
    receipt_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    received_at_ms INTEGER NOT NULL,
    acked_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_mesh_inbox_poll ON mesh_inbox(context_id, status, received_at_ms ASC);

CREATE TABLE IF NOT EXISTS local_prekeys (
    kid TEXT PRIMARY KEY,
    key_type TEXT NOT NULL,
    context_slug TEXT NOT NULL DEFAULT '',
    public_key_b64 TEXT NOT NULL,
    private_key_b64 TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active',
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    retired_at_ms INTEGER NOT NULL DEFAULT 0,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mesh_consumed_jti (
    jti TEXT PRIMARY KEY,
    sender_did TEXT NOT NULL DEFAULT '',
    wire_digest TEXT NOT NULL DEFAULT '',
    consumed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oplog (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id TEXT NOT NULL UNIQUE,
    context_id TEXT NOT NULL,
    action TEXT NOT NULL,
    subject_ref TEXT NOT NULL,
    decision TEXT NOT NULL DEFAULT '',
    refusal_code TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    bundle_json TEXT NOT NULL DEFAULT '{}',
    payload_json TEXT NOT NULL DEFAULT '{}',
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oplog_context ON oplog(context_id, seq DESC);
)SQL";

} // namespace

QJsonObject HlcTimestamp::toJson() const {
    return QJsonObject{
        {QStringLiteral("hlc_wall_ms"), wallMs},
        {QStringLiteral("hlc_logical"), logical},
        {QStringLiteral("hlc_node_id"), nodeId},
    };
}

QJsonObject ThreadRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("thread_id"), threadId},
        {QStringLiteral("parent_thread_id"), parentThreadId},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("title"), title},
        {QStringLiteral("lifecycle"), lifecycle},
        {QStringLiteral("privacy_tier"), privacyTier},
        {QStringLiteral("signing_pubkey_b64"), signingPubkeyB64},
        {QStringLiteral("version"), version},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
        {QStringLiteral("created_at"), createdAt},
        {QStringLiteral("updated_at"), updatedAt},
    };
}

QJsonObject ThreadTurnRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("turn_id"), turnId},
        {QStringLiteral("thread_id"), threadId},
        {QStringLiteral("seq"), seq},
        {QStringLiteral("lease_id"), leaseId},
        {QStringLiteral("actor"), actor},
        {QStringLiteral("intent_kind"), intentKind},
        {QStringLiteral("status"), status},
        {QStringLiteral("receipt_id"), receiptId},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
        {QStringLiteral("started_at"), startedAt},
        {QStringLiteral("ended_at"), endedAt},
    };
}

QJsonObject ThreadLeaseRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("lease_id"), leaseId},
        {QStringLiteral("thread_id"), threadId},
        {QStringLiteral("harness_id"), harnessId},
        {QStringLiteral("external_session_id"), externalSessionId},
        {QStringLiteral("pid"), pid},
        {QStringLiteral("pidfd_inode"), static_cast<qint64>(pidfdInode)},
        {QStringLiteral("cgroup_unit"), cgroupUnit},
        {QStringLiteral("exe_path"), exePath},
        {QStringLiteral("status"), status},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
        {QStringLiteral("created_at"), createdAt},
        {QStringLiteral("last_seen_at"), lastSeenAt},
        {QStringLiteral("expires_at"), expiresAt},
    };
}

QJsonObject InboundMessageRecord::toJson() const {
    return QJsonObject{
        {QStringLiteral("message_id"), messageId},
        {QStringLiteral("wire_digest"), wireDigest},
        {QStringLiteral("sender_did"), senderDid},
        {QStringLiteral("recipient_did"), recipientDid},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("thread_id"), threadId},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("capability"), capability},
        {QStringLiteral("assurance_rung"), assuranceRung},
        {QStringLiteral("memory_admission_mode"), memoryAdmissionMode},
        {QStringLiteral("payload"), payload},
        {QStringLiteral("receipt"), receipt},
        {QStringLiteral("status"), status},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
        {QStringLiteral("received_at_ms"), receivedAtMs},
        {QStringLiteral("acked_at_ms"), ackedAtMs},
    };
}

QJsonObject OplogRecord::toJson() const {
    return QJsonObject{
        {QStringLiteral("seq"), seq},
        {QStringLiteral("receipt_id"), receiptId},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("action"), action},
        {QStringLiteral("subject_ref"), subjectRef},
        {QStringLiteral("decision"), decision},
        {QStringLiteral("refusal_code"), refusalCode},
        {QStringLiteral("prev_hash"), prevHash},
        {QStringLiteral("entry_hash"), entryHash},
        {QStringLiteral("bundle"), bundle},
        {QStringLiteral("payload"), payload},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
        {QStringLiteral("created_at_ms"), createdAtMs},
    };
}

// ----------------------------------------------------------------------------
// SqliteStatement & SqliteTransaction
// ----------------------------------------------------------------------------

SqliteStatement::SqliteStatement(sqlite3 *db, const char *sql) : db_(db) {
    if (!db_) {
        throw std::runtime_error("SqliteStore database is not open");
    }
    const int rc = sqlite3_prepare_v2(db_, sql, -1, &stmt_, nullptr);
    if (rc != SQLITE_OK) {
        throw std::runtime_error(
            QStringLiteral("sqlite3_prepare_v2 failed (%1): %2")
                .arg(rc)
                .arg(QString::fromUtf8(sqlite3_errmsg(db_)))
                .toStdString()
        );
    }
}

SqliteStatement::~SqliteStatement() {
    if (stmt_) {
        sqlite3_finalize(stmt_);
    }
}

void SqliteStatement::bindText(int index, const QString &value) {
    const QByteArray utf8 = value.toUtf8();
    if (sqlite3_bind_text(stmt_, index, utf8.constData(), static_cast<int>(utf8.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("sqlite3_bind_text failed");
    }
}

void SqliteStatement::bindInt(int index, int value) {
    if (sqlite3_bind_int(stmt_, index, value) != SQLITE_OK) {
        throw std::runtime_error("sqlite3_bind_int failed");
    }
}

void SqliteStatement::bindInt64(int index, qint64 value) {
    if (sqlite3_bind_int64(stmt_, index, static_cast<sqlite3_int64>(value)) != SQLITE_OK) {
        throw std::runtime_error("sqlite3_bind_int64 failed");
    }
}

void SqliteStatement::bindNull(int index) {
    if (sqlite3_bind_null(stmt_, index) != SQLITE_OK) {
        throw std::runtime_error("sqlite3_bind_null failed");
    }
}

bool SqliteStatement::stepRow() {
    const int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) {
        return true;
    }
    if (rc == SQLITE_DONE) {
        return false;
    }
    throw std::runtime_error(QString::fromUtf8(sqlite3_errmsg(db_)).toStdString());
}

void SqliteStatement::execDone() {
    const int rc = sqlite3_step(stmt_);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(QString::fromUtf8(sqlite3_errmsg(db_)).toStdString());
    }
}

QString SqliteStatement::colText(int index) const {
    const unsigned char *raw = sqlite3_column_text(stmt_, index);
    const int len = sqlite3_column_bytes(stmt_, index);
    return raw ? QString::fromUtf8(reinterpret_cast<const char *>(raw), len) : QString{};
}

int SqliteStatement::colInt(int index) const {
    return sqlite3_column_int(stmt_, index);
}

qint64 SqliteStatement::colInt64(int index) const {
    return static_cast<qint64>(sqlite3_column_int64(stmt_, index));
}

bool SqliteStatement::colIsNull(int index) const {
    return sqlite3_column_type(stmt_, index) == SQLITE_NULL;
}

SqliteTransaction::SqliteTransaction(sqlite3 *db) : db_(db) {
    QString err;
    if (!execSql(db_, "BEGIN IMMEDIATE;", &err)) {
        throw std::runtime_error(err.toStdString());
    }
}

SqliteTransaction::~SqliteTransaction() {
    if (!committed_ && db_) {
        (void)execSql(db_, "ROLLBACK;");
    }
}

void SqliteTransaction::commit() {
    QString err;
    if (!execSql(db_, "COMMIT;", &err)) {
        throw std::runtime_error(err.toStdString());
    }
    committed_ = true;
}

// ----------------------------------------------------------------------------
// SqliteStore
// ----------------------------------------------------------------------------

SqliteStore::SqliteStore(ClockFn clockMs)
    : clockMs_(std::move(clockMs)) {
    if (!clockMs_) {
        clockMs_ = []() { return QDateTime::currentMSecsSinceEpoch(); };
    }
}

SqliteStore::~SqliteStore() {
    close();
}

bool SqliteStore::hasSqlCipherSupport() {
#if defined(OMARCHYKIT_HAS_SQLCIPHER) && OMARCHYKIT_HAS_SQLCIPHER
    return true;
#else
    return false;
#endif
}

bool SqliteStore::isValidEncryptionKeyHex(const QString &keyHex) {
    static const QRegularExpression kHex64Re(QStringLiteral("\\A[0-9a-fA-F]{64}\\z"));
    return kHex64Re.match(keyHex.trimmed()).hasMatch();
}

SqliteOpenResult SqliteStore::open(const SqliteStoreOpenOptions &options) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    close();

    auto fail = [&](SqliteOpenError code, const QString &errCode, const QString &msg) -> SqliteOpenResult {
        close();
        return SqliteOpenResult{false, code, errCode, msg};
    };

    const bool isProtectedContext =
        (options.privacyTier == Core::PrivacyTier::LocalOnly) || options.existenceHidden;
    QString trimmedKey = options.encryptionKeyHex.trimmed();
    struct KeyStringCleanse {
        QString &s;
        ~KeyStringCleanse() {
            if (!s.isEmpty()) {
                OPENSSL_cleanse(s.data(), static_cast<size_t>(s.size()) * sizeof(QChar));
                s.clear();
            }
        }
    } keyGuard{trimmedKey};

    // FAIL-CLOSED SECURITY INVARIANT: local_only or existence_hidden contexts MUST
    // require SQLCipher AND a non-empty 256-bit key.
    if (isProtectedContext) {
        if (!hasSqlCipherSupport()) {
            return fail(
                SqliteOpenError::SqlCipherRequired,
                QStringLiteral("SqlCipherRequired"),
                QStringLiteral("SQLCipher is required for local_only or existence_hidden contexts")
            );
        }
        if (trimmedKey.isEmpty()) {
            return fail(
                SqliteOpenError::SqlCipherRequired,
                QStringLiteral("SqlCipherRequired"),
                QStringLiteral("Non-empty encryption key is required for local_only or existence_hidden contexts")
            );
        }
    }

    if (!trimmedKey.isEmpty()) {
        if (!hasSqlCipherSupport()) {
            return fail(
                SqliteOpenError::SqlCipherRequired,
                QStringLiteral("SqlCipherRequired"),
                QStringLiteral("SQLCipher support is not compiled in; cannot open encrypted database")
            );
        }
        if (!isValidEncryptionKeyHex(trimmedKey)) {
            return fail(
                SqliteOpenError::InvalidEncryptionKey,
                QStringLiteral("InvalidEncryptionKey"),
                QStringLiteral("Encryption key must be exactly 64 hex characters")
            );
        }
    }

    const QString cleanPath = options.dbPath.trimmed();
    if (cleanPath.isEmpty()) {
        return fail(SqliteOpenError::InvalidPath, QStringLiteral("InvalidPath"), QStringLiteral("dbPath is empty"));
    }

    const bool isMemory = (cleanPath == QLatin1String(":memory:"));
    auto validateSidecarOrDbPath = [&](const QString &candidatePath, bool chmodExisting) -> std::optional<SqliteOpenResult> {
        const QByteArray rawCandidate = QFile::encodeName(candidatePath);
        struct stat st {};
        if (::lstat(rawCandidate.constData(), &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                return fail(
                    SqliteOpenError::SymlinkRefused,
                    QStringLiteral("SymlinkRefused"),
                    QStringLiteral("Refusing symlink database or WAL/SHM sidecar path: ") + candidatePath
                );
            }
            if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid()) {
                return fail(
                    SqliteOpenError::PermissionError,
                    QStringLiteral("PermissionError"),
                    QStringLiteral("Database or sidecar file is not a regular file owned by current user")
                );
            }
            if (chmodExisting && ::chmod(rawCandidate.constData(), 0600) != 0) {
                return fail(
                    SqliteOpenError::PermissionError,
                    QStringLiteral("PermissionError"),
                    QStringLiteral("Failed to enforce 0600 permissions on database sidecar")
                );
            }
        }
        return std::nullopt;
    };

    if (!isMemory) {
        const QFileInfo fi(cleanPath);
        for (const QString &p : {cleanPath, cleanPath + QStringLiteral("-wal"), cleanPath + QStringLiteral("-shm")}) {
            if (const auto errRes = validateSidecarOrDbPath(p, /*chmodExisting=*/false); errRes.has_value()) {
                return *errRes;
            }
        }
        QString dirErr;
        if (!Core::FsUtil::ensurePrivateDir0700(fi.absolutePath(), &dirErr)) {
            return fail(SqliteOpenError::PermissionError, QStringLiteral("PermissionError"), dirErr);
        }
    }

    const QByteArray pathBytes = cleanPath.toUtf8();
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    if (sqlite3_open_v2(pathBytes.constData(), &db_, flags, nullptr) != SQLITE_OK) {
        const QString msg = db_ ? QString::fromUtf8(sqlite3_errmsg(db_)) : QStringLiteral("sqlite3_open_v2 failed");
        return fail(SqliteOpenError::OpenFailed, QStringLiteral("OpenFailed"), msg);
    }

    if (!isMemory) {
        const QByteArray rawPath = QFile::encodeName(cleanPath);
        struct stat st {};
        if (::lstat(rawPath.constData(), &st) != 0 || S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid()) {
            return fail(
                SqliteOpenError::PermissionError,
                QStringLiteral("PermissionError"),
                QStringLiteral("Opened database failed ownership/type check")
            );
        }
        if (::chmod(rawPath.constData(), 0600) != 0) {
            return fail(
                SqliteOpenError::PermissionError,
                QStringLiteral("PermissionError"),
                QStringLiteral("Failed to enforce 0600 permissions on database")
            );
        }
        for (const QString &sidecar : {cleanPath + QStringLiteral("-wal"), cleanPath + QStringLiteral("-shm")}) {
            if (const auto errRes = validateSidecarOrDbPath(sidecar, /*chmodExisting=*/true); errRes.has_value()) {
                return *errRes;
            }
        }
    }

    if (!trimmedKey.isEmpty()) {
        QByteArray pragmaKey = QByteArray("PRAGMA key = \"x'") + trimmedKey.toLower().toLatin1() + QByteArray("'\";");
        QString keyErr;
        const bool keyOk = execSql(db_, pragmaKey.constData(), &keyErr);
        if (!pragmaKey.isEmpty()) {
            OPENSSL_cleanse(pragmaKey.data(), static_cast<size_t>(pragmaKey.size()));
        }
        if (!keyOk) {
            return fail(SqliteOpenError::KeyVerificationFailed, QStringLiteral("KeyVerificationFailed"), keyErr);
        }
        QString pageErr;
        if (!execSql(db_, "PRAGMA cipher_page_size = 4096;", &pageErr)) {
            return fail(SqliteOpenError::KeyVerificationFailed, QStringLiteral("KeyVerificationFailed"), pageErr);
        }
        QString probeErr;
        if (!execSql(db_, "SELECT count(*) FROM sqlite_master;", &probeErr)) {
            return fail(
                SqliteOpenError::KeyVerificationFailed,
                QStringLiteral("KeyVerificationFailed"),
                QStringLiteral("Failed to verify SQLCipher key: ") + probeErr
            );
        }
    }

    QString pragmaErr;
    if (!execSql(db_, "PRAGMA trusted_schema = OFF;", &pragmaErr)
        || !execSql(db_, "PRAGMA foreign_keys = ON;", &pragmaErr)
        || !execSql(db_, "PRAGMA busy_timeout = 5000;", &pragmaErr)
        || !execSql(db_, "PRAGMA journal_mode = WAL;", &pragmaErr)
        || !execSql(db_, options.synchronousFull ? "PRAGMA synchronous = FULL;" : "PRAGMA synchronous = NORMAL;", &pragmaErr)) {
        return fail(SqliteOpenError::OpenFailed, QStringLiteral("OpenFailed"), pragmaErr);
    }

    if (!isMemory) {
        for (const QString &sidecar : {cleanPath + QStringLiteral("-wal"), cleanPath + QStringLiteral("-shm")}) {
            if (const auto errRes = validateSidecarOrDbPath(sidecar, /*chmodExisting=*/true); errRes.has_value()) {
                return *errRes;
            }
        }
    }

    options_ = options;
    if (options_.hlcNodeId.trimmed().isEmpty()) {
        options_.hlcNodeId = QStringLiteral("local");
    }
    options_.encryptionKeyHex.clear(); // Do not retain secret key material in options_

    QString migErr;
    if (!runMigrationsLocked(&migErr)) {
        return fail(SqliteOpenError::MigrationFailed, QStringLiteral("MigrationFailed"), migErr);
    }

    if (!isMemory) {
        for (const QString &sidecar : {cleanPath + QStringLiteral("-wal"), cleanPath + QStringLiteral("-shm")}) {
            if (const auto errRes = validateSidecarOrDbPath(sidecar, /*chmodExisting=*/true); errRes.has_value()) {
                return *errRes;
            }
        }
    }

    return SqliteOpenResult{true, SqliteOpenError::None, {}, {}};
}

void SqliteStore::close() {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

bool SqliteStore::isOpen() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return db_ != nullptr;
}

QString SqliteStore::dbPath() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return options_.dbPath;
}

QString SqliteStore::contextId() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return options_.contextId;
}

Core::PrivacyTier SqliteStore::privacyTier() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return options_.privacyTier;
}

bool SqliteStore::existenceHidden() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return options_.existenceHidden;
}

int SqliteStore::schemaVersion() const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) {
        return 0;
    }
    try {
        SqliteStatement st(db_, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;");
        if (st.stepRow()) {
            return st.colInt(0);
        }
    } catch (...) {
    }
    return 0;
}

sqlite3 *SqliteStore::rawDb() const {
    return db_;
}

int SqliteStore::changes() const {
    return db_ ? sqlite3_changes(db_) : 0;
}

std::recursive_mutex &SqliteStore::mutex() const {
    return mutex_;
}

HlcTimestamp SqliteStore::tickHlc() {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return tickHlcLocked();
}

HlcTimestamp SqliteStore::tickHlcLocked() {
    const qint64 physical = clockMs_();
    if (physical > lastWallMs_) {
        lastWallMs_ = physical;
        lastLogical_ = 0;
    } else {
        ++lastLogical_;
    }
    return HlcTimestamp{lastWallMs_, lastLogical_, options_.hlcNodeId};
}

HlcTimestamp SqliteStore::observeHlc(qint64 remoteWallMs, qint64 remoteLogical) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const qint64 physical = clockMs_();
    const qint64 nextWall = std::max({physical, lastWallMs_, remoteWallMs});
    if (nextWall == lastWallMs_ && nextWall == remoteWallMs) {
        lastLogical_ = std::max(lastLogical_, remoteLogical) + 1;
    } else if (nextWall == lastWallMs_) {
        ++lastLogical_;
    } else if (nextWall == remoteWallMs) {
        lastLogical_ = remoteLogical + 1;
    } else {
        lastLogical_ = 0;
    }
    lastWallMs_ = nextWall;
    return HlcTimestamp{lastWallMs_, lastLogical_, options_.hlcNodeId};
}

bool SqliteStore::runMigrationsLocked(QString *errorOut) {
    try {
        SqliteTransaction tx(db_);
        if (!execSql(db_, kMigrationV1Sql, errorOut)) {
            return false;
        }
        {
            SqliteStatement check(db_, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?1;");
            check.bindInt(1, kCurrentSchemaVersion);
            int exists = 0;
            if (check.stepRow()) {
                exists = check.colInt(0);
            }
            if (exists == 0) {
                SqliteStatement ins(db_, "INSERT INTO schema_migrations(version, applied_at) VALUES (?1, ?2);");
                ins.bindInt(1, kCurrentSchemaVersion);
                ins.bindText(2, utcIsoFromMs(clockMs_()));
                ins.execDone();
            }
        }
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) {
            *errorOut = QString::fromUtf8(ex.what());
        }
        return false;
    }
}

bool SqliteStore::upsertThread(const ThreadRow &thread, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || thread.threadId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid thread or database closed");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const QString nowIso = utcIsoFromMs(hlc.wallMs);
        SqliteStatement st(db_, R"SQL(
            INSERT INTO threads(
                thread_id, parent_thread_id, context_id, kind, title, lifecycle,
                privacy_tier, signing_pubkey_b64, version,
                hlc_wall_ms, hlc_logical, hlc_node_id, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(thread_id) DO UPDATE SET
                title = excluded.title,
                lifecycle = excluded.lifecycle,
                privacy_tier = excluded.privacy_tier,
                version = threads.version + 1,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id,
                updated_at = excluded.updated_at;
        )SQL");
        st.bindText(1, thread.threadId.trimmed());
        st.bindText(2, thread.parentThreadId.trimmed());
        st.bindText(3, thread.contextId.trimmed().isEmpty() ? options_.contextId : thread.contextId.trimmed());
        st.bindText(4, thread.kind.trimmed().isEmpty() ? QStringLiteral("task") : thread.kind.trimmed());
        st.bindText(5, thread.title);
        st.bindText(6, thread.lifecycle.trimmed().isEmpty() ? QStringLiteral("active") : thread.lifecycle.trimmed());
        st.bindText(7, thread.privacyTier.trimmed().isEmpty() ? QStringLiteral("standard") : thread.privacyTier.trimmed());
        st.bindText(8, thread.signingPubkeyB64);
        st.bindInt64(9, thread.version > 0 ? thread.version : 1);
        st.bindInt64(10, hlc.wallMs);
        st.bindInt64(11, hlc.logical);
        st.bindText(12, hlc.nodeId);
        st.bindText(13, thread.createdAt.isEmpty() ? nowIso : thread.createdAt);
        st.bindText(14, nowIso);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<ThreadRow> SqliteStore::getThread(const QString &threadId) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || threadId.trimmed().isEmpty()) {
        return std::nullopt;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT thread_id, parent_thread_id, context_id, kind, title, lifecycle,
                   privacy_tier, signing_pubkey_b64, version,
                   hlc_wall_ms, hlc_logical, hlc_node_id, created_at, updated_at
            FROM threads WHERE thread_id = ?1;
        )SQL");
        st.bindText(1, threadId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        ThreadRow row;
        row.threadId = st.colText(0);
        row.parentThreadId = st.colText(1);
        row.contextId = st.colText(2);
        row.kind = st.colText(3);
        row.title = st.colText(4);
        row.lifecycle = st.colText(5);
        row.privacyTier = st.colText(6);
        row.signingPubkeyB64 = st.colText(7);
        row.version = st.colInt64(8);
        row.hlc = HlcTimestamp{st.colInt64(9), st.colInt64(10), st.colText(11)};
        row.createdAt = st.colText(12);
        row.updatedAt = st.colText(13);
        return row;
    } catch (...) {
        return std::nullopt;
    }
}

QVector<ThreadRow> SqliteStore::listThreads(const QString &contextId, int limit) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<ThreadRow> out;
    if (!db_) {
        return out;
    }
    const int capped = std::clamp(limit, 1, 500);
    try {
        const bool hasFilter = !contextId.trimmed().isEmpty();
        SqliteStatement st(
            db_,
            hasFilter
                ? "SELECT thread_id, parent_thread_id, context_id, kind, title, lifecycle, privacy_tier, signing_pubkey_b64, version, hlc_wall_ms, hlc_logical, hlc_node_id, created_at, updated_at FROM threads WHERE context_id = ?1 ORDER BY hlc_wall_ms DESC, hlc_logical DESC LIMIT ?2;"
                : "SELECT thread_id, parent_thread_id, context_id, kind, title, lifecycle, privacy_tier, signing_pubkey_b64, version, hlc_wall_ms, hlc_logical, hlc_node_id, created_at, updated_at FROM threads ORDER BY hlc_wall_ms DESC, hlc_logical DESC LIMIT ?1;"
        );
        if (hasFilter) {
            st.bindText(1, contextId.trimmed());
            st.bindInt(2, capped);
        } else {
            st.bindInt(1, capped);
        }
        while (st.stepRow()) {
            ThreadRow row;
            row.threadId = st.colText(0);
            row.parentThreadId = st.colText(1);
            row.contextId = st.colText(2);
            row.kind = st.colText(3);
            row.title = st.colText(4);
            row.lifecycle = st.colText(5);
            row.privacyTier = st.colText(6);
            row.signingPubkeyB64 = st.colText(7);
            row.version = st.colInt64(8);
            row.hlc = HlcTimestamp{st.colInt64(9), st.colInt64(10), st.colText(11)};
            row.createdAt = st.colText(12);
            row.updatedAt = st.colText(13);
            out.append(row);
        }
    } catch (...) {
    }
    return out;
}

bool SqliteStore::insertTurn(const ThreadTurnRow &turn, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || turn.turnId.trimmed().isEmpty() || turn.threadId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid turn parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        qint64 seq = turn.seq;
        if (seq <= 0) {
            SqliteStatement seqSt(db_, "SELECT COALESCE(MAX(seq), 0) + 1 FROM thread_turns WHERE thread_id = ?1;");
            seqSt.bindText(1, turn.threadId.trimmed());
            if (seqSt.stepRow()) {
                seq = seqSt.colInt64(0);
            }
        }
        SqliteStatement st(db_, R"SQL(
            INSERT INTO thread_turns(
                turn_id, thread_id, seq, lease_id, actor_json, intent_kind,
                status, receipt_id, hlc_wall_ms, hlc_logical, hlc_node_id, started_at, ended_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13);
        )SQL");
        st.bindText(1, turn.turnId.trimmed());
        st.bindText(2, turn.threadId.trimmed());
        st.bindInt64(3, seq);
        st.bindText(4, turn.leaseId);
        st.bindText(5, QString::fromUtf8(QJsonDocument(turn.actor).toJson(QJsonDocument::Compact)));
        st.bindText(6, turn.intentKind);
        st.bindText(7, turn.status.isEmpty() ? QStringLiteral("running") : turn.status);
        st.bindText(8, turn.receiptId);
        st.bindInt64(9, hlc.wallMs);
        st.bindInt64(10, hlc.logical);
        st.bindText(11, hlc.nodeId);
        st.bindText(12, turn.startedAt.isEmpty() ? utcIsoFromMs(hlc.wallMs) : turn.startedAt);
        st.bindText(13, turn.endedAt);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

bool SqliteStore::updateTurnStatus(const QString &turnId, const QString &status, const QString &receiptId, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || turnId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid turnId");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE thread_turns
            SET status = ?2,
                receipt_id = CASE WHEN ?3 != '' THEN ?3 ELSE receipt_id END,
                hlc_wall_ms = ?4,
                hlc_logical = ?5,
                hlc_node_id = ?6,
                ended_at = ?7
            WHERE turn_id = ?1;
        )SQL");
        st.bindText(1, turnId.trimmed());
        st.bindText(2, status);
        st.bindText(3, receiptId);
        st.bindInt64(4, hlc.wallMs);
        st.bindInt64(5, hlc.logical);
        st.bindText(6, hlc.nodeId);
        st.bindText(7, utcIsoFromMs(hlc.wallMs));
        st.execDone();
        const int changed = sqlite3_changes(db_);
        tx.commit();
        return changed > 0;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

QVector<ThreadTurnRow> SqliteStore::listTurns(const QString &threadId, int limit) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<ThreadTurnRow> out;
    if (!db_) {
        return out;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT turn_id, thread_id, seq, lease_id, actor_json, intent_kind,
                   status, receipt_id, hlc_wall_ms, hlc_logical, hlc_node_id, started_at, ended_at
            FROM thread_turns WHERE thread_id = ?1 ORDER BY seq ASC LIMIT ?2;
        )SQL");
        st.bindText(1, threadId.trimmed());
        st.bindInt(2, std::clamp(limit, 1, 500));
        while (st.stepRow()) {
            ThreadTurnRow r;
            r.turnId = st.colText(0);
            r.threadId = st.colText(1);
            r.seq = st.colInt64(2);
            r.leaseId = st.colText(3);
            r.actor = QJsonDocument::fromJson(st.colText(4).toUtf8()).object();
            r.intentKind = st.colText(5);
            r.status = st.colText(6);
            r.receiptId = st.colText(7);
            r.hlc = HlcTimestamp{st.colInt64(8), st.colInt64(9), st.colText(10)};
            r.startedAt = st.colText(11);
            r.endedAt = st.colText(12);
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

bool SqliteStore::upsertLease(const ThreadLeaseRow &lease, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || lease.leaseId.trimmed().isEmpty() || lease.threadId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid lease parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const QString nowIso = utcIsoFromMs(hlc.wallMs);
        SqliteStatement st(db_, R"SQL(
            INSERT INTO thread_leases(
                lease_id, thread_id, harness_id, external_session_id, pid, pidfd_inode,
                cgroup_unit, exe_path, status, hlc_wall_ms, hlc_logical, hlc_node_id,
                created_at, last_seen_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(lease_id) DO UPDATE SET
                status = excluded.status,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id,
                last_seen_at = excluded.last_seen_at,
                expires_at = excluded.expires_at;
        )SQL");
        st.bindText(1, lease.leaseId.trimmed());
        st.bindText(2, lease.threadId.trimmed());
        st.bindText(3, lease.harnessId);
        st.bindText(4, lease.externalSessionId);
        st.bindInt64(5, lease.pid);
        st.bindInt64(6, static_cast<qint64>(lease.pidfdInode));
        st.bindText(7, lease.cgroupUnit);
        st.bindText(8, lease.exePath);
        st.bindText(9, lease.status.isEmpty() ? QStringLiteral("live") : lease.status);
        st.bindInt64(10, hlc.wallMs);
        st.bindInt64(11, hlc.logical);
        st.bindText(12, hlc.nodeId);
        st.bindText(13, lease.createdAt.isEmpty() ? nowIso : lease.createdAt);
        st.bindText(14, nowIso);
        st.bindText(15, lease.expiresAt);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

QVector<ThreadLeaseRow> SqliteStore::listLeases(const QString &threadId, bool liveOnly) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<ThreadLeaseRow> out;
    if (!db_) {
        return out;
    }
    try {
        SqliteStatement st(
            db_,
            liveOnly
                ? "SELECT lease_id, thread_id, harness_id, external_session_id, pid, pidfd_inode, cgroup_unit, exe_path, status, hlc_wall_ms, hlc_logical, hlc_node_id, created_at, last_seen_at, expires_at FROM thread_leases WHERE thread_id = ?1 AND status = 'live';"
                : "SELECT lease_id, thread_id, harness_id, external_session_id, pid, pidfd_inode, cgroup_unit, exe_path, status, hlc_wall_ms, hlc_logical, hlc_node_id, created_at, last_seen_at, expires_at FROM thread_leases WHERE thread_id = ?1;"
        );
        st.bindText(1, threadId.trimmed());
        while (st.stepRow()) {
            ThreadLeaseRow r;
            r.leaseId = st.colText(0);
            r.threadId = st.colText(1);
            r.harnessId = st.colText(2);
            r.externalSessionId = st.colText(3);
            r.pid = st.colInt64(4);
            r.pidfdInode = static_cast<quint64>(st.colInt64(5));
            r.cgroupUnit = st.colText(6);
            r.exePath = st.colText(7);
            r.status = st.colText(8);
            r.hlc = HlcTimestamp{st.colInt64(9), st.colInt64(10), st.colText(11)};
            r.createdAt = st.colText(12);
            r.lastSeenAt = st.colText(13);
            r.expiresAt = st.colText(14);
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

InboundDeliverResult SqliteStore::deliverVerifiedInboundMessage(const InboundMessageRecord &msg) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    InboundDeliverResult res;
    if (!db_) {
        res.status = InboundDeliverStatus::DatabaseError;
        res.errorCode = QStringLiteral("db_not_open");
        res.message = QStringLiteral("Database is not open");
        return res;
    }
    if (msg.messageId.trimmed().isEmpty()
        || msg.wireDigest.trimmed().isEmpty()
        || msg.threadId.trimmed().isEmpty()
        || msg.senderDid.trimmed().isEmpty()
        || msg.contextId.trimmed().isEmpty()) {
        res.status = InboundDeliverStatus::InvalidInput;
        res.errorCode = QStringLiteral("invalid_inbound_message");
        res.message = QStringLiteral("Missing required inbound message fields");
        return res;
    }

    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const qint64 nowMs = hlc.wallMs;
        const QString nowIso = utcIsoFromMs(nowMs);

        // 1. Replay / duplicate digest / jti check inside the same transaction.
        if (!msg.jti.trimmed().isEmpty()) {
            SqliteStatement jtiChk(db_, "SELECT COUNT(*) FROM mesh_consumed_jti WHERE jti = ?1;");
            jtiChk.bindText(1, msg.jti.trimmed());
            if (jtiChk.stepRow() && jtiChk.colInt(0) > 0) {
                res.status = InboundDeliverStatus::ReplayDetected;
                res.errorCode = QStringLiteral("replay_detected");
                res.message = QStringLiteral("Inbound JTI already consumed");
                return res;
            }
        }
        {
            SqliteStatement digChk(db_, "SELECT COUNT(*) FROM mesh_inbox WHERE wire_digest = ?1 OR message_id = ?2;");
            digChk.bindText(1, msg.wireDigest.trimmed());
            digChk.bindText(2, msg.messageId.trimmed());
            if (digChk.stepRow() && digChk.colInt(0) > 0) {
                res.status = InboundDeliverStatus::ReplayDetected;
                res.errorCode = QStringLiteral("replay_detected");
                res.message = QStringLiteral("Inbound wire_digest or message_id already delivered");
                return res;
            }
        }

        // 2. Atomic thread creation inside the same transaction if absent, or context check if present.
        bool threadExists = false;
        QString existingThreadContext;
        {
            SqliteStatement thChk(db_, "SELECT context_id FROM threads WHERE thread_id = ?1;");
            thChk.bindText(1, msg.threadId.trimmed());
            if (thChk.stepRow()) {
                threadExists = true;
                existingThreadContext = thChk.colText(0).trimmed();
            }
        }
        if (threadExists && existingThreadContext != msg.contextId.trimmed()) {
            res.status = InboundDeliverStatus::InvalidInput;
            res.errorCode = QStringLiteral("context_mismatch");
            res.message = QStringLiteral("Target thread belongs to a different context_id");
            return res;
        }
        if (!threadExists) {
            SqliteStatement thIns(db_, R"SQL(
                INSERT INTO threads(
                    thread_id, parent_thread_id, context_id, kind, title, lifecycle,
                    privacy_tier, signing_pubkey_b64, version,
                    hlc_wall_ms, hlc_logical, hlc_node_id, created_at, updated_at
                ) VALUES (?1, '', ?2, ?3, ?4, 'active', ?5, '', 1, ?6, ?7, ?8, ?9, ?9);
            )SQL");
            thIns.bindText(1, msg.threadId.trimmed());
            thIns.bindText(2, msg.contextId.trimmed());
            thIns.bindText(3, msg.threadKind.trimmed().isEmpty() ? QStringLiteral("mesh") : msg.threadKind.trimmed());
            thIns.bindText(4, msg.threadTitle.isEmpty() ? msg.senderDid : msg.threadTitle);
            thIns.bindText(5, Core::privacyTierToString(options_.privacyTier));
            thIns.bindInt64(6, hlc.wallMs);
            thIns.bindInt64(7, hlc.logical);
            thIns.bindText(8, hlc.nodeId);
            thIns.bindText(9, nowIso);
            thIns.execDone();
            res.threadCreated = true;
        } else {
            SqliteStatement thUpd(db_, R"SQL(
                UPDATE threads
                SET version = version + 1,
                    hlc_wall_ms = ?2,
                    hlc_logical = ?3,
                    hlc_node_id = ?4,
                    updated_at = ?5
                WHERE thread_id = ?1;
            )SQL");
            thUpd.bindText(1, msg.threadId.trimmed());
            thUpd.bindInt64(2, hlc.wallMs);
            thUpd.bindInt64(3, hlc.logical);
            thUpd.bindText(4, hlc.nodeId);
            thUpd.bindText(5, nowIso);
            thUpd.execDone();
        }

        // 3. Record consumed JTI if present.
        if (!msg.jti.trimmed().isEmpty()) {
            SqliteStatement jtiIns(db_, R"SQL(
                INSERT INTO mesh_consumed_jti(
                    jti, sender_did, wire_digest, consumed_at_ms, expires_at_ms,
                    hlc_wall_ms, hlc_logical, hlc_node_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);
            )SQL");
            jtiIns.bindText(1, msg.jti.trimmed());
            jtiIns.bindText(2, msg.senderDid.trimmed());
            jtiIns.bindText(3, msg.wireDigest.trimmed());
            jtiIns.bindInt64(4, nowMs);
            jtiIns.bindInt64(5, msg.expiresAtMs > 0 ? msg.expiresAtMs : (nowMs + 7LL * 24 * 3600 * 1000));
            jtiIns.bindInt64(6, hlc.wallMs);
            jtiIns.bindInt64(7, hlc.logical);
            jtiIns.bindText(8, hlc.nodeId);
            jtiIns.execDone();
        }

        // 4. Insert mesh_inbox row referencing threads(thread_id).
        SqliteStatement inboxIns(db_, R"SQL(
            INSERT INTO mesh_inbox(
                message_id, wire_digest, sender_did, recipient_did, context_id, thread_id,
                kind, capability, assurance_rung, memory_admission_mode, payload_json, receipt_json,
                status, hlc_wall_ms, hlc_logical, hlc_node_id, received_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending', ?13, ?14, ?15, ?16);
        )SQL");
        inboxIns.bindText(1, msg.messageId.trimmed());
        inboxIns.bindText(2, msg.wireDigest.trimmed());
        inboxIns.bindText(3, msg.senderDid.trimmed());
        inboxIns.bindText(4, msg.recipientDid.trimmed());
        inboxIns.bindText(5, msg.contextId.trimmed());
        inboxIns.bindText(6, msg.threadId.trimmed());
        inboxIns.bindText(7, msg.kind.trimmed().isEmpty() ? QStringLiteral("message") : msg.kind.trimmed());
        inboxIns.bindText(8, msg.capability);
        inboxIns.bindInt(9, msg.assuranceRung);
        inboxIns.bindText(10, msg.memoryAdmissionMode);
        inboxIns.bindText(11, QString::fromUtf8(QJsonDocument(msg.payload).toJson(QJsonDocument::Compact)));
        inboxIns.bindText(12, QString::fromUtf8(QJsonDocument(msg.receipt).toJson(QJsonDocument::Compact)));
        inboxIns.bindInt64(13, hlc.wallMs);
        inboxIns.bindInt64(14, hlc.logical);
        inboxIns.bindText(15, hlc.nodeId);
        inboxIns.bindInt64(16, msg.receivedAtMs > 0 ? msg.receivedAtMs : nowMs);
        inboxIns.execDone();

        // 5. Log to oplog in the same atomic transaction.
        appendOplogLocked(
            msg.contextId.trimmed(),
            QStringLiteral("mesh.inbound_deliver"),
            msg.messageId.trimmed(),
            QStringLiteral("admitted"),
            {},
            QJsonObject{
                {QStringLiteral("thread_id"), msg.threadId.trimmed()},
                {QStringLiteral("thread_created"), res.threadCreated},
                {QStringLiteral("wire_digest"), msg.wireDigest.trimmed()},
                {QStringLiteral("sender_did"), msg.senderDid.trimmed()},
                {QStringLiteral("memory_admission_mode"), msg.memoryAdmissionMode},
            },
            nullptr
        );

        tx.commit();
        res.ok = true;
        res.status = InboundDeliverStatus::Delivered;
        res.messageId = msg.messageId.trimmed();
        res.threadId = msg.threadId.trimmed();
        return res;
    } catch (const std::exception &ex) {
        res.ok = false;
        res.status = InboundDeliverStatus::DatabaseError;
        res.errorCode = QStringLiteral("db_error");
        res.message = QString::fromUtf8(ex.what());
        return res;
    }
}

QVector<InboundMessageRecord> SqliteStore::pollInbox(
    const QString &contextId,
    const QString &threadId,
    bool onlyPending,
    int limit
) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<InboundMessageRecord> out;
    if (!db_) {
        return out;
    }
    try {
        QString sql = QStringLiteral(
            "SELECT message_id, wire_digest, sender_did, recipient_did, context_id, thread_id, "
            "kind, capability, assurance_rung, memory_admission_mode, payload_json, receipt_json, "
            "status, hlc_wall_ms, hlc_logical, hlc_node_id, received_at_ms, COALESCE(acked_at_ms, 0) "
            "FROM mesh_inbox WHERE 1=1"
        );
        if (!contextId.trimmed().isEmpty()) {
            sql += QStringLiteral(" AND context_id = ?1");
        }
        if (!threadId.trimmed().isEmpty()) {
            sql += QStringLiteral(" AND thread_id = ?2");
        }
        if (onlyPending) {
            sql += QStringLiteral(" AND status = 'pending'");
        }
        sql += QStringLiteral(" ORDER BY received_at_ms ASC, hlc_logical ASC LIMIT ?3;");

        const QByteArray sqlUtf8 = sql.toUtf8();
        SqliteStatement st(db_, sqlUtf8.constData());
        if (!contextId.trimmed().isEmpty()) {
            st.bindText(1, contextId.trimmed());
        }
        if (!threadId.trimmed().isEmpty()) {
            st.bindText(2, threadId.trimmed());
        }
        st.bindInt(3, std::clamp(limit, 1, 500));

        while (st.stepRow()) {
            InboundMessageRecord m;
            m.messageId = st.colText(0);
            m.wireDigest = st.colText(1);
            m.senderDid = st.colText(2);
            m.recipientDid = st.colText(3);
            m.contextId = st.colText(4);
            m.threadId = st.colText(5);
            m.kind = st.colText(6);
            m.capability = st.colText(7);
            m.assuranceRung = st.colInt(8);
            m.memoryAdmissionMode = st.colText(9);
            m.payload = QJsonDocument::fromJson(st.colText(10).toUtf8()).object();
            m.receipt = QJsonDocument::fromJson(st.colText(11).toUtf8()).object();
            m.status = st.colText(12);
            m.hlc = HlcTimestamp{st.colInt64(13), st.colInt64(14), st.colText(15)};
            m.receivedAtMs = st.colInt64(16);
            m.ackedAtMs = st.colInt64(17);
            out.append(m);
        }
    } catch (...) {
    }
    return out;
}

bool SqliteStore::ackInboxMessage(const QString &messageId, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || messageId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid messageId");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE mesh_inbox
            SET status = 'acked', acked_at_ms = ?2, hlc_wall_ms = ?3, hlc_logical = ?4, hlc_node_id = ?5
            WHERE message_id = ?1;
        )SQL");
        st.bindText(1, messageId.trimmed());
        st.bindInt64(2, hlc.wallMs);
        st.bindInt64(3, hlc.wallMs);
        st.bindInt64(4, hlc.logical);
        st.bindText(5, hlc.nodeId);
        st.execDone();
        const int changed = sqlite3_changes(db_);
        tx.commit();
        return changed > 0;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

bool SqliteStore::storeLocalPrekey(
    const QString &kid,
    const QString &keyType,
    const QString &contextSlug,
    const QString &publicKeyB64,
    const QString &privateKeyB64,
    qint64 expiresAtMs,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || kid.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid prekey parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            INSERT INTO local_prekeys(
                kid, key_type, context_slug, public_key_b64, private_key_b64,
                state, created_at_ms, expires_at_ms, retired_at_ms,
                hlc_wall_ms, hlc_logical, hlc_node_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7, 0, ?8, ?9, ?10)
            ON CONFLICT(kid) DO UPDATE SET
                public_key_b64 = excluded.public_key_b64,
                private_key_b64 = excluded.private_key_b64,
                expires_at_ms = excluded.expires_at_ms,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id;
        )SQL");
        st.bindText(1, kid.trimmed());
        st.bindText(2, keyType);
        st.bindText(3, contextSlug);
        st.bindText(4, publicKeyB64);
        st.bindText(5, privateKeyB64);
        st.bindInt64(6, hlc.wallMs);
        st.bindInt64(7, expiresAtMs);
        st.bindInt64(8, hlc.wallMs);
        st.bindInt64(9, hlc.logical);
        st.bindText(10, hlc.nodeId);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

bool SqliteStore::markLocalPrekeyState(
    const QString &kid,
    const QString &state,
    qint64 retiredAtMs,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || kid.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid kid");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE local_prekeys
            SET state = ?2, retired_at_ms = ?3, hlc_wall_ms = ?4, hlc_logical = ?5, hlc_node_id = ?6
            WHERE kid = ?1;
        )SQL");
        st.bindText(1, kid.trimmed());
        st.bindText(2, state);
        st.bindInt64(3, retiredAtMs > 0 ? retiredAtMs : hlc.wallMs);
        st.bindInt64(4, hlc.wallMs);
        st.bindInt64(5, hlc.logical);
        st.bindText(6, hlc.nodeId);
        st.execDone();
        const int changed = sqlite3_changes(db_);
        tx.commit();
        return changed > 0;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

OplogRecord SqliteStore::appendOplogLocked(
    const QString &contextId,
    const QString &action,
    const QString &subjectRef,
    const QString &decision,
    const QString &refusalCode,
    const QJsonObject &payload,
    const Crypto::ReceiptSigner *signer
) {
    const HlcTimestamp hlc = tickHlcLocked();
    const QString rid = QStringLiteral("rc-") + QString::fromLatin1(Crypto::randomBytes(16).toHex());

    QString prevHash = QString(64, QLatin1Char('0'));
    {
        SqliteStatement tailSt(db_, "SELECT entry_hash FROM oplog ORDER BY seq DESC LIMIT 1;");
        if (tailSt.stepRow()) {
            const QString h = tailSt.colText(0);
            if (!h.isEmpty()) {
                prevHash = h;
            }
        }
    }

    QJsonObject bundleJson;
    if (signer && signer->isValid()) {
        const QJsonObject common{
            {QStringLiteral("context_id"), contextId},
            {QStringLiteral("action"), action},
            {QStringLiteral("subject_ref"), subjectRef},
            {QStringLiteral("decision"), decision},
            {QStringLiteral("refusal_code"), refusalCode},
            {QStringLiteral("prev_hash"), prevHash},
            {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
            {QStringLiteral("hlc_logical"), hlc.logical},
            {QStringLiteral("hlc_node_id"), hlc.nodeId},
        };
        bundleJson = signer->sign(common, payload, hlc.wallMs, rid).toJson();
    }

    const QJsonObject linkDoc{
        {QStringLiteral("receipt_id"), rid},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("action"), action},
        {QStringLiteral("subject_ref"), subjectRef},
        {QStringLiteral("decision"), decision},
        {QStringLiteral("refusal_code"), refusalCode},
        {QStringLiteral("prev_hash"), prevHash},
        {QStringLiteral("payload"), payload},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
    };
    const QByteArray canonicalLink = Crypto::JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(linkDoc));
    const QString entryHash = Crypto::sha256Hex(canonicalLink);

    SqliteStatement ins(db_, R"SQL(
        INSERT INTO oplog(
            receipt_id, context_id, action, subject_ref, decision, refusal_code,
            prev_hash, entry_hash, bundle_json, payload_json,
            hlc_wall_ms, hlc_logical, hlc_node_id, created_at_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);
    )SQL");
    ins.bindText(1, rid);
    ins.bindText(2, contextId);
    ins.bindText(3, action);
    ins.bindText(4, subjectRef);
    ins.bindText(5, decision);
    ins.bindText(6, refusalCode);
    ins.bindText(7, prevHash);
    ins.bindText(8, entryHash);
    ins.bindText(9, QString::fromUtf8(QJsonDocument(bundleJson).toJson(QJsonDocument::Compact)));
    ins.bindText(10, QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact)));
    ins.bindInt64(11, hlc.wallMs);
    ins.bindInt64(12, hlc.logical);
    ins.bindText(13, hlc.nodeId);
    ins.bindInt64(14, hlc.wallMs);
    ins.execDone();

    OplogRecord rec;
    rec.seq = static_cast<qint64>(sqlite3_last_insert_rowid(db_));
    rec.receiptId = rid;
    rec.contextId = contextId;
    rec.action = action;
    rec.subjectRef = subjectRef;
    rec.decision = decision;
    rec.refusalCode = refusalCode;
    rec.prevHash = prevHash;
    rec.entryHash = entryHash;
    rec.bundle = bundleJson;
    rec.payload = payload;
    rec.hlc = hlc;
    rec.createdAtMs = hlc.wallMs;
    return rec;
}

OplogRecord SqliteStore::appendOplog(
    const QString &contextId,
    const QString &action,
    const QString &subjectRef,
    const QString &decision,
    const QString &refusalCode,
    const QJsonObject &payload,
    const Crypto::ReceiptSigner *signer
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) {
        return {};
    }
    try {
        SqliteTransaction tx(db_);
        OplogRecord rec = appendOplogLocked(contextId, action, subjectRef, decision, refusalCode, payload, signer);
        tx.commit();
        return rec;
    } catch (...) {
        return {};
    }
}

QVector<OplogRecord> SqliteStore::recentOplog(int limit, const QString &contextIdFilter) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<OplogRecord> out;
    if (!db_) {
        return out;
    }
    const int capped = std::clamp(limit, 1, 500);
    try {
        const bool hasFilter = !contextIdFilter.trimmed().isEmpty();
        SqliteStatement st(
            db_,
            hasFilter
                ? "SELECT seq, receipt_id, context_id, action, subject_ref, decision, refusal_code, prev_hash, entry_hash, bundle_json, payload_json, hlc_wall_ms, hlc_logical, hlc_node_id, created_at_ms FROM oplog WHERE context_id = ?1 ORDER BY seq DESC LIMIT ?2;"
                : "SELECT seq, receipt_id, context_id, action, subject_ref, decision, refusal_code, prev_hash, entry_hash, bundle_json, payload_json, hlc_wall_ms, hlc_logical, hlc_node_id, created_at_ms FROM oplog ORDER BY seq DESC LIMIT ?1;"
        );
        if (hasFilter) {
            st.bindText(1, contextIdFilter.trimmed());
            st.bindInt(2, capped);
        } else {
            st.bindInt(1, capped);
        }
        while (st.stepRow()) {
            OplogRecord r;
            r.seq = st.colInt64(0);
            r.receiptId = st.colText(1);
            r.contextId = st.colText(2);
            r.action = st.colText(3);
            r.subjectRef = st.colText(4);
            r.decision = st.colText(5);
            r.refusalCode = st.colText(6);
            r.prevHash = st.colText(7);
            r.entryHash = st.colText(8);
            r.bundle = QJsonDocument::fromJson(st.colText(9).toUtf8()).object();
            r.payload = QJsonDocument::fromJson(st.colText(10).toUtf8()).object();
            r.hlc = HlcTimestamp{st.colInt64(11), st.colInt64(12), st.colText(13)};
            r.createdAtMs = st.colInt64(14);
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

} // namespace OmarchyKit::AgentMesh
