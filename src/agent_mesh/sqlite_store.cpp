// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/sqlite_store.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>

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
#include <limits>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

constexpr int kCurrentSchemaVersion = 4;

QString zeroOplogHash() {
    return QString(64, QLatin1Char('0'));
}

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

constexpr const char *kMigrationV2TablesSql = R"SQL(
CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_tasks_caller_idempotency
    ON mcp_tasks(caller_id, idempotency_key) WHERE idempotency_key != '';
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_group
    ON mcp_tasks(group_id, created_at_ms ASC) WHERE group_id != '';
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_parent
    ON mcp_tasks(parent_task_id, created_at_ms ASC) WHERE parent_task_id != '';

CREATE TABLE IF NOT EXISTS pending_elicitations (
    elicitation_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    caller_id TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'form',
    message TEXT NOT NULL DEFAULT '',
    schema_json TEXT NOT NULL DEFAULT '{}',
    url TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    response_json TEXT NOT NULL DEFAULT '{}',
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_elicitations_task ON pending_elicitations(task_id, status);
CREATE INDEX IF NOT EXISTS idx_pending_elicitations_expires ON pending_elicitations(expires_at_ms);

CREATE TABLE IF NOT EXISTS gate_challenges (
    challenge_id TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'exception_gate',
    action_kind TEXT NOT NULL DEFAULT '',
    risk_class TEXT NOT NULL DEFAULT 'destructive',
    context_id TEXT NOT NULL DEFAULT 'personal',
    scope TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    proposal_digest TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    armed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    auth_method TEXT NOT NULL DEFAULT '',
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gate_challenges_status ON gate_challenges(status, expires_at_ms);

CREATE TABLE IF NOT EXISTS consumed_nonces (
    nonce TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL DEFAULT '',
    consumed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_consumed_nonces_expires ON consumed_nonces(expires_at_ms);

CREATE TABLE IF NOT EXISTS task_groups (
    group_id TEXT PRIMARY KEY,
    parent_task_id TEXT NOT NULL DEFAULT '',
    policy TEXT NOT NULL DEFAULT 'collect_all',
    max_concurrency INTEGER NOT NULL DEFAULT 4,
    total_items INTEGER NOT NULL DEFAULT 0,
    completed_items INTEGER NOT NULL DEFAULT 0,
    failed_items INTEGER NOT NULL DEFAULT 0,
    cancelled_items INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running',
    summary_json TEXT NOT NULL DEFAULT '{}',
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_groups_status ON task_groups(status, updated_at_ms DESC);
)SQL";

constexpr const char *kMigrationV3TablesSql = R"SQL(
CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL DEFAULT '',
    gate_tier TEXT NOT NULL DEFAULT 'exception_gate',
    status TEXT NOT NULL DEFAULT 'pending',
    origin_app TEXT NOT NULL DEFAULT '',
    origin_agent TEXT NOT NULL DEFAULT '',
    target_app TEXT NOT NULL DEFAULT '',
    target_agent TEXT NOT NULL DEFAULT '',
    routed_door_id TEXT NOT NULL DEFAULT '',
    routed_door_app TEXT NOT NULL DEFAULT '',
    action_kind TEXT NOT NULL DEFAULT '',
    risk_class TEXT NOT NULL DEFAULT 'destructive',
    context_id TEXT NOT NULL DEFAULT 'personal',
    workflow_id TEXT NOT NULL DEFAULT '',
    audience TEXT NOT NULL DEFAULT '',
    scopes_json TEXT NOT NULL DEFAULT '[]',
    max_ops INTEGER NOT NULL DEFAULT 1,
    txn_context_hash TEXT NOT NULL DEFAULT '',
    proposal_digest TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    request_json TEXT NOT NULL DEFAULT '{}',
    handback_json TEXT NOT NULL DEFAULT '{}',
    decision TEXT NOT NULL DEFAULT '',
    decided_by_door_id TEXT NOT NULL DEFAULT '',
    decided_by_pid INTEGER NOT NULL DEFAULT -1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approval_requests_status ON approval_requests(status, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_approval_requests_door ON approval_requests(routed_door_id, status);
CREATE INDEX IF NOT EXISTS idx_approval_requests_challenge ON approval_requests(challenge_id);
)SQL";

constexpr const char *kMigrationV4TablesSql = R"SQL(
CREATE TABLE IF NOT EXISTS standalone_challenges (
    challenge_id TEXT PRIMARY KEY REFERENCES gate_challenges(challenge_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS approval_presentations (
    approval_id TEXT PRIMARY KEY REFERENCES approval_requests(approval_id) ON DELETE CASCADE,
    door_epoch TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK(generation > 0),
    requester_boot TEXT NOT NULL,
    requester_pid INTEGER NOT NULL,
    requester_start TEXT NOT NULL,
    requester_app TEXT NOT NULL,
    movable INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_policies (
    operator_uid INTEGER NOT NULL,
    context_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision > 0),
    default_app TEXT NOT NULL,
    only_app TEXT NOT NULL,
    action_apps TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY(operator_uid,context_id)
);
)SQL";

QString encodeStringListJson(const QStringList &items) {
    QJsonArray arr;
    for (const QString &s : items) {
        arr.append(s);
    }
    return QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));
}

QStringList decodeStringListJson(const QString &raw) {
    QStringList out;
    const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
    if (doc.isArray()) {
        for (const QJsonValue &v : doc.array()) {
            const QString s = v.toString().trimmed();
            if (!s.isEmpty()) {
                out.append(s);
            }
        }
    }
    return out;
}

SqliteTaskRow readTaskRow(const SqliteStatement &st) {
    SqliteTaskRow r;
    r.taskId = st.colText(0);
    r.callerId = st.colText(1);
    r.callerPid = st.colInt64(2);
    r.method = st.colText(3);
    r.toolName = st.colText(4);
    r.status = st.colText(5);
    r.statusMessage = st.colText(6);
    r.request = QJsonDocument::fromJson(st.colText(7).toUtf8()).object();
    r.result = QJsonDocument::fromJson(st.colText(8).toUtf8()).object();
    r.elicitation = QJsonDocument::fromJson(st.colText(9).toUtf8()).object();
    r.ttlMs = st.colInt64(10);
    r.pollIntervalMs = st.colInt(11);
    r.idempotencyKey = st.colText(12);
    r.parentTaskId = st.colText(13);
    r.groupId = st.colText(14);
    r.hlc = HlcTimestamp{st.colInt64(15), st.colInt64(16), st.colText(17)};
    r.createdAtMs = st.colInt64(18);
    r.updatedAtMs = st.colInt64(19);
    r.expiresAtMs = st.colInt64(20);
    return r;
}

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

QJsonObject PendingElicitationRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("elicitation_id"), elicitationId},
        {QStringLiteral("task_id"), taskId},
        {QStringLiteral("caller_id"), callerId},
        {QStringLiteral("mode"), mode},
        {QStringLiteral("message"), message},
        {QStringLiteral("requested_schema"), requestedSchema},
        {QStringLiteral("url"), url},
        {QStringLiteral("status"), status},
        {QStringLiteral("response"), response},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("updated_at_ms"), updatedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
    };
}

QJsonObject GateChallengeRow::toJson() const {
    QJsonObject obj{
        {QStringLiteral("challenge_id"), challengeId},
        {QStringLiteral("tier"), tier},
        {QStringLiteral("action_kind"), actionKind},
        {QStringLiteral("risk_class"), riskClass},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("scope"), scope},
        {QStringLiteral("summary"), summary},
        {QStringLiteral("proposal_digest"), proposalDigest},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("armed_at_ms"), armedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs},
        {QStringLiteral("status"), status},
        {QStringLiteral("auth_method"), authMethod},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
    };
    if (maxOps > 0) {
        obj.insert(QStringLiteral("max_ops"), maxOps);
    }
    if (!scopes.isEmpty()) {
        obj.insert(QStringLiteral("scopes"), QJsonArray::fromStringList(scopes));
    }
    if (!audience.isEmpty()) {
        obj.insert(QStringLiteral("audience"), audience);
    }
    if (!txnContextHash.isEmpty()) {
        obj.insert(QStringLiteral("txn_context_hash"), txnContextHash);
    }
    if (!originApp.isEmpty()) {
        obj.insert(QStringLiteral("origin_app"), originApp);
    }
    if (!targetApp.isEmpty()) {
        obj.insert(QStringLiteral("target_app"), targetApp);
    }
    return obj;
}

QJsonObject ApprovalRequestRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("approval_id"), approvalId},
        {QStringLiteral("challenge_id"), challengeId},
        {QStringLiteral("gate_tier"), gateTier},
        {QStringLiteral("status"), status},
        {QStringLiteral("origin_app"), originApp},
        {QStringLiteral("origin_agent"), originAgent},
        {QStringLiteral("target_app"), targetApp},
        {QStringLiteral("target_agent"), targetAgent},
        {QStringLiteral("routed_door_id"), routedDoorId},
        {QStringLiteral("routed_door_app"), routedDoorApp},
        {QStringLiteral("action_kind"), actionKind},
        {QStringLiteral("risk_class"), riskClass},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("workflow_id"), workflowId},
        {QStringLiteral("audience"), audience},
        {QStringLiteral("scopes"), QJsonArray::fromStringList(scopes)},
        {QStringLiteral("max_ops"), maxOps},
        {QStringLiteral("txn_context_hash"), txnContextHash},
        {QStringLiteral("proposal_digest"), proposalDigest},
        {QStringLiteral("summary"), summary},
        {QStringLiteral("request"), requestJson},
        {QStringLiteral("handback"), handbackJson},
        {QStringLiteral("decision"), decision},
        {QStringLiteral("decided_by_door_id"), decidedByDoorId},
        {QStringLiteral("decided_by_pid"), decidedByPid},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("updated_at_ms"), updatedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
    };
}

QJsonObject TaskGroupRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("group_id"), groupId},
        {QStringLiteral("parent_task_id"), parentTaskId},
        {QStringLiteral("policy"), policy},
        {QStringLiteral("max_concurrency"), maxConcurrency},
        {QStringLiteral("total_items"), totalItems},
        {QStringLiteral("completed_items"), completedItems},
        {QStringLiteral("failed_items"), failedItems},
        {QStringLiteral("cancelled_items"), cancelledItems},
        {QStringLiteral("status"), status},
        {QStringLiteral("summary"), summary},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("updated_at_ms"), updatedAtMs},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
    };
}

QJsonObject SqliteTaskRow::toJson() const {
    return QJsonObject{
        {QStringLiteral("task_id"), taskId},
        {QStringLiteral("caller_id"), callerId},
        {QStringLiteral("caller_pid"), callerPid},
        {QStringLiteral("method"), method},
        {QStringLiteral("tool_name"), toolName},
        {QStringLiteral("status"), status},
        {QStringLiteral("status_message"), statusMessage},
        {QStringLiteral("request"), request},
        {QStringLiteral("result"), result},
        {QStringLiteral("elicitation"), elicitation},
        {QStringLiteral("ttl_ms"), ttlMs},
        {QStringLiteral("poll_interval_ms"), pollIntervalMs},
        {QStringLiteral("idempotency_key"), idempotencyKey},
        {QStringLiteral("parent_task_id"), parentTaskId},
        {QStringLiteral("group_id"), groupId},
        {QStringLiteral("hlc_wall_ms"), hlc.wallMs},
        {QStringLiteral("hlc_logical"), hlc.logical},
        {QStringLiteral("hlc_node_id"), hlc.nodeId},
        {QStringLiteral("created_at_ms"), createdAtMs},
        {QStringLiteral("updated_at_ms"), updatedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs},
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

namespace {

bool readOwnerOnlyHex64File(const QString &path, QString &hexOut, QString *errorOut) {
    const QByteArray rawPath = QFile::encodeName(path);
    const int fd = ::open(rawPath.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to open SQLCipher key file: ") + path;
        }
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0) {
        ::close(fd);
        if (errorOut) {
            *errorOut = QStringLiteral("SQLCipher key file failed ownership or 0600/0400 permission check: ") + path;
        }
        return false;
    }
    QByteArray buf(256, '\0');
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    ::close(fd);
    if (n <= 0 || n >= 256) {
        if (!buf.isEmpty()) {
            OPENSSL_cleanse(buf.data(), static_cast<size_t>(buf.size()));
        }
        if (errorOut) {
            *errorOut = QStringLiteral("Invalid SQLCipher key file size: ") + path;
        }
        return false;
    }
    buf.truncate(static_cast<int>(n));
    const QString text = QString::fromLatin1(buf.trimmed());
    OPENSSL_cleanse(buf.data(), static_cast<size_t>(buf.size()));
    if (!SqliteStore::isValidEncryptionKeyHex(text)) {
        if (errorOut) {
            *errorOut = QStringLiteral("SQLCipher key file does not contain a valid 64-hex key: ") + path;
        }
        return false;
    }
    hexOut = text.toLower();
    return true;
}

bool hasPlaintextSqliteHeader(const QString &dbPath) {
    const QByteArray raw = QFile::encodeName(dbPath);
    const int fd = ::open(raw.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char hdr[16] {};
    const ssize_t n = ::read(fd, hdr, sizeof(hdr));
    ::close(fd);
    static constexpr char kMagic[16] = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', '\0'};
    return n == 16 && std::memcmp(hdr, kMagic, 16) == 0;
}

bool migratePlaintextSqliteToSqlCipher(const QString &dbPath, const QString &keyHexLower, QString *errorOut) {
    const QString tmpPath = dbPath + QStringLiteral(".enc.tmp.") + QString::number(::getpid());
    const QByteArray rawDb = QFile::encodeName(dbPath);
    const QByteArray rawTmp = QFile::encodeName(tmpPath);

    (void)::unlink(rawTmp.constData());
    const int preFd = ::open(rawTmp.constData(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (preFd < 0) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to allocate temporary encrypted migration database");
        }
        return false;
    }
    ::close(preFd);

    sqlite3 *plainDb = nullptr;
    if (sqlite3_open_v2(rawDb.constData(), &plainDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to open plaintext database for SQLCipher migration");
        }
        if (plainDb) {
            sqlite3_close_v2(plainDb);
        }
        (void)::unlink(rawTmp.constData());
        return false;
    }

    auto cleanupFail = [&](const QString &msg) -> bool {
        if (errorOut) {
            *errorOut = msg;
        }
        if (plainDb) {
            sqlite3_close_v2(plainDb);
            plainDb = nullptr;
        }
        (void)::unlink(rawTmp.constData());
        return false;
    };

    QString sqlErr;
    (void)execSql(plainDb, "PRAGMA wal_checkpoint(TRUNCATE);", &sqlErr);

    const QByteArray keyClause = QByteArray("x'") + keyHexLower.toLatin1() + QByteArray("'");
    char *attachSql = sqlite3_mprintf("ATTACH DATABASE %Q AS encrypted KEY %Q;", rawTmp.constData(), keyClause.constData());
    if (!attachSql) {
        return cleanupFail(QStringLiteral("Out of memory formatting SQLCipher ATTACH"));
    }
    const bool attachOk = execSql(plainDb, attachSql, &sqlErr);
    OPENSSL_cleanse(attachSql, std::strlen(attachSql));
    sqlite3_free(attachSql);
    if (!attachOk) {
        return cleanupFail(QStringLiteral("Failed SQLCipher ATTACH migration: ") + sqlErr);
    }

    if (!execSql(plainDb, "PRAGMA encrypted.cipher_page_size = 4096;", &sqlErr)
        || !execSql(plainDb, "SELECT sqlcipher_export('encrypted');", &sqlErr)
        || !execSql(plainDb, "DETACH DATABASE encrypted;", &sqlErr)) {
        return cleanupFail(QStringLiteral("Failed sqlcipher_export migration: ") + sqlErr);
    }

    sqlite3_close_v2(plainDb);
    plainDb = nullptr;

    struct stat tmpSt {};
    const int chkFd = ::open(rawTmp.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (chkFd < 0 || ::fstat(chkFd, &tmpSt) != 0 || tmpSt.st_size < 4096 || ::chmod(rawTmp.constData(), 0600) != 0) {
        if (chkFd >= 0) {
            ::close(chkFd);
        }
        (void)::unlink(rawTmp.constData());
        if (errorOut) {
            *errorOut = QStringLiteral("Encrypted migration output validation failed");
        }
        return false;
    }
    (void)::fsync(chkFd);
    ::close(chkFd);

    if (hasPlaintextSqliteHeader(tmpPath)) {
        (void)::unlink(rawTmp.constData());
        if (errorOut) {
            *errorOut = QStringLiteral("Encrypted migration output still has plaintext SQLite header");
        }
        return false;
    }

    if (::rename(rawTmp.constData(), rawDb.constData()) != 0) {
        (void)::unlink(rawTmp.constData());
        if (errorOut) {
            *errorOut = QStringLiteral("Failed atomic rename of migrated SQLCipher database");
        }
        return false;
    }

    const QByteArray walPath = QFile::encodeName(dbPath + QStringLiteral("-wal"));
    const QByteArray shmPath = QFile::encodeName(dbPath + QStringLiteral("-shm"));
    (void)::unlink(walPath.constData());
    (void)::unlink(shmPath.constData());
    return true;
}

} // namespace

QString SqliteStore::loadOrProvisionKeyHex(
    const QString &dbPath,
    const QString &credentialName,
    const QString &envVarName,
    QString *errorOut
) {
    if (!hasSqlCipherSupport()) {
        if (errorOut) {
            *errorOut = QStringLiteral("SQLCipher support is required for database key provisioning");
        }
        return {};
    }

    if (!envVarName.trimmed().isEmpty()) {
        QString envVal = qEnvironmentVariable(envVarName.trimmed().toUtf8().constData()).trimmed();
        if (!envVal.isEmpty()) {
            const bool valid = isValidEncryptionKeyHex(envVal);
            if (!valid) {
                OPENSSL_cleanse(envVal.data(), static_cast<size_t>(envVal.size()) * sizeof(QChar));
                if (errorOut) {
                    *errorOut = QStringLiteral("Invalid 64-hex SQLCipher key in environment variable: ") + envVarName;
                }
                return {};
            }
            const QString lowered = envVal.toLower();
            OPENSSL_cleanse(envVal.data(), static_cast<size_t>(envVal.size()) * sizeof(QChar));
            return lowered;
        }
    }

    const QString credDir = qEnvironmentVariable("CREDENTIALS_DIRECTORY").trimmed();
    if (!credDir.isEmpty() && !credentialName.trimmed().isEmpty()) {
        const QString credPath = QDir(credDir).filePath(credentialName.trimmed());
        if (QFileInfo::exists(credPath)) {
            QString hexKey;
            if (!readOwnerOnlyHex64File(credPath, hexKey, errorOut)) {
                return {};
            }
            return hexKey;
        }
    }

    const QString cleanDb = dbPath.trimmed();
    if (cleanDb.isEmpty() || cleanDb == QLatin1String(":memory:")) {
        if (errorOut) {
            *errorOut = QStringLiteral("Cannot provision keyfile for empty or :memory: database path");
        }
        return {};
    }

    const QFileInfo dbFi(cleanDb);
    QString dirErr;
    if (!Core::FsUtil::ensurePrivateDir0700(dbFi.absolutePath(), &dirErr)) {
        if (errorOut) {
            *errorOut = dirErr;
        }
        return {};
    }

    const QString keyPath = dbFi.absolutePath() + QStringLiteral("/.") + dbFi.fileName() + QStringLiteral(".key");
    struct stat st {};
    const QByteArray rawKeyPath = QFile::encodeName(keyPath);
    if (::lstat(rawKeyPath.constData(), &st) == 0) {
        QString existing;
        if (!readOwnerOnlyHex64File(keyPath, existing, errorOut)) {
            return {};
        }
        return existing;
    }

    QByteArray raw32 = Crypto::randomBytes(32);
    if (raw32.size() != 32) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to generate 256-bit SQLCipher key");
        }
        return {};
    }
    QByteArray hexBytes = raw32.toHex();
    OPENSSL_cleanse(raw32.data(), static_cast<size_t>(raw32.size()));

    const int fd = ::open(rawKeyPath.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            OPENSSL_cleanse(hexBytes.data(), static_cast<size_t>(hexBytes.size()));
            QString raced;
            if (readOwnerOnlyHex64File(keyPath, raced, errorOut)) {
                return raced;
            }
            return {};
        }
        OPENSSL_cleanse(hexBytes.data(), static_cast<size_t>(hexBytes.size()));
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to create SQLCipher keyfile: ") + keyPath;
        }
        return {};
    }

    QByteArray payload = hexBytes + '\n';
    const ssize_t written = ::write(fd, payload.constData(), static_cast<size_t>(payload.size()));
    const int fsyncRc = ::fsync(fd);
    ::close(fd);
    OPENSSL_cleanse(payload.data(), static_cast<size_t>(payload.size()));
    if (written != payload.size() || fsyncRc != 0) {
        OPENSSL_cleanse(hexBytes.data(), static_cast<size_t>(hexBytes.size()));
        (void)::unlink(rawKeyPath.constData());
        if (errorOut) {
            *errorOut = QStringLiteral("Short write creating SQLCipher keyfile: ") + keyPath;
        }
        return {};
    }

    const QString result = QString::fromLatin1(hexBytes);
    OPENSSL_cleanse(hexBytes.data(), static_cast<size_t>(hexBytes.size()));
    return result;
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
            if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || st.st_nlink != 1) {
                return fail(
                    SqliteOpenError::PermissionError,
                    QStringLiteral("PermissionError"),
                    QStringLiteral("Database or sidecar must be a single-link regular file owned by the current user")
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
        if (!trimmedKey.isEmpty() && fi.exists() && hasPlaintextSqliteHeader(cleanPath)) {
            QString migErr;
            if (!migratePlaintextSqliteToSqlCipher(cleanPath, trimmedKey.toLower(), &migErr)) {
                return fail(SqliteOpenError::MigrationFailed, QStringLiteral("MigrationFailed"), migErr);
            }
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

    tailEntryHash_ = queryOplogTailHashLocked();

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
    tailEntryHash_.clear();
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

QString SqliteStore::queryOplogTailHashLocked() const {
    if (!db_) {
        return zeroOplogHash();
    }
    try {
        SqliteStatement tailSt(db_, "SELECT entry_hash FROM oplog ORDER BY seq DESC LIMIT 1;");
        if (tailSt.stepRow()) {
            const QString h = tailSt.colText(0);
            if (!h.isEmpty()) {
                return h;
            }
        }
    } catch (...) {
    }
    return zeroOplogHash();
}

bool SqliteStore::runMigrationsLocked(QString *errorOut) {
    try {
        SqliteTransaction tx(db_);
        if (!execSql(db_, kMigrationV1Sql, errorOut)) {
            return false;
        }

        auto hasMigration = [&](int ver) -> bool {
            SqliteStatement check(db_, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?1;");
            check.bindInt(1, ver);
            return check.stepRow() && check.colInt(0) > 0;
        };
        auto recordMigration = [&](int ver) {
            SqliteStatement ins(db_, "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?1, ?2);");
            ins.bindInt(1, ver);
            ins.bindText(2, utcIsoFromMs(clockMs_()));
            ins.execDone();
        };

        if (!hasMigration(1)) {
            recordMigration(1);
        }

        if (!hasMigration(2)) {
            // Safe v1 -> v2 live migration: inspect PRAGMA table_info(mcp_tasks) before adding columns.
            QSet<QString> mcpTaskCols;
            {
                SqliteStatement infoSt(db_, "PRAGMA table_info(mcp_tasks);");
                while (infoSt.stepRow()) {
                    mcpTaskCols.insert(infoSt.colText(1));
                }
            }
            if (!mcpTaskCols.contains(QStringLiteral("idempotency_key"))) {
                if (!execSql(db_, "ALTER TABLE mcp_tasks ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }
            if (!mcpTaskCols.contains(QStringLiteral("parent_task_id"))) {
                if (!execSql(db_, "ALTER TABLE mcp_tasks ADD COLUMN parent_task_id TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }
            if (!mcpTaskCols.contains(QStringLiteral("group_id"))) {
                if (!execSql(db_, "ALTER TABLE mcp_tasks ADD COLUMN group_id TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }
            if (!execSql(db_, kMigrationV2TablesSql, errorOut)) {
                return false;
            }
            recordMigration(2);
        }

        if (!hasMigration(3)) {
            // Safe v2 -> v3 additive migration: inspect PRAGMA table_info before adding columns.
            auto readTableCols = [&](const char *pragmaSql) -> QSet<QString> {
                QSet<QString> cols;
                SqliteStatement st(db_, pragmaSql);
                while (st.stepRow()) {
                    cols.insert(st.colText(1));
                }
                return cols;
            };

            const QSet<QString> rgCols = readTableCols("PRAGMA table_info(runtime_grants);");
            if (!rgCols.contains(QStringLiteral("max_ops"))) {
                if (!execSql(db_, "ALTER TABLE runtime_grants ADD COLUMN max_ops INTEGER NOT NULL DEFAULT 0;", errorOut)) {
                    return false;
                }
            }
            if (!rgCols.contains(QStringLiteral("used_ops"))) {
                if (!execSql(db_, "ALTER TABLE runtime_grants ADD COLUMN used_ops INTEGER NOT NULL DEFAULT 0;", errorOut)) {
                    return false;
                }
            }

            const QSet<QString> gcCols = readTableCols("PRAGMA table_info(gate_challenges);");
            if (!gcCols.contains(QStringLiteral("max_ops"))) {
                if (!execSql(db_, "ALTER TABLE gate_challenges ADD COLUMN max_ops INTEGER NOT NULL DEFAULT 0;", errorOut)) {
                    return false;
                }
            }
            if (!gcCols.contains(QStringLiteral("scopes_json"))) {
                if (!execSql(db_, "ALTER TABLE gate_challenges ADD COLUMN scopes_json TEXT NOT NULL DEFAULT '[]';", errorOut)) {
                    return false;
                }
            }
            if (!gcCols.contains(QStringLiteral("audience"))) {
                if (!execSql(db_, "ALTER TABLE gate_challenges ADD COLUMN audience TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }
            if (!gcCols.contains(QStringLiteral("txn_context_hash"))) {
                if (!execSql(db_, "ALTER TABLE gate_challenges ADD COLUMN txn_context_hash TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }
            if (!gcCols.contains(QStringLiteral("origin_app"))) {
                if (!execSql(db_, "ALTER TABLE gate_challenges ADD COLUMN origin_app TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }
            if (!gcCols.contains(QStringLiteral("target_app"))) {
                if (!execSql(db_, "ALTER TABLE gate_challenges ADD COLUMN target_app TEXT NOT NULL DEFAULT '';", errorOut)) {
                    return false;
                }
            }

            if (!execSql(db_, kMigrationV3TablesSql, errorOut)) {
                return false;
            }
            recordMigration(3);
        }
        if (!hasMigration(4)) {
            // V3 has no authenticated presentation epoch. Refuse the whole upgrade while a
            // prior owner can still reply. BEGIN IMMEDIATE excludes a concurrent admission.
            SqliteStatement openRequest(db_, R"SQL(
                SELECT 1 FROM approval_requests
                WHERE status='pending' AND (expires_at_ms<=0 OR expires_at_ms>?1)
                UNION ALL
                SELECT 1 FROM gate_challenges
                WHERE status='pending' AND (expires_at_ms<=0 OR expires_at_ms>?1) LIMIT 1;
            )SQL");
            openRequest.bindInt64(1, clockMs_());
            if (openRequest.stepRow()) {
                if (errorOut) *errorOut = QStringLiteral("approval_upgrade_pending");
                return false;
            }
            if (!execSql(db_, kMigrationV4TablesSql, errorOut)) return false;
            recordMigration(4);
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
        const OplogRecord opRec = appendOplogLocked(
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
        if (!opRec.entryHash.isEmpty()) {
            tailEntryHash_ = opRec.entryHash;
        }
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
        const HlcTimestamp hlc = tickHlcLocked();
        const QString rid = QStringLiteral("rc-") + QString::fromLatin1(Crypto::randomBytes(16).toHex());

        auto prepareEntry = [&](const QString &prevHash, QJsonObject *bundleOut, QString *entryHashOut) {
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
            *bundleOut = std::move(bundleJson);
            *entryHashOut = Crypto::sha256Hex(canonicalLink);
        };

        // Pre-TX PQC signing: perform expensive ReceiptSigner::sign() (Ed25519 + ML-DSA-65)
        // BEFORE opening BEGIN IMMEDIATE so the SQLite write lock is held only for the INSERT.
        QString expectedPrevHash = tailEntryHash_.isEmpty() ? zeroOplogHash() : tailEntryHash_;
        QJsonObject bundleJson;
        QString entryHash;
        prepareEntry(expectedPrevHash, &bundleJson, &entryHash);

        SqliteTransaction tx(db_);
        const QString actualPrevHash = queryOplogTailHashLocked();
        if (actualPrevHash != expectedPrevHash) {
            // An external process appended concurrently; re-sign once against actual tail.
            expectedPrevHash = actualPrevHash;
            prepareEntry(expectedPrevHash, &bundleJson, &entryHash);
        }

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
        ins.bindText(7, expectedPrevHash);
        ins.bindText(8, entryHash);
        ins.bindText(9, QString::fromUtf8(QJsonDocument(bundleJson).toJson(QJsonDocument::Compact)));
        ins.bindText(10, QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact)));
        ins.bindInt64(11, hlc.wallMs);
        ins.bindInt64(12, hlc.logical);
        ins.bindText(13, hlc.nodeId);
        ins.bindInt64(14, hlc.wallMs);
        ins.execDone();

        const qint64 seq = static_cast<qint64>(sqlite3_last_insert_rowid(db_));
        tx.commit();

        // Update cached tail hash ONLY after commit succeeds so rolled-back TX never poisons cache.
        tailEntryHash_ = entryHash;

        OplogRecord rec;
        rec.seq = seq;
        rec.receiptId = rid;
        rec.contextId = contextId;
        rec.action = action;
        rec.subjectRef = subjectRef;
        rec.decision = decision;
        rec.refusalCode = refusalCode;
        rec.prevHash = expectedPrevHash;
        rec.entryHash = entryHash;
        rec.bundle = bundleJson;
        rec.payload = payload;
        rec.hlc = hlc;
        rec.createdAtMs = hlc.wallMs;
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

// ----------------------------------------------------------------------------
// Schema v2: pending_elicitations
// ----------------------------------------------------------------------------

bool SqliteStore::upsertPendingElicitation(const PendingElicitationRow &row, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || row.elicitationId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid elicitationId or database closed");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const qint64 now = hlc.wallMs;
        SqliteStatement st(db_, R"SQL(
            INSERT INTO pending_elicitations(
                elicitation_id, task_id, caller_id, mode, message, schema_json, url,
                status, response_json, created_at_ms, updated_at_ms, expires_at_ms,
                hlc_wall_ms, hlc_logical, hlc_node_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(elicitation_id) DO UPDATE SET
                task_id = excluded.task_id,
                caller_id = excluded.caller_id,
                mode = excluded.mode,
                message = excluded.message,
                schema_json = excluded.schema_json,
                url = excluded.url,
                status = excluded.status,
                response_json = excluded.response_json,
                updated_at_ms = excluded.updated_at_ms,
                expires_at_ms = excluded.expires_at_ms,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id;
        )SQL");
        st.bindText(1, row.elicitationId.trimmed());
        st.bindText(2, row.taskId.trimmed());
        st.bindText(3, row.callerId.trimmed());
        st.bindText(4, row.mode.trimmed().isEmpty() ? QStringLiteral("form") : row.mode.trimmed());
        st.bindText(5, row.message);
        st.bindText(6, QString::fromUtf8(QJsonDocument(row.requestedSchema).toJson(QJsonDocument::Compact)));
        st.bindText(7, row.url);
        st.bindText(8, row.status.trimmed().isEmpty() ? QStringLiteral("pending") : row.status.trimmed());
        st.bindText(9, QString::fromUtf8(QJsonDocument(row.response).toJson(QJsonDocument::Compact)));
        st.bindInt64(10, row.createdAtMs > 0 ? row.createdAtMs : now);
        st.bindInt64(11, row.updatedAtMs > 0 ? row.updatedAtMs : now);
        st.bindInt64(12, row.expiresAtMs);
        st.bindInt64(13, hlc.wallMs);
        st.bindInt64(14, hlc.logical);
        st.bindText(15, hlc.nodeId);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<PendingElicitationRow> SqliteStore::getPendingElicitation(const QString &elicitationId) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || elicitationId.trimmed().isEmpty()) {
        return std::nullopt;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT elicitation_id, task_id, caller_id, mode, message, schema_json, url,
                   status, response_json, created_at_ms, updated_at_ms, expires_at_ms,
                   hlc_wall_ms, hlc_logical, hlc_node_id
            FROM pending_elicitations WHERE elicitation_id = ?1;
        )SQL");
        st.bindText(1, elicitationId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        PendingElicitationRow r;
        r.elicitationId = st.colText(0);
        r.taskId = st.colText(1);
        r.callerId = st.colText(2);
        r.mode = st.colText(3);
        r.message = st.colText(4);
        r.requestedSchema = QJsonDocument::fromJson(st.colText(5).toUtf8()).object();
        r.url = st.colText(6);
        r.status = st.colText(7);
        r.response = QJsonDocument::fromJson(st.colText(8).toUtf8()).object();
        r.createdAtMs = st.colInt64(9);
        r.updatedAtMs = st.colInt64(10);
        r.expiresAtMs = st.colInt64(11);
        r.hlc = HlcTimestamp{st.colInt64(12), st.colInt64(13), st.colText(14)};
        return r;
    } catch (...) {
        return std::nullopt;
    }
}

QVector<PendingElicitationRow> SqliteStore::listPendingElicitations(
    const QString &taskId,
    bool onlyPending,
    int limit
) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<PendingElicitationRow> out;
    if (!db_) {
        return out;
    }
    try {
        QString sql = QStringLiteral(
            "SELECT elicitation_id, task_id, caller_id, mode, message, schema_json, url, "
            "status, response_json, created_at_ms, updated_at_ms, expires_at_ms, "
            "hlc_wall_ms, hlc_logical, hlc_node_id FROM pending_elicitations WHERE 1=1"
        );
        if (!taskId.trimmed().isEmpty()) {
            sql += QStringLiteral(" AND task_id = ?1");
        }
        if (onlyPending) {
            sql += QStringLiteral(" AND status = 'pending'");
        }
        sql += QStringLiteral(" ORDER BY created_at_ms ASC LIMIT ?2;");
        const QByteArray sqlBytes = sql.toUtf8();
        SqliteStatement st(db_, sqlBytes.constData());
        if (!taskId.trimmed().isEmpty()) {
            st.bindText(1, taskId.trimmed());
        }
        st.bindInt(2, std::clamp(limit, 1, 500));
        while (st.stepRow()) {
            PendingElicitationRow r;
            r.elicitationId = st.colText(0);
            r.taskId = st.colText(1);
            r.callerId = st.colText(2);
            r.mode = st.colText(3);
            r.message = st.colText(4);
            r.requestedSchema = QJsonDocument::fromJson(st.colText(5).toUtf8()).object();
            r.url = st.colText(6);
            r.status = st.colText(7);
            r.response = QJsonDocument::fromJson(st.colText(8).toUtf8()).object();
            r.createdAtMs = st.colInt64(9);
            r.updatedAtMs = st.colInt64(10);
            r.expiresAtMs = st.colInt64(11);
            r.hlc = HlcTimestamp{st.colInt64(12), st.colInt64(13), st.colText(14)};
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

bool SqliteStore::resolvePendingElicitation(
    const QString &elicitationId,
    const QString &status,
    const QJsonObject &response,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || elicitationId.trimmed().isEmpty() || status.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid elicitation resolution parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE pending_elicitations
            SET status = ?2, response_json = ?3, updated_at_ms = ?4,
                hlc_wall_ms = ?5, hlc_logical = ?6, hlc_node_id = ?7
            WHERE elicitation_id = ?1;
        )SQL");
        st.bindText(1, elicitationId.trimmed());
        st.bindText(2, status.trimmed());
        st.bindText(3, QString::fromUtf8(QJsonDocument(response).toJson(QJsonDocument::Compact)));
        st.bindInt64(4, hlc.wallMs);
        st.bindInt64(5, hlc.wallMs);
        st.bindInt64(6, hlc.logical);
        st.bindText(7, hlc.nodeId);
        st.execDone();
        const int changed = sqlite3_changes(db_);
        tx.commit();
        return changed > 0;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

bool SqliteStore::consumePendingElicitation(
    const QString &elicitationId,
    const QString &callerId,
    const QString &nextStatus,
    const QJsonObject &response,
    qint64 nowMs,
    const QString &expectedTaskId,
    QString *linkedTaskIdOut,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const QString eid = elicitationId.trimmed();
    const QString caller = callerId.trimmed();
    const QString targetStatus = nextStatus.trimmed().isEmpty() ? QStringLiteral("consumed") : nextStatus.trimmed();
    const QString reqTaskId = expectedTaskId.trimmed();
    if (!db_ || eid.isEmpty() || caller.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
        return false;
    }
    const qint64 now = nowMs > 0 ? nowMs : clockMs_();
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const QString respJson = QString::fromUtf8(QJsonDocument(response).toJson(QJsonDocument::Compact));

        if (reqTaskId.isEmpty()) {
            SqliteStatement st(db_, R"SQL(
                UPDATE pending_elicitations
                SET status = ?3,
                    response_json = ?4,
                    updated_at_ms = ?5,
                    hlc_wall_ms = ?6,
                    hlc_logical = ?7,
                    hlc_node_id = ?8
                WHERE elicitation_id = ?1
                  AND caller_id = ?2
                  AND status = 'pending'
                  AND (expires_at_ms <= 0 OR expires_at_ms > ?5);
            )SQL");
            st.bindText(1, eid);
            st.bindText(2, caller);
            st.bindText(3, targetStatus);
            st.bindText(4, respJson);
            st.bindInt64(5, now);
            st.bindInt64(6, hlc.wallMs);
            st.bindInt64(7, hlc.logical);
            st.bindText(8, hlc.nodeId);
            st.execDone();
        } else {
            SqliteStatement st(db_, R"SQL(
                UPDATE pending_elicitations
                SET status = ?3,
                    response_json = ?4,
                    updated_at_ms = ?5,
                    hlc_wall_ms = ?6,
                    hlc_logical = ?7,
                    hlc_node_id = ?8
                WHERE elicitation_id = ?1
                  AND caller_id = ?2
                  AND task_id = ?9
                  AND status = 'pending'
                  AND (expires_at_ms <= 0 OR expires_at_ms > ?5);
            )SQL");
            st.bindText(1, eid);
            st.bindText(2, caller);
            st.bindText(3, targetStatus);
            st.bindText(4, respJson);
            st.bindInt64(5, now);
            st.bindInt64(6, hlc.wallMs);
            st.bindInt64(7, hlc.logical);
            st.bindText(8, hlc.nodeId);
            st.bindText(9, reqTaskId);
            st.execDone();
        }

        const int changed = sqlite3_changes(db_);
        if (changed == 1) {
            if (linkedTaskIdOut) {
                SqliteStatement sel(db_, "SELECT task_id FROM pending_elicitations WHERE elicitation_id = ?1 AND caller_id = ?2;");
                sel.bindText(1, eid);
                sel.bindText(2, caller);
                if (sel.stepRow()) {
                    *linkedTaskIdOut = sel.colText(0);
                } else {
                    linkedTaskIdOut->clear();
                }
            }
            tx.commit();
            return true;
        }

        // Caller-scoped diagnostic ONLY: never reveal status of another caller's elicitation (no cross-caller oracle).
        SqliteStatement chk(db_, R"SQL(
            SELECT status, task_id, expires_at_ms
            FROM pending_elicitations
            WHERE elicitation_id = ?1 AND caller_id = ?2;
        )SQL");
        chk.bindText(1, eid);
        chk.bindText(2, caller);
        if (!chk.stepRow()) {
            if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
            return false;
        }
        const QString curStatus = chk.colText(0);
        const QString curTaskId = chk.colText(1);
        const qint64 curExpiresAtMs = chk.colInt64(2);
        if (curStatus != QLatin1String("pending")) {
            if (errorOut) *errorOut = QStringLiteral("elicitation_already_consumed");
            return false;
        }
        if (curExpiresAtMs > 0 && now >= curExpiresAtMs) {
            SqliteStatement expSt(db_, R"SQL(
                UPDATE pending_elicitations
                SET status = 'expired', updated_at_ms = ?3,
                    hlc_wall_ms = ?4, hlc_logical = ?5, hlc_node_id = ?6
                WHERE elicitation_id = ?1 AND caller_id = ?2 AND status = 'pending';
            )SQL");
            expSt.bindText(1, eid);
            expSt.bindText(2, caller);
            expSt.bindInt64(3, now);
            expSt.bindInt64(4, hlc.wallMs);
            expSt.bindInt64(5, hlc.logical);
            expSt.bindText(6, hlc.nodeId);
            expSt.execDone();
            tx.commit();
            if (errorOut) *errorOut = QStringLiteral("elicitation_expired");
            return false;
        }
        if (!reqTaskId.isEmpty() && curTaskId != reqTaskId) {
            if (errorOut) *errorOut = QStringLiteral("elicitation_task_mismatch");
            return false;
        }
        if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
        return false;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

int SqliteStore::pruneExpiredPendingElicitations(qint64 nowMs) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) {
        return 0;
    }
    const qint64 cutoff = nowMs > 0 ? nowMs : clockMs_();
    try {
        SqliteTransaction tx(db_);
        SqliteStatement st(db_, "DELETE FROM pending_elicitations WHERE expires_at_ms > 0 AND expires_at_ms <= ?1;");
        st.bindInt64(1, cutoff);
        st.execDone();
        const int deleted = sqlite3_changes(db_);
        tx.commit();
        return deleted;
    } catch (...) {
        return 0;
    }
}

// ----------------------------------------------------------------------------
// Schema v2: gate_challenges & consumed_nonces
// ----------------------------------------------------------------------------

bool SqliteStore::upsertGateChallenge(const GateChallengeRow &row, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || row.challengeId.trimmed().isEmpty() || row.nonce.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid gate challenge parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            INSERT INTO gate_challenges(
                challenge_id, nonce, tier, action_kind, risk_class, context_id,
                scope, summary, proposal_digest, created_at_ms, armed_at_ms, expires_at_ms,
                status, auth_method, max_ops, scopes_json, audience, txn_context_hash,
                origin_app, target_app, hlc_wall_ms, hlc_logical, hlc_node_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)
            ON CONFLICT(challenge_id) DO UPDATE SET
                armed_at_ms = excluded.armed_at_ms,
                expires_at_ms = excluded.expires_at_ms,
                status = excluded.status,
                auth_method = excluded.auth_method,
                max_ops = excluded.max_ops,
                scopes_json = excluded.scopes_json,
                audience = excluded.audience,
                txn_context_hash = excluded.txn_context_hash,
                origin_app = excluded.origin_app,
                target_app = excluded.target_app,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id;
        )SQL");
        st.bindText(1, row.challengeId.trimmed());
        st.bindText(2, row.nonce.trimmed());
        st.bindText(3, row.tier.trimmed().isEmpty() ? QStringLiteral("exception_gate") : row.tier.trimmed());
        st.bindText(4, row.actionKind);
        st.bindText(5, row.riskClass);
        st.bindText(6, row.contextId.trimmed().isEmpty() ? QStringLiteral("personal") : row.contextId.trimmed());
        st.bindText(7, row.scope);
        st.bindText(8, row.summary);
        st.bindText(9, row.proposalDigest);
        st.bindInt64(10, row.createdAtMs);
        st.bindInt64(11, row.armedAtMs);
        st.bindInt64(12, row.expiresAtMs);
        st.bindText(13, row.status.trimmed().isEmpty() ? QStringLiteral("pending") : row.status.trimmed());
        st.bindText(14, row.authMethod);
        st.bindInt(15, row.maxOps);
        st.bindText(16, encodeStringListJson(row.scopes));
        st.bindText(17, row.audience);
        st.bindText(18, row.txnContextHash);
        st.bindText(19, row.originApp);
        st.bindText(20, row.targetApp);
        st.bindInt64(21, hlc.wallMs);
        st.bindInt64(22, hlc.logical);
        st.bindText(23, hlc.nodeId);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<GateChallengeRow> SqliteStore::getGateChallenge(const QString &challengeId) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || challengeId.trimmed().isEmpty()) {
        return std::nullopt;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT challenge_id, nonce, tier, action_kind, risk_class, context_id,
                   scope, summary, proposal_digest, created_at_ms, armed_at_ms, expires_at_ms,
                   status, auth_method, max_ops, scopes_json, audience, txn_context_hash,
                   origin_app, target_app, hlc_wall_ms, hlc_logical, hlc_node_id
            FROM gate_challenges WHERE challenge_id = ?1;
        )SQL");
        st.bindText(1, challengeId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        GateChallengeRow r;
        r.challengeId = st.colText(0);
        r.nonce = st.colText(1);
        r.tier = st.colText(2);
        r.actionKind = st.colText(3);
        r.riskClass = st.colText(4);
        r.contextId = st.colText(5);
        r.scope = st.colText(6);
        r.summary = st.colText(7);
        r.proposalDigest = st.colText(8);
        r.createdAtMs = st.colInt64(9);
        r.armedAtMs = st.colInt64(10);
        r.expiresAtMs = st.colInt64(11);
        r.status = st.colText(12);
        r.authMethod = st.colText(13);
        r.maxOps = st.colInt(14);
        r.scopes = decodeStringListJson(st.colText(15));
        r.audience = st.colText(16);
        r.txnContextHash = st.colText(17);
        r.originApp = st.colText(18);
        r.targetApp = st.colText(19);
        r.hlc = HlcTimestamp{st.colInt64(20), st.colInt64(21), st.colText(22)};
        return r;
    } catch (...) {
        return std::nullopt;
    }
}

bool SqliteStore::updateGateChallengeArmedAt(const QString &challengeId, qint64 armedAtMs, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || challengeId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid challengeId");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE gate_challenges
            SET armed_at_ms = ?2, hlc_wall_ms = ?3, hlc_logical = ?4, hlc_node_id = ?5
            WHERE challenge_id = ?1 AND status = 'pending';
        )SQL");
        st.bindText(1, challengeId.trimmed());
        st.bindInt64(2, armedAtMs);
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

bool SqliteStore::updateGateChallengeResolution(
    const QString &challengeId,
    const QString &status,
    const QString &authMethod,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || challengeId.trimmed().isEmpty() || status.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid challenge resolution parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE gate_challenges
            SET status = ?2,
                auth_method = CASE WHEN ?3 != '' THEN ?3 ELSE auth_method END,
                hlc_wall_ms = ?4, hlc_logical = ?5, hlc_node_id = ?6
            WHERE challenge_id = ?1;
        )SQL");
        st.bindText(1, challengeId.trimmed());
        st.bindText(2, status.trimmed());
        st.bindText(3, authMethod.trimmed());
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

QVector<GateChallengeRow> SqliteStore::listGateChallenges(const QString &statusFilter, int limit) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<GateChallengeRow> out;
    if (!db_) {
        return out;
    }
    try {
        const bool hasFilter = !statusFilter.trimmed().isEmpty();
        SqliteStatement st(
            db_,
            hasFilter
                ? "SELECT challenge_id, nonce, tier, action_kind, risk_class, context_id, scope, summary, proposal_digest, created_at_ms, armed_at_ms, expires_at_ms, status, auth_method, max_ops, scopes_json, audience, txn_context_hash, origin_app, target_app, hlc_wall_ms, hlc_logical, hlc_node_id FROM gate_challenges WHERE status = ?1 ORDER BY created_at_ms DESC LIMIT ?2;"
                : "SELECT challenge_id, nonce, tier, action_kind, risk_class, context_id, scope, summary, proposal_digest, created_at_ms, armed_at_ms, expires_at_ms, status, auth_method, max_ops, scopes_json, audience, txn_context_hash, origin_app, target_app, hlc_wall_ms, hlc_logical, hlc_node_id FROM gate_challenges ORDER BY created_at_ms DESC LIMIT ?1;"
        );
        if (hasFilter) {
            st.bindText(1, statusFilter.trimmed());
            st.bindInt(2, std::clamp(limit, 1, 500));
        } else {
            st.bindInt(1, std::clamp(limit, 1, 500));
        }
        while (st.stepRow()) {
            GateChallengeRow r;
            r.challengeId = st.colText(0);
            r.nonce = st.colText(1);
            r.tier = st.colText(2);
            r.actionKind = st.colText(3);
            r.riskClass = st.colText(4);
            r.contextId = st.colText(5);
            r.scope = st.colText(6);
            r.summary = st.colText(7);
            r.proposalDigest = st.colText(8);
            r.createdAtMs = st.colInt64(9);
            r.armedAtMs = st.colInt64(10);
            r.expiresAtMs = st.colInt64(11);
            r.status = st.colText(12);
            r.authMethod = st.colText(13);
            r.maxOps = st.colInt(14);
            r.scopes = decodeStringListJson(st.colText(15));
            r.audience = st.colText(16);
            r.txnContextHash = st.colText(17);
            r.originApp = st.colText(18);
            r.targetApp = st.colText(19);
            r.hlc = HlcTimestamp{st.colInt64(20), st.colInt64(21), st.colText(22)};
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

int SqliteStore::pruneExpiredGateChallenges(qint64 nowMs) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) {
        return 0;
    }
    const qint64 cutoff = nowMs > 0 ? nowMs : clockMs_();
    try {
        SqliteTransaction tx(db_);
        SqliteStatement st(db_, "DELETE FROM gate_challenges WHERE expires_at_ms > 0 AND expires_at_ms <= ?1;");
        st.bindInt64(1, cutoff);
        st.execDone();
        const int deleted = sqlite3_changes(db_);
        tx.commit();
        return deleted;
    } catch (...) {
        return 0;
    }
}

bool SqliteStore::isNonceConsumed(const QString &nonce) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || nonce.trimmed().isEmpty()) {
        return false;
    }
    try {
        SqliteStatement st(db_, "SELECT COUNT(*) FROM consumed_nonces WHERE nonce = ?1;");
        st.bindText(1, nonce.trimmed());
        return st.stepRow() && st.colInt(0) > 0;
    } catch (...) {
        return true; // Fail closed on DB error
    }
}

bool SqliteStore::consumeNonce(
    const QString &nonce,
    const QString &challengeId,
    qint64 expiresAtMs,
    qint64 consumedAtMs,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || nonce.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid nonce or database closed");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const qint64 ts = consumedAtMs > 0 ? consumedAtMs : clockMs_();
        const qint64 exp = expiresAtMs > 0 ? expiresAtMs : (ts + 3600LL * 1000);
        SqliteStatement st(db_, R"SQL(
            INSERT OR IGNORE INTO consumed_nonces(nonce, challenge_id, consumed_at_ms, expires_at_ms)
            VALUES (?1, ?2, ?3, ?4);
        )SQL");
        st.bindText(1, nonce.trimmed());
        st.bindText(2, challengeId.trimmed());
        st.bindInt64(3, ts);
        st.bindInt64(4, exp);
        st.execDone();
        const int inserted = sqlite3_changes(db_);
        tx.commit();
        return inserted > 0;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

int SqliteStore::pruneExpiredNonces(qint64 nowMs) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) {
        return 0;
    }
    const qint64 cutoff = nowMs > 0 ? nowMs : clockMs_();
    try {
        SqliteTransaction tx(db_);
        SqliteStatement st(db_, "DELETE FROM consumed_nonces WHERE expires_at_ms > 0 AND expires_at_ms <= ?1;");
        st.bindInt64(1, cutoff);
        st.execDone();
        const int deleted = sqlite3_changes(db_);
        tx.commit();
        return deleted;
    } catch (...) {
        return 0;
    }
}

// ----------------------------------------------------------------------------
// Schema v2: task_groups
// ----------------------------------------------------------------------------

bool SqliteStore::upsertTaskGroup(const TaskGroupRow &row, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || row.groupId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid groupId or database closed");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const qint64 now = hlc.wallMs;
        SqliteStatement st(db_, R"SQL(
            INSERT INTO task_groups(
                group_id, parent_task_id, policy, max_concurrency, total_items,
                completed_items, failed_items, cancelled_items, status, summary_json,
                created_at_ms, updated_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(group_id) DO UPDATE SET
                parent_task_id = excluded.parent_task_id,
                policy = excluded.policy,
                max_concurrency = excluded.max_concurrency,
                total_items = excluded.total_items,
                completed_items = excluded.completed_items,
                failed_items = excluded.failed_items,
                cancelled_items = excluded.cancelled_items,
                status = excluded.status,
                summary_json = excluded.summary_json,
                updated_at_ms = excluded.updated_at_ms,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id;
        )SQL");
        st.bindText(1, row.groupId.trimmed());
        st.bindText(2, row.parentTaskId.trimmed());
        st.bindText(3, row.policy.trimmed().isEmpty() ? QStringLiteral("collect_all") : row.policy.trimmed());
        st.bindInt(4, std::clamp(row.maxConcurrency, 1, 32));
        st.bindInt(5, std::max(0, row.totalItems));
        st.bindInt(6, std::max(0, row.completedItems));
        st.bindInt(7, std::max(0, row.failedItems));
        st.bindInt(8, std::max(0, row.cancelledItems));
        st.bindText(9, row.status.trimmed().isEmpty() ? QStringLiteral("running") : row.status.trimmed());
        st.bindText(10, QString::fromUtf8(QJsonDocument(row.summary).toJson(QJsonDocument::Compact)));
        st.bindInt64(11, row.createdAtMs > 0 ? row.createdAtMs : now);
        st.bindInt64(12, row.updatedAtMs > 0 ? row.updatedAtMs : now);
        st.bindInt64(13, hlc.wallMs);
        st.bindInt64(14, hlc.logical);
        st.bindText(15, hlc.nodeId);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<TaskGroupRow> SqliteStore::getTaskGroup(const QString &groupId) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || groupId.trimmed().isEmpty()) {
        return std::nullopt;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT group_id, parent_task_id, policy, max_concurrency, total_items,
                   completed_items, failed_items, cancelled_items, status, summary_json,
                   created_at_ms, updated_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
            FROM task_groups WHERE group_id = ?1;
        )SQL");
        st.bindText(1, groupId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        TaskGroupRow r;
        r.groupId = st.colText(0);
        r.parentTaskId = st.colText(1);
        r.policy = st.colText(2);
        r.maxConcurrency = st.colInt(3);
        r.totalItems = st.colInt(4);
        r.completedItems = st.colInt(5);
        r.failedItems = st.colInt(6);
        r.cancelledItems = st.colInt(7);
        r.status = st.colText(8);
        r.summary = QJsonDocument::fromJson(st.colText(9).toUtf8()).object();
        r.createdAtMs = st.colInt64(10);
        r.updatedAtMs = st.colInt64(11);
        r.hlc = HlcTimestamp{st.colInt64(12), st.colInt64(13), st.colText(14)};
        return r;
    } catch (...) {
        return std::nullopt;
    }
}

QVector<TaskGroupRow> SqliteStore::listTaskGroups(const QString &statusFilter, int limit) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<TaskGroupRow> out;
    if (!db_) {
        return out;
    }
    try {
        const bool hasFilter = !statusFilter.trimmed().isEmpty();
        SqliteStatement st(
            db_,
            hasFilter
                ? "SELECT group_id, parent_task_id, policy, max_concurrency, total_items, completed_items, failed_items, cancelled_items, status, summary_json, created_at_ms, updated_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id FROM task_groups WHERE status = ?1 ORDER BY updated_at_ms DESC LIMIT ?2;"
                : "SELECT group_id, parent_task_id, policy, max_concurrency, total_items, completed_items, failed_items, cancelled_items, status, summary_json, created_at_ms, updated_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id FROM task_groups ORDER BY updated_at_ms DESC LIMIT ?1;"
        );
        if (hasFilter) {
            st.bindText(1, statusFilter.trimmed());
            st.bindInt(2, std::clamp(limit, 1, 500));
        } else {
            st.bindInt(1, std::clamp(limit, 1, 500));
        }
        while (st.stepRow()) {
            TaskGroupRow r;
            r.groupId = st.colText(0);
            r.parentTaskId = st.colText(1);
            r.policy = st.colText(2);
            r.maxConcurrency = st.colInt(3);
            r.totalItems = st.colInt(4);
            r.completedItems = st.colInt(5);
            r.failedItems = st.colInt(6);
            r.cancelledItems = st.colInt(7);
            r.status = st.colText(8);
            r.summary = QJsonDocument::fromJson(st.colText(9).toUtf8()).object();
            r.createdAtMs = st.colInt64(10);
            r.updatedAtMs = st.colInt64(11);
            r.hlc = HlcTimestamp{st.colInt64(12), st.colInt64(13), st.colText(14)};
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

// ----------------------------------------------------------------------------
// Schema v2: mcp_tasks idempotency, group, and parent-child lookups
// ----------------------------------------------------------------------------

std::optional<SqliteTaskRow> SqliteStore::findTaskByIdempotencyKey(
    const QString &callerId,
    const QString &idempotencyKey,
    qint64 nowMs
) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    const QString caller = callerId.trimmed();
    const QString key = idempotencyKey.trimmed();
    if (!db_ || caller.isEmpty() || key.isEmpty()) {
        return std::nullopt;
    }
    const qint64 now = nowMs > 0 ? nowMs : clockMs_();
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                   request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                   idempotency_key, parent_task_id, group_id,
                   hlc_wall_ms, hlc_logical, hlc_node_id,
                   created_at_ms, updated_at_ms, expires_at_ms
            FROM mcp_tasks
            WHERE caller_id = ?1 AND idempotency_key = ?2
              AND (expires_at_ms <= 0 OR expires_at_ms > ?3);
        )SQL");
        st.bindText(1, caller);
        st.bindText(2, key);
        st.bindInt64(3, now);
        if (!st.stepRow()) {
            return std::nullopt;
        }
        return readTaskRow(st);
    } catch (...) {
        return std::nullopt;
    }
}

QVector<SqliteTaskRow> SqliteStore::listTasksByGroupId(const QString &groupId, int limit) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<SqliteTaskRow> out;
    if (!db_ || groupId.trimmed().isEmpty()) {
        return out;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                   request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                   idempotency_key, parent_task_id, group_id,
                   hlc_wall_ms, hlc_logical, hlc_node_id,
                   created_at_ms, updated_at_ms, expires_at_ms
            FROM mcp_tasks
            WHERE group_id = ?1
            ORDER BY created_at_ms ASC, hlc_logical ASC LIMIT ?2;
        )SQL");
        st.bindText(1, groupId.trimmed());
        st.bindInt(2, std::clamp(limit, 1, 500));
        while (st.stepRow()) {
            out.append(readTaskRow(st));
        }
    } catch (...) {
    }
    return out;
}

QVector<SqliteTaskRow> SqliteStore::listChildTasks(const QString &parentTaskId, int limit) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<SqliteTaskRow> out;
    if (!db_ || parentTaskId.trimmed().isEmpty()) {
        return out;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                   request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                   idempotency_key, parent_task_id, group_id,
                   hlc_wall_ms, hlc_logical, hlc_node_id,
                   created_at_ms, updated_at_ms, expires_at_ms
            FROM mcp_tasks
            WHERE parent_task_id = ?1
            ORDER BY created_at_ms ASC, hlc_logical ASC LIMIT ?2;
        )SQL");
        st.bindText(1, parentTaskId.trimmed());
        st.bindInt(2, std::clamp(limit, 1, 500));
        while (st.stepRow()) {
            out.append(readTaskRow(st));
        }
    } catch (...) {
    }
    return out;
}

// ----------------------------------------------------------------------------
// Schema v4: authority-owned routing state. Presentation moves never edit the signed proposal.
std::optional<ApprovalPresentation> SqliteStore::approvalPresentation(const QString &approvalId) const {
    std::lock_guard lock(mutex_);
    if (!db_) return std::nullopt;
    try {
        SqliteStatement slot(db_, R"SQL(
            SELECT door_epoch, generation, requester_boot, requester_pid, requester_start, requester_app, movable
            FROM approval_presentations WHERE approval_id = ?1;
        )SQL");
        slot.bindText(1, approvalId);
        if (!slot.stepRow()) return std::nullopt;
        return ApprovalPresentation{slot.colText(0), slot.colInt64(1), slot.colText(2), slot.colInt64(3), slot.colText(4),
                                    slot.colText(5), slot.colInt(6) == 1};
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

std::optional<QJsonArray> SqliteStore::pendingApprovals(const QString &contextId, qint64 nowMs, int limit) const {
    std::lock_guard lock(mutex_);
    if (!db_) return std::nullopt;
    try {
        // Never select handback, nonce, payload, summary or source scope for the shared inbox.
        SqliteStatement st(db_, R"SQL(
            SELECT r.approval_id,r.gate_tier,r.routed_door_id,r.routed_door_app,p.generation,
                   r.expires_at_ms,g.status,g.expires_at_ms,p.movable,p.door_epoch
            FROM approval_requests AS r
            LEFT JOIN approval_presentations AS p ON p.approval_id=r.approval_id
            LEFT JOIN gate_challenges AS g ON g.challenge_id=r.challenge_id
                AND g.context_id=r.context_id AND g.proposal_digest=r.proposal_digest
            WHERE r.context_id=?1 AND r.expires_at_ms>?2 AND r.status='pending'
            ORDER BY r.expires_at_ms ASC, r.approval_id ASC LIMIT ?3;
        )SQL");
        st.bindText(1, contextId);
        st.bindInt64(2, nowMs);
        st.bindInt(3, limit);
        QJsonArray rows;
        while (st.stepRow()) {
            if (st.colIsNull(4) || st.colText(6) != QLatin1String("pending") || st.colInt64(7) <= nowMs) {
                return std::nullopt;
            }
            rows.append(QJsonObject{
                {QStringLiteral("approval_id"), st.colText(0)},
                {QStringLiteral("gate_tier"), st.colText(1)},
                {QStringLiteral("routed_door_id"), st.colText(2)},
                {QStringLiteral("routed_door_app"), st.colText(3)},
                {QStringLiteral("generation"), st.colInt64(4)},
                {QStringLiteral("expires_at_ms"), st.colInt64(5)},
                {QStringLiteral("movable"), st.colInt(8) == 1},
                {QStringLiteral("door_instance"), st.colText(9)},
            });
        }
        return rows;
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

// Standalone is a positive admission from gate.challenge only. A crash before the routed
// presentation commits can leave a challenge without a request. Such a row is never eligible.
bool SqliteStore::admitStandaloneChallenge(const QString &challengeId, const QString &contextId) {
    std::lock_guard lock(mutex_);
    if (!db_ || challengeId.isEmpty()) return false;
    try {
        SqliteStatement st(db_, R"SQL(
            INSERT INTO standalone_challenges(challenge_id)
            SELECT challenge_id FROM gate_challenges
            WHERE challenge_id=?1 AND context_id=?2 AND status='pending'
            AND NOT EXISTS(SELECT 1 FROM approval_requests WHERE challenge_id=?1);
        )SQL");
        st.bindText(1, challengeId);
        st.bindText(2, contextId);
        st.execDone();
        return changes() == 1;
    } catch (const std::exception &) {
        return false;
    }
}

bool SqliteStore::isStandaloneChallenge(const QString &challengeId, const QString &contextId) const {
    std::lock_guard lock(mutex_);
    if (!db_ || challengeId.trimmed().isEmpty()) return false;
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT 1 FROM standalone_challenges s JOIN gate_challenges g USING(challenge_id)
            WHERE s.challenge_id=?1 AND g.context_id=?2
            AND NOT EXISTS(SELECT 1 FROM approval_requests WHERE challenge_id=?1);
        )SQL");
        st.bindText(1, challengeId.trimmed());
        st.bindText(2, contextId);
        return st.stepRow();
    } catch (const std::exception &) {
        return false;
    }
}

std::optional<QStringList> SqliteStore::standaloneChallenges(const QString &contextId, qint64 nowMs, int limit) const {
    std::lock_guard lock(mutex_);
    if (!db_) return std::nullopt;
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT g.challenge_id FROM standalone_challenges s JOIN gate_challenges g USING(challenge_id)
            WHERE g.context_id=?1 AND g.status='pending' AND g.expires_at_ms>?2
            AND NOT EXISTS(SELECT 1 FROM approval_requests r WHERE r.challenge_id=g.challenge_id)
            ORDER BY g.created_at_ms DESC,g.challenge_id ASC LIMIT ?3;
        )SQL");
        st.bindText(1, contextId);
        st.bindInt64(2, nowMs);
        st.bindInt(3, std::clamp(limit, 1, 500));
        QStringList ids;
        while (st.stepRow()) ids.append(st.colText(0));
        return ids;
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

std::optional<ApprovalPolicy> SqliteStore::approvalPolicy(const QString &contextId) const {
    std::lock_guard lock(mutex_);
    if (!db_) return std::nullopt;
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT revision, default_app, only_app, action_apps FROM approval_policies
            WHERE operator_uid = ?1 AND context_id = ?2;
        )SQL");
        st.bindInt64(1, ::geteuid());
        st.bindText(2, contextId);
        if (!st.stepRow()) return ApprovalPolicy{};
        const auto rules = QJsonDocument::fromJson(st.colText(3).toUtf8());
        if (!rules.isObject()) return std::nullopt;
        return ApprovalPolicy{st.colInt(0), st.colText(1), st.colText(2), rules.object()};
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

bool SqliteStore::saveApprovalPolicy(const QString &contextId, const ApprovalPolicy &policy, qint64 nowMs) {
    std::lock_guard lock(mutex_);
    if (!db_ || policy.revision < 0 || policy.revision == std::numeric_limits<int>::max()) return false;
    try {
        SqliteTransaction tx(db_);
        const auto current = approvalPolicy(contextId);
        if (!current || current->revision != policy.revision) return false;
        if (!policy.onlyApp.isEmpty() && current->onlyApp != policy.onlyApp) {
            // A new hard restriction may never grandfather an outstanding card elsewhere.
            SqliteStatement conflict(db_, R"SQL(
                SELECT 1 FROM approval_requests WHERE context_id = ?1 AND status = 'pending'
                AND expires_at_ms > ?2 AND routed_door_app != ?3 LIMIT 1;
            )SQL");
            conflict.bindText(1, contextId);
            conflict.bindInt64(2, nowMs);
            conflict.bindText(3, policy.onlyApp);
            if (conflict.stepRow()) return false;
        }
        SqliteStatement st(db_, R"SQL(
            INSERT INTO approval_policies(operator_uid,context_id,revision,default_app,only_app,action_apps,updated_at_ms)
            VALUES (?1,?2,?3,?4,?5,?6,?7)
            ON CONFLICT(operator_uid,context_id) DO UPDATE SET
              revision=excluded.revision, default_app=excluded.default_app, only_app=excluded.only_app,
              action_apps=excluded.action_apps, updated_at_ms=excluded.updated_at_ms;
        )SQL");
        st.bindInt64(1, ::geteuid());
        st.bindText(2, contextId);
        st.bindInt(3, policy.revision + 1);
        st.bindText(4, policy.defaultApp);
        st.bindText(5, policy.onlyApp);
        st.bindText(6, QString::fromUtf8(QJsonDocument(policy.actionApps).toJson(QJsonDocument::Compact)));
        st.bindInt64(7, nowMs);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

bool SqliteStore::transferApproval(const ApprovalRequestRow &row, qint64 generation, const QString &doorId,
                                   const QString &appId, const QString &epoch, const QString &nonce, qint64 nowMs) {
    std::lock_guard lock(mutex_);
    if (!db_ || nonce.isEmpty() || epoch.isEmpty() || generation <= 0) return false;
    try {
        SqliteTransaction tx(db_);
        SqliteStatement slot(db_, R"SQL(
            UPDATE approval_presentations SET door_epoch=?1,generation=generation+1
            WHERE approval_id=?2 AND generation=?3 AND door_epoch!=?1 AND movable=1;
        )SQL");
        slot.bindText(1, epoch);
        slot.bindText(2, row.approvalId);
        slot.bindInt64(3, generation);
        slot.execDone();
        if (changes() != 1) return false;
        const auto hlc = tickHlcLocked();
        SqliteStatement request(db_, R"SQL(
            UPDATE approval_requests SET routed_door_id=?1,routed_door_app=?2,updated_at_ms=?3,
                hlc_wall_ms=?4,hlc_logical=?5,hlc_node_id=?6
            WHERE approval_id=?7 AND challenge_id=?8 AND context_id=?9 AND proposal_digest=?10
                AND status='pending' AND expires_at_ms>?3;
        )SQL");
        request.bindText(1, doorId);
        request.bindText(2, appId);
        request.bindInt64(3, nowMs);
        request.bindInt64(4, hlc.wallMs);
        request.bindInt64(5, hlc.logical);
        request.bindText(6, hlc.nodeId);
        request.bindText(7, row.approvalId);
        request.bindText(8, row.challengeId);
        request.bindText(9, row.contextId);
        request.bindText(10, row.proposalDigest);
        request.execDone();
        if (changes() != 1) return false;
        SqliteStatement gate(db_, R"SQL(
            UPDATE gate_challenges SET nonce=?1,armed_at_ms=?2,hlc_wall_ms=?3,hlc_logical=?4,hlc_node_id=?5
            WHERE challenge_id=?6 AND context_id=?7 AND proposal_digest=?8
                AND status='pending' AND expires_at_ms>?2;
        )SQL");
        gate.bindText(1, nonce);
        gate.bindInt64(2, nowMs);
        gate.bindInt64(3, hlc.wallMs);
        gate.bindInt64(4, hlc.logical);
        gate.bindText(5, hlc.nodeId);
        gate.bindText(6, row.challengeId);
        gate.bindText(7, row.contextId);
        gate.bindText(8, row.proposalDigest);
        gate.execDone();
        if (changes() != 1) return false;
        tx.commit();
        return true;
    } catch (const std::exception &) {
        return false;
    }
}

// Schema v3: approval_requests
// ----------------------------------------------------------------------------

namespace {

ApprovalRequestRow readApprovalRow(const SqliteStatement &st) {
    ApprovalRequestRow r;
    r.approvalId = st.colText(0);
    r.challengeId = st.colText(1);
    r.gateTier = st.colText(2);
    r.status = st.colText(3);
    r.originApp = st.colText(4);
    r.originAgent = st.colText(5);
    r.targetApp = st.colText(6);
    r.targetAgent = st.colText(7);
    r.routedDoorId = st.colText(8);
    r.routedDoorApp = st.colText(9);
    r.actionKind = st.colText(10);
    r.riskClass = st.colText(11);
    r.contextId = st.colText(12);
    r.workflowId = st.colText(13);
    r.audience = st.colText(14);
    r.scopes = decodeStringListJson(st.colText(15));
    r.maxOps = st.colInt(16);
    r.txnContextHash = st.colText(17);
    r.proposalDigest = st.colText(18);
    r.summary = st.colText(19);
    r.requestJson = QJsonDocument::fromJson(st.colText(20).toUtf8()).object();
    r.handbackJson = QJsonDocument::fromJson(st.colText(21).toUtf8()).object();
    r.decision = st.colText(22);
    r.decidedByDoorId = st.colText(23);
    r.decidedByPid = st.colInt64(24);
    r.createdAtMs = st.colInt64(25);
    r.updatedAtMs = st.colInt64(26);
    r.expiresAtMs = st.colInt64(27);
    r.hlc = HlcTimestamp{st.colInt64(28), st.colInt64(29), st.colText(30)};
    return r;
}

} // namespace

bool SqliteStore::insertApprovalRequest(const ApprovalRequestRow &row, QString *errorOut,
                                        const ApprovalPresentation *binding) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || row.approvalId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid approval request parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const qint64 now = hlc.wallMs;
        SqliteStatement st(db_, R"SQL(
            INSERT OR ABORT INTO approval_requests(
                approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                txn_context_hash, proposal_digest, summary, request_json, handback_json,
                decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31
            );
        )SQL");
        st.bindText(1, row.approvalId.trimmed());
        st.bindText(2, row.challengeId.trimmed());
        st.bindText(3, row.gateTier.trimmed().isEmpty() ? QStringLiteral("exception_gate") : row.gateTier.trimmed());
        st.bindText(4, row.status.trimmed().isEmpty() ? QStringLiteral("pending") : row.status.trimmed());
        st.bindText(5, row.originApp);
        st.bindText(6, row.originAgent);
        st.bindText(7, row.targetApp);
        st.bindText(8, row.targetAgent);
        st.bindText(9, row.routedDoorId);
        st.bindText(10, row.routedDoorApp);
        st.bindText(11, row.actionKind);
        st.bindText(12, row.riskClass);
        st.bindText(13, row.contextId.trimmed().isEmpty() ? QStringLiteral("personal") : row.contextId.trimmed());
        st.bindText(14, row.workflowId);
        st.bindText(15, row.audience);
        st.bindText(16, encodeStringListJson(row.scopes));
        st.bindInt(17, std::max(1, row.maxOps));
        st.bindText(18, row.txnContextHash);
        st.bindText(19, row.proposalDigest);
        st.bindText(20, row.summary);
        st.bindText(21, QString::fromUtf8(QJsonDocument(row.requestJson).toJson(QJsonDocument::Compact)));
        st.bindText(22, QString::fromUtf8(QJsonDocument(row.handbackJson).toJson(QJsonDocument::Compact)));
        st.bindText(23, row.decision);
        st.bindText(24, row.decidedByDoorId);
        st.bindInt64(25, row.decidedByPid);
        st.bindInt64(26, row.createdAtMs > 0 ? row.createdAtMs : now);
        st.bindInt64(27, row.updatedAtMs > 0 ? row.updatedAtMs : now);
        st.bindInt64(28, row.expiresAtMs);
        st.bindInt64(29, hlc.wallMs);
        st.bindInt64(30, hlc.logical);
        st.bindText(31, hlc.nodeId);
        st.execDone();
        if (binding) {
            SqliteStatement slot(db_, R"SQL(
                INSERT INTO approval_presentations(
                    approval_id, door_epoch, generation, requester_boot, requester_pid, requester_start, requester_app, movable
                ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7);
            )SQL");
            slot.bindText(1, row.approvalId.trimmed());
            slot.bindText(2, binding->epoch);
            slot.bindText(3, binding->requesterBoot);
            slot.bindInt64(4, binding->requesterPid);
            slot.bindText(5, binding->requesterStart);
            slot.bindText(6, binding->requesterApp);
            slot.bindInt(7, binding->movable ? 1 : 0);
            slot.execDone();
        }
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

bool SqliteStore::upsertApprovalRequest(const ApprovalRequestRow &row, QString *errorOut) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || row.approvalId.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid approval request parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        const qint64 now = hlc.wallMs;
        SqliteStatement st(db_, R"SQL(
            INSERT INTO approval_requests(
                approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                txn_context_hash, proposal_digest, summary, request_json, handback_json,
                decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31
            )
            ON CONFLICT(approval_id) DO UPDATE SET
                routed_door_id = excluded.routed_door_id,
                routed_door_app = excluded.routed_door_app,
                status = excluded.status,
                handback_json = excluded.handback_json,
                decision = excluded.decision,
                decided_by_door_id = excluded.decided_by_door_id,
                decided_by_pid = excluded.decided_by_pid,
                updated_at_ms = excluded.updated_at_ms,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id;
        )SQL");
        st.bindText(1, row.approvalId.trimmed());
        st.bindText(2, row.challengeId.trimmed());
        st.bindText(3, row.gateTier.trimmed().isEmpty() ? QStringLiteral("exception_gate") : row.gateTier.trimmed());
        st.bindText(4, row.status.trimmed().isEmpty() ? QStringLiteral("pending") : row.status.trimmed());
        st.bindText(5, row.originApp);
        st.bindText(6, row.originAgent);
        st.bindText(7, row.targetApp);
        st.bindText(8, row.targetAgent);
        st.bindText(9, row.routedDoorId);
        st.bindText(10, row.routedDoorApp);
        st.bindText(11, row.actionKind);
        st.bindText(12, row.riskClass);
        st.bindText(13, row.contextId.trimmed().isEmpty() ? QStringLiteral("personal") : row.contextId.trimmed());
        st.bindText(14, row.workflowId);
        st.bindText(15, row.audience);
        st.bindText(16, encodeStringListJson(row.scopes));
        st.bindInt(17, std::max(1, row.maxOps));
        st.bindText(18, row.txnContextHash);
        st.bindText(19, row.proposalDigest);
        st.bindText(20, row.summary);
        st.bindText(21, QString::fromUtf8(QJsonDocument(row.requestJson).toJson(QJsonDocument::Compact)));
        st.bindText(22, QString::fromUtf8(QJsonDocument(row.handbackJson).toJson(QJsonDocument::Compact)));
        st.bindText(23, row.decision);
        st.bindText(24, row.decidedByDoorId);
        st.bindInt64(25, row.decidedByPid);
        st.bindInt64(26, row.createdAtMs > 0 ? row.createdAtMs : now);
        st.bindInt64(27, row.updatedAtMs > 0 ? row.updatedAtMs : now);
        st.bindInt64(28, row.expiresAtMs);
        st.bindInt64(29, hlc.wallMs);
        st.bindInt64(30, hlc.logical);
        st.bindText(31, hlc.nodeId);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<ApprovalRequestRow> SqliteStore::getApprovalRequest(const QString &approvalId) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || approvalId.trimmed().isEmpty()) {
        return std::nullopt;
    }
    try {
        SqliteStatement st(db_, R"SQL(
            SELECT approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                   target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                   risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                   txn_context_hash, proposal_digest, summary, request_json, handback_json,
                   decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                   expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
            FROM approval_requests WHERE approval_id = ?1;
        )SQL");
        st.bindText(1, approvalId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        return readApprovalRow(st);
    } catch (...) {
        return std::nullopt;
    }
}

QVector<ApprovalRequestRow> SqliteStore::listApprovalRequests(
    const QString &routedDoorId,
    const QString &statusFilter,
    int limit,
    const QString &contextId,
    const QString &doorEpoch
) const {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    QVector<ApprovalRequestRow> out;
    if (!db_) {
        return out;
    }
    const QString door = routedDoorId.trimmed();
    const QString status = statusFilter.trimmed();
    const int capped = std::clamp(limit, 1, 500);
    try {
        if (!door.isEmpty() && !status.isEmpty()) {
            SqliteStatement st(db_, R"SQL(
                SELECT approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                       target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                       risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                       txn_context_hash, proposal_digest, summary, request_json, handback_json,
                       decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                       expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
                FROM approval_requests
                WHERE routed_door_id = ?1 AND status = ?2 AND (?4 = '' OR context_id = ?4)
                  AND (?5 = '' OR EXISTS (SELECT 1 FROM approval_presentations p
                        WHERE p.approval_id = approval_requests.approval_id AND p.door_epoch = ?5))
                ORDER BY expires_at_ms ASC, approval_id ASC LIMIT ?3;
            )SQL");
            st.bindText(1, door);
            st.bindText(2, status);
            st.bindInt(3, capped);
            st.bindText(4, contextId);
            st.bindText(5, doorEpoch);
            while (st.stepRow()) out.append(readApprovalRow(st));
        } else if (!door.isEmpty()) {
            SqliteStatement st(db_, R"SQL(
                SELECT approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                       target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                       risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                       txn_context_hash, proposal_digest, summary, request_json, handback_json,
                       decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                       expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
                FROM approval_requests
                WHERE routed_door_id = ?1
                ORDER BY created_at_ms DESC LIMIT ?2;
            )SQL");
            st.bindText(1, door);
            st.bindInt(2, capped);
            while (st.stepRow()) out.append(readApprovalRow(st));
        } else if (!status.isEmpty()) {
            SqliteStatement st(db_, R"SQL(
                SELECT approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                       target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                       risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                       txn_context_hash, proposal_digest, summary, request_json, handback_json,
                       decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                       expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
                FROM approval_requests
                WHERE status = ?1
                ORDER BY created_at_ms DESC LIMIT ?2;
            )SQL");
            st.bindText(1, status);
            st.bindInt(2, capped);
            while (st.stepRow()) out.append(readApprovalRow(st));
        } else {
            SqliteStatement st(db_, R"SQL(
                SELECT approval_id, challenge_id, gate_tier, status, origin_app, origin_agent,
                       target_app, target_agent, routed_door_id, routed_door_app, action_kind,
                       risk_class, context_id, workflow_id, audience, scopes_json, max_ops,
                       txn_context_hash, proposal_digest, summary, request_json, handback_json,
                       decision, decided_by_door_id, decided_by_pid, created_at_ms, updated_at_ms,
                       expires_at_ms, hlc_wall_ms, hlc_logical, hlc_node_id
                FROM approval_requests
                ORDER BY created_at_ms DESC LIMIT ?1;
            )SQL");
            st.bindInt(1, capped);
            while (st.stepRow()) out.append(readApprovalRow(st));
        }
    } catch (...) {
    }
    return out;
}

bool SqliteStore::resolveApprovalRequest(
    const QString &approvalId,
    const QString &nextStatus,
    const QString &decision,
    const QString &decidedByDoorId,
    qint64 decidedByPid,
    const QJsonObject &handbackJson,
    QString *errorOut
) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_ || approvalId.trimmed().isEmpty() || nextStatus.trimmed().isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("invalid approval resolution parameters");
        return false;
    }
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE approval_requests
            SET status = ?2,
                decision = ?3,
                decided_by_door_id = ?4,
                decided_by_pid = ?5,
                handback_json = ?6,
                updated_at_ms = ?7,
                hlc_wall_ms = ?8,
                hlc_logical = ?9,
                hlc_node_id = ?10
            WHERE approval_id = ?1 AND status = 'pending';
        )SQL");
        st.bindText(1, approvalId.trimmed());
        st.bindText(2, nextStatus.trimmed());
        st.bindText(3, decision.trimmed());
        st.bindText(4, decidedByDoorId.trimmed());
        st.bindInt64(5, decidedByPid);
        st.bindText(6, QString::fromUtf8(QJsonDocument(handbackJson).toJson(QJsonDocument::Compact)));
        st.bindInt64(7, hlc.wallMs);
        st.bindInt64(8, hlc.wallMs);
        st.bindInt64(9, hlc.logical);
        st.bindText(10, hlc.nodeId);
        st.execDone();
        const int changed = sqlite3_changes(db_);
        tx.commit();
        if (changed != 1) {
            if (errorOut) *errorOut = QStringLiteral("approval_not_found_or_already_resolved");
            return false;
        }
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

int SqliteStore::pruneExpiredApprovalRequests(qint64 nowMs) {
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!db_) {
        return 0;
    }
    const qint64 cutoff = nowMs > 0 ? nowMs : clockMs_();
    try {
        SqliteTransaction tx(db_);
        const HlcTimestamp hlc = tickHlcLocked();
        SqliteStatement st(db_, R"SQL(
            UPDATE approval_requests
            SET status = 'expired',
                decision = CASE WHEN decision = '' THEN 'expired' ELSE decision END,
                updated_at_ms = ?2,
                hlc_wall_ms = ?3,
                hlc_logical = ?4,
                hlc_node_id = ?5
            WHERE status = 'pending' AND expires_at_ms > 0 AND expires_at_ms <= ?1;
        )SQL");
        st.bindInt64(1, cutoff);
        st.bindInt64(2, hlc.wallMs);
        st.bindInt64(3, hlc.wallMs);
        st.bindInt64(4, hlc.logical);
        st.bindText(5, hlc.nodeId);
        st.execDone();
        const int changed = sqlite3_changes(db_);
        tx.commit();
        return changed;
    } catch (...) {
        return 0;
    }
}

} // namespace OmarchyKit::AgentMesh
