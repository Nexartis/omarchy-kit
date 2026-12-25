// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/action_gate.hpp"
#include "omarchy_kit/agent_mesh/runtime_grant_store.hpp"
#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/agent_mesh/taint_latch.hpp"
#include "omarchy_kit/core/app_identity.hpp"
#include "omarchy_kit/core/cancellation_registry.hpp"
#include "omarchy_kit/crypto/delegation_chain_verifier.hpp"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QObject>
#include <QSet>
#include <QString>
#include <QTcpServer>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>

class QTcpSocket;

namespace OmarchyKit::AgentMesh {

inline constexpr const char *kMcpVersion2025 = "2025-11-25";
inline constexpr const char *kMcpVersion2026 = "2026-07-28";
inline constexpr const char *kMcpMetaProtocolVersion = "io.modelcontextprotocol/protocolVersion";
inline constexpr const char *kMcpMetaPendingElicitations = "io.modelcontextprotocol/pending-elicitations";
inline constexpr const char *kMcpMetaInputResponses = "io.modelcontextprotocol/inputResponses";
inline constexpr const char *kMcpMetaIdempotencyKey = "io.modelcontextprotocol/idempotencyKey";
inline constexpr const char *kMcpMetaAuthorityGrantChain = "authority_grant_chain";
inline constexpr const char *kMcpExtensionTasks = "io.modelcontextprotocol/tasks";

struct McpToolSpec {
    QString name;
    QString description;
    QJsonObject inputSchema;
    GateTier gateTier = GateTier::AutoAllow;
    bool readOnlyHint = false;
    bool sensitiveReadHint = false;
    bool destructiveHint = false;
    bool openWorldHint = false;
    QString requiredScope; // Optional explicit scope for Tier 1 SessionBatchGrant (defaults to "mcp.tool:<name>")

    QJsonObject toJson() const;
};
using McpToolDef = McpToolSpec;

struct McpResourceSpec {
    QString uri;
    QString name;
    QString description;
    QString mimeType = QStringLiteral("application/json");

    QJsonObject toJson() const;
};

struct McpElicitationSpec {
    QString elicitationId;
    QString mode; // "form" | "url"
    QString message;
    QJsonObject requestedSchema; // Form mode only (must not collect secrets!)
    QString url;                 // URL mode only
    QString taskId;
    qint64 expiresAtMs = 0;

    QJsonObject toJson() const;
};

struct McpInputResponse {
    QString elicitationId;
    QString action; // "accept" | "decline" | "cancel"
    QJsonObject content;

    static std::optional<McpInputResponse> fromJson(const QJsonObject &obj, const QString &idFallback = {});
};

struct McpTaskRecord {
    QString taskId;
    QString callerId;
    qint64 callerPid = -1;
    QString method;
    QString toolName;
    QString status = QStringLiteral("working"); // "working" | "input_required" | "completed" | "failed" | "cancelled"
    QString statusMessage;
    QJsonObject request;
    QJsonObject result;
    QJsonObject elicitation;
    qint64 ttlMs = 300000;
    int pollIntervalMs = 250;
    qint64 createdAtMs = 0;
    qint64 updatedAtMs = 0;
    qint64 expiresAtMs = 0;
    QString idempotencyKey;
    QString parentTaskId;
    QString groupId;

    QJsonObject toTaskStatusJson() const;
};

struct McpRequestContext {
    QString protocolVersion; // Negotiated or header-requested ("2025-11-25" | "2026-07-28")
    QString sessionId;       // Used in 2025-11-25 stateful mode
    QString callerId = QStringLiteral("local"); // Kernel/session-derived caller identity (never caller-spoofed!)
    qint64 callerPid = -1;
    Core::PeerProvenance provenance;
    QHash<QString, McpInputResponse> inputResponses;
    bool isHttp2025Stateful = false;
    QString transportDefaultProtocolVersion; // Transport-level default (e.g. AF_UNIX/stdio) when header/meta omitted
    std::shared_ptr<TaintLatch> taintLatch;  // Optional context taint latch escalating non-readonly tools to ExceptionGate
    std::function<void(double progress, double total, const QString &message)> reportProgress; // Progress callback when _meta.progressToken is set
    QString connectionId; // Optional transport-assigned connection identifier (never caller-spoofed)
    QJsonArray authorityGrantChainJson; // Optional _meta.authority_grant_chain for Tier 1 SessionBatchGrant
    QString txnContextHash;             // Optional WIMSE transaction context binding
    qint64 nowMsOverride = 0;           // Optional deterministic clock override for testing
};

struct McpToolOutcome {
    enum class Kind {
        Completed,
        InputRequired,
        ExceptionGateRequired,
        AsyncTaskStarted,
        Error,
    };

    Kind kind = Kind::Completed;
    bool isError = false;
    QJsonObject payload;
    McpElicitationSpec elicitation;
    GateChallenge exceptionChallenge;
    QString statusMessage;
};

// Dual-Negotiation MCP Server supporting:
// 1. Stateful 2025-11-25 (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`,
//    Form & URL mode elicitation, Mcp-Session-Id)
// 2. Stateless 2026-07-28 core (`server/discover`, zero mandatory initialize handshake,
//    per-request `_meta`/header negotiation) + official Tasks extension (`tasks/get`, `tasks/result`,
//    `tasks/cancel`, `tasks/list` backed 1:N caller-owned in SqliteStore `mcp_tasks`) + non-blocking
//    MRTR (`resultType: "input_required"` + `_meta["io.modelcontextprotocol/pending-elicitations"]`)!
class McpServer : public QObject {
    Q_OBJECT

public:
    using ToolHandler = std::function<McpToolOutcome(
        const QString &toolName,
        const QJsonObject &arguments,
        const McpRequestContext &ctx
    )>;
    using AsyncToolHandler = std::function<void(
        const QJsonObject &args,
        const McpRequestContext &ctx,
        std::stop_token stopToken,
        std::function<void(const QJsonObject &result)> complete
    )>;
    using ResourceReader = std::function<std::optional<QString>(
        const QString &uri,
        const McpRequestContext &ctx,
        QString *mimeTypeOut
    )>;

    explicit McpServer(
        const Core::AppIdentity &identity = {},
        SqliteStore *store = nullptr,
        ActionGate *actionGate = nullptr,
        QObject *parent = nullptr
    );
    ~McpServer() override;

    void setStore(SqliteStore *store);
    void setActionGate(ActionGate *gate);
    void setRuntimeGrantStore(RuntimeGrantStore *grantStore);
    void setDelegationKeyResolver(
        Crypto::DelegationChainVerifier::KeyResolver resolver,
        const QString &expectedAudience = {}
    );
    void registerTool(const McpToolSpec &spec, ToolHandler handler);
    void registerAsyncTool(const McpToolDef &def, AsyncToolHandler handler);
    void registerResource(const McpResourceSpec &spec, ResourceReader reader);

    Core::CancellationRegistry &cancellationRegistry() { return *cancellationRegistry_; }

    // Direct protocol dispatch (usable by UnixJsonRpcServer, HTTP loopback, stdio, or tests).
    QJsonObject handleJsonRpc(const QJsonObject &request, const McpRequestContext &ctx = {});
    void handleJsonRpcAsync(
        const QJsonObject &req,
        const McpRequestContext &ctx,
        std::function<void(const QJsonObject &resp)> respond,
        std::function<void(const QString &method, const QJsonObject &params)> notify = {}
    );

    // Task completion/update APIs for async/background execution or external completion.
    bool completeTask(
        const QString &taskId,
        const QJsonObject &resultPayload,
        bool isError = false,
        QString *errorOut = nullptr
    );
    std::optional<McpTaskRecord> getTaskForCaller(const QString &taskId, const QString &callerId) const;
    QVector<McpTaskRecord> listTasksForCaller(const QString &callerId, int limit = 100) const;

    // Loopback HTTP server (`127.0.0.1:0`, 0600 bearer token, Host/Origin validation).
    bool startLoopbackHttp(const QString &stateDir = {}, const QString &dataDir = {});
    void stopLoopbackHttp();
    bool isLoopbackListening() const { return httpServer_.isListening(); }
    quint16 loopbackPort() const { return httpServer_.serverPort(); }
    QString loopbackOrigin() const;
    QString bearerToken() const { return token_; }

    static bool isLoopbackHostHeader(const QByteArray &hostHeader, quint16 expectedPort);
    static bool isSafeFormSchema(const QJsonObject &schema, QString *reasonOut = nullptr);
    static bool isSafeElicitationUrl(const QString &url);
    static int runStdioBridge(const Core::AppIdentity &identity = {});

    // Helper constructors for tool handlers
    static McpToolOutcome makeCompleted(const QJsonObject &payload, bool isError = false);
    static McpToolOutcome makeFormElicitation(
        const QString &message,
        const QJsonObject &requestedSchema,
        const QString &elicitationId = {}
    );
    static McpToolOutcome makeUrlElicitation(
        const QString &message,
        const QString &url,
        const QString &elicitationId = {}
    );

private:
    struct RegisteredTool {
        McpToolSpec spec;
        ToolHandler handler;
        AsyncToolHandler asyncHandler;
    };
    struct ToolGateEvaluation {
        bool allowed = true;
        bool taintEscalated = false;
        QJsonObject denialPayload;
        QString statusMessage;
    };
    struct RegisteredResource {
        McpResourceSpec spec;
        ResourceReader reader;
    };
    struct Session2025 {
        QString sessionId;
        QString callerId;
        QString protocolVersion;
        qint64 createdAtMs = 0;
        bool initializedNotificationSeen = false;
    };

    QString loadOrCreateToken(const QString &dataDir) const;
    void writeRuntimeJson(const QString &stateDir) const;
    void removeRuntimeJson(const QString &stateDir) const;
    void handleHttpConnection(QTcpSocket *socket);
    void processHttpRequest(QTcpSocket *socket, const QByteArray &rawRequest);
    void sendHttpJson(
        QTcpSocket *socket,
        int statusCode,
        const QByteArray &statusText,
        const QByteArray &body,
        const QByteArray &sessionHeader = {},
        const QByteArray &protocolVersionHeader = {},
        const QByteArray &extraHeaders = {}
    );

    QString detectProtocolVersion(const QJsonObject &request, const McpRequestContext &ctx) const;
    QJsonObject handleInitialize(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx);
    QJsonObject handleDiscover(const QJsonValue &id, const QJsonObject &params, const QJsonObject &req, const McpRequestContext &ctx);
    QJsonObject handleToolsList(const QJsonValue &id, const QString &version);
    QJsonObject handleToolsCall(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx, const QString &version);
    void handleToolsCallAsync(
        const QJsonValue &id,
        const QJsonObject &params,
        const McpRequestContext &ctx,
        const QString &version,
        std::function<void(const QJsonObject &resp)> respond,
        std::function<void(const QString &method, const QJsonObject &params)> notify
    );
    QJsonObject handleResourcesList(const QJsonValue &id, const QString &version);
    QJsonObject handleResourcesRead(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx);
    QJsonObject handleTasksGet(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx);
    QJsonObject handleTasksResult(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx);
    QJsonObject handleTasksUpdate(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx, const QString &version);
    QJsonObject handleTasksCancel(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx);
    QJsonObject handleTasksList(const QJsonValue &id, const McpRequestContext &ctx);
    QJsonObject handleElicitationRespond(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx, const QString &version);
    void handleCancelledNotification(const QJsonObject &params, const McpRequestContext &ctx);
    bool validateSessionContext(McpRequestContext &ctx, QString *errorCodeOut = nullptr) const;

    QString createTaskRow(
        const McpRequestContext &ctx,
        const QString &method,
        const QString &toolName,
        const QJsonObject &request,
        const QString &status,
        const QString &statusMessage,
        const QJsonObject &result,
        const QJsonObject &elicitation,
        qint64 ttlMs,
        const QString &explicitTaskId = {},
        const QString &idempotencyKey = {},
        const QString &parentTaskId = {},
        const QString &groupId = {}
    );
    std::optional<McpTaskRecord> findTaskByIdempotencyKeyForCaller(
        const QString &callerId,
        const QString &idempotencyKey
    ) const;
    bool updateTaskState(
        const QString &taskId,
        const QString &callerId,
        const QString &nextStatus,
        const QString &statusMessage,
        const QJsonObject &resultPayload,
        bool updateResult,
        const QJsonObject &elicitationPayload,
        bool updateElicitation,
        QString *errorOut = nullptr
    );
    ToolGateEvaluation evaluateToolGate(
        const McpToolSpec &spec,
        const QString &toolName,
        const QJsonObject &args,
        const McpRequestContext &ctx,
        const QString &approvedChallengeId = {}
    ) const;
    void persistPendingElicitation(const McpElicitationSpec &spec, const QString &callerId);
    bool consumePendingElicitation(
        const QString &elicitationId,
        const QString &callerId,
        const McpInputResponse &resp,
        QString *errorOut,
        QString *linkedTaskIdOut = nullptr,
        const QString &expectedTaskId = {}
    );
    void advanceTaskAfterElicitation(
        const QString &taskId,
        const QString &callerId,
        const QHash<QString, McpInputResponse> &responses,
        const McpRequestContext &ctx,
        const QString &version,
        const QString &approvedChallengeId = {}
    );

    struct HttpLifecycle {
        std::mutex mutex;
        McpServer *server = nullptr;
    };

    static void finishAsyncTaskWithLifecycle(
        const std::shared_ptr<HttpLifecycle> &lifecycle,
        const std::shared_ptr<Core::CancellationRegistry> &registry,
        const QString &taskId,
        const QString &taskCancelKey,
        const QString &version,
        const QJsonObject &rawResult
    );

    Core::AppIdentity identity_;
    SqliteStore *store_ = nullptr;
    ActionGate *actionGate_ = nullptr;
    RuntimeGrantStore *grantStore_ = nullptr;
    Crypto::DelegationChainVerifier::KeyResolver delegationKeyResolver_;
    QString expectedDelegationAudience_;
    std::shared_ptr<Core::CancellationRegistry> cancellationRegistry_;
    mutable std::mutex mutex_;
    QVector<RegisteredTool> tools_;
    QHash<QString, int> toolIndexByName_;
    QVector<RegisteredResource> resources_;
    QHash<QString, int> resourceIndexByUri_;
    QHash<QString, Session2025> sessions_;
    QHash<QString, McpElicitationSpec> pendingElicitations_;
    QHash<QString, QString> elicitationOwners_; // elicitationId -> callerId
    QSet<QString> consumedElicitations_;
    QHash<QString, McpTaskRecord> memoryTasks_; // Used when store_ == nullptr

    std::shared_ptr<HttpLifecycle> httpLifecycle_;
    QTcpServer httpServer_;
    QString token_;
    QString stateDir_;
    std::atomic<quint64> nextHttpConnId_{1};
};

} // namespace OmarchyKit::AgentMesh
