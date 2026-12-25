// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mcp_server.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QCoreApplication>
#include <QDateTime>
#include <QEventLoop>
#include <QFile>
#include <QHostAddress>
#include <QJsonDocument>
#include <QMetaObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QTcpSocket>
#include <QThread>
#include <QTimeZone>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <atomic>
#include <iostream>
#include <memory>
#include <string>

namespace OmarchyKit::AgentMesh {

namespace {

constexpr int kMaxHttpBodyBytes = 2 * 1024 * 1024;
constexpr int kMaxHttpHeaderBytes = 64 * 1024;
constexpr int kMaxConcurrentMcpSockets = 32;
constexpr int kSocketIdleTimeoutMs = 5000;
constexpr qint64 kDefaultTaskTtlMs = 300000;
constexpr qint64 kMinTaskTtlMs = 1000;
constexpr qint64 kMaxTaskTtlMs = 86400000; // 24 hours

QJsonObject buildCapabilitiesJson() {
    return QJsonObject{
        {QStringLiteral("tools"), QJsonObject{{QStringLiteral("listChanged"), false}}},
        {QStringLiteral("resources"), QJsonObject{{QStringLiteral("listChanged"), false}}},
        {QStringLiteral("elicitation"),
         QJsonObject{
             {QStringLiteral("form"), QJsonObject{}},
             {QStringLiteral("url"), QJsonObject{}},
         }},
        {QStringLiteral("extensions"),
         QJsonObject{
             {QString::fromLatin1(kMcpExtensionTasks),
              QJsonObject{
                  {QStringLiteral("get"), true},
                  {QStringLiteral("result"), true},
                  {QStringLiteral("update"), true},
                  {QStringLiteral("cancel"), true},
                  {QStringLiteral("list"), true},
                  {QStringLiteral("requests"),
                   QJsonObject{{QStringLiteral("tools"), QJsonObject{{QStringLiteral("call"), QJsonObject{}}}}}},
              }},
         }},
    };
}

QString canonicalRequestCancelKey(const QJsonValue &id) {
    if (id.isString()) {
        const QString s = id.toString();
        return s.isEmpty() ? QString() : (QStringLiteral("req:s:") + s);
    }
    if (id.isDouble()) {
        return QStringLiteral("req:n:") + QString::number(id.toInteger());
    }
    return {};
}

QJsonObject formatAsyncToolResult(const QJsonObject &rawResult, const QString &version, bool *isErrorOut = nullptr) {
    const bool isErr = rawResult.value(QStringLiteral("isError")).toBool(false);
    if (isErrorOut) {
        *isErrorOut = isErr;
    }
    QJsonObject res;
    if (rawResult.value(QStringLiteral("content")).isArray()) {
        res = rawResult;
        if (!res.contains(QStringLiteral("isError"))) {
            res.insert(QStringLiteral("isError"), isErr);
        }
    } else {
        res = QJsonObject{
            {QStringLiteral("content"),
             QJsonArray{QJsonObject{
                 {QStringLiteral("type"), QStringLiteral("text")},
                 {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(rawResult).toJson(QJsonDocument::Compact))},
             }}},
            {QStringLiteral("isError"), isErr},
        };
    }
    if (version == QLatin1String(kMcpVersion2026) && !res.contains(QStringLiteral("resultType"))) {
        res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
    }
    return res;
}

bool isLoopbackHttpUrl(const QUrl &u) {
    if (!u.isValid() || u.scheme().toLower() != QLatin1String("http")) {
        return false;
    }
    const QString h = u.host().toLower();
    return (h == QLatin1String("127.0.0.1") || h == QLatin1String("localhost") || h == QLatin1String("::1"))
        && u.port() > 0 && u.port() < 65536;
}

QString utcIso(qint64 ms) {
    return QDateTime::fromMSecsSinceEpoch(ms, QTimeZone::utc()).toString(Qt::ISODateWithMs);
}

QString normalizeCallerId(const McpRequestContext &ctx) {
    if (!ctx.callerId.trimmed().isEmpty()) {
        return ctx.callerId.trimmed();
    }
    if (ctx.provenance.verified) {
        return QStringLiteral("pid:%1:%2").arg(ctx.provenance.uid).arg(ctx.provenance.pid);
    }
    return QStringLiteral("local");
}

QString scopedRequestCancelKey(const McpRequestContext &ctx, const QJsonValue &id) {
    const QString reqKey = canonicalRequestCancelKey(id);
    if (reqKey.isEmpty()) {
        return {};
    }
    const QString caller = normalizeCallerId(ctx);
    const QString sid = ctx.sessionId.trimmed();
    const QString conn = ctx.connectionId.trimmed();
    return QStringLiteral("c") + QString::number(caller.size()) + QLatin1Char(':') + caller
        + QStringLiteral("|s") + QString::number(sid.size()) + QLatin1Char(':') + sid
        + QStringLiteral("|k") + QString::number(conn.size()) + QLatin1Char(':') + conn
        + QStringLiteral("|r:") + reqKey;
}

QString extractApprovedChallengeId(const QJsonObject &params) {
    const QJsonObject meta = params.value(QStringLiteral("_meta")).toObject();
    QString cid = meta.value(QStringLiteral("io.omarchy/exceptionGateChallengeId")).toString().trimmed();
    if (cid.isEmpty()) {
        cid = meta.value(QStringLiteral("challengeId")).toString().trimmed();
    }
    return cid;
}

QJsonObject buildToolDenialResult(const QJsonObject &denialPayload, const QString &version) {
    QJsonObject res{
        {QStringLiteral("content"),
         QJsonArray{QJsonObject{
             {QStringLiteral("type"), QStringLiteral("text")},
             {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(denialPayload).toJson(QJsonDocument::Compact))},
         }}},
        {QStringLiteral("isError"), true},
    };
    if (version == QLatin1String(kMcpVersion2026)) {
        res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
    }
    return res;
}

} // namespace

QJsonObject McpToolSpec::toJson() const {
    QJsonObject annotations{
        {QStringLiteral("readOnlyHint"), readOnlyHint},
        {QStringLiteral("destructiveHint"), destructiveHint},
        {QStringLiteral("openWorldHint"), openWorldHint},
    };
    if (sensitiveReadHint) {
        annotations.insert(QStringLiteral("sensitiveReadHint"), true);
    }
    return QJsonObject{
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("inputSchema"), inputSchema.isEmpty() ? QJsonObject{{QStringLiteral("type"), QStringLiteral("object")}} : inputSchema},
        {QStringLiteral("annotations"), annotations},
    };
}

QJsonObject McpResourceSpec::toJson() const {
    return QJsonObject{
        {QStringLiteral("uri"), uri},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("mimeType"), mimeType},
    };
}

QJsonObject McpElicitationSpec::toJson() const {
    QJsonObject obj{
        {QStringLiteral("elicitationId"), elicitationId},
        {QStringLiteral("mode"), mode},
        {QStringLiteral("message"), message},
    };
    if (mode == QLatin1String("form")) {
        obj.insert(QStringLiteral("requestedSchema"), requestedSchema);
    } else if (mode == QLatin1String("url")) {
        obj.insert(QStringLiteral("url"), url);
    }
    if (!taskId.isEmpty()) {
        obj.insert(QStringLiteral("taskId"), taskId);
    }
    if (expiresAtMs > 0) {
        obj.insert(QStringLiteral("expiresAt"), utcIso(expiresAtMs));
    }
    return obj;
}

std::optional<McpInputResponse> McpInputResponse::fromJson(const QJsonObject &obj, const QString &idFallback) {
    const QString eid = obj.value(QStringLiteral("elicitationId")).toString(idFallback).trimmed();
    const QString action = obj.value(QStringLiteral("action")).toString().trimmed().toLower();
    if (eid.isEmpty()
        || (action != QLatin1String("accept") && action != QLatin1String("decline") && action != QLatin1String("cancel"))) {
        return std::nullopt;
    }
    McpInputResponse r;
    r.elicitationId = eid;
    r.action = action;
    if (action == QLatin1String("accept")) {
        r.content = obj.value(QStringLiteral("content")).toObject();
    }
    return r;
}

QJsonObject McpTaskRecord::toTaskStatusJson() const {
    QJsonObject obj{
        {QStringLiteral("taskId"), taskId},
        {QStringLiteral("status"), status},
        {QStringLiteral("statusMessage"), statusMessage},
        {QStringLiteral("createdAt"), utcIso(createdAtMs)},
        {QStringLiteral("lastUpdatedAt"), utcIso(updatedAtMs)},
        {QStringLiteral("ttl"), ttlMs},
        {QStringLiteral("pollInterval"), pollIntervalMs},
    };
    if (!elicitation.isEmpty()) {
        obj.insert(QStringLiteral("_meta"), QJsonObject{
            {QString::fromLatin1(kMcpMetaPendingElicitations), QJsonArray{elicitation}},
        });
    }
    return obj;
}

McpServer::McpServer(
    const Core::AppIdentity &identity,
    SqliteStore *store,
    ActionGate *actionGate,
    QObject *parent
)
    : QObject(parent),
      identity_(identity),
      store_(store),
      actionGate_(actionGate),
      cancellationRegistry_(std::make_shared<Core::CancellationRegistry>()),
      httpLifecycle_(std::make_shared<HttpLifecycle>()),
      httpServer_(this) {
    httpLifecycle_->server = this;
    connect(&httpServer_, &QTcpServer::newConnection, this, [this] {
        while (QTcpSocket *sock = httpServer_.nextPendingConnection()) {
            handleHttpConnection(sock);
        }
    });
}

McpServer::~McpServer() {
    if (httpLifecycle_) {
        std::lock_guard<std::mutex> lock(httpLifecycle_->mutex);
        httpLifecycle_->server = nullptr;
    }
    if (cancellationRegistry_) {
        cancellationRegistry_->cancelAll();
    }
    stopLoopbackHttp();
}

void McpServer::setStore(SqliteStore *store) {
    std::lock_guard<std::mutex> lock(mutex_);
    store_ = store;
}

void McpServer::setActionGate(ActionGate *gate) {
    std::lock_guard<std::mutex> lock(mutex_);
    actionGate_ = gate;
}

void McpServer::setRuntimeGrantStore(RuntimeGrantStore *grantStore) {
    std::lock_guard<std::mutex> lock(mutex_);
    grantStore_ = grantStore;
}

void McpServer::setDelegationKeyResolver(
    Crypto::DelegationChainVerifier::KeyResolver resolver,
    const QString &expectedAudience
) {
    std::lock_guard<std::mutex> lock(mutex_);
    delegationKeyResolver_ = std::move(resolver);
    expectedDelegationAudience_ = expectedAudience.trimmed();
}

void McpServer::registerTool(const McpToolSpec &spec, ToolHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    const QString name = spec.name.trimmed();
    if (name.isEmpty()) {
        return;
    }
    if (auto it = toolIndexByName_.constFind(name); it != toolIndexByName_.constEnd()) {
        tools_[*it] = RegisteredTool{spec, std::move(handler), {}};
    } else {
        toolIndexByName_.insert(name, static_cast<int>(tools_.size()));
        tools_.append(RegisteredTool{spec, std::move(handler), {}});
    }
}

void McpServer::registerAsyncTool(const McpToolDef &def, AsyncToolHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    const QString name = def.name.trimmed();
    if (name.isEmpty()) {
        return;
    }
    if (auto it = toolIndexByName_.constFind(name); it != toolIndexByName_.constEnd()) {
        tools_[*it] = RegisteredTool{def, {}, std::move(handler)};
    } else {
        toolIndexByName_.insert(name, static_cast<int>(tools_.size()));
        tools_.append(RegisteredTool{def, {}, std::move(handler)});
    }
}

void McpServer::registerResource(const McpResourceSpec &spec, ResourceReader reader) {
    std::lock_guard<std::mutex> lock(mutex_);
    const QString uri = spec.uri.trimmed();
    if (uri.isEmpty()) {
        return;
    }
    if (auto it = resourceIndexByUri_.constFind(uri); it != resourceIndexByUri_.constEnd()) {
        resources_[*it] = RegisteredResource{spec, std::move(reader)};
    } else {
        resourceIndexByUri_.insert(uri, static_cast<int>(resources_.size()));
        resources_.append(RegisteredResource{spec, std::move(reader)});
    }
}

McpToolOutcome McpServer::makeCompleted(const QJsonObject &payload, bool isError) {
    McpToolOutcome o;
    o.kind = McpToolOutcome::Kind::Completed;
    o.isError = isError;
    o.payload = payload;
    return o;
}

McpToolOutcome McpServer::makeFormElicitation(
    const QString &message,
    const QJsonObject &requestedSchema,
    const QString &elicitationId
) {
    McpToolOutcome o;
    o.kind = McpToolOutcome::Kind::InputRequired;
    o.elicitation.elicitationId = elicitationId.isEmpty()
        ? (QStringLiteral("el_") + QString::fromLatin1(Crypto::randomBytes(12).toHex()))
        : elicitationId;
    o.elicitation.mode = QStringLiteral("form");
    o.elicitation.message = message;
    o.elicitation.requestedSchema = requestedSchema;
    o.statusMessage = message;
    return o;
}

McpToolOutcome McpServer::makeUrlElicitation(
    const QString &message,
    const QString &url,
    const QString &elicitationId
) {
    McpToolOutcome o;
    o.kind = McpToolOutcome::Kind::InputRequired;
    o.elicitation.elicitationId = elicitationId.isEmpty()
        ? (QStringLiteral("el_") + QString::fromLatin1(Crypto::randomBytes(12).toHex()))
        : elicitationId;
    o.elicitation.mode = QStringLiteral("url");
    o.elicitation.message = message;
    o.elicitation.url = url;
    o.statusMessage = message;
    return o;
}

namespace {

bool isSafeFormSchemaDepth(const QJsonObject &schema, QString *reasonOut, int depth) {
    if (depth > 16) {
        if (reasonOut) *reasonOut = QStringLiteral("Form elicitation schema nesting exceeds maximum depth");
        return false;
    }
    static const QStringList kSecretTokens{
        QStringLiteral("password"),
        QStringLiteral("passphrase"),
        QStringLiteral("api_key"),
        QStringLiteral("apikey"),
        QStringLiteral("access_token"),
        QStringLiteral("secret"),
        QStringLiteral("credential"),
        QStringLiteral("private_key"),
    };

    const QString rootFmt = schema.value(QStringLiteral("format")).toString().toLower();
    if (rootFmt == QLatin1String("password")) {
        if (reasonOut) *reasonOut = QStringLiteral("Form elicitation cannot collect password fields; use URL mode");
        return false;
    }

    const QJsonObject props = schema.value(QStringLiteral("properties")).toObject();
    for (auto it = props.constBegin(); it != props.constEnd(); ++it) {
        const QString keyLower = it.key().toLower();
        const QJsonObject propObj = it.value().toObject();
        const QString fmtLower = propObj.value(QStringLiteral("format")).toString().toLower();
        if (fmtLower == QLatin1String("password")) {
            if (reasonOut) *reasonOut = QStringLiteral("Form elicitation cannot collect password fields; use URL mode");
            return false;
        }
        for (const QString &tok : kSecretTokens) {
            if (keyLower.contains(tok)) {
                if (reasonOut) *reasonOut = QStringLiteral("Form elicitation cannot collect secrets (%1); use URL mode").arg(it.key());
                return false;
            }
        }
        if (it.value().isObject() && !isSafeFormSchemaDepth(propObj, reasonOut, depth + 1)) {
            return false;
        }
    }

    for (const char *objKey : {"additionalProperties", "not", "if", "then", "else"}) {
        const QJsonValue sub = schema.value(QLatin1String(objKey));
        if (sub.isObject() && !isSafeFormSchemaDepth(sub.toObject(), reasonOut, depth + 1)) {
            return false;
        }
    }

    const QJsonValue items = schema.value(QStringLiteral("items"));
    if (items.isObject()) {
        if (!isSafeFormSchemaDepth(items.toObject(), reasonOut, depth + 1)) {
            return false;
        }
    } else if (items.isArray()) {
        for (const QJsonValue &iv : items.toArray()) {
            if (iv.isObject() && !isSafeFormSchemaDepth(iv.toObject(), reasonOut, depth + 1)) {
                return false;
            }
        }
    }

    for (const char *arrKey : {"allOf", "anyOf", "oneOf"}) {
        const QJsonValue arrVal = schema.value(QLatin1String(arrKey));
        if (arrVal.isArray()) {
            for (const QJsonValue &v : arrVal.toArray()) {
                if (v.isObject() && !isSafeFormSchemaDepth(v.toObject(), reasonOut, depth + 1)) {
                    return false;
                }
            }
        }
    }

    for (const char *mapKey : {"$defs", "definitions"}) {
        const QJsonObject defs = schema.value(QLatin1String(mapKey)).toObject();
        for (auto it = defs.constBegin(); it != defs.constEnd(); ++it) {
            if (it.value().isObject() && !isSafeFormSchemaDepth(it.value().toObject(), reasonOut, depth + 1)) {
                return false;
            }
        }
    }
    return true;
}

} // namespace

bool McpServer::isSafeFormSchema(const QJsonObject &schema, QString *reasonOut) {
    return isSafeFormSchemaDepth(schema, reasonOut, 0);
}

bool McpServer::isSafeElicitationUrl(const QString &url) {
    const QUrl u(url.trimmed(), QUrl::StrictMode);
    if (!u.isValid() || !u.userInfo().isEmpty() || u.host().trimmed().isEmpty()) {
        return false;
    }
    const QString scheme = u.scheme().toLower();
    if (scheme == QLatin1String("https") || scheme == QLatin1String("omarchy")) {
        return true;
    }
    if (scheme == QLatin1String("http")) {
        const QString h = u.host().toLower();
        return h == QLatin1String("127.0.0.1") || h == QLatin1String("localhost") || h == QLatin1String("::1");
    }
    return false;
}

QString McpServer::detectProtocolVersion(const QJsonObject &request, const McpRequestContext &ctx) const {
    const QString explicitCtx = ctx.protocolVersion.trimmed();
    if (explicitCtx == QLatin1String(kMcpVersion2026) || explicitCtx == QLatin1String(kMcpVersion2025)) {
        return explicitCtx;
    }
    const QJsonObject meta = request.value(QStringLiteral("params")).toObject().value(QStringLiteral("_meta")).toObject();
    const QString metaVer = meta.value(QString::fromLatin1(kMcpMetaProtocolVersion)).toString().trimmed();
    if (metaVer == QLatin1String(kMcpVersion2026) || metaVer == QLatin1String(kMcpVersion2025)) {
        return metaVer;
    }
    if (!ctx.sessionId.trimmed().isEmpty()) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (const auto it = sessions_.constFind(ctx.sessionId.trimmed()); it != sessions_.constEnd()) {
            return it->protocolVersion;
        }
        return QString::fromLatin1(kMcpVersion2025);
    }
    const QString transportDefault = ctx.transportDefaultProtocolVersion.trimmed();
    if (transportDefault == QLatin1String(kMcpVersion2026) || transportDefault == QLatin1String(kMcpVersion2025)) {
        return transportDefault;
    }
    // Fail closed to 2025-11-25 (requiring a stateful session) when headerless/sessionless
    // calls carry neither a transportDefaultProtocolVersion nor a 2026-07-28 claim.
    return QString::fromLatin1(kMcpVersion2025);
}

bool McpServer::validateSessionContext(McpRequestContext &ctx, QString *errorCodeOut) const {
    const QString trimmedSid = ctx.sessionId.trimmed();
    if (trimmedSid.isEmpty()) {
        return true;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sessions_.constFind(trimmedSid);
    if (it == sessions_.constEnd()) {
        if (errorCodeOut) {
            *errorCodeOut = QStringLiteral("unknown_mcp_session");
        }
        return false;
    }
    if (ctx.callerId.trimmed().isEmpty()) {
        ctx.callerId = it->callerId;
    } else if (!it->callerId.isEmpty() && normalizeCallerId(ctx) != it->callerId) {
        if (errorCodeOut) {
            *errorCodeOut = QStringLiteral("mcp_session_caller_mismatch");
        }
        return false;
    }
    return true;
}

void McpServer::handleCancelledNotification(const QJsonObject &params, const McpRequestContext &ctx) {
    const QJsonValue reqId = params.contains(QStringLiteral("requestId"))
        ? params.value(QStringLiteral("requestId"))
        : params.value(QStringLiteral("id"));
    const QString reqKey = scopedRequestCancelKey(ctx, reqId);
    if (!reqKey.isEmpty()) {
        (void)cancellationRegistry_->cancel(reqKey);
    }
    const QString taskId = params.value(QStringLiteral("taskId")).toString().trimmed();
    if (!taskId.isEmpty()) {
        const QString caller = normalizeCallerId(ctx);
        if (getTaskForCaller(taskId, caller).has_value()) {
            (void)cancellationRegistry_->cancel(QStringLiteral("task:") + taskId);
        }
    }
}

void McpServer::finishAsyncTaskWithLifecycle(
    const std::shared_ptr<HttpLifecycle> &lifecycle,
    const std::shared_ptr<Core::CancellationRegistry> &registry,
    const QString &taskId,
    const QString &taskCancelKey,
    const QString &version,
    const QJsonObject &rawResult
) {
    if (registry) {
        registry->unregister(taskCancelKey);
    }
    if (!lifecycle) {
        return;
    }
    bool isErr = false;
    const QJsonObject finalRes = formatAsyncToolResult(rawResult, version, &isErr);
    std::lock_guard<std::mutex> lock(lifecycle->mutex);
    McpServer *srv = lifecycle->server;
    if (!srv) {
        return;
    }
    if (QThread::currentThread() == srv->thread()) {
        (void)srv->completeTask(taskId, finalRes, isErr);
        return;
    }
    QMetaObject::invokeMethod(
        srv,
        [lifecycle, taskId, finalRes, isErr]() {
            std::lock_guard<std::mutex> qLock(lifecycle->mutex);
            if (!lifecycle->server) {
                return;
            }
            (void)lifecycle->server->completeTask(taskId, finalRes, isErr);
        },
        Qt::QueuedConnection
    );
}

QJsonObject McpServer::handleJsonRpc(const QJsonObject &request, const McpRequestContext &ctx) {
    QJsonObject syncResp;
    handleJsonRpcAsync(
        request,
        ctx,
        [&syncResp](const QJsonObject &resp) { syncResp = resp; },
        {}
    );
    return syncResp;
}

void McpServer::handleJsonRpcAsync(
    const QJsonObject &request,
    const McpRequestContext &ctx,
    std::function<void(const QJsonObject &resp)> respond,
    std::function<void(const QString &method, const QJsonObject &params)> notify
) {
    auto finish = [&](const QJsonObject &resp) {
        if (respond) {
            respond(resp);
        }
    };

    const QJsonValue id = request.value(QStringLiteral("id"));
    const QString method = request.value(QStringLiteral("method")).toString().trimmed();
    const QJsonObject params = request.value(QStringLiteral("params")).toObject();

    if (method == QLatin1String("notifications/initialized")) {
        if (!ctx.sessionId.trimmed().isEmpty()) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (auto it = sessions_.find(ctx.sessionId.trimmed()); it != sessions_.end()) {
                if (ctx.callerId.trimmed().isEmpty()
                    || it->callerId.isEmpty()
                    || normalizeCallerId(ctx) == it->callerId) {
                    it->initializedNotificationSeen = true;
                }
            }
        }
        finish({});
        return;
    }

    if (method == QLatin1String("initialize")) {
        finish(handleInitialize(id, params, ctx));
        return;
    }
    if (method == QLatin1String("server/discover")) {
        finish(handleDiscover(id, params, request, ctx));
        return;
    }

    McpRequestContext validatedCtx = ctx;
    const QString trimmedSid = ctx.sessionId.trimmed();
    QString sessionErr;
    if (!validateSessionContext(validatedCtx, &sessionErr)) {
        finish(Core::makeJsonRpcError(id, -32001, sessionErr));
        return;
    }

    const QString version = detectProtocolVersion(request, validatedCtx);
    if (version == QLatin1String(kMcpVersion2025) && trimmedSid.isEmpty()) {
        finish(Core::makeJsonRpcError(id, -32001, QStringLiteral("mcp_session_required")));
        return;
    }

    if (method == QLatin1String("notifications/cancelled")) {
        handleCancelledNotification(params, validatedCtx);
        finish({});
        return;
    }

    if (method == QLatin1String("tools/list")) {
        finish(handleToolsList(id, version));
        return;
    }
    if (method == QLatin1String("tools/call")) {
        handleToolsCallAsync(id, params, validatedCtx, version, std::move(respond), std::move(notify));
        return;
    }
    if (method == QLatin1String("resources/list")) {
        finish(handleResourcesList(id, version));
        return;
    }
    if (method == QLatin1String("resources/read")) {
        finish(handleResourcesRead(id, params, validatedCtx));
        return;
    }
    if (method == QLatin1String("tasks/get")) {
        finish(handleTasksGet(id, params, validatedCtx));
        return;
    }
    if (method == QLatin1String("tasks/result")) {
        finish(handleTasksResult(id, params, validatedCtx));
        return;
    }
    if (method == QLatin1String("tasks/update")) {
        finish(handleTasksUpdate(id, params, validatedCtx, version));
        return;
    }
    if (method == QLatin1String("tasks/cancel")) {
        finish(handleTasksCancel(id, params, validatedCtx));
        return;
    }
    if (method == QLatin1String("tasks/list")) {
        finish(handleTasksList(id, validatedCtx));
        return;
    }
    if (method == QLatin1String("elicitation/respond")) {
        finish(handleElicitationRespond(id, params, validatedCtx, version));
        return;
    }

    finish(Core::makeJsonRpcError(id, Core::kJsonRpcMethodNotFound, QStringLiteral("Method not found: ") + method));
}

QJsonObject McpServer::handleInitialize(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx) {
    const QString requested = params.value(QStringLiteral("protocolVersion")).toString().trimmed();
    // Dual-negotiation:
    // Honor params.protocolVersion == "2026-07-28" directly on stdio/AF_UNIX/HTTP without
    // requiring redundant Mcp-Protocol-Version header or _meta claim; otherwise negotiate 2025-11-25.
    QString negotiated = QString::fromLatin1(kMcpVersion2025);
    if (requested == QLatin1String(kMcpVersion2026)
        || (requested.isEmpty()
            && (ctx.protocolVersion.trimmed() == QLatin1String(kMcpVersion2026)
                || params.value(QStringLiteral("_meta")).toObject().value(QString::fromLatin1(kMcpMetaProtocolVersion)).toString()
                       == QLatin1String(kMcpVersion2026)))) {
        negotiated = QString::fromLatin1(kMcpVersion2026);
    }

    QString sid;
    if (negotiated == QLatin1String(kMcpVersion2025)) {
        sid = QStringLiteral("mcp25_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
        Session2025 s;
        s.sessionId = sid;
        const QString initCaller = normalizeCallerId(ctx);
        // Loopback HTTP bearer initialize has no per-PID identity yet; bind the session
        // to "session:<sid>" so subsequent HTTP requests with Mcp-Session-Id match cleanly.
        s.callerId = (initCaller == QLatin1String("http-bearer"))
            ? (QStringLiteral("session:") + sid)
            : initCaller;
        s.protocolVersion = negotiated;
        s.createdAtMs = QDateTime::currentMSecsSinceEpoch();
        std::lock_guard<std::mutex> lock(mutex_);
        sessions_.insert(sid, s);
    }

    QJsonObject res{
        {QStringLiteral("protocolVersion"), negotiated},
        {QStringLiteral("capabilities"), buildCapabilitiesJson()},
        {QStringLiteral("serverInfo"),
         QJsonObject{
             {QStringLiteral("name"), identity_.appId},
             {QStringLiteral("version"), identity_.version},
         }},
    };
    if (!sid.isEmpty()) {
        res.insert(QStringLiteral("sessionId"), sid);
    }
    return Core::makeJsonRpcResult(id, res);
}

QJsonObject McpServer::handleDiscover(
    const QJsonValue &id,
    const QJsonObject &params,
    const QJsonObject &req,
    const McpRequestContext &ctx
) {
    (void)params;
    (void)req;
    (void)ctx;

    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("resultType"), QStringLiteral("complete")},
        {QStringLiteral("supportedVersions"), QJsonArray{QString::fromLatin1(kMcpVersion2026), QString::fromLatin1(kMcpVersion2025)}},
        {QStringLiteral("capabilities"), buildCapabilitiesJson()},
        {QStringLiteral("serverInfo"),
         QJsonObject{
             {QStringLiteral("name"), identity_.appId},
             {QStringLiteral("version"), identity_.version},
         }},
    });
}

QJsonObject McpServer::handleToolsList(const QJsonValue &id, const QString &version) {
    QJsonArray arr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &entry : tools_) {
            arr.append(entry.spec.toJson());
        }
    }
    QJsonObject res{{QStringLiteral("tools"), arr}};
    if (version == QLatin1String(kMcpVersion2026)) {
        res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
        res.insert(QStringLiteral("ttlMs"), 60000);
        res.insert(QStringLiteral("cacheScope"), QStringLiteral("global"));
    }
    return Core::makeJsonRpcResult(id, res);
}

QJsonObject McpServer::handleResourcesList(const QJsonValue &id, const QString &version) {
    QJsonArray arr;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &entry : resources_) {
            arr.append(entry.spec.toJson());
        }
    }
    QJsonObject res{{QStringLiteral("resources"), arr}};
    if (version == QLatin1String(kMcpVersion2026)) {
        res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
        res.insert(QStringLiteral("ttlMs"), 60000);
        res.insert(QStringLiteral("cacheScope"), QStringLiteral("global"));
    }
    return Core::makeJsonRpcResult(id, res);
}

QJsonObject McpServer::handleResourcesRead(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx) {
    const QString uri = params.value(QStringLiteral("uri")).toString().trimmed();
    ResourceReader reader;
    QString mime = QStringLiteral("application/json");
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = resourceIndexByUri_.constFind(uri);
        if (it == resourceIndexByUri_.constEnd()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("resource_not_found"));
        }
        reader = resources_.at(*it).reader;
        mime = resources_.at(*it).spec.mimeType;
    }
    const std::optional<QString> content = reader ? reader(uri, ctx, &mime) : std::nullopt;
    if (!content.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("resource_unavailable"));
    }
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("contents"),
         QJsonArray{QJsonObject{
             {QStringLiteral("uri"), uri},
             {QStringLiteral("mimeType"), mime},
             {QStringLiteral("text"), *content},
         }}},
    });
}

QString McpServer::createTaskRow(
    const McpRequestContext &ctx,
    const QString &method,
    const QString &toolName,
    const QJsonObject &request,
    const QString &status,
    const QString &statusMessage,
    const QJsonObject &result,
    const QJsonObject &elicitation,
    qint64 ttlMs,
    const QString &explicitTaskId,
    const QString &idempotencyKey,
    const QString &parentTaskId,
    const QString &groupId
) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const qint64 boundedTtl = std::clamp(ttlMs > 0 ? ttlMs : kDefaultTaskTtlMs, kMinTaskTtlMs, kMaxTaskTtlMs);
    const QString tid = explicitTaskId.trimmed().isEmpty()
        ? (QStringLiteral("tsk_") + QString::fromLatin1(Crypto::randomBytes(12).toHex()))
        : explicitTaskId.trimmed();
    const QString caller = normalizeCallerId(ctx);

    McpTaskRecord rec;
    rec.taskId = tid;
    rec.callerId = caller;
    rec.callerPid = ctx.callerPid > 0 ? ctx.callerPid : ctx.provenance.pid;
    rec.method = method;
    rec.toolName = toolName;
    rec.status = status;
    rec.statusMessage = statusMessage;
    rec.request = request;
    rec.result = result;
    rec.elicitation = elicitation;
    rec.ttlMs = boundedTtl;
    rec.pollIntervalMs = 250;
    rec.createdAtMs = now;
    rec.updatedAtMs = now;
    rec.expiresAtMs = now + boundedTtl;
    rec.idempotencyKey = idempotencyKey.trimmed();
    rec.parentTaskId = parentTaskId.trimmed();
    rec.groupId = groupId.trimmed();

    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteTransaction tx(store_->rawDb());
            // Purge any expired task holding the same (caller_id, idempotency_key) so
            // idx_mcp_tasks_caller_idempotency never wedges retries after TTL expiry.
            if (!rec.idempotencyKey.isEmpty()) {
                SqliteStatement purgeSt(store_->rawDb(), R"SQL(
                    DELETE FROM mcp_tasks
                    WHERE caller_id = ?1
                      AND idempotency_key = ?2
                      AND expires_at_ms > 0
                      AND expires_at_ms <= ?3;
                )SQL");
                purgeSt.bindText(1, rec.callerId);
                purgeSt.bindText(2, rec.idempotencyKey);
                purgeSt.bindInt64(3, now);
                purgeSt.execDone();
            }
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                INSERT INTO mcp_tasks(
                    task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                    request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                    idempotency_key, parent_task_id, group_id,
                    hlc_wall_ms, hlc_logical, hlc_node_id, created_at_ms, updated_at_ms, expires_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21);
            )SQL");
            st.bindText(1, rec.taskId);
            st.bindText(2, rec.callerId);
            st.bindInt64(3, rec.callerPid);
            st.bindText(4, rec.method);
            st.bindText(5, rec.toolName);
            st.bindText(6, rec.status);
            st.bindText(7, rec.statusMessage);
            st.bindText(8, QString::fromUtf8(QJsonDocument(rec.request).toJson(QJsonDocument::Compact)));
            st.bindText(9, QString::fromUtf8(QJsonDocument(rec.result).toJson(QJsonDocument::Compact)));
            st.bindText(10, QString::fromUtf8(QJsonDocument(rec.elicitation).toJson(QJsonDocument::Compact)));
            st.bindInt64(11, rec.ttlMs);
            st.bindInt(12, rec.pollIntervalMs);
            st.bindText(13, rec.idempotencyKey);
            st.bindText(14, rec.parentTaskId);
            st.bindText(15, rec.groupId);
            st.bindInt64(16, hlc.wallMs);
            st.bindInt64(17, hlc.logical);
            st.bindText(18, hlc.nodeId);
            st.bindInt64(19, rec.createdAtMs);
            st.bindInt64(20, rec.updatedAtMs);
            st.bindInt64(21, rec.expiresAtMs);
            st.execDone();
            tx.commit();
            return tid;
        } catch (...) {
            // Do NOT silently fall back to unreachable memoryTasks_ when store_ is open.
            return {};
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!rec.idempotencyKey.isEmpty()) {
        for (auto it = memoryTasks_.begin(); it != memoryTasks_.end();) {
            if (it->callerId == rec.callerId
                && it->idempotencyKey == rec.idempotencyKey
                && it->expiresAtMs > 0
                && it->expiresAtMs <= now) {
                it = memoryTasks_.erase(it);
            } else {
                ++it;
            }
        }
    }
    memoryTasks_.insert(tid, rec);
    return tid;
}

std::optional<McpTaskRecord> McpServer::findTaskByIdempotencyKeyForCaller(
    const QString &callerId,
    const QString &idempotencyKey
) const {
    const QString caller = callerId.trimmed();
    const QString key = idempotencyKey.trimmed();
    if (caller.isEmpty() || key.isEmpty()) {
        return std::nullopt;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (store_ && store_->isOpen()) {
        const auto row = store_->findTaskByIdempotencyKey(caller, key, now);
        if (!row.has_value()) {
            return std::nullopt;
        }
        McpTaskRecord rec;
        rec.taskId = row->taskId;
        rec.callerId = row->callerId;
        rec.callerPid = row->callerPid;
        rec.method = row->method;
        rec.toolName = row->toolName;
        rec.status = row->status;
        rec.statusMessage = row->statusMessage;
        rec.request = row->request;
        rec.result = row->result;
        rec.elicitation = row->elicitation;
        rec.ttlMs = row->ttlMs;
        rec.pollIntervalMs = row->pollIntervalMs;
        rec.createdAtMs = row->createdAtMs;
        rec.updatedAtMs = row->updatedAtMs;
        rec.expiresAtMs = row->expiresAtMs;
        rec.idempotencyKey = row->idempotencyKey;
        rec.parentTaskId = row->parentTaskId;
        rec.groupId = row->groupId;
        return rec;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto &rec : memoryTasks_) {
        if (rec.callerId == caller && rec.idempotencyKey == key && (rec.expiresAtMs <= 0 || now < rec.expiresAtMs)) {
            return rec;
        }
    }
    return std::nullopt;
}

bool McpServer::updateTaskState(
    const QString &taskId,
    const QString &callerId,
    const QString &nextStatus,
    const QString &statusMessage,
    const QJsonObject &resultPayload,
    bool updateResult,
    const QJsonObject &elicitationPayload,
    bool updateElicitation,
    QString *errorOut
) {
    const QString tid = taskId.trimmed();
    const QString caller = callerId.trimmed();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteTransaction tx(store_->rawDb());
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                UPDATE mcp_tasks
                SET status = ?3,
                    status_message = ?4,
                    result_json = CASE WHEN ?5 != 0 THEN ?6 ELSE result_json END,
                    elicitation_json = CASE WHEN ?7 != 0 THEN ?8 ELSE elicitation_json END,
                    updated_at_ms = ?9,
                    hlc_wall_ms = ?10,
                    hlc_logical = ?11,
                    hlc_node_id = ?12
                WHERE task_id = ?1
                  AND caller_id = ?2
                  AND status IN ('working', 'input_required')
                  AND (expires_at_ms <= 0 OR expires_at_ms > ?9);
            )SQL");
            st.bindText(1, tid);
            st.bindText(2, caller);
            st.bindText(3, nextStatus);
            st.bindText(4, statusMessage);
            st.bindInt(5, updateResult ? 1 : 0);
            st.bindText(6, QString::fromUtf8(QJsonDocument(resultPayload).toJson(QJsonDocument::Compact)));
            st.bindInt(7, updateElicitation ? 1 : 0);
            st.bindText(8, QString::fromUtf8(QJsonDocument(elicitationPayload).toJson(QJsonDocument::Compact)));
            st.bindInt64(9, now);
            st.bindInt64(10, hlc.wallMs);
            st.bindInt64(11, hlc.logical);
            st.bindText(12, hlc.nodeId);
            st.execDone();
            const int changed = store_->changes();
            tx.commit();
            if (changed == 0 && errorOut) {
                *errorOut = QStringLiteral("task_not_found_or_terminal");
            }
            return changed > 0;
        } catch (const std::exception &ex) {
            if (errorOut) *errorOut = QString::fromUtf8(ex.what());
            return false;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = memoryTasks_.find(tid);
    if (it == memoryTasks_.end()
        || it->callerId != caller
        || (it->status != QLatin1String("working") && it->status != QLatin1String("input_required"))
        || (it->expiresAtMs > 0 && now >= it->expiresAtMs)) {
        if (errorOut) *errorOut = QStringLiteral("task_not_found_or_terminal");
        return false;
    }
    it->status = nextStatus;
    it->statusMessage = statusMessage;
    if (updateResult) {
        it->result = resultPayload;
    }
    if (updateElicitation) {
        it->elicitation = elicitationPayload;
    }
    it->updatedAtMs = now;
    return true;
}

bool McpServer::completeTask(
    const QString &taskId,
    const QJsonObject &resultPayload,
    bool isError,
    QString *errorOut
) {
    const QString tid = taskId.trimmed();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const QString nextStatus = isError ? QStringLiteral("failed") : QStringLiteral("completed");
    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteTransaction tx(store_->rawDb());
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                UPDATE mcp_tasks
                SET status = ?2, result_json = ?3, elicitation_json = '{}', updated_at_ms = ?4,
                    hlc_wall_ms = ?5, hlc_logical = ?6, hlc_node_id = ?7
                WHERE task_id = ?1
                  AND status IN ('working', 'input_required')
                  AND (expires_at_ms <= 0 OR expires_at_ms > ?4);
            )SQL");
            st.bindText(1, tid);
            st.bindText(2, nextStatus);
            st.bindText(3, QString::fromUtf8(QJsonDocument(resultPayload).toJson(QJsonDocument::Compact)));
            st.bindInt64(4, now);
            st.bindInt64(5, hlc.wallMs);
            st.bindInt64(6, hlc.logical);
            st.bindText(7, hlc.nodeId);
            st.execDone();
            const int changed = store_->changes();
            tx.commit();
            if (changed == 0 && errorOut) {
                *errorOut = QStringLiteral("task_not_found_or_terminal");
            }
            return changed > 0;
        } catch (const std::exception &ex) {
            if (errorOut) *errorOut = QString::fromUtf8(ex.what());
            return false;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = memoryTasks_.find(tid);
    if (it == memoryTasks_.end()
        || (it->status != QLatin1String("working") && it->status != QLatin1String("input_required"))
        || (it->expiresAtMs > 0 && now >= it->expiresAtMs)) {
        if (errorOut) *errorOut = QStringLiteral("task_not_found_or_terminal");
        return false;
    }
    it->status = nextStatus;
    it->result = resultPayload;
    it->elicitation = QJsonObject{};
    it->updatedAtMs = now;
    return true;
}

std::optional<McpTaskRecord> McpServer::getTaskForCaller(const QString &taskId, const QString &callerId) const {
    const QString tid = taskId.trimmed();
    const QString caller = callerId.trimmed();
    if (tid.isEmpty() || caller.isEmpty()) {
        return std::nullopt;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteStatement st(store_->rawDb(), R"SQL(
                SELECT task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                       request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                       created_at_ms, updated_at_ms, expires_at_ms
                FROM mcp_tasks
                WHERE task_id = ?1 AND caller_id = ?2
                  AND (expires_at_ms <= 0 OR expires_at_ms > ?3);
            )SQL");
            st.bindText(1, tid);
            st.bindText(2, caller);
            st.bindInt64(3, now);
            if (!st.stepRow()) {
                return std::nullopt;
            }
            McpTaskRecord r;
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
            r.createdAtMs = st.colInt64(12);
            r.updatedAtMs = st.colInt64(13);
            r.expiresAtMs = st.colInt64(14);
            return r;
        } catch (...) {
            return std::nullopt;
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = memoryTasks_.constFind(tid);
    if (it == memoryTasks_.constEnd() || it->callerId != caller || (it->expiresAtMs > 0 && now >= it->expiresAtMs)) {
        return std::nullopt;
    }
    return *it;
}

QVector<McpTaskRecord> McpServer::listTasksForCaller(const QString &callerId, int limit) const {
    QVector<McpTaskRecord> out;
    const QString caller = callerId.trimmed();
    const int capped = std::clamp(limit, 1, 200);
    if (caller.isEmpty()) {
        return out;
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteStatement st(store_->rawDb(), R"SQL(
                SELECT task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                       request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                       created_at_ms, updated_at_ms, expires_at_ms
                FROM mcp_tasks
                WHERE caller_id = ?1
                  AND (expires_at_ms <= 0 OR expires_at_ms > ?2)
                ORDER BY created_at_ms DESC LIMIT ?3;
            )SQL");
            st.bindText(1, caller);
            st.bindInt64(2, now);
            st.bindInt(3, capped);
            while (st.stepRow()) {
                McpTaskRecord r;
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
                r.createdAtMs = st.colInt64(12);
                r.updatedAtMs = st.colInt64(13);
                r.expiresAtMs = st.colInt64(14);
                out.append(r);
            }
        } catch (...) {
        }
        return out;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto &rec : memoryTasks_) {
        if (rec.callerId == caller && (rec.expiresAtMs <= 0 || now < rec.expiresAtMs)) {
            out.append(rec);
            if (out.size() >= capped) {
                break;
            }
        }
    }
    return out;
}

McpServer::ToolGateEvaluation McpServer::evaluateToolGate(
    const McpToolSpec &spec,
    const QString &toolName,
    const QJsonObject &args,
    const McpRequestContext &ctx,
    const QString &approvedChallengeId
) const {
    ToolGateEvaluation eval;
    GateTier effectiveGateTier = spec.gateTier;
    const bool taintEscalated = ctx.taintLatch
        && ctx.taintLatch->forcesExceptionGateForMutation()
        && (!spec.readOnlyHint || spec.sensitiveReadHint);
    eval.taintEscalated = taintEscalated;
    if (taintEscalated) {
        effectiveGateTier = GateTier::ExceptionGate;
    }

    const QString scope = spec.requiredScope.trimmed().isEmpty()
        ? (QStringLiteral("mcp.tool:") + toolName)
        : spec.requiredScope.trimmed();

    QString batchDenyReason;
    if (effectiveGateTier == GateTier::SessionBatchGrant) {
        // Tier 1 SessionBatchGrant: verify `_meta.authority_grant_chain` cryptographically
        // and atomically consume 1 operation from the leaf grant's bounded budget.
        // Any failure (missing chain, invalid signature, scope widening, revocation, expiry
        // at equality `now >= expires_at_ms`, or budget exhaustion) MUST fail closed to
        // GateTier::ExceptionGate!
        RuntimeGrantStore *grantStore = nullptr;
        Crypto::DelegationChainVerifier::KeyResolver resolver;
        QString expectedAud;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            grantStore = grantStore_;
            resolver = delegationKeyResolver_;
            expectedAud = expectedDelegationAudience_;
        }

        if (ctx.authorityGrantChainJson.isEmpty()) {
            batchDenyReason = QStringLiteral("authority_grant_chain_missing");
        } else if (ctx.authorityGrantChainJson.size() > Crypto::DelegationChainVerifier::kMaxDelegationDepth) {
            batchDenyReason = QStringLiteral("delegation_depth_exceeded");
        } else if (!grantStore || !resolver) {
            batchDenyReason = QStringLiteral("delegation_verifier_unavailable");
        } else {
            QVector<Crypto::AuthorityGrantV1> chain;
            chain.reserve(ctx.authorityGrantChainJson.size());
            bool parseOk = true;
            for (const QJsonValue &gv : ctx.authorityGrantChainJson) {
                if (!gv.isObject()) {
                    parseOk = false;
                    batchDenyReason = QStringLiteral("authority_grant_chain_malformed");
                    break;
                }
                QString parseErr;
                const auto parsed = Crypto::AuthorityGrantV1::fromJson(gv.toObject(), &parseErr);
                if (!parsed.has_value()) {
                    parseOk = false;
                    batchDenyReason = QStringLiteral("authority_grant_chain_malformed");
                    break;
                }
                chain.append(*parsed);
            }

            if (parseOk && !chain.isEmpty()) {
                const qint64 nowMs = ctx.nowMsOverride > 0 ? ctx.nowMsOverride : QDateTime::currentMSecsSinceEpoch();
                Crypto::DelegationVerifyPolicy pol;
                pol.nowMs = nowMs;
                pol.expectedAudience = expectedAud;
                pol.requiredScopes = {scope};
                pol.expectedTxnContextHash = ctx.txnContextHash.trimmed();

                const Crypto::DelegationVerifyResult ver = grantStore->verifyDelegationChain(chain, resolver, pol);
                if (!ver.ok) {
                    batchDenyReason = ver.errorCode.isEmpty() ? QStringLiteral("delegation_chain_denied") : ver.errorCode;
                } else if (nowMs >= ver.effectiveExpiresAtMs) {
                    // Fail closed at equality `now >= expires_at_ms`!
                    batchDenyReason = QStringLiteral("grant_expired");
                } else {
                    QString budgetErr;
                    if (grantStore->consumeGrantBudget(chain.last().grantId, nowMs, &budgetErr)) {
                        eval.allowed = true;
                        return eval;
                    }
                    batchDenyReason = budgetErr.isEmpty() ? QStringLiteral("grant_budget_exhausted") : budgetErr;
                }
            }
        }
        // Fail closed to GateTier::ExceptionGate!
        effectiveGateTier = GateTier::ExceptionGate;
    }

    if (effectiveGateTier != GateTier::ExceptionGate) {
        eval.allowed = true;
        return eval;
    }

    if (!actionGate_) {
        eval.allowed = false;
        eval.statusMessage = QStringLiteral("ExceptionGate unavailable for tool ") + toolName;
        eval.denialPayload = QJsonObject{
            {QStringLiteral("ok"), false},
            {QStringLiteral("error"), QStringLiteral("exception_gate_unavailable")},
            {QStringLiteral("taint_escalated"), taintEscalated},
            {QStringLiteral("a2a_task_state"), QStringLiteral("TASK_STATE_AUTH_REQUIRED")},
        };
        if (!batchDenyReason.isEmpty()) {
            eval.denialPayload.insert(QStringLiteral("batch_grant_error"), batchDenyReason);
        }
        return eval;
    }

    const QString riskClass = spec.destructiveHint ? QStringLiteral("destructive") : QStringLiteral("egress");
    const QString cleanCid = approvedChallengeId.trimmed();
    QString expectedProposalDigest;
    if (!cleanCid.isEmpty()) {
        const QJsonObject proposalObj{
            {QStringLiteral("challenge_id"), cleanCid},
            {QStringLiteral("tier"), gateTierToString(GateTier::ExceptionGate)},
            {QStringLiteral("action_kind"), toolName},
            {QStringLiteral("risk_class"), riskClass},
            {QStringLiteral("context_id"), QStringLiteral("personal")},
            {QStringLiteral("scope"), scope},
            {QStringLiteral("payload"), args},
        };
        const auto canon = Crypto::JcsCanonicalizer::canonicalize(QJsonValue(proposalObj));
        if (canon.has_value()) {
            expectedProposalDigest = Crypto::sha256Hex(*canon);
        }
    }

    const GateVerdict spoofCheck = actionGate_->checkMcpToolCallSpoofGuard(
        GateTier::ExceptionGate,
        toolName,
        args,
        ctx.provenance,
        cleanCid,
        expectedProposalDigest
    );
    if (spoofCheck.allowed) {
        eval.allowed = true;
        return eval;
    }

    const GateChallenge ch = actionGate_->createChallenge(GateChallengeRequest{
        GateTier::ExceptionGate,
        toolName,
        riskClass,
        QStringLiteral("personal"),
        scope,
        taintEscalated
            ? (QStringLiteral("Tainted context requires trusted UI approval for tool ") + toolName)
            : (QStringLiteral("Trusted UI approval required for tool ") + toolName),
        args,
    });
    eval.allowed = false;
    eval.statusMessage = taintEscalated
        ? (QStringLiteral("Tainted context requires trusted UI ExceptionGate approval for tool ") + toolName)
        : (QStringLiteral("Trusted UI ExceptionGate approval required for tool ") + toolName);
    eval.denialPayload = QJsonObject{
        {QStringLiteral("ok"), false},
        {QStringLiteral("error"), QStringLiteral("exception_gate_required")},
        {QStringLiteral("challenge_id"), ch.challengeId},
        {QStringLiteral("taint_escalated"), taintEscalated},
        {QStringLiteral("a2a_task_state"), QStringLiteral("TASK_STATE_AUTH_REQUIRED")},
    };
    if (!batchDenyReason.isEmpty()) {
        eval.denialPayload.insert(QStringLiteral("batch_grant_error"), batchDenyReason);
    }
    return eval;
}

void McpServer::persistPendingElicitation(const McpElicitationSpec &spec, const QString &callerId) {
    if (store_ && store_->isOpen()) {
        PendingElicitationRow row;
        row.elicitationId = spec.elicitationId;
        row.taskId = spec.taskId;
        row.callerId = callerId;
        row.mode = spec.mode;
        row.message = spec.message;
        row.requestedSchema = spec.requestedSchema;
        row.url = spec.url;
        row.status = QStringLiteral("pending");
        row.createdAtMs = QDateTime::currentMSecsSinceEpoch();
        row.updatedAtMs = row.createdAtMs;
        row.expiresAtMs = spec.expiresAtMs;
        (void)store_->upsertPendingElicitation(row);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    pendingElicitations_.insert(spec.elicitationId, spec);
    elicitationOwners_.insert(spec.elicitationId, callerId);
}

bool McpServer::consumePendingElicitation(
    const QString &elicitationId,
    const QString &callerId,
    const McpInputResponse &resp,
    QString *errorOut,
    QString *linkedTaskIdOut,
    const QString &expectedTaskId
) {
    const QString eid = elicitationId.trimmed();
    const QString reqTaskId = expectedTaskId.trimmed();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    auto mapActionToStatus = [](const QString &action) -> QString {
        if (action == QLatin1String("accept")) return QStringLiteral("accepted");
        if (action == QLatin1String("decline")) return QStringLiteral("declined");
        return QStringLiteral("cancelled");
    };

    if (store_ && store_->isOpen()) {
        const QJsonObject respDoc{
            {QStringLiteral("action"), resp.action},
            {QStringLiteral("content"), resp.content},
        };
        QString dbErr;
        if (store_->consumePendingElicitation(
                eid,
                callerId,
                mapActionToStatus(resp.action),
                respDoc,
                now,
                reqTaskId,
                linkedTaskIdOut,
                &dbErr)) {
            std::lock_guard<std::mutex> lock(mutex_);
            pendingElicitations_.remove(eid);
            consumedElicitations_.insert(eid);
            return true;
        }
        if (dbErr == QLatin1String("elicitation_expired") || dbErr == QLatin1String("elicitation_already_consumed")) {
            std::lock_guard<std::mutex> lock(mutex_);
            pendingElicitations_.remove(eid);
            consumedElicitations_.insert(eid);
        }
        if (errorOut) {
            *errorOut = dbErr.isEmpty() ? QStringLiteral("elicitation_not_found") : dbErr;
        }
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    // Check caller ownership BEFORE status to avoid cross-caller status oracle.
    const auto ownerIt = elicitationOwners_.constFind(eid);
    if (ownerIt == elicitationOwners_.constEnd() || ownerIt.value() != callerId) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
        return false;
    }
    if (consumedElicitations_.contains(eid)) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_already_consumed");
        return false;
    }
    const auto specIt = pendingElicitations_.constFind(eid);
    if (specIt == pendingElicitations_.constEnd()) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
        return false;
    }
    const McpElicitationSpec spec = specIt.value();
    if (spec.expiresAtMs > 0 && now >= spec.expiresAtMs) {
        pendingElicitations_.remove(eid);
        consumedElicitations_.insert(eid);
        if (errorOut) *errorOut = QStringLiteral("elicitation_expired");
        return false;
    }
    if (!reqTaskId.isEmpty() && spec.taskId != reqTaskId) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_task_mismatch");
        return false;
    }
    pendingElicitations_.remove(eid);
    consumedElicitations_.insert(eid);
    if (linkedTaskIdOut) {
        *linkedTaskIdOut = spec.taskId;
    }
    return true;
}

void McpServer::advanceTaskAfterElicitation(
    const QString &taskId,
    const QString &callerId,
    const QHash<QString, McpInputResponse> &responses,
    const McpRequestContext &ctx,
    const QString &version,
    const QString &approvedChallengeId
) {
    const QString tid = taskId.trimmed();
    if (tid.isEmpty()) {
        return;
    }
    const auto rec = getTaskForCaller(tid, callerId);
    if (!rec.has_value()) {
        return;
    }
    if (rec->status == QLatin1String("completed")
        || rec->status == QLatin1String("failed")
        || rec->status == QLatin1String("cancelled")) {
        return;
    }

    bool declinedOrCancelled = false;
    for (auto it = responses.constBegin(); it != responses.constEnd(); ++it) {
        if (it.value().action == QLatin1String("decline") || it.value().action == QLatin1String("cancel")) {
            declinedOrCancelled = true;
            break;
        }
    }

    if (declinedOrCancelled) {
        (void)updateTaskState(
            tid,
            callerId,
            QStringLiteral("cancelled"),
            QStringLiteral("Cancelled via elicitation response"),
            QJsonObject{},
            /*updateResult=*/false,
            QJsonObject{},
            /*updateElicitation=*/true
        );
        (void)cancellationRegistry_->cancel(QStringLiteral("task:") + tid);
        return;
    }

    // All responses accepted: clear stale pending-elicitations and advance to working.
    (void)updateTaskState(
        tid,
        callerId,
        QStringLiteral("working"),
        QStringLiteral("Elicitation accepted"),
        QJsonObject{},
        /*updateResult=*/false,
        QJsonObject{},
        /*updateElicitation=*/true
    );

    // If the task's tool has a registered handler, resume it with the accepted inputResponses.
    RegisteredTool tool;
    bool hasTool = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (const auto it = toolIndexByName_.constFind(rec->toolName); it != toolIndexByName_.constEnd()) {
            tool = tools_.at(*it);
            hasTool = true;
        }
    }
    if (!hasTool) {
        return;
    }

    McpRequestContext resumeCtx = ctx;
    resumeCtx.callerId = callerId;
    resumeCtx.inputResponses = responses;
    const QJsonObject args = rec->request.value(QStringLiteral("arguments")).toObject();

    // Re-evaluate TaintLatch escalation & ActionGate spoof-guard under CURRENT taint/provenance
    // immediately before invoking tool.handler / tool.asyncHandler (fail closed if unapproved!).
    const ToolGateEvaluation gateEval = evaluateToolGate(
        tool.spec,
        rec->toolName,
        args,
        resumeCtx,
        approvedChallengeId
    );
    if (!gateEval.allowed) {
        const QJsonObject finalRes = buildToolDenialResult(gateEval.denialPayload, version);
        (void)updateTaskState(
            tid,
            callerId,
            QStringLiteral("failed"),
            gateEval.statusMessage,
            finalRes,
            /*updateResult=*/true,
            QJsonObject{},
            /*updateElicitation=*/true
        );
        return;
    }

    if (tool.handler) {
        const McpToolOutcome outcome = tool.handler(rec->toolName, args, resumeCtx);
        if (outcome.kind == McpToolOutcome::Kind::Completed || outcome.kind == McpToolOutcome::Kind::Error) {
            const bool isErr = outcome.isError || outcome.kind == McpToolOutcome::Kind::Error;
            QJsonObject finalRes{
                {QStringLiteral("content"),
                 QJsonArray{QJsonObject{
                     {QStringLiteral("type"), QStringLiteral("text")},
                     {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(outcome.payload).toJson(QJsonDocument::Compact))},
                 }}},
                {QStringLiteral("isError"), isErr},
            };
            if (version == QLatin1String(kMcpVersion2026)) {
                finalRes.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
            }
            (void)updateTaskState(
                tid,
                callerId,
                isErr ? QStringLiteral("failed") : QStringLiteral("completed"),
                outcome.statusMessage.isEmpty() ? QStringLiteral("Task completed") : outcome.statusMessage,
                finalRes,
                /*updateResult=*/true,
                QJsonObject{},
                /*updateElicitation=*/true
            );
        } else if (outcome.kind == McpToolOutcome::Kind::InputRequired) {
            McpElicitationSpec nextEl = outcome.elicitation;
            nextEl.taskId = tid;
            if (nextEl.expiresAtMs <= 0) {
                nextEl.expiresAtMs = QDateTime::currentMSecsSinceEpoch() + 300000;
            }
            persistPendingElicitation(nextEl, callerId);
            (void)updateTaskState(
                tid,
                callerId,
                QStringLiteral("input_required"),
                nextEl.message,
                QJsonObject{},
                /*updateResult=*/false,
                nextEl.toJson(),
                /*updateElicitation=*/true
            );
        }
    } else if (tool.asyncHandler) {
        const QString taskCancelKey = QStringLiteral("task:") + tid;
        const std::stop_token tok = cancellationRegistry_->registerToken(taskCancelKey);
        auto completed = std::make_shared<std::atomic<bool>>(false);
        auto lifecycle = httpLifecycle_;
        auto registry = cancellationRegistry_;
        tool.asyncHandler(
            args,
            resumeCtx,
            tok,
            [lifecycle, registry, tid, taskCancelKey, version, completed](const QJsonObject &rawResult) {
                if (completed->exchange(true)) {
                    return;
                }
                finishAsyncTaskWithLifecycle(lifecycle, registry, tid, taskCancelKey, version, rawResult);
            }
        );
    }
}

QJsonObject McpServer::handleToolsCall(
    const QJsonValue &id,
    const QJsonObject &params,
    const McpRequestContext &ctx,
    const QString &version
) {
    QJsonObject syncResp;
    handleToolsCallAsync(
        id,
        params,
        ctx,
        version,
        [&syncResp](const QJsonObject &resp) { syncResp = resp; },
        {}
    );
    return syncResp;
}

void McpServer::handleToolsCallAsync(
    const QJsonValue &id,
    const QJsonObject &params,
    const McpRequestContext &ctx,
    const QString &version,
    std::function<void(const QJsonObject &resp)> respond,
    std::function<void(const QString &method, const QJsonObject &params)> notify
) {
    auto finish = [&](const QJsonObject &resp) {
        if (respond) {
            respond(resp);
        }
    };

    const QString toolName = params.value(QStringLiteral("name")).toString().trimmed();
    const QJsonObject args = params.value(QStringLiteral("arguments")).toObject();

    RegisteredTool tool;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = toolIndexByName_.constFind(toolName);
        if (it == toolIndexByName_.constEnd()) {
            finish(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("Unknown tool: ") + toolName));
            return;
        }
        tool = tools_.at(*it);
    }

    // Build enriched request context with MRTR inputResponses + progress callback + authority_grant_chain from params/_meta
    McpRequestContext enrichedCtx = ctx;
    enrichedCtx.callerId = normalizeCallerId(ctx);
    const QJsonObject meta = params.value(QStringLiteral("_meta")).toObject();
    if (meta.value(QString::fromLatin1(kMcpMetaAuthorityGrantChain)).isArray()) {
        enrichedCtx.authorityGrantChainJson = meta.value(QString::fromLatin1(kMcpMetaAuthorityGrantChain)).toArray();
    }
    if (enrichedCtx.txnContextHash.isEmpty() && meta.value(QStringLiteral("txn_context_hash")).isString()) {
        enrichedCtx.txnContextHash = meta.value(QStringLiteral("txn_context_hash")).toString().trimmed();
    }

    const QJsonValue progressToken = meta.value(QStringLiteral("progressToken"));
    if (notify && !progressToken.isUndefined() && !progressToken.isNull()) {
        auto lifecycle = httpLifecycle_;
        enrichedCtx.reportProgress = [lifecycle, notify, progressToken](double progress, double total, const QString &message) {
            if (!lifecycle) {
                return;
            }
            QJsonObject progressParams{
                {QStringLiteral("progressToken"), progressToken},
                {QStringLiteral("progress"), progress},
            };
            if (total > 0.0) {
                progressParams.insert(QStringLiteral("total"), total);
            }
            if (!message.isEmpty()) {
                progressParams.insert(QStringLiteral("message"), message);
            }
            std::unique_lock<std::mutex> lock(lifecycle->mutex);
            McpServer *srv = lifecycle->server;
            if (!srv) {
                return;
            }
            if (QThread::currentThread() == srv->thread()) {
                lock.unlock();
                notify(QStringLiteral("notifications/progress"), progressParams);
                return;
            }
            QMetaObject::invokeMethod(
                srv,
                [lifecycle, notify, progressParams]() {
                    {
                        std::lock_guard<std::mutex> qLock(lifecycle->mutex);
                        if (!lifecycle->server) {
                            return;
                        }
                    }
                    notify(QStringLiteral("notifications/progress"), progressParams);
                },
                Qt::QueuedConnection
            );
        };
    }

    const QJsonValue inputRespVal = meta.contains(QString::fromLatin1(kMcpMetaInputResponses))
        ? meta.value(QString::fromLatin1(kMcpMetaInputResponses))
        : params.value(QStringLiteral("inputResponses"));

    if (inputRespVal.isObject()) {
        const QJsonObject obj = inputRespVal.toObject();
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            const auto parsed = McpInputResponse::fromJson(it.value().toObject(), it.key());
            if (parsed.has_value()) {
                QString consumeErr;
                if (!consumePendingElicitation(parsed->elicitationId, enrichedCtx.callerId, *parsed, &consumeErr)) {
                    finish(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, consumeErr));
                    return;
                }
                enrichedCtx.inputResponses.insert(parsed->elicitationId, *parsed);
            }
        }
    } else if (inputRespVal.isArray()) {
        for (const QJsonValue &v : inputRespVal.toArray()) {
            const auto parsed = McpInputResponse::fromJson(v.toObject());
            if (parsed.has_value()) {
                QString consumeErr;
                if (!consumePendingElicitation(parsed->elicitationId, enrichedCtx.callerId, *parsed, &consumeErr)) {
                    finish(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, consumeErr));
                    return;
                }
                enrichedCtx.inputResponses.insert(parsed->elicitationId, *parsed);
            }
        }
    }

    // Enforce ActionGate non-spoofable ExceptionGate tiering (fail closed if actionGate_ is absent!),
    // including automatic TaintLatch escalation for any non-read-only tool.
    const ToolGateEvaluation gateEval = evaluateToolGate(
        tool.spec,
        toolName,
        args,
        enrichedCtx,
        extractApprovedChallengeId(params)
    );
    if (!gateEval.allowed) {
        finish(Core::makeJsonRpcResult(id, buildToolDenialResult(gateEval.denialPayload, version)));
        return;
    }

    const QString idempotencyKey = meta.value(QString::fromLatin1(kMcpMetaIdempotencyKey)).toString().trimmed();
    const QString parentTaskId = meta.value(QStringLiteral("io.modelcontextprotocol/parentTaskId")).toString().trimmed();
    const QString groupId = meta.value(QStringLiteral("io.modelcontextprotocol/groupId")).toString().trimmed();

    // Optional idempotencyKey deduplication for task-backed tool calls
    if (!idempotencyKey.isEmpty() && params.contains(QStringLiteral("task"))) {
        if (const auto existing = findTaskByIdempotencyKeyForCaller(enrichedCtx.callerId, idempotencyKey); existing.has_value()) {
            QJsonObject res{
                {QStringLiteral("task"), existing->toTaskStatusJson()},
            };
            if (version == QLatin1String(kMcpVersion2026)) {
                res.insert(QStringLiteral("resultType"), QStringLiteral("task"));
            }
            finish(Core::makeJsonRpcResult(id, res));
            return;
        }
    }

    // Async tool handler path
    if (tool.asyncHandler) {
        if (params.contains(QStringLiteral("task"))) {
            const qint64 ttl = params.value(QStringLiteral("task")).toObject().value(QStringLiteral("ttl")).toInteger(kDefaultTaskTtlMs);
            const QString taskId = createTaskRow(
                enrichedCtx,
                QStringLiteral("tools/call"),
                toolName,
                params,
                QStringLiteral("working"),
                QStringLiteral("Async task started"),
                QJsonObject{},
                QJsonObject{},
                ttl,
                {},
                idempotencyKey,
                parentTaskId,
                groupId
            );
            if (taskId.isEmpty()) {
                finish(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("task_persistence_failed")));
                return;
            }
            const QString taskCancelKey = QStringLiteral("task:") + taskId;
            const std::stop_token tok = cancellationRegistry_->registerToken(taskCancelKey);
            const auto rec = getTaskForCaller(taskId, enrichedCtx.callerId);
            QJsonObject res{
                {QStringLiteral("task"), rec.has_value() ? rec->toTaskStatusJson() : QJsonObject{{QStringLiteral("taskId"), taskId}, {QStringLiteral("status"), QStringLiteral("working")}}},
            };
            if (version == QLatin1String(kMcpVersion2026)) {
                res.insert(QStringLiteral("resultType"), QStringLiteral("task"));
            }
            finish(Core::makeJsonRpcResult(id, res));

            auto completed = std::make_shared<std::atomic<bool>>(false);
            auto lifecycle = httpLifecycle_;
            auto registry = cancellationRegistry_;
            tool.asyncHandler(
                args,
                enrichedCtx,
                tok,
                [lifecycle, registry, taskId, taskCancelKey, version, completed](const QJsonObject &rawResult) {
                    if (completed->exchange(true)) {
                        return;
                    }
                    finishAsyncTaskWithLifecycle(lifecycle, registry, taskId, taskCancelKey, version, rawResult);
                }
            );
            return;
        }

        const QString reqKey = scopedRequestCancelKey(enrichedCtx, id);
        const QString cancelKey = reqKey.isEmpty()
            ? (QStringLiteral("req:anon:") + QString::fromLatin1(Crypto::randomBytes(8).toHex()))
            : reqKey;
        const std::stop_token tok = cancellationRegistry_->registerToken(cancelKey);
        auto completed = std::make_shared<std::atomic<bool>>(false);
        auto lifecycle = httpLifecycle_;
        auto registry = cancellationRegistry_;
        tool.asyncHandler(
            args,
            enrichedCtx,
            tok,
            [lifecycle, registry, id, cancelKey, version, respond = std::move(respond), completed](const QJsonObject &rawResult) mutable {
                if (completed->exchange(true)) {
                    return;
                }
                if (registry) {
                    registry->unregister(cancelKey);
                }
                if (!respond || !lifecycle) {
                    return;
                }
                const QJsonObject formatted = formatAsyncToolResult(rawResult, version);
                const QJsonObject rpcResp = Core::makeJsonRpcResult(id, formatted);
                std::unique_lock<std::mutex> lock(lifecycle->mutex);
                McpServer *srv = lifecycle->server;
                if (!srv) {
                    return;
                }
                if (QThread::currentThread() == srv->thread()) {
                    lock.unlock();
                    respond(rpcResp);
                    return;
                }
                QMetaObject::invokeMethod(
                    srv,
                    [lifecycle, respond = std::move(respond), rpcResp]() {
                        {
                            std::lock_guard<std::mutex> qLock(lifecycle->mutex);
                            if (!lifecycle->server) {
                                return;
                            }
                        }
                        respond(rpcResp);
                    },
                    Qt::QueuedConnection
                );
            }
        );
        return;
    }

    const McpToolOutcome outcome = tool.handler
        ? tool.handler(toolName, args, enrichedCtx)
        : makeCompleted(QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("no_handler")}}, true);

    if (outcome.kind == McpToolOutcome::Kind::InputRequired) {
        McpElicitationSpec el = outcome.elicitation;
        if (el.mode == QLatin1String("form")) {
            QString reason;
            if (!isSafeFormSchema(el.requestedSchema, &reason)) {
                finish(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, reason));
                return;
            }
        } else if (el.mode == QLatin1String("url")) {
            if (!isSafeElicitationUrl(el.url)) {
                finish(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("Unsafe URL elicitation target")));
                return;
            }
        } else {
            finish(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("Unsupported elicitation mode")));
            return;
        }

        if (el.expiresAtMs <= 0) {
            el.expiresAtMs = QDateTime::currentMSecsSinceEpoch() + 300000;
        }

        QString taskId;
        if (params.contains(QStringLiteral("task"))) {
            taskId = QStringLiteral("tsk_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
            el.taskId = taskId;
        }
        persistPendingElicitation(el, enrichedCtx.callerId);

        const QJsonObject elJson = el.toJson();
        if (!taskId.isEmpty()) {
            const qint64 ttl = params.value(QStringLiteral("task")).toObject().value(QStringLiteral("ttl")).toInteger(kDefaultTaskTtlMs);
            const QString createdTid = createTaskRow(
                enrichedCtx,
                QStringLiteral("tools/call"),
                toolName,
                params,
                QStringLiteral("input_required"),
                el.message,
                QJsonObject{},
                elJson,
                ttl,
                taskId,
                idempotencyKey,
                parentTaskId,
                groupId
            );
            if (createdTid.isEmpty()) {
                finish(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("task_persistence_failed")));
                return;
            }
        }

        const QJsonObject msgObj{
            {QStringLiteral("ok"), false},
            {QStringLiteral("status"), QStringLiteral("input_required")},
            {QStringLiteral("elicitation"), elJson},
        };
        QJsonObject res{
            {QStringLiteral("content"),
             QJsonArray{QJsonObject{
                 {QStringLiteral("type"), QStringLiteral("text")},
                 {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(msgObj).toJson(QJsonDocument::Compact))},
             }}},
            {QStringLiteral("isError"), false},
            {QStringLiteral("_meta"),
             QJsonObject{
                 {QString::fromLatin1(kMcpMetaPendingElicitations), QJsonArray{elJson}},
             }},
        };
        if (version == QLatin1String(kMcpVersion2026)) {
            res.insert(QStringLiteral("resultType"), QStringLiteral("input_required"));
        }
        if (!taskId.isEmpty()) {
            res.insert(QStringLiteral("task"), QJsonObject{{QStringLiteral("taskId"), taskId}, {QStringLiteral("status"), QStringLiteral("input_required")}});
        }
        finish(Core::makeJsonRpcResult(id, res));
        return;
    }

    if (outcome.kind == McpToolOutcome::Kind::AsyncTaskStarted || params.contains(QStringLiteral("task"))) {
        const qint64 ttl = params.value(QStringLiteral("task")).toObject().value(QStringLiteral("ttl")).toInteger(kDefaultTaskTtlMs);
        const bool alreadyDone = (outcome.kind == McpToolOutcome::Kind::Completed);
        const QJsonObject finalRes{
            {QStringLiteral("content"),
             QJsonArray{QJsonObject{
                 {QStringLiteral("type"), QStringLiteral("text")},
                 {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(outcome.payload).toJson(QJsonDocument::Compact))},
             }}},
            {QStringLiteral("isError"), outcome.isError},
        };
        const QString taskId = createTaskRow(
            enrichedCtx,
            QStringLiteral("tools/call"),
            toolName,
            params,
            alreadyDone ? (outcome.isError ? QStringLiteral("failed") : QStringLiteral("completed")) : QStringLiteral("working"),
            outcome.statusMessage.isEmpty() ? QStringLiteral("Task accepted") : outcome.statusMessage,
            alreadyDone ? finalRes : QJsonObject{},
            QJsonObject{},
            ttl,
            {},
            idempotencyKey,
            parentTaskId,
            groupId
        );
        if (taskId.isEmpty()) {
            finish(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("task_persistence_failed")));
            return;
        }
        const auto rec = getTaskForCaller(taskId, enrichedCtx.callerId);
        QJsonObject res{
            {QStringLiteral("task"), rec.has_value() ? rec->toTaskStatusJson() : QJsonObject{{QStringLiteral("taskId"), taskId}, {QStringLiteral("status"), QStringLiteral("working")}}},
        };
        if (version == QLatin1String(kMcpVersion2026)) {
            res.insert(QStringLiteral("resultType"), QStringLiteral("task"));
        }
        finish(Core::makeJsonRpcResult(id, res));
        return;
    }

    QJsonObject res{
        {QStringLiteral("content"),
         QJsonArray{QJsonObject{
             {QStringLiteral("type"), QStringLiteral("text")},
             {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(outcome.payload).toJson(QJsonDocument::Compact))},
         }}},
        {QStringLiteral("isError"), outcome.isError},
    };
    if (version == QLatin1String(kMcpVersion2026)) {
        res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
    }
    finish(Core::makeJsonRpcResult(id, res));
}

QJsonObject McpServer::handleTasksGet(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx) {
    const QString tid = params.value(QStringLiteral("taskId")).toString().trimmed();
    const auto rec = getTaskForCaller(tid, normalizeCallerId(ctx));
    if (!rec.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_not_found"));
    }
    return Core::makeJsonRpcResult(id, rec->toTaskStatusJson());
}

QJsonObject McpServer::handleTasksResult(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx) {
    const QString tid = params.value(QStringLiteral("taskId")).toString().trimmed();
    const auto rec = getTaskForCaller(tid, normalizeCallerId(ctx));
    if (!rec.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_not_found"));
    }
    if (rec->status == QLatin1String("input_required")) {
        return Core::makeJsonRpcResult(id, QJsonObject{
            {QStringLiteral("resultType"), QStringLiteral("input_required")},
            {QStringLiteral("_meta"),
             QJsonObject{
                 {QString::fromLatin1(kMcpMetaPendingElicitations), QJsonArray{rec->elicitation}},
             }},
            {QStringLiteral("isError"), false},
        });
    }
    if (rec->status != QLatin1String("completed") && rec->status != QLatin1String("failed")) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_not_complete"));
    }
    return Core::makeJsonRpcResult(id, rec->result);
}

QJsonObject McpServer::handleTasksUpdate(
    const QJsonValue &id,
    const QJsonObject &params,
    const McpRequestContext &ctx,
    const QString &version
) {
    const QString tid = params.value(QStringLiteral("taskId")).toString().trimmed();
    const QString caller = normalizeCallerId(ctx);
    const auto rec = getTaskForCaller(tid, caller);
    if (!rec.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_not_found"));
    }
    if (rec->status == QLatin1String("completed")
        || rec->status == QLatin1String("failed")
        || rec->status == QLatin1String("cancelled")) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_already_terminal"));
    }

    QVector<McpInputResponse> parsedResponses;
    const QJsonObject meta = params.value(QStringLiteral("_meta")).toObject();
    const QJsonValue inputRespVal = params.contains(QStringLiteral("inputResponses"))
        ? params.value(QStringLiteral("inputResponses"))
        : meta.value(QString::fromLatin1(kMcpMetaInputResponses));

    if (inputRespVal.isObject()) {
        const QJsonObject obj = inputRespVal.toObject();
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            const auto parsed = McpInputResponse::fromJson(it.value().toObject(), it.key());
            if (!parsed.has_value()) {
                return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid_input_response"));
            }
            parsedResponses.append(*parsed);
        }
    } else if (inputRespVal.isArray()) {
        for (const QJsonValue &v : inputRespVal.toArray()) {
            const auto parsed = McpInputResponse::fromJson(v.toObject());
            if (!parsed.has_value()) {
                return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid_input_response"));
            }
            parsedResponses.append(*parsed);
        }
    } else if (params.contains(QStringLiteral("action"))) {
        const QString fallbackEid = rec->elicitation.value(QStringLiteral("elicitationId")).toString().trimmed();
        const auto parsed = McpInputResponse::fromJson(params, fallbackEid);
        if (!parsed.has_value()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid_input_response"));
        }
        parsedResponses.append(*parsed);
    }

    if (parsedResponses.isEmpty()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("input_responses_required"));
    }

    QHash<QString, McpInputResponse> consumedMap;
    for (const McpInputResponse &r : parsedResponses) {
        QString err;
        QString linkedTid;
        if (!consumePendingElicitation(r.elicitationId, caller, r, &err, &linkedTid, tid)) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err);
        }
        if (linkedTid != tid) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("elicitation_task_mismatch"));
        }
        consumedMap.insert(r.elicitationId, r);
    }

    advanceTaskAfterElicitation(tid, caller, consumedMap, ctx, version, extractApprovedChallengeId(params));

    const auto updated = getTaskForCaller(tid, caller);
    return Core::makeJsonRpcResult(
        id,
        updated.has_value()
            ? updated->toTaskStatusJson()
            : QJsonObject{{QStringLiteral("taskId"), tid}, {QStringLiteral("status"), QStringLiteral("working")}}
    );
}

QJsonObject McpServer::handleTasksCancel(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx) {
    const QString tid = params.value(QStringLiteral("taskId")).toString().trimmed();
    const QString caller = normalizeCallerId(ctx);
    const auto rec = getTaskForCaller(tid, caller);
    if (!rec.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_not_found"));
    }
    if (rec->status == QLatin1String("completed") || rec->status == QLatin1String("failed") || rec->status == QLatin1String("cancelled")) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("task_already_terminal"));
    }

    (void)cancellationRegistry_->cancel(QStringLiteral("task:") + tid);

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteTransaction tx(store_->rawDb());
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                UPDATE mcp_tasks
                SET status = 'cancelled', status_message = 'Cancelled by caller',
                    elicitation_json = '{}',
                    updated_at_ms = ?3, hlc_wall_ms = ?4, hlc_logical = ?5, hlc_node_id = ?6
                WHERE task_id = ?1 AND caller_id = ?2;
            )SQL");
            st.bindText(1, tid);
            st.bindText(2, caller);
            st.bindInt64(3, now);
            st.bindInt64(4, hlc.wallMs);
            st.bindInt64(5, hlc.logical);
            st.bindText(6, hlc.nodeId);
            st.execDone();
            tx.commit();
        } catch (const std::exception &ex) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QString::fromUtf8(ex.what()));
        }
    } else {
        std::lock_guard<std::mutex> lock(mutex_);
        if (auto it = memoryTasks_.find(tid); it != memoryTasks_.end() && it->callerId == caller) {
            it->status = QStringLiteral("cancelled");
            it->statusMessage = QStringLiteral("Cancelled by caller");
            it->elicitation = QJsonObject{};
            it->updatedAtMs = now;
        }
    }
    const auto updated = getTaskForCaller(tid, caller);
    return Core::makeJsonRpcResult(id, updated.has_value() ? updated->toTaskStatusJson() : QJsonObject{{QStringLiteral("taskId"), tid}, {QStringLiteral("status"), QStringLiteral("cancelled")}});
}

QJsonObject McpServer::handleTasksList(const QJsonValue &id, const McpRequestContext &ctx) {
    const QString caller = normalizeCallerId(ctx);
    const bool hasStatefulSession = !ctx.sessionId.trimmed().isEmpty();
    const bool isSharedAmbiguousCaller =
        (caller == QLatin1String("local") || caller == QLatin1String("http-bearer"));
    if (isSharedAmbiguousCaller && !hasStatefulSession) {
        return Core::makeJsonRpcError(id, -32001, QStringLiteral("tasks_list_requires_scoped_caller"));
    }

    const QVector<McpTaskRecord> list = listTasksForCaller(caller, 100);
    QJsonArray arr;
    for (const auto &r : list) {
        arr.append(r.toTaskStatusJson());
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("tasks"), arr}});
}

QJsonObject McpServer::handleElicitationRespond(
    const QJsonValue &id,
    const QJsonObject &params,
    const McpRequestContext &ctx,
    const QString &version
) {
    const auto parsed = McpInputResponse::fromJson(params);
    if (!parsed.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("Invalid elicitation response"));
    }
    const QString caller = normalizeCallerId(ctx);
    QString err;
    QString linkedTaskId;
    if (!consumePendingElicitation(parsed->elicitationId, caller, *parsed, &err, &linkedTaskId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err);
    }

    QJsonObject respObj{
        {QStringLiteral("ok"), true},
        {QStringLiteral("elicitationId"), parsed->elicitationId},
        {QStringLiteral("action"), parsed->action},
    };
    if (!linkedTaskId.isEmpty()) {
        QHash<QString, McpInputResponse> oneResp;
        oneResp.insert(parsed->elicitationId, *parsed);
        advanceTaskAfterElicitation(linkedTaskId, caller, oneResp, ctx, version, extractApprovedChallengeId(params));
        if (const auto updatedTask = getTaskForCaller(linkedTaskId, caller); updatedTask.has_value()) {
            respObj.insert(QStringLiteral("task"), updatedTask->toTaskStatusJson());
        }
    }
    return Core::makeJsonRpcResult(id, respObj);
}

// ----------------------------------------------------------------------------
// Loopback HTTP & Stdio Bridge (Hardened Bearer 0600 + Host/Origin Guards)
// ----------------------------------------------------------------------------

bool McpServer::isLoopbackHostHeader(const QByteArray &hostHeader, quint16 expectedPort) {
    const QByteArray h = hostHeader.trimmed().toLower();
    if (h.isEmpty()) {
        return false;
    }
    const QByteArray portStr = QByteArray::number(expectedPort);
    return h == ("127.0.0.1:" + portStr)
        || h == ("localhost:" + portStr)
        || h == ("[::1]:" + portStr)
        || h == "127.0.0.1"
        || h == "localhost";
}

QString McpServer::loopbackOrigin() const {
    return httpServer_.isListening()
        ? QStringLiteral("http://127.0.0.1:%1").arg(httpServer_.serverPort())
        : QString();
}

bool McpServer::startLoopbackHttp(const QString &stateDir, const QString &dataDir) {
    if (httpServer_.isListening()) {
        return true;
    }
    stateDir_ = stateDir.isEmpty() ? Core::FsUtil::xdgStateDir(identity_.appId) : stateDir;
    const QString effDataDir = dataDir.isEmpty() ? Core::FsUtil::xdgDataDir(identity_.appId) : dataDir;
    token_ = loadOrCreateToken(effDataDir);
    if (!httpServer_.listen(QHostAddress::LocalHost, 0)) {
        return false;
    }
    writeRuntimeJson(stateDir_);
    return true;
}

void McpServer::stopLoopbackHttp() {
    if (httpServer_.isListening()) {
        httpServer_.close();
        if (!stateDir_.isEmpty()) {
            removeRuntimeJson(stateDir_);
        }
    }
}

QString McpServer::loadOrCreateToken(const QString &dataDir) const {
    const QString envTok = identity_.envFallback(QStringLiteral("TOKEN"));
    if (!envTok.isEmpty()) {
        return envTok;
    }
    const QString path = dataDir + QStringLiteral("/agent-os-token");
    if (const auto existing = Core::FsUtil::readOwnedFileStrict(path, /*requireOwnerOnlyMode=*/true, 4096); existing.has_value()) {
        const QString trimmed = QString::fromUtf8(*existing).trimmed();
        if (trimmed.size() >= 32) {
            return trimmed;
        }
    }
    const QString created = QString::fromLatin1(Crypto::randomBytes(32).toHex());
    Core::FsUtil::ensurePrivateDir0700(dataDir);
    Core::FsUtil::writeAtomicFile(path, created.toUtf8() + '\n', /*ownerOnly=*/true);
    return created;
}

void McpServer::writeRuntimeJson(const QString &stateDir) const {
    Core::FsUtil::ensurePrivateDir0700(stateDir);
    QJsonObject obj{
        {QStringLiteral("port"), static_cast<int>(httpServer_.serverPort())},
        {QStringLiteral("origin"), loopbackOrigin()},
        {QStringLiteral("pid"), static_cast<qint64>(QCoreApplication::applicationPid())},
    };
    Core::FsUtil::writeAtomicFile(
        stateDir + QStringLiteral("/runtime.json"),
        QJsonDocument(obj).toJson(QJsonDocument::Compact),
        /*ownerOnly=*/true
    );
}

void McpServer::removeRuntimeJson(const QString &stateDir) const {
    QFile::remove(stateDir + QStringLiteral("/runtime.json"));
}

void McpServer::handleHttpConnection(QTcpSocket *socket) {
    if (httpServer_.findChildren<QTcpSocket *>().size() > kMaxConcurrentMcpSockets) {
        connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
        sendHttpJson(
            socket,
            503,
            "Service Unavailable",
            R"({"error":"service_unavailable","retry_after":1})",
            {},
            {},
            "Retry-After: 1\r\n"
        );
        return;
    }
    auto buf = std::make_shared<QByteArray>();
    auto *idleTimer = new QTimer(socket);
    idleTimer->setSingleShot(true);
    idleTimer->setInterval(kSocketIdleTimeoutMs);
    connect(idleTimer, &QTimer::timeout, socket, [socket] { socket->disconnectFromHost(); });
    idleTimer->start();

    connect(socket, &QTcpSocket::readyRead, this, [this, socket, buf, idleTimer] {
        idleTimer->start();
        const qsizetype maxAllowed = kMaxHttpHeaderBytes + kMaxHttpBodyBytes + 16;
        const qsizetype remaining = maxAllowed - buf->size();
        if (remaining > 0) {
            buf->append(socket->read(remaining));
        }
        const qsizetype headerEnd = buf->indexOf("\r\n\r\n");
        if (headerEnd < 0) {
            if (buf->size() > kMaxHttpHeaderBytes) {
                disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
                idleTimer->stop();
                sendHttpJson(socket, 431, "Request Header Fields Too Large", R"({"error":"headers_too_large"})");
                socket->disconnectFromHost();
            }
            return;
        }
        const QByteArray head = buf->left(headerEnd);
        int contentLength = 0;
        bool seenContentLength = false;
        for (const QByteArray &rawLine : head.split('\n')) {
            const QByteArray line = rawLine.trimmed();
            const QByteArray low = line.toLower();
            if (low.startsWith("transfer-encoding:")) {
                disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
                idleTimer->stop();
                sendHttpJson(socket, 400, "Bad Request", R"({"error":"transfer_encoding_unsupported"})");
                return;
            }
            if (low.startsWith("content-length:")) {
                if (seenContentLength) {
                    disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
                    idleTimer->stop();
                    sendHttpJson(socket, 400, "Bad Request", R"({"error":"duplicate_content_length"})");
                    return;
                }
                seenContentLength = true;
                bool okLen = false;
                const qint64 parsed = line.mid(15).trimmed().toLongLong(&okLen);
                if (!okLen || parsed < 0 || parsed > kMaxHttpBodyBytes) {
                    disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
                    idleTimer->stop();
                    sendHttpJson(socket, 413, "Payload Too Large", R"({"error":"payload_too_large"})");
                    return;
                }
                contentLength = static_cast<int>(parsed);
            }
        }
        if (buf->size() < headerEnd + 4 + contentLength) {
            return;
        }
        disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
        idleTimer->stop();
        const QByteArray rawReq = buf->left(headerEnd + 4 + contentLength);
        buf->clear();
        processHttpRequest(socket, rawReq);
    });
    connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
}

void McpServer::processHttpRequest(QTcpSocket *socket, const QByteArray &rawRequest) {
    const qsizetype headerEnd = rawRequest.indexOf("\r\n\r\n");
    const QList<QByteArray> headerLines = rawRequest.left(headerEnd).split('\n');
    const QByteArray body = rawRequest.mid(headerEnd + 4);

    const QList<QByteArray> reqLine = headerLines.isEmpty() ? QList<QByteArray>{} : headerLines.first().trimmed().split(' ');
    const QByteArray method = reqLine.size() > 0 ? reqLine[0] : QByteArray();
    const QByteArray path = reqLine.size() > 1 ? reqLine[1] : QByteArray();

    QByteArray authHeader;
    QByteArray hostHeader;
    QByteArray sessionHeader;
    QByteArray protoHeader;
    bool seenHost = false;
    bool seenOrigin = false;

    for (int i = 1; i < headerLines.size(); ++i) {
        const QByteArray line = headerLines[i].trimmed();
        const QByteArray low = line.toLower();
        if (low.startsWith("authorization:")) {
            authHeader = line.mid(14).trimmed();
        } else if (low.startsWith("host:")) {
            if (seenHost) {
                sendHttpJson(socket, 400, "Bad Request", R"({"error":"duplicate_host"})");
                return;
            }
            seenHost = true;
            hostHeader = line.mid(5).trimmed();
        } else if (low.startsWith("origin:")) {
            seenOrigin = true;
        } else if (low.startsWith("mcp-session-id:")) {
            sessionHeader = line.mid(15).trimmed();
        } else if (low.startsWith("mcp-protocol-version:")) {
            protoHeader = line.mid(21).trimmed();
        }
    }

    if (!isLoopbackHostHeader(hostHeader, httpServer_.serverPort())) {
        sendHttpJson(socket, 403, "Forbidden", R"({"error":"invalid_host"})");
        return;
    }
    if (seenOrigin) {
        sendHttpJson(socket, 403, "Forbidden", R"({"error":"browser_origin_forbidden"})");
        return;
    }

    if (method == "GET" && path == "/health") {
        const QJsonObject ok{{QStringLiteral("ok"), true}, {QStringLiteral("service"), identity_.appId}};
        sendHttpJson(socket, 200, "OK", QJsonDocument(ok).toJson(QJsonDocument::Compact));
        return;
    }

    const QByteArray expectedAuth = QByteArray("Bearer ") + token_.toUtf8();
    if (!Core::FsUtil::constantTimeEquals(authHeader, expectedAuth)) {
        sendHttpJson(socket, 401, "Unauthorized", R"({"error":"unauthorized"})");
        return;
    }

    if (method == "DELETE" && (path == "/mcp" || path == "/api/mcp")) {
        const QString sid = QString::fromUtf8(sessionHeader).trimmed();
        if (sid.isEmpty()) {
            sendHttpJson(socket, 400, "Bad Request", R"({"error":"missing_mcp_session_id"})");
            return;
        }
        bool removed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            removed = sessions_.remove(sid) > 0;
        }
        if (!removed) {
            sendHttpJson(socket, 404, "Not Found", R"({"error":"unknown_mcp_session"})");
            return;
        }
        sendHttpJson(socket, 200, "OK", R"({"ok":true,"session_terminated":true})");
        return;
    }

    if (method != "POST" || (path != "/mcp" && path != "/api/mcp")) {
        sendHttpJson(socket, 404, "Not Found", R"({"error":"not_found"})");
        return;
    }

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(body, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        sendHttpJson(socket, 400, "Bad Request", R"({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse_error"}})");
        return;
    }

    const QJsonObject req = doc.object();
    McpRequestContext ctx;
    ctx.protocolVersion = QString::fromUtf8(protoHeader);
    ctx.sessionId = QString::fromUtf8(sessionHeader).trimmed();
    ctx.callerId = ctx.sessionId.isEmpty() ? QStringLiteral("http-bearer") : (QStringLiteral("session:") + ctx.sessionId);
    if (ctx.sessionId.isEmpty()) {
        ctx.connectionId = QStringLiteral("http:%1").arg(nextHttpConnId_.fetch_add(1, std::memory_order_relaxed));
    }

    const bool hasId = req.contains(QStringLiteral("id"));
    const QString reqMethod = req.value(QStringLiteral("method")).toString().trimmed();
    McpRequestContext validatedHttpCtx = ctx;
    const bool sessionValidForCancel =
        (reqMethod != QLatin1String("initialize") && reqMethod != QLatin1String("server/discover"))
        && validateSessionContext(validatedHttpCtx);
    const QString reqCancelKey = sessionValidForCancel
        ? scopedRequestCancelKey(validatedHttpCtx, req.value(QStringLiteral("id")))
        : QString();

    QPointer<QTcpSocket> sockPtr(socket);
    std::shared_ptr<HttpLifecycle> lifecycle = httpLifecycle_;
    std::shared_ptr<Core::CancellationRegistry> registry = cancellationRegistry_;
    if (!reqCancelKey.isEmpty()) {
        connect(socket, &QTcpSocket::disconnected, this, [registry, reqCancelKey] {
            if (registry) {
                (void)registry->cancel(reqCancelKey);
            }
        });
    }

    handleJsonRpcAsync(
        req,
        ctx,
        [lifecycle, sockPtr, hasId, sessionHeader, protoHeader](const QJsonObject &resp) {
            if (!lifecycle) {
                return;
            }
            auto deliverOnServerThread = [sockPtr, hasId, sessionHeader, protoHeader](McpServer *srv, const QJsonObject &rpcResp) {
                if (!srv || !sockPtr) {
                    return;
                }
                if (!hasId || rpcResp.isEmpty()) {
                    srv->sendHttpJson(sockPtr.data(), 202, "Accepted", "");
                    return;
                }
                const QJsonObject resObj = rpcResp.value(QStringLiteral("result")).toObject();
                const QByteArray outSess = resObj.value(QStringLiteral("sessionId")).toString().toUtf8();
                const QByteArray outProto = resObj.value(QStringLiteral("protocolVersion")).toString().toUtf8();
                srv->sendHttpJson(
                    sockPtr.data(),
                    200,
                    "OK",
                    QJsonDocument(rpcResp).toJson(QJsonDocument::Compact),
                    outSess.isEmpty() ? sessionHeader : outSess,
                    outProto.isEmpty() ? protoHeader : outProto
                );
            };

            std::lock_guard<std::mutex> lock(lifecycle->mutex);
            McpServer *srv = lifecycle->server;
            if (!srv) {
                return;
            }
            if (QThread::currentThread() == srv->thread()) {
                deliverOnServerThread(srv, resp);
                return;
            }
            QMetaObject::invokeMethod(
                srv,
                [lifecycle, deliverOnServerThread, resp]() {
                    std::lock_guard<std::mutex> qLock(lifecycle->mutex);
                    deliverOnServerThread(lifecycle->server, resp);
                },
                Qt::QueuedConnection
            );
        }
    );
}

void McpServer::sendHttpJson(
    QTcpSocket *socket,
    int statusCode,
    const QByteArray &statusText,
    const QByteArray &body,
    const QByteArray &sessionHeader,
    const QByteArray &protocolVersionHeader,
    const QByteArray &extraHeaders
) {
    if (!socket) {
        return;
    }
    if (QThread::currentThread() != thread() || QThread::currentThread() != socket->thread()) {
        Q_ASSERT_X(false, "McpServer::sendHttpJson", "sendHttpJson must execute on McpServer/socket thread");
        return;
    }
    QByteArray resp;
    resp += "HTTP/1.1 " + QByteArray::number(statusCode) + " " + statusText + "\r\n";
    resp += "Content-Type: application/json; charset=utf-8\r\n";
    resp += "Cache-Control: no-store\r\n";
    if (!sessionHeader.isEmpty()) {
        resp += "Mcp-Session-Id: " + sessionHeader + "\r\n";
    }
    if (!protocolVersionHeader.isEmpty()) {
        resp += "Mcp-Protocol-Version: " + protocolVersionHeader + "\r\n";
    }
    if (!extraHeaders.isEmpty()) {
        resp += extraHeaders;
        if (!extraHeaders.endsWith("\r\n")) {
            resp += "\r\n";
        }
    }
    resp += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
    resp += "Connection: close\r\n\r\n";
    resp += body;
    socket->write(resp);
    socket->flush();
    socket->disconnectFromHost();
}

int McpServer::runStdioBridge(const Core::AppIdentity &identity) {
    auto resolveOrigin = [&identity]() -> QString {
        const QString envUrl = identity.envFallback(QStringLiteral("LIVE_URL"));
        if (!envUrl.isEmpty() && isLoopbackHttpUrl(QUrl(envUrl))) {
            return envUrl;
        }
        const QString path = Core::FsUtil::xdgStateDir(identity.appId) + QStringLiteral("/runtime.json");
        if (const auto raw = Core::FsUtil::readOwnedFileStrict(path, /*requireOwnerOnlyMode=*/true, 64 * 1024); raw.has_value()) {
            const QJsonObject obj = QJsonDocument::fromJson(*raw).object();
            const int port = obj.value(QStringLiteral("port")).toInt();
            if (port > 0 && port < 65536) {
                return QStringLiteral("http://127.0.0.1:%1").arg(port);
            }
        }
        return QString();
    };

    auto resolveToken = [&identity]() -> QString {
        const QString envTok = identity.envFallback(QStringLiteral("TOKEN"));
        if (!envTok.isEmpty()) {
            return envTok;
        }
        const QString path = Core::FsUtil::xdgDataDir(identity.appId) + QStringLiteral("/agent-os-token");
        if (const auto raw = Core::FsUtil::readOwnedFileStrict(path, /*requireOwnerOnlyMode=*/true, 4096); raw.has_value()) {
            return QString::fromUtf8(*raw).trimmed();
        }
        return QString();
    };

    QNetworkAccessManager nam;
    std::string line;
    QByteArray currentSessionId;
    QByteArray currentProtocolVersion;
    while (std::getline(std::cin, line)) {
        const QByteArray trimmed = QByteArray::fromStdString(line).trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        const QJsonDocument reqDoc = QJsonDocument::fromJson(trimmed);
        if (!reqDoc.isObject()) {
            continue;
        }
        const QJsonObject reqObj = reqDoc.object();
        const bool isNotification = !reqObj.contains(QStringLiteral("id"));
        const QString liveOrigin = resolveOrigin();
        const QString token = resolveToken();
        if (liveOrigin.isEmpty()) {
            if (!isNotification) {
                const QJsonObject errObj = Core::makeJsonRpcError(
                    reqObj.value(QStringLiteral("id")),
                    -32000,
                    identity.appId + QStringLiteral("_not_running")
                );
                std::cout << QJsonDocument(errObj).toJson(QJsonDocument::Compact).toStdString() << '\n' << std::flush;
            }
            continue;
        }

        QNetworkRequest req{QUrl(liveOrigin + QStringLiteral("/mcp"))};
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        if (!token.isEmpty()) {
            req.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
        }
        if (!currentSessionId.isEmpty()) {
            req.setRawHeader("Mcp-Session-Id", currentSessionId);
        }
        if (!currentProtocolVersion.isEmpty()) {
            req.setRawHeader("Mcp-Protocol-Version", currentProtocolVersion);
        }
        req.setTransferTimeout(20000);

        QEventLoop loop;
        QNetworkReply *reply = nam.post(req, trimmed);
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        loop.exec();

        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray sessHdr = reply->rawHeader("Mcp-Session-Id").trimmed();
        const QByteArray protoHdr = reply->rawHeader("Mcp-Protocol-Version").trimmed();
        const QByteArray respBody = reply->readAll().trimmed();
        const QString netErr = reply->error() == QNetworkReply::NoError ? QString() : reply->errorString();
        reply->deleteLater();

        if (!protoHdr.isEmpty()) {
            currentProtocolVersion = protoHdr;
            if (currentProtocolVersion == kMcpVersion2026 && sessHdr.isEmpty()) {
                currentSessionId.clear();
            }
        }
        if (!sessHdr.isEmpty()) {
            currentSessionId = sessHdr;
        }
        if (currentProtocolVersion.isEmpty() && !respBody.isEmpty()) {
            const QJsonObject parsedResp = QJsonDocument::fromJson(respBody).object();
            const QString negotiated = parsedResp.value(QStringLiteral("result"))
                                           .toObject()
                                           .value(QStringLiteral("protocolVersion"))
                                           .toString()
                                           .trimmed();
            if (!negotiated.isEmpty()) {
                currentProtocolVersion = negotiated.toUtf8();
            }
        }

        if (isNotification || status == 202) {
            continue;
        }
        if (!netErr.isEmpty() && respBody.isEmpty()) {
            const QJsonObject errObj = Core::makeJsonRpcError(
                reqObj.value(QStringLiteral("id")),
                -32000,
                identity.appId + QStringLiteral("_unreachable: ") + netErr
            );
            std::cout << QJsonDocument(errObj).toJson(QJsonDocument::Compact).toStdString() << '\n' << std::flush;
        } else if (!respBody.isEmpty()) {
            std::cout << respBody.toStdString() << '\n' << std::flush;
        }
    }
    return 0;
}

} // namespace OmarchyKit::AgentMesh
