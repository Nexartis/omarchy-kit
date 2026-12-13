// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mcp_server.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QCoreApplication>
#include <QDateTime>
#include <QEventLoop>
#include <QFile>
#include <QHostAddress>
#include <QJsonDocument>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QTcpSocket>
#include <QTimeZone>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <iostream>
#include <memory>
#include <string>

namespace OmarchyKit::AgentMesh {

namespace {

constexpr int kMaxHttpBodyBytes = 2 * 1024 * 1024;
constexpr int kMaxHttpHeaderBytes = 64 * 1024;
constexpr int kMaxConcurrentMcpSockets = 32;
constexpr int kSocketIdleTimeoutMs = 5000;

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

} // namespace

QJsonObject McpToolSpec::toJson() const {
    QJsonObject annotations{
        {QStringLiteral("readOnlyHint"), readOnlyHint},
        {QStringLiteral("destructiveHint"), destructiveHint},
        {QStringLiteral("openWorldHint"), openWorldHint},
    };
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
      actionGate_(actionGate) {
    connect(&httpServer_, &QTcpServer::newConnection, this, [this] {
        while (QTcpSocket *sock = httpServer_.nextPendingConnection()) {
            handleHttpConnection(sock);
        }
    });
}

McpServer::~McpServer() {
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

void McpServer::registerTool(const McpToolSpec &spec, ToolHandler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    const QString name = spec.name.trimmed();
    if (name.isEmpty()) {
        return;
    }
    if (auto it = toolIndexByName_.constFind(name); it != toolIndexByName_.constEnd()) {
        tools_[*it] = RegisteredTool{spec, std::move(handler)};
    } else {
        toolIndexByName_.insert(name, static_cast<int>(tools_.size()));
        tools_.append(RegisteredTool{spec, std::move(handler)});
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
    if (metaVer == QLatin1String(kMcpVersion2026)) {
        return QString::fromLatin1(kMcpVersion2026);
    }
    if (!ctx.sessionId.trimmed().isEmpty()) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (const auto it = sessions_.constFind(ctx.sessionId.trimmed()); it != sessions_.constEnd()) {
            return it->protocolVersion;
        }
        return QString::fromLatin1(kMcpVersion2025);
    }
    // Stateless core 2026-07-28 by default when no legacy session is bound.
    return QString::fromLatin1(kMcpVersion2026);
}

QJsonObject McpServer::handleJsonRpc(const QJsonObject &request, const McpRequestContext &ctx) {
    const QJsonValue id = request.value(QStringLiteral("id"));
    const QString method = request.value(QStringLiteral("method")).toString().trimmed();
    const QJsonObject params = request.value(QStringLiteral("params")).toObject();

    if (method == QLatin1String("notifications/initialized")) {
        if (!ctx.sessionId.trimmed().isEmpty()) {
            std::lock_guard<std::mutex> lock(mutex_);
            if (auto it = sessions_.find(ctx.sessionId.trimmed()); it != sessions_.end()) {
                it->initializedNotificationSeen = true;
            }
        }
        return {};
    }

    if (method == QLatin1String("initialize")) {
        return handleInitialize(id, params, ctx);
    }
    if (method == QLatin1String("server/discover")) {
        return handleDiscover(id, params, request, ctx);
    }

    McpRequestContext validatedCtx = ctx;
    const QString trimmedSid = ctx.sessionId.trimmed();
    if (!trimmedSid.isEmpty()) {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = sessions_.constFind(trimmedSid);
        if (it == sessions_.constEnd()) {
            return Core::makeJsonRpcError(id, -32001, QStringLiteral("unknown_mcp_session"));
        }
        if (validatedCtx.callerId.trimmed().isEmpty()) {
            validatedCtx.callerId = it->callerId;
        }
    }

    const QString version = detectProtocolVersion(request, validatedCtx);
    if (version == QLatin1String(kMcpVersion2025) && trimmedSid.isEmpty()) {
        return Core::makeJsonRpcError(id, -32001, QStringLiteral("mcp_session_required"));
    }

    if (method == QLatin1String("tools/list")) {
        return handleToolsList(id, version);
    }
    if (method == QLatin1String("tools/call")) {
        return handleToolsCall(id, params, validatedCtx, version);
    }
    if (method == QLatin1String("resources/list")) {
        return handleResourcesList(id, version);
    }
    if (method == QLatin1String("resources/read")) {
        return handleResourcesRead(id, params, validatedCtx);
    }
    if (method == QLatin1String("tasks/get")) {
        return handleTasksGet(id, params, validatedCtx);
    }
    if (method == QLatin1String("tasks/result")) {
        return handleTasksResult(id, params, validatedCtx);
    }
    if (method == QLatin1String("tasks/cancel")) {
        return handleTasksCancel(id, params, validatedCtx);
    }
    if (method == QLatin1String("tasks/list")) {
        return handleTasksList(id, validatedCtx);
    }
    if (method == QLatin1String("elicitation/respond")) {
        return handleElicitationRespond(id, params, validatedCtx);
    }

    return Core::makeJsonRpcError(id, Core::kJsonRpcMethodNotFound, QStringLiteral("Method not found: ") + method);
}

QJsonObject McpServer::handleInitialize(const QJsonValue &id, const QJsonObject &params, const McpRequestContext &ctx) {
    const QString requested = params.value(QStringLiteral("protocolVersion")).toString().trimmed();
    // Dual-negotiation:
    // - Current hosts (`agy`, `claude`, `codex`) calling `initialize` get stateful 2025-11-25
    //   unless explicitly requesting 2026-07-28 via Mcp-Protocol-Version / _meta.
    QString negotiated = QString::fromLatin1(kMcpVersion2025);
    if (requested == QLatin1String(kMcpVersion2026)
        && (ctx.protocolVersion == QLatin1String(kMcpVersion2026)
            || params.value(QStringLiteral("_meta")).toObject().value(QString::fromLatin1(kMcpMetaProtocolVersion)).toString()
                   == QLatin1String(kMcpVersion2026))) {
        negotiated = QString::fromLatin1(kMcpVersion2026);
    }

    QString sid;
    if (negotiated == QLatin1String(kMcpVersion2025)) {
        sid = QStringLiteral("mcp25_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
        Session2025 s;
        s.sessionId = sid;
        s.callerId = normalizeCallerId(ctx);
        s.protocolVersion = negotiated;
        s.createdAtMs = QDateTime::currentMSecsSinceEpoch();
        std::lock_guard<std::mutex> lock(mutex_);
        sessions_.insert(sid, s);
    }

    QJsonObject capabilities{
        {QStringLiteral("tools"), QJsonObject{{QStringLiteral("listChanged"), false}}},
        {QStringLiteral("resources"), QJsonObject{{QStringLiteral("listChanged"), false}}},
        {QStringLiteral("elicitation"), QJsonObject{{QStringLiteral("form"), QJsonObject{}}, {QStringLiteral("url"), QJsonObject{}}}},
        {QStringLiteral("tasks"),
         QJsonObject{
             {QStringLiteral("list"), QJsonObject{}},
             {QStringLiteral("cancel"), QJsonObject{}},
             {QStringLiteral("requests"), QJsonObject{{QStringLiteral("tools"), QJsonObject{{QStringLiteral("call"), QJsonObject{}}}}}},
         }},
    };

    QJsonObject res{
        {QStringLiteral("protocolVersion"), negotiated},
        {QStringLiteral("capabilities"), capabilities},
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
    (void)req;
    const QJsonObject meta = params.value(QStringLiteral("_meta")).toObject();
    const bool hasModernClaim = (ctx.protocolVersion == QLatin1String(kMcpVersion2026))
        || (meta.value(QString::fromLatin1(kMcpMetaProtocolVersion)).toString() == QLatin1String(kMcpVersion2026));
    if (!hasModernClaim) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcMethodNotFound, QStringLiteral("server/discover requires 2026-07-28 claim"));
    }

    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("resultType"), QStringLiteral("complete")},
        {QStringLiteral("supportedVersions"), QJsonArray{QString::fromLatin1(kMcpVersion2026), QString::fromLatin1(kMcpVersion2025)}},
        {QStringLiteral("capabilities"),
         QJsonObject{
             {QStringLiteral("tools"), QJsonObject{{QStringLiteral("listChanged"), false}}},
             {QStringLiteral("resources"), QJsonObject{{QStringLiteral("listChanged"), false}}},
             {QStringLiteral("elicitation"), QJsonObject{{QStringLiteral("form"), QJsonObject{}}, {QStringLiteral("url"), QJsonObject{}}}},
             {QStringLiteral("tasks"),
              QJsonObject{
                  {QStringLiteral("list"), QJsonObject{}},
                  {QStringLiteral("cancel"), QJsonObject{}},
                  {QStringLiteral("requests"), QJsonObject{{QStringLiteral("tools"), QJsonObject{{QStringLiteral("call"), QJsonObject{}}}}}},
              }},
         }},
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
    qint64 ttlMs
) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    const qint64 boundedTtl = std::clamp(ttlMs > 0 ? ttlMs : qint64(300000), qint64(1000), qint64(3600000));
    const QString tid = QStringLiteral("tsk_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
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

    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteTransaction tx(store_->rawDb());
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                INSERT INTO mcp_tasks(
                    task_id, caller_id, caller_pid, method, tool_name, status, status_message,
                    request_json, result_json, elicitation_json, ttl_ms, poll_interval_ms,
                    hlc_wall_ms, hlc_logical, hlc_node_id, created_at_ms, updated_at_ms, expires_at_ms
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18);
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
            st.bindInt64(13, hlc.wallMs);
            st.bindInt64(14, hlc.logical);
            st.bindText(15, hlc.nodeId);
            st.bindInt64(16, rec.createdAtMs);
            st.bindInt64(17, rec.updatedAtMs);
            st.bindInt64(18, rec.expiresAtMs);
            st.execDone();
            tx.commit();
            return tid;
        } catch (...) {
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    memoryTasks_.insert(tid, rec);
    return tid;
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
                SET status = ?2, result_json = ?3, updated_at_ms = ?4,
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

bool McpServer::consumePendingElicitation(
    const QString &elicitationId,
    const QString &callerId,
    const McpInputResponse &resp,
    QString *errorOut
) {
    (void)resp;
    std::lock_guard<std::mutex> lock(mutex_);
    const QString eid = elicitationId.trimmed();
    if (consumedElicitations_.contains(eid)) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_already_consumed");
        return false;
    }
    if (!pendingElicitations_.contains(eid)) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
        return false;
    }
    if (elicitationOwners_.value(eid) != callerId) {
        if (errorOut) *errorOut = QStringLiteral("elicitation_not_found");
        return false;
    }
    const McpElicitationSpec spec = pendingElicitations_.value(eid);
    if (spec.expiresAtMs > 0 && QDateTime::currentMSecsSinceEpoch() >= spec.expiresAtMs) {
        pendingElicitations_.remove(eid);
        elicitationOwners_.remove(eid);
        consumedElicitations_.insert(eid);
        if (errorOut) *errorOut = QStringLiteral("elicitation_expired");
        return false;
    }
    pendingElicitations_.remove(eid);
    elicitationOwners_.remove(eid);
    consumedElicitations_.insert(eid);
    return true;
}

QJsonObject McpServer::handleToolsCall(
    const QJsonValue &id,
    const QJsonObject &params,
    const McpRequestContext &ctx,
    const QString &version
) {
    const QString toolName = params.value(QStringLiteral("name")).toString().trimmed();
    const QJsonObject args = params.value(QStringLiteral("arguments")).toObject();

    RegisteredTool tool;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = toolIndexByName_.constFind(toolName);
        if (it == toolIndexByName_.constEnd()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("Unknown tool: ") + toolName);
        }
        tool = tools_.at(*it);
    }

    // Build enriched request context with MRTR inputResponses from params or _meta
    McpRequestContext enrichedCtx = ctx;
    enrichedCtx.callerId = normalizeCallerId(ctx);
    const QJsonObject meta = params.value(QStringLiteral("_meta")).toObject();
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
                    return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, consumeErr);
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
                    return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, consumeErr);
                }
                enrichedCtx.inputResponses.insert(parsed->elicitationId, *parsed);
            }
        }
    }

    // Enforce ActionGate non-spoofable ExceptionGate tiering (fail closed if actionGate_ is absent!)
    if (tool.spec.gateTier == GateTier::ExceptionGate) {
        if (!actionGate_) {
            const QJsonObject payload{
                {QStringLiteral("ok"), false},
                {QStringLiteral("error"), QStringLiteral("exception_gate_unavailable")},
                {QStringLiteral("a2a_task_state"), QStringLiteral("TASK_STATE_AUTH_REQUIRED")},
            };
            QJsonObject res{
                {QStringLiteral("content"),
                 QJsonArray{QJsonObject{
                     {QStringLiteral("type"), QStringLiteral("text")},
                     {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact))},
                 }}},
                {QStringLiteral("isError"), true},
            };
            if (version == QLatin1String(kMcpVersion2026)) {
                res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
            }
            return Core::makeJsonRpcResult(id, res);
        }
        const GateVerdict spoofCheck = actionGate_->checkMcpToolCallSpoofGuard(
            GateTier::ExceptionGate,
            toolName,
            args,
            enrichedCtx.provenance
        );
        if (!spoofCheck.allowed) {
            const GateChallenge ch = actionGate_->createChallenge(GateChallengeRequest{
                GateTier::ExceptionGate,
                toolName,
                tool.spec.destructiveHint ? QStringLiteral("destructive") : QStringLiteral("egress"),
                QStringLiteral("personal"),
                QStringLiteral("mcp.tool:") + toolName,
                QStringLiteral("Trusted UI approval required for tool ") + toolName,
                args,
            });
            const QJsonObject payload{
                {QStringLiteral("ok"), false},
                {QStringLiteral("error"), QStringLiteral("exception_gate_required")},
                {QStringLiteral("challenge_id"), ch.challengeId},
                {QStringLiteral("a2a_task_state"), QStringLiteral("TASK_STATE_AUTH_REQUIRED")},
            };
            QJsonObject res{
                {QStringLiteral("content"),
                 QJsonArray{QJsonObject{
                     {QStringLiteral("type"), QStringLiteral("text")},
                     {QStringLiteral("text"), QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact))},
                 }}},
                {QStringLiteral("isError"), true},
            };
            if (version == QLatin1String(kMcpVersion2026)) {
                res.insert(QStringLiteral("resultType"), QStringLiteral("complete"));
            }
            return Core::makeJsonRpcResult(id, res);
        }
    }

    const McpToolOutcome outcome = tool.handler
        ? tool.handler(toolName, args, enrichedCtx)
        : makeCompleted(QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("no_handler")}}, true);

    if (outcome.kind == McpToolOutcome::Kind::InputRequired) {
        McpElicitationSpec el = outcome.elicitation;
        if (el.mode == QLatin1String("form")) {
            QString reason;
            if (!isSafeFormSchema(el.requestedSchema, &reason)) {
                return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, reason);
            }
        } else if (el.mode == QLatin1String("url")) {
            if (!isSafeElicitationUrl(el.url)) {
                return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("Unsafe URL elicitation target"));
            }
        } else {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("Unsupported elicitation mode"));
        }

        if (el.expiresAtMs <= 0) {
            el.expiresAtMs = QDateTime::currentMSecsSinceEpoch() + 300000;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pendingElicitations_.insert(el.elicitationId, el);
            elicitationOwners_.insert(el.elicitationId, enrichedCtx.callerId);
        }

        const QJsonObject elJson = el.toJson();
        QString taskId;
        if (params.contains(QStringLiteral("task"))) {
            const qint64 ttl = params.value(QStringLiteral("task")).toObject().value(QStringLiteral("ttl")).toInteger(300000);
            taskId = createTaskRow(
                enrichedCtx,
                QStringLiteral("tools/call"),
                toolName,
                params,
                QStringLiteral("input_required"),
                el.message,
                QJsonObject{},
                elJson,
                ttl
            );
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
        return Core::makeJsonRpcResult(id, res);
    }

    if (outcome.kind == McpToolOutcome::Kind::AsyncTaskStarted || params.contains(QStringLiteral("task"))) {
        const qint64 ttl = params.value(QStringLiteral("task")).toObject().value(QStringLiteral("ttl")).toInteger(300000);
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
            ttl
        );
        const auto rec = getTaskForCaller(taskId, enrichedCtx.callerId);
        QJsonObject res{
            {QStringLiteral("task"), rec.has_value() ? rec->toTaskStatusJson() : QJsonObject{{QStringLiteral("taskId"), taskId}, {QStringLiteral("status"), QStringLiteral("working")}}},
        };
        if (version == QLatin1String(kMcpVersion2026)) {
            res.insert(QStringLiteral("resultType"), QStringLiteral("task"));
        }
        return Core::makeJsonRpcResult(id, res);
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
    return Core::makeJsonRpcResult(id, res);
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

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> dbLock(store_->mutex());
        try {
            SqliteTransaction tx(store_->rawDb());
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                UPDATE mcp_tasks
                SET status = 'cancelled', status_message = 'Cancelled by caller',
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
            it->updatedAtMs = now;
        }
    }
    const auto updated = getTaskForCaller(tid, caller);
    return Core::makeJsonRpcResult(id, updated.has_value() ? updated->toTaskStatusJson() : QJsonObject{{QStringLiteral("taskId"), tid}, {QStringLiteral("status"), QStringLiteral("cancelled")}});
}

QJsonObject McpServer::handleTasksList(const QJsonValue &id, const McpRequestContext &ctx) {
    const QVector<McpTaskRecord> list = listTasksForCaller(normalizeCallerId(ctx), 100);
    QJsonArray arr;
    for (const auto &r : list) {
        arr.append(r.toTaskStatusJson());
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("tasks"), arr}});
}

QJsonObject McpServer::handleElicitationRespond(
    const QJsonValue &id,
    const QJsonObject &params,
    const McpRequestContext &ctx
) {
    const auto parsed = McpInputResponse::fromJson(params);
    if (!parsed.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("Invalid elicitation response"));
    }
    QString err;
    if (!consumePendingElicitation(parsed->elicitationId, normalizeCallerId(ctx), *parsed, &err)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("elicitationId"), parsed->elicitationId},
        {QStringLiteral("action"), parsed->action},
    });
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
        socket->disconnectFromHost();
        socket->deleteLater();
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
                sendHttpJson(socket, 400, "Bad Request", R"({"error":"transfer_encoding_unsupported"})");
                return;
            }
            if (low.startsWith("content-length:")) {
                if (seenContentLength) {
                    disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
                    sendHttpJson(socket, 400, "Bad Request", R"({"error":"duplicate_content_length"})");
                    return;
                }
                seenContentLength = true;
                bool okLen = false;
                const qint64 parsed = line.mid(15).trimmed().toLongLong(&okLen);
                if (!okLen || parsed < 0 || parsed > kMaxHttpBodyBytes) {
                    disconnect(socket, &QTcpSocket::readyRead, this, nullptr);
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
    ctx.sessionId = QString::fromUtf8(sessionHeader);
    ctx.callerId = ctx.sessionId.isEmpty() ? QStringLiteral("http-bearer") : (QStringLiteral("session:") + ctx.sessionId);

    const QJsonObject resp = handleJsonRpc(req, ctx);
    if (!req.contains(QStringLiteral("id")) || resp.isEmpty()) {
        sendHttpJson(socket, 202, "Accepted", "");
        return;
    }

    const QJsonObject resObj = resp.value(QStringLiteral("result")).toObject();
    const QByteArray outSess = resObj.value(QStringLiteral("sessionId")).toString().toUtf8();
    const QByteArray outProto = resObj.value(QStringLiteral("protocolVersion")).toString().toUtf8();
    sendHttpJson(
        socket,
        200,
        "OK",
        QJsonDocument(resp).toJson(QJsonDocument::Compact),
        outSess.isEmpty() ? sessionHeader : outSess,
        outProto.isEmpty() ? protoHeader : outProto
    );
}

void McpServer::sendHttpJson(
    QTcpSocket *socket,
    int statusCode,
    const QByteArray &statusText,
    const QByteArray &body,
    const QByteArray &sessionHeader,
    const QByteArray &protocolVersionHeader
) {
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
        req.setTransferTimeout(20000);

        QEventLoop loop;
        QNetworkReply *reply = nam.post(req, trimmed);
        QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        loop.exec();

        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QByteArray sessHdr = reply->rawHeader("Mcp-Session-Id");
        if (!sessHdr.isEmpty()) {
            currentSessionId = sessHdr.trimmed();
        }
        const QByteArray respBody = reply->readAll().trimmed();
        const QString netErr = reply->error() == QNetworkReply::NoError ? QString() : reply->errorString();
        reply->deleteLater();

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
