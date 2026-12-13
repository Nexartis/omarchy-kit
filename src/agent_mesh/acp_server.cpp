// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/acp_server.hpp"

#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QFileInfo>
#include <QIODevice>
#include <QJsonDocument>
#include <QSet>

namespace OmarchyKit::AgentMesh {

namespace {

QString canonicalAcpRequestKey(const QJsonValue &id) {
    if (id.isString()) {
        const QString s = id.toString();
        return s.isEmpty() ? QString() : (QStringLiteral("s:") + s);
    }
    if (id.isDouble()) {
        return QStringLiteral("n:") + QString::number(id.toInteger());
    }
    return {};
}

bool isSupportedTypedSessionUpdateKind(const QString &kind) {
    return kind == QLatin1String("agent_message_chunk")
        || kind == QLatin1String("agent_thought_chunk")
        || kind == QLatin1String("tool_call")
        || kind == QLatin1String("tool_call_update")
        || kind == QLatin1String("plan")
        || kind == QLatin1String("session_info_update");
}

} // namespace

AcpServer::AcpServer(const AcpServerInfo &info, QObject *parent)
    : QObject(parent), info_(info) {}

AcpServer::~AcpServer() = default;

void AcpServer::setPromptHandler(PromptHandler handler) {
    promptHandler_ = std::move(handler);
    cancellablePromptHandler_ = nullptr;
}

void AcpServer::setCancellablePromptHandler(CancellablePromptHandler handler) {
    cancellablePromptHandler_ = std::move(handler);
    promptHandler_ = nullptr;
}

void AcpServer::setRichUpdateEmitter(RichUpdateEmitter emitter) {
    richUpdateEmitter_ = std::move(emitter);
}

void AcpServer::setOutboundSender(OutboundSender sender) {
    outboundSender_ = std::move(sender);
}

void AcpServer::attachIoDevices(QIODevice *inputDevice, QIODevice *outputDevice) {
    inputDevice_ = inputDevice;
    outputDevice_ = outputDevice;
    if (inputDevice_) {
        connect(inputDevice_, &QIODevice::readyRead, this, [this] {
            if (!inputDevice_) {
                return;
            }
            readBuf_.append(inputDevice_->readAll());
            while (true) {
                const qsizetype nl = readBuf_.indexOf('\n');
                if (nl < 0) {
                    break;
                }
                const QByteArray line = readBuf_.left(nl).trimmed();
                readBuf_.remove(0, nl + 1);
                if (!line.isEmpty()) {
                    feedLine(line);
                }
            }
        });
    }
}

std::optional<AcpSessionState> AcpServer::session(const QString &sessionId) const {
    const auto it = sessions_.constFind(sessionId.trimmed());
    if (it == sessions_.constEnd()) {
        return std::nullopt;
    }
    return *it;
}

void AcpServer::feedLine(const QByteArray &jsonLine) {
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(jsonLine, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        sendError(QJsonValue(QJsonValue::Null), -32700, QStringLiteral("Parse error"));
        return;
    }
    handleMessage(doc.object());
}

void AcpServer::sendJson(const QJsonObject &obj) {
    if (outboundSender_) {
        outboundSender_(obj);
    }
    if (outputDevice_ && outputDevice_->isWritable()) {
        outputDevice_->write(QJsonDocument(obj).toJson(QJsonDocument::Compact) + '\n');
    }
    emit outboundJson(obj);
}

void AcpServer::sendResult(const QJsonValue &id, const QJsonValue &result) {
    sendJson(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("result"), result},
    });
}

void AcpServer::sendError(const QJsonValue &id, int code, const QString &message) {
    sendJson(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("error"),
         QJsonObject{
             {QStringLiteral("code"), code},
             {QStringLiteral("message"), message},
         }},
    });
}

void AcpServer::handleMessage(const QJsonObject &msg) {
    const QString method = msg.value(QStringLiteral("method")).toString();
    const QJsonValue id = msg.value(QStringLiteral("id"));
    const bool hasId = msg.contains(QStringLiteral("id")) && !id.isUndefined() && !id.isNull();

    // Response to a server->client call (e.g. session/request_permission).
    if (method.isEmpty() && hasId && id.isDouble()) {
        const int callId = id.toInt();
        if (auto it = pendingClientCalls_.find(callId); it != pendingClientCalls_.end()) {
            auto cb = std::move(it->callback);
            pendingClientCalls_.erase(it);
            if (msg.contains(QStringLiteral("error"))) {
                cb(false, msg.value(QStringLiteral("error")));
            } else {
                cb(true, msg.value(QStringLiteral("result")));
            }
        }
        return;
    }

    const QJsonObject params = msg.value(QStringLiteral("params")).toObject();
    if (method == QLatin1String("initialize")) {
        handleInitialize(id, params);
    } else if (method == QLatin1String("session/new")) {
        handleSessionNew(id, params);
    } else if (method == QLatin1String("session/prompt")) {
        handleSessionPrompt(id, params);
    } else if (method == QLatin1String("session/set_mode")) {
        handleSessionSetMode(id, params);
    } else if (method == QLatin1String("session/set_config_option")) {
        handleSessionSetConfigOption(id, params);
    } else if (method == QLatin1String("session/set_model")) {
        handleSessionSetModel(id, params);
    } else if (method == QLatin1String("session/cancel")) {
        handleSessionCancel(id, params);
    } else if (method == QLatin1String("$/cancel_request")) {
        handleCancelRequest(id, params);
    } else if (hasId) {
        sendError(id, -32601, QStringLiteral("Method not found: ") + method);
    }
}

void AcpServer::handleInitialize(const QJsonValue &id, const QJsonObject &params) {
    const int reqVer = params.value(QStringLiteral("protocolVersion")).toInt(2);
    negotiatedProtocolVersion_ = (reqVer == 1) ? 1 : 2;

    sendResult(id, QJsonObject{
        {QStringLiteral("protocolVersion"), negotiatedProtocolVersion_},
        {QStringLiteral("agentInfo"),
         QJsonObject{
             {QStringLiteral("name"), info_.name},
             {QStringLiteral("title"), info_.title},
             {QStringLiteral("version"), info_.version},
         }},
        {QStringLiteral("agentCapabilities"),
         QJsonObject{
             {QStringLiteral("loadSession"), false},
             {QStringLiteral("promptCapabilities"),
              QJsonObject{
                  {QStringLiteral("image"), false},
                  {QStringLiteral("audio"), false},
                  {QStringLiteral("embeddedContext"), true},
              }},
         }},
        {QStringLiteral("authMethods"), QJsonArray{}},
    });
}

void AcpServer::handleSessionNew(const QJsonValue &id, const QJsonObject &params) {
    const QString cwd = params.value(QStringLiteral("cwd")).toString().trimmed();
    if (cwd.isEmpty()) {
        sendError(id, -32602, QStringLiteral("session/new requires non-empty cwd"));
        return;
    }

    AcpSessionState st;
    st.sessionId = QStringLiteral("acp_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
    st.cwd = cwd;
    st.mode = info_.supportedModes.isEmpty() ? QStringLiteral("default") : info_.supportedModes.first();
    st.modelId = info_.availableModels.isEmpty() ? QStringLiteral("default") : info_.availableModels.first();
    st.mcpServers = params.value(QStringLiteral("mcpServers")).toArray();
    st.protocolVersion = negotiatedProtocolVersion_;
    sessions_.insert(st.sessionId, st);

    QJsonArray availModels;
    for (const QString &m : info_.availableModels) {
        availModels.append(QJsonObject{{QStringLiteral("modelId"), m}, {QStringLiteral("name"), m}});
    }
    QJsonArray availModes;
    for (const QString &m : info_.supportedModes) {
        availModes.append(QJsonObject{{QStringLiteral("id"), m}, {QStringLiteral("name"), m}});
    }

    emit sessionCreated(st.sessionId);

    sendResult(id, QJsonObject{
        {QStringLiteral("sessionId"), st.sessionId},
        {QStringLiteral("modes"),
         QJsonObject{
             {QStringLiteral("currentModeId"), st.mode},
             {QStringLiteral("availableModes"), availModes},
         }},
        {QStringLiteral("models"),
         QJsonObject{
             {QStringLiteral("currentModelId"), st.modelId},
             {QStringLiteral("availableModels"), availModels},
         }},
    });
}

void AcpServer::handleSessionPrompt(const QJsonValue &id, const QJsonObject &params) {
    const QString sid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    auto it = sessions_.constFind(sid);
    if (it == sessions_.constEnd()) {
        sendError(id, -32602, QStringLiteral("Unknown sessionId"));
        return;
    }

    const QJsonArray promptBlocks = params.value(QStringLiteral("prompt")).toArray();
    if (!promptHandler_ && !cancellablePromptHandler_) {
        sendSessionUpdate(sid, QStringLiteral("agent_message_chunk"), QJsonObject{
            {QStringLiteral("content"), QJsonObject{{QStringLiteral("type"), QStringLiteral("text")}, {QStringLiteral("text"), QStringLiteral("ACP ready.")}}},
        });
        sendResult(id, QJsonObject{{QStringLiteral("stopReason"), QStringLiteral("end_turn")}});
        return;
    }

    const QString turnKey = QStringLiteral("acp_turn_%1").arg(nextTurnSeq_++);
    const QString reqKey = canonicalAcpRequestKey(id);
    const std::stop_token stopToken = cancellationRegistry_.registerToken(turnKey);
    auto finished = std::make_shared<std::atomic<bool>>(false);

    auto cleanupTurn = [this, turnKey, reqKey]() {
        activeTurns_.remove(turnKey);
        if (!reqKey.isEmpty() && requestKeyToTurnKey_.value(reqKey) == turnKey) {
            requestKeyToTurnKey_.remove(reqKey);
        }
        cancellationRegistry_.unregister(turnKey);
    };

    auto finish = [this, id, finished, cleanupTurn](bool ok, const QString &stopReasonOrErr) {
        if (finished->exchange(true)) {
            return;
        }
        cleanupTurn();
        if (ok) {
            sendResult(id, QJsonObject{
                {QStringLiteral("stopReason"), stopReasonOrErr.isEmpty() ? QStringLiteral("end_turn") : stopReasonOrErr},
            });
        } else {
            sendError(id, -32000, stopReasonOrErr.isEmpty() ? QStringLiteral("prompt_failed") : stopReasonOrErr);
        }
    };

    ActivePromptTurn turn;
    turn.turnKey = turnKey;
    turn.sessionId = sid;
    turn.requestKey = reqKey;
    turn.finished = finished;
    turn.cancelFinish = [finish]() {
        finish(true, QStringLiteral("cancelled"));
    };
    activeTurns_.insert(turnKey, turn);
    if (!reqKey.isEmpty()) {
        requestKeyToTurnKey_.insert(reqKey, turnKey);
    }

    auto emitChunk = [this, sid, finished](const QString &chunk) {
        if (finished->load()) {
            return;
        }
        sendSessionUpdate(sid, QStringLiteral("agent_message_chunk"), QJsonObject{
            {QStringLiteral("content"), QJsonObject{
                {QStringLiteral("type"), QStringLiteral("text")},
                {QStringLiteral("text"), chunk},
            }},
        });
    };
    auto reqPerm = [this, sid, finished](
                       const QJsonObject &toolCall,
                       const QJsonArray &options,
                       std::function<void(bool granted, const QString &optionId)> cb
                   ) {
        if (finished->load()) {
            if (cb) cb(false, {});
            return;
        }
        requestPermission(sid, toolCall, options, std::move(cb));
    };

    if (cancellablePromptHandler_) {
        cancellablePromptHandler_(*it, promptBlocks, stopToken, emitChunk, reqPerm, finish);
    } else {
        promptHandler_(*it, promptBlocks, emitChunk, reqPerm, finish);
    }
}

void AcpServer::handleSessionSetMode(const QJsonValue &id, const QJsonObject &params) {
    const QString sid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    const QString modeId = params.value(QStringLiteral("modeId")).toString().trimmed();
    auto it = sessions_.find(sid);
    if (it == sessions_.end() || modeId.isEmpty()) {
        sendError(id, -32602, QStringLiteral("Invalid sessionId or modeId"));
        return;
    }
    if (!info_.supportedModes.isEmpty() && !info_.supportedModes.contains(modeId)) {
        sendError(id, -32602, QStringLiteral("Unsupported modeId: ") + modeId);
        return;
    }
    it->mode = modeId;
    emit sessionModeChanged(sid, modeId);
    sendResult(id, QJsonObject{{QStringLiteral("modeId"), modeId}});
}

void AcpServer::handleSessionSetConfigOption(const QJsonValue &id, const QJsonObject &params) {
    const QString sid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    const QString configId = params.value(QStringLiteral("configId")).toString().trimmed();
    const QString value = params.value(QStringLiteral("value")).toString();
    auto it = sessions_.find(sid);
    if (it == sessions_.end() || configId.isEmpty()) {
        sendError(id, -32602, QStringLiteral("Invalid sessionId or configId"));
        return;
    }
    it->configOptions.insert(configId, value);
    if (configId == QLatin1String("model") && !value.trimmed().isEmpty()) {
        it->modelId = value.trimmed();
    }
    emit sessionConfigChanged(sid, configId, value);
    sendResult(id, QJsonObject{{QStringLiteral("configId"), configId}, {QStringLiteral("value"), value}});
}

void AcpServer::handleSessionSetModel(const QJsonValue &id, const QJsonObject &params) {
    const QString sid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    const QString modelId = params.value(QStringLiteral("modelId")).toString().trimmed();
    auto it = sessions_.find(sid);
    if (it == sessions_.end() || modelId.isEmpty()) {
        sendError(id, -32602, QStringLiteral("Invalid sessionId or modelId"));
        return;
    }
    it->modelId = modelId;
    sendResult(id, QJsonObject{{QStringLiteral("modelId"), modelId}});
}

void AcpServer::abortPendingClientCallsForSession(const QString &sessionId) {
    QList<int> toAbort;
    for (auto it = pendingClientCalls_.constBegin(); it != pendingClientCalls_.constEnd(); ++it) {
        if (it->sessionId == sessionId) {
            toAbort.append(it.key());
        }
    }
    for (int callId : toAbort) {
        if (auto it = pendingClientCalls_.find(callId); it != pendingClientCalls_.end()) {
            auto cb = std::move(it->callback);
            pendingClientCalls_.erase(it);
            if (cb) {
                cb(false, {});
            }
        }
    }
}

void AcpServer::cancelActiveTurn(const QString &turnKey) {
    auto it = activeTurns_.find(turnKey);
    if (it == activeTurns_.end()) {
        return;
    }
    const ActivePromptTurn turn = it.value();
    // Signal stop_token first so cooperative handlers observe cancellation immediately.
    (void)cancellationRegistry_.cancel(turn.turnKey);
    // Abort any pending permission prompts for this turn's session.
    abortPendingClientCallsForSession(turn.sessionId);
    // Complete the pending session/prompt request with stopReason: "cancelled" if not already finished.
    if (turn.cancelFinish) {
        turn.cancelFinish();
    }
}

void AcpServer::handleSessionCancel(const QJsonValue &id, const QJsonObject &params) {
    const QString sid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    const bool isRequest = !id.isUndefined() && !id.isNull();
    if (!sessions_.contains(sid)) {
        if (isRequest) {
            sendError(id, -32602, QStringLiteral("Unknown sessionId"));
        }
        return;
    }

    QStringList matchingTurns;
    for (auto it = activeTurns_.constBegin(); it != activeTurns_.constEnd(); ++it) {
        if (it->sessionId == sid) {
            matchingTurns.append(it.key());
        }
    }
    for (const QString &turnKey : matchingTurns) {
        cancelActiveTurn(turnKey);
    }
    abortPendingClientCallsForSession(sid);
    emit sessionCancelled(sid);

    if (isRequest) {
        sendResult(id, QJsonObject{{QStringLiteral("cancelled"), true}, {QStringLiteral("stopReason"), QStringLiteral("cancelled")}});
    }
}

void AcpServer::handleCancelRequest(const QJsonValue &id, const QJsonObject &params) {
    const QJsonValue targetId = params.contains(QStringLiteral("id"))
        ? params.value(QStringLiteral("id"))
        : params.value(QStringLiteral("requestId"));
    const QString reqKey = canonicalAcpRequestKey(targetId);
    bool cancelled = false;
    if (!reqKey.isEmpty()) {
        const QString turnKey = requestKeyToTurnKey_.value(reqKey);
        if (!turnKey.isEmpty()) {
            cancelActiveTurn(turnKey);
            cancelled = true;
        }
    }
    if (!id.isUndefined() && !id.isNull()) {
        sendResult(id, QJsonObject{{QStringLiteral("cancelled"), cancelled}});
    }
}

void AcpServer::sendSessionUpdate(const QString &sessionId, const QString &kind, const QJsonObject &fields) {
    QJsonObject update = fields;
    update.insert(QStringLiteral("sessionUpdate"), kind);
    sendJson(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("method"), QStringLiteral("session/update")},
        {QStringLiteral("params"),
         QJsonObject{
             {QStringLiteral("sessionId"), sessionId},
             {QStringLiteral("update"), update},
         }},
    });
}

bool AcpServer::sendTypedSessionUpdate(const QString &sessionId, const QString &kind, const QJsonObject &payload) {
    const QString trimmedKind = kind.trimmed();
    if (!isSupportedTypedSessionUpdateKind(trimmedKind)) {
        return false;
    }
    sendSessionUpdate(sessionId, trimmedKind, payload);
    if (richUpdateEmitter_) {
        richUpdateEmitter_(sessionId, trimmedKind, payload);
    }
    return true;
}

void AcpServer::requestPermission(
    const QString &sessionId,
    const QJsonObject &toolCall,
    const QJsonArray &options,
    std::function<void(bool granted, const QString &optionId)> callback
) {
    QSet<QString> allowOptionIds;
    for (const QJsonValue &optVal : options) {
        const QJsonObject optObj = optVal.toObject();
        const QString kind = optObj.value(QStringLiteral("kind")).toString().trimmed();
        const QString oid = optObj.value(QStringLiteral("optionId")).toString().trimmed();
        if (!oid.isEmpty() && (kind == QLatin1String("allow_once") || kind == QLatin1String("allow_always"))) {
            allowOptionIds.insert(oid);
        }
    }

    const int callId = nextOutboundId_++;
    pendingClientCalls_.insert(
        callId,
        PendingClientCall{
            sessionId,
            [cb = std::move(callback), allowOptionIds](bool ok, const QJsonValue &res) {
                if (!ok) {
                    if (cb) cb(false, {});
                    return;
                }
                const QJsonObject outcome = res.toObject().value(QStringLiteral("outcome")).toObject();
                const QString status = outcome.value(QStringLiteral("outcome")).toString();
                const QString optionId = outcome.value(QStringLiteral("optionId")).toString().trimmed();
                const bool granted = (status == QLatin1String("selected"))
                    && !optionId.isEmpty()
                    && allowOptionIds.contains(optionId);
                if (cb) cb(granted, optionId);
            },
        }
    );

    sendJson(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), callId},
        {QStringLiteral("method"), QStringLiteral("session/request_permission")},
        {QStringLiteral("params"),
         QJsonObject{
             {QStringLiteral("sessionId"), sessionId},
             {QStringLiteral("toolCall"), toolCall},
             {QStringLiteral("options"), options},
         }},
    });
}

} // namespace OmarchyKit::AgentMesh
