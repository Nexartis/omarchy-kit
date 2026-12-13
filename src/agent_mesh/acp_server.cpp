// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/acp_server.hpp"

#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QFileInfo>
#include <QIODevice>
#include <QJsonDocument>
#include <QSet>

namespace OmarchyKit::AgentMesh {

AcpServer::AcpServer(const AcpServerInfo &info, QObject *parent)
    : QObject(parent), info_(info) {}

AcpServer::~AcpServer() = default;

void AcpServer::setPromptHandler(PromptHandler handler) {
    promptHandler_ = std::move(handler);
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
            auto cb = std::move(it.value());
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
    if (!promptHandler_) {
        sendSessionUpdate(sid, QStringLiteral("agent_message_chunk"), QJsonObject{
            {QStringLiteral("content"), QJsonObject{{QStringLiteral("type"), QStringLiteral("text")}, {QStringLiteral("text"), QStringLiteral("ACP ready.")}}},
        });
        sendResult(id, QJsonObject{{QStringLiteral("stopReason"), QStringLiteral("end_turn")}});
        return;
    }

    auto emitChunk = [this, sid](const QString &chunk) {
        sendSessionUpdate(sid, QStringLiteral("agent_message_chunk"), QJsonObject{
            {QStringLiteral("content"), QJsonObject{
                {QStringLiteral("type"), QStringLiteral("text")},
                {QStringLiteral("text"), chunk},
            }},
        });
    };
    auto reqPerm = [this, sid](
                       const QJsonObject &toolCall,
                       const QJsonArray &options,
                       std::function<void(bool granted, const QString &optionId)> cb
                   ) {
        requestPermission(sid, toolCall, options, std::move(cb));
    };
    auto finish = [this, id](bool ok, const QString &stopReasonOrErr) {
        if (ok) {
            sendResult(id, QJsonObject{
                {QStringLiteral("stopReason"), stopReasonOrErr.isEmpty() ? QStringLiteral("end_turn") : stopReasonOrErr},
            });
        } else {
            sendError(id, -32000, stopReasonOrErr.isEmpty() ? QStringLiteral("prompt_failed") : stopReasonOrErr);
        }
    };

    promptHandler_(*it, promptBlocks, emitChunk, reqPerm, finish);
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

void AcpServer::handleSessionCancel(const QJsonValue &id, const QJsonObject &params) {
    const QString sid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    if (!sessions_.contains(sid)) {
        if (!id.isUndefined() && !id.isNull()) {
            sendError(id, -32602, QStringLiteral("Unknown sessionId"));
        }
        return;
    }
    if (!id.isUndefined() && !id.isNull()) {
        sendResult(id, QJsonObject{{QStringLiteral("cancelled"), true}});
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
    pendingClientCalls_.insert(callId, [cb = std::move(callback), allowOptionIds](bool ok, const QJsonValue &res) {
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
    });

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
