// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/acp_client.hpp"

#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QTimer>

namespace OmarchyKit::AgentMesh {

namespace {

QJsonObject extractToolArgs(const QJsonObject &toolCall) {
    for (const char *key : {"arguments", "args", "rawInput"}) {
        const QJsonValue v = toolCall.value(QLatin1String(key));
        if (v.isObject() && !v.toObject().isEmpty()) {
            return v.toObject();
        }
    }
    return {};
}

QString resolveCanonicalOrAncestorPath(const QString &rawPath) {
    const QFileInfo fi(rawPath);
    if (!fi.isAbsolute() || fi.isSymLink()) {
        return {};
    }
    if (fi.exists()) {
        return fi.canonicalFilePath();
    }
    QString cur = QDir::cleanPath(fi.absoluteFilePath());
    QStringList tailParts;
    while (!cur.isEmpty() && cur != QLatin1String("/") && !QFileInfo::exists(cur)) {
        const QFileInfo curFi(cur);
        if (curFi.isSymLink()) {
            return {};
        }
        tailParts.prepend(curFi.fileName());
        const QString parent = curFi.path();
        if (parent == cur) {
            break;
        }
        cur = parent;
    }
    const QString canonAncestor = QFileInfo(cur).canonicalFilePath();
    if (canonAncestor.isEmpty()) {
        return {};
    }
    if (tailParts.isEmpty()) {
        return canonAncestor;
    }
    return QDir::cleanPath(canonAncestor + QLatin1Char('/') + tailParts.join(QLatin1Char('/')));
}

QStringList allowedMcpServerRoots(const QString &server) {
    if (server.isEmpty() || server == QLatin1String(".") || server == QLatin1String("..")
        || server.contains(QLatin1Char('/')) || server.contains(QLatin1Char('\\')) || server.contains(QLatin1String(".."))) {
        return {};
    }
    QStringList candidates;
    const QString home = QDir::homePath();
    if (!home.isEmpty()) {
        candidates << (home + QStringLiteral("/.gemini/antigravity-cli/mcp/") + server)
                   << (home + QStringLiteral("/.gemini/antigravity/mcp/") + server)
                   << (home + QStringLiteral("/.gemini/config/mcp/") + server);
    }
    const QString cfg = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation);
    if (!cfg.isEmpty()) {
        candidates << (cfg + QStringLiteral("/mcp/") + server)
                   << (cfg + QStringLiteral("/opencode/mcp/") + server);
    }
    const QString data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    if (!data.isEmpty()) {
        candidates << (data + QStringLiteral("/mcp/") + server)
                   << (data + QStringLiteral("/opencode/mcp/") + server);
    }
    QStringList resolvedRoots;
    for (const QString &cand : candidates) {
        const QString r = resolveCanonicalOrAncestorPath(cand);
        if (!r.isEmpty() && r != QLatin1String("/")) {
            resolvedRoots.append(r.endsWith(QLatin1Char('/')) ? r : (r + QLatin1Char('/')));
        }
    }
    return resolvedRoots;
}

} // namespace

AcpClient::AcpClient(
    const Core::AppIdentity &identity,
    const QString &toolPrefix,
    const QStringList &legacyServerNames,
    QObject *parent
)
    : QObject(parent),
      identity_(identity),
      toolPrefix_(toolPrefix),
      legacyServerNames_(legacyServerNames) {}

AcpClient::~AcpClient() {
    disconnectClient();
}

const QStringList &AcpClient::deniedToolNames() {
    static const QStringList kDeniedTools{
        QStringLiteral("run_command"),
        QStringLiteral("bash"),
        QStringLiteral("shell"),
        QStringLiteral("exec"),
        QStringLiteral("terminal"),
        QStringLiteral("write_file"),
        QStringLiteral("edit_file"),
        QStringLiteral("delete_file"),
        QStringLiteral("patch_file"),
    };
    return kDeniedTools;
}

bool AcpClient::isPermittedToolCall(
    const QJsonObject &toolCall,
    const QString &toolPrefix,
    const QString &mcpServerName,
    const QStringList &legacyServerNames
) {
    const QString name = toolCall.value(QStringLiteral("name")).toString().trimmed().toLower();
    const QString title = toolCall.value(QStringLiteral("title")).toString().trimmed().toLower();
    const QString effectiveName = !name.isEmpty() ? name : title;
    const QString prefix = toolPrefix.trimmed().toLower();
    const QString server = mcpServerName.trimmed().toLower();

    QStringList allowedServers;
    if (!server.isEmpty()) {
        allowedServers.append(server);
    }
    for (const QString &leg : legacyServerNames) {
        const QString clean = leg.trimmed().toLower();
        if (!clean.isEmpty() && !allowedServers.contains(clean)) {
            allowedServers.append(clean);
        }
    }

    const QStringList &kDenied = deniedToolNames();
    if (effectiveName.isEmpty() || kDenied.contains(effectiveName)) {
        return false;
    }

    auto isAllowedInnerTool = [&](const QString &inner) -> bool {
        if (prefix.isEmpty() || inner.isEmpty() || kDenied.contains(inner)) {
            return false;
        }
        if (!inner.startsWith(prefix)) {
            return false;
        }
        const QString tail = inner.mid(prefix.size());
        if (tail.isEmpty() || kDenied.contains(tail)) {
            return false;
        }
        return true;
    };

    // 1. Direct MCP tool matching app's prefix or server-namespaced MCP prefixes
    if (!prefix.isEmpty() && effectiveName.startsWith(prefix)) {
        return isAllowedInnerTool(effectiveName);
    }
    for (const QString &srv : allowedServers) {
        const QStringList namespaces{
            QStringLiteral("mcp__") + srv + QStringLiteral("__"),
            QStringLiteral("mcp_") + srv + QLatin1Char('_'),
            srv + QStringLiteral("__"),
            srv + QLatin1Char('_'),
        };
        for (const QString &ns : namespaces) {
            if (effectiveName.startsWith(ns)) {
                return isAllowedInnerTool(effectiveName.mid(ns.size()));
            }
        }
    }

    const QJsonObject args = extractToolArgs(toolCall);

    // 2. Generic call_mcp_tool wrapper strictly scoped to allowed server & toolPrefix
    if (effectiveName == QLatin1String("call_mcp_tool")) {
        const QString srv = args.value(QStringLiteral("ServerName"))
                                .toString(args.value(QStringLiteral("serverName")).toString())
                                .trimmed()
                                .toLower();
        const QString innerTool = args.value(QStringLiteral("ToolName"))
                                      .toString(args.value(QStringLiteral("toolName")).toString())
                                      .trimmed()
                                      .toLower();
        return !srv.isEmpty() && allowedServers.contains(srv) && isAllowedInnerTool(innerTool);
    }

    // 3. Read-only MCP schema lookup anchored strictly to canonical app-data / config MCP roots
    if (effectiveName == QLatin1String("read_file")) {
        const QString path = args.value(QStringLiteral("Path"))
                                 .toString(args.value(QStringLiteral("path"))
                                               .toString(toolCall.value(QStringLiteral("path")).toString()))
                                 .trimmed();
        if (path.isEmpty() || path.contains(QLatin1String("..")) || !QFileInfo(path).isAbsolute()) {
            return false;
        }
        const QString resolvedPath = resolveCanonicalOrAncestorPath(path);
        if (resolvedPath.isEmpty()) {
            return false;
        }
        const QString lowerResolved = resolvedPath.toLower();
        const bool allowedExt = lowerResolved.endsWith(QLatin1String(".json"))
            || lowerResolved.endsWith(QLatin1String("/instructions.md"));
        if (!allowedExt) {
            return false;
        }
        for (const QString &srv : allowedServers) {
            const QStringList roots = allowedMcpServerRoots(srv);
            for (const QString &root : roots) {
                if (lowerResolved.startsWith(root.toLower())) {
                    return true;
                }
            }
        }
        return false;
    }

    return false;
}

void AcpClient::connectTransport(
    OutboundSender sender,
    const QString &workspaceDir,
    int preferredProtocolVersion
) {
    disconnectClient();
    customSender_ = std::move(sender);
    activeHarness_ = QStringLiteral("transport");
    performInitialize(workspaceDir, {}, {}, {}, true, {}, preferredProtocolVersion);
}

void AcpClient::setAllowedHarnesses(const QStringList &harnesses) {
    QStringList clean;
    for (const QString &raw : harnesses) {
        const QString h = raw.trimmed().toLower();
        if (h.isEmpty() || h.contains(QLatin1Char('/')) || h.contains(QLatin1Char('\\')) || h.contains(QLatin1String(".."))) {
            continue;
        }
        if (!clean.contains(h)) {
            clean.append(h);
        }
    }
    allowedHarnesses_ = clean;
}

void AcpClient::setPrivacyPolicy(
    Core::PrivacyTier tier,
    const QString &privacyLockDir,
    bool redactContacts
) {
    privacyTier_ = tier;
    privacyLockDir_ = privacyLockDir.trimmed();
    redactContacts_ = redactContacts;
}

void AcpClient::cancel() {
    if (!connected_ || sessionId_.isEmpty() || (!proc_ && !customSender_)) {
        return;
    }
    writeJsonObject(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("method"), QStringLiteral("session/cancel")},
        {QStringLiteral("params"), QJsonObject{{QStringLiteral("sessionId"), sessionId_}}},
    });
}

void AcpClient::connectAsync(
    const QString &harness,
    const QString &workspaceDir,
    const QString &selfExePath,
    const QString &liveOrigin,
    const QString &bearerToken,
    bool mcpAlreadyRegistered,
    const QString &preferredModel,
    bool mockMode
) {
    const QString targetHarness = harness.trimmed().isEmpty() ? QStringLiteral("agy") : harness.trimmed().toLower();
    if (!allowedHarnesses_.contains(targetHarness)) {
        disconnectClient();
        return;
    }
    if (connected_ && activeHarness_ == targetHarness) {
        if (!preferredModel.isEmpty() && preferredModel != modelId_) {
            setModel(preferredModel);
        }
        return;
    }

    mockMode_ = mockMode || (identity_.envFallback(QStringLiteral("MOCK")) == QLatin1String("1"));
    if (mockMode_) {
        connected_ = true;
        activeHarness_ = targetHarness;
        sessionId_ = QStringLiteral("mock-acp-session");
        agentName_ = QStringLiteral("Antigravity ACP (Mock)");
        agentVersion_ = QStringLiteral("1.5.22");
        tierName_ = QStringLiteral("Omarchy OS");
        availableModels_ = {
            QVariantMap{{QStringLiteral("modelId"), QStringLiteral("gemini-flash")}, {QStringLiteral("name"), QStringLiteral("Gemini Flash")}},
            QVariantMap{{QStringLiteral("modelId"), QStringLiteral("gemini-pro")}, {QStringLiteral("name"), QStringLiteral("Gemini Pro")}},
        };
        modelId_ = preferredModel.isEmpty() ? QStringLiteral("gemini-flash") : preferredModel;
        emit connectedChanged();
        return;
    }

    const QString binPath = QStandardPaths::findExecutable(targetHarness);
    if (binPath.isEmpty()) {
        emit promptFailed(targetHarness + QStringLiteral(" CLI not found on PATH"));
        return;
    }

    disconnectClient();
    activeHarness_ = targetHarness;
    QDir().mkpath(workspaceDir);

    proc_ = new QProcess(this);
    Core::PidfdProcessGuard::installChildModifier(*proc_, /*killOnParentDeath=*/true);
    proc_->setWorkingDirectory(workspaceDir);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    if (!bearerToken.isEmpty()) {
        env.insert(identity_.envVarName(QStringLiteral("TOKEN")), bearerToken);
    }
    if (!liveOrigin.isEmpty()) {
        env.insert(identity_.envVarName(QStringLiteral("LIVE_URL")), liveOrigin);
    }
    proc_->setProcessEnvironment(env);

    connect(proc_, &QProcess::readyReadStandardOutput, this, &AcpClient::handleStdout);
    connect(proc_, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, [this] {
        processGuard_.reset();
        const auto callbacks = pending_;
        pending_.clear();
        for (const auto &cb : callbacks) {
            cb(false, {}, QStringLiteral("acp_process_exited"));
        }
        if (connected_) {
            connected_ = false;
            sessionId_.clear();
            emit connectedChanged();
        }
    });

    proc_->start(binPath, {QStringLiteral("acp")});
    if (!proc_->waitForStarted(3000)) {
        disconnectClient();
        emit promptFailed(QStringLiteral("Failed to start %1 acp").arg(targetHarness));
        return;
    }
    (void)processGuard_.attach(proc_->processId());

    performInitialize(workspaceDir, selfExePath, liveOrigin, bearerToken, mcpAlreadyRegistered, preferredModel, 2);
}

void AcpClient::performInitialize(
    const QString &workspaceDir,
    const QString &selfExePath,
    const QString &liveOrigin,
    const QString &bearerToken,
    bool mcpAlreadyRegistered,
    const QString &preferredModel,
    int preferredProtocolVersion
) {
    QJsonObject initParams;
    initParams.insert(QStringLiteral("protocolVersion"), preferredProtocolVersion);
    initParams.insert(QStringLiteral("clientCapabilities"), QJsonObject{});

    sendRpc(QStringLiteral("initialize"), initParams,
            [this, workspaceDir, selfExePath, liveOrigin, bearerToken, mcpAlreadyRegistered, preferredModel](
                bool ok, const QJsonValue &res, const QString &err) {
                if (!ok) {
                    disconnectClient();
                    emit promptFailed(QStringLiteral("ACP initialize failed: ") + err);
                    return;
                }
                const QJsonObject obj = res.toObject();
                protocolVersion_ = obj.value(QStringLiteral("protocolVersion")).toInt(1);
                const QJsonObject info = obj.value(QStringLiteral("agentInfo")).toObject();
                agentName_ = info.value(QStringLiteral("name")).toString(QStringLiteral("ACP Agent"));
                agentVersion_ = info.value(QStringLiteral("version")).toString(QStringLiteral("1.0"));

                QJsonArray mcpServers;
                if (!mcpAlreadyRegistered && !selfExePath.isEmpty()) {
                    QJsonArray envArr;
                    if (!bearerToken.isEmpty()) {
                        envArr.append(QJsonObject{
                            {QStringLiteral("name"), identity_.envVarName(QStringLiteral("TOKEN"))},
                            {QStringLiteral("value"), bearerToken},
                        });
                    }
                    if (!liveOrigin.isEmpty()) {
                        envArr.append(QJsonObject{
                            {QStringLiteral("name"), identity_.envVarName(QStringLiteral("LIVE_URL"))},
                            {QStringLiteral("value"), liveOrigin},
                        });
                    }
                    mcpServers.append(QJsonObject{
                        {QStringLiteral("name"), identity_.appId},
                        {QStringLiteral("command"), selfExePath},
                        {QStringLiteral("args"), QJsonArray{QStringLiteral("--mcp-bridge")}},
                        {QStringLiteral("env"), envArr},
                    });
                }

                QJsonObject sessParams;
                sessParams.insert(QStringLiteral("cwd"), workspaceDir);
                sessParams.insert(QStringLiteral("mcpServers"), mcpServers);

                sendRpc(QStringLiteral("session/new"), sessParams,
                        [this, preferredModel](bool sOk, const QJsonValue &sRes, const QString &sErr) {
                            if (!sOk) {
                                disconnectClient();
                                emit promptFailed(QStringLiteral("ACP session/new failed: ") + sErr);
                                return;
                            }
                            const QJsonObject sObj = sRes.toObject();
                            sessionId_ = sObj.value(QStringLiteral("sessionId")).toString();
                            if (sessionId_.isEmpty()) {
                                disconnectClient();
                                emit promptFailed(QStringLiteral("ACP session missing sessionId"));
                                return;
                            }
                            const QJsonObject models = sObj.value(QStringLiteral("models")).toObject();
                            modelId_ = models.value(QStringLiteral("currentModelId")).toString();
                            availableModels_.clear();
                            const QJsonArray avail = models.value(QStringLiteral("availableModels")).toArray();
                            for (int i = 0; i < avail.size() && i < 16; ++i) {
                                const QJsonObject m = avail.at(i).toObject();
                                const QString mid = m.value(QStringLiteral("modelId")).toString();
                                const QString mname = m.value(QStringLiteral("name")).toString(mid);
                                if (!mid.isEmpty()) {
                                    availableModels_.append(QVariantMap{
                                        {QStringLiteral("modelId"), mid},
                                        {QStringLiteral("name"), mname},
                                    });
                                }
                            }
                            const QJsonObject modes = sObj.value(QStringLiteral("modes")).toObject();
                            if (!modes.value(QStringLiteral("currentModeId")).toString().isEmpty()) {
                                modeId_ = modes.value(QStringLiteral("currentModeId")).toString();
                            }

                            const QJsonObject meta = sObj.value(QStringLiteral("_meta")).toObject();
                            tierName_ = meta.value(QStringLiteral("antigravity"))
                                            .toObject()
                                            .value(QStringLiteral("tier"))
                                            .toObject()
                                            .value(QStringLiteral("name"))
                                            .toString();

                            connected_ = true;
                            if (!preferredModel.isEmpty() && preferredModel != modelId_) {
                                setModel(preferredModel);
                            }
                            emit connectedChanged();
                        },
                        25000);
            },
            15000);
}

void AcpClient::setModel(const QString &modelId) {
    const QString target = modelId.trimmed();
    if (target.isEmpty() || !connected_) {
        return;
    }
    if (mockMode_) {
        modelId_ = target;
        emit connectedChanged();
        return;
    }
    if (sessionId_.isEmpty()) {
        return;
    }
    sendRpc(QStringLiteral("session/set_model"),
            QJsonObject{{QStringLiteral("sessionId"), sessionId_}, {QStringLiteral("modelId"), target}},
            [this, target](bool ok, const QJsonValue &, const QString &) {
                if (ok) {
                    modelId_ = target;
                    emit connectedChanged();
                } else {
                    setConfigOption(QStringLiteral("model"), target);
                }
            },
            5000);
}

void AcpClient::setMode(const QString &modeId) {
    const QString target = modeId.trimmed();
    if (target.isEmpty() || !connected_ || sessionId_.isEmpty()) {
        return;
    }
    sendRpc(QStringLiteral("session/set_mode"),
            QJsonObject{{QStringLiteral("sessionId"), sessionId_}, {QStringLiteral("modeId"), target}},
            [this, target](bool ok, const QJsonValue &, const QString &) {
                if (ok) {
                    modeId_ = target;
                    emit modeChanged(target);
                }
            },
            5000);
}

void AcpClient::setConfigOption(const QString &configId, const QString &value) {
    const QString key = configId.trimmed();
    if (key.isEmpty() || !connected_ || sessionId_.isEmpty()) {
        return;
    }
    sendRpc(QStringLiteral("session/set_config_option"),
            QJsonObject{
                {QStringLiteral("sessionId"), sessionId_},
                {QStringLiteral("configId"), key},
                {QStringLiteral("value"), value},
            },
            [this, key, value](bool ok, const QJsonValue &, const QString &) {
                if (ok) {
                    if (key == QLatin1String("model")) {
                        modelId_ = value;
                        emit connectedChanged();
                    }
                    emit configOptionChanged(key, value);
                }
            },
            4000);
}

void AcpClient::disconnectClient() {
    if (connected_ && !sessionId_.isEmpty() && (proc_ || customSender_)) {
        cancel();
    }
    pending_.clear();
    readBuf_.clear();
    sessionId_.clear();
    customSender_ = nullptr;
    if (proc_) {
        QProcess *oldProc = proc_;
        proc_ = nullptr;
        oldProc->disconnect();
        if (oldProc->state() != QProcess::NotRunning) {
            if (!processGuard_.isAttached() && oldProc->processId() > 0) {
                (void)processGuard_.attach(oldProc->processId());
            }
            if (processGuard_.isAttached()) {
                (void)processGuard_.terminateGroupGracefully(nullptr, 500);
            } else {
                oldProc->terminate();
            }
            connect(oldProc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), oldProc, &QObject::deleteLater);
            QTimer::singleShot(1500, oldProc, [oldProc]() {
                if (oldProc->state() != QProcess::NotRunning) {
                    oldProc->kill();
                }
                oldProc->deleteLater();
            });
        } else {
            oldProc->deleteLater();
        }
    }
    processGuard_.reset();
    if (connected_) {
        connected_ = false;
        emit connectedChanged();
    }
}

void AcpClient::sendPrompt(const QString &systemContext, const QString &userMessage) {
    const LockDirInspection shield = PrivacyShieldLock::inspectLockDir(privacyLockDir_, /*unlinkStale=*/false);
    const Core::PrivacyRedactor redactor;
    const Core::LlmGuardResult sysGuard = redactor.guardForLlm(systemContext, privacyTier_, redactContacts_, shield.shieldActive);
    const Core::LlmGuardResult usrGuard = redactor.guardForLlm(userMessage, privacyTier_, redactContacts_, shield.shieldActive);
    if (sysGuard.blocked || usrGuard.blocked) {
        emit promptFailed(QStringLiteral("privacy_egress_blocked"));
        return;
    }
    const QString safeSystem = sysGuard.text;
    const QString safeUser = usrGuard.text;

    if (mockMode_ && connected_) {
        QTimer::singleShot(40, this, [this, safeUser] {
            const QString reply = QStringLiteral("OS Agent ready: \"%1\".").arg(safeUser);
            emit chunkReceived(reply);
            emit promptCompleted(reply);
        });
        return;
    }
    if (!connected_ || sessionId_.isEmpty() || (!proc_ && !customSender_)) {
        emit promptFailed(QStringLiteral("ACP session is not connected"));
        return;
    }

    accumulatedText_.clear();
    const QString fullPrompt = safeSystem.isEmpty()
        ? safeUser
        : (safeSystem + QStringLiteral("\n\nOperator request: ") + safeUser);
    QJsonArray content;
    content.append(QJsonObject{
        {QStringLiteral("type"), QStringLiteral("text")},
        {QStringLiteral("text"), fullPrompt},
    });

    QJsonObject params;
    params.insert(QStringLiteral("sessionId"), sessionId_);
    params.insert(QStringLiteral("prompt"), content);

    sendRpc(QStringLiteral("session/prompt"), params,
            [this](bool ok, const QJsonValue &, const QString &err) {
                if (!ok) {
                    emit promptFailed(err);
                } else {
                    emit promptCompleted(accumulatedText_.trimmed());
                }
            },
            120000);
}

void AcpClient::sendRpc(const QString &method, const QJsonObject &params, RpcCallback cb, int timeoutMs) {
    if (!proc_ && !customSender_) {
        if (cb) cb(false, {}, QStringLiteral("acp_not_started"));
        return;
    }
    const int id = nextId_++;
    pending_.insert(id, cb);
    QTimer::singleShot(timeoutMs, this, [this, id, method] {
        if (auto it = pending_.find(id); it != pending_.end()) {
            const RpcCallback fn = it.value();
            pending_.erase(it);
            fn(false, {}, QStringLiteral("acp_timeout:") + method);
        }
    });
    writeJsonObject(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    });
}

void AcpClient::writeJsonObject(const QJsonObject &obj) {
    if (customSender_) {
        customSender_(obj);
        return;
    }
    if (proc_) {
        proc_->write(QJsonDocument(obj).toJson(QJsonDocument::Compact) + '\n');
    }
}

void AcpClient::feedMessage(const QJsonObject &msg) {
    handleMessage(msg);
}

void AcpClient::handleStdout() {
    if (!proc_) {
        return;
    }
    readBuf_.append(proc_->readAllStandardOutput());
    while (true) {
        const qsizetype nl = readBuf_.indexOf('\n');
        if (nl < 0) {
            break;
        }
        const QByteArray line = readBuf_.left(nl).trimmed();
        readBuf_.remove(0, nl + 1);
        if (line.isEmpty()) {
            continue;
        }
        QJsonParseError err;
        const QJsonDocument doc = QJsonDocument::fromJson(line, &err);
        if (err.error == QJsonParseError::NoError && doc.isObject()) {
            handleMessage(doc.object());
        }
    }
}

void AcpClient::handleMessage(const QJsonObject &msg) {
    const QString method = msg.value(QStringLiteral("method")).toString();
    const QJsonValue idVal = msg.value(QStringLiteral("id"));
    const bool hasId = msg.contains(QStringLiteral("id")) && !idVal.isUndefined() && !idVal.isNull();

    if (hasId && method.isEmpty() && idVal.isDouble()) {
        const int id = idVal.toInt();
        if (auto it = pending_.find(id); it != pending_.end()) {
            const RpcCallback fn = it.value();
            pending_.erase(it);
            if (msg.contains(QStringLiteral("error"))) {
                const QString errMsg = msg.value(QStringLiteral("error"))
                                           .toObject()
                                           .value(QStringLiteral("message"))
                                           .toString(QStringLiteral("acp_rpc_error"));
                fn(false, {}, errMsg);
            } else {
                fn(true, msg.value(QStringLiteral("result")), {});
            }
        }
        return;
    }

    if (method == QLatin1String("session/update")) {
        handleSessionUpdate(msg.value(QStringLiteral("params")).toObject());
    } else if (method == QLatin1String("session/request_permission") && hasId) {
        handlePermissionRequest(idVal, msg.value(QStringLiteral("params")).toObject());
    }
}

void AcpClient::handleSessionUpdate(const QJsonObject &params) {
    const QString msgSid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    if (sessionId_.isEmpty() || msgSid.isEmpty() || msgSid != sessionId_) {
        return;
    }

    const QJsonObject update = params.contains(QStringLiteral("update"))
        ? params.value(QStringLiteral("update")).toObject()
        : params;
    const QString kind = update.value(QStringLiteral("sessionUpdate"))
                             .toString(update.value(QStringLiteral("type")).toString());

    if (kind == QLatin1String("agent_message_chunk") || kind == QLatin1String("text")) {
        QString text = update.value(QStringLiteral("content")).toObject().value(QStringLiteral("text")).toString();
        if (text.isEmpty()) {
            text = update.value(QStringLiteral("text")).toString();
        }
        if (!text.isEmpty()) {
            accumulatedText_ += text;
            emit chunkReceived(text);
        }
    } else if (kind == QLatin1String("agent_thought_chunk")) {
        QString text = update.value(QStringLiteral("content")).toObject().value(QStringLiteral("text")).toString();
        if (text.isEmpty()) {
            text = update.value(QStringLiteral("text")).toString();
        }
        if (!text.isEmpty()) {
            emit thoughtChunkReceived(text);
        }
    } else if (kind == QLatin1String("tool_call")) {
        const QString name = update.value(QStringLiteral("name")).toString();
        QString label = update.value(QStringLiteral("title")).toString();
        if (label.isEmpty() && !name.isEmpty()) {
            label = QStringLiteral("Running ") + name + QStringLiteral("...");
        }
        if (label.isEmpty()) {
            label = QStringLiteral("Running tool...");
        }
        emit toolCallStarted(label);
    } else if (kind == QLatin1String("tool_call_update")) {
        emit toolCallUpdated(update);
    } else if (kind == QLatin1String("plan")) {
        emit planUpdated(update);
    } else if (kind == QLatin1String("session_info_update")) {
        emit sessionInfoUpdated(update);
    }
}

void AcpClient::handlePermissionRequest(const QJsonValue &id, const QJsonObject &params) {
    const QString msgSid = params.value(QStringLiteral("sessionId")).toString().trimmed();
    if (sessionId_.isEmpty() || msgSid.isEmpty() || msgSid != sessionId_) {
        writeJsonObject(QJsonObject{
            {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
            {QStringLiteral("id"), id},
            {QStringLiteral("result"),
             QJsonObject{{QStringLiteral("outcome"), QJsonObject{{QStringLiteral("outcome"), QStringLiteral("cancelled")}}}}},
        });
        return;
    }
    const QJsonObject toolCall = params.value(QStringLiteral("toolCall")).toObject();
    const QJsonArray options = params.value(QStringLiteral("options")).toArray();

    QString allowOnceId;
    QString allowAlwaysId;
    QString rejectId;
    for (const QJsonValue &v : options) {
        const QJsonObject opt = v.toObject();
        const QString kind = opt.value(QStringLiteral("kind")).toString();
        const QString optId = opt.value(QStringLiteral("optionId")).toString();
        if (allowOnceId.isEmpty() && kind == QLatin1String("allow_once")) {
            allowOnceId = optId;
        }
        if (allowAlwaysId.isEmpty() && kind == QLatin1String("allow_always")) {
            allowAlwaysId = optId;
        }
        if (rejectId.isEmpty() && (kind == QLatin1String("reject_once") || kind == QLatin1String("reject_always"))) {
            rejectId = optId;
        }
    }

    QString toolName = toolCall.value(QStringLiteral("name")).toString().trimmed().toLower();
    if (toolName.isEmpty()) {
        toolName = toolCall.value(QStringLiteral("title")).toString().trimmed().toLower();
    }
    const bool isGenericWrapper = (toolName == QLatin1String("read_file") || toolName == QLatin1String("call_mcp_tool"));
    const QString allowId = !allowOnceId.isEmpty() ? allowOnceId : (isGenericWrapper ? QString() : allowAlwaysId);

    const bool permitted = isPermittedToolCall(toolCall, toolPrefix_, identity_.appId, legacyServerNames_);
    const QString chosen = permitted ? allowId : rejectId;
    QJsonObject outcome;
    if (!chosen.isEmpty()) {
        outcome.insert(QStringLiteral("outcome"), QStringLiteral("selected"));
        outcome.insert(QStringLiteral("optionId"), chosen);
    } else {
        outcome.insert(QStringLiteral("outcome"), QStringLiteral("cancelled"));
    }

    writeJsonObject(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("result"), QJsonObject{{QStringLiteral("outcome"), outcome}}},
    });
}

} // namespace OmarchyKit::AgentMesh
