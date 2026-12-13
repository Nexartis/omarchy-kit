// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/headless_cli_client.hpp"

#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/core/fs_util.hpp"

#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QStandardPaths>

#include <sys/stat.h>

namespace OmarchyKit::AgentMesh {

HeadlessCliClient::HeadlessCliClient(
    const Core::AppIdentity &identity,
    const QString &mcpServerName,
    const QString &toolPrefix,
    QObject *parent
)
    : QObject(parent),
      identity_(identity),
      mcpServerName_(mcpServerName.trimmed().isEmpty() ? identity.appId : mcpServerName.trimmed()),
      toolPrefix_(toolPrefix.trimmed()) {
    timeout_.setSingleShot(true);
    timeout_.setInterval(45000);
    connect(&timeout_, &QTimer::timeout, this, [this] {
        cancel();
        emit failed(QStringLiteral("CLI agent timed out"));
    });
}

HeadlessCliClient::~HeadlessCliClient() {
    cancel();
}

void HeadlessCliClient::setPrivacyPolicy(
    Core::PrivacyTier tier,
    const QString &privacyLockDir,
    bool redactContacts
) {
    privacyTier_ = tier;
    privacyLockDir_ = privacyLockDir.trimmed();
    redactContacts_ = redactContacts;
}

void HeadlessCliClient::cancel() {
    timeout_.stop();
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
    tempConfigDir_.reset();
}

HeadlessCliClient::CommandSpec HeadlessCliClient::buildCommandSpec(
    const QString &harnessId,
    const QString &modelId,
    const QString &mcpConfigPath,
    const QString &systemContext,
    const QString &userMessage,
    const Core::AppIdentity &identity,
    const QString &mcpServerName,
    const QString &toolPrefix
) {
    CommandSpec spec;
    const QString id = harnessId.trimmed().toLower();
    const QString effServer = mcpServerName.trimmed().isEmpty() ? identity.appId.trimmed() : mcpServerName.trimmed();
    const QString cleanPrefix = toolPrefix.trimmed();
    static const QRegularExpression safeModelRe(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}\\z"));
    static const QRegularExpression safeServerRe(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\z"));
    static const QRegularExpression safePrefixRe(QStringLiteral("\\A[A-Za-z0-9_-]{1,64}\\z"));
    const QString safeModel = safeModelRe.match(modelId.trimmed()).hasMatch() ? modelId.trimmed() : QString();

    if (id == QLatin1String("claude")) {
        if (mcpConfigPath.trimmed().isEmpty()
            || !safeServerRe.match(effServer).hasMatch()
            || !safePrefixRe.match(cleanPrefix).hasMatch()) {
            return spec;
        }
        spec.program = QStringLiteral("claude");
        spec.args << QStringLiteral("-p") << QStringLiteral("--output-format") << QStringLiteral("text");
        if (!systemContext.isEmpty()) {
            spec.args << QStringLiteral("--append-system-prompt") << systemContext;
        }
        if (!safeModel.isEmpty()) {
            spec.args << QStringLiteral("--model") << safeModel;
        }
        const QString allowedTools = QStringLiteral("mcp__") + effServer
            + QStringLiteral("__") + cleanPrefix + QLatin1Char('*');
        spec.args << QStringLiteral("--strict-mcp-config")
                  << QStringLiteral("--mcp-config") << mcpConfigPath.trimmed()
                  << QStringLiteral("--allowedTools") << allowedTools;
        spec.args << QStringLiteral("--") << userMessage;
        spec.valid = true;
    } else if (id == QLatin1String("codex")) {
        spec.program = QStringLiteral("codex");
        spec.args << QStringLiteral("exec") << QStringLiteral("--skip-git-repo-check")
                  << QStringLiteral("--sandbox") << QStringLiteral("read-only");
        if (!safeModel.isEmpty()) {
            spec.args << QStringLiteral("--model") << safeModel;
        }
        spec.args << QStringLiteral("--") << (systemContext + QStringLiteral("\n\nOperator request: ") + userMessage);
        spec.valid = true;
    } else if (id == QLatin1String("pi")) {
        spec.program = QStringLiteral("pi");
        spec.args << QStringLiteral("-p");
        if (!systemContext.isEmpty()) {
            spec.args << QStringLiteral("--system-prompt") << systemContext;
        }
        if (!safeModel.isEmpty()) {
            spec.args << QStringLiteral("--model") << safeModel;
        }
        spec.args << QStringLiteral("--") << userMessage;
        spec.valid = true;
    }
    return spec;
}

QString HeadlessCliClient::writeTempMcpConfig(
    const QString &workspaceDir,
    const QString &selfExePath,
    const QString &liveOrigin,
    const QString &bearerToken
) const {
    if (selfExePath.isEmpty()) {
        return {};
    }
    QJsonObject env;
    if (!bearerToken.isEmpty()) {
        env.insert(identity_.envVarName(QStringLiteral("TOKEN")), bearerToken);
    }
    if (!liveOrigin.isEmpty()) {
        env.insert(identity_.envVarName(QStringLiteral("LIVE_URL")), liveOrigin);
    }

    QJsonObject server{
        {QStringLiteral("command"), selfExePath},
        {QStringLiteral("args"), QJsonArray{QStringLiteral("--mcp-bridge")}},
        {QStringLiteral("env"), env},
    };
    QJsonObject root{
        {QStringLiteral("mcpServers"), QJsonObject{{mcpServerName_, server}}},
    };

    const QString path = workspaceDir + QStringLiteral("/mcp-config.json");
    if (!Core::FsUtil::writeAtomicFile(path, QJsonDocument(root).toJson(QJsonDocument::Compact), /*ownerOnly=*/true)) {
        return {};
    }
    return path;
}

void HeadlessCliClient::runPrompt(
    const QString &harnessId,
    const QString &modelId,
    const QString &workspaceDir,
    const QString &selfExePath,
    const QString &liveOrigin,
    const QString &bearerToken,
    const QString &systemContext,
    const QString &userMessage
) {
    cancel();

    const LockDirInspection shield = PrivacyShieldLock::inspectLockDir(privacyLockDir_, /*unlinkStale=*/false);
    const Core::PrivacyRedactor redactor;
    const Core::LlmGuardResult sysGuard = redactor.guardForLlm(systemContext, privacyTier_, redactContacts_, shield.shieldActive);
    const Core::LlmGuardResult usrGuard = redactor.guardForLlm(userMessage, privacyTier_, redactContacts_, shield.shieldActive);
    if (sysGuard.blocked || usrGuard.blocked) {
        emit failed(QStringLiteral("privacy_egress_blocked"));
        return;
    }
    const QString safeSystem = sysGuard.text;
    const QString safeUser = usrGuard.text;

    Core::FsUtil::ensurePrivateDir0700(workspaceDir);

    const QString normHarness = harnessId.trimmed().toLower();
    const bool mcpEnabledHarness = (normHarness == QLatin1String("claude"));
    QString mcpCfg;
    if (mcpEnabledHarness) {
        if (selfExePath.trimmed().isEmpty()) {
            emit failed(QStringLiteral("Refusing to launch claude without selfExePath for scoped MCP bridge"));
            return;
        }
        tempConfigDir_ = std::make_unique<QTemporaryDir>();
        if (!tempConfigDir_->isValid()) {
            tempConfigDir_.reset();
            emit failed(QStringLiteral("Failed to create 0700 temporary directory for MCP config"));
            return;
        }
        (void)::chmod(QFile::encodeName(tempConfigDir_->path()).constData(), 0700);
        mcpCfg = writeTempMcpConfig(tempConfigDir_->path(), selfExePath, liveOrigin, bearerToken);
        if (mcpCfg.isEmpty()) {
            tempConfigDir_.reset();
            emit failed(QStringLiteral("Failed to write temporary MCP config"));
            return;
        }
    }

    const CommandSpec spec = buildCommandSpec(
        harnessId,
        modelId,
        mcpCfg,
        safeSystem,
        safeUser,
        identity_,
        mcpServerName_,
        toolPrefix_
    );
    if (!spec.valid) {
        tempConfigDir_.reset();
        emit failed(QStringLiteral("Unsupported or invalid CLI harness/MCP spec: ") + harnessId);
        return;
    }

    const QString bin = QStandardPaths::findExecutable(spec.program);
    if (bin.isEmpty()) {
        tempConfigDir_.reset();
        emit failed(spec.program + QStringLiteral(" CLI not found on PATH"));
        return;
    }

    proc_ = new QProcess(this);
    Core::PidfdProcessGuard::installChildModifier(*proc_, /*killOnParentDeath=*/true);
    proc_->setWorkingDirectory(workspaceDir);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    if (mcpEnabledHarness) {
        if (!bearerToken.isEmpty()) {
            env.insert(identity_.envVarName(QStringLiteral("TOKEN")), bearerToken);
        }
        if (!liveOrigin.isEmpty()) {
            env.insert(identity_.envVarName(QStringLiteral("LIVE_URL")), liveOrigin);
        }
    }
    proc_->setProcessEnvironment(env);

    connect(proc_, &QProcess::started, this, [this]() {
        if (proc_ && proc_->processId() > 0) {
            (void)processGuard_.attach(proc_->processId());
        }
    });
    connect(proc_, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this](int code, QProcess::ExitStatus status) {
                timeout_.stop();
                processGuard_.reset();
                const QString out = proc_ ? QString::fromUtf8(proc_->readAllStandardOutput()).trimmed() : QString();
                const QString err = proc_ ? QString::fromUtf8(proc_->readAllStandardError()).trimmed() : QString();
                if (proc_) {
                    proc_->deleteLater();
                    proc_ = nullptr;
                }
                tempConfigDir_.reset();
                if (status == QProcess::NormalExit && code == 0 && !out.isEmpty()) {
                    emit completed(out);
                } else {
                    emit failed(err.isEmpty() ? QStringLiteral("CLI agent returned no output") : err.left(180));
                }
            });
    connect(proc_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
        cancel();
        emit failed(QStringLiteral("Failed to launch CLI agent"));
    });

    timeout_.start();
    proc_->start(bin, spec.args);
    if (proc_ && proc_->processId() > 0) {
        (void)processGuard_.attach(proc_->processId());
    }
}

} // namespace OmarchyKit::AgentMesh
