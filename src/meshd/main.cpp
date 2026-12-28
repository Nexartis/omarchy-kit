// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_client.hpp"
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>

#include <csignal>
#include <iostream>
#include <optional>

namespace {

void handleShutdownSignal(int) {
    if (auto *app = QCoreApplication::instance()) {
        QMetaObject::invokeMethod(app, &QCoreApplication::quit, Qt::QueuedConnection);
    }
}

void printJson(const QJsonObject &obj, bool toStderr = false) {
    const QByteArray bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    if (toStderr) {
        std::cerr << bytes.constData() << '\n';
    } else {
        std::cout << bytes.constData() << '\n';
    }
}

std::optional<OmarchyKit::Core::PrivacyTier> parseShieldOnTier(const QString &raw) {
    const QString norm = raw.trimmed().toLower();
    if (norm.isEmpty() || norm == QLatin1String("local_only") || norm == QLatin1String("local-only")) {
        return OmarchyKit::Core::PrivacyTier::LocalOnly;
    }
    if (norm == QLatin1String("sensitive") || norm == QLatin1String("confidential")) {
        return OmarchyKit::Core::PrivacyTier::Confidential;
    }
    return std::nullopt;
}

int emitRpcOutcome(const QJsonObject &resp, const QString &socketPath, const QString &rpcErr) {
    if (resp.isEmpty()) {
        printJson(QJsonObject{
            {QStringLiteral("ok"), false},
            {QStringLiteral("socket"), socketPath},
            {QStringLiteral("error"), rpcErr.isEmpty() ? QStringLiteral("empty RPC response") : rpcErr},
        }, true);
        return 1;
    }
    if (resp.contains(QStringLiteral("error"))) {
        printJson(QJsonObject{
            {QStringLiteral("ok"), false},
            {QStringLiteral("socket"), socketPath},
            {QStringLiteral("error"), resp.value(QStringLiteral("error"))},
        }, true);
        return 1;
    }
    const QJsonValue resVal = resp.value(QStringLiteral("result"));
    if (resVal.isObject()) {
        printJson(resVal.toObject(), false);
    } else {
        printJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("result"), resVal}}, false);
    }
    return 0;
}

int runOperatorCommand(
    const QStringList &positional,
    const QString &socketOverride,
    const QString &contextOverride,
    const QString &tierArg,
    const QString &reasonArg,
    const QString &shieldIdArg
) {
    const OmarchyKit::AgentMesh::MeshClient client(socketOverride);
    const int kTimeoutMs = 2000;
    const QString cmd = positional.at(0).trimmed().toLower();

    if (cmd == QLatin1String("status") && positional.size() == 1) {
        QString healthErr;
        const QJsonObject healthResp = client.health(kTimeoutMs, &healthErr);
        if (healthResp.isEmpty() || healthResp.contains(QStringLiteral("error"))) {
            return emitRpcOutcome(healthResp, client.socketPath(), healthErr);
        }
        QString privErr;
        const QJsonObject privResp = client.privacyStatus(contextOverride, kTimeoutMs, &privErr);
        QJsonObject out{
            {QStringLiteral("ok"), true},
            {QStringLiteral("socket"), client.socketPath()},
            {QStringLiteral("health"), healthResp.value(QStringLiteral("result"))},
        };
        if (privResp.contains(QStringLiteral("result"))) {
            out.insert(QStringLiteral("privacy"), privResp.value(QStringLiteral("result")));
        } else if (privResp.contains(QStringLiteral("error"))) {
            out.insert(QStringLiteral("privacy_error"), privResp.value(QStringLiteral("error")));
        } else if (!privErr.isEmpty()) {
            out.insert(QStringLiteral("privacy_error"), privErr);
        }
        printJson(out, false);
        return 0;
    }

    if (cmd == QLatin1String("shield") && positional.size() == 2) {
        const QString sub = positional.at(1).trimmed().toLower();
        if (sub == QLatin1String("status")) {
            QString rpcErr;
            const QJsonObject resp = client.privacyStatus(contextOverride, kTimeoutMs, &rpcErr);
            return emitRpcOutcome(resp, client.socketPath(), rpcErr);
        }
        if (sub == QLatin1String("on")) {
            const auto parsedTier = parseShieldOnTier(tierArg);
            if (!parsedTier.has_value()) {
                printJson(QJsonObject{
                    {QStringLiteral("ok"), false},
                    {QStringLiteral("error"), QStringLiteral("invalid --tier for shield on (expected local_only|sensitive)")},
                }, true);
                return 2;
            }
            const QString shieldId = shieldIdArg.trimmed().isEmpty()
                ? QStringLiteral("omarchy-meshd")
                : shieldIdArg.trimmed();
            QJsonObject params{
                {QStringLiteral("shield_id"), shieldId},
                {QStringLiteral("tier"), OmarchyKit::Core::privacyTierToString(*parsedTier)},
            };
            if (!contextOverride.trimmed().isEmpty()) {
                params.insert(QStringLiteral("context_id"), contextOverride.trimmed());
            }
            if (!reasonArg.trimmed().isEmpty()) {
                params.insert(QStringLiteral("reason"), reasonArg.trimmed().left(256));
            }
            QString rpcErr;
            const QJsonObject resp = client.call(QStringLiteral("privacy.shield.enable"), params, kTimeoutMs, &rpcErr);
            return emitRpcOutcome(resp, client.socketPath(), rpcErr);
        }
        if (sub == QLatin1String("off")) {
            const QString shieldId = shieldIdArg.trimmed().isEmpty()
                ? QStringLiteral("omarchy-meshd")
                : shieldIdArg.trimmed();
            QString rpcErr;
            const QJsonObject resp = client.disablePrivacyShield(shieldId, kTimeoutMs, &rpcErr);
            return emitRpcOutcome(resp, client.socketPath(), rpcErr);
        }
    }

    printJson(QJsonObject{
        {QStringLiteral("ok"), false},
        {QStringLiteral("error"), QStringLiteral("unknown command; expected: status | shield status | shield on | shield off")},
    }, true);
    return 2;
}

} // namespace

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("omarchy-meshd"));
    app.setApplicationVersion(QStringLiteral("0.5.0"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral(
        "Omarchy Local Mesh Broker Daemon and Operator CLI\n"
        "Run with no subcommand to start the daemon, or pass:\n"
        "  status\n"
        "  shield status\n"
        "  shield on [--tier local_only|sensitive] [--reason <text>] [--shield-id <id>]\n"
        "  shield off [--shield-id <id>]"
    ));
    parser.addHelpOption();
    parser.addVersionOption();

    const QCommandLineOption optSocket(QStringLiteral("socket"), QStringLiteral("AF_UNIX socket path (defaults to $OMARCHY_MESH_SOCK)"), QStringLiteral("path"));
    const QCommandLineOption optDb(QStringLiteral("db"), QStringLiteral("SQLite/SQLCipher database path (daemon mode)"), QStringLiteral("path"));
    const QCommandLineOption optLockDir(QStringLiteral("lock-dir"), QStringLiteral("Privacy shield lock directory (daemon mode)"), QStringLiteral("path"));
    const QCommandLineOption optAgentsDir(QStringLiteral("agents-dir"), QStringLiteral("Static agents.d directory (daemon mode)"), QStringLiteral("path"));
    const QCommandLineOption optIdentityDir(QStringLiteral("identity-dir"), QStringLiteral("Device identity directory (daemon mode)"), QStringLiteral("path"));
    const QCommandLineOption optContext(QStringLiteral("context"), QStringLiteral("Context ID slug"), QStringLiteral("slug"));
    const QCommandLineOption optTier(QStringLiteral("tier"), QStringLiteral("Privacy tier (daemon: standard|confidential|local_only; shield on: local_only|sensitive)"), QStringLiteral("tier"));
    const QCommandLineOption optReason(QStringLiteral("reason"), QStringLiteral("Operator reason recorded with shield on"), QStringLiteral("text"));
    const QCommandLineOption optShieldId(QStringLiteral("shield-id"), QStringLiteral("Privacy shield lock identifier (default: omarchy-meshd)"), QStringLiteral("id"));
    const QCommandLineOption optKeyEnv(QStringLiteral("encryption-key-env"), QStringLiteral("Env var holding 64-hex SQLCipher key (daemon mode)"), QStringLiteral("var"));
    const QCommandLineOption optTrustedBin(QStringLiteral("trusted-ui-binary"), QStringLiteral("Extra trusted UI binary basename (daemon mode)"), QStringLiteral("name"));
    const QCommandLineOption optBrowserRequesterBin(QStringLiteral("browser-requester-binary"), QStringLiteral("Extra browser requester binary basename (test/E2E daemon mode)"), QStringLiteral("name"));

    parser.addOptions({
        optSocket,
        optDb,
        optLockDir,
        optAgentsDir,
        optIdentityDir,
        optContext,
        optTier,
        optReason,
        optShieldId,
        optKeyEnv,
        optTrustedBin,
        optBrowserRequesterBin,
    });
    parser.addPositionalArgument(
        QStringLiteral("command"),
        QStringLiteral("Optional operator subcommand: status | shield status | shield on | shield off"),
        QStringLiteral("[status | shield <status|on|off>]")
    );
    parser.process(app);

    const QStringList positional = parser.positionalArguments();
    if (!positional.isEmpty()) {
        return runOperatorCommand(
            positional,
            parser.value(optSocket),
            parser.value(optContext),
            parser.isSet(optTier) ? parser.value(optTier) : QString(),
            parser.value(optReason),
            parser.value(optShieldId)
        );
    }

    OmarchyKit::AgentMesh::MeshDaemonOptions opts;
    opts.socketPath = parser.value(optSocket);
    opts.dbPath = parser.value(optDb);
    opts.lockDir = parser.value(optLockDir);
    opts.agentsDir = parser.value(optAgentsDir);
    opts.identityDir = parser.value(optIdentityDir);
    opts.activeContextId = parser.isSet(optContext) ? parser.value(optContext) : QStringLiteral("personal");
    const QString tier = parser.isSet(optTier) ? parser.value(optTier) : QStringLiteral("standard");
    opts.activePrivacyTier = OmarchyKit::Core::parsePrivacyTier(tier);
    if (OmarchyKit::Core::privacyTierToString(opts.activePrivacyTier) != tier) {
        qCritical("Invalid daemon privacy tier");
        return 2;
    }
    if (parser.isSet(optKeyEnv)) {
        const QString varName = parser.value(optKeyEnv).trimmed();
        if (!varName.isEmpty()) {
            opts.encryptionKeyHex = qEnvironmentVariable(varName.toUtf8().constData());
        }
    }
    opts.extraTrustedUiBinaries = parser.values(optTrustedBin);
    opts.extraBrowserRequesterBinaries = parser.values(optBrowserRequesterBin);
    opts.requireTrustedUiForShieldDisable = true;

    std::signal(SIGINT, handleShutdownSignal);
    std::signal(SIGTERM, handleShutdownSignal);

    OmarchyKit::AgentMesh::MeshDaemon daemon;
    QString err;
    if (!daemon.start(opts, &err)) {
        std::cerr << "omarchy-meshd failed to start: " << err.toStdString() << '\n';
        return 1;
    }

    return app.exec();
}
