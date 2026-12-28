// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/browser_broker.hpp"
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>

#include <csignal>
#include <iostream>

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

int emitRpc(const QJsonObject &resp, const QString &socketPath, const QString &rpcErr) {
    if (resp.isEmpty()) {
        printJson(QJsonObject{
            {QStringLiteral("ok"), false},
            {QStringLiteral("socket"), socketPath},
            {QStringLiteral("error"), rpcErr.isEmpty() ? QStringLiteral("empty_rpc_response") : rpcErr},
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

int runCliCommand(const QStringList &positional, const QString &socketOverride) {
    const QString sock = OmarchyKit::AgentMesh::BrowserBrokerDaemon::resolveSocketPath(socketOverride);
    const QString cmd = positional.at(0).trimmed().toLower();
    QString err;

    if (cmd == QLatin1String("status") && positional.size() == 1) {
        const QJsonObject resp = OmarchyKit::Core::UnixJsonRpcClient::call(sock, QStringLiteral("browser.status"), QJsonObject{}, 3000, OmarchyKit::Core::kDefaultMaxJsonRpcFrameBytes, &err);
        return emitRpc(resp, sock, err);
    }
    if ((cmd == QLatin1String("scopes") || cmd == QLatin1String("leases")) && positional.size() == 1) {
        const QJsonObject resp = OmarchyKit::Core::UnixJsonRpcClient::call(sock, QStringLiteral("browser.scope.list"), QJsonObject{}, 3000, OmarchyKit::Core::kDefaultMaxJsonRpcFrameBytes, &err);
        return emitRpc(resp, sock, err);
    }
    if (cmd == QLatin1String("revoke") && positional.size() == 2) {
        const QJsonObject resp = OmarchyKit::Core::UnixJsonRpcClient::call(
            sock,
            QStringLiteral("browser.scope.revoke"),
            QJsonObject{{QStringLiteral("grant_id"), positional.at(1).trimmed()}},
            3000,
            OmarchyKit::Core::kDefaultMaxJsonRpcFrameBytes,
            &err
        );
        return emitRpc(resp, sock, err);
    }
    if (cmd == QLatin1String("call") && positional.size() >= 2 && positional.size() <= 3) {
        QJsonObject params;
        if (positional.size() == 3) {
            const QString rawArg = positional.at(2);
            QByteArray rawJson;
            const bool fromStdin = (rawArg == QLatin1String("-"));
            if (fromStdin) {
                std::string line;
                std::string all;
                while (std::getline(std::cin, line)) {
                    all += line;
                    all.push_back('\n');
                    if (all.size() > static_cast<size_t>(OmarchyKit::Core::kDefaultMaxJsonRpcFrameBytes)) {
                        printJson(QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("stdin_json_too_large")}}, true);
                        return 2;
                    }
                }
                rawJson = QByteArray::fromStdString(all);
            } else {
                rawJson = rawArg.toUtf8();
            }
            QJsonParseError pe;
            const QJsonDocument doc = QJsonDocument::fromJson(rawJson, &pe);
            if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
                printJson(QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_json_params")}}, true);
                return 2;
            }
            params = doc.object();
            if (!fromStdin && (params.contains(QStringLiteral("grant_secret"))
                               || params.contains(QStringLiteral("lease_secret"))
                               || params.contains(QStringLiteral("grant_secrets"))
                               || params.contains(QStringLiteral("lease_secrets")))) {
                printJson(QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("refuse_secret_in_argv_use_stdin")}}, true);
                return 2;
            }
        }
        const QJsonObject resp = OmarchyKit::Core::UnixJsonRpcClient::call(
            sock,
            positional.at(1).trimmed(),
            params,
            30000,
            OmarchyKit::Core::kDefaultMaxJsonRpcFrameBytes,
            &err
        );
        return emitRpc(resp, sock, err);
    }

    printJson(QJsonObject{
        {QStringLiteral("ok"), false},
        {QStringLiteral("error"), QStringLiteral("unknown command; expected: status | scopes | leases | revoke <grant_id> | call <method> [json]")},
    }, true);
    return 2;
}

} // namespace

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("omarchy-browserd"));
    app.setApplicationVersion(QStringLiteral("0.4.0"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral(
        "Omarchy Headless Browser Broker Daemon and Operator CLI\n"
        "Run with no subcommand to start the daemon, or pass:\n"
        "  status\n"
        "  scopes\n"
        "  leases\n"
        "  revoke <grant_id>\n"
        "  call <method> [json]"
    ));
    parser.addHelpOption();
    parser.addVersionOption();

    const QCommandLineOption optSocket(QStringLiteral("socket"), QStringLiteral("AF_UNIX broker socket path"), QStringLiteral("path"));
    const QCommandLineOption optMeshSocket(QStringLiteral("mesh-socket"), QStringLiteral("omarchy-meshd AF_UNIX socket path"), QStringLiteral("path"));
    const QCommandLineOption optDb(QStringLiteral("db"), QStringLiteral("SQLCipher database path"), QStringLiteral("path"));
    const QCommandLineOption optLockDir(QStringLiteral("lock-dir"), QStringLiteral("Privacy shield lock directory"), QStringLiteral("path"));
    const QCommandLineOption optIdentityDir(QStringLiteral("identity-dir"), QStringLiteral("Device identity directory"), QStringLiteral("path"));
    const QCommandLineOption optBridgeState(QStringLiteral("bridge-state"), QStringLiteral("0600 bridge state JSON path"), QStringLiteral("path"));
    const QCommandLineOption optProfileDir(QStringLiteral("profile-dir"), QStringLiteral("Isolated AgentAuth Chrome profile directory"), QStringLiteral("path"));
    const QCommandLineOption optExtId(QStringLiteral("pinned-extension-id"), QStringLiteral("Pinned MV3 extension ID"), QStringLiteral("id"));
    const QCommandLineOption optContext(QStringLiteral("context"), QStringLiteral("Context ID slug"), QStringLiteral("slug"));
    const QCommandLineOption optWsPort(QStringLiteral("ws-port"), QStringLiteral("Loopback WebSocket port (0 = ephemeral, refuses 9222)"), QStringLiteral("port"));
    const QCommandLineOption optKeyEnv(QStringLiteral("encryption-key-env"), QStringLiteral("Env var holding 64-hex SQLCipher key"), QStringLiteral("var"));
    const QCommandLineOption optTrustedBin(QStringLiteral("trusted-ui-binary"), QStringLiteral("Extra trusted UI binary basename"), QStringLiteral("name"));

    parser.addOptions({
        optSocket,
        optMeshSocket,
        optDb,
        optLockDir,
        optIdentityDir,
        optBridgeState,
        optProfileDir,
        optExtId,
        optContext,
        optWsPort,
        optKeyEnv,
        optTrustedBin,
    });
    parser.addPositionalArgument(
        QStringLiteral("command"),
        QStringLiteral("Optional subcommand: status | scopes | leases | revoke <grant_id> | call <method> [json]"),
        QStringLiteral("[status | scopes | leases | revoke <grant_id> | call <method> [json]]")
    );
    parser.process(app);

    const QStringList positional = parser.positionalArguments();
    if (!positional.isEmpty()) {
        return runCliCommand(positional, parser.value(optSocket));
    }

    OmarchyKit::AgentMesh::BrowserBrokerOptions opts;
    opts.socketPath = parser.value(optSocket);
    opts.meshSocketPath = parser.value(optMeshSocket);
    opts.dbPath = parser.value(optDb);
    opts.lockDir = parser.value(optLockDir);
    opts.identityDir = parser.value(optIdentityDir);
    opts.bridgeStatePath = parser.value(optBridgeState);
    opts.profileDir = parser.value(optProfileDir);
    if (parser.isSet(optExtId)) {
        opts.pinnedExtensionId = parser.value(optExtId).trimmed();
    }
    if (parser.isSet(optContext)) {
        opts.activeContextId = parser.value(optContext).trimmed();
    }
    if (parser.isSet(optWsPort)) {
        bool ok = false;
        const uint p = parser.value(optWsPort).toUInt(&ok);
        if (!ok || p > 65535) {
            std::cerr << "omarchy-browserd: invalid --ws-port\n";
            return 2;
        }
        opts.wsPort = static_cast<quint16>(p);
    }
    if (parser.isSet(optKeyEnv)) {
        const QString varName = parser.value(optKeyEnv).trimmed();
        if (!varName.isEmpty()) {
            opts.encryptionKeyHex = qEnvironmentVariable(varName.toUtf8().constData());
        }
    }
    opts.extraTrustedUiBinaries = parser.values(optTrustedBin);

    std::signal(SIGINT, handleShutdownSignal);
    std::signal(SIGTERM, handleShutdownSignal);

    OmarchyKit::AgentMesh::BrowserBrokerDaemon daemon;
    QString err;
    if (!daemon.start(opts, &err)) {
        std::cerr << "omarchy-browserd failed to start: " << err.toStdString() << '\n';
        return 1;
    }

    return app.exec();
}
