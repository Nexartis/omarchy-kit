// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>

#include <csignal>
#include <iostream>

namespace {

void handleShutdownSignal(int) {
    if (auto *app = QCoreApplication::instance()) {
        QMetaObject::invokeMethod(app, &QCoreApplication::quit, Qt::QueuedConnection);
    }
}

} // namespace

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("omarchy-meshd"));
    app.setApplicationVersion(QStringLiteral("0.1.0"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Omarchy Local Mesh Broker Daemon"));
    parser.addHelpOption();
    parser.addVersionOption();

    const QCommandLineOption optSocket(QStringLiteral("socket"), QStringLiteral("AF_UNIX socket path"), QStringLiteral("path"));
    const QCommandLineOption optDb(QStringLiteral("db"), QStringLiteral("SQLite/SQLCipher database path"), QStringLiteral("path"));
    const QCommandLineOption optLockDir(QStringLiteral("lock-dir"), QStringLiteral("Privacy shield lock directory"), QStringLiteral("path"));
    const QCommandLineOption optAgentsDir(QStringLiteral("agents-dir"), QStringLiteral("Static agents.d directory"), QStringLiteral("path"));
    const QCommandLineOption optIdentityDir(QStringLiteral("identity-dir"), QStringLiteral("Device identity directory"), QStringLiteral("path"));
    const QCommandLineOption optContext(QStringLiteral("context"), QStringLiteral("Active context ID"), QStringLiteral("slug"), QStringLiteral("personal"));
    const QCommandLineOption optTier(QStringLiteral("tier"), QStringLiteral("Privacy tier (standard|confidential|local_only)"), QStringLiteral("tier"), QStringLiteral("standard"));
    const QCommandLineOption optKeyEnv(QStringLiteral("encryption-key-env"), QStringLiteral("Env var holding 64-hex SQLCipher key"), QStringLiteral("var"));
    const QCommandLineOption optTrustedBin(QStringLiteral("trusted-ui-binary"), QStringLiteral("Extra trusted UI binary basename"), QStringLiteral("name"));

    parser.addOptions({optSocket, optDb, optLockDir, optAgentsDir, optIdentityDir, optContext, optTier, optKeyEnv, optTrustedBin});
    parser.process(app);

    OmarchyKit::AgentMesh::MeshDaemonOptions opts;
    opts.socketPath = parser.value(optSocket);
    opts.dbPath = parser.value(optDb);
    opts.lockDir = parser.value(optLockDir);
    opts.agentsDir = parser.value(optAgentsDir);
    opts.identityDir = parser.value(optIdentityDir);
    opts.activeContextId = parser.value(optContext);
    opts.activePrivacyTier = OmarchyKit::Core::parsePrivacyTier(parser.value(optTier));
    if (parser.isSet(optKeyEnv)) {
        const QString varName = parser.value(optKeyEnv).trimmed();
        if (!varName.isEmpty()) {
            opts.encryptionKeyHex = qEnvironmentVariable(varName.toUtf8().constData());
        }
    }
    opts.extraTrustedUiBinaries = parser.values(optTrustedBin);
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
