// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_client.hpp"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>

#include <iostream>

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("minimal-daemon"));
    app.setApplicationVersion(QStringLiteral("0.3.2"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral(
        "Minimal headless OmarchyKit consumer querying omarchy-meshd via MeshClient::status()"
    ));
    parser.addHelpOption();
    parser.addVersionOption();

    const QCommandLineOption optSocket(
        QStringLiteral("socket"),
        QStringLiteral("Optional AF_UNIX socket path override (defaults to $OMARCHY_MESH_SOCK)"),
        QStringLiteral("path")
    );
    const QCommandLineOption optContext(
        QStringLiteral("context"),
        QStringLiteral("Optional context_id slug (requires trusted UI scope on daemon)"),
        QStringLiteral("slug")
    );
    parser.addOptions({optSocket, optContext});
    parser.process(app);

    const OmarchyKit::AgentMesh::MeshClient client(parser.value(optSocket));
    QString err;
    const QJsonObject result = client.status(parser.value(optContext), 2000, &err);
    if (result.isEmpty() || result.contains(QStringLiteral("error"))) {
        const QJsonObject out{
            {QStringLiteral("ok"), false},
            {QStringLiteral("socket"), client.socketPath()},
            {QStringLiteral("error"), err.isEmpty() ? QStringLiteral("mesh status query failed") : err},
        };
        std::cerr << QJsonDocument(out).toJson(QJsonDocument::Compact).constData() << '\n';
        return 1;
    }

    std::cout << QJsonDocument(result).toJson(QJsonDocument::Compact).constData() << '\n';
    return 0;
}
