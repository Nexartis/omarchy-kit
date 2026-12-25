// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QJsonObject>
#include <QString>

namespace OmarchyKit::AgentMesh {

// Client for $OMARCHY_MESH_SOCK (/run/user/$UID/omarchy/mesh.sock) using
// 0600 owner-verified AF_UNIX NDJSON-RPC 2.0.
class MeshClient {
public:
    explicit MeshClient(const QString &socketPathOverride = {});

    static QString defaultSocketPath();
    static QString resolveSocketPath(const QString &explicitOverride = {});

    QString socketPath() const { return socketPath_; }

    QJsonObject call(
        const QString &method,
        const QJsonObject &params = {},
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject privacyStatus(
        const QString &contextId = {},
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject enablePrivacyShield(
        const QString &shieldId,
        const QString &contextId,
        Core::PrivacyTier tier = Core::PrivacyTier::LocalOnly,
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject disablePrivacyShield(
        const QString &shieldId,
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject meshSend(
        const QJsonObject &params,
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject meshPoll(
        const QJsonObject &params = {},
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject meshAck(
        const QString &messageId,
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject meshThreads(
        const QJsonObject &params = {},
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject grantsVerify(
        const QJsonObject &params,
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject health(
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

    QJsonObject status(
        const QString &contextId = {},
        int timeoutMs = 2000,
        QString *errorOut = nullptr
    ) const;

private:
    QString socketPath_;
};

} // namespace OmarchyKit::AgentMesh
