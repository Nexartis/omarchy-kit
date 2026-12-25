// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_client.hpp"

#include "omarchy_kit/core/unix_json_rpc_transport.hpp"

#include <QDir>
#include <QFile>

#include <cerrno>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

MeshClient::MeshClient(const QString &socketPathOverride)
    : socketPath_(resolveSocketPath(socketPathOverride)) {}

QString MeshClient::defaultSocketPath() {
    return QStringLiteral("/run/user/%1/omarchy/mesh.sock").arg(static_cast<qulonglong>(::getuid()));
}

QString MeshClient::resolveSocketPath(const QString &explicitOverride) {
    const QString ov = explicitOverride.trimmed();
    if (!ov.isEmpty()) {
        return ov;
    }
    const QString envSock = qEnvironmentVariable("OMARCHY_MESH_SOCK").trimmed();
    if (!envSock.isEmpty()) {
        return envSock;
    }
    return defaultSocketPath();
}

QJsonObject MeshClient::call(
    const QString &method,
    const QJsonObject &params,
    int timeoutMs,
    QString *errorOut
) const {
    const QByteArray rawPath = QFile::encodeName(socketPath_);
    struct stat st {};
    if (::lstat(rawPath.constData(), &st) != 0) {
        if (errorOut) {
            *errorOut = QStringLiteral("mesh socket stat failed (%1): %2")
                            .arg(socketPath_, QString::fromLocal8Bit(std::strerror(errno)));
        }
        return {};
    }
    if (!S_ISSOCK(st.st_mode) || S_ISLNK(st.st_mode)) {
        if (errorOut) *errorOut = QStringLiteral("mesh socket path is not a real UNIX socket");
        return {};
    }
    if (st.st_uid != ::geteuid() || (st.st_mode & 0777) != 0600) {
        if (errorOut) *errorOut = QStringLiteral("mesh socket has untrusted owner or permissions (expected 0600)");
        return {};
    }

    return Core::UnixJsonRpcClient::call(
        socketPath_,
        method,
        params,
        timeoutMs,
        Core::kDefaultMaxJsonRpcFrameBytes,
        errorOut
    );
}

QJsonObject MeshClient::privacyStatus(const QString &contextId, int timeoutMs, QString *errorOut) const {
    QJsonObject params;
    if (!contextId.trimmed().isEmpty()) {
        params.insert(QStringLiteral("context_id"), contextId.trimmed());
    }
    return call(QStringLiteral("privacy.status"), params, timeoutMs, errorOut);
}

QJsonObject MeshClient::enablePrivacyShield(
    const QString &shieldId,
    const QString &contextId,
    Core::PrivacyTier tier,
    int timeoutMs,
    QString *errorOut
) const {
    return call(
        QStringLiteral("privacy.shield.enable"),
        QJsonObject{
            {QStringLiteral("shield_id"), shieldId},
            {QStringLiteral("context_id"), contextId},
            {QStringLiteral("tier"), Core::privacyTierToString(tier)},
        },
        timeoutMs,
        errorOut
    );
}

QJsonObject MeshClient::disablePrivacyShield(const QString &shieldId, int timeoutMs, QString *errorOut) const {
    return call(
        QStringLiteral("privacy.shield.disable"),
        QJsonObject{{QStringLiteral("shield_id"), shieldId}},
        timeoutMs,
        errorOut
    );
}

QJsonObject MeshClient::meshSend(const QJsonObject &params, int timeoutMs, QString *errorOut) const {
    return call(QStringLiteral("mesh.send"), params, timeoutMs, errorOut);
}

QJsonObject MeshClient::meshPoll(const QJsonObject &params, int timeoutMs, QString *errorOut) const {
    return call(QStringLiteral("mesh.poll"), params, timeoutMs, errorOut);
}

QJsonObject MeshClient::meshAck(const QString &messageId, int timeoutMs, QString *errorOut) const {
    return call(
        QStringLiteral("mesh.ack"),
        QJsonObject{{QStringLiteral("message_id"), messageId.trimmed()}},
        timeoutMs,
        errorOut
    );
}

QJsonObject MeshClient::meshThreads(const QJsonObject &params, int timeoutMs, QString *errorOut) const {
    return call(QStringLiteral("mesh.threads"), params, timeoutMs, errorOut);
}

QJsonObject MeshClient::grantsVerify(const QJsonObject &params, int timeoutMs, QString *errorOut) const {
    return call(QStringLiteral("grants.verify"), params, timeoutMs, errorOut);
}

QJsonObject MeshClient::health(int timeoutMs, QString *errorOut) const {
    return call(QStringLiteral("health.v2"), QJsonObject{}, timeoutMs, errorOut);
}

QJsonObject MeshClient::status(const QString &contextId, int timeoutMs, QString *errorOut) const {
    QString healthErr;
    const QJsonObject healthResp = health(timeoutMs, &healthErr);
    if (healthResp.isEmpty() || healthResp.contains(QStringLiteral("error"))) {
        if (errorOut) {
            *errorOut = !healthErr.isEmpty()
                ? healthErr
                : healthResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString();
        }
        return healthResp;
    }

    QString privErr;
    const QJsonObject privResp = privacyStatus(contextId, timeoutMs, &privErr);
    QJsonObject out{
        {QStringLiteral("ok"), true},
        {QStringLiteral("socket"), socketPath_},
        {QStringLiteral("health"), healthResp.value(QStringLiteral("result"))},
    };
    if (privResp.contains(QStringLiteral("result"))) {
        out.insert(QStringLiteral("privacy"), privResp.value(QStringLiteral("result")));
    } else if (privResp.contains(QStringLiteral("error"))) {
        out.insert(QStringLiteral("privacy_error"), privResp.value(QStringLiteral("error")));
    } else if (!privErr.isEmpty()) {
        out.insert(QStringLiteral("privacy_error"), privErr);
    }
    return out;
}

} // namespace OmarchyKit::AgentMesh
