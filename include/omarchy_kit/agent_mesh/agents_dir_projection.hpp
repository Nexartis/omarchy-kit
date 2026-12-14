// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>

namespace OmarchyKit::AgentMesh {

inline constexpr const char *kAcpAgentManifestSchemaV1 = "omarchy.acp-agent/v1";
inline constexpr const char *kA2aTaskStateAuthRequired = "TASK_STATE_AUTH_REQUIRED";
inline constexpr const char *kA2aTaskStateInputRequired = "TASK_STATE_INPUT_REQUIRED";
inline constexpr const char *kA2aTaskStateWorking = "TASK_STATE_WORKING";
inline constexpr const char *kA2aTaskStateCompleted = "TASK_STATE_COMPLETED";
inline constexpr const char *kA2aTaskStateCanceled = "TASK_STATE_CANCELED";
inline constexpr const char *kA2aTaskStateFailed = "TASK_STATE_FAILED";

struct AcpAgentManifest {
    QString schema = QString::fromLatin1(kAcpAgentManifestSchemaV1);
    QString agentId;
    QString name;
    QString description;
    QString version = QStringLiteral("0.1.0");
    QString transport = QStringLiteral("unix"); // "unix" | "acp" | "http" | "mcp"
    QString url;
    QString socketPath;
    QString did;
    int minAssuranceRung = 0;
    bool authRequired = false;
    QStringList capabilities;
    QJsonArray skills;
    QString sourceFile;
    QString signerEd25519PubkeyB64;
    QString signatureEd25519B64;

    QJsonObject toManifestJson() const;
    QJsonObject toUnsignedManifestJson() const;
    QJsonObject toUnsignedA2aCard(const QString &baseUrl = {}) const;

    static std::optional<AcpAgentManifest> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

// Reads static `agents.d/*.json` (`omarchy.acp-agent/v1`) using strict O_NOFOLLOW + fstat
// with ZERO subprocess execution, projects A2A `/.well-known/agent-card.json` signed
// via ReceiptSigner::signAgentCard (RFC 8785 JCS + JWS), and maps auth/gate states
// to A2A `TASK_STATE_AUTH_REQUIRED` etc.
class AgentsDirProjection {
public:
    static constexpr qint64 kMaxManifestBytes = 256 * 1024;

    static QString defaultAgentsDir();
    static bool isValidAgentId(const QString &agentId);

    static QVector<AcpAgentManifest> loadAgentsDir(
        const QString &agentsDir = {},
        QStringList *warningsOut = nullptr
    );

    // Enforces detached Ed25519 signature verification against pinned publisher keys for any
    // agentId present in `requiredPinnedPubkeysByAgentId` (fail-closed if unsigned/invalid).
    static QVector<AcpAgentManifest> loadAgentsDirVerified(
        const QString &agentsDir,
        const QHash<QString, QStringList> &requiredPinnedPubkeysByAgentId,
        QStringList *warningsOut = nullptr
    );

    static bool signManifest(
        AcpAgentManifest &manifest,
        const Crypto::ReceiptSigner &signer,
        QString *errorOut = nullptr
    );

    static bool verifyManifestSignature(
        const AcpAgentManifest &manifest,
        const QStringList &pinnedPubkeysB64 = {},
        QString *errorOut = nullptr
    );

    static QJsonObject projectSignedAgentCard(
        const AcpAgentManifest &manifest,
        const Crypto::ReceiptSigner &signer,
        const QString &baseUrl = {},
        const QString &keyId = {},
        qint64 issuedAtMs = 0
    );

    static QJsonObject projectCombinedWellKnownCard(
        const QString &agentsDir,
        const Crypto::ReceiptSigner &signer,
        const QString &serviceName = QStringLiteral("Omarchy Mesh Agent"),
        const QString &serviceUrl = {},
        const QString &keyId = {},
        qint64 issuedAtMs = 0
    );

    static QString mapToA2aTaskState(const QString &internalState, bool isAuthOrGate = false);
    static QJsonObject buildAuthRequiredTask(
        const QString &taskId,
        const QString &contextId,
        const QString &reason,
        const QString &authUri = {},
        const QString &challengeId = {}
    );
};

} // namespace OmarchyKit::AgentMesh
