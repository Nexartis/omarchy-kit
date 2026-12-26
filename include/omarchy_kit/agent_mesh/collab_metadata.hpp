// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QString>
#include <QVector>

#include <optional>

namespace OmarchyKit::AgentMesh {

// Agent OS v1 display metadata. Parse already decoded JSON, using a strict
// duplicate-rejecting decoder for untrusted bytes. Render strings as plain text.
// Neither a profile nor a tool flag grants consent, authorization or provenance.
struct AgentCollabCommunicationV1 {
    QString technicalDepth, detailLevel, evidenceDetail, tone, actionStyle;

    QJsonObject toJson() const;
};

struct AgentCollabProfileV1 {
    QString appId, personaId, personaLabel, rolePreset, autonomyLevel, privacyLevel;
    QString receiptDepth, harnessId, modelId, reasoningEffort;
    AgentCollabCommunicationV1 communication;
    QString customInstructions;
    QJsonObject workspaceOverrides;

    QJsonObject toJson() const;
    static std::optional<AgentCollabProfileV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct ToolbenchToolV1 {
    QString name, label, group, description, riskTier;
    bool supportsDryRun = false;
    bool enabled = false;
    bool taintBlocked = true;

    QJsonObject toJson() const;
};

struct ToolbenchCatalogV1 {
    QString appId, agentId, specialtyTitle;
    QVector<ToolbenchToolV1> tools;

    QJsonObject toJson() const;
    static std::optional<ToolbenchCatalogV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct CubiclePendingHandoffSummaryV1 {
    QString handoffId, sourceApp, sourceAgent, playlistTitle;
    qint64 itemCount = 0;
    qint64 totalBytes = 0;
    QString specialistIntent;
    static constexpr bool untrusted = true;
    std::optional<QString> handoverUri;

    QJsonObject toJson() const;
};

struct CubicleThreadBannerV1 {
    QString threadId, contextSlug, attentionLevel, privacyTier;
    QVector<CubiclePendingHandoffSummaryV1> pendingHandoffs;

    QJsonObject toJson() const;
    static std::optional<CubicleThreadBannerV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

} // namespace OmarchyKit::AgentMesh
