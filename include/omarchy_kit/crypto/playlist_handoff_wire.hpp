// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Crypto {

inline constexpr const char *kPlaylistHandoffSchemaV1 = "omarchy.playlist-handoff/v1";
inline constexpr const char *kAgentCollabProfileSchemaV1 = "omarchy.agent-collab-profile/v1";
inline constexpr const char *kToolbenchCatalogSchemaV1 = "omarchy.toolbench-catalog/v1";
inline constexpr const char *kCubicleThreadBannerSchemaV1 = "omarchy.cubicle-thread-banner/v1";

inline constexpr int kPlaylistHandoffMaxBytes = 65536;
inline constexpr int kPlaylistHandoffMaxItems = 100;
inline constexpr int kPlaylistHandoffMaxMarkersPerItem = 20;
inline constexpr int kIntentBriefMaxChars = 2048;
inline constexpr int kCustomInstructionsMaxChars = 4096;

struct PlaylistHandoffMarkerV1 {
    QString markerId;
    qint64 positionMs = 0;
    std::optional<qint64> rangeEndMs;
    QString category;
    QString verdict = QStringLiteral("unreviewed");
    QString note;

    QJsonObject toJson() const;
    void sanitizeTextFields();
    static std::optional<PlaylistHandoffMarkerV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct PlaylistHandoffItemV1 {
    QString assetSha256;
    QString title;
    QString mediaType = QStringLiteral("video");
    double durationSec = 0.0;
    std::optional<QString> resolution;
    std::optional<QString> videoCodec;
    std::optional<QString> audioCodec;
    qint64 sizeBytes = 0;
    std::optional<QString> localPath;
    std::optional<QString> sidecarPath;
    QString screeningVerdict = QStringLiteral("unreviewed");
    std::optional<qint64> inMs;
    std::optional<qint64> outMs;
    QVector<PlaylistHandoffMarkerV1> screeningMarkers;

    QJsonObject toJson() const;
    void sanitizeTextFields();
    void stripLocalPathsForRelay();
    static std::optional<PlaylistHandoffItemV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct PlaylistHandoffPlaylistV1 {
    QString id;
    QString title;
    QString description;
    qint64 itemCount = 0;
    qint64 totalBytes = 0;
    QVector<PlaylistHandoffItemV1> items;

    QJsonObject toJson() const;
    void sanitizeTextFields();
    void stripLocalPathsForRelay();
    static std::optional<PlaylistHandoffPlaylistV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct PlaylistHandoffV1 {
    QString schemaVersion = QString::fromLatin1(kPlaylistHandoffSchemaV1);
    QString handoffId;
    QString idempotencyKey;
    QString createdAtUtc;
    QString sourceApp;
    QString sourceAgent;
    QString targetApp;
    QString targetAgent;
    QString specialistIntent = QStringLiteral("custom_review");
    QString intentBrief;
    std::optional<QString> targetDestination;
    std::optional<QString> cubicleThreadId;
    std::optional<QString> handoverUri;
    PlaylistHandoffPlaylistV1 playlist;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    void sanitizeAllTextFields();
    void stripLocalPathsForRelay();
    static std::optional<PlaylistHandoffV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct AgentCollabCommunicationV1 {
    QString technicalDepth = QStringLiteral("high");
    QString detailLevel = QStringLiteral("concise");
    QString evidenceDetail = QStringLiteral("receipts");
    QString tone = QStringLiteral("direct");
    QString actionStyle = QStringLiteral("propose_then_run");

    QJsonObject toJson() const;
    static std::optional<AgentCollabCommunicationV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct AgentCollabProfileV1 {
    QString schemaVersion = QString::fromLatin1(kAgentCollabProfileSchemaV1);
    QString appId;
    QString personaId;
    QString personaLabel;
    QString rolePreset = QStringLiteral("operator");
    QString autonomyLevel = QStringLiteral("codrive");
    QString privacyLevel = QStringLiteral("standard");
    QString receiptDepth = QStringLiteral("L2");
    QString harnessId = QStringLiteral("os-default");
    QString modelId = QStringLiteral("default");
    QString reasoningEffort = QStringLiteral("high");
    AgentCollabCommunicationV1 communication;
    QString customInstructions;
    QJsonObject workspaceOverrides;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static AgentCollabProfileV1 defaultForApp(const QString &appId);
    static std::optional<AgentCollabProfileV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct ToolbenchToolV1 {
    QString name;
    QString label;
    QString group;
    QString description;
    QString riskTier = QStringLiteral("read");
    bool supportsDryRun = false;
    bool enabled = true;
    bool taintBlocked = false;

    QJsonObject toJson() const;
    static std::optional<ToolbenchToolV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct ToolbenchCatalogV1 {
    QString schemaVersion = QString::fromLatin1(kToolbenchCatalogSchemaV1);
    QString appId;
    QString agentId;
    QString specialtyTitle;
    QVector<ToolbenchToolV1> tools;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static std::optional<ToolbenchCatalogV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct CubiclePendingHandoffSummaryV1 {
    QString handoffId;
    QString sourceApp;
    QString sourceAgent;
    QString playlistTitle;
    qint64 itemCount = 0;
    qint64 totalBytes = 0;
    QString specialistIntent = QStringLiteral("custom_review");
    bool untrusted = true;
    std::optional<QString> handoverUri;

    QJsonObject toJson() const;
    static std::optional<CubiclePendingHandoffSummaryV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct CubicleThreadBannerV1 {
    QString schemaVersion = QString::fromLatin1(kCubicleThreadBannerSchemaV1);
    QString threadId;
    QString contextSlug;
    QString attentionLevel = QStringLiteral("T1");
    QString privacyTier = QStringLiteral("standard");
    QVector<CubiclePendingHandoffSummaryV1> pendingHandoffs;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static std::optional<CubicleThreadBannerV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

} // namespace OmarchyKit::Crypto
