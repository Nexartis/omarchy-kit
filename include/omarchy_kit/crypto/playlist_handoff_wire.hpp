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
inline constexpr int kPlaylistHandoffMaxBytes = 65536;
inline constexpr int kPlaylistHandoffMaxItems = 100;
inline constexpr int kPlaylistHandoffMaxMarkersPerItem = 20;
inline constexpr int kIntentBriefMaxChars = 2048;

// Only a trusted caller may opt into local metadata. This grants no file access.
enum class PlaylistHandoffHost { Unspecified, SameHost };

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
    std::optional<QVector<PlaylistHandoffMarkerV1>> screeningMarkers;

    QJsonObject toJson() const;
    void sanitizeTextFields();
    void stripLocalPathsForRelay();
    static std::optional<PlaylistHandoffItemV1> fromJson(
        const QJsonObject &obj, QString *errorOut = nullptr,
        PlaylistHandoffHost host = PlaylistHandoffHost::Unspecified
    );
};

struct PlaylistHandoffPlaylistV1 {
    QString id;
    QString title;
    std::optional<QString> description;
    qint64 itemCount = 0;
    qint64 totalBytes = 0;
    QVector<PlaylistHandoffItemV1> items;

    QJsonObject toJson() const;
    void sanitizeTextFields();
    void stripLocalPathsForRelay();
    static std::optional<PlaylistHandoffPlaylistV1> fromJson(
        const QJsonObject &obj, QString *errorOut = nullptr,
        PlaylistHandoffHost host = PlaylistHandoffHost::Unspecified
    );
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

    // In-memory projection only. For wire output use canonicalJsonBytes, which
    // revalidates the current fields and host context before encoding.
    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(
        QString *errorOut = nullptr, PlaylistHandoffHost host = PlaylistHandoffHost::Unspecified
    ) const;
    QString sha256Hex(
        QString *errorOut = nullptr, PlaylistHandoffHost host = PlaylistHandoffHost::Unspecified
    ) const;
    void sanitizeAllTextFields();
    void stripLocalPathsForRelay();
    // Use the byte entry point for untrusted JSON, before duplicate keys can be lost.
    static std::optional<PlaylistHandoffV1> fromJsonBytes(
        const QByteArray &bytes, QString *errorOut = nullptr,
        PlaylistHandoffHost host = PlaylistHandoffHost::Unspecified
    );
    static std::optional<PlaylistHandoffV1> fromJson(
        const QJsonObject &obj, QString *errorOut = nullptr,
        PlaylistHandoffHost host = PlaylistHandoffHost::Unspecified
    );
};

} // namespace OmarchyKit::Crypto
