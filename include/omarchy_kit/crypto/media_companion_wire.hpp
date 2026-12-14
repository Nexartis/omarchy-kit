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

inline constexpr const char *kMediaSidecarSchemaV1 = "omarchy.media-sidecar/v1";
inline constexpr const char *kLinkedPlaylistSchemaV1 = "omarchy.linked-playlist/v1";
inline constexpr const char *kLinkedPlaylistPingSchemaV1 = "omarchy.linked-playlist-ping/v1";
inline constexpr const char *kPlaylistSyncSettingsSchemaV1 = "omarchy.playlist-sync-settings/v1";
inline constexpr const char *kTransferProgressSchemaV1 = "omarchy.transfer-progress/v1";
inline constexpr const char *kScreeningMarkerSchemaV1 = "omarchy.screening-marker/v1";
inline constexpr const char *kLinkedPlaylistItemDekSaltV1 = "omarchy.linked-playlist-item-dek/v1";
inline constexpr int kEpochWrappedItemDekBinaryBytes = 60; // 12B nonce + 32B ciphertext + 16B tag
inline constexpr int kScreeningMarkerNoteMaxChars = 2000;

struct MediaSidecarAssetV1 {
    QString sha256;
    qint64 sizeBytes = 0;
    qint64 durationMs = 0;
    QString mimeType;
    QString title;
    QString createdAt;

    QJsonObject toJson() const;
    static std::optional<MediaSidecarAssetV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct MediaSidecarLineageV1 {
    QString studioApp;
    QString studioVersion;
    QString projectSlug;
    std::optional<QString> takeGroupId;
    std::optional<qint64> takeNumber;
    std::optional<QString> parentSha256;
    std::optional<QString> sourceSessionId;
    std::optional<QString> cubicleThreadId;

    QJsonObject toJson() const;
    static std::optional<MediaSidecarLineageV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct MediaSidecarTechnicalV1 {
    std::optional<qint64> width;
    std::optional<qint64> height;
    std::optional<qint64> fpsNum;
    std::optional<qint64> fpsDen;
    std::optional<QString> videoCodec;
    std::optional<QString> audioCodec;
    std::optional<double> integratedLufs;
    std::optional<double> truePeakDbtp;
    std::optional<double> bpm;
    std::optional<QString> musicalKey;

    QJsonObject toJson() const;
    static std::optional<MediaSidecarTechnicalV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct MediaSidecarProvenanceV1 {
    bool c2paPresent = false;
    std::optional<QString> c2paManifestSha256;
    QString ocmeStatus = QStringLiteral("not_uploaded");
    std::optional<QString> ocmeContentDid;
    std::optional<QString> ocmeMediaDid;
    std::optional<QString> ocmeSplitSheetDid;
    bool shareWithShowrunnersDefault = false;

    QJsonObject toJson() const;
    static std::optional<MediaSidecarProvenanceV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct MediaSidecarWorkflowV1 {
    QString triageState = QStringLiteral("needs_review");
    QStringList tags;
    QStringList crateHints;

    QJsonObject toJson() const;
    static std::optional<MediaSidecarWorkflowV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct MediaSidecarV1 {
    QString schema = QString::fromLatin1(kMediaSidecarSchemaV1);
    int v = 1;
    MediaSidecarAssetV1 asset;
    MediaSidecarLineageV1 lineage;
    MediaSidecarTechnicalV1 technical;
    MediaSidecarProvenanceV1 provenance;
    MediaSidecarWorkflowV1 workflow;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    bool matchesSha256(const QString &expectedSha256, QString *errorOut = nullptr) const;
    static std::optional<MediaSidecarV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct LinkedPlaylistMemberV1 {
    QString kid;
    QString role;
    QString label;
    QString xwingSpkKid;
    QString wrappedEpochDekB64;

    QJsonObject toJson() const;
    static std::optional<LinkedPlaylistMemberV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct LinkedPlaylistVaultRefV1 {
    QString bundleId;
    QString grantUrl;
    QString manifestSha256;
    QString ciphertextMerkleSha256;
    qint64 chunkSizeBytes = 4194304;
    qint64 totalChunks = 1;
    qint64 totalCiphertextBytes = 0;
    QString epochWrappedItemDekB64;
    std::optional<qint64> plaintextTotalBytes;
    std::optional<qint64> payloadOffsetBytes;
    std::optional<qint64> payloadLengthBytes;
    QString mimeType;

    QJsonObject toJson() const;
    static std::optional<LinkedPlaylistVaultRefV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr,
        bool allowLoopbackHttp = false
    );
};

struct LinkedPlaylistItemV1 {
    QString itemId;
    QString orderKey;
    QString addedAt;
    QString addedByKid;
    QString kind; // "vault_blob" | "ocme_did" | "external_url"
    QString title;
    qint64 durationMs = 0;
    std::optional<QString> sha256;
    std::optional<QString> takeGroupId;
    std::optional<qint64> takeNumber;
    QString workflowStatus = QStringLiteral("pending");
    std::optional<LinkedPlaylistVaultRefV1> vaultRef;
    std::optional<QString> ocmeDid;
    std::optional<QString> externalUrl;

    QJsonObject toJson() const;
    static std::optional<LinkedPlaylistItemV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr,
        bool allowLoopbackHttp = false
    );
};

struct LinkedPlaylistTombstoneV1 {
    QString itemId;
    QString deletedAt;
    QString deletedByKid;

    QJsonObject toJson() const;
    static std::optional<LinkedPlaylistTombstoneV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct LinkedPlaylistV1 {
    QString schema = QString::fromLatin1(kLinkedPlaylistSchemaV1);
    int v = 1;
    QString playlistId;
    QString title;
    QString cubiDomain;
    QString domainId;
    qint64 epoch = 1;
    qint64 revision = 1;
    std::optional<QString> parentRevisionSha256;
    QString updatedAt;
    QString authorKid;
    QString syncMode = QStringLiteral("collaborative_append");
    QVector<LinkedPlaylistMemberV1> members;
    QVector<LinkedPlaylistItemV1> items;
    QVector<LinkedPlaylistTombstoneV1> tombstones;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static std::optional<LinkedPlaylistV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr,
        bool allowLoopbackHttp = false
    );
};

struct LinkedPlaylistPingV1 {
    QString schema = QString::fromLatin1(kLinkedPlaylistPingSchemaV1);
    int v = 1;
    QString playlistId;
    qint64 epoch = 1;
    qint64 revision = 1;
    QString manifestBundleId;
    QString grantUrl;
    QString manifestSha256;
    QString updatedAt;
    QString authorKid;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static std::optional<LinkedPlaylistPingV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr,
        bool allowLoopbackHttp = false
    );
};

struct PlaylistSyncAutoFiltersV1 {
    bool latestTakeOnly = true;
    QStringList workflowStatuses;
    std::optional<qint64> maxItemSizeMb;

    QJsonObject toJson() const;
    static std::optional<PlaylistSyncAutoFiltersV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct PlaylistSyncExpandedRulesV1 {
    QString bandwidthProfile = QStringLiteral("unlimited");
    std::optional<double> customMaxMbps;
    int maxParallelChunks = 4;
    PlaylistSyncAutoFiltersV1 autoSyncFilters;
    std::optional<qint64> cacheBudgetBytes;
    QString evictionPolicy = QStringLiteral("lru_unpinned");
    QString meteredNetwork = QStringLiteral("manual_only");
    std::optional<int> retentionTtlDays;

    QJsonObject toJson() const;
    static std::optional<PlaylistSyncExpandedRulesV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct PlaylistSyncSettingsV1 {
    QString schema = QString::fromLatin1(kPlaylistSyncSettingsSchemaV1);
    int v = 1;
    QString playlistId;
    QString mode = QStringLiteral("metadata_only");
    PlaylistSyncExpandedRulesV1 expandedRules;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static PlaylistSyncSettingsV1 defaultForPlaylist(const QString &playlistId);
    static std::optional<PlaylistSyncSettingsV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct TransferProgressItemV1 {
    QString sha256;
    std::optional<QString> bundleId;
    QString state = QStringLiteral("cloud");
    qint64 completedChunks = 0;
    qint64 totalChunks = 0;
    qint64 bytesDownloaded = 0;
    qint64 bytesTotal = 0;
    QString priority = QStringLiteral("background");
    std::optional<QString> errorMessage;

    QJsonObject toJson() const;
    static std::optional<TransferProgressItemV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct TransferProgressV1 {
    QString schema = QString::fromLatin1(kTransferProgressSchemaV1);
    int v = 1;
    QString playlistId;
    QString updatedAt;
    qint64 totalItems = 0;
    qint64 localItems = 0;
    qint64 cloudItems = 0;
    qint64 activeDownloads = 0;
    qint64 aggregateBytesDownloaded = 0;
    qint64 aggregateBytesTotal = 0;
    qint64 speedBytesPerSec = 0;
    std::optional<qint64> etaSeconds;
    bool privacyShieldPaused = false;
    QVector<TransferProgressItemV1> items;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static std::optional<TransferProgressV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct ScreeningMarkerV1 {
    QString schema = QString::fromLatin1(kScreeningMarkerSchemaV1);
    int v = 1;
    QString markerId;
    QString createdAt;
    QString authorKid;
    QString assetSha256;
    std::optional<QString> takeGroupId;
    std::optional<QString> linkedPlaylistId;
    qint64 timecodeMs = 0;
    std::optional<qint64> rangeEndMs;
    QString category = QStringLiteral("general");
    QString verdict = QStringLiteral("note");
    QString note;
    std::optional<QString> targetStudioApp;
    std::optional<QString> cubicleThreadId;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    static std::optional<ScreeningMarkerV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

class MediaCompanionCrypto {
public:
    static QByteArray buildEpochItemDekAadBytes(
        const QString &playlistId,
        qint64 epoch,
        const QString &itemId
    );

    static std::optional<QString> wrapItemDekWithEpochDek(
        const QByteArray &epochDek32,
        const QByteArray &itemDek32,
        const QString &playlistId,
        qint64 epoch,
        const QString &itemId,
        const QByteArray &explicitNonce12 = {},
        QString *errorOut = nullptr
    );

    static std::optional<QByteArray> unwrapItemDekWithEpochDek(
        const QByteArray &epochDek32,
        const QString &wrappedB64,
        const QString &playlistId,
        qint64 epoch,
        const QString &itemId,
        QString *errorOut = nullptr
    );

    // Enforces honest monotonic playlist epoch/revision transitions:
    // - Same playlistId, strictly advancing (epoch, revision)
    // - parentRevisionSha256 binds to prev.sha256Hex()
    // - authorKid must be an active member in prev.members (viewer forbidden;
    //   only owner may mutate members or advance epoch)
    static bool validateManifestTransition(
        const LinkedPlaylistV1 &prev,
        const LinkedPlaylistV1 &next,
        QString *errorOut = nullptr
    );
};

} // namespace OmarchyKit::Crypto
