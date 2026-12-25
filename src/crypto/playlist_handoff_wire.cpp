// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>

#include <cmath>
#include <initializer_list>

namespace OmarchyKit::Crypto {

namespace {

constexpr qint64 kMaxSafeInt = 9007199254740991LL;
constexpr int kMaxCatalogTools = 128;
constexpr int kMaxPendingBannerHandoffs = 64;

bool failErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
    return false;
}

template <typename T>
std::optional<T> failNull(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
    return std::nullopt;
}

bool checkAllowedAndRequiredKeys(
    const QJsonObject &obj,
    std::initializer_list<const char *> requiredKeys,
    std::initializer_list<const char *> optionalKeys,
    const QString &path,
    QString *errorOut
) {
    QSet<QString> allowed;
    allowed.reserve(static_cast<int>(requiredKeys.size() + optionalKeys.size()));
    for (const char *k : requiredKeys) {
        allowed.insert(QString::fromLatin1(k));
    }
    for (const char *k : optionalKeys) {
        allowed.insert(QString::fromLatin1(k));
    }
    for (const QString &k : obj.keys()) {
        if (!allowed.contains(k)) {
            return failErr(errorOut, QStringLiteral("unknown key \"%1\" at %2").arg(k, path));
        }
    }
    for (const char *req : requiredKeys) {
        const QString rk = QString::fromLatin1(req);
        if (!obj.contains(rk)) {
            return failErr(errorOut, QStringLiteral("missing key \"%1\" at %2").arg(rk, path));
        }
    }
    return true;
}

bool readStrictNonEmptyString(
    const QJsonObject &obj,
    const QString &key,
    int maxLen,
    QString &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isString()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be a string").arg(path, key));
    }
    const QString s = v.toString();
    if (s.isEmpty() || s.trimmed().isEmpty() || s.size() > maxLen) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be non-blank (<= %3 chars)").arg(path, key).arg(maxLen));
    }
    out = s;
    return true;
}

bool readStrictStringAllowEmpty(
    const QJsonObject &obj,
    const QString &key,
    int maxLen,
    QString &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isString()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be a string").arg(path, key));
    }
    const QString s = v.toString();
    if (s.size() > maxLen) {
        return failErr(errorOut, QStringLiteral("%1.%2 exceeds max length %3").arg(path, key).arg(maxLen));
    }
    out = s;
    return true;
}

bool readOptionalNonEmptyString(
    const QJsonObject &obj,
    const QString &key,
    int maxLen,
    std::optional<QString> &out,
    const QString &path,
    QString *errorOut
) {
    if (!obj.contains(key) || obj.value(key).isNull()) {
        out = std::nullopt;
        return true;
    }
    QString s;
    if (!readStrictNonEmptyString(obj, key, maxLen, s, path, errorOut)) {
        return false;
    }
    out = s;
    return true;
}

bool readStrictSafeInt(
    const QJsonObject &obj,
    const QString &key,
    qint64 minVal,
    qint64 maxVal,
    qint64 &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isDouble()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be an integer").arg(path, key));
    }
    const double d = v.toDouble();
    if (!std::isfinite(d) || std::trunc(d) != d
        || d < static_cast<double>(minVal)
        || d > static_cast<double>(maxVal)) {
        return failErr(
            errorOut,
            QStringLiteral("%1.%2 out of integer bounds [%3, %4]").arg(path, key).arg(minVal).arg(maxVal)
        );
    }
    out = static_cast<qint64>(d);
    return true;
}

bool readOptionalSafeInt(
    const QJsonObject &obj,
    const QString &key,
    qint64 minVal,
    qint64 maxVal,
    std::optional<qint64> &out,
    const QString &path,
    QString *errorOut
) {
    if (!obj.contains(key) || obj.value(key).isNull()) {
        out = std::nullopt;
        return true;
    }
    qint64 iv = 0;
    if (!readStrictSafeInt(obj, key, minVal, maxVal, iv, path, errorOut)) {
        return false;
    }
    out = iv;
    return true;
}

bool readStrictFiniteDouble(
    const QJsonObject &obj,
    const QString &key,
    double minVal,
    double maxVal,
    double &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isDouble()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be a finite number").arg(path, key));
    }
    const double d = v.toDouble();
    if (!std::isfinite(d) || d < minVal || d > maxVal) {
        return failErr(errorOut, QStringLiteral("%1.%2 out of range").arg(path, key));
    }
    out = d;
    return true;
}

bool readStrictBool(
    const QJsonObject &obj,
    const QString &key,
    bool &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isBool()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be a boolean").arg(path, key));
    }
    out = v.toBool();
    return true;
}

bool readEnumString(
    const QJsonObject &obj,
    const QString &key,
    std::initializer_list<const char *> allowed,
    QString &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isString()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be a string enum").arg(path, key));
    }
    const QString s = v.toString();
    for (const char *a : allowed) {
        if (s == QLatin1String(a)) {
            out = s;
            return true;
        }
    }
    return failErr(errorOut, QStringLiteral("%1.%2 has invalid enum value \"%3\"").arg(path, key, s));
}

bool isValidSha256Hex64(const QString &s) {
    static const QRegularExpression re(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    return re.match(s).hasMatch();
}

bool isValidSlug(const QString &s) {
    static const QRegularExpression re(QStringLiteral("\\A[a-z0-9][a-z0-9._-]{0,63}\\z"));
    return re.match(s).hasMatch();
}

bool isIsoUtcZ(const QString &s) {
    static const QRegularExpression re(
        QStringLiteral("\\A\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,9})?Z\\z")
    );
    if (!re.match(s).hasMatch()) {
        return false;
    }
    const QDateTime dt = QDateTime::fromString(s, Qt::ISODateWithMs);
    if (dt.isValid()) {
        return true;
    }
    return QDateTime::fromString(s, Qt::ISODate).isValid();
}

bool isTargetAppEnum(const QString &s) {
    return s == QLatin1String("squircle")
        || s == QLatin1String("open-creator-studio")
        || s == QLatin1String("showrunner-media-studio")
        || s == QLatin1String("omarchy-rocks");
}

QString sanitizeText(const QString &raw) {
    return Core::PrivacyRedactor::escapeUntrustedTags(raw);
}

QByteArray canonicalizeStruct(const QJsonObject &obj, QString *errorOut) {
    const auto canon = JcsCanonicalizer::canonicalize(obj, errorOut);
    return canon.value_or(QByteArray{});
}

QString sha256Struct(const QJsonObject &obj, QString *errorOut) {
    const QByteArray bytes = canonicalizeStruct(obj, errorOut);
    if (bytes.isEmpty()) {
        return {};
    }
    return sha256Hex(bytes);
}

} // namespace

// ----------------------------------------------------------------------------
// PlaylistHandoffMarkerV1
// ----------------------------------------------------------------------------

QJsonObject PlaylistHandoffMarkerV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("marker_id"), markerId},
        {QStringLiteral("position_ms"), positionMs},
        {QStringLiteral("category"), category},
        {QStringLiteral("verdict"), verdict},
        {QStringLiteral("note"), note},
    };
    if (rangeEndMs.has_value()) {
        obj.insert(QStringLiteral("range_end_ms"), *rangeEndMs);
    }
    return obj;
}

void PlaylistHandoffMarkerV1::sanitizeTextFields() {
    category = sanitizeText(category);
    note = sanitizeText(note);
}

std::optional<PlaylistHandoffMarkerV1> PlaylistHandoffMarkerV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const QString path = QStringLiteral("screening_marker");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"marker_id", "position_ms", "category", "verdict", "note"},
            {"range_end_ms"},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    PlaylistHandoffMarkerV1 m;
    if (!readStrictNonEmptyString(obj, QStringLiteral("marker_id"), 128, m.markerId, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("position_ms"), 0, kMaxSafeInt, m.positionMs, path, errorOut)
        || !readOptionalSafeInt(obj, QStringLiteral("range_end_ms"), 0, kMaxSafeInt, m.rangeEndMs, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("category"), 64, m.category, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("verdict"),
            {"approved", "needs_fix", "rejected", "unreviewed"},
            m.verdict,
            path,
            errorOut
        )
        || !readStrictStringAllowEmpty(obj, QStringLiteral("note"), 2000, m.note, path, errorOut)) {
        return std::nullopt;
    }

    if (m.rangeEndMs.has_value() && *m.rangeEndMs <= m.positionMs) {
        return failNull<PlaylistHandoffMarkerV1>(errorOut, QStringLiteral("screening_marker.range_end_ms must exceed position_ms"));
    }

    m.sanitizeTextFields();
    return m;
}

// ----------------------------------------------------------------------------
// PlaylistHandoffItemV1
// ----------------------------------------------------------------------------

QJsonObject PlaylistHandoffItemV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("asset_sha256"), assetSha256},
        {QStringLiteral("title"), title},
        {QStringLiteral("media_type"), mediaType},
        {QStringLiteral("duration_sec"), durationSec},
        {QStringLiteral("size_bytes"), sizeBytes},
        {QStringLiteral("screening_verdict"), screeningVerdict},
    };
    if (resolution.has_value()) {
        obj.insert(QStringLiteral("resolution"), *resolution);
    }
    if (videoCodec.has_value()) {
        obj.insert(QStringLiteral("video_codec"), *videoCodec);
    }
    if (audioCodec.has_value()) {
        obj.insert(QStringLiteral("audio_codec"), *audioCodec);
    }
    if (localPath.has_value()) {
        obj.insert(QStringLiteral("local_path"), *localPath);
    }
    if (sidecarPath.has_value()) {
        obj.insert(QStringLiteral("sidecar_path"), *sidecarPath);
    }
    if (inMs.has_value()) {
        obj.insert(QStringLiteral("in_ms"), *inMs);
    }
    if (outMs.has_value()) {
        obj.insert(QStringLiteral("out_ms"), *outMs);
    }
    QJsonArray markersArr;
    for (const auto &mk : screeningMarkers) {
        markersArr.append(mk.toJson());
    }
    obj.insert(QStringLiteral("screening_markers"), markersArr);
    return obj;
}

void PlaylistHandoffItemV1::sanitizeTextFields() {
    title = sanitizeText(title);
    for (auto &mk : screeningMarkers) {
        mk.sanitizeTextFields();
    }
}

void PlaylistHandoffItemV1::stripLocalPathsForRelay() {
    localPath = std::nullopt;
    sidecarPath = std::nullopt;
}

std::optional<PlaylistHandoffItemV1> PlaylistHandoffItemV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const QString path = QStringLiteral("playlist_handoff_item");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"asset_sha256", "title", "media_type", "duration_sec", "size_bytes", "screening_verdict"},
            {
                "resolution",
                "video_codec",
                "audio_codec",
                "local_path",
                "sidecar_path",
                "in_ms",
                "out_ms",
                "screening_markers",
            },
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    PlaylistHandoffItemV1 item;
    if (!readStrictNonEmptyString(obj, QStringLiteral("asset_sha256"), 64, item.assetSha256, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("title"), 512, item.title, path, errorOut)
        || !readEnumString(obj, QStringLiteral("media_type"), {"video", "audio", "image"}, item.mediaType, path, errorOut)
        || !readStrictFiniteDouble(obj, QStringLiteral("duration_sec"), 0.0, 8640000.0, item.durationSec, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("resolution"), 64, item.resolution, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("video_codec"), 64, item.videoCodec, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("audio_codec"), 64, item.audioCodec, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("size_bytes"), 0, kMaxSafeInt, item.sizeBytes, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("local_path"), 1024, item.localPath, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("sidecar_path"), 1024, item.sidecarPath, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("screening_verdict"),
            {"approved", "needs_fix", "rejected", "unreviewed"},
            item.screeningVerdict,
            path,
            errorOut
        )
        || !readOptionalSafeInt(obj, QStringLiteral("in_ms"), 0, kMaxSafeInt, item.inMs, path, errorOut)
        || !readOptionalSafeInt(obj, QStringLiteral("out_ms"), 0, kMaxSafeInt, item.outMs, path, errorOut)) {
        return std::nullopt;
    }

    if (!isValidSha256Hex64(item.assetSha256)) {
        return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("playlist_handoff_item.asset_sha256 must be 64 lowercase hex chars"));
    }
    if (item.inMs.has_value() && item.outMs.has_value() && *item.outMs < *item.inMs) {
        return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("playlist_handoff_item.out_ms must be >= in_ms"));
    }

    if (obj.contains(QStringLiteral("screening_markers")) && !obj.value(QStringLiteral("screening_markers")).isNull()) {
        const QJsonValue mv = obj.value(QStringLiteral("screening_markers"));
        if (!mv.isArray()) {
            return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("playlist_handoff_item.screening_markers must be an array"));
        }
        const QJsonArray arr = mv.toArray();
        if (arr.size() > kPlaylistHandoffMaxMarkersPerItem) {
            return failNull<PlaylistHandoffItemV1>(
                errorOut,
                QStringLiteral("playlist_handoff_item.screening_markers exceeds max %1").arg(kPlaylistHandoffMaxMarkersPerItem)
            );
        }
        item.screeningMarkers.reserve(arr.size());
        for (const QJsonValue &entry : arr) {
            if (!entry.isObject()) {
                return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("screening_markers entry must be an object"));
            }
            const auto mk = PlaylistHandoffMarkerV1::fromJson(entry.toObject(), errorOut);
            if (!mk.has_value()) {
                return std::nullopt;
            }
            item.screeningMarkers.append(*mk);
        }
    }

    item.sanitizeTextFields();
    return item;
}

// ----------------------------------------------------------------------------
// PlaylistHandoffPlaylistV1
// ----------------------------------------------------------------------------

QJsonObject PlaylistHandoffPlaylistV1::toJson() const {
    QJsonArray itemsArr;
    for (const auto &it : items) {
        itemsArr.append(it.toJson());
    }
    return QJsonObject{
        {QStringLiteral("id"), id},
        {QStringLiteral("title"), title},
        {QStringLiteral("description"), description},
        {QStringLiteral("item_count"), itemCount},
        {QStringLiteral("total_bytes"), totalBytes},
        {QStringLiteral("items"), itemsArr},
    };
}

void PlaylistHandoffPlaylistV1::sanitizeTextFields() {
    title = sanitizeText(title);
    description = sanitizeText(description);
    for (auto &it : items) {
        it.sanitizeTextFields();
    }
}

void PlaylistHandoffPlaylistV1::stripLocalPathsForRelay() {
    for (auto &it : items) {
        it.stripLocalPathsForRelay();
    }
}

std::optional<PlaylistHandoffPlaylistV1> PlaylistHandoffPlaylistV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const QString path = QStringLiteral("playlist_handoff.playlist");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"id", "title", "item_count", "total_bytes", "items"},
            {"description"},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    PlaylistHandoffPlaylistV1 pl;
    if (!readStrictNonEmptyString(obj, QStringLiteral("id"), 128, pl.id, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("title"), 512, pl.title, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("item_count"), 0, kPlaylistHandoffMaxItems, pl.itemCount, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_bytes"), 0, kMaxSafeInt, pl.totalBytes, path, errorOut)) {
        return std::nullopt;
    }

    if (obj.contains(QStringLiteral("description")) && !obj.value(QStringLiteral("description")).isNull()) {
        if (!readStrictStringAllowEmpty(obj, QStringLiteral("description"), 2048, pl.description, path, errorOut)) {
            return std::nullopt;
        }
    }

    const QJsonValue iv = obj.value(QStringLiteral("items"));
    if (!iv.isArray()) {
        return failNull<PlaylistHandoffPlaylistV1>(errorOut, QStringLiteral("playlist.items must be an array"));
    }
    const QJsonArray arr = iv.toArray();
    if (arr.size() > kPlaylistHandoffMaxItems) {
        return failNull<PlaylistHandoffPlaylistV1>(
            errorOut,
            QStringLiteral("playlist.items exceeds max %1").arg(kPlaylistHandoffMaxItems)
        );
    }
    if (pl.itemCount != arr.size()) {
        return failNull<PlaylistHandoffPlaylistV1>(
            errorOut,
            QStringLiteral("playlist.item_count (%1) does not match items length (%2)").arg(pl.itemCount).arg(arr.size())
        );
    }

    pl.items.reserve(arr.size());
    for (const QJsonValue &entry : arr) {
        if (!entry.isObject()) {
            return failNull<PlaylistHandoffPlaylistV1>(errorOut, QStringLiteral("playlist.items entry must be an object"));
        }
        const auto item = PlaylistHandoffItemV1::fromJson(entry.toObject(), errorOut);
        if (!item.has_value()) {
            return std::nullopt;
        }
        pl.items.append(*item);
    }

    pl.sanitizeTextFields();
    return pl;
}

// ----------------------------------------------------------------------------
// PlaylistHandoffV1
// ----------------------------------------------------------------------------

QJsonObject PlaylistHandoffV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("schema_version"), schemaVersion},
        {QStringLiteral("handoff_id"), handoffId},
        {QStringLiteral("idempotency_key"), idempotencyKey},
        {QStringLiteral("created_at_utc"), createdAtUtc},
        {QStringLiteral("source_app"), sourceApp},
        {QStringLiteral("source_agent"), sourceAgent},
        {QStringLiteral("target_app"), targetApp},
        {QStringLiteral("target_agent"), targetAgent},
        {QStringLiteral("specialist_intent"), specialistIntent},
        {QStringLiteral("intent_brief"), intentBrief},
        {QStringLiteral("playlist"), playlist.toJson()},
    };
    if (targetDestination.has_value()) {
        obj.insert(QStringLiteral("target_destination"), *targetDestination);
    }
    if (cubicleThreadId.has_value()) {
        obj.insert(QStringLiteral("cubicle_thread_id"), *cubicleThreadId);
    }
    if (handoverUri.has_value()) {
        obj.insert(QStringLiteral("handover_uri"), *handoverUri);
    }
    return obj;
}

QByteArray PlaylistHandoffV1::canonicalJsonBytes(QString *errorOut) const {
    return canonicalizeStruct(toJson(), errorOut);
}

QString PlaylistHandoffV1::sha256Hex(QString *errorOut) const {
    return sha256Struct(toJson(), errorOut);
}

void PlaylistHandoffV1::sanitizeAllTextFields() {
    sourceAgent = sanitizeText(sourceAgent);
    targetAgent = sanitizeText(targetAgent);
    intentBrief = sanitizeText(intentBrief);
    if (targetDestination.has_value()) {
        targetDestination = sanitizeText(*targetDestination);
    }
    playlist.sanitizeTextFields();
}

void PlaylistHandoffV1::stripLocalPathsForRelay() {
    playlist.stripLocalPathsForRelay();
}

std::optional<PlaylistHandoffV1> PlaylistHandoffV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    // Reject-on-oversize before deep parsing.
    const qsizetype rawBytes = QJsonDocument(obj).toJson(QJsonDocument::Compact).size();
    if (rawBytes > kPlaylistHandoffMaxBytes) {
        return failNull<PlaylistHandoffV1>(
            errorOut,
            QStringLiteral("playlist_handoff serialized size %1 exceeds max %2 bytes")
                .arg(rawBytes)
                .arg(kPlaylistHandoffMaxBytes)
        );
    }

    const QString path = QStringLiteral("playlist_handoff");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {
                "schema_version",
                "handoff_id",
                "idempotency_key",
                "created_at_utc",
                "source_app",
                "source_agent",
                "target_app",
                "target_agent",
                "specialist_intent",
                "intent_brief",
                "playlist",
            },
            {"target_destination", "cubicle_thread_id", "handover_uri"},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    PlaylistHandoffV1 h;
    if (!readStrictNonEmptyString(obj, QStringLiteral("schema_version"), 64, h.schemaVersion, path, errorOut)
        || h.schemaVersion != QLatin1String(kPlaylistHandoffSchemaV1)) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.schema_version mismatch"));
    }

    if (!readStrictNonEmptyString(obj, QStringLiteral("handoff_id"), 128, h.handoffId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("idempotency_key"), 128, h.idempotencyKey, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("created_at_utc"), 64, h.createdAtUtc, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("source_app"), 64, h.sourceApp, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("source_agent"), 128, h.sourceAgent, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("target_app"),
            {"squircle", "open-creator-studio", "showrunner-media-studio", "omarchy-rocks"},
            h.targetApp,
            path,
            errorOut
        )
        || !readStrictNonEmptyString(obj, QStringLiteral("target_agent"), 128, h.targetAgent, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("specialist_intent"),
            {
                "master_video_dj_set",
                "trim_and_bumper",
                "generate_visuals_and_covers",
                "prepare_creator_upload",
                "assemble_show_wheel",
                "custom_review",
            },
            h.specialistIntent,
            path,
            errorOut
        )
        || !readStrictStringAllowEmpty(obj, QStringLiteral("intent_brief"), kIntentBriefMaxChars, h.intentBrief, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("target_destination"), 512, h.targetDestination, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("cubicle_thread_id"), 128, h.cubicleThreadId, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("handover_uri"), 512, h.handoverUri, path, errorOut)) {
        return std::nullopt;
    }

    if (!isIsoUtcZ(h.createdAtUtc)) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.created_at_utc must be ISO-8601 UTC ending in Z"));
    }
    if (!isValidSlug(h.sourceApp)) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.source_app must be a valid app slug"));
    }

    const QJsonValue plVal = obj.value(QStringLiteral("playlist"));
    if (!plVal.isObject()) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.playlist must be an object"));
    }
    const auto pl = PlaylistHandoffPlaylistV1::fromJson(plVal.toObject(), errorOut);
    if (!pl.has_value()) {
        return std::nullopt;
    }
    h.playlist = *pl;
    h.sanitizeAllTextFields();

    const qsizetype sanitizedBytes = QJsonDocument(h.toJson()).toJson(QJsonDocument::Compact).size();
    if (sanitizedBytes > kPlaylistHandoffMaxBytes) {
        return failNull<PlaylistHandoffV1>(
            errorOut,
            QStringLiteral("sanitized playlist_handoff serialized size %1 exceeds max %2 bytes")
                .arg(sanitizedBytes)
                .arg(kPlaylistHandoffMaxBytes)
        );
    }

    return h;
}

// ----------------------------------------------------------------------------
// AgentCollabCommunicationV1 & AgentCollabProfileV1
// ----------------------------------------------------------------------------

QJsonObject AgentCollabCommunicationV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("technical_depth"), technicalDepth},
        {QStringLiteral("detail_level"), detailLevel},
        {QStringLiteral("evidence_detail"), evidenceDetail},
        {QStringLiteral("tone"), tone},
        {QStringLiteral("action_style"), actionStyle},
    };
}

std::optional<AgentCollabCommunicationV1> AgentCollabCommunicationV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const QString path = QStringLiteral("agent_collab_profile.communication");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"technical_depth", "detail_level", "evidence_detail", "tone", "action_style"},
            {},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    AgentCollabCommunicationV1 c;
    if (!readStrictNonEmptyString(obj, QStringLiteral("technical_depth"), 64, c.technicalDepth, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("detail_level"), 64, c.detailLevel, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("evidence_detail"), 64, c.evidenceDetail, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("tone"), 64, c.tone, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("action_style"), 64, c.actionStyle, path, errorOut)) {
        return std::nullopt;
    }
    c.technicalDepth = sanitizeText(c.technicalDepth);
    c.detailLevel = sanitizeText(c.detailLevel);
    c.evidenceDetail = sanitizeText(c.evidenceDetail);
    c.tone = sanitizeText(c.tone);
    c.actionStyle = sanitizeText(c.actionStyle);
    return c;
}

QJsonObject AgentCollabProfileV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("schema_version"), schemaVersion},
        {QStringLiteral("app_id"), appId},
        {QStringLiteral("persona_id"), personaId},
        {QStringLiteral("persona_label"), personaLabel},
        {QStringLiteral("role_preset"), rolePreset},
        {QStringLiteral("autonomy_level"), autonomyLevel},
        {QStringLiteral("privacy_level"), privacyLevel},
        {QStringLiteral("receipt_depth"), receiptDepth},
        {QStringLiteral("harness_id"), harnessId},
        {QStringLiteral("model_id"), modelId},
        {QStringLiteral("reasoning_effort"), reasoningEffort},
        {QStringLiteral("communication"), communication.toJson()},
        {QStringLiteral("custom_instructions"), customInstructions},
        {QStringLiteral("workspace_overrides"), workspaceOverrides},
    };
}

QByteArray AgentCollabProfileV1::canonicalJsonBytes(QString *errorOut) const {
    return canonicalizeStruct(toJson(), errorOut);
}

QString AgentCollabProfileV1::sha256Hex(QString *errorOut) const {
    return sha256Struct(toJson(), errorOut);
}

AgentCollabProfileV1 AgentCollabProfileV1::defaultForApp(const QString &appId) {
    AgentCollabProfileV1 p;
    const QString norm = appId.trimmed().toLower();
    p.appId = isValidSlug(norm) ? norm : QStringLiteral("omarchy-app");
    if (p.appId == QLatin1String("squircle")) {
        p.personaId = QStringLiteral("nabu-mastering");
        p.personaLabel = QStringLiteral("Nabu · Mastering & Release Engineer");
        p.rolePreset = QStringLiteral("mastering_engineer");
    } else if (p.appId == QLatin1String("omarchy-rocks")) {
        p.personaId = QStringLiteral("bezz-curator");
        p.personaLabel = QStringLiteral("Bezz · Discovery & Screening Curator");
        p.rolePreset = QStringLiteral("curator");
    } else if (p.appId == QLatin1String("open-creator-studio")) {
        p.personaId = QStringLiteral("kora-director");
        p.personaLabel = QStringLiteral("Kora · Creative Director");
        p.rolePreset = QStringLiteral("creative_director");
    } else if (p.appId == QLatin1String("showrunner-media-studio")) {
        p.personaId = QStringLiteral("soren-showrunner");
        p.personaLabel = QStringLiteral("Soren · Broadcast Showrunner");
        p.rolePreset = QStringLiteral("showrunner");
    } else {
        p.personaId = p.appId + QStringLiteral("-operator");
        p.personaLabel = QStringLiteral("Operator Collaborator");
        p.rolePreset = QStringLiteral("operator");
    }
    return p;
}

std::optional<AgentCollabProfileV1> AgentCollabProfileV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const qsizetype rawBytes = QJsonDocument(obj).toJson(QJsonDocument::Compact).size();
    if (rawBytes > kPlaylistHandoffMaxBytes) {
        return failNull<AgentCollabProfileV1>(errorOut, QStringLiteral("agent_collab_profile exceeds 65536 bytes"));
    }

    const QString path = QStringLiteral("agent_collab_profile");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {
                "schema_version",
                "app_id",
                "persona_id",
                "persona_label",
                "role_preset",
                "autonomy_level",
                "privacy_level",
                "receipt_depth",
                "harness_id",
                "model_id",
                "reasoning_effort",
                "communication",
                "custom_instructions",
                "workspace_overrides",
            },
            {},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    AgentCollabProfileV1 p;
    if (!readStrictNonEmptyString(obj, QStringLiteral("schema_version"), 64, p.schemaVersion, path, errorOut)
        || p.schemaVersion != QLatin1String(kAgentCollabProfileSchemaV1)) {
        return failNull<AgentCollabProfileV1>(errorOut, QStringLiteral("agent_collab_profile.schema_version mismatch"));
    }

    if (!readStrictNonEmptyString(obj, QStringLiteral("app_id"), 64, p.appId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("persona_id"), 128, p.personaId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("persona_label"), 256, p.personaLabel, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("role_preset"),
            {"curator", "mastering_engineer", "creative_director", "showrunner", "reviewer", "operator", "custom"},
            p.rolePreset,
            path,
            errorOut
        )
        || !readEnumString(
            obj,
            QStringLiteral("autonomy_level"),
            {"observe", "codrive", "autopilot"},
            p.autonomyLevel,
            path,
            errorOut
        )
        || !readEnumString(
            obj,
            QStringLiteral("privacy_level"),
            {"strict", "standard", "permissive"},
            p.privacyLevel,
            path,
            errorOut
        )
        || !readEnumString(obj, QStringLiteral("receipt_depth"), {"L1", "L2", "L3"}, p.receiptDepth, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("harness_id"), 128, p.harnessId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("model_id"), 128, p.modelId, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("reasoning_effort"),
            {"low", "medium", "high", "xhigh"},
            p.reasoningEffort,
            path,
            errorOut
        )
        || !readStrictStringAllowEmpty(
            obj,
            QStringLiteral("custom_instructions"),
            kCustomInstructionsMaxChars,
            p.customInstructions,
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    if (!isValidSlug(p.appId)) {
        return failNull<AgentCollabProfileV1>(errorOut, QStringLiteral("agent_collab_profile.app_id must be a valid slug"));
    }

    const QJsonValue commVal = obj.value(QStringLiteral("communication"));
    if (!commVal.isObject()) {
        return failNull<AgentCollabProfileV1>(errorOut, QStringLiteral("agent_collab_profile.communication must be an object"));
    }
    const auto comm = AgentCollabCommunicationV1::fromJson(commVal.toObject(), errorOut);
    if (!comm.has_value()) {
        return std::nullopt;
    }
    p.communication = *comm;

    const QJsonValue woVal = obj.value(QStringLiteral("workspace_overrides"));
    if (!woVal.isObject()) {
        return failNull<AgentCollabProfileV1>(errorOut, QStringLiteral("agent_collab_profile.workspace_overrides must be an object"));
    }
    p.workspaceOverrides = woVal.toObject();

    p.personaLabel = sanitizeText(p.personaLabel);
    p.customInstructions = sanitizeText(p.customInstructions);
    return p;
}

// ----------------------------------------------------------------------------
// ToolbenchToolV1 & ToolbenchCatalogV1
// ----------------------------------------------------------------------------

QJsonObject ToolbenchToolV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("name"), name},
        {QStringLiteral("label"), label},
        {QStringLiteral("group"), group},
        {QStringLiteral("description"), description},
        {QStringLiteral("risk_tier"), riskTier},
        {QStringLiteral("supports_dry_run"), supportsDryRun},
        {QStringLiteral("enabled"), enabled},
        {QStringLiteral("taint_blocked"), taintBlocked},
    };
}

std::optional<ToolbenchToolV1> ToolbenchToolV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const QString path = QStringLiteral("toolbench_tool");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"name", "label", "group", "description", "risk_tier", "supports_dry_run", "enabled", "taint_blocked"},
            {},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    ToolbenchToolV1 t;
    if (!readStrictNonEmptyString(obj, QStringLiteral("name"), 128, t.name, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("label"), 256, t.label, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("group"), 64, t.group, path, errorOut)
        || !readStrictStringAllowEmpty(obj, QStringLiteral("description"), 1024, t.description, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("risk_tier"),
            {"read", "write", "publish", "system"},
            t.riskTier,
            path,
            errorOut
        )
        || !readStrictBool(obj, QStringLiteral("supports_dry_run"), t.supportsDryRun, path, errorOut)
        || !readStrictBool(obj, QStringLiteral("enabled"), t.enabled, path, errorOut)
        || !readStrictBool(obj, QStringLiteral("taint_blocked"), t.taintBlocked, path, errorOut)) {
        return std::nullopt;
    }
    t.label = sanitizeText(t.label);
    t.group = sanitizeText(t.group);
    t.description = sanitizeText(t.description);
    return t;
}

QJsonObject ToolbenchCatalogV1::toJson() const {
    QJsonArray arr;
    for (const auto &t : tools) {
        arr.append(t.toJson());
    }
    return QJsonObject{
        {QStringLiteral("schema_version"), schemaVersion},
        {QStringLiteral("app_id"), appId},
        {QStringLiteral("agent_id"), agentId},
        {QStringLiteral("specialty_title"), specialtyTitle},
        {QStringLiteral("tools"), arr},
    };
}

QByteArray ToolbenchCatalogV1::canonicalJsonBytes(QString *errorOut) const {
    return canonicalizeStruct(toJson(), errorOut);
}

QString ToolbenchCatalogV1::sha256Hex(QString *errorOut) const {
    return sha256Struct(toJson(), errorOut);
}

std::optional<ToolbenchCatalogV1> ToolbenchCatalogV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const qsizetype rawBytes = QJsonDocument(obj).toJson(QJsonDocument::Compact).size();
    if (rawBytes > kPlaylistHandoffMaxBytes) {
        return failNull<ToolbenchCatalogV1>(errorOut, QStringLiteral("toolbench_catalog exceeds 65536 bytes"));
    }

    const QString path = QStringLiteral("toolbench_catalog");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"schema_version", "app_id", "agent_id", "specialty_title", "tools"},
            {},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    ToolbenchCatalogV1 c;
    if (!readStrictNonEmptyString(obj, QStringLiteral("schema_version"), 64, c.schemaVersion, path, errorOut)
        || c.schemaVersion != QLatin1String(kToolbenchCatalogSchemaV1)) {
        return failNull<ToolbenchCatalogV1>(errorOut, QStringLiteral("toolbench_catalog.schema_version mismatch"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("app_id"), 64, c.appId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("agent_id"), 128, c.agentId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("specialty_title"), 256, c.specialtyTitle, path, errorOut)) {
        return std::nullopt;
    }
    if (!isValidSlug(c.appId)) {
        return failNull<ToolbenchCatalogV1>(errorOut, QStringLiteral("toolbench_catalog.app_id must be a valid slug"));
    }

    const QJsonValue tv = obj.value(QStringLiteral("tools"));
    if (!tv.isArray()) {
        return failNull<ToolbenchCatalogV1>(errorOut, QStringLiteral("toolbench_catalog.tools must be an array"));
    }
    const QJsonArray arr = tv.toArray();
    if (arr.size() > kMaxCatalogTools) {
        return failNull<ToolbenchCatalogV1>(errorOut, QStringLiteral("toolbench_catalog.tools exceeds max count"));
    }
    c.tools.reserve(arr.size());
    for (const QJsonValue &entry : arr) {
        if (!entry.isObject()) {
            return failNull<ToolbenchCatalogV1>(errorOut, QStringLiteral("toolbench_catalog.tools entry must be an object"));
        }
        const auto tool = ToolbenchToolV1::fromJson(entry.toObject(), errorOut);
        if (!tool.has_value()) {
            return std::nullopt;
        }
        c.tools.append(*tool);
    }

    c.agentId = sanitizeText(c.agentId);
    c.specialtyTitle = sanitizeText(c.specialtyTitle);
    return c;
}

// ----------------------------------------------------------------------------
// CubiclePendingHandoffSummaryV1 & CubicleThreadBannerV1
// ----------------------------------------------------------------------------

QJsonObject CubiclePendingHandoffSummaryV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("handoff_id"), handoffId},
        {QStringLiteral("source_app"), sourceApp},
        {QStringLiteral("source_agent"), sourceAgent},
        {QStringLiteral("playlist_title"), playlistTitle},
        {QStringLiteral("item_count"), itemCount},
        {QStringLiteral("total_bytes"), totalBytes},
        {QStringLiteral("specialist_intent"), specialistIntent},
        {QStringLiteral("untrusted"), untrusted},
    };
    if (handoverUri.has_value()) {
        obj.insert(QStringLiteral("handover_uri"), *handoverUri);
    }
    return obj;
}

std::optional<CubiclePendingHandoffSummaryV1> CubiclePendingHandoffSummaryV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const QString path = QStringLiteral("cubicle_pending_handoff");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {
                "handoff_id",
                "source_app",
                "source_agent",
                "playlist_title",
                "item_count",
                "total_bytes",
                "specialist_intent",
                "untrusted",
            },
            {"handover_uri"},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    CubiclePendingHandoffSummaryV1 s;
    if (!readStrictNonEmptyString(obj, QStringLiteral("handoff_id"), 128, s.handoffId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("source_app"), 64, s.sourceApp, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("source_agent"), 128, s.sourceAgent, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("playlist_title"), 512, s.playlistTitle, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("item_count"), 0, kPlaylistHandoffMaxItems, s.itemCount, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_bytes"), 0, kMaxSafeInt, s.totalBytes, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("specialist_intent"),
            {
                "master_video_dj_set",
                "trim_and_bumper",
                "generate_visuals_and_covers",
                "prepare_creator_upload",
                "assemble_show_wheel",
                "custom_review",
            },
            s.specialistIntent,
            path,
            errorOut
        )
        || !readStrictBool(obj, QStringLiteral("untrusted"), s.untrusted, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("handover_uri"), 512, s.handoverUri, path, errorOut)) {
        return std::nullopt;
    }
    if (!isValidSlug(s.sourceApp) && !isTargetAppEnum(s.sourceApp)) {
        return failNull<CubiclePendingHandoffSummaryV1>(errorOut, QStringLiteral("cubicle_pending_handoff.source_app invalid"));
    }
    s.sourceAgent = sanitizeText(s.sourceAgent);
    s.playlistTitle = sanitizeText(s.playlistTitle);
    return s;
}

QJsonObject CubicleThreadBannerV1::toJson() const {
    QJsonArray arr;
    for (const auto &h : pendingHandoffs) {
        arr.append(h.toJson());
    }
    return QJsonObject{
        {QStringLiteral("schema_version"), schemaVersion},
        {QStringLiteral("thread_id"), threadId},
        {QStringLiteral("context_slug"), contextSlug},
        {QStringLiteral("attention_level"), attentionLevel},
        {QStringLiteral("privacy_tier"), privacyTier},
        {QStringLiteral("pending_handoffs"), arr},
    };
}

QByteArray CubicleThreadBannerV1::canonicalJsonBytes(QString *errorOut) const {
    return canonicalizeStruct(toJson(), errorOut);
}

QString CubicleThreadBannerV1::sha256Hex(QString *errorOut) const {
    return sha256Struct(toJson(), errorOut);
}

std::optional<CubicleThreadBannerV1> CubicleThreadBannerV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const qsizetype rawBytes = QJsonDocument(obj).toJson(QJsonDocument::Compact).size();
    if (rawBytes > kPlaylistHandoffMaxBytes) {
        return failNull<CubicleThreadBannerV1>(errorOut, QStringLiteral("cubicle_thread_banner exceeds 65536 bytes"));
    }

    const QString path = QStringLiteral("cubicle_thread_banner");
    if (!checkAllowedAndRequiredKeys(
            obj,
            {"schema_version", "thread_id", "context_slug", "attention_level", "privacy_tier", "pending_handoffs"},
            {},
            path,
            errorOut
        )) {
        return std::nullopt;
    }

    CubicleThreadBannerV1 b;
    if (!readStrictNonEmptyString(obj, QStringLiteral("schema_version"), 64, b.schemaVersion, path, errorOut)
        || b.schemaVersion != QLatin1String(kCubicleThreadBannerSchemaV1)) {
        return failNull<CubicleThreadBannerV1>(errorOut, QStringLiteral("cubicle_thread_banner.schema_version mismatch"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("thread_id"), 128, b.threadId, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("context_slug"), 64, b.contextSlug, path, errorOut)
        || !readEnumString(obj, QStringLiteral("attention_level"), {"T0", "T1", "T2", "T3"}, b.attentionLevel, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("privacy_tier"),
            {"standard", "confidential", "local_only"},
            b.privacyTier,
            path,
            errorOut
        )) {
        return std::nullopt;
    }
    if (!isValidSlug(b.contextSlug)) {
        return failNull<CubicleThreadBannerV1>(errorOut, QStringLiteral("cubicle_thread_banner.context_slug must be a valid slug"));
    }

    const QJsonValue phVal = obj.value(QStringLiteral("pending_handoffs"));
    if (!phVal.isArray()) {
        return failNull<CubicleThreadBannerV1>(errorOut, QStringLiteral("cubicle_thread_banner.pending_handoffs must be an array"));
    }
    const QJsonArray arr = phVal.toArray();
    if (arr.size() > kMaxPendingBannerHandoffs) {
        return failNull<CubicleThreadBannerV1>(errorOut, QStringLiteral("cubicle_thread_banner.pending_handoffs exceeds max count"));
    }
    b.pendingHandoffs.reserve(arr.size());
    for (const QJsonValue &entry : arr) {
        if (!entry.isObject()) {
            return failNull<CubicleThreadBannerV1>(errorOut, QStringLiteral("pending_handoffs entry must be an object"));
        }
        const auto summary = CubiclePendingHandoffSummaryV1::fromJson(entry.toObject(), errorOut);
        if (!summary.has_value()) {
            return std::nullopt;
        }
        b.pendingHandoffs.append(*summary);
    }

    return b;
}

} // namespace OmarchyKit::Crypto
