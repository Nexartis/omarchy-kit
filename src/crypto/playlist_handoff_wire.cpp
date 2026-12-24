// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDate>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

#include <cmath>
#include <initializer_list>

namespace OmarchyKit::Crypto {

namespace {

constexpr qint64 kMaxSafeInt = 9007199254740991LL;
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
            return failErr(errorOut, QStringLiteral("unknown key at %1").arg(path));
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
    if (!obj.contains(key)) {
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
    if (!obj.contains(key)) {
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
    return failErr(errorOut, QStringLiteral("%1.%2 has invalid enum value").arg(path, key));
}

bool isValidSha256Hex64(const QString &s) {
    static const QRegularExpression re(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    return re.match(s).hasMatch();
}

bool isIsoUtcZ(const QString &s) {
    static const QRegularExpression re(
        QStringLiteral(R"(\A(\d{4})-(\d{2})-(\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?Z\z)")
    );
    const auto match = re.match(s);
    if (!match.hasMatch()) return false;
    // ISO year 0000 is 1 BCE in QDate. Validate the date without rounding fractional seconds.
    const int year = match.captured(1).toInt();
    return QDate::isValid(year == 0 ? -1 : year, match.captured(2).toInt(), match.captured(3).toInt());
}

bool isIdentifier(const QString &s) {
    static const QRegularExpression re(QStringLiteral(R"(\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\z)"));
    return re.match(s).hasMatch();
}

bool readIdentifier(const QJsonObject &obj, const QString &key, int limit, QString &out,
                    const QString &path, QString *errorOut) {
    if (!readStrictNonEmptyString(obj, key, limit, out, path, errorOut)) return false;
    return isIdentifier(out) || failErr(errorOut, QStringLiteral("%1.%2 invalid identifier").arg(path, key));
}

bool hasInvalidControls(const QString &value, bool multiline = false) {
    if (!value.isValidUtf16()) return true;
    for (const QChar c : value) {
        const auto code = c.unicode();
        if (multiline && (code == 9 || code == 10 || code == 13)) continue;
        if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
    }
    return false;
}

// The v1 wire contract strips the entire U+2060..U+206F range and handles nested
// delimiters independently. Keep those rules scoped to playlist receipts.
QString stripPlaylistControls(const QString &value) {
    static const QRegularExpression extra(QStringLiteral("[\u2060-\u206f]"));
    return Core::PrivacyRedactor::stripInvisibleControls(value).remove(extra);
}

QString sanitizePlaylistText(const QString &value) {
    static const QRegularExpression closed(
        QStringLiteral(R"(<(?:[\s\p{Z}]*(/))?[\s\p{Z}]*untrusted\b([^<>]*)>)"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression fragment(
        QStringLiteral(R"(<(?:[\s\p{Z}]*(/))?[\s\p{Z}]*untrusted\b)"),
        QRegularExpression::CaseInsensitiveOption);
    return stripPlaylistControls(value)
        .replace(closed, QStringLiteral("&lt;\\1untrusted\\2&gt;"))
        .replace(fragment, QStringLiteral("&lt;\\1untrusted"));
}

bool readPlaylistText(const QJsonObject &obj, const QString &key, int limit, QString &out,
                      const QString &path, QString *errorOut) {
    if (!readStrictStringAllowEmpty(obj, key, limit, out, path, errorOut)) return false;
    const bool title = key == QLatin1String("title");
    if (hasInvalidControls(out, !title)) {
        return failErr(errorOut, QStringLiteral("%1.%2 disallowed control characters").arg(path, key));
    }
    out = sanitizePlaylistText(out);
    if (out.size() > limit || (title && out.trimmed().isEmpty())) {
        return failErr(errorOut, QStringLiteral("%1.%2 invalid sanitized length").arg(path, key));
    }
    return true;
}

bool readLocalPath(const QJsonObject &obj, const QString &key, std::optional<QString> &out,
                   PlaylistHandoffHost host, const QString &path, QString *errorOut) {
    if (!obj.contains(key)) return true;
    if (host != PlaylistHandoffHost::SameHost) {
        return failErr(errorOut, QStringLiteral("%1.%2 requires explicit same-host context").arg(path, key));
    }
    if (!readOptionalNonEmptyString(obj, key, 1024, out, path, errorOut)) return false;
    static const QRegularExpression invalid(QStringLiteral(R"([\\<>]|/(?:\.{0,2})(?:/|\z))"));
    if (!out->startsWith(QLatin1Char('/')) || invalid.match(*out).hasMatch()
        || hasInvalidControls(*out) || stripPlaylistControls(*out) != *out) {
        return failErr(errorOut, QStringLiteral("%1.%2 invalid absolute local path").arg(path, key));
    }
    return true;
}

bool isValidDestination(const QString &raw) {
    static const QRegularExpression start(QStringLiteral(R"(\Ahttps://[a-z0-9])"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression invalid(QStringLiteral(R"([\s\p{Z}\\<>@])"));
    if (hasInvalidControls(raw) || !start.match(raw).hasMatch() || invalid.match(raw).hasMatch()
        || stripPlaylistControls(raw) != raw) return false;
    // Parse as metadata only. Never resolve, open or rewrite the URL.
    const QUrl url(raw, QUrl::StrictMode);
    return url.isValid() && !url.host().isEmpty() && url.userInfo().isEmpty();
}

bool isTargetAppEnum(const QString &s) {
    return s == QLatin1String("squircle")
        || s == QLatin1String("open-creator-studio")
        || s == QLatin1String("showrunner-media-studio")
        || s == QLatin1String("omarchy-rocks");
}

QByteArray canonicalizeStruct(const QJsonObject &obj, QString *errorOut) {
    const auto canon = JcsCanonicalizer::canonicalize(obj, errorOut);
    return canon.value_or(QByteArray{});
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
    note = sanitizePlaylistText(note);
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
    if (!readIdentifier(obj, QStringLiteral("marker_id"), 64, m.markerId, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("position_ms"), 0, kMaxSafeInt, m.positionMs, path, errorOut)
        || !readOptionalSafeInt(obj, QStringLiteral("range_end_ms"), 0, kMaxSafeInt, m.rangeEndMs, path, errorOut)
        || !readIdentifier(obj, QStringLiteral("category"), 64, m.category, path, errorOut)
        || !readEnumString(
            obj,
            QStringLiteral("verdict"),
            {"approved", "needs_fix", "rejected", "unreviewed"},
            m.verdict,
            path,
            errorOut
        )
        || !readPlaylistText(obj, QStringLiteral("note"), 2000, m.note, path, errorOut)) {
        return std::nullopt;
    }

    if (m.rangeEndMs.has_value() && *m.rangeEndMs <= m.positionMs) {
        return failNull<PlaylistHandoffMarkerV1>(errorOut, QStringLiteral("screening_marker.range_end_ms must exceed position_ms"));
    }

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
    if (screeningMarkers) {
        QJsonArray markersArr;
        for (const auto &mk : *screeningMarkers) {
            markersArr.append(mk.toJson());
        }
        obj.insert(QStringLiteral("screening_markers"), markersArr);
    }
    return obj;
}

void PlaylistHandoffItemV1::sanitizeTextFields() {
    title = sanitizePlaylistText(title);
    if (screeningMarkers) {
        for (auto &mk : *screeningMarkers) {
            mk.sanitizeTextFields();
        }
    }
}

void PlaylistHandoffItemV1::stripLocalPathsForRelay() {
    localPath = std::nullopt;
    sidecarPath = std::nullopt;
}

std::optional<PlaylistHandoffItemV1> PlaylistHandoffItemV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut,
    PlaylistHandoffHost host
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
        || !readPlaylistText(obj, QStringLiteral("title"), 512, item.title, path, errorOut)
        || !readEnumString(obj, QStringLiteral("media_type"), {"video", "audio", "image"}, item.mediaType, path, errorOut)
        || !readStrictFiniteDouble(obj, QStringLiteral("duration_sec"), 0.0, 8640000.0, item.durationSec, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("resolution"), 32, item.resolution, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("video_codec"), 64, item.videoCodec, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("audio_codec"), 64, item.audioCodec, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("size_bytes"), 0, kMaxSafeInt, item.sizeBytes, path, errorOut)
        || !readLocalPath(obj, QStringLiteral("local_path"), item.localPath, host, path, errorOut)
        || !readLocalPath(obj, QStringLiteral("sidecar_path"), item.sidecarPath, host, path, errorOut)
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

    static const QRegularExpression resolutionRe(QStringLiteral(R"(\A\d{1,5}x\d{1,5}\z)"));
    if (item.resolution && !resolutionRe.match(*item.resolution).hasMatch()) {
        return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("playlist_handoff_item.resolution must be WxH"));
    }
    if ((item.videoCodec && !isIdentifier(*item.videoCodec)) || (item.audioCodec && !isIdentifier(*item.audioCodec))) {
        return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("playlist_handoff_item invalid codec identifier"));
    }

    if (obj.contains(QStringLiteral("screening_markers"))) {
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
        QSet<QString> markerIds;
        auto &markers = item.screeningMarkers.emplace();
        markers.reserve(arr.size());
        for (const QJsonValue &entry : arr) {
            if (!entry.isObject()) {
                return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("screening_markers entry must be an object"));
            }
            const auto mk = PlaylistHandoffMarkerV1::fromJson(entry.toObject(), errorOut);
            if (!mk.has_value()) {
                return std::nullopt;
            }
            if (markerIds.contains(mk->markerId)) {
                return failNull<PlaylistHandoffItemV1>(errorOut, QStringLiteral("screening_markers duplicate marker ID"));
            }
            markerIds.insert(mk->markerId);
            markers.append(*mk);
        }
    }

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
    QJsonObject obj{
        {QStringLiteral("id"), id},
        {QStringLiteral("title"), title},
        {QStringLiteral("item_count"), itemCount},
        {QStringLiteral("total_bytes"), totalBytes},
        {QStringLiteral("items"), itemsArr},
    };
    if (description) {
        obj.insert(QStringLiteral("description"), *description);
    }
    return obj;
}

void PlaylistHandoffPlaylistV1::sanitizeTextFields() {
    title = sanitizePlaylistText(title);
    if (description) {
        description = sanitizePlaylistText(*description);
    }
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
    QString *errorOut,
    PlaylistHandoffHost host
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
    if (!readIdentifier(obj, QStringLiteral("id"), 128, pl.id, path, errorOut)
        || !readPlaylistText(obj, QStringLiteral("title"), 512, pl.title, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("item_count"), 0, kPlaylistHandoffMaxItems, pl.itemCount, path, errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_bytes"), 0, kMaxSafeInt, pl.totalBytes, path, errorOut)) {
        return std::nullopt;
    }

    if (obj.contains(QStringLiteral("description"))
        && !readPlaylistText(obj, QStringLiteral("description"), 2048, pl.description.emplace(), path, errorOut)) {
        return std::nullopt;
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
    qint64 sum = 0;
    for (const QJsonValue &entry : arr) {
        if (!entry.isObject()) {
            return failNull<PlaylistHandoffPlaylistV1>(errorOut, QStringLiteral("playlist.items entry must be an object"));
        }
        const auto item = PlaylistHandoffItemV1::fromJson(entry.toObject(), errorOut, host);
        if (!item.has_value()) {
            return std::nullopt;
        }
        if (item->sizeBytes > kMaxSafeInt - sum) {
            return failNull<PlaylistHandoffPlaylistV1>(errorOut, QStringLiteral("playlist.total_bytes sum overflow"));
        }
        sum += item->sizeBytes;
        pl.items.append(*item);
    }
    if (sum != pl.totalBytes) {
        return failNull<PlaylistHandoffPlaylistV1>(errorOut, QStringLiteral("playlist.total_bytes does not match item sum"));
    }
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

QByteArray PlaylistHandoffV1::canonicalJsonBytes(QString *errorOut, PlaylistHandoffHost host) const {
    const auto checked = fromJson(toJson(), errorOut, host);
    return checked ? canonicalizeStruct(checked->toJson(), errorOut) : QByteArray{};
}

QString PlaylistHandoffV1::sha256Hex(QString *errorOut, PlaylistHandoffHost host) const {
    const QByteArray bytes = canonicalJsonBytes(errorOut, host);
    return bytes.isEmpty() ? QString{} : Crypto::sha256Hex(bytes);
}

void PlaylistHandoffV1::sanitizeAllTextFields() {
    intentBrief = sanitizePlaylistText(intentBrief);
    playlist.sanitizeTextFields();
}

void PlaylistHandoffV1::stripLocalPathsForRelay() {
    playlist.stripLocalPathsForRelay();
}

std::optional<PlaylistHandoffV1> PlaylistHandoffV1::fromJsonBytes(
    const QByteArray &bytes, QString *errorOut, PlaylistHandoffHost host
) {
    if (bytes.size() > kPlaylistHandoffMaxBytes) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff exceeds 65536 bytes"));
    }
    // The byte decoder accepts one leading UTF-8 BOM, counted against the wire limit.
    const auto doc = JcsCanonicalizer::parseStrictJson(
        bytes.startsWith("\xef\xbb\xbf") ? bytes.mid(3) : bytes, errorOut);
    if (!doc) return std::nullopt;
    if (!doc->isObject()) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff must be an object"));
    }
    return fromJson(doc->object(), errorOut, host);
}

std::optional<PlaylistHandoffV1> PlaylistHandoffV1::fromJson(
    const QJsonObject &obj, QString *errorOut, PlaylistHandoffHost host
) {
    const auto input = JcsCanonicalizer::canonicalize(obj, errorOut);
    if (!input) return std::nullopt;
    const qsizetype rawBytes = input->size();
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

    if (!readStrictNonEmptyString(obj, QStringLiteral("handoff_id"), 96, h.handoffId, path, errorOut)
        || !readIdentifier(obj, QStringLiteral("idempotency_key"), 128, h.idempotencyKey, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("created_at_utc"), 40, h.createdAtUtc, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("source_app"), 64, h.sourceApp, path, errorOut)
        || !readIdentifier(obj, QStringLiteral("source_agent"), 64, h.sourceAgent, path, errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("target_app"), 64, h.targetApp, path, errorOut)
        || !readIdentifier(obj, QStringLiteral("target_agent"), 64, h.targetAgent, path, errorOut)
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
        || !readPlaylistText(obj, QStringLiteral("intent_brief"), kIntentBriefMaxChars, h.intentBrief, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("target_destination"), 512, h.targetDestination, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("cubicle_thread_id"), 96, h.cubicleThreadId, path, errorOut)
        || !readOptionalNonEmptyString(obj, QStringLiteral("handover_uri"), 256, h.handoverUri, path, errorOut)) {
        return std::nullopt;
    }

    static const QRegularExpression idRe(QStringLiteral(R"(\Apho_[a-f0-9]{32}\z)"));
    static const QRegularExpression threadRe(QStringLiteral(R"(\Athr_[A-Za-z0-9_-]{8,64}\z)"));
    static const QRegularExpression uriRe(QStringLiteral(R"(\Aauris://handover/ho_[a-f0-9]{32}\z)"));
    if (!idRe.match(h.handoffId).hasMatch()) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.handoff_id invalid"));
    }
    if (!isIsoUtcZ(h.createdAtUtc)) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.created_at_utc must be ISO-8601 UTC ending in Z"));
    }
    if (!isTargetAppEnum(h.sourceApp) || !isTargetAppEnum(h.targetApp)) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff unknown source_app or target_app"));
    }
    if (h.targetDestination && !isValidDestination(*h.targetDestination)) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.target_destination invalid HTTPS URL"));
    }
    if (h.cubicleThreadId && !threadRe.match(*h.cubicleThreadId).hasMatch()) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.cubicle_thread_id invalid"));
    }
    if (h.handoverUri && !uriRe.match(*h.handoverUri).hasMatch()) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.handover_uri invalid"));
    }

    const QJsonValue plVal = obj.value(QStringLiteral("playlist"));
    if (!plVal.isObject()) {
        return failNull<PlaylistHandoffV1>(errorOut, QStringLiteral("playlist_handoff.playlist must be an object"));
    }
    const auto pl = PlaylistHandoffPlaylistV1::fromJson(plVal.toObject(), errorOut, host);
    if (!pl.has_value()) {
        return std::nullopt;
    }
    h.playlist = *pl;

    const auto sanitized = JcsCanonicalizer::canonicalize(h.toJson(), errorOut);
    if (!sanitized) return std::nullopt;
    const qsizetype sanitizedBytes = sanitized->size();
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

} // namespace OmarchyKit::Crypto
