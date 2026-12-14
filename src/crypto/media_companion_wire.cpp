// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/media_companion_wire.hpp"

#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"
#include "omarchy_kit/crypto/vault_bundle.hpp"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

#include <cmath>
#include <initializer_list>

namespace OmarchyKit::Crypto {

namespace {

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

QJsonValue optStrJson(const std::optional<QString> &val) {
    return val.has_value() ? QJsonValue(*val) : QJsonValue(QJsonValue::Null);
}

QJsonValue optIntJson(const std::optional<qint64> &val) {
    return val.has_value() ? QJsonValue(*val) : QJsonValue(QJsonValue::Null);
}

QJsonValue optIntJson(const std::optional<int> &val) {
    return val.has_value() ? QJsonValue(static_cast<qint64>(*val)) : QJsonValue(QJsonValue::Null);
}

QJsonValue optDoubleJson(const std::optional<double> &val) {
    return val.has_value() ? QJsonValue(*val) : QJsonValue(QJsonValue::Null);
}

bool checkExactKeys(
    const QJsonObject &obj,
    std::initializer_list<const char *> allowed,
    const QString &path,
    QString *errorOut
) {
    QSet<QString> allowedSet;
    allowedSet.reserve(static_cast<int>(allowed.size()));
    for (const char *k : allowed) {
        allowedSet.insert(QString::fromLatin1(k));
    }
    const QStringList keys = obj.keys();
    for (const QString &k : keys) {
        if (!allowedSet.contains(k)) {
            return failErr(errorOut, QStringLiteral("unknown key \"%1\" at %2").arg(k, path));
        }
    }
    for (const QString &req : allowedSet) {
        if (!obj.contains(req)) {
            return failErr(errorOut, QStringLiteral("missing key \"%1\" at %2").arg(req, path));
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

bool readNullableString(
    const QJsonObject &obj,
    const QString &key,
    int maxLen,
    std::optional<QString> &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (v.isNull()) {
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
        return failErr(errorOut, QStringLiteral("%1.%2 out of integer bounds [%3, %4]").arg(path, key).arg(minVal).arg(maxVal));
    }
    out = static_cast<qint64>(d);
    return true;
}

bool readNullablePositiveInt(
    const QJsonObject &obj,
    const QString &key,
    qint64 minVal,
    qint64 maxVal,
    std::optional<qint64> &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (v.isNull()) {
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

bool readNullableFiniteDouble(
    const QJsonObject &obj,
    const QString &key,
    double minVal,
    double maxVal,
    std::optional<double> &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (v.isNull()) {
        out = std::nullopt;
        return true;
    }
    if (!v.isDouble()) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be a finite number or null").arg(path, key));
    }
    const double d = v.toDouble();
    if (!std::isfinite(d) || d < minVal || d > maxVal) {
        return failErr(errorOut, QStringLiteral("%1.%2 out of range").arg(path, key));
    }
    out = d;
    return true;
}

bool readStrictBool(const QJsonObject &obj, const QString &key, bool &out, const QString &path, QString *errorOut) {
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

bool isIsoUtcZ(const QString &s) {
    static const QRegularExpression re(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,9})?Z$"));
    if (!re.match(s).hasMatch()) {
        return false;
    }
    const QDateTime dt = QDateTime::fromString(s, Qt::ISODateWithMs);
    if (dt.isValid()) {
        return true;
    }
    return QDateTime::fromString(s, Qt::ISODate).isValid();
}

bool readIsoUtcZ(const QJsonObject &obj, const QString &key, QString &out, const QString &path, QString *errorOut) {
    const QJsonValue v = obj.value(key);
    if (!v.isString() || !isIsoUtcZ(v.toString())) {
        return failErr(errorOut, QStringLiteral("%1.%2 must be strict ISO-8601 UTC ending in Z").arg(path, key));
    }
    out = v.toString();
    return true;
}

bool isValidPlaylistId(const QString &id) {
    static const QRegularExpression re(QStringLiteral("^lp_[A-Za-z0-9_-]{8,64}$"));
    return re.match(id).hasMatch();
}

bool isValidItemId(const QString &id) {
    static const QRegularExpression re(QStringLiteral("^lpi_[A-Za-z0-9_-]{4,64}$"));
    return re.match(id).hasMatch();
}

bool isValidMarkerId(const QString &id) {
    static const QRegularExpression re(QStringLiteral("^sm_[A-Za-z0-9_-]{8,64}$"));
    return re.match(id).hasMatch();
}

bool isValidSlug(const QString &slug) {
    static const QRegularExpression re(QStringLiteral("^[a-z0-9][a-z0-9._-]{0,127}$"));
    return re.match(slug).hasMatch();
}

bool isCanonicalBase64InRange(const QString &s, int minBytes, int maxBytes) {
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9+/]+={0,2}$"));
    if (s.isEmpty() || s.size() > maxBytes * 2 || (s.size() % 4) != 0 || !re.match(s).hasMatch()) {
        return false;
    }
    const auto dec = QByteArray::fromBase64Encoding(
        s.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!dec) {
        return false;
    }
    return dec.decoded.size() >= minBytes && dec.decoded.size() <= maxBytes;
}

QByteArray toJcsBytes(const QJsonObject &obj, QString *errorOut) {
    const auto res = JcsCanonicalizer::canonicalize(obj, errorOut);
    return res.value_or(QByteArray{});
}

QString toJcsSha256Hex(const QJsonObject &obj, QString *errorOut) {
    const QByteArray bytes = toJcsBytes(obj, errorOut);
    if (bytes.isEmpty()) {
        return {};
    }
    return sha256Hex(bytes);
}

bool isSafeExternalUrl(const QString &raw, bool allowLoopbackHttp) {
    if (raw.isEmpty() || raw.size() > 2048) {
        return false;
    }
    const QUrl url(raw, QUrl::StrictMode);
    if (!url.isValid() || url.host().isEmpty()) {
        return false;
    }
    const QString scheme = url.scheme().toLower();
    if (scheme == QLatin1String("https")) {
        return true;
    }
    if (allowLoopbackHttp && scheme == QLatin1String("http")) {
        const QString h = url.host().toLower();
        return h == QLatin1String("127.0.0.1") || h == QLatin1String("localhost")
            || h == QLatin1String("::1") || h == QLatin1String("[::1]");
    }
    return false;
}

} // namespace

// ---------------------------------------------------------------------------
// MediaSidecarV1 (`omarchy.media-sidecar/v1`)
// ---------------------------------------------------------------------------

QJsonObject MediaSidecarAssetV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("created_at"), createdAt},
        {QStringLiteral("duration_ms"), durationMs},
        {QStringLiteral("mime_type"), mimeType},
        {QStringLiteral("sha256"), sha256},
        {QStringLiteral("size_bytes"), sizeBytes},
        {QStringLiteral("title"), title},
    };
}

std::optional<MediaSidecarAssetV1> MediaSidecarAssetV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(obj, {"sha256", "size_bytes", "duration_ms", "mime_type", "title", "created_at"}, QStringLiteral("$.asset"), errorOut)) {
        return std::nullopt;
    }
    MediaSidecarAssetV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("sha256"), 64, out.sha256, QStringLiteral("$.asset"), errorOut)
        || !isLowerHex64(out.sha256)) {
        return failNull<MediaSidecarAssetV1>(errorOut, QStringLiteral("$.asset.sha256 must be 64 lowercase hex chars"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("size_bytes"), 1, JcsCanonicalizer::kMaxSafeInteger, out.sizeBytes, QStringLiteral("$.asset"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("duration_ms"), 0, JcsCanonicalizer::kMaxSafeInteger, out.durationMs, QStringLiteral("$.asset"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("mime_type"), 128, out.mimeType, QStringLiteral("$.asset"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("title"), 256, out.title, QStringLiteral("$.asset"), errorOut)
        || !readIsoUtcZ(obj, QStringLiteral("created_at"), out.createdAt, QStringLiteral("$.asset"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject MediaSidecarLineageV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("cubicle_thread_id"), optStrJson(cubicleThreadId)},
        {QStringLiteral("parent_sha256"), optStrJson(parentSha256)},
        {QStringLiteral("project_slug"), projectSlug},
        {QStringLiteral("source_session_id"), optStrJson(sourceSessionId)},
        {QStringLiteral("studio_app"), studioApp},
        {QStringLiteral("studio_version"), studioVersion},
        {QStringLiteral("take_group_id"), optStrJson(takeGroupId)},
        {QStringLiteral("take_number"), optIntJson(takeNumber)},
    };
}

std::optional<MediaSidecarLineageV1> MediaSidecarLineageV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(
            obj,
            {"studio_app", "studio_version", "project_slug", "take_group_id", "take_number", "parent_sha256", "source_session_id", "cubicle_thread_id"},
            QStringLiteral("$.lineage"),
            errorOut)) {
        return std::nullopt;
    }
    MediaSidecarLineageV1 out;
    if (!readEnumString(
            obj,
            QStringLiteral("studio_app"),
            {"open-creator-studio", "dj-squircle-studio", "showrunner-media-studio", "omarchy-rocks", "manual"},
            out.studioApp,
            QStringLiteral("$.lineage"),
            errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("studio_version"), 64, out.studioVersion, QStringLiteral("$.lineage"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("project_slug"), 128, out.projectSlug, QStringLiteral("$.lineage"), errorOut)) {
        return std::nullopt;
    }
    if (!isValidSlug(out.projectSlug)) {
        return failNull<MediaSidecarLineageV1>(errorOut, QStringLiteral("$.lineage.project_slug must match slug pattern"));
    }
    if (!readNullableString(obj, QStringLiteral("take_group_id"), 128, out.takeGroupId, QStringLiteral("$.lineage"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("take_number"), 1, JcsCanonicalizer::kMaxSafeInteger, out.takeNumber, QStringLiteral("$.lineage"), errorOut)) {
        return std::nullopt;
    }
    if (out.takeGroupId.has_value() != out.takeNumber.has_value()) {
        return failNull<MediaSidecarLineageV1>(errorOut, QStringLiteral("take_group_id and take_number must both be null or both set"));
    }
    if (!readNullableString(obj, QStringLiteral("parent_sha256"), 64, out.parentSha256, QStringLiteral("$.lineage"), errorOut)) {
        return std::nullopt;
    }
    if (out.parentSha256.has_value() && !isLowerHex64(*out.parentSha256)) {
        return failNull<MediaSidecarLineageV1>(errorOut, QStringLiteral("$.lineage.parent_sha256 must be 64 lowercase hex chars"));
    }
    if (!readNullableString(obj, QStringLiteral("source_session_id"), 200, out.sourceSessionId, QStringLiteral("$.lineage"), errorOut)
        || !readNullableString(obj, QStringLiteral("cubicle_thread_id"), 128, out.cubicleThreadId, QStringLiteral("$.lineage"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject MediaSidecarTechnicalV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("audio_codec"), optStrJson(audioCodec)},
        {QStringLiteral("bpm"), optDoubleJson(bpm)},
        {QStringLiteral("fps_den"), optIntJson(fpsDen)},
        {QStringLiteral("fps_num"), optIntJson(fpsNum)},
        {QStringLiteral("height"), optIntJson(height)},
        {QStringLiteral("integrated_lufs"), optDoubleJson(integratedLufs)},
        {QStringLiteral("musical_key"), optStrJson(musicalKey)},
        {QStringLiteral("true_peak_dbtp"), optDoubleJson(truePeakDbtp)},
        {QStringLiteral("video_codec"), optStrJson(videoCodec)},
        {QStringLiteral("width"), optIntJson(width)},
    };
}

std::optional<MediaSidecarTechnicalV1> MediaSidecarTechnicalV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(
            obj,
            {"width", "height", "fps_num", "fps_den", "video_codec", "audio_codec", "integrated_lufs", "true_peak_dbtp", "bpm", "musical_key"},
            QStringLiteral("$.technical"),
            errorOut)) {
        return std::nullopt;
    }
    MediaSidecarTechnicalV1 out;
    if (!readNullablePositiveInt(obj, QStringLiteral("width"), 1, JcsCanonicalizer::kMaxSafeInteger, out.width, QStringLiteral("$.technical"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("height"), 1, JcsCanonicalizer::kMaxSafeInteger, out.height, QStringLiteral("$.technical"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("fps_num"), 1, JcsCanonicalizer::kMaxSafeInteger, out.fpsNum, QStringLiteral("$.technical"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("fps_den"), 1, JcsCanonicalizer::kMaxSafeInteger, out.fpsDen, QStringLiteral("$.technical"), errorOut)) {
        return std::nullopt;
    }
    if (out.fpsNum.has_value() != out.fpsDen.has_value()) {
        return failNull<MediaSidecarTechnicalV1>(errorOut, QStringLiteral("fps_num and fps_den must both be null or both set"));
    }
    if (!readNullableString(obj, QStringLiteral("video_codec"), 64, out.videoCodec, QStringLiteral("$.technical"), errorOut)
        || !readNullableString(obj, QStringLiteral("audio_codec"), 64, out.audioCodec, QStringLiteral("$.technical"), errorOut)
        || !readNullableFiniteDouble(obj, QStringLiteral("integrated_lufs"), -120.0, 6.0, out.integratedLufs, QStringLiteral("$.technical"), errorOut)
        || !readNullableFiniteDouble(obj, QStringLiteral("true_peak_dbtp"), -120.0, 12.0, out.truePeakDbtp, QStringLiteral("$.technical"), errorOut)
        || !readNullableFiniteDouble(obj, QStringLiteral("bpm"), 1.0, 999.0, out.bpm, QStringLiteral("$.technical"), errorOut)
        || !readNullableString(obj, QStringLiteral("musical_key"), 24, out.musicalKey, QStringLiteral("$.technical"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject MediaSidecarProvenanceV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("c2pa_manifest_sha256"), optStrJson(c2paManifestSha256)},
        {QStringLiteral("c2pa_present"), c2paPresent},
        {QStringLiteral("ocme_content_did"), optStrJson(ocmeContentDid)},
        {QStringLiteral("ocme_media_did"), optStrJson(ocmeMediaDid)},
        {QStringLiteral("ocme_split_sheet_did"), optStrJson(ocmeSplitSheetDid)},
        {QStringLiteral("ocme_status"), ocmeStatus},
        {QStringLiteral("share_with_showrunners_default"), shareWithShowrunnersDefault},
    };
}

std::optional<MediaSidecarProvenanceV1> MediaSidecarProvenanceV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(
            obj,
            {"c2pa_present", "c2pa_manifest_sha256", "ocme_status", "ocme_content_did", "ocme_media_did", "ocme_split_sheet_did", "share_with_showrunners_default"},
            QStringLiteral("$.provenance"),
            errorOut)) {
        return std::nullopt;
    }
    MediaSidecarProvenanceV1 out;
    if (!readStrictBool(obj, QStringLiteral("c2pa_present"), out.c2paPresent, QStringLiteral("$.provenance"), errorOut)
        || !readNullableString(obj, QStringLiteral("c2pa_manifest_sha256"), 64, out.c2paManifestSha256, QStringLiteral("$.provenance"), errorOut)) {
        return std::nullopt;
    }
    if (out.c2paManifestSha256.has_value() && !isLowerHex64(*out.c2paManifestSha256)) {
        return failNull<MediaSidecarProvenanceV1>(errorOut, QStringLiteral("$.provenance.c2pa_manifest_sha256 must be 64 lowercase hex chars"));
    }
    if (!out.c2paPresent && out.c2paManifestSha256.has_value()) {
        return failNull<MediaSidecarProvenanceV1>(errorOut, QStringLiteral("c2pa_manifest_sha256 must be null when c2pa_present is false"));
    }
    if (!readEnumString(obj, QStringLiteral("ocme_status"), {"not_uploaded", "queued", "uploaded"}, out.ocmeStatus, QStringLiteral("$.provenance"), errorOut)
        || !readNullableString(obj, QStringLiteral("ocme_content_did"), 256, out.ocmeContentDid, QStringLiteral("$.provenance"), errorOut)
        || !readNullableString(obj, QStringLiteral("ocme_media_did"), 256, out.ocmeMediaDid, QStringLiteral("$.provenance"), errorOut)
        || !readNullableString(obj, QStringLiteral("ocme_split_sheet_did"), 256, out.ocmeSplitSheetDid, QStringLiteral("$.provenance"), errorOut)
        || !readStrictBool(obj, QStringLiteral("share_with_showrunners_default"), out.shareWithShowrunnersDefault, QStringLiteral("$.provenance"), errorOut)) {
        return std::nullopt;
    }
    if (out.ocmeStatus == QLatin1String("uploaded") && !out.ocmeContentDid.has_value()) {
        return failNull<MediaSidecarProvenanceV1>(errorOut, QStringLiteral("ocme_content_did is required when ocme_status is uploaded"));
    }
    return out;
}

QJsonObject MediaSidecarWorkflowV1::toJson() const {
    QJsonArray tagsArr;
    for (const QString &t : tags) {
        tagsArr.append(t);
    }
    QJsonArray crateArr;
    for (const QString &c : crateHints) {
        crateArr.append(c);
    }
    return QJsonObject{
        {QStringLiteral("crate_hints"), crateArr},
        {QStringLiteral("tags"), tagsArr},
        {QStringLiteral("triage_state"), triageState},
    };
}

std::optional<MediaSidecarWorkflowV1> MediaSidecarWorkflowV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(obj, {"triage_state", "tags", "crate_hints"}, QStringLiteral("$.workflow"), errorOut)) {
        return std::nullopt;
    }
    MediaSidecarWorkflowV1 out;
    if (!readEnumString(
            obj,
            QStringLiteral("triage_state"),
            {"inbox", "needs_review", "screening", "approved", "needs_fix", "rejected", "archived"},
            out.triageState,
            QStringLiteral("$.workflow"),
            errorOut)) {
        return std::nullopt;
    }
    auto readStrArr = [&](const QString &key, int maxItems, int maxLen, QStringList &dst) -> bool {
        const QJsonValue v = obj.value(key);
        if (!v.isArray()) {
            return failErr(errorOut, QStringLiteral("$.workflow.%1 must be an array").arg(key));
        }
        const QJsonArray arr = v.toArray();
        if (arr.size() > maxItems) {
            return failErr(errorOut, QStringLiteral("$.workflow.%1 exceeds max items (%2)").arg(key).arg(maxItems));
        }
        dst.reserve(arr.size());
        for (const QJsonValue &iv : arr) {
            if (!iv.isString()) {
                return failErr(errorOut, QStringLiteral("$.workflow.%1 items must be strings").arg(key));
            }
            const QString s = iv.toString();
            if (s.isEmpty() || s.trimmed().isEmpty() || s.size() > maxLen) {
                return failErr(errorOut, QStringLiteral("$.workflow.%1 item must be non-blank <= %2 chars").arg(key).arg(maxLen));
            }
            dst.append(s);
        }
        return true;
    };
    if (!readStrArr(QStringLiteral("tags"), 64, 64, out.tags)
        || !readStrArr(QStringLiteral("crate_hints"), 32, 128, out.crateHints)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject MediaSidecarV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("asset"), asset.toJson()},
        {QStringLiteral("lineage"), lineage.toJson()},
        {QStringLiteral("provenance"), provenance.toJson()},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("technical"), technical.toJson()},
        {QStringLiteral("v"), v},
        {QStringLiteral("workflow"), workflow.toJson()},
    };
}

QByteArray MediaSidecarV1::canonicalJsonBytes(QString *errorOut) const {
    return toJcsBytes(toJson(), errorOut);
}

QString MediaSidecarV1::sha256Hex(QString *errorOut) const {
    return toJcsSha256Hex(toJson(), errorOut);
}

bool MediaSidecarV1::matchesSha256(const QString &expectedSha256, QString *errorOut) const {
    if (!isLowerHex64(expectedSha256)) {
        return failErr(errorOut, QStringLiteral("expectedSha256 must be 64 lowercase hex chars"));
    }
    if (asset.sha256 != expectedSha256) {
        return failErr(errorOut, QStringLiteral("sidecar asset.sha256 does not match media file SHA-256"));
    }
    return true;
}

std::optional<MediaSidecarV1> MediaSidecarV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kMediaSidecarSchemaV1)) {
        return failNull<MediaSidecarV1>(errorOut, QStringLiteral("unsupported media sidecar schema"));
    }
    qint64 ver = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("v"), 1, 1, ver, QStringLiteral("$"), errorOut)) {
        return failNull<MediaSidecarV1>(errorOut, QStringLiteral("unsupported media sidecar version"));
    }
    if (!checkExactKeys(obj, {"schema", "v", "asset", "lineage", "technical", "provenance", "workflow"}, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    auto subObj = [&](const QString &key) -> std::optional<QJsonObject> {
        const QJsonValue v = obj.value(key);
        if (!v.isObject()) {
            failErr(errorOut, QStringLiteral("$.%1 must be an object").arg(key));
            return std::nullopt;
        }
        return v.toObject();
    };
    const auto assetObj = subObj(QStringLiteral("asset"));
    const auto lineageObj = subObj(QStringLiteral("lineage"));
    const auto techObj = subObj(QStringLiteral("technical"));
    const auto provObj = subObj(QStringLiteral("provenance"));
    const auto wfObj = subObj(QStringLiteral("workflow"));
    if (!assetObj || !lineageObj || !techObj || !provObj || !wfObj) {
        return std::nullopt;
    }
    const auto asset = MediaSidecarAssetV1::fromJson(*assetObj, errorOut);
    const auto lineage = MediaSidecarLineageV1::fromJson(*lineageObj, errorOut);
    const auto tech = MediaSidecarTechnicalV1::fromJson(*techObj, errorOut);
    const auto prov = MediaSidecarProvenanceV1::fromJson(*provObj, errorOut);
    const auto wf = MediaSidecarWorkflowV1::fromJson(*wfObj, errorOut);
    if (!asset || !lineage || !tech || !prov || !wf) {
        return std::nullopt;
    }
    MediaSidecarV1 out;
    out.asset = *asset;
    out.lineage = *lineage;
    out.technical = *tech;
    out.provenance = *prov;
    out.workflow = *wf;
    return out;
}

// ---------------------------------------------------------------------------
// LinkedPlaylistV1 (`omarchy.linked-playlist/v1`)
// ---------------------------------------------------------------------------

QJsonObject LinkedPlaylistMemberV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("kid"), kid},
        {QStringLiteral("label"), label},
        {QStringLiteral("role"), role},
        {QStringLiteral("wrapped_epoch_dek_b64"), wrappedEpochDekB64},
        {QStringLiteral("xwing_spk_kid"), xwingSpkKid},
    };
}

std::optional<LinkedPlaylistMemberV1> LinkedPlaylistMemberV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(obj, {"kid", "role", "label", "xwing_spk_kid", "wrapped_epoch_dek_b64"}, QStringLiteral("$.members[]"), errorOut)) {
        return std::nullopt;
    }
    LinkedPlaylistMemberV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("kid"), 128, out.kid, QStringLiteral("$.members[]"), errorOut)
        || !readEnumString(obj, QStringLiteral("role"), {"owner", "editor", "curator_agent", "viewer"}, out.role, QStringLiteral("$.members[]"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("label"), 128, out.label, QStringLiteral("$.members[]"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("xwing_spk_kid"), 128, out.xwingSpkKid, QStringLiteral("$.members[]"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("wrapped_epoch_dek_b64"), kVaultWrappedDekBinaryBytes * 2, out.wrappedEpochDekB64, QStringLiteral("$.members[]"), errorOut)) {
        return std::nullopt;
    }
    if (!isCanonicalBase64InRange(out.wrappedEpochDekB64, kVaultWrappedDekBinaryBytes, kVaultWrappedDekBinaryBytes)) {
        return failNull<LinkedPlaylistMemberV1>(errorOut, QStringLiteral("wrapped_epoch_dek_b64 must decode to 1180 bytes"));
    }
    return out;
}

QJsonObject LinkedPlaylistVaultRefV1::toJson() const {
    QJsonObject out{
        {QStringLiteral("bundle_id"), bundleId},
        {QStringLiteral("chunk_size_bytes"), chunkSizeBytes},
        {QStringLiteral("ciphertext_merkle_sha256"), ciphertextMerkleSha256},
        {QStringLiteral("epoch_wrapped_item_dek_b64"), epochWrappedItemDekB64},
        {QStringLiteral("grant_url"), grantUrl},
        {QStringLiteral("manifest_sha256"), manifestSha256},
        {QStringLiteral("total_chunks"), totalChunks},
        {QStringLiteral("total_ciphertext_bytes"), totalCiphertextBytes},
    };
    if (plaintextTotalBytes.has_value()) {
        out.insert(QStringLiteral("plaintext_total_bytes"), *plaintextTotalBytes);
    }
    if (payloadOffsetBytes.has_value()) {
        out.insert(QStringLiteral("payload_offset_bytes"), *payloadOffsetBytes);
    }
    if (payloadLengthBytes.has_value()) {
        out.insert(QStringLiteral("payload_length_bytes"), *payloadLengthBytes);
    }
    if (!mimeType.trimmed().isEmpty()) {
        out.insert(QStringLiteral("mime_type"), mimeType.trimmed());
    }
    return out;
}

std::optional<LinkedPlaylistVaultRefV1> LinkedPlaylistVaultRefV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut,
    bool allowLoopbackHttp
) {
    static const QSet<QString> kRequiredKeys{
        QStringLiteral("bundle_id"),
        QStringLiteral("grant_url"),
        QStringLiteral("manifest_sha256"),
        QStringLiteral("ciphertext_merkle_sha256"),
        QStringLiteral("chunk_size_bytes"),
        QStringLiteral("total_chunks"),
        QStringLiteral("total_ciphertext_bytes"),
        QStringLiteral("epoch_wrapped_item_dek_b64"),
    };
    static const QSet<QString> kOptionalKeys{
        QStringLiteral("plaintext_total_bytes"),
        QStringLiteral("payload_offset_bytes"),
        QStringLiteral("payload_length_bytes"),
        QStringLiteral("mime_type"),
    };
    for (const QString &k : obj.keys()) {
        if (!kRequiredKeys.contains(k) && !kOptionalKeys.contains(k)) {
            return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("unknown key \"%1\" at $.items[].vault_ref").arg(k));
        }
    }
    for (const QString &req : kRequiredKeys) {
        if (!obj.contains(req)) {
            return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("missing key \"%1\" at $.items[].vault_ref").arg(req));
        }
    }
    LinkedPlaylistVaultRefV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("bundle_id"), 128, out.bundleId, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !VaultBundleCrypto::isValidBundleId(out.bundleId)) {
        return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("invalid vault_ref.bundle_id"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("grant_url"), 2048, out.grantUrl, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !VaultBundleCrypto::isSafeGrantUrl(out.grantUrl, allowLoopbackHttp)) {
        return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("unsafe or presigned vault_ref.grant_url rejected"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("manifest_sha256"), 64, out.manifestSha256, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !isLowerHex64(out.manifestSha256)
        || !readStrictNonEmptyString(obj, QStringLiteral("ciphertext_merkle_sha256"), 64, out.ciphertextMerkleSha256, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !isLowerHex64(out.ciphertextMerkleSha256)) {
        return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("invalid sha256 in vault_ref"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("chunk_size_bytes"), kVaultMinChunkSizeBytes, kVaultMaxChunkSizeBytes, out.chunkSizeBytes, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_chunks"), 1, JcsCanonicalizer::kMaxSafeInteger, out.totalChunks, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_ciphertext_bytes"), 17, JcsCanonicalizer::kMaxSafeInteger, out.totalCiphertextBytes, QStringLiteral("$.items[].vault_ref"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("epoch_wrapped_item_dek_b64"), 4096, out.epochWrappedItemDekB64, QStringLiteral("$.items[].vault_ref"), errorOut)) {
        return std::nullopt;
    }
    if (!isCanonicalBase64InRange(
            out.epochWrappedItemDekB64,
            kEpochWrappedItemDekBinaryBytes,
            kEpochWrappedItemDekBinaryBytes)) {
        return failNull<LinkedPlaylistVaultRefV1>(
            errorOut,
            QStringLiteral("epoch_wrapped_item_dek_b64 decoded length must be exact 60 bytes"));
    }
    if (obj.contains(QStringLiteral("plaintext_total_bytes")) && !obj.value(QStringLiteral("plaintext_total_bytes")).isNull()) {
        qint64 ptBytes = 0;
        if (!readStrictSafeInt(obj, QStringLiteral("plaintext_total_bytes"), 1, JcsCanonicalizer::kMaxSafeInteger, ptBytes, QStringLiteral("$.items[].vault_ref"), errorOut)) {
            return std::nullopt;
        }
        out.plaintextTotalBytes = ptBytes;
    }
    if (obj.contains(QStringLiteral("payload_offset_bytes")) && !obj.value(QStringLiteral("payload_offset_bytes")).isNull()) {
        qint64 offBytes = 0;
        if (!readStrictSafeInt(obj, QStringLiteral("payload_offset_bytes"), 0, JcsCanonicalizer::kMaxSafeInteger, offBytes, QStringLiteral("$.items[].vault_ref"), errorOut)) {
            return std::nullopt;
        }
        out.payloadOffsetBytes = offBytes;
    }
    if (obj.contains(QStringLiteral("payload_length_bytes")) && !obj.value(QStringLiteral("payload_length_bytes")).isNull()) {
        qint64 lenBytes = 0;
        if (!readStrictSafeInt(obj, QStringLiteral("payload_length_bytes"), 1, JcsCanonicalizer::kMaxSafeInteger, lenBytes, QStringLiteral("$.items[].vault_ref"), errorOut)) {
            return std::nullopt;
        }
        out.payloadLengthBytes = lenBytes;
    }
    if (out.plaintextTotalBytes.has_value()) {
        const qint64 off = out.payloadOffsetBytes.value_or(0);
        const qint64 len = out.payloadLengthBytes.value_or(0);
        if (off > *out.plaintextTotalBytes || len > (*out.plaintextTotalBytes - off)) {
            return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("vault_ref payload range exceeds plaintext_total_bytes"));
        }
    } else if (out.payloadOffsetBytes.has_value() || out.payloadLengthBytes.has_value()) {
        return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("vault_ref payload_offset_bytes/payload_length_bytes require plaintext_total_bytes"));
    }
    if (obj.contains(QStringLiteral("mime_type")) && !obj.value(QStringLiteral("mime_type")).isNull()) {
        QString mt;
        if (!readStrictNonEmptyString(obj, QStringLiteral("mime_type"), 128, mt, QStringLiteral("$.items[].vault_ref"), errorOut)) {
            return std::nullopt;
        }
        static const QRegularExpression kMimeRe(QStringLiteral("\\A[A-Za-z0-9.+_-]+/[A-Za-z0-9.+_-]+\\z"));
        if (!kMimeRe.match(mt).hasMatch()) {
            return failNull<LinkedPlaylistVaultRefV1>(errorOut, QStringLiteral("invalid mime_type in vault_ref"));
        }
        out.mimeType = mt;
    }
    return out;
}

QJsonObject LinkedPlaylistItemV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("added_at"), addedAt},
        {QStringLiteral("added_by_kid"), addedByKid},
        {QStringLiteral("duration_ms"), durationMs},
        {QStringLiteral("external_url"), optStrJson(externalUrl)},
        {QStringLiteral("item_id"), itemId},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("ocme_did"), optStrJson(ocmeDid)},
        {QStringLiteral("order_key"), orderKey},
        {QStringLiteral("sha256"), optStrJson(sha256)},
        {QStringLiteral("take_group_id"), optStrJson(takeGroupId)},
        {QStringLiteral("take_number"), optIntJson(takeNumber)},
        {QStringLiteral("title"), title},
        {QStringLiteral("vault_ref"), vaultRef.has_value() ? QJsonValue(vaultRef->toJson()) : QJsonValue(QJsonValue::Null)},
        {QStringLiteral("workflow_status"), workflowStatus},
    };
}

std::optional<LinkedPlaylistItemV1> LinkedPlaylistItemV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut,
    bool allowLoopbackHttp
) {
    if (!checkExactKeys(
            obj,
            {"item_id", "order_key", "added_at", "added_by_kid", "kind", "title", "duration_ms", "sha256", "take_group_id", "take_number", "workflow_status", "vault_ref", "ocme_did", "external_url"},
            QStringLiteral("$.items[]"),
            errorOut)) {
        return std::nullopt;
    }
    LinkedPlaylistItemV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("item_id"), 128, out.itemId, QStringLiteral("$.items[]"), errorOut)
        || !isValidItemId(out.itemId)) {
        return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("invalid item_id"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("order_key"), 64, out.orderKey, QStringLiteral("$.items[]"), errorOut)
        || !readIsoUtcZ(obj, QStringLiteral("added_at"), out.addedAt, QStringLiteral("$.items[]"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("added_by_kid"), 128, out.addedByKid, QStringLiteral("$.items[]"), errorOut)
        || !readEnumString(obj, QStringLiteral("kind"), {"vault_blob", "ocme_did", "external_url"}, out.kind, QStringLiteral("$.items[]"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("title"), 256, out.title, QStringLiteral("$.items[]"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("duration_ms"), 0, JcsCanonicalizer::kMaxSafeInteger, out.durationMs, QStringLiteral("$.items[]"), errorOut)
        || !readNullableString(obj, QStringLiteral("sha256"), 64, out.sha256, QStringLiteral("$.items[]"), errorOut)) {
        return std::nullopt;
    }
    if (out.sha256.has_value() && !isLowerHex64(*out.sha256)) {
        return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("$.items[].sha256 must be 64 lowercase hex chars"));
    }
    if (!readNullableString(obj, QStringLiteral("take_group_id"), 128, out.takeGroupId, QStringLiteral("$.items[]"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("take_number"), 1, JcsCanonicalizer::kMaxSafeInteger, out.takeNumber, QStringLiteral("$.items[]"), errorOut)) {
        return std::nullopt;
    }
    if (out.takeGroupId.has_value() != out.takeNumber.has_value()) {
        return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("take_group_id and take_number must both be null or both set"));
    }
    if (!readEnumString(
            obj,
            QStringLiteral("workflow_status"),
            {"pending", "screening", "approved", "needs_fix", "rejected", "delivered", "published"},
            out.workflowStatus,
            QStringLiteral("$.items[]"),
            errorOut)) {
        return std::nullopt;
    }

    const QJsonValue vrVal = obj.value(QStringLiteral("vault_ref"));
    const QJsonValue ocVal = obj.value(QStringLiteral("ocme_did"));
    const QJsonValue exVal = obj.value(QStringLiteral("external_url"));

    if (out.kind == QLatin1String("vault_blob")) {
        if (!out.sha256.has_value() || !vrVal.isObject() || !ocVal.isNull() || !exVal.isNull()) {
            return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("vault_blob item requires sha256 + vault_ref and null ocme_did/external_url"));
        }
        const auto vr = LinkedPlaylistVaultRefV1::fromJson(vrVal.toObject(), errorOut, allowLoopbackHttp);
        if (!vr) {
            return std::nullopt;
        }
        out.vaultRef = *vr;
    } else if (out.kind == QLatin1String("ocme_did")) {
        if (!vrVal.isNull() || !exVal.isNull() || !readNullableString(obj, QStringLiteral("ocme_did"), 256, out.ocmeDid, QStringLiteral("$.items[]"), errorOut) || !out.ocmeDid.has_value()) {
            return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("ocme_did item requires ocme_did and null vault_ref/external_url"));
        }
    } else {
        if (!vrVal.isNull() || !ocVal.isNull() || !readNullableString(obj, QStringLiteral("external_url"), 2048, out.externalUrl, QStringLiteral("$.items[]"), errorOut) || !out.externalUrl.has_value()) {
            return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("external_url item requires external_url and null vault_ref/ocme_did"));
        }
        if (!isSafeExternalUrl(*out.externalUrl, allowLoopbackHttp)) {
            return failNull<LinkedPlaylistItemV1>(errorOut, QStringLiteral("external_url must use https://"));
        }
    }
    return out;
}

QJsonObject LinkedPlaylistTombstoneV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("deleted_at"), deletedAt},
        {QStringLiteral("deleted_by_kid"), deletedByKid},
        {QStringLiteral("item_id"), itemId},
    };
}

std::optional<LinkedPlaylistTombstoneV1> LinkedPlaylistTombstoneV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(obj, {"item_id", "deleted_at", "deleted_by_kid"}, QStringLiteral("$.tombstones[]"), errorOut)) {
        return std::nullopt;
    }
    LinkedPlaylistTombstoneV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("item_id"), 128, out.itemId, QStringLiteral("$.tombstones[]"), errorOut)
        || !isValidItemId(out.itemId)) {
        return failNull<LinkedPlaylistTombstoneV1>(errorOut, QStringLiteral("invalid tombstone item_id"));
    }
    if (!readIsoUtcZ(obj, QStringLiteral("deleted_at"), out.deletedAt, QStringLiteral("$.tombstones[]"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("deleted_by_kid"), 128, out.deletedByKid, QStringLiteral("$.tombstones[]"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject LinkedPlaylistV1::toJson() const {
    QJsonArray mArr;
    for (const auto &m : members) {
        mArr.append(m.toJson());
    }
    QJsonArray iArr;
    for (const auto &it : items) {
        iArr.append(it.toJson());
    }
    QJsonArray tArr;
    for (const auto &tb : tombstones) {
        tArr.append(tb.toJson());
    }
    return QJsonObject{
        {QStringLiteral("author_kid"), authorKid},
        {QStringLiteral("cubi_domain"), cubiDomain},
        {QStringLiteral("domain_id"), domainId},
        {QStringLiteral("epoch"), epoch},
        {QStringLiteral("items"), iArr},
        {QStringLiteral("members"), mArr},
        {QStringLiteral("parent_revision_sha256"), optStrJson(parentRevisionSha256)},
        {QStringLiteral("playlist_id"), playlistId},
        {QStringLiteral("revision"), revision},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("sync_mode"), syncMode},
        {QStringLiteral("title"), title},
        {QStringLiteral("tombstones"), tArr},
        {QStringLiteral("updated_at"), updatedAt},
        {QStringLiteral("v"), v},
    };
}

QByteArray LinkedPlaylistV1::canonicalJsonBytes(QString *errorOut) const {
    return toJcsBytes(toJson(), errorOut);
}

QString LinkedPlaylistV1::sha256Hex(QString *errorOut) const {
    return toJcsSha256Hex(toJson(), errorOut);
}

std::optional<LinkedPlaylistV1> LinkedPlaylistV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut,
    bool allowLoopbackHttp
) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kLinkedPlaylistSchemaV1)) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("unsupported linked playlist schema"));
    }
    qint64 ver = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("v"), 1, 1, ver, QStringLiteral("$"), errorOut)) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("unsupported linked playlist version"));
    }
    if (!checkExactKeys(
            obj,
            {"schema", "v", "playlist_id", "title", "cubi_domain", "domain_id", "epoch", "revision", "parent_revision_sha256", "updated_at", "author_kid", "sync_mode", "members", "items", "tombstones"},
            QStringLiteral("$"),
            errorOut)) {
        return std::nullopt;
    }

    LinkedPlaylistV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("playlist_id"), 128, out.playlistId, QStringLiteral("$"), errorOut)
        || !isValidPlaylistId(out.playlistId)) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("invalid playlist_id"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("title"), 200, out.title, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("cubi_domain"), 253, out.cubiDomain, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("domain_id"), 128, out.domainId, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("epoch"), 1, JcsCanonicalizer::kMaxSafeInteger, out.epoch, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("revision"), 1, JcsCanonicalizer::kMaxSafeInteger, out.revision, QStringLiteral("$"), errorOut)
        || !readNullableString(obj, QStringLiteral("parent_revision_sha256"), 64, out.parentRevisionSha256, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    if (out.revision == 1) {
        if (out.parentRevisionSha256.has_value()) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("parent_revision_sha256 must be null when revision is 1"));
        }
    } else if (!out.parentRevisionSha256.has_value() || !isLowerHex64(*out.parentRevisionSha256)) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("parent_revision_sha256 must be 64 lowercase hex chars when revision > 1"));
    }
    if (!readIsoUtcZ(obj, QStringLiteral("updated_at"), out.updatedAt, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("author_kid"), 128, out.authorKid, QStringLiteral("$"), errorOut)
        || !readEnumString(obj, QStringLiteral("sync_mode"), {"single_owner", "collaborative_append", "collaborative_full"}, out.syncMode, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }

    const QJsonValue membersVal = obj.value(QStringLiteral("members"));
    if (!membersVal.isArray()) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.members must be an array"));
    }
    const QJsonArray mArr = membersVal.toArray();
    if (mArr.isEmpty() || mArr.size() > 256) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.members must contain 1..256 entries"));
    }
    QSet<QString> seenKids;
    int ownerCount = 0;
    for (const QJsonValue &mv : mArr) {
        if (!mv.isObject()) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.members[] must be an object"));
        }
        const auto m = LinkedPlaylistMemberV1::fromJson(mv.toObject(), errorOut);
        if (!m) {
            return std::nullopt;
        }
        if (seenKids.contains(m->kid)) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("duplicate member kid"));
        }
        seenKids.insert(m->kid);
        if (m->role == QLatin1String("owner")) {
            ++ownerCount;
        }
        out.members.append(*m);
    }
    if (ownerCount == 0) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("at least one owner member is required"));
    }

    const QJsonValue itemsVal = obj.value(QStringLiteral("items"));
    if (!itemsVal.isArray()) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.items must be an array"));
    }
    const QJsonArray iArr = itemsVal.toArray();
    if (iArr.size() > 2000) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.items exceeds max 2000 entries"));
    }
    QSet<QString> seenItems;
    for (const QJsonValue &iv : iArr) {
        if (!iv.isObject()) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.items[] must be an object"));
        }
        const auto it = LinkedPlaylistItemV1::fromJson(iv.toObject(), errorOut, allowLoopbackHttp);
        if (!it) {
            return std::nullopt;
        }
        if (seenItems.contains(it->itemId)) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("duplicate item_id in items"));
        }
        seenItems.insert(it->itemId);
        out.items.append(*it);
    }

    const QJsonValue tombVal = obj.value(QStringLiteral("tombstones"));
    if (!tombVal.isArray()) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.tombstones must be an array"));
    }
    const QJsonArray tArr = tombVal.toArray();
    if (tArr.size() > 5000) {
        return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.tombstones exceeds max 5000 entries"));
    }
    for (const QJsonValue &tv : tArr) {
        if (!tv.isObject()) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("$.tombstones[] must be an object"));
        }
        const auto tb = LinkedPlaylistTombstoneV1::fromJson(tv.toObject(), errorOut);
        if (!tb) {
            return std::nullopt;
        }
        if (seenItems.contains(tb->itemId)) {
            return failNull<LinkedPlaylistV1>(errorOut, QStringLiteral("tombstoned item_id must not also appear in live items"));
        }
        out.tombstones.append(*tb);
    }
    return out;
}

// ---------------------------------------------------------------------------
// LinkedPlaylistPingV1 (`omarchy.linked-playlist-ping/v1`)
// ---------------------------------------------------------------------------

QJsonObject LinkedPlaylistPingV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("author_kid"), authorKid},
        {QStringLiteral("epoch"), epoch},
        {QStringLiteral("grant_url"), grantUrl},
        {QStringLiteral("manifest_bundle_id"), manifestBundleId},
        {QStringLiteral("manifest_sha256"), manifestSha256},
        {QStringLiteral("playlist_id"), playlistId},
        {QStringLiteral("revision"), revision},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("updated_at"), updatedAt},
        {QStringLiteral("v"), v},
    };
}

QByteArray LinkedPlaylistPingV1::canonicalJsonBytes(QString *errorOut) const {
    return toJcsBytes(toJson(), errorOut);
}

QString LinkedPlaylistPingV1::sha256Hex(QString *errorOut) const {
    return toJcsSha256Hex(toJson(), errorOut);
}

std::optional<LinkedPlaylistPingV1> LinkedPlaylistPingV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut,
    bool allowLoopbackHttp
) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kLinkedPlaylistPingSchemaV1)) {
        return failNull<LinkedPlaylistPingV1>(errorOut, QStringLiteral("unsupported linked playlist ping schema"));
    }
    qint64 ver = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("v"), 1, 1, ver, QStringLiteral("$"), errorOut)) {
        return failNull<LinkedPlaylistPingV1>(errorOut, QStringLiteral("unsupported linked playlist ping version"));
    }
    if (!checkExactKeys(
            obj,
            {"schema", "v", "playlist_id", "epoch", "revision", "manifest_bundle_id", "grant_url", "manifest_sha256", "updated_at", "author_kid"},
            QStringLiteral("$"),
            errorOut)) {
        return std::nullopt;
    }
    LinkedPlaylistPingV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("playlist_id"), 128, out.playlistId, QStringLiteral("$"), errorOut)
        || !isValidPlaylistId(out.playlistId)) {
        return failNull<LinkedPlaylistPingV1>(errorOut, QStringLiteral("invalid playlist_id in ping"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("epoch"), 1, JcsCanonicalizer::kMaxSafeInteger, out.epoch, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("revision"), 1, JcsCanonicalizer::kMaxSafeInteger, out.revision, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("manifest_bundle_id"), 128, out.manifestBundleId, QStringLiteral("$"), errorOut)
        || !VaultBundleCrypto::isValidBundleId(out.manifestBundleId)) {
        return failNull<LinkedPlaylistPingV1>(errorOut, QStringLiteral("invalid epoch, revision, or manifest_bundle_id in ping"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("grant_url"), 2048, out.grantUrl, QStringLiteral("$"), errorOut)
        || !VaultBundleCrypto::isSafeGrantUrl(out.grantUrl, allowLoopbackHttp)) {
        return failNull<LinkedPlaylistPingV1>(errorOut, QStringLiteral("unsafe or presigned grant_url rejected in ping"));
    }
    if (!readStrictNonEmptyString(obj, QStringLiteral("manifest_sha256"), 64, out.manifestSha256, QStringLiteral("$"), errorOut)
        || !isLowerHex64(out.manifestSha256)) {
        return failNull<LinkedPlaylistPingV1>(errorOut, QStringLiteral("invalid manifest_sha256 in ping"));
    }
    if (!readIsoUtcZ(obj, QStringLiteral("updated_at"), out.updatedAt, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("author_kid"), 128, out.authorKid, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

// ---------------------------------------------------------------------------
// PlaylistSyncSettingsV1 (`omarchy.playlist-sync-settings/v1`)
// ---------------------------------------------------------------------------

QJsonObject PlaylistSyncAutoFiltersV1::toJson() const {
    QJsonArray ws;
    for (const QString &s : workflowStatuses) {
        ws.append(s);
    }
    return QJsonObject{
        {QStringLiteral("latest_take_only"), latestTakeOnly},
        {QStringLiteral("max_item_size_mb"), optIntJson(maxItemSizeMb)},
        {QStringLiteral("workflow_statuses"), ws},
    };
}

std::optional<PlaylistSyncAutoFiltersV1> PlaylistSyncAutoFiltersV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(obj, {"latest_take_only", "workflow_statuses", "max_item_size_mb"}, QStringLiteral("$.expanded_rules.auto_sync_filters"), errorOut)) {
        return std::nullopt;
    }
    PlaylistSyncAutoFiltersV1 out;
    if (!readStrictBool(obj, QStringLiteral("latest_take_only"), out.latestTakeOnly, QStringLiteral("$.expanded_rules.auto_sync_filters"), errorOut)) {
        return std::nullopt;
    }
    const QJsonValue wsVal = obj.value(QStringLiteral("workflow_statuses"));
    if (!wsVal.isArray()) {
        return failNull<PlaylistSyncAutoFiltersV1>(errorOut, QStringLiteral("workflow_statuses must be an array"));
    }
    const QJsonArray wsArr = wsVal.toArray();
    for (const QJsonValue &w : wsArr) {
        if (!w.isString()) {
            return failNull<PlaylistSyncAutoFiltersV1>(errorOut, QStringLiteral("workflow_statuses entry must be a string"));
        }
        const QString s = w.toString();
        if (s != QLatin1String("pending") && s != QLatin1String("screening") && s != QLatin1String("approved")
            && s != QLatin1String("needs_fix") && s != QLatin1String("rejected") && s != QLatin1String("delivered")
            && s != QLatin1String("published")) {
            return failNull<PlaylistSyncAutoFiltersV1>(errorOut, QStringLiteral("invalid workflow_statuses enum"));
        }
        out.workflowStatuses.append(s);
    }
    if (!readNullablePositiveInt(obj, QStringLiteral("max_item_size_mb"), 1, JcsCanonicalizer::kMaxSafeInteger, out.maxItemSizeMb, QStringLiteral("$.expanded_rules.auto_sync_filters"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject PlaylistSyncExpandedRulesV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("auto_sync_filters"), autoSyncFilters.toJson()},
        {QStringLiteral("bandwidth_profile"), bandwidthProfile},
        {QStringLiteral("cache_budget_bytes"), optIntJson(cacheBudgetBytes)},
        {QStringLiteral("custom_max_mbps"), optDoubleJson(customMaxMbps)},
        {QStringLiteral("eviction_policy"), evictionPolicy},
        {QStringLiteral("max_parallel_chunks"), maxParallelChunks},
        {QStringLiteral("metered_network"), meteredNetwork},
        {QStringLiteral("retention_ttl_days"), optIntJson(retentionTtlDays)},
    };
}

std::optional<PlaylistSyncExpandedRulesV1> PlaylistSyncExpandedRulesV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(
            obj,
            {"bandwidth_profile", "custom_max_mbps", "max_parallel_chunks", "auto_sync_filters", "cache_budget_bytes", "eviction_policy", "metered_network", "retention_ttl_days"},
            QStringLiteral("$.expanded_rules"),
            errorOut)) {
        return std::nullopt;
    }
    PlaylistSyncExpandedRulesV1 out;
    if (!readEnumString(obj, QStringLiteral("bandwidth_profile"), {"unlimited", "polite", "custom_mbps"}, out.bandwidthProfile, QStringLiteral("$.expanded_rules"), errorOut)
        || !readNullableFiniteDouble(obj, QStringLiteral("custom_max_mbps"), 0.0001, 1e9, out.customMaxMbps, QStringLiteral("$.expanded_rules"), errorOut)) {
        return std::nullopt;
    }
    if (out.bandwidthProfile == QLatin1String("custom_mbps")) {
        if (!out.customMaxMbps.has_value() || *out.customMaxMbps <= 0.0) {
            return failNull<PlaylistSyncExpandedRulesV1>(errorOut, QStringLiteral("custom_max_mbps must be > 0 when bandwidth_profile is custom_mbps"));
        }
    } else if (out.customMaxMbps.has_value()) {
        return failNull<PlaylistSyncExpandedRulesV1>(errorOut, QStringLiteral("custom_max_mbps must be null unless bandwidth_profile is custom_mbps"));
    }
    qint64 mpc = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("max_parallel_chunks"), 1, 16, mpc, QStringLiteral("$.expanded_rules"), errorOut)) {
        return std::nullopt;
    }
    out.maxParallelChunks = static_cast<int>(mpc);

    const QJsonValue afVal = obj.value(QStringLiteral("auto_sync_filters"));
    if (!afVal.isObject()) {
        return failNull<PlaylistSyncExpandedRulesV1>(errorOut, QStringLiteral("auto_sync_filters must be an object"));
    }
    const auto af = PlaylistSyncAutoFiltersV1::fromJson(afVal.toObject(), errorOut);
    if (!af) {
        return std::nullopt;
    }
    out.autoSyncFilters = *af;

    std::optional<qint64> retDays;
    if (!readNullablePositiveInt(obj, QStringLiteral("cache_budget_bytes"), 1024LL * 1024LL, JcsCanonicalizer::kMaxSafeInteger, out.cacheBudgetBytes, QStringLiteral("$.expanded_rules"), errorOut)
        || !readEnumString(obj, QStringLiteral("eviction_policy"), {"lru_unpinned", "manual_only"}, out.evictionPolicy, QStringLiteral("$.expanded_rules"), errorOut)
        || !readEnumString(obj, QStringLiteral("metered_network"), {"manual_only", "pause_background", "allow"}, out.meteredNetwork, QStringLiteral("$.expanded_rules"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("retention_ttl_days"), 1, 3650, retDays, QStringLiteral("$.expanded_rules"), errorOut)) {
        return std::nullopt;
    }
    if (retDays.has_value()) {
        out.retentionTtlDays = static_cast<int>(*retDays);
    }
    return out;
}

QJsonObject PlaylistSyncSettingsV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("expanded_rules"), expandedRules.toJson()},
        {QStringLiteral("mode"), mode},
        {QStringLiteral("playlist_id"), playlistId},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("v"), v},
    };
}

QByteArray PlaylistSyncSettingsV1::canonicalJsonBytes(QString *errorOut) const {
    return toJcsBytes(toJson(), errorOut);
}

QString PlaylistSyncSettingsV1::sha256Hex(QString *errorOut) const {
    return toJcsSha256Hex(toJson(), errorOut);
}

PlaylistSyncSettingsV1 PlaylistSyncSettingsV1::defaultForPlaylist(const QString &playlistId) {
    PlaylistSyncSettingsV1 s;
    s.playlistId = playlistId;
    s.mode = QStringLiteral("metadata_only");
    s.expandedRules.bandwidthProfile = QStringLiteral("unlimited");
    s.expandedRules.maxParallelChunks = 4;
    s.expandedRules.autoSyncFilters.latestTakeOnly = true;
    s.expandedRules.evictionPolicy = QStringLiteral("lru_unpinned");
    s.expandedRules.meteredNetwork = QStringLiteral("manual_only");
    return s;
}

std::optional<PlaylistSyncSettingsV1> PlaylistSyncSettingsV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kPlaylistSyncSettingsSchemaV1)) {
        return failNull<PlaylistSyncSettingsV1>(errorOut, QStringLiteral("unsupported playlist sync settings schema"));
    }
    qint64 ver = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("v"), 1, 1, ver, QStringLiteral("$"), errorOut)) {
        return failNull<PlaylistSyncSettingsV1>(errorOut, QStringLiteral("unsupported playlist sync settings version"));
    }
    if (!checkExactKeys(obj, {"schema", "v", "playlist_id", "mode", "expanded_rules"}, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    PlaylistSyncSettingsV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("playlist_id"), 128, out.playlistId, QStringLiteral("$"), errorOut)
        || !isValidPlaylistId(out.playlistId)) {
        return failNull<PlaylistSyncSettingsV1>(errorOut, QStringLiteral("invalid playlist_id in sync settings"));
    }
    if (!readEnumString(obj, QStringLiteral("mode"), {"metadata_only", "pin_offline", "ephemeral_review"}, out.mode, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    const QJsonValue erVal = obj.value(QStringLiteral("expanded_rules"));
    if (!erVal.isObject()) {
        return failNull<PlaylistSyncSettingsV1>(errorOut, QStringLiteral("expanded_rules must be an object"));
    }
    const auto er = PlaylistSyncExpandedRulesV1::fromJson(erVal.toObject(), errorOut);
    if (!er) {
        return std::nullopt;
    }
    out.expandedRules = *er;
    return out;
}

// ---------------------------------------------------------------------------
// TransferProgressV1 (`omarchy.transfer-progress/v1`)
// ---------------------------------------------------------------------------

QJsonObject TransferProgressItemV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("bundle_id"), optStrJson(bundleId)},
        {QStringLiteral("bytes_downloaded"), bytesDownloaded},
        {QStringLiteral("bytes_total"), bytesTotal},
        {QStringLiteral("completed_chunks"), completedChunks},
        {QStringLiteral("error_message"), optStrJson(errorMessage)},
        {QStringLiteral("priority"), priority},
        {QStringLiteral("sha256"), sha256},
        {QStringLiteral("state"), state},
        {QStringLiteral("total_chunks"), totalChunks},
    };
}

std::optional<TransferProgressItemV1> TransferProgressItemV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (!checkExactKeys(
            obj,
            {"sha256", "bundle_id", "state", "completed_chunks", "total_chunks", "bytes_downloaded", "bytes_total", "priority", "error_message"},
            QStringLiteral("$.items[]"),
            errorOut)) {
        return std::nullopt;
    }
    TransferProgressItemV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("sha256"), 64, out.sha256, QStringLiteral("$.items[]"), errorOut)
        || !isLowerHex64(out.sha256)) {
        return failNull<TransferProgressItemV1>(errorOut, QStringLiteral("invalid sha256 in transfer progress item"));
    }
    if (!readNullableString(obj, QStringLiteral("bundle_id"), 128, out.bundleId, QStringLiteral("$.items[]"), errorOut)) {
        return std::nullopt;
    }
    if (out.bundleId.has_value() && !VaultBundleCrypto::isValidBundleId(*out.bundleId)) {
        return failNull<TransferProgressItemV1>(errorOut, QStringLiteral("invalid bundle_id in transfer progress item"));
    }
    if (!readEnumString(
            obj,
            QStringLiteral("state"),
            {"local", "cloud", "queued", "downloading", "paused", "paused_privacy_shield", "error"},
            out.state,
            QStringLiteral("$.items[]"),
            errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("completed_chunks"), 0, JcsCanonicalizer::kMaxSafeInteger, out.completedChunks, QStringLiteral("$.items[]"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_chunks"), 0, JcsCanonicalizer::kMaxSafeInteger, out.totalChunks, QStringLiteral("$.items[]"), errorOut)) {
        return std::nullopt;
    }
    if (out.completedChunks > out.totalChunks) {
        return failNull<TransferProgressItemV1>(errorOut, QStringLiteral("completed_chunks cannot exceed total_chunks"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("bytes_downloaded"), 0, JcsCanonicalizer::kMaxSafeInteger, out.bytesDownloaded, QStringLiteral("$.items[]"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("bytes_total"), 0, JcsCanonicalizer::kMaxSafeInteger, out.bytesTotal, QStringLiteral("$.items[]"), errorOut)) {
        return std::nullopt;
    }
    if (out.bytesDownloaded > out.bytesTotal) {
        return failNull<TransferProgressItemV1>(errorOut, QStringLiteral("bytes_downloaded cannot exceed bytes_total"));
    }
    if (!readEnumString(obj, QStringLiteral("priority"), {"interactive", "playlist_batch", "background"}, out.priority, QStringLiteral("$.items[]"), errorOut)
        || !readNullableString(obj, QStringLiteral("error_message"), 512, out.errorMessage, QStringLiteral("$.items[]"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

QJsonObject TransferProgressV1::toJson() const {
    QJsonArray arr;
    for (const auto &it : items) {
        arr.append(it.toJson());
    }
    return QJsonObject{
        {QStringLiteral("active_downloads"), activeDownloads},
        {QStringLiteral("aggregate_bytes_downloaded"), aggregateBytesDownloaded},
        {QStringLiteral("aggregate_bytes_total"), aggregateBytesTotal},
        {QStringLiteral("cloud_items"), cloudItems},
        {QStringLiteral("eta_seconds"), optIntJson(etaSeconds)},
        {QStringLiteral("items"), arr},
        {QStringLiteral("local_items"), localItems},
        {QStringLiteral("playlist_id"), playlistId},
        {QStringLiteral("privacy_shield_paused"), privacyShieldPaused},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("speed_bytes_per_sec"), speedBytesPerSec},
        {QStringLiteral("total_items"), totalItems},
        {QStringLiteral("updated_at"), updatedAt},
        {QStringLiteral("v"), v},
    };
}

QByteArray TransferProgressV1::canonicalJsonBytes(QString *errorOut) const {
    return toJcsBytes(toJson(), errorOut);
}

QString TransferProgressV1::sha256Hex(QString *errorOut) const {
    return toJcsSha256Hex(toJson(), errorOut);
}

std::optional<TransferProgressV1> TransferProgressV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kTransferProgressSchemaV1)) {
        return failNull<TransferProgressV1>(errorOut, QStringLiteral("unsupported transfer progress schema"));
    }
    qint64 ver = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("v"), 1, 1, ver, QStringLiteral("$"), errorOut)) {
        return failNull<TransferProgressV1>(errorOut, QStringLiteral("unsupported transfer progress version"));
    }
    if (!checkExactKeys(
            obj,
            {"schema", "v", "playlist_id", "updated_at", "total_items", "local_items", "cloud_items", "active_downloads", "aggregate_bytes_downloaded", "aggregate_bytes_total", "speed_bytes_per_sec", "eta_seconds", "privacy_shield_paused", "items"},
            QStringLiteral("$"),
            errorOut)) {
        return std::nullopt;
    }
    TransferProgressV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("playlist_id"), 128, out.playlistId, QStringLiteral("$"), errorOut)
        || !isValidPlaylistId(out.playlistId)) {
        return failNull<TransferProgressV1>(errorOut, QStringLiteral("invalid playlist_id in transfer progress"));
    }
    if (!readIsoUtcZ(obj, QStringLiteral("updated_at"), out.updatedAt, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("total_items"), 0, JcsCanonicalizer::kMaxSafeInteger, out.totalItems, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("local_items"), 0, JcsCanonicalizer::kMaxSafeInteger, out.localItems, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("cloud_items"), 0, JcsCanonicalizer::kMaxSafeInteger, out.cloudItems, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    if (out.localItems + out.cloudItems > out.totalItems) {
        return failNull<TransferProgressV1>(errorOut, QStringLiteral("local_items + cloud_items cannot exceed total_items"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("active_downloads"), 0, JcsCanonicalizer::kMaxSafeInteger, out.activeDownloads, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("aggregate_bytes_downloaded"), 0, JcsCanonicalizer::kMaxSafeInteger, out.aggregateBytesDownloaded, QStringLiteral("$"), errorOut)
        || !readStrictSafeInt(obj, QStringLiteral("aggregate_bytes_total"), 0, JcsCanonicalizer::kMaxSafeInteger, out.aggregateBytesTotal, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    if (out.aggregateBytesDownloaded > out.aggregateBytesTotal) {
        return failNull<TransferProgressV1>(errorOut, QStringLiteral("aggregate_bytes_downloaded cannot exceed aggregate_bytes_total"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("speed_bytes_per_sec"), 0, JcsCanonicalizer::kMaxSafeInteger, out.speedBytesPerSec, QStringLiteral("$"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("eta_seconds"), 0, JcsCanonicalizer::kMaxSafeInteger, out.etaSeconds, QStringLiteral("$"), errorOut)
        || !readStrictBool(obj, QStringLiteral("privacy_shield_paused"), out.privacyShieldPaused, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    const QJsonValue arrVal = obj.value(QStringLiteral("items"));
    if (!arrVal.isArray()) {
        return failNull<TransferProgressV1>(errorOut, QStringLiteral("$.items must be an array"));
    }
    const QJsonArray arr = arrVal.toArray();
    for (const QJsonValue &iv : arr) {
        if (!iv.isObject()) {
            return failNull<TransferProgressV1>(errorOut, QStringLiteral("$.items[] must be an object"));
        }
        const auto item = TransferProgressItemV1::fromJson(iv.toObject(), errorOut);
        if (!item) {
            return std::nullopt;
        }
        out.items.append(*item);
    }
    return out;
}

// ---------------------------------------------------------------------------
// ScreeningMarkerV1 (`omarchy.screening-marker/v1`)
// ---------------------------------------------------------------------------

QJsonObject ScreeningMarkerV1::toJson() const {
    return QJsonObject{
        {QStringLiteral("asset_sha256"), assetSha256},
        {QStringLiteral("author_kid"), authorKid},
        {QStringLiteral("category"), category},
        {QStringLiteral("created_at"), createdAt},
        {QStringLiteral("cubicle_thread_id"), optStrJson(cubicleThreadId)},
        {QStringLiteral("linked_playlist_id"), optStrJson(linkedPlaylistId)},
        {QStringLiteral("marker_id"), markerId},
        {QStringLiteral("note"), note},
        {QStringLiteral("range_end_ms"), optIntJson(rangeEndMs)},
        {QStringLiteral("take_group_id"), optStrJson(takeGroupId)},
        {QStringLiteral("target_studio_app"), optStrJson(targetStudioApp)},
        {QStringLiteral("timecode_ms"), timecodeMs},
        {QStringLiteral("v"), v},
        {QStringLiteral("verdict"), verdict},
        {QStringLiteral("schema"), schema},
    };
}

QByteArray ScreeningMarkerV1::canonicalJsonBytes(QString *errorOut) const {
    return toJcsBytes(toJson(), errorOut);
}

QString ScreeningMarkerV1::sha256Hex(QString *errorOut) const {
    return toJcsSha256Hex(toJson(), errorOut);
}

std::optional<ScreeningMarkerV1> ScreeningMarkerV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kScreeningMarkerSchemaV1)) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("unsupported screening marker schema"));
    }
    qint64 ver = 0;
    if (!readStrictSafeInt(obj, QStringLiteral("v"), 1, 1, ver, QStringLiteral("$"), errorOut)) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("unsupported screening marker version"));
    }
    if (!checkExactKeys(
            obj,
            {"schema", "v", "marker_id", "created_at", "author_kid", "asset_sha256", "take_group_id", "linked_playlist_id", "timecode_ms", "range_end_ms", "category", "verdict", "note", "target_studio_app", "cubicle_thread_id"},
            QStringLiteral("$"),
            errorOut)) {
        return std::nullopt;
    }

    ScreeningMarkerV1 out;
    if (!readStrictNonEmptyString(obj, QStringLiteral("marker_id"), 128, out.markerId, QStringLiteral("$"), errorOut)
        || !isValidMarkerId(out.markerId)) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("invalid marker_id"));
    }
    if (!readIsoUtcZ(obj, QStringLiteral("created_at"), out.createdAt, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("author_kid"), 128, out.authorKid, QStringLiteral("$"), errorOut)
        || !readStrictNonEmptyString(obj, QStringLiteral("asset_sha256"), 64, out.assetSha256, QStringLiteral("$"), errorOut)
        || !isLowerHex64(out.assetSha256)) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("invalid created_at, author_kid, or asset_sha256"));
    }
    if (!readNullableString(obj, QStringLiteral("take_group_id"), 128, out.takeGroupId, QStringLiteral("$"), errorOut)
        || !readNullableString(obj, QStringLiteral("linked_playlist_id"), 128, out.linkedPlaylistId, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    if (out.linkedPlaylistId.has_value() && !isValidPlaylistId(*out.linkedPlaylistId)) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("invalid linked_playlist_id"));
    }
    if (!readStrictSafeInt(obj, QStringLiteral("timecode_ms"), 0, JcsCanonicalizer::kMaxSafeInteger, out.timecodeMs, QStringLiteral("$"), errorOut)
        || !readNullablePositiveInt(obj, QStringLiteral("range_end_ms"), 1, JcsCanonicalizer::kMaxSafeInteger, out.rangeEndMs, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    if (out.rangeEndMs.has_value() && *out.rangeEndMs <= out.timecodeMs) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("range_end_ms must be > timecode_ms"));
    }
    if (!readEnumString(obj, QStringLiteral("category"), {"audio", "visual", "cut", "pacing", "metadata", "legal", "general"}, out.category, QStringLiteral("$"), errorOut)
        || !readEnumString(obj, QStringLiteral("verdict"), {"approved", "needs_fix", "rejected", "note"}, out.verdict, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    const QJsonValue noteVal = obj.value(QStringLiteral("note"));
    if (!noteVal.isString() || noteVal.toString().size() > kScreeningMarkerNoteMaxChars) {
        return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("$.note must be a string <= 2000 chars"));
    }
    out.note = noteVal.toString();
    for (const QChar ch : out.note) {
        const ushort u = ch.unicode();
        if (u == 0x007Fu || (u < 0x0020u && u != 0x0009u && u != 0x000Au && u != 0x000Du)) {
            return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("$.note must not contain ASCII control characters"));
        }
    }

    if (!readNullableString(obj, QStringLiteral("target_studio_app"), 64, out.targetStudioApp, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    if (out.targetStudioApp.has_value()) {
        const QString &app = *out.targetStudioApp;
        if (app != QLatin1String("open-creator-studio")
            && app != QLatin1String("dj-squircle-studio")
            && app != QLatin1String("showrunner-media-studio")) {
            return failNull<ScreeningMarkerV1>(errorOut, QStringLiteral("invalid target_studio_app"));
        }
    }
    if (!readNullableString(obj, QStringLiteral("cubicle_thread_id"), 128, out.cubicleThreadId, QStringLiteral("$"), errorOut)) {
        return std::nullopt;
    }
    return out;
}

// ---------------------------------------------------------------------------
// MediaCompanionCrypto — Epoch Item DEK Wrap / Unwrap
// ---------------------------------------------------------------------------

QByteArray MediaCompanionCrypto::buildEpochItemDekAadBytes(
    const QString &playlistId,
    qint64 epoch,
    const QString &itemId
) {
    const QJsonObject obj{
        {QStringLiteral("epoch"), epoch},
        {QStringLiteral("item_id"), itemId},
        {QStringLiteral("playlist_id"), playlistId},
        {QStringLiteral("v"), 1},
    };
    return toJcsBytes(obj, nullptr);
}

std::optional<QString> MediaCompanionCrypto::wrapItemDekWithEpochDek(
    const QByteArray &epochDek32,
    const QByteArray &itemDek32,
    const QString &playlistId,
    qint64 epoch,
    const QString &itemId,
    const QByteArray &explicitNonce12,
    QString *errorOut
) {
    if (epochDek32.size() != kVaultDekBytes || itemDek32.size() != kVaultDekBytes) {
        return failNull<QString>(errorOut, QStringLiteral("epochDek32 and itemDek32 must be 32 bytes"));
    }
    if (!isValidPlaylistId(playlistId) || epoch < 1 || !isValidItemId(itemId)) {
        return failNull<QString>(errorOut, QStringLiteral("invalid playlistId, epoch, or itemId"));
    }
    if (!explicitNonce12.isEmpty() && explicitNonce12.size() != kVaultGcmNonceBytes) {
        return failNull<QString>(errorOut, QStringLiteral("explicitNonce12 must be 12 bytes"));
    }

    const QByteArray info = buildEpochItemDekAadBytes(playlistId, epoch, itemId);
    if (info.isEmpty()) {
        return failNull<QString>(errorOut, QStringLiteral("failed to build epoch item DEK AAD"));
    }
    QByteArray wrapKey = hkdfSha256(epochDek32, QByteArray(kLinkedPlaylistItemDekSaltV1), info, 32);
    SecretByteArrayGuard keyGuard(wrapKey);

    const AesGcmParts enc = encryptAes256GcmParts(wrapKey, itemDek32, info, explicitNonce12);
    if (!enc.ok || enc.nonce12.size() != kVaultGcmNonceBytes || enc.ciphertext.size() != kVaultDekBytes || enc.tag16.size() != kVaultGcmTagBytes) {
        return failNull<QString>(errorOut, QStringLiteral("AES-256-GCM wrap failed: %1").arg(enc.error));
    }

    QByteArray raw;
    raw.reserve(kEpochWrappedItemDekBinaryBytes);
    raw.append(enc.nonce12);
    raw.append(enc.ciphertext);
    raw.append(enc.tag16);
    return QString::fromLatin1(raw.toBase64());
}

std::optional<QByteArray> MediaCompanionCrypto::unwrapItemDekWithEpochDek(
    const QByteArray &epochDek32,
    const QString &wrappedB64,
    const QString &playlistId,
    qint64 epoch,
    const QString &itemId,
    QString *errorOut
) {
    if (epochDek32.size() != kVaultDekBytes) {
        return failNull<QByteArray>(errorOut, QStringLiteral("epochDek32 must be 32 bytes"));
    }
    if (!isValidPlaylistId(playlistId) || epoch < 1 || !isValidItemId(itemId)) {
        return failNull<QByteArray>(errorOut, QStringLiteral("invalid playlistId, epoch, or itemId"));
    }
    if (!isCanonicalBase64InRange(wrappedB64, kEpochWrappedItemDekBinaryBytes, kEpochWrappedItemDekBinaryBytes)) {
        return failNull<QByteArray>(errorOut, QStringLiteral("wrappedB64 must decode to 60 bytes"));
    }

    const QByteArray raw = QByteArray::fromBase64(wrappedB64.toLatin1());
    if (raw.size() != kEpochWrappedItemDekBinaryBytes) {
        return failNull<QByteArray>(errorOut, QStringLiteral("decoded wrapped item DEK has invalid size"));
    }
    const QByteArray nonce12 = raw.left(kVaultGcmNonceBytes);
    const QByteArray ciphertext32 = raw.mid(kVaultGcmNonceBytes, kVaultDekBytes);
    const QByteArray tag16 = raw.right(kVaultGcmTagBytes);

    const QByteArray info = buildEpochItemDekAadBytes(playlistId, epoch, itemId);
    if (info.isEmpty()) {
        return failNull<QByteArray>(errorOut, QStringLiteral("failed to build epoch item DEK AAD"));
    }
    QByteArray wrapKey = hkdfSha256(epochDek32, QByteArray(kLinkedPlaylistItemDekSaltV1), info, 32);
    SecretByteArrayGuard keyGuard(wrapKey);

    const auto dec = decryptAes256GcmParts(wrapKey, nonce12, ciphertext32, tag16, info, errorOut);
    if (!dec.has_value() || dec->size() != kVaultDekBytes) {
        return failNull<QByteArray>(errorOut, errorOut && !errorOut->isEmpty() ? *errorOut : QStringLiteral("epoch item DEK unwrap failed"));
    }
    return dec;
}

bool MediaCompanionCrypto::validateManifestTransition(
    const LinkedPlaylistV1 &prev,
    const LinkedPlaylistV1 &next,
    QString *errorOut
) {
    if (prev.playlistId != next.playlistId) {
        if (errorOut) *errorOut = QStringLiteral("playlist_id mismatch across transition");
        return false;
    }
    if (next.epoch < prev.epoch) {
        if (errorOut) *errorOut = QStringLiteral("epoch rollback rejected");
        return false;
    }
    if (next.epoch == prev.epoch && next.revision <= prev.revision) {
        if (errorOut) *errorOut = QStringLiteral("non-monotonic revision rejected");
        return false;
    }
    const QString prevHash = prev.sha256Hex(errorOut);
    if (prevHash.isEmpty() || !next.parentRevisionSha256.has_value() || *next.parentRevisionSha256 != prevHash) {
        if (errorOut) *errorOut = QStringLiteral("parent_revision_sha256 must match prior manifest sha256");
        return false;
    }
    QString authorRole;
    for (const auto &m : prev.members) {
        if (m.kid == next.authorKid) {
            authorRole = m.role;
            break;
        }
    }
    if (authorRole != QLatin1String("owner") && authorRole != QLatin1String("editor")) {
        if (errorOut) *errorOut = QStringLiteral("author_kid is not an authorized owner or editor in prior epoch");
        return false;
    }
    const bool epochChanged = next.epoch > prev.epoch;
    bool membersChanged = prev.members.size() != next.members.size();
    if (!membersChanged) {
        for (int i = 0; i < prev.members.size(); ++i) {
            if (prev.members.at(i).kid != next.members.at(i).kid
                || prev.members.at(i).role != next.members.at(i).role
                || prev.members.at(i).wrappedEpochDekB64 != next.members.at(i).wrappedEpochDekB64) {
                membersChanged = true;
                break;
            }
        }
    }
    if ((epochChanged || membersChanged) && authorRole != QLatin1String("owner")) {
        if (errorOut) *errorOut = QStringLiteral("only an owner may advance epoch or modify members");
        return false;
    }
    return true;
}

} // namespace OmarchyKit::Crypto
