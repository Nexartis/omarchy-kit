// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/health_v2.hpp"

#include <QDateTime>

namespace OmarchyKit::Core {

QJsonObject HealthDegradation::toJson() const {
    return QJsonObject{
        {QStringLiteral("code"), code},
        {QStringLiteral("component"), component},
        {QStringLiteral("severity"), severity},
        {QStringLiteral("detail"), detail},
        {QStringLiteral("since"), sinceIso},
    };
}

std::optional<HealthDegradation> HealthDegradation::fromJson(const QJsonObject &obj) {
    const QString code = obj.value(QStringLiteral("code")).toString().trimmed();
    const QString component = obj.value(QStringLiteral("component")).toString().trimmed();
    const QString severity = obj.value(QStringLiteral("severity")).toString().trimmed().toLower();
    if (code.isEmpty() || component.isEmpty()) {
        return std::nullopt;
    }
    if (severity != QLatin1String("warn")
        && severity != QLatin1String("error")
        && severity != QLatin1String("critical")) {
        return std::nullopt;
    }
    HealthDegradation d;
    d.code = code;
    d.component = component;
    d.severity = severity;
    d.detail = obj.value(QStringLiteral("detail")).toString();
    d.sinceIso = obj.value(QStringLiteral("since")).toString();
    return d;
}

QString HealthV2Report::status() const {
    bool hasWarn = false;
    for (const HealthDegradation &d : degradations) {
        if (d.severity == QLatin1String("critical") || d.severity == QLatin1String("error")) {
            return QStringLiteral("unhealthy");
        }
        hasWarn = true;
    }
    return hasWarn ? QStringLiteral("degraded") : QStringLiteral("healthy");
}

void HealthV2Report::addDegradation(
    const QString &code,
    const QString &component,
    const QString &severity,
    const QString &detail
) {
    HealthDegradation d;
    d.code = code.trimmed();
    d.component = component.trimmed();
    const QString sev = severity.trimmed().toLower();
    d.severity = (sev == QLatin1String("critical") || sev == QLatin1String("error"))
        ? sev
        : QStringLiteral("warn");
    d.detail = detail.trimmed();
    d.sinceIso = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    degradations.append(d);
}

QJsonObject HealthV2Report::toJson() const {
    QJsonArray degArr;
    for (const HealthDegradation &d : degradations) {
        degArr.append(d.toJson());
    }
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("status"), status()},
        {QStringLiteral("boot_id"), bootId},
        {QStringLiteral("epoch"), epoch},
        {QStringLiteral("active_context_id"), activeContextId},
        {QStringLiteral("generated_at"),
         generatedAtIso.isEmpty() ? QDateTime::currentDateTimeUtc().toString(Qt::ISODate) : generatedAtIso},
        {QStringLiteral("degradation_count"), static_cast<int>(degradations.size())},
        {QStringLiteral("degradations"), degArr},
        {QStringLiteral("capabilities"), capabilities},
    };
    if (!service.isEmpty()) {
        obj.insert(QStringLiteral("service"), service);
    }
    if (!version.isEmpty()) {
        obj.insert(QStringLiteral("version"), version);
    }
    if (!metrics.isEmpty()) {
        obj.insert(QStringLiteral("metrics"), metrics);
    }
    return obj;
}

std::optional<HealthV2Report> HealthV2Report::fromJson(const QJsonObject &obj) {
    const QString schema = obj.value(QStringLiteral("schema")).toString().trimmed();
    if (schema.isEmpty()) {
        return std::nullopt;
    }
    HealthV2Report r;
    r.schema = schema;
    r.service = obj.value(QStringLiteral("service")).toString();
    r.version = obj.value(QStringLiteral("version")).toString();
    r.bootId = obj.value(QStringLiteral("boot_id")).toString();
    r.epoch = obj.value(QStringLiteral("epoch")).toInteger(1);
    r.activeContextId = obj.value(QStringLiteral("active_context_id")).toString(QStringLiteral("personal"));
    r.generatedAtIso = obj.value(QStringLiteral("generated_at")).toString();
    r.capabilities = obj.value(QStringLiteral("capabilities")).toObject();
    r.metrics = obj.value(QStringLiteral("metrics")).toObject();

    const QJsonArray arr = obj.value(QStringLiteral("degradations")).toArray();
    for (const QJsonValue &v : arr) {
        if (!v.isObject()) {
            return std::nullopt;
        }
        const auto d = HealthDegradation::fromJson(v.toObject());
        if (!d.has_value()) {
            return std::nullopt;
        }
        r.degradations.append(*d);
    }
    return r;
}

} // namespace OmarchyKit::Core
