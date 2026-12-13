// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Core {

struct HealthDegradation {
    QString code;
    QString component;
    QString severity; // "warn" | "error" | "critical"
    QString detail;
    QString sinceIso;

    QJsonObject toJson() const;
    static std::optional<HealthDegradation> fromJson(const QJsonObject &obj);
};

struct HealthV2Report {
    QString schema = QStringLiteral("omarchy-health/2");
    QString service;
    QString version;
    QString bootId;
    qint64 epoch = 1;
    QString activeContextId = QStringLiteral("personal");
    QString generatedAtIso;
    QVector<HealthDegradation> degradations;
    QJsonObject capabilities;
    QJsonObject metrics;

    QString status() const; // "healthy" | "degraded" | "unhealthy"
    void addDegradation(
        const QString &code,
        const QString &component,
        const QString &severity,
        const QString &detail
    );
    QJsonObject toJson() const;
    static std::optional<HealthV2Report> fromJson(const QJsonObject &obj);
};

} // namespace OmarchyKit::Core
