// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QString>

namespace OmarchyKit::Core {

struct AppIdentity {
    QString appId = QStringLiteral("omarchy-app");
    QString displayName = QStringLiteral("Omarchy Application");
    QString version = QStringLiteral("0.1.0");
    QString configFolder;
    QString dataFolder;
    QString stateFolder;
    QString ipcServerName;
    QString envPrefix = QStringLiteral("OMARCHY");

    bool isValid() const;

    QString effectiveConfigFolder() const;
    QString effectiveDataFolder() const;
    QString effectiveStateFolder() const;
    QString effectiveIpcServerName() const;

    QString envVarName(const QString &suffix) const;
    QString envFallback(
        const QString &suffix,
        const QString &fallbackEnvVar = {},
        const QString &defaultValue = {}
    ) const;

    static QString envOrDefault(
        const QString &primaryVar,
        const QString &fallbackVar = {},
        const QString &defaultValue = {}
    );

    QJsonObject toJson() const;
};

} // namespace OmarchyKit::Core
