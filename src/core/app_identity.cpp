// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/app_identity.hpp"

#include <QRegularExpression>

namespace OmarchyKit::Core {

bool AppIdentity::isValid() const {
    if (appId.isEmpty() || appId == QLatin1String(".") || appId == QLatin1String("..")) {
        return false;
    }
    static const QRegularExpression kSlugRe(QStringLiteral(R"(\A[A-Za-z0-9._-]+\z)"));
    return kSlugRe.match(appId).hasMatch();
}

QString AppIdentity::effectiveConfigFolder() const {
    return configFolder.trimmed().isEmpty() ? appId : configFolder.trimmed();
}

QString AppIdentity::effectiveDataFolder() const {
    return dataFolder.trimmed().isEmpty() ? appId : dataFolder.trimmed();
}

QString AppIdentity::effectiveStateFolder() const {
    return stateFolder.trimmed().isEmpty() ? appId : stateFolder.trimmed();
}

QString AppIdentity::effectiveIpcServerName() const {
    if (!ipcServerName.trimmed().isEmpty()) {
        return ipcServerName.trimmed();
    }
    return appId + QStringLiteral("-ipc");
}

QString AppIdentity::envVarName(const QString &suffix) const {
    QString prefix = envPrefix.trimmed().isEmpty() ? appId : envPrefix.trimmed();
    prefix = prefix.toUpper();
    QString cleanSuffix = suffix.trimmed().toUpper();
    auto normalize = [](QString s) {
        for (QChar &ch : s) {
            if (!ch.isLetterOrNumber()) {
                ch = QLatin1Char('_');
            }
        }
        return s;
    };
    prefix = normalize(prefix);
    cleanSuffix = normalize(cleanSuffix);
    if (cleanSuffix.isEmpty()) {
        return prefix;
    }
    if (prefix.isEmpty()) {
        return cleanSuffix;
    }
    return prefix + QLatin1Char('_') + cleanSuffix;
}

QString AppIdentity::envFallback(
    const QString &suffix,
    const QString &fallbackEnvVar,
    const QString &defaultValue
) const {
    return envOrDefault(envVarName(suffix), fallbackEnvVar, defaultValue);
}

QString AppIdentity::envOrDefault(
    const QString &primaryVar,
    const QString &fallbackVar,
    const QString &defaultValue
) {
    if (!primaryVar.isEmpty()) {
        const QString primaryVal = qEnvironmentVariable(primaryVar.toUtf8().constData()).trimmed();
        if (!primaryVal.isEmpty()) {
            return primaryVal;
        }
    }
    if (!fallbackVar.isEmpty()) {
        const QString fallbackVal = qEnvironmentVariable(fallbackVar.toUtf8().constData()).trimmed();
        if (!fallbackVal.isEmpty()) {
            return fallbackVal;
        }
    }
    return defaultValue;
}

QJsonObject AppIdentity::toJson() const {
    return QJsonObject{
        {QStringLiteral("app_id"), appId},
        {QStringLiteral("display_name"), displayName},
        {QStringLiteral("version"), version},
        {QStringLiteral("config_folder"), effectiveConfigFolder()},
        {QStringLiteral("data_folder"), effectiveDataFolder()},
        {QStringLiteral("state_folder"), effectiveStateFolder()},
        {QStringLiteral("ipc_server_name"), effectiveIpcServerName()},
        {QStringLiteral("env_prefix"), envPrefix},
    };
}

} // namespace OmarchyKit::Core
