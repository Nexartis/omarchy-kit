// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

namespace OmarchyKit::AgentMesh::Detail {

// The built-in policy has no way to choose between two grants of the same
// kind. Treat option IDs as opaque and reject ambiguous offers on both peers.
inline QString singleUseOptionId(const QJsonArray &options, bool allow) {
    const auto wanted = allow ? QLatin1String("allow_once") : QLatin1String("reject_once");
    QSet<QString> seen;
    QString chosen;
    for (const auto &value : options) {
        const auto option = value.toObject();
        const auto id = option.value(QStringLiteral("optionId")).toString();
        if (id.isEmpty() || id.trimmed() != id || seen.contains(id)) {
            return {};
        }
        seen.insert(id);
        if (option.value(QStringLiteral("kind")).toString() == wanted) {
            if (!chosen.isEmpty()) {
                return {};
            }
            chosen = id;
        }
    }
    return chosen;
}

} // namespace OmarchyKit::AgentMesh::Detail
