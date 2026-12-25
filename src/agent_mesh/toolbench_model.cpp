// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/toolbench_model.hpp"

#include <QJsonObject>

namespace OmarchyKit::AgentMesh {

ToolbenchModel::ToolbenchModel(QObject *parent)
    : QAbstractListModel(parent) {}

int ToolbenchModel::rowCount(const QModelIndex &parent) const {
    if (parent.isValid()) {
        return 0;
    }
    return static_cast<int>(catalog_.tools.size());
}

QVariant ToolbenchModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= catalog_.tools.size()) {
        return {};
    }
    const Crypto::ToolbenchToolV1 &t = catalog_.tools.at(index.row());
    switch (role) {
    case NameRole:
        return t.name;
    case LabelRole:
        return t.label;
    case GroupRole:
        return t.group;
    case DescriptionRole:
        return t.description;
    case RiskTierRole:
        return t.riskTier;
    case SupportsDryRunRole:
        return t.supportsDryRun;
    case EnabledRole:
        return t.enabled;
    case TaintBlockedRole:
        return t.taintBlocked;
    case EffectiveBlockedRole:
        return tainted_ && t.taintBlocked;
    default:
        return {};
    }
}

QHash<int, QByteArray> ToolbenchModel::roleNames() const {
    return {
        {NameRole, QByteArrayLiteral("name")},
        {LabelRole, QByteArrayLiteral("label")},
        {GroupRole, QByteArrayLiteral("group")},
        {DescriptionRole, QByteArrayLiteral("description")},
        {RiskTierRole, QByteArrayLiteral("riskTier")},
        {SupportsDryRunRole, QByteArrayLiteral("supportsDryRun")},
        {EnabledRole, QByteArrayLiteral("enabled")},
        {TaintBlockedRole, QByteArrayLiteral("taintBlocked")},
        {EffectiveBlockedRole, QByteArrayLiteral("effectiveBlocked")},
    };
}

QStringList ToolbenchModel::groups() const {
    QStringList out;
    for (const auto &t : catalog_.tools) {
        if (!out.contains(t.group)) {
            out.append(t.group);
        }
    }
    return out;
}

void ToolbenchModel::setCatalog(const Crypto::ToolbenchCatalogV1 &catalog) {
    beginResetModel();
    catalog_ = catalog;
    endResetModel();
    emit catalogChanged();
    emit countChanged();
}

bool ToolbenchModel::loadFromJson(const QVariantMap &catalogMap) {
    const auto parsed = Crypto::ToolbenchCatalogV1::fromJson(QJsonObject::fromVariantMap(catalogMap));
    if (!parsed.has_value()) {
        return false;
    }
    setCatalog(*parsed);
    return true;
}

void ToolbenchModel::setTainted(bool tainted) {
    if (tainted_ == tainted) {
        return;
    }
    tainted_ = tainted;
    if (!catalog_.tools.isEmpty()) {
        emit dataChanged(index(0, 0), index(static_cast<int>(catalog_.tools.size()) - 1, 0), {EffectiveBlockedRole});
    }
    emit taintedChanged();
}

QVariantMap ToolbenchModel::toolToVariantMap(const Crypto::ToolbenchToolV1 &t) const {
    return QVariantMap{
        {QStringLiteral("name"), t.name},
        {QStringLiteral("label"), t.label},
        {QStringLiteral("group"), t.group},
        {QStringLiteral("description"), t.description},
        {QStringLiteral("riskTier"), t.riskTier},
        {QStringLiteral("supportsDryRun"), t.supportsDryRun},
        {QStringLiteral("enabled"), t.enabled},
        {QStringLiteral("taintBlocked"), t.taintBlocked},
        {QStringLiteral("effectiveBlocked"), tainted_ && t.taintBlocked},
    };
}

QVariantMap ToolbenchModel::toolAt(int index) const {
    if (index < 0 || index >= catalog_.tools.size()) {
        return {};
    }
    return toolToVariantMap(catalog_.tools.at(index));
}

QVariantMap ToolbenchModel::toolByName(const QString &name) const {
    for (const auto &t : catalog_.tools) {
        if (t.name == name) {
            return toolToVariantMap(t);
        }
    }
    return {};
}

bool ToolbenchModel::canInvoke(const QString &name) const {
    for (const auto &t : catalog_.tools) {
        if (t.name == name) {
            return t.enabled && !(tainted_ && t.taintBlocked);
        }
    }
    return false;
}

void ToolbenchModel::setToolEnabled(const QString &name, bool enabled) {
    for (qsizetype i = 0; i < catalog_.tools.size(); ++i) {
        if (catalog_.tools[i].name == name) {
            if (catalog_.tools[i].enabled != enabled) {
                catalog_.tools[i].enabled = enabled;
                const QModelIndex idx = index(static_cast<int>(i), 0);
                emit dataChanged(idx, idx, {EnabledRole});
            }
            return;
        }
    }
}

} // namespace OmarchyKit::AgentMesh
