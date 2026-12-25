// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/playlist_handoff_wire.hpp"

#include <QAbstractListModel>
#include <QString>
#include <QStringList>
#include <QVariantMap>

namespace OmarchyKit::AgentMesh {

// Adapter-derived ToolbenchCatalogV1 list model for Omarchy.UI ToolbenchRail.
class ToolbenchModel : public QAbstractListModel {
    Q_OBJECT

    Q_PROPERTY(QString appId READ appId NOTIFY catalogChanged)
    Q_PROPERTY(QString agentId READ agentId NOTIFY catalogChanged)
    Q_PROPERTY(QString specialtyTitle READ specialtyTitle NOTIFY catalogChanged)
    Q_PROPERTY(int count READ count NOTIFY countChanged)
    Q_PROPERTY(bool tainted READ tainted WRITE setTainted NOTIFY taintedChanged)
    Q_PROPERTY(QStringList groups READ groups NOTIFY catalogChanged)

public:
    enum Roles {
        NameRole = Qt::UserRole + 1,
        LabelRole,
        GroupRole,
        DescriptionRole,
        RiskTierRole,
        SupportsDryRunRole,
        EnabledRole,
        TaintBlockedRole,
        EffectiveBlockedRole,
    };
    Q_ENUM(Roles)

    explicit ToolbenchModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    QString appId() const { return catalog_.appId; }
    QString agentId() const { return catalog_.agentId; }
    QString specialtyTitle() const { return catalog_.specialtyTitle; }
    int count() const { return static_cast<int>(catalog_.tools.size()); }
    bool tainted() const { return tainted_; }
    QStringList groups() const;

    const Crypto::ToolbenchCatalogV1 &catalog() const { return catalog_; }
    void setCatalog(const Crypto::ToolbenchCatalogV1 &catalog);

    Q_INVOKABLE bool loadFromJson(const QVariantMap &catalogMap);
    Q_INVOKABLE void setTainted(bool tainted);
    Q_INVOKABLE QVariantMap toolAt(int index) const;
    Q_INVOKABLE QVariantMap toolByName(const QString &name) const;
    Q_INVOKABLE bool canInvoke(const QString &name) const;
    Q_INVOKABLE void setToolEnabled(const QString &name, bool enabled);

signals:
    void catalogChanged();
    void countChanged();
    void taintedChanged();

private:
    QVariantMap toolToVariantMap(const Crypto::ToolbenchToolV1 &t) const;

    Crypto::ToolbenchCatalogV1 catalog_;
    bool tainted_ = false;
};

} // namespace OmarchyKit::AgentMesh
