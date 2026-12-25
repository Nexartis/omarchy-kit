// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/agent_collab_profile_store.hpp"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTimeZone>

#include <exception>

namespace OmarchyKit::AgentMesh {

namespace {

constexpr const char *kCreateProfilesTableSql = R"SQL(
CREATE TABLE IF NOT EXISTS agent_collab_profiles (
    app_id TEXT PRIMARY KEY,
    profile_json TEXT NOT NULL,
    hlc_wall_ms INTEGER NOT NULL,
    hlc_logical INTEGER NOT NULL,
    hlc_node_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
)SQL";

} // namespace

AgentCollabProfileStore::AgentCollabProfileStore(
    SqliteStore *store,
    RuntimeGrantStore *grantStore,
    QObject *parent
)
    : QObject(parent),
      store_(store),
      grantStore_(grantStore),
      current_(Crypto::AgentCollabProfileV1::defaultForApp(QStringLiteral("omarchy-app"))) {
    if (store_ && store_->isOpen()) {
        (void)ensureSchema();
    }
}

void AgentCollabProfileStore::setGrantStore(RuntimeGrantStore *grantStore) {
    if (grantStore_ == grantStore) {
        return;
    }
    grantStore_ = grantStore;
    emit grantsChanged();
}

bool AgentCollabProfileStore::ensureSchema(QString *errorOut) {
    if (!store_ || !store_->isOpen()) {
        if (errorOut) *errorOut = QStringLiteral("SqliteStore is not open");
        return false;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteTransaction tx(store_->rawDb());
        SqliteStatement st(store_->rawDb(), kCreateProfilesTableSql);
        st.execDone();
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

void AgentCollabProfileStore::setAppId(const QString &appId) {
    (void)loadForApp(appId);
}

QVariantMap AgentCollabProfileStore::communication() const {
    return current_.communication.toJson().toVariantMap();
}

QVariantMap AgentCollabProfileStore::workspaceOverrides() const {
    return current_.workspaceOverrides.toVariantMap();
}

QVariantList AgentCollabProfileStore::activeGrants() const {
    return listActiveGrants();
}

void AgentCollabProfileStore::setLastError(const QString &err) {
    if (lastError_ != err) {
        lastError_ = err;
        emit lastErrorChanged();
    }
}

bool AgentCollabProfileStore::saveProfile(const Crypto::AgentCollabProfileV1 &profile, QString *errorOut) {
    QString valErr;
    const auto validated = Crypto::AgentCollabProfileV1::fromJson(profile.toJson(), &valErr);
    if (!validated.has_value()) {
        setLastError(valErr);
        if (errorOut) *errorOut = valErr;
        return false;
    }
    if (!store_ || !store_->isOpen()) {
        const QString msg = QStringLiteral("SqliteStore is not open");
        setLastError(msg);
        if (errorOut) *errorOut = msg;
        return false;
    }
    if (!ensureSchema(errorOut)) {
        if (errorOut) setLastError(*errorOut);
        return false;
    }

    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteTransaction tx(store_->rawDb());
        const HlcTimestamp hlc = store_->tickHlc();
        const QString nowIso = QDateTime::fromMSecsSinceEpoch(hlc.wallMs, QTimeZone::utc()).toString(Qt::ISODate);
        const QString compactJson = QString::fromUtf8(
            QJsonDocument(validated->toJson()).toJson(QJsonDocument::Compact)
        );
        SqliteStatement st(store_->rawDb(), R"SQL(
            INSERT INTO agent_collab_profiles(
                app_id, profile_json, hlc_wall_ms, hlc_logical, hlc_node_id, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(app_id) DO UPDATE SET
                profile_json = excluded.profile_json,
                hlc_wall_ms = excluded.hlc_wall_ms,
                hlc_logical = excluded.hlc_logical,
                hlc_node_id = excluded.hlc_node_id,
                updated_at = excluded.updated_at;
        )SQL");
        st.bindText(1, validated->appId);
        st.bindText(2, compactJson);
        st.bindInt64(3, hlc.wallMs);
        st.bindInt64(4, hlc.logical);
        st.bindText(5, hlc.nodeId);
        st.bindText(6, nowIso);
        st.execDone();
        tx.commit();
    } catch (const std::exception &ex) {
        const QString msg = QString::fromUtf8(ex.what());
        setLastError(msg);
        if (errorOut) *errorOut = msg;
        return false;
    }

    current_ = *validated;
    setLastError({});
    emit profileChanged();
    return true;
}

std::optional<Crypto::AgentCollabProfileV1> AgentCollabProfileStore::loadProfile(const QString &appId) const {
    const QString cleanId = appId.trimmed();
    if (cleanId.isEmpty() || !store_ || !store_->isOpen()) {
        return std::nullopt;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteStatement st(
            store_->rawDb(),
            "SELECT profile_json FROM agent_collab_profiles WHERE app_id = ?1;"
        );
        st.bindText(1, cleanId);
        if (!st.stepRow()) {
            return std::nullopt;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(st.colText(0).toUtf8());
        if (!doc.isObject()) {
            return std::nullopt;
        }
        return Crypto::AgentCollabProfileV1::fromJson(doc.object());
    } catch (...) {
        return std::nullopt;
    }
}

QVector<Crypto::AgentCollabProfileV1> AgentCollabProfileStore::listProfiles() const {
    QVector<Crypto::AgentCollabProfileV1> out;
    if (!store_ || !store_->isOpen()) {
        return out;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteStatement st(
            store_->rawDb(),
            "SELECT profile_json FROM agent_collab_profiles ORDER BY app_id ASC;"
        );
        while (st.stepRow()) {
            const QJsonDocument doc = QJsonDocument::fromJson(st.colText(0).toUtf8());
            if (!doc.isObject()) {
                continue;
            }
            if (const auto prof = Crypto::AgentCollabProfileV1::fromJson(doc.object()); prof.has_value()) {
                out.append(*prof);
            }
        }
    } catch (...) {
    }
    return out;
}

bool AgentCollabProfileStore::loadForApp(const QString &appId) {
    const QString clean = appId.trimmed();
    if (clean.isEmpty()) {
        setLastError(QStringLiteral("appId cannot be empty"));
        return false;
    }
    if (store_ && store_->isOpen()) {
        (void)ensureSchema();
    }
    if (const auto loaded = loadProfile(clean); loaded.has_value()) {
        current_ = *loaded;
        setLastError({});
        emit profileChanged();
        return true;
    }
    current_ = Crypto::AgentCollabProfileV1::defaultForApp(clean);
    setLastError({});
    emit profileChanged();
    return false;
}

bool AgentCollabProfileStore::updateProfile(const QVariantMap &patch) {
    QJsonObject merged = current_.toJson();

    auto applyField = [&](const QString &camelKey, const QString &snakeKey) {
        if (patch.contains(snakeKey)) {
            merged.insert(snakeKey, QJsonValue::fromVariant(patch.value(snakeKey)));
        } else if (patch.contains(camelKey)) {
            merged.insert(snakeKey, QJsonValue::fromVariant(patch.value(camelKey)));
        }
    };

    applyField(QStringLiteral("appId"), QStringLiteral("app_id"));
    applyField(QStringLiteral("personaId"), QStringLiteral("persona_id"));
    applyField(QStringLiteral("personaLabel"), QStringLiteral("persona_label"));
    applyField(QStringLiteral("rolePreset"), QStringLiteral("role_preset"));
    applyField(QStringLiteral("autonomyLevel"), QStringLiteral("autonomy_level"));
    applyField(QStringLiteral("privacyLevel"), QStringLiteral("privacy_level"));
    applyField(QStringLiteral("receiptDepth"), QStringLiteral("receipt_depth"));
    applyField(QStringLiteral("harnessId"), QStringLiteral("harness_id"));
    applyField(QStringLiteral("modelId"), QStringLiteral("model_id"));
    applyField(QStringLiteral("reasoningEffort"), QStringLiteral("reasoning_effort"));
    applyField(QStringLiteral("customInstructions"), QStringLiteral("custom_instructions"));

    if (patch.contains(QStringLiteral("communication"))) {
        QJsonObject commObj = merged.value(QStringLiteral("communication")).toObject();
        const QVariantMap commPatch = patch.value(QStringLiteral("communication")).toMap();
        for (auto it = commPatch.cbegin(); it != commPatch.cend(); ++it) {
            commObj.insert(it.key(), QJsonValue::fromVariant(it.value()));
        }
        merged.insert(QStringLiteral("communication"), commObj);
    }
    if (patch.contains(QStringLiteral("workspace_overrides"))) {
        merged.insert(
            QStringLiteral("workspace_overrides"),
            QJsonObject::fromVariantMap(patch.value(QStringLiteral("workspace_overrides")).toMap())
        );
    } else if (patch.contains(QStringLiteral("workspaceOverrides"))) {
        merged.insert(
            QStringLiteral("workspace_overrides"),
            QJsonObject::fromVariantMap(patch.value(QStringLiteral("workspaceOverrides")).toMap())
        );
    }

    QString err;
    const auto parsed = Crypto::AgentCollabProfileV1::fromJson(merged, &err);
    if (!parsed.has_value()) {
        setLastError(err);
        return false;
    }
    return saveProfile(*parsed, &err);
}

QVariantMap AgentCollabProfileStore::profileJson() const {
    return current_.toJson().toVariantMap();
}

QVariantList AgentCollabProfileStore::listActiveGrants() const {
    QVariantList out;
    if (!grantStore_) {
        return out;
    }
    const QVector<StoredGrantRecord> grants = grantStore_->listGrants(/*includeRevoked=*/false);
    out.reserve(grants.size());
    for (const StoredGrantRecord &g : grants) {
        out.append(QVariantMap{
            {QStringLiteral("grantId"), g.grantId},
            {QStringLiteral("grantKind"), g.grantKind},
            {QStringLiteral("subjectId"), g.subjectId},
            {QStringLiteral("missionId"), g.missionId},
            {QStringLiteral("audience"), g.audience},
            {QStringLiteral("trustTier"), g.trustTier},
            {QStringLiteral("scopes"), g.scopes},
            {QStringLiteral("issuedAtMs"), g.issuedAtMs},
            {QStringLiteral("expiresAtMs"), g.expiresAtMs.value_or(0)},
            {QStringLiteral("revoked"), g.revoked},
        });
    }
    return out;
}

bool AgentCollabProfileStore::revokeGrant(const QString &grantId, const QString &reason) {
    if (!grantStore_) {
        setLastError(QStringLiteral("RuntimeGrantStore is not attached"));
        return false;
    }
    const RevokeGrantResult res = grantStore_->revokeGrant(grantId, reason);
    if (!res.ok) {
        setLastError(res.error);
        return false;
    }
    setLastError({});
    emit grantsChanged();
    return true;
}

} // namespace OmarchyKit::AgentMesh
