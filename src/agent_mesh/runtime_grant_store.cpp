// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/runtime_grant_store.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QQueue>
#include <QSet>
#include <QTimeZone>

#include <algorithm>
#include <stdexcept>

namespace OmarchyKit::AgentMesh {

namespace {

bool decodeBase64Flexible(const QString &encoded, QByteArray *out) {
    if (!out || encoded.isEmpty()) {
        return false;
    }
    const auto stdDec = QByteArray::fromBase64Encoding(
        encoded.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (stdDec) {
        *out = stdDec.decoded;
        return true;
    }
    const auto urlDec = QByteArray::fromBase64Encoding(
        encoded.toLatin1(),
        QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (urlDec) {
        *out = urlDec.decoded;
        return true;
    }
    return false;
}

QString toCompactJsonArray(const QStringList &items) {
    QJsonArray arr;
    for (const QString &s : items) {
        arr.append(s);
    }
    return QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));
}

QStringList parseJsonStringArray(const QString &raw) {
    QStringList out;
    const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
    if (doc.isArray()) {
        for (const QJsonValue &v : doc.array()) {
            const QString s = v.toString().trimmed();
            if (!s.isEmpty()) {
                out.append(s);
            }
        }
    }
    return out;
}

} // namespace

QJsonObject RuntimeGrantIssuer::toJson() const {
    return QJsonObject{
        {QStringLiteral("kind"), kind},
        {QStringLiteral("workspace"), workspace},
        {QStringLiteral("key_id"), keyId},
        {QStringLiteral("public_key"), publicKeyB64},
    };
}

std::optional<RuntimeGrantIssuer> RuntimeGrantIssuer::fromJson(const QJsonObject &obj) {
    const QString k = obj.value(QStringLiteral("kind")).toString().trimmed();
    const QString ws = obj.value(QStringLiteral("workspace")).toString().trimmed();
    const QString kid = obj.value(QStringLiteral("key_id")).toString().trimmed();
    const QString pk = obj.value(QStringLiteral("public_key")).toString().trimmed();
    if (k.isEmpty() || kid.isEmpty() || pk.isEmpty()) {
        return std::nullopt;
    }
    return RuntimeGrantIssuer{k, ws, kid, pk};
}

QJsonObject RuntimeGrantSubject::toJson() const {
    return QJsonObject{
        {QStringLiteral("kind"), kind},
        {QStringLiteral("id"), id},
    };
}

std::optional<RuntimeGrantSubject> RuntimeGrantSubject::fromJson(const QJsonObject &obj) {
    const QString k = obj.value(QStringLiteral("kind")).toString().trimmed();
    const QString id = obj.value(QStringLiteral("id")).toString().trimmed();
    if (k != QLatin1String("runtime") || id.isEmpty()) {
        return std::nullopt;
    }
    return RuntimeGrantSubject{k, id};
}

QJsonObject RuntimeGrantScope::toJson() const {
    QJsonArray caps;
    for (const QString &c : capabilities) {
        caps.append(c);
    }
    QJsonObject obj{
        {QStringLiteral("mission_id"), missionId},
        {QStringLiteral("capabilities"), caps},
    };
    if (!audience.trimmed().isEmpty()) {
        obj.insert(QStringLiteral("audience"), audience.trimmed());
    }
    if (!trustTier.trimmed().isEmpty()) {
        obj.insert(QStringLiteral("trust_tier"), trustTier.trimmed());
    }
    if (!txnContextHash.trimmed().isEmpty()) {
        obj.insert(QStringLiteral("txn_context_hash"), txnContextHash.trimmed());
    }
    return obj;
}

std::optional<RuntimeGrantScope> RuntimeGrantScope::fromJson(const QJsonObject &obj) {
    const QString mid = obj.value(QStringLiteral("mission_id")).toString().trimmed();
    const QJsonValue capsVal = obj.value(QStringLiteral("capabilities"));
    if (mid.isEmpty() || !capsVal.isArray()) {
        return std::nullopt;
    }
    QStringList caps;
    for (const QJsonValue &v : capsVal.toArray()) {
        const QString c = v.toString().trimmed();
        if (c.isEmpty()) {
            return std::nullopt;
        }
        caps.append(c);
    }
    if (caps.isEmpty()) {
        return std::nullopt;
    }
    RuntimeGrantScope sc;
    sc.missionId = mid;
    sc.capabilities = caps;
    sc.audience = obj.value(QStringLiteral("audience")).toString().trimmed();
    if (obj.contains(QStringLiteral("trust_tier"))) {
        sc.trustTier = obj.value(QStringLiteral("trust_tier")).toString().trimmed();
        if (!RuntimeGrantStore::isValidTrustTier(sc.trustTier)) {
            return std::nullopt;
        }
    }
    if (obj.contains(QStringLiteral("txn_context_hash"))) {
        sc.txnContextHash = obj.value(QStringLiteral("txn_context_hash")).toString().trimmed();
        if (!sc.txnContextHash.isEmpty() && !Crypto::isLowerHex64(sc.txnContextHash)) {
            return std::nullopt;
        }
    }
    return sc;
}

QJsonObject RuntimeGrant::bodyObject() const {
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("event_type"), eventType},
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("issued_at_ms"), issuedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs.has_value() ? QJsonValue(*expiresAtMs) : QJsonValue(QJsonValue::Null)},
        {QStringLiteral("issuer"), issuer.toJson()},
        {QStringLiteral("subject"), subject.toJson()},
        {QStringLiteral("scope"), scope.toJson()},
    };
    if (!grantChainRef.trimmed().isEmpty()) {
        obj.insert(QStringLiteral("grant_chain_ref"), grantChainRef.trimmed());
    }
    return obj;
}

QJsonObject RuntimeGrant::toJson() const {
    QJsonObject obj = bodyObject();
    obj.insert(QStringLiteral("signature"), signatureB64);
    return obj;
}

std::optional<RuntimeGrant> RuntimeGrant::fromJson(const QJsonObject &obj, QString *errorOut) {
    auto fail = [&](const QString &msg) -> std::optional<RuntimeGrant> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kRuntimeGrantSchemaV1)
        || obj.value(QStringLiteral("event_type")).toString() != QLatin1String(kRuntimeGrantEventType)) {
        return fail(QStringLiteral("runtime_grant_invalid"));
    }
    const QString gid = obj.value(QStringLiteral("grant_id")).toString().trimmed();
    if (!RuntimeGrantStore::isValidGrantId(gid)) {
        return fail(QStringLiteral("runtime_grant_invalid"));
    }
    const QJsonValue issuedVal = obj.value(QStringLiteral("issued_at_ms"));
    if (!issuedVal.isDouble()) {
        return fail(QStringLiteral("runtime_grant_invalid"));
    }
    const qint64 issuedMs = issuedVal.toInteger();
    std::optional<qint64> expiresMs;
    const QJsonValue expVal = obj.value(QStringLiteral("expires_at_ms"));
    if (!expVal.isNull() && !expVal.isUndefined()) {
        if (!expVal.isDouble()) {
            return fail(QStringLiteral("runtime_grant_invalid"));
        }
        expiresMs = expVal.toInteger();
    }
    const auto issuer = RuntimeGrantIssuer::fromJson(obj.value(QStringLiteral("issuer")).toObject());
    const auto subject = RuntimeGrantSubject::fromJson(obj.value(QStringLiteral("subject")).toObject());
    const auto scope = RuntimeGrantScope::fromJson(obj.value(QStringLiteral("scope")).toObject());
    const QString sig = obj.value(QStringLiteral("signature")).toString().trimmed();
    if (!issuer.has_value() || !subject.has_value() || !scope.has_value() || sig.isEmpty()) {
        return fail(QStringLiteral("runtime_grant_invalid"));
    }
    RuntimeGrant g;
    g.grantId = gid;
    g.issuedAtMs = issuedMs;
    g.expiresAtMs = expiresMs;
    g.issuer = *issuer;
    g.subject = *subject;
    g.scope = *scope;
    g.grantChainRef = obj.value(QStringLiteral("grant_chain_ref")).toString().trimmed();
    g.signatureB64 = sig;
    return g;
}

QJsonObject RuntimeGrantVerifyResult::toJson() const {
    QJsonArray caps;
    for (const QString &c : capabilities) {
        caps.append(c);
    }
    return QJsonObject{
        {QStringLiteral("ok"), ok},
        {QStringLiteral("error_code"), errorCode},
        {QStringLiteral("reason"), reason},
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("subject_id"), subjectId},
        {QStringLiteral("mission_id"), missionId},
        {QStringLiteral("capabilities"), caps},
        {QStringLiteral("signature_valid"), signatureValid},
    };
}

QJsonObject StoredGrantRecord::toJson() const {
    QJsonArray arr;
    for (const QString &s : scopes) {
        arr.append(s);
    }
    return QJsonObject{
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("grant_kind"), grantKind},
        {QStringLiteral("issuer_did"), issuerDid},
        {QStringLiteral("subject_id"), subjectId},
        {QStringLiteral("mission_id"), missionId},
        {QStringLiteral("audience"), audience},
        {QStringLiteral("scopes"), arr},
        {QStringLiteral("trust_tier"), trustTier},
        {QStringLiteral("par_hash_sha256"), parHashSha256},
        {QStringLiteral("grant_chain_ref"), grantChainRef},
        {QStringLiteral("txn_context_hash"), txnContextHash},
        {QStringLiteral("issued_at_ms"), issuedAtMs},
        {QStringLiteral("expires_at_ms"), expiresAtMs.has_value() ? QJsonValue(*expiresAtMs) : QJsonValue(QJsonValue::Null)},
        {QStringLiteral("revoked"), revoked},
        {QStringLiteral("revoked_at_ms"), revokedAtMs},
        {QStringLiteral("revocation_reason"), revocationReason},
        {QStringLiteral("revocation_receipt_id"), revocationReceiptId},
        {QStringLiteral("max_ops"), maxOps},
        {QStringLiteral("used_ops"), usedOps},
    };
}

RuntimeGrantStore::RuntimeGrantStore(SqliteStore *store)
    : store_(store) {}

bool RuntimeGrantStore::isValidGrantId(const QString &grantId) {
    return (grantId.startsWith(QLatin1String("rg_")) || grantId.startsWith(QLatin1String("rg-")))
        && grantId.size() > 3 && grantId.size() <= 128;
}

bool RuntimeGrantStore::isValidTrustTier(const QString &tier) {
    return trustTierRank(tier) >= 0;
}

int RuntimeGrantStore::trustTierRank(const QString &tier) {
    const QString t = tier.trimmed();
    if (t == QLatin1String("T0")) return 0;
    if (t == QLatin1String("T1")) return 1;
    if (t == QLatin1String("T2")) return 2;
    if (t == QLatin1String("T3")) return 3;
    if (t == QLatin1String("T4")) return 4;
    return -1;
}

bool RuntimeGrantStore::isAllowedSubjectTransition(const QString &parentSubjectId, const QString &childSubjectId) {
    const QString parent = parentSubjectId.trimmed();
    const QString child = childSubjectId.trimmed();
    if (parent.isEmpty() || child.isEmpty()) {
        return false;
    }
    if (child == parent) {
        return true;
    }
    // Explicit narrowing transition: mcp.sock -> herdr only.
    return parent == QLatin1String("mcp.sock") && child == QLatin1String("herdr");
}

std::optional<RuntimeGrant> RuntimeGrantStore::mintLocalGrant(
    const MintRuntimeGrantRequest &req,
    const Crypto::ReceiptSigner &signer,
    qint64 nowMs,
    QString *errorOut
) {
    auto fail = [&](const QString &msg) -> std::optional<RuntimeGrant> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };
    if (!signer.isValid()) {
        return fail(QStringLiteral("invalid ReceiptSigner"));
    }
    if (req.subjectId.trimmed().isEmpty() || req.missionId.trimmed().isEmpty() || req.capabilities.isEmpty()) {
        return fail(QStringLiteral("subjectId, missionId, and non-empty capabilities are required"));
    }
    if (!isValidTrustTier(req.trustTier.trimmed())) {
        return fail(QStringLiteral("invalid trust_tier"));
    }
    if (!req.txnContextHash.trimmed().isEmpty() && !Crypto::isLowerHex64(req.txnContextHash.trimmed())) {
        return fail(QStringLiteral("txnContextHash must be 64 lowercase hex characters"));
    }
    if (req.expiresInMs.has_value() && *req.expiresInMs <= 0) {
        return fail(QStringLiteral("expiresInMs must be positive when provided"));
    }

    const qint64 ts = nowMs > 0 ? nowMs : QDateTime::currentMSecsSinceEpoch();
    const QString gid = !req.explicitGrantId.trimmed().isEmpty()
        ? req.explicitGrantId.trimmed()
        : (QString::fromLatin1(kRuntimeGrantIdPrefix) + QString::fromLatin1(Crypto::randomBytes(16).toHex()));
    if (!isValidGrantId(gid)) {
        return fail(QStringLiteral("grantId must start with rg_ or rg-"));
    }

    RuntimeGrant grant;
    grant.grantId = gid;
    grant.issuedAtMs = ts;
    if (req.expiresInMs.has_value()) {
        grant.expiresAtMs = ts + *req.expiresInMs;
    }
    grant.issuer.kind = req.issuerKind.trimmed().isEmpty() ? QStringLiteral("omarchy-meshd") : req.issuerKind.trimmed();
    grant.issuer.workspace = req.workspace.trimmed();
    grant.issuer.keyId = signer.signerKeyRef();
    grant.issuer.publicKeyB64 = signer.ed25519PubkeyB64();
    grant.subject.kind = QStringLiteral("runtime");
    grant.subject.id = req.subjectId.trimmed();
    grant.scope.missionId = req.missionId.trimmed();
    for (const QString &c : req.capabilities) {
        const QString t = c.trimmed();
        if (t.isEmpty()) {
            return fail(QStringLiteral("capability entry cannot be empty"));
        }
        grant.scope.capabilities.append(t);
    }
    grant.scope.audience = req.audience.trimmed();
    grant.scope.trustTier = req.trustTier.trimmed();
    grant.scope.txnContextHash = req.txnContextHash.trimmed();
    grant.grantChainRef = req.grantChainRef.trimmed();

    QByteArray canonicalBody;
    try {
        canonicalBody = Crypto::JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(grant.bodyObject()));
    } catch (const std::exception &ex) {
        return fail(QString::fromUtf8(ex.what()));
    }
    const QByteArray sig = signer.signRawEd25519(canonicalBody);
    grant.signatureB64 = QString::fromLatin1(sig.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));

    if (store_ && store_->isOpen()) {
        std::lock_guard<std::recursive_mutex> lock(store_->mutex());
        if (!grant.grantChainRef.isEmpty()) {
            if (isGrantRevoked(grant.grantChainRef)) {
                return fail(QStringLiteral("parent grant_chain_ref is already revoked"));
            }
            if (const auto parent = getGrant(grant.grantChainRef); parent.has_value()) {
                if (!parent->trustTier.trimmed().isEmpty() && isValidTrustTier(parent->trustTier)) {
                    const int childRank = trustTierRank(grant.scope.trustTier);
                    const int parentRank = trustTierRank(parent->trustTier);
                    if (childRank < 0 || parentRank < 0 || childRank < parentRank) {
                        return fail(QStringLiteral("runtime_grant_attenuation_violation: child trust_tier cannot escalate beyond parent"));
                    }
                }
                if (!parent->subjectId.trimmed().isEmpty()
                    && !isAllowedSubjectTransition(parent->subjectId, grant.subject.id)) {
                    return fail(QStringLiteral("runtime_grant_attenuation_violation: child subject_id violates parent continuity"));
                }
            }
        }
        try {
            SqliteTransaction tx(store_->rawDb());
            const HlcTimestamp hlc = store_->tickHlc();
            SqliteStatement st(store_->rawDb(), R"SQL(
                INSERT INTO runtime_grants(
                    grant_id, grant_kind, issuer_did, subject_id, mission_id, audience,
                    scopes_json, trust_tier, par_hash_sha256, grant_chain_ref, txn_context_hash,
                    grant_json, issued_at_ms, expires_at_ms, revoked, max_ops, used_ops,
                    hlc_wall_ms, hlc_logical, hlc_node_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', ?9, ?10, ?11, ?12, ?13, 0, ?14, 0, ?15, ?16, ?17);
            )SQL");
            st.bindText(1, grant.grantId);
            st.bindText(2, grant.grantChainRef.isEmpty() ? QStringLiteral("local_root") : QStringLiteral("local_chained"));
            st.bindText(3, signer.signerDid());
            st.bindText(4, grant.subject.id);
            st.bindText(5, grant.scope.missionId);
            st.bindText(6, grant.scope.audience);
            st.bindText(7, toCompactJsonArray(grant.scope.capabilities));
            st.bindText(8, grant.scope.trustTier);
            st.bindText(9, grant.grantChainRef);
            st.bindText(10, grant.scope.txnContextHash);
            st.bindText(11, QString::fromUtf8(QJsonDocument(grant.toJson()).toJson(QJsonDocument::Compact)));
            st.bindInt64(12, grant.issuedAtMs);
            if (grant.expiresAtMs.has_value()) {
                st.bindInt64(13, *grant.expiresAtMs);
            } else {
                st.bindNull(13);
            }
            st.bindInt(14, std::max(0, req.maxOps));
            st.bindInt64(15, hlc.wallMs);
            st.bindInt64(16, hlc.logical);
            st.bindText(17, hlc.nodeId);
            st.execDone();
            tx.commit();
        } catch (const std::exception &ex) {
            return fail(QString::fromUtf8(ex.what()));
        }

        store_->appendOplog(
            store_->contextId(),
            QStringLiteral("runtime_grant.mint"),
            grant.grantId,
            QStringLiteral("minted"),
            {},
            QJsonObject{
                {QStringLiteral("subject_id"), grant.subject.id},
                {QStringLiteral("mission_id"), grant.scope.missionId},
                {QStringLiteral("grant_chain_ref"), grant.grantChainRef},
            },
            &signer
        );
    }

    return grant;
}

RuntimeGrantVerifyResult RuntimeGrantStore::verifyLocalGrant(
    const RuntimeGrant &grant,
    const RuntimeGrantVerifyOptions &options
) const {
    RuntimeGrantVerifyResult res;
    res.grantId = grant.grantId;
    res.subjectId = grant.subject.id;
    res.missionId = grant.scope.missionId;
    res.capabilities = grant.scope.capabilities;

    auto deny = [&](const QString &code, const QString &reason) -> RuntimeGrantVerifyResult {
        res.ok = false;
        res.errorCode = code;
        res.reason = reason;
        return res;
    };

    if (grant.schema != QLatin1String(kRuntimeGrantSchemaV1)
        || grant.eventType != QLatin1String(kRuntimeGrantEventType)
        || !isValidGrantId(grant.grantId)
        || grant.subject.kind != QLatin1String("runtime")
        || grant.subject.id.trimmed().isEmpty()
        || grant.scope.missionId.trimmed().isEmpty()
        || grant.scope.capabilities.isEmpty()) {
        return deny(QStringLiteral("runtime_grant_invalid"), QStringLiteral("Malformed runtime grant structure"));
    }

    QByteArray pubRaw;
    QByteArray sigRaw;
    if (!decodeBase64Flexible(grant.issuer.publicKeyB64, &pubRaw) || pubRaw.size() != 32
        || !decodeBase64Flexible(grant.signatureB64, &sigRaw) || sigRaw.size() != 64) {
        return deny(QStringLiteral("runtime_grant_signature_invalid"), QStringLiteral("Invalid Ed25519 key or signature encoding"));
    }

    QByteArray canonicalBody;
    try {
        canonicalBody = Crypto::JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(grant.bodyObject()));
    } catch (const std::exception &ex) {
        return deny(QStringLiteral("runtime_grant_invalid"), QString::fromUtf8(ex.what()));
    }

    if (!Crypto::verifyEd25519Raw(pubRaw, canonicalBody, sigRaw)) {
        return deny(QStringLiteral("runtime_grant_signature_invalid"), QStringLiteral("Ed25519 signature verification failed"));
    }
    res.signatureValid = true;

    if (options.trustedPublicKeysB64.isEmpty()) {
        return deny(QStringLiteral("runtime_grant_trusted_key_required"), QStringLiteral("Trusted issuer public keys list must not be empty"));
    }
    bool trustedIssuerMatched = false;
    for (const QString &trustedKey : options.trustedPublicKeysB64) {
        QByteArray trustedRaw;
        if (decodeBase64Flexible(trustedKey.trimmed(), &trustedRaw) && trustedRaw.size() == 32
            && Core::FsUtil::constantTimeEquals(pubRaw, trustedRaw)) {
            trustedIssuerMatched = true;
            break;
        }
    }
    if (!trustedIssuerMatched) {
        return deny(QStringLiteral("runtime_grant_issuer_untrusted"), QStringLiteral("Issuer public key is not trusted"));
    }

    const qint64 now = options.nowMs > 0 ? options.nowMs : QDateTime::currentMSecsSinceEpoch();
    if (grant.issuedAtMs > 0 && now < grant.issuedAtMs) {
        return deny(QStringLiteral("runtime_grant_not_yet_valid"), QStringLiteral("Runtime grant is not yet valid"));
    }
    if (grant.expiresAtMs.has_value() && now >= *grant.expiresAtMs) {
        return deny(QStringLiteral("runtime_grant_expired"), QStringLiteral("Runtime grant has expired"));
    }

    if (isGrantRevoked(grant.grantId) || (!grant.grantChainRef.isEmpty() && isGrantRevoked(grant.grantChainRef))) {
        return deny(QStringLiteral("runtime_grant_revoked"), QStringLiteral("Runtime grant or ancestor has been revoked"));
    }

    if (!grant.grantChainRef.trimmed().isEmpty()) {
        if (!store_ || !store_->isOpen()) {
            return deny(QStringLiteral("runtime_grant_chain_missing"), QStringLiteral("Store closed; cannot verify ancestor chain"));
        }
        QSet<QString> visitedChain;
        visitedChain.insert(grant.grantId);
        QString curAncestor = grant.grantChainRef.trimmed();
        QStringList curCaps = grant.scope.capabilities;
        std::optional<qint64> curExpiry = grant.expiresAtMs;
        QString curTrustTier = grant.scope.trustTier.trimmed();
        QString curSubject = grant.subject.id.trimmed();
        const QString curMission = grant.scope.missionId;
        const QString curAudience = grant.scope.audience;
        const QString curTxn = grant.scope.txnContextHash;

        for (int depth = 0; !curAncestor.isEmpty(); ++depth) {
            if (depth >= Crypto::DelegationChainVerifier::kMaxDelegationDepth || visitedChain.contains(curAncestor)) {
                return deny(QStringLiteral("runtime_grant_chain_invalid"), QStringLiteral("Runtime grant chain depth exceeded or cyclic"));
            }
            visitedChain.insert(curAncestor);

            const std::optional<StoredGrantRecord> anc = getGrant(curAncestor);
            if (!anc.has_value()) {
                return deny(QStringLiteral("runtime_grant_chain_missing"), QStringLiteral("Ancestor grant not found: ") + curAncestor);
            }
            if (anc->revoked) {
                return deny(QStringLiteral("runtime_grant_revoked"), QStringLiteral("Ancestor grant has been revoked"));
            }
            if (anc->issuedAtMs > 0 && now < anc->issuedAtMs) {
                return deny(QStringLiteral("runtime_grant_not_yet_valid"), QStringLiteral("Ancestor grant is not yet valid"));
            }
            if (anc->expiresAtMs.has_value() && now >= *anc->expiresAtMs) {
                return deny(QStringLiteral("runtime_grant_expired"), QStringLiteral("Ancestor grant has expired"));
            }
            if (anc->expiresAtMs.has_value() && (!curExpiry.has_value() || *curExpiry > *anc->expiresAtMs)) {
                return deny(QStringLiteral("runtime_grant_attenuation_violation"), QStringLiteral("Child grant expiry exceeds ancestor expiry"));
            }
            if (!anc->missionId.isEmpty() && curMission != anc->missionId) {
                return deny(QStringLiteral("runtime_grant_attenuation_violation"), QStringLiteral("Child grant mission diverges from ancestor"));
            }
            if (!anc->audience.isEmpty() && curAudience != anc->audience) {
                return deny(QStringLiteral("runtime_grant_attenuation_violation"), QStringLiteral("Child grant audience diverges from ancestor"));
            }
            if (!anc->txnContextHash.isEmpty() && curTxn != anc->txnContextHash) {
                return deny(QStringLiteral("runtime_grant_attenuation_violation"), QStringLiteral("Child grant txn_context_hash diverges from ancestor"));
            }
            if (!anc->trustTier.trimmed().isEmpty() && isValidTrustTier(anc->trustTier)) {
                const int childRank = trustTierRank(curTrustTier);
                const int parentRank = trustTierRank(anc->trustTier);
                if (childRank < 0 || parentRank < 0 || childRank < parentRank) {
                    return deny(
                        QStringLiteral("runtime_grant_attenuation_violation"),
                        QStringLiteral("Child grant trust_tier (%1) escalates beyond ancestor trust_tier (%2)")
                            .arg(curTrustTier, anc->trustTier.trimmed())
                    );
                }
            }
            if (!anc->subjectId.trimmed().isEmpty()
                && !isAllowedSubjectTransition(anc->subjectId, curSubject)) {
                return deny(
                    QStringLiteral("runtime_grant_attenuation_violation"),
                    QStringLiteral("Child grant subject.id (%1) violates ancestor continuity (%2)")
                        .arg(curSubject, anc->subjectId.trimmed())
                );
            }
            for (const QString &cap : curCaps) {
                if (!anc->scopes.contains(cap)) {
                    return deny(QStringLiteral("runtime_grant_attenuation_violation"), QStringLiteral("Child grant capability widens ancestor scope: ") + cap);
                }
            }
            curCaps = anc->scopes;
            curExpiry = anc->expiresAtMs;
            curTrustTier = anc->trustTier.trimmed();
            curSubject = anc->subjectId.trimmed();
            curAncestor = anc->grantChainRef.trimmed();
        }
    }

    if (!options.requiredMissionId.isEmpty() && grant.scope.missionId != options.requiredMissionId) {
        return deny(QStringLiteral("runtime_grant_mission_mismatch"), QStringLiteral("Grant mission does not match"));
    }
    if (!options.requiredSubjectId.isEmpty() && grant.subject.id != options.requiredSubjectId) {
        return deny(QStringLiteral("runtime_grant_subject_mismatch"), QStringLiteral("Grant subject does not match"));
    }
    if (!options.requiredAudience.isEmpty() && grant.scope.audience != options.requiredAudience) {
        return deny(QStringLiteral("runtime_grant_audience_mismatch"), QStringLiteral("Grant audience does not match"));
    }
    if (!options.requiredTxnContextHash.isEmpty() && grant.scope.txnContextHash != options.requiredTxnContextHash) {
        return deny(QStringLiteral("runtime_grant_txn_context_mismatch"), QStringLiteral("WIMSE txn_context_hash mismatch"));
    }
    for (const QString &cap : options.requiredCapabilities) {
        if (!grant.scope.capabilities.contains(cap)) {
            return deny(QStringLiteral("runtime_grant_capability_denied"), QStringLiteral("Missing capability: ") + cap);
        }
    }

    res.ok = true;
    return res;
}

bool RuntimeGrantStore::storeDelegationChain(
    const QVector<Crypto::AuthorityGrantV1> &chain,
    const QString &rootGrantRef,
    QString *errorOut,
    int maxOps
) {
    if (!store_ || !store_->isOpen()) {
        if (errorOut) *errorOut = QStringLiteral("SqliteStore is not open");
        return false;
    }
    if (chain.isEmpty() || chain.size() > Crypto::DelegationChainVerifier::kMaxDelegationDepth) {
        if (errorOut) *errorOut = QStringLiteral("delegation chain empty or exceeds MAX_DELEGATION_DEPTH=10");
        return false;
    }

    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteTransaction tx(store_->rawDb());
        for (int i = 0; i < chain.size(); ++i) {
            const Crypto::AuthorityGrantV1 &g = chain.at(i);
            const QString parentRef = (i == 0) ? rootGrantRef.trimmed() : chain.at(i - 1).grantId.trimmed();
            if (!parentRef.isEmpty() && isGrantRevoked(parentRef)) {
                if (errorOut) *errorOut = QStringLiteral("parent grant in chain is already revoked: ") + parentRef;
                return false;
            }
            const HlcTimestamp hlc = store_->tickHlc();
            const int hopMaxOps = (i == chain.size() - 1) ? std::max(0, maxOps) : 0;
            SqliteStatement st(store_->rawDb(), R"SQL(
                INSERT OR ABORT INTO runtime_grants(
                    grant_id, grant_kind, issuer_did, subject_id, mission_id, audience,
                    scopes_json, trust_tier, par_hash_sha256, grant_chain_ref, txn_context_hash,
                    grant_json, issued_at_ms, expires_at_ms, revoked, max_ops, used_ops,
                    hlc_wall_ms, hlc_logical, hlc_node_id
                ) VALUES (?1, 'delegation_hop', ?2, ?3, '', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, 0, ?14, ?15, ?16);
            )SQL");
            st.bindText(1, g.grantId);
            st.bindText(2, g.delegator);
            st.bindText(3, g.delegate);
            st.bindText(4, g.audience);
            st.bindText(5, toCompactJsonArray(g.scopes));
            st.bindText(6, QStringLiteral("R%1").arg(g.coarAssuranceRung));
            st.bindText(7, g.parHashSha256);
            st.bindText(8, parentRef);
            st.bindText(9, g.txnContextHash);
            st.bindText(10, QString::fromUtf8(QJsonDocument(g.toJson()).toJson(QJsonDocument::Compact)));
            st.bindInt64(11, g.issuedAtMs);
            st.bindInt64(12, g.expiresAtMs);
            st.bindInt(13, hopMaxOps);
            st.bindInt64(14, hlc.wallMs);
            st.bindInt64(15, hlc.logical);
            st.bindText(16, hlc.nodeId);
            st.execDone();
        }
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

std::optional<Crypto::AuthorityGrantV1> RuntimeGrantStore::mintAttenuatedHandbackGrant(
    const MintHandbackGrantRequest &req,
    const Crypto::ReceiptSigner &signer,
    qint64 nowMs,
    QString *errorOut
) {
    auto fail = [&](const QString &msg) -> std::optional<Crypto::AuthorityGrantV1> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };
    if (!signer.isValid()) {
        return fail(QStringLiteral("invalid ReceiptSigner"));
    }
    if (!store_ || !store_->isOpen()) {
        return fail(QStringLiteral("SqliteStore is not open"));
    }
    const QString delegateDid = req.delegateDid.trimmed();
    const QString audience = req.audience.trimmed();
    if (delegateDid.isEmpty() || audience.isEmpty() || req.scopes.isEmpty()) {
        return fail(QStringLiteral("delegateDid, audience, and non-empty scopes are required"));
    }
    if (req.ttlMs <= 0 || req.ttlMs > 24LL * 3600LL * 1000LL) {
        return fail(QStringLiteral("ttlMs must be in (0, 24h]"));
    }
    if (req.maxOps <= 0 || req.maxOps > 10000) {
        return fail(QStringLiteral("maxOps must be in [1, 10000]"));
    }
    if (req.coarAssuranceRung < Crypto::DelegationChainVerifier::kMinCoarRung
        || req.coarAssuranceRung > Crypto::DelegationChainVerifier::kMaxCoarRung) {
        return fail(QStringLiteral("coarAssuranceRung out of bounds (0..4)"));
    }
    const QString txnHash = req.txnContextHash.trimmed();
    if (!txnHash.isEmpty() && !Crypto::isLowerHex64(txnHash)) {
        return fail(QStringLiteral("txnContextHash must be 64 lowercase hex characters"));
    }

    QStringList cleanScopes;
    QSet<QString> seenScopes;
    for (const QString &s : req.scopes) {
        const QString c = s.trimmed();
        if (c.isEmpty()) {
            return fail(QStringLiteral("scope entry cannot be empty"));
        }
        if (!seenScopes.contains(c)) {
            seenScopes.insert(c);
            cleanScopes.append(c);
        }
    }

    const qint64 now = nowMs > 0 ? nowMs : QDateTime::currentMSecsSinceEpoch();
    qint64 expiresAtMs = now + req.ttlMs;
    QString parentRef = req.rootGrantRef.trimmed();
    if (req.parentGrant.has_value()) {
        const QString parentId = req.parentGrant->grantId.trimmed();
        if (parentId.isEmpty()) {
            return fail(QStringLiteral("parent grant_id is empty"));
        }
        // Never allow rootGrantRef to detach a child from its cryptographic parentGrant!
        if (!parentRef.isEmpty() && parentRef != parentId) {
            return fail(QStringLiteral("rootGrantRef conflicts with parentGrant.grantId"));
        }
        parentRef = parentId;

        std::lock_guard<std::recursive_mutex> lock(store_->mutex());
        if (isGrantRevoked(parentId)) {
            return fail(QStringLiteral("parent grant is revoked"));
        }
        if (const auto storedParent = getGrant(parentId); storedParent.has_value()) {
            if (storedParent->revoked) {
                return fail(QStringLiteral("parent grant is revoked"));
            }
            if (storedParent->expiresAtMs.has_value() && now >= *storedParent->expiresAtMs) {
                return fail(QStringLiteral("parent grant already expired"));
            }
            if (storedParent->maxOps > 0) {
                const int remainingOps = storedParent->maxOps - storedParent->usedOps;
                if (remainingOps <= 0) {
                    return fail(QStringLiteral("parent_grant_budget_exhausted"));
                }
                if (req.maxOps > remainingOps) {
                    return fail(QStringLiteral("child_grant_budget_widening"));
                }
            }
        }
        if (req.parentGrant->expiresAtMs > 0 && expiresAtMs > req.parentGrant->expiresAtMs) {
            expiresAtMs = req.parentGrant->expiresAtMs;
        }
        if (expiresAtMs <= now) {
            return fail(QStringLiteral("parent grant already expired"));
        }
    }

    Crypto::AuthorityGrantV1 grant;
    grant.grantId = req.grantId.trimmed().isEmpty()
        ? (QStringLiteral("ag_") + QString::fromLatin1(Crypto::randomBytes(16).toHex()))
        : req.grantId.trimmed();
    grant.delegator = req.delegatorDid.trimmed().isEmpty() ? signer.signerDid() : req.delegatorDid.trimmed();
    grant.delegate = delegateDid;
    grant.audience = audience;
    grant.scopes = cleanScopes;
    grant.issuedAtMs = now;
    grant.expiresAtMs = expiresAtMs;
    grant.issuedAtIso = QDateTime::fromMSecsSinceEpoch(now, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    grant.expiresAtIso = QDateTime::fromMSecsSinceEpoch(expiresAtMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    grant.revocable = req.parentGrant.has_value() ? (req.parentGrant->revocable || req.revocable) : req.revocable;
    grant.coarAssuranceRung = req.coarAssuranceRung;
    grant.txnContextHash = (!txnHash.isEmpty())
        ? txnHash
        : (req.parentGrant.has_value() ? req.parentGrant->txnContextHash : QString());

    Crypto::AuthorityGrantV1 signedGrant;
    try {
        signedGrant = Crypto::DelegationChainVerifier::signGrant(
            grant,
            signer,
            req.parentGrant.has_value() ? &(*req.parentGrant) : nullptr
        );
    } catch (const std::exception &ex) {
        return fail(QString::fromUtf8(ex.what()));
    }

    if (req.parentGrant.has_value()) {
        QString narrowCode;
        QString narrowReason;
        if (!Crypto::DelegationChainVerifier::assertChainNarrowing(*req.parentGrant, signedGrant, &narrowCode, &narrowReason)) {
            return fail(narrowCode + QStringLiteral(": ") + narrowReason);
        }
    }

    QString storeErr;
    if (!storeDelegationChain(QVector<Crypto::AuthorityGrantV1>{signedGrant}, parentRef, &storeErr, req.maxOps)) {
        return fail(storeErr.isEmpty() ? QStringLiteral("failed to store handback delegation grant") : storeErr);
    }

    store_->appendOplog(
        store_->contextId(),
        QStringLiteral("runtime_grant.handback_mint"),
        signedGrant.grantId,
        QStringLiteral("minted"),
        {},
        QJsonObject{
            {QStringLiteral("delegate"), signedGrant.delegate},
            {QStringLiteral("audience"), signedGrant.audience},
            {QStringLiteral("max_ops"), req.maxOps},
            {QStringLiteral("parent_ref"), parentRef},
        },
        &signer
    );
    return signedGrant;
}

bool RuntimeGrantStore::consumeGrantBudget(
    const QString &grantId,
    qint64 nowMs,
    QString *errorOut,
    int *remainingOpsOut
) {
    const QString gid = grantId.trimmed();
    if (!store_ || !store_->isOpen() || gid.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("grant_store_unavailable");
        return false;
    }
    const qint64 now = nowMs > 0 ? nowMs : QDateTime::currentMSecsSinceEpoch();
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteTransaction tx(store_->rawDb());
        if (isGrantRevoked(gid)) {
            if (errorOut) *errorOut = QStringLiteral("grant_revoked");
            return false;
        }
        const HlcTimestamp hlc = store_->tickHlc();
        SqliteStatement upd(store_->rawDb(), R"SQL(
            UPDATE runtime_grants
            SET used_ops = used_ops + 1,
                hlc_wall_ms = ?3,
                hlc_logical = ?4,
                hlc_node_id = ?5
            WHERE grant_id = ?1
              AND revoked = 0
              AND expires_at_ms IS NOT NULL
              AND expires_at_ms > ?2
              AND max_ops > 0
              AND used_ops < max_ops;
        )SQL");
        upd.bindText(1, gid);
        upd.bindInt64(2, now);
        upd.bindInt64(3, hlc.wallMs);
        upd.bindInt64(4, hlc.logical);
        upd.bindText(5, hlc.nodeId);
        upd.execDone();

        if (store_->changes() != 1) {
            SqliteStatement diag(store_->rawDb(), R"SQL(
                SELECT revoked, expires_at_ms, max_ops, used_ops
                FROM runtime_grants WHERE grant_id = ?1;
            )SQL");
            diag.bindText(1, gid);
            if (!diag.stepRow()) {
                if (errorOut) *errorOut = QStringLiteral("grant_not_found");
            } else if (diag.colInt(0) != 0) {
                if (errorOut) *errorOut = QStringLiteral("grant_revoked");
            } else if (diag.colIsNull(1) || now >= diag.colInt64(1)) {
                if (errorOut) *errorOut = QStringLiteral("grant_expired");
            } else {
                if (errorOut) *errorOut = QStringLiteral("grant_budget_exhausted");
            }
            return false;
        }

        if (remainingOpsOut) {
            SqliteStatement sel(store_->rawDb(), "SELECT max_ops, used_ops FROM runtime_grants WHERE grant_id = ?1;");
            sel.bindText(1, gid);
            if (sel.stepRow()) {
                *remainingOpsOut = std::max(0, sel.colInt(0) - sel.colInt(1));
            }
        }
        tx.commit();
        return true;
    } catch (const std::exception &ex) {
        if (errorOut) *errorOut = QString::fromUtf8(ex.what());
        return false;
    }
}

Crypto::DelegationVerifyResult RuntimeGrantStore::verifyDelegationChain(
    const QVector<Crypto::AuthorityGrantV1> &chain,
    const Crypto::DelegationChainVerifier::KeyResolver &keyResolver,
    const Crypto::DelegationVerifyPolicy &policy
) const {
    Crypto::DelegationVerifyResult res = Crypto::DelegationChainVerifier::verifyChain(chain, keyResolver, policy);
    if (!res.ok) {
        return res;
    }
    for (int i = 0; i < chain.size(); ++i) {
        const QString gid = chain.at(i).grantId.trimmed();
        if (isGrantRevoked(gid)) {
            res.ok = false;
            res.errorCode = QStringLiteral("delegation_revoked");
            res.reason = QStringLiteral("Grant or ancestor in delegation chain is revoked: ") + gid;
            res.failedHopIndex = i;
            return res;
        }
        if (const auto rec = getGrant(gid); rec.has_value() && !rec->grantChainRef.isEmpty() && isGrantRevoked(rec->grantChainRef)) {
            res.ok = false;
            res.errorCode = QStringLiteral("delegation_revoked");
            res.reason = QStringLiteral("Root/parent grant_chain_ref is revoked: ") + rec->grantChainRef;
            res.failedHopIndex = i;
            return res;
        }
    }
    return res;
}

RevokeGrantResult RuntimeGrantStore::revokeGrant(
    const QString &grantId,
    const QString &reason,
    const Crypto::ReceiptSigner *signer,
    qint64 nowMs
) {
    RevokeGrantResult out;
    const QString rootId = grantId.trimmed();
    out.grantId = rootId;
    if (!store_ || !store_->isOpen() || rootId.isEmpty()) {
        out.error = QStringLiteral("store closed or grantId empty");
        return out;
    }

    const qint64 ts = nowMs > 0 ? nowMs : QDateTime::currentMSecsSinceEpoch();
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteTransaction tx(store_->rawDb());
        QQueue<QString> queue;
        QSet<QString> visited;
        queue.enqueue(rootId);
        visited.insert(rootId);

        QStringList revokedIds;
        while (!queue.isEmpty()) {
            const QString cur = queue.dequeue();
            const HlcTimestamp hlc = store_->tickHlc();
            {
                SqliteStatement upd(store_->rawDb(), R"SQL(
                    UPDATE runtime_grants
                    SET revoked = 1,
                        revoked_at_ms = COALESCE(revoked_at_ms, ?2),
                        revocation_reason = CASE WHEN revocation_reason = '' THEN ?3 ELSE revocation_reason END,
                        hlc_wall_ms = ?4,
                        hlc_logical = ?5,
                        hlc_node_id = ?6
                    WHERE grant_id = ?1;
                )SQL");
                upd.bindText(1, cur);
                upd.bindInt64(2, ts);
                upd.bindText(3, reason.trimmed().isEmpty() ? QStringLiteral("revoked") : reason.trimmed());
                upd.bindInt64(4, hlc.wallMs);
                upd.bindInt64(5, hlc.logical);
                upd.bindText(6, hlc.nodeId);
                upd.execDone();
                if (store_->changes() > 0) {
                    revokedIds.append(cur);
                }
            }
            {
                SqliteStatement children(store_->rawDb(), "SELECT grant_id FROM runtime_grants WHERE grant_chain_ref = ?1;");
                children.bindText(1, cur);
                while (children.stepRow()) {
                    const QString childId = children.colText(0);
                    if (!childId.isEmpty() && !visited.contains(childId)) {
                        visited.insert(childId);
                        queue.enqueue(childId);
                    }
                }
            }
        }
        tx.commit();

        const OplogRecord op = store_->appendOplog(
            store_->contextId(),
            QStringLiteral("runtime_grant.revoke"),
            rootId,
            QStringLiteral("revoked"),
            {},
            QJsonObject{
                {QStringLiteral("reason"), reason},
                {QStringLiteral("cascade_count"), static_cast<int>(revokedIds.size())},
            },
            signer
        );

        out.ok = !revokedIds.isEmpty();
        out.cascadeCount = static_cast<int>(revokedIds.size());
        out.revokedGrantIds = revokedIds;
        out.receiptId = op.receiptId;
        if (!out.ok) {
            out.error = QStringLiteral("grant_not_found");
        }
        return out;
    } catch (const std::exception &ex) {
        out.error = QString::fromUtf8(ex.what());
        return out;
    }
}

bool RuntimeGrantStore::isGrantRevoked(const QString &grantId) const {
    if (!store_ || !store_->isOpen() || grantId.trimmed().isEmpty()) {
        return false;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    QSet<QString> visited;
    QString cur = grantId.trimmed();
    for (int depth = 0; depth <= Crypto::DelegationChainVerifier::kMaxDelegationDepth + 2; ++depth) {
        if (cur.isEmpty()) {
            return false;
        }
        if (visited.contains(cur)) {
            return true; // Cycle fails closed as revoked
        }
        visited.insert(cur);
        try {
            SqliteStatement st(store_->rawDb(), "SELECT revoked, grant_chain_ref FROM runtime_grants WHERE grant_id = ?1;");
            st.bindText(1, cur);
            if (!st.stepRow()) {
                return false;
            }
            if (st.colInt(0) != 0) {
                return true;
            }
            cur = st.colText(1).trimmed();
            if (cur.isEmpty()) {
                return false;
            }
        } catch (...) {
            return true;
        }
    }
    return true; // Depth exceeded -> fail closed as revoked
}

std::optional<StoredGrantRecord> RuntimeGrantStore::getGrant(const QString &grantId) const {
    if (!store_ || !store_->isOpen() || grantId.trimmed().isEmpty()) {
        return std::nullopt;
    }
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        SqliteStatement st(store_->rawDb(), R"SQL(
            SELECT grant_id, grant_kind, issuer_did, subject_id, mission_id, audience,
                   scopes_json, trust_tier, par_hash_sha256, grant_chain_ref, txn_context_hash,
                   grant_json, issued_at_ms, expires_at_ms, revoked, COALESCE(revoked_at_ms, 0),
                   revocation_reason, revocation_receipt_id, max_ops, used_ops
            FROM runtime_grants WHERE grant_id = ?1;
        )SQL");
        st.bindText(1, grantId.trimmed());
        if (!st.stepRow()) {
            return std::nullopt;
        }
        StoredGrantRecord r;
        r.grantId = st.colText(0);
        r.grantKind = st.colText(1);
        r.issuerDid = st.colText(2);
        r.subjectId = st.colText(3);
        r.missionId = st.colText(4);
        r.audience = st.colText(5);
        r.scopes = parseJsonStringArray(st.colText(6));
        r.trustTier = st.colText(7);
        r.parHashSha256 = st.colText(8);
        r.grantChainRef = st.colText(9);
        r.txnContextHash = st.colText(10);
        r.grantJson = QJsonDocument::fromJson(st.colText(11).toUtf8()).object();
        r.issuedAtMs = st.colInt64(12);
        if (!st.colIsNull(13)) {
            r.expiresAtMs = st.colInt64(13);
        }
        r.revoked = (st.colInt(14) != 0);
        r.revokedAtMs = st.colInt64(15);
        r.revocationReason = st.colText(16);
        r.revocationReceiptId = st.colText(17);
        r.maxOps = st.colInt(18);
        r.usedOps = st.colInt(19);
        return r;
    } catch (...) {
        return std::nullopt;
    }
}

QVector<StoredGrantRecord> RuntimeGrantStore::listGrants(
    bool includeRevoked,
    int limit,
    bool includeExpired,
    qint64 nowMsOverride
) const {
    QVector<StoredGrantRecord> out;
    if (!store_ || !store_->isOpen()) {
        return out;
    }
    const qint64 nowMs = nowMsOverride > 0 ? nowMsOverride : QDateTime::currentMSecsSinceEpoch();
    std::lock_guard<std::recursive_mutex> lock(store_->mutex());
    try {
        QString sql = QStringLiteral(
            "SELECT grant_id, grant_kind, issuer_did, subject_id, mission_id, audience, "
            "scopes_json, trust_tier, par_hash_sha256, grant_chain_ref, txn_context_hash, "
            "grant_json, issued_at_ms, expires_at_ms, revoked, COALESCE(revoked_at_ms, 0), "
            "revocation_reason, revocation_receipt_id, max_ops, used_ops "
            "FROM runtime_grants WHERE 1=1"
        );
        if (!includeRevoked) {
            sql += QStringLiteral(" AND revoked = 0");
        }
        if (!includeExpired) {
            sql += QStringLiteral(" AND (expires_at_ms IS NULL OR expires_at_ms > ?2)");
        }
        sql += QStringLiteral(" ORDER BY issued_at_ms DESC LIMIT ?1;");

        const QByteArray sqlUtf8 = sql.toUtf8();
        SqliteStatement st(store_->rawDb(), sqlUtf8.constData());
        st.bindInt(1, std::clamp(limit, 1, 500));
        if (!includeExpired) {
            st.bindInt64(2, nowMs);
        }
        while (st.stepRow()) {
            StoredGrantRecord r;
            r.grantId = st.colText(0);
            r.grantKind = st.colText(1);
            r.issuerDid = st.colText(2);
            r.subjectId = st.colText(3);
            r.missionId = st.colText(4);
            r.audience = st.colText(5);
            r.scopes = parseJsonStringArray(st.colText(6));
            r.trustTier = st.colText(7);
            r.parHashSha256 = st.colText(8);
            r.grantChainRef = st.colText(9);
            r.txnContextHash = st.colText(10);
            r.grantJson = QJsonDocument::fromJson(st.colText(11).toUtf8()).object();
            r.issuedAtMs = st.colInt64(12);
            if (!st.colIsNull(13)) {
                r.expiresAtMs = st.colInt64(13);
            }
            r.revoked = (st.colInt(14) != 0);
            r.revokedAtMs = st.colInt64(15);
            r.revocationReason = st.colText(16);
            r.revocationReceiptId = st.colText(17);
            r.maxOps = st.colInt(18);
            r.usedOps = st.colInt(19);
            out.append(r);
        }
    } catch (...) {
    }
    return out;
}

} // namespace OmarchyKit::AgentMesh
