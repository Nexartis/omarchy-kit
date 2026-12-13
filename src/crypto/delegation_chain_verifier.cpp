// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/delegation_chain_verifier.hpp"

#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QJsonArray>
#include <QSet>
#include <QTimeZone>

#include <algorithm>
#include <stdexcept>

namespace OmarchyKit::Crypto {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

std::optional<QByteArray> decodeBase64Strict(const QString &b64) {
    if (b64.isEmpty()) {
        return std::nullopt;
    }
    const auto res = QByteArray::fromBase64Encoding(
        b64.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!res) {
        return std::nullopt;
    }
    return res.decoded;
}

QStringList normalizeScopes(const QStringList &raw) {
    QSet<QString> seen;
    QStringList out;
    for (const QString &s : raw) {
        const QString clean = s.trimmed();
        if (!clean.isEmpty() && !seen.contains(clean)) {
            seen.insert(clean);
            out.append(clean);
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool isSubsetScopes(const QStringList &subset, const QStringList &superset) {
    const QSet<QString> superSet(superset.cbegin(), superset.cend());
    for (const QString &s : subset) {
        if (!superSet.contains(s)) {
            return false;
        }
    }
    return true;
}

} // namespace

QJsonObject AuthorityGrantProof::toJson() const {
    QJsonObject obj{
        {QStringLiteral("signer_ed25519_pubkey_b64"), signerEd25519PubkeyB64},
        {QStringLiteral("ed25519_sig_b64"), ed25519SigB64},
    };
    if (!mldsa65SigB64.isEmpty()) {
        obj.insert(QStringLiteral("mldsa65_pubkey_fp_sha256"), mldsa65PubkeyFpSha256);
        obj.insert(QStringLiteral("mldsa65_sig_b64"), mldsa65SigB64);
    }
    return obj;
}

std::optional<AuthorityGrantProof> AuthorityGrantProof::fromJson(const QJsonObject &obj, QString *errorOut) {
    const QString edPub = obj.value(QStringLiteral("signer_ed25519_pubkey_b64")).toString().trimmed();
    const QString edSig = obj.value(QStringLiteral("ed25519_sig_b64")).toString().trimmed();
    if (edPub.isEmpty() || edSig.isEmpty()) {
        setErr(errorOut, QStringLiteral("authority grant proof missing Ed25519 key or signature"));
        return std::nullopt;
    }
    AuthorityGrantProof p;
    p.signerEd25519PubkeyB64 = edPub;
    p.ed25519SigB64 = edSig;
    p.mldsa65PubkeyFpSha256 = obj.value(QStringLiteral("mldsa65_pubkey_fp_sha256")).toString().trimmed();
    p.mldsa65SigB64 = obj.value(QStringLiteral("mldsa65_sig_b64")).toString().trimmed();
    return p;
}

bool AuthorityGrantV1::parseRfc3339UtcMs(const QString &isoStr, qint64 *msOut) {
    const QString trimmed = isoStr.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    // Require explicit timezone ('Z' or '+HH:MM'/'-HH:MM') so timestamps are unambiguous.
    const bool hasExplicitTz = trimmed.endsWith(QLatin1Char('Z'))
        || (trimmed.size() > 6 && (trimmed.at(trimmed.size() - 6) == QLatin1Char('+')
                                   || trimmed.at(trimmed.size() - 6) == QLatin1Char('-')));
    if (!hasExplicitTz) {
        return false;
    }
    const QDateTime dt = QDateTime::fromString(trimmed, Qt::ISODateWithMs);
    if (!dt.isValid()) {
        return false;
    }
    if (msOut) {
        *msOut = dt.toUTC().toMSecsSinceEpoch();
    }
    return true;
}

QJsonObject AuthorityGrantV1::bodyObject() const {
    QJsonArray scopeArr;
    for (const QString &s : scopes) {
        scopeArr.append(s);
    }
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("delegator"), delegator},
        {QStringLiteral("delegate"), delegate},
        {QStringLiteral("audience"), audience},
        {QStringLiteral("scopes"), scopeArr},
        {QStringLiteral("issued_at"), issuedAtIso},
        {QStringLiteral("expires_at"), expiresAtIso},
        {QStringLiteral("revocable"), revocable},
        {QStringLiteral("coar_assurance_rung"), coarAssuranceRung},
    };
    if (!txnContextHash.isEmpty()) {
        obj.insert(QStringLiteral("txn_context_hash"), txnContextHash);
    }
    if (!parHashSha256.isEmpty()) {
        obj.insert(QStringLiteral("par_hash_sha256"), parHashSha256);
    }
    return obj;
}

QJsonObject AuthorityGrantV1::toJson() const {
    QJsonObject obj = bodyObject();
    if (proof.has_value()) {
        obj.insert(QStringLiteral("proof"), proof->toJson());
    }
    return obj;
}

QString AuthorityGrantV1::fullGrantHashSha256() const {
    const std::optional<QByteArray> canonical = JcsCanonicalizer::canonicalize(QJsonValue(toJson()));
    return canonical.has_value() ? sha256Hex(*canonical) : QString();
}

std::optional<AuthorityGrantV1> AuthorityGrantV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kAuthorityGrantSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid authority grant schema"));
        return std::nullopt;
    }
    const QString grantId = obj.value(QStringLiteral("grant_id")).toString().trimmed();
    const QString delegator = obj.value(QStringLiteral("delegator")).toString().trimmed();
    const QString delegate = obj.value(QStringLiteral("delegate")).toString().trimmed();
    const QString audience = obj.value(QStringLiteral("audience")).toString().trimmed();
    if (grantId.isEmpty() || delegator.isEmpty() || delegate.isEmpty() || audience.isEmpty()) {
        setErr(errorOut, QStringLiteral("authority grant missing grant_id/delegator/delegate/audience"));
        return std::nullopt;
    }
    if (!obj.value(QStringLiteral("scopes")).isArray()) {
        setErr(errorOut, QStringLiteral("authority grant scopes must be an array"));
        return std::nullopt;
    }
    QStringList scopes;
    for (const QJsonValue &sv : obj.value(QStringLiteral("scopes")).toArray()) {
        if (!sv.isString() || sv.toString().trimmed().isEmpty()) {
            setErr(errorOut, QStringLiteral("authority grant scope entries must be non-empty strings"));
            return std::nullopt;
        }
        scopes.append(sv.toString().trimmed());
    }
    if (scopes.isEmpty()) {
        setErr(errorOut, QStringLiteral("authority grant scopes must not be empty"));
        return std::nullopt;
    }

    const QString issuedIso = obj.value(QStringLiteral("issued_at")).toString().trimmed();
    const QString expiresIso = obj.value(QStringLiteral("expires_at")).toString().trimmed();
    qint64 issuedMs = 0;
    qint64 expiresMs = 0;
    if (!parseRfc3339UtcMs(issuedIso, &issuedMs) || !parseRfc3339UtcMs(expiresIso, &expiresMs)) {
        setErr(errorOut, QStringLiteral("authority grant issued_at/expires_at must be valid RFC 3339 UTC timestamps"));
        return std::nullopt;
    }
    if (expiresMs < issuedMs) {
        setErr(errorOut, QStringLiteral("authority grant expires_at precedes issued_at"));
        return std::nullopt;
    }

    if (!obj.value(QStringLiteral("revocable")).isBool()) {
        setErr(errorOut, QStringLiteral("authority grant revocable must be boolean"));
        return std::nullopt;
    }
    const bool revocable = obj.value(QStringLiteral("revocable")).toBool();

    const QJsonValue rungVal = obj.value(QStringLiteral("coar_assurance_rung"));
    if (!rungVal.isDouble()) {
        setErr(errorOut, QStringLiteral("coar_assurance_rung must be an integer in 0..4"));
        return std::nullopt;
    }
    const qint64 r0 = rungVal.toInteger(0);
    const qint64 r1 = rungVal.toInteger(1);
    if (r0 != r1 || r0 < DelegationChainVerifier::kMinCoarRung || r0 > DelegationChainVerifier::kMaxCoarRung) {
        setErr(errorOut, QStringLiteral("coar_assurance_rung out of bounds (must be 0..4)"));
        return std::nullopt;
    }

    const QString txnHash = obj.value(QStringLiteral("txn_context_hash")).toString().trimmed();
    if (!txnHash.isEmpty() && !isLowerHex64(txnHash)) {
        setErr(errorOut, QStringLiteral("txn_context_hash must be 64 lowercase hex chars"));
        return std::nullopt;
    }

    const QString parHash = obj.value(QStringLiteral("par_hash_sha256")).toString().trimmed();
    if (!parHash.isEmpty() && !isLowerHex64(parHash)) {
        setErr(errorOut, QStringLiteral("par_hash_sha256 must be 64 lowercase hex chars"));
        return std::nullopt;
    }

    std::optional<AuthorityGrantProof> proof;
    if (obj.contains(QStringLiteral("proof"))) {
        if (!obj.value(QStringLiteral("proof")).isObject()) {
            setErr(errorOut, QStringLiteral("authority grant proof must be an object"));
            return std::nullopt;
        }
        proof = AuthorityGrantProof::fromJson(obj.value(QStringLiteral("proof")).toObject(), errorOut);
        if (!proof.has_value()) {
            return std::nullopt;
        }
    }

    AuthorityGrantV1 g;
    g.schema = QString::fromLatin1(kAuthorityGrantSchemaV1);
    g.grantId = grantId;
    g.delegator = delegator;
    g.delegate = delegate;
    g.audience = audience;
    g.scopes = std::move(scopes);
    g.issuedAtIso = issuedIso;
    g.expiresAtIso = expiresIso;
    g.issuedAtMs = issuedMs;
    g.expiresAtMs = expiresMs;
    g.revocable = revocable;
    g.coarAssuranceRung = static_cast<int>(r0);
    g.txnContextHash = txnHash;
    g.parHashSha256 = parHash;
    g.proof = std::move(proof);
    return g;
}

AuthorityGrantV1 DelegationChainVerifier::signGrant(
    AuthorityGrantV1 grant,
    const ReceiptSigner &signer,
    const AuthorityGrantV1 *parentGrant
) {
    if (!signer.isValid()) {
        throw std::runtime_error("DelegationChainVerifier::signGrant requires valid ReceiptSigner");
    }
    if (grant.coarAssuranceRung < kMinCoarRung || grant.coarAssuranceRung > kMaxCoarRung) {
        throw std::invalid_argument("coar_assurance_rung must be in 0..4");
    }
    if (!grant.issuedAtIso.isEmpty()) {
        (void)AuthorityGrantV1::parseRfc3339UtcMs(grant.issuedAtIso, &grant.issuedAtMs);
    } else if (grant.issuedAtMs > 0) {
        grant.issuedAtIso = QDateTime::fromMSecsSinceEpoch(grant.issuedAtMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    }
    if (!grant.expiresAtIso.isEmpty()) {
        (void)AuthorityGrantV1::parseRfc3339UtcMs(grant.expiresAtIso, &grant.expiresAtMs);
    } else if (grant.expiresAtMs > 0) {
        grant.expiresAtIso = QDateTime::fromMSecsSinceEpoch(grant.expiresAtMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    }

    if (parentGrant) {
        grant.parHashSha256 = parentGrant->fullGrantHashSha256();
    } else {
        grant.parHashSha256.clear();
    }

    const QByteArray canonicalBody = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(grant.bodyObject()));
    AuthorityGrantProof proof;
    proof.signerEd25519PubkeyB64 = signer.ed25519PubkeyB64();
    proof.ed25519SigB64 = QString::fromLatin1(signer.signRawEd25519(canonicalBody).toBase64());
    if (signer.hasPqcCosigner()) {
        proof.mldsa65PubkeyFpSha256 = signer.mlDsa65PubFingerprint();
        proof.mldsa65SigB64 = QString::fromLatin1(signer.signRawMlDsa65(canonicalBody).toBase64());
    }
    grant.proof = std::move(proof);
    return grant;
}

bool DelegationChainVerifier::assertChainNarrowing(
    const AuthorityGrantV1 &parent,
    const AuthorityGrantV1 &child,
    QString *errorCodeOut,
    QString *reasonOut
) {
    auto fail = [&](const QString &code, const QString &reason) -> bool {
        if (errorCodeOut) {
            *errorCodeOut = code;
        }
        if (reasonOut) {
            *reasonOut = reason;
        }
        return false;
    };

    // 0. Validate COAR assurance rungs in [0, 4] even on direct assertChainNarrowing calls.
    if (parent.coarAssuranceRung < kMinCoarRung || parent.coarAssuranceRung > kMaxCoarRung
        || child.coarAssuranceRung < kMinCoarRung || child.coarAssuranceRung > kMaxCoarRung) {
        return fail(
            QStringLiteral("invalid_coar_assurance_rung"),
            QStringLiteral("coar_assurance_rung out of bounds (must be 0..4)")
        );
    }

    // 1. par_hash_sha256 parent byte-commitment anti-splicing.
    const QString expectedParentHash = parent.fullGrantHashSha256();
    if (!isLowerHex64(child.parHashSha256)
        || !constantTimeEquals(child.parHashSha256.toUtf8(), expectedParentHash.toUtf8())) {
        return fail(
            QStringLiteral("parent_hash_mismatch"),
            QStringLiteral("child par_hash_sha256 does not match parent canonical grant digest (anti-splicing)")
        );
    }

    // 2. Principal continuity: child.delegator == parent.delegate.
    if (child.delegator != parent.delegate) {
        return fail(
            QStringLiteral("delegator_chain_mismatch"),
            QStringLiteral("child delegator must equal parent delegate")
        );
    }

    // 3. Audience invariant: child.audience == parent.audience.
    if (child.audience != parent.audience) {
        return fail(
            QStringLiteral("audience_mismatch"),
            QStringLiteral("child audience must equal parent audience")
        );
    }

    // 4. Monotonic scope narrowing: child.scopes ⊆ parent.scopes.
    const QStringList parentScopes = normalizeScopes(parent.scopes);
    const QStringList childScopes = normalizeScopes(child.scopes);
    if (childScopes.isEmpty() || !isSubsetScopes(childScopes, parentScopes)) {
        return fail(
            QStringLiteral("scope_widening"),
            QStringLiteral("child scopes widen beyond parent scopes")
        );
    }

    // 5. Monotonic expiry: prefer parsed RFC 3339 expiresAtIso when present; enforce child <= parent.
    qint64 parentExpMs = parent.expiresAtMs;
    if (!parent.expiresAtIso.trimmed().isEmpty()) {
        if (!AuthorityGrantV1::parseRfc3339UtcMs(parent.expiresAtIso, &parentExpMs)) {
            return fail(
                QStringLiteral("malformed_grant"),
                QStringLiteral("parent expires_at is not a valid RFC 3339 UTC timestamp")
            );
        }
    } else if (parentExpMs <= 0) {
        return fail(QStringLiteral("malformed_grant"), QStringLiteral("parent expires_at missing"));
    }

    qint64 childExpMs = child.expiresAtMs;
    if (!child.expiresAtIso.trimmed().isEmpty()) {
        if (!AuthorityGrantV1::parseRfc3339UtcMs(child.expiresAtIso, &childExpMs)) {
            return fail(
                QStringLiteral("malformed_grant"),
                QStringLiteral("child expires_at is not a valid RFC 3339 UTC timestamp")
            );
        }
    } else if (childExpMs <= 0) {
        return fail(QStringLiteral("malformed_grant"), QStringLiteral("child expires_at missing"));
    }

    if (childExpMs > parentExpMs) {
        return fail(
            QStringLiteral("expiry_extension"),
            QStringLiteral("child expires_at extends beyond parent expires_at")
        );
    }

    // 5b. Monotonic issued_at: child issued_at must not precede parent issued_at.
    qint64 parentIssuedMs = parent.issuedAtMs;
    if (!parent.issuedAtIso.trimmed().isEmpty()) {
        if (!AuthorityGrantV1::parseRfc3339UtcMs(parent.issuedAtIso, &parentIssuedMs)) {
            return fail(
                QStringLiteral("malformed_grant"),
                QStringLiteral("parent issued_at is not a valid RFC 3339 UTC timestamp")
            );
        }
    } else if (parentIssuedMs <= 0) {
        return fail(QStringLiteral("malformed_grant"), QStringLiteral("parent issued_at missing"));
    }

    qint64 childIssuedMs = child.issuedAtMs;
    if (!child.issuedAtIso.trimmed().isEmpty()) {
        if (!AuthorityGrantV1::parseRfc3339UtcMs(child.issuedAtIso, &childIssuedMs)) {
            return fail(
                QStringLiteral("malformed_grant"),
                QStringLiteral("child issued_at is not a valid RFC 3339 UTC timestamp")
            );
        }
    } else if (childIssuedMs <= 0) {
        return fail(QStringLiteral("malformed_grant"), QStringLiteral("child issued_at missing"));
    }

    if (childIssuedMs < parentIssuedMs) {
        return fail(
            QStringLiteral("issued_at_regression"),
            QStringLiteral("child issued_at precedes parent issued_at")
        );
    }

    // 5c. Monotonic COAR assurance rung: child cannot escalate assurance rung above parent.
    if (child.coarAssuranceRung > parent.coarAssuranceRung) {
        return fail(
            QStringLiteral("coar_rung_escalation"),
            QStringLiteral("child coar_assurance_rung exceeds parent coar_assurance_rung")
        );
    }

    // 6. Revocable non-flip: revocable=true parent CANNOT produce revocable=false child.
    if (parent.revocable && !child.revocable) {
        return fail(
            QStringLiteral("revocable_flip"),
            QStringLiteral("cannot flip revocable from true to false in delegation chain")
        );
    }

    // 7. WIMSE transaction context propagation: once bound, cannot be stripped or changed.
    if (!parent.txnContextHash.isEmpty() && child.txnContextHash != parent.txnContextHash) {
        return fail(
            QStringLiteral("txn_context_hash_mismatch"),
            QStringLiteral("child txn_context_hash altered or stripped parent WIMSE context")
        );
    }

    return true;
}

DelegationVerifyResult DelegationChainVerifier::verifyChain(
    const QVector<AuthorityGrantV1> &chain,
    const KeyResolver &keyResolver,
    const DelegationVerifyPolicy &policy
) {
    DelegationVerifyResult res;
    auto fail = [&](int hopIdx, const QString &code, const QString &reason) -> DelegationVerifyResult {
        res.ok = false;
        res.failedHopIndex = hopIdx;
        res.errorCode = code;
        res.reason = reason;
        return res;
    };

    if (chain.isEmpty()) {
        return fail(-1, QStringLiteral("empty_chain"), QStringLiteral("delegation chain is empty"));
    }
    if (chain.size() > kMaxDelegationDepth) {
        return fail(
            kMaxDelegationDepth,
            QStringLiteral("delegation_depth_exceeded"),
            QStringLiteral("delegation chain depth %1 exceeds MAX_DELEGATION_DEPTH (%2)")
                .arg(chain.size())
                .arg(kMaxDelegationDepth)
        );
    }
    if (!keyResolver) {
        return fail(0, QStringLiteral("key_resolver_required"), QStringLiteral("pinned key resolver is required"));
    }

    const qint64 now = policy.nowMs > 0 ? policy.nowMs : QDateTime::currentMSecsSinceEpoch();
    int minRung = kMaxCoarRung;
    std::optional<AuthorityGrantV1> prevValidated;

    for (int i = 0; i < chain.size(); ++i) {
        const AuthorityGrantV1 &g = chain.at(i);

        // Re-parse structural invariants via round-trip validation.
        QString structErr;
        const auto validatedOpt = AuthorityGrantV1::fromJson(g.toJson(), &structErr);
        if (!validatedOpt.has_value()) {
            const QString code = structErr.contains(QStringLiteral("coar_assurance_rung"))
                ? QStringLiteral("invalid_coar_assurance_rung")
                : QStringLiteral("malformed_grant");
            return fail(i, code, structErr);
        }
        const AuthorityGrantV1 &vg = *validatedOpt;

        if (i == 0 && !vg.parHashSha256.isEmpty()) {
            return fail(0, QStringLiteral("root_has_parent_hash"), QStringLiteral("root grant must not specify par_hash_sha256"));
        }
        if (i > 0) {
            QString narrowCode;
            QString narrowReason;
            if (!assertChainNarrowing(*prevValidated, vg, &narrowCode, &narrowReason)) {
                return fail(i, narrowCode, narrowReason);
            }
        }

        if (now > vg.expiresAtMs) {
            return fail(i, QStringLiteral("grant_expired"), QStringLiteral("authority grant has expired"));
        }
        if (now < vg.issuedAtMs) {
            return fail(i, QStringLiteral("grant_not_yet_valid"), QStringLiteral("authority grant issued_at is in the future"));
        }

        if (!vg.proof.has_value()) {
            return fail(i, QStringLiteral("grant_signature_missing"), QStringLiteral("authority grant missing proof"));
        }

        const PinnedSignerKey pinned = keyResolver(vg.delegator);
        if (!pinned.found) {
            return fail(i, QStringLiteral("delegator_key_unknown"), QStringLiteral("unknown delegator key: %1").arg(vg.delegator));
        }
        if (pinned.revoked) {
            return fail(i, QStringLiteral("delegator_revoked"), QStringLiteral("delegator key is revoked: %1").arg(vg.delegator));
        }
        if (!constantTimeEquals(vg.proof->signerEd25519PubkeyB64.toUtf8(), pinned.ed25519PubkeyB64.trimmed().toUtf8())) {
            return fail(i, QStringLiteral("signer_pubkey_untrusted"), QStringLiteral("grant pubkey does not match pinned delegator key"));
        }

        const auto edPub = decodeBase64Strict(pinned.ed25519PubkeyB64.trimmed());
        const auto edSig = decodeBase64Strict(vg.proof->ed25519SigB64);
        if (!edPub.has_value() || edPub->size() != 32 || !edSig.has_value() || edSig->size() != 64) {
            return fail(i, QStringLiteral("grant_signature_malformed"), QStringLiteral("malformed Ed25519 key or signature"));
        }

        QString jcsErr;
        const std::optional<QByteArray> canonicalBody = JcsCanonicalizer::canonicalize(
            QJsonValue(vg.bodyObject()),
            &jcsErr
        );
        if (!canonicalBody.has_value()) {
            return fail(i, QStringLiteral("grant_canonicalization_failed"), jcsErr);
        }
        if (!verifyEd25519Raw(*edPub, *canonicalBody, *edSig)) {
            return fail(i, QStringLiteral("ed25519_signature_mismatch"), QStringLiteral("grant Ed25519 signature verification failed"));
        }

        if (policy.requirePqcSignature || !pinned.mlDsa65PubPem.isEmpty()) {
            if (pinned.mlDsa65PubPem.isEmpty()) {
                return fail(i, QStringLiteral("pqc_pubkey_missing"), QStringLiteral("required ML-DSA-65 delegator public key missing"));
            }
            if (vg.proof->mldsa65SigB64.isEmpty()) {
                return fail(i, QStringLiteral("pqc_signature_missing"), QStringLiteral("required ML-DSA-65 grant signature missing"));
            }
            const QString expectedFp = sha256Hex(pinned.mlDsa65PubPem);
            if (!vg.proof->mldsa65PubkeyFpSha256.isEmpty()
                && !constantTimeEquals(vg.proof->mldsa65PubkeyFpSha256.toUtf8(), expectedFp.toUtf8())) {
                return fail(i, QStringLiteral("pqc_fingerprint_mismatch"), QStringLiteral("ML-DSA-65 fingerprint mismatch"));
            }
            const auto pqcSig = decodeBase64Strict(vg.proof->mldsa65SigB64);
            if (!pqcSig.has_value()
                || !verifyMlDsa65Pem(pinned.mlDsa65PubPem, *canonicalBody, *pqcSig)) {
                return fail(i, QStringLiteral("pqc_signature_mismatch"), QStringLiteral("grant ML-DSA-65 signature verification failed"));
            }
        }

        minRung = std::min(minRung, vg.coarAssuranceRung);
        prevValidated = vg;
    }

    const AuthorityGrantV1 &leaf = *prevValidated;
    if (!policy.expectedAudience.trimmed().isEmpty() && leaf.audience != policy.expectedAudience.trimmed()) {
        return fail(
            static_cast<int>(chain.size()) - 1,
            QStringLiteral("expected_audience_mismatch"),
            QStringLiteral("chain audience does not match expectedAudience")
        );
    }
    const QStringList leafScopes = normalizeScopes(leaf.scopes);
    const QStringList reqScopes = normalizeScopes(policy.requiredScopes);
    if (!reqScopes.isEmpty() && !isSubsetScopes(reqScopes, leafScopes)) {
        return fail(
            static_cast<int>(chain.size()) - 1,
            QStringLiteral("insufficient_scope"),
            QStringLiteral("leaf grant scopes do not satisfy requiredScopes")
        );
    }
    if (!policy.expectedTxnContextHash.trimmed().isEmpty()
        && leaf.txnContextHash != policy.expectedTxnContextHash.trimmed()) {
        return fail(
            static_cast<int>(chain.size()) - 1,
            QStringLiteral("expected_txn_context_hash_mismatch"),
            QStringLiteral("leaf grant txn_context_hash does not match expected WIMSE context")
        );
    }

    res.ok = true;
    res.effectiveAudience = leaf.audience;
    res.effectiveScopes = leafScopes;
    res.effectiveExpiresAtMs = leaf.expiresAtMs;
    res.minCoarAssuranceRung = minRung;
    return res;
}

} // namespace OmarchyKit::Crypto
