// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/approval_request_wire.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QJsonArray>
#include <QRegularExpression>
#include <QSet>

#include <initializer_list>

namespace OmarchyKit::Crypto {

namespace {

bool setFail(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
    return false;
}

template <typename T>
std::optional<T> nullFail(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
    return std::nullopt;
}

bool checkKeys(
    const QJsonObject &obj,
    std::initializer_list<const char *> requiredKeys,
    std::initializer_list<const char *> optionalKeys,
    const QString &path,
    QString *errorOut
) {
    QSet<QString> allowed;
    allowed.reserve(static_cast<int>(requiredKeys.size() + optionalKeys.size()));
    for (const char *k : requiredKeys) {
        allowed.insert(QString::fromLatin1(k));
    }
    for (const char *k : optionalKeys) {
        allowed.insert(QString::fromLatin1(k));
    }
    for (const QString &k : obj.keys()) {
        if (!allowed.contains(k)) {
            return setFail(errorOut, QStringLiteral("unknown key \"%1\" at %2").arg(k, path));
        }
    }
    for (const char *req : requiredKeys) {
        const QString rk = QString::fromLatin1(req);
        if (!obj.contains(rk)) {
            return setFail(errorOut, QStringLiteral("missing key \"%1\" at %2").arg(rk, path));
        }
    }
    return true;
}

bool isValidOpaqueId(const QString &s, int maxLen = 128) {
    static const QRegularExpression re(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    return !s.isEmpty() && s.size() <= maxLen && re.match(s).hasMatch();
}

bool isValidContextSlug(const QString &s) {
    static const QRegularExpression re(QStringLiteral("\\A[a-z0-9][a-z0-9_-]{0,47}\\z"));
    return re.match(s).hasMatch();
}

bool isValidGateTier(const QString &t) {
    return t == QLatin1String("session_batch_grant") || t == QLatin1String("exception_gate");
}

bool isValidRiskClass(const QString &r) {
    return r == QLatin1String("read")
        || r == QLatin1String("write")
        || r == QLatin1String("destructive")
        || r == QLatin1String("egress")
        || r == QLatin1String("publish")
        || r == QLatin1String("system");
}

bool isValidDecision(const QString &d) {
    return d == QLatin1String("approved")
        || d == QLatin1String("denied")
        || d == QLatin1String("cancelled")
        || d == QLatin1String("expired");
}

QString sanitizeWireText(const QString &input, int maxLen) {
    QString cleaned;
    cleaned.reserve(input.size());
    for (const QChar ch : input) {
        const ushort u = ch.unicode();
        // Strip bidi overrides, zero-width controls, and C0/DEL control characters (except space/newline).
        if ((u < 0x20 && u != 0x0A)
            || u == 0x7F
            || (u >= 0x200B && u <= 0x200F)
            || (u >= 0x202A && u <= 0x202E)
            || (u >= 0x2066 && u <= 0x2069)
            || u == 0xFEFF) {
            continue;
        }
        cleaned.append(ch);
    }
    cleaned = Core::PrivacyRedactor::escapeUntrustedTags(cleaned).trimmed();
    if (cleaned.size() > maxLen) {
        cleaned = cleaned.left(maxLen);
    }
    return cleaned;
}

bool readStrictString(
    const QJsonObject &obj,
    const QString &key,
    int maxLen,
    bool required,
    QString &out,
    const QString &path,
    QString *errorOut
) {
    if (!obj.contains(key)) {
        if (required) {
            return setFail(errorOut, QStringLiteral("missing %1.%2").arg(path, key));
        }
        out.clear();
        return true;
    }
    const QJsonValue v = obj.value(key);
    if (!v.isString()) {
        return setFail(errorOut, QStringLiteral("%1.%2 must be a string").arg(path, key));
    }
    const QString s = v.toString();
    if (s.size() > maxLen) {
        return setFail(errorOut, QStringLiteral("%1.%2 exceeds max length %3").arg(path, key).arg(maxLen));
    }
    if (required && s.trimmed().isEmpty()) {
        return setFail(errorOut, QStringLiteral("%1.%2 must not be blank").arg(path, key));
    }
    out = s;
    return true;
}

bool readStrictInt64(
    const QJsonObject &obj,
    const QString &key,
    qint64 minVal,
    qint64 maxVal,
    qint64 &out,
    const QString &path,
    QString *errorOut
) {
    const QJsonValue v = obj.value(key);
    if (!v.isDouble()) {
        return setFail(errorOut, QStringLiteral("%1.%2 must be an integer").arg(path, key));
    }
    const qint64 a = v.toInteger(0);
    const qint64 b = v.toInteger(1);
    if (a != b || a < minVal || a > maxVal) {
        return setFail(errorOut, QStringLiteral("%1.%2 out of bounds [%3, %4]").arg(path, key).arg(minVal).arg(maxVal));
    }
    out = a;
    return true;
}

bool readGrantChain(
    const QJsonObject &obj,
    const QString &key,
    QVector<AuthorityGrantV1> &out,
    const QString &path,
    QString *errorOut
) {
    out.clear();
    if (!obj.contains(key)) {
        return true;
    }
    const QJsonValue v = obj.value(key);
    if (!v.isArray()) {
        return setFail(errorOut, QStringLiteral("%1.%2 must be an array").arg(path, key));
    }
    const QJsonArray arr = v.toArray();
    if (arr.size() > DelegationChainVerifier::kMaxDelegationDepth) {
        return setFail(errorOut, QStringLiteral("%1.%2 exceeds max delegation depth %3")
                                     .arg(path, key)
                                     .arg(DelegationChainVerifier::kMaxDelegationDepth));
    }
    for (int i = 0; i < arr.size(); ++i) {
        if (!arr.at(i).isObject()) {
            return setFail(errorOut, QStringLiteral("%1.%2[%3] must be an object").arg(path, key).arg(i));
        }
        QString grantErr;
        const auto g = AuthorityGrantV1::fromJson(arr.at(i).toObject(), &grantErr);
        if (!g.has_value()) {
            return setFail(errorOut, QStringLiteral("%1.%2[%3]: %4").arg(path, key).arg(i).arg(grantErr));
        }
        out.append(*g);
    }
    return true;
}

} // namespace

// ----------------------------------------------------------------------------
// ApprovalRequestV1
// ----------------------------------------------------------------------------

void ApprovalRequestV1::sanitizeTextFields() {
    summary = sanitizeWireText(summary, 512);
}

QJsonObject ApprovalRequestV1::toJson() const {
    QJsonArray scopesArr;
    for (const QString &s : scopes) {
        scopesArr.append(s);
    }
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("approval_id"), approvalId},
        {QStringLiteral("gate_tier"), gateTier},
        {QStringLiteral("origin_app"), originApp},
        {QStringLiteral("target_app"), targetApp},
        {QStringLiteral("action_kind"), actionKind},
        {QStringLiteral("risk_class"), riskClass},
        {QStringLiteral("context_id"), contextId},
        {QStringLiteral("audience"), audience},
        {QStringLiteral("scopes"), scopesArr},
        {QStringLiteral("max_ops"), maxOps},
        {QStringLiteral("ttl_ms"), ttlMs},
        {QStringLiteral("created_at_utc"), createdAtUtc},
        {QStringLiteral("expires_at_utc"), expiresAtUtc},
        {QStringLiteral("summary"), summary},
    };
    if (!challengeId.isEmpty()) {
        obj.insert(QStringLiteral("challenge_id"), challengeId);
    }
    if (!originAgent.isEmpty()) {
        obj.insert(QStringLiteral("origin_agent"), originAgent);
    }
    if (!targetAgent.isEmpty()) {
        obj.insert(QStringLiteral("target_agent"), targetAgent);
    }
    if (!workflowId.isEmpty()) {
        obj.insert(QStringLiteral("workflow_id"), workflowId);
    }
    if (!proposalDigest.isEmpty()) {
        obj.insert(QStringLiteral("proposal_digest"), proposalDigest);
    }
    if (!txnContextHash.isEmpty()) {
        obj.insert(QStringLiteral("txn_context_hash"), txnContextHash);
    }
    if (!parentGrantChain.isEmpty()) {
        QJsonArray chainArr;
        for (const auto &g : parentGrantChain) {
            chainArr.append(g.toJson());
        }
        obj.insert(QStringLiteral("parent_grant_chain"), chainArr);
    }
    return obj;
}

QByteArray ApprovalRequestV1::canonicalJsonBytes(QString *errorOut) const {
    const QJsonObject obj = toJson();
    if (!fromJson(obj, errorOut).has_value()) {
        return {};
    }
    const auto canon = JcsCanonicalizer::canonicalize(QJsonValue(obj), errorOut);
    if (!canon.has_value()) {
        return {};
    }
    if (canon->size() > kApprovalWireMaxBytes) {
        setFail(errorOut, QStringLiteral("approval_request exceeds %1 bytes").arg(kApprovalWireMaxBytes));
        return {};
    }
    return *canon;
}

QString ApprovalRequestV1::sha256Hex(QString *errorOut) const {
    const QByteArray bytes = canonicalJsonBytes(errorOut);
    return bytes.isEmpty() ? QString() : Crypto::sha256Hex(bytes);
}

std::optional<ApprovalRequestV1> ApprovalRequestV1::fromJsonBytes(
    const QByteArray &bytes,
    QString *errorOut
) {
    if (bytes.size() > kApprovalWireMaxBytes) {
        return nullFail<ApprovalRequestV1>(
            errorOut,
            QStringLiteral("approval_request exceeds %1 bytes").arg(kApprovalWireMaxBytes)
        );
    }
    const QByteArray stripped = bytes.startsWith("\xef\xbb\xbf") ? bytes.mid(3) : bytes;
    const auto doc = JcsCanonicalizer::parseStrictJson(stripped, errorOut);
    if (!doc.has_value()) {
        return std::nullopt;
    }
    if (!doc->isObject()) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("approval_request must be a JSON object"));
    }
    return fromJson(doc->object(), errorOut);
}

std::optional<ApprovalRequestV1> ApprovalRequestV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const auto canon = JcsCanonicalizer::canonicalize(QJsonValue(obj), errorOut);
    if (!canon.has_value()) {
        return std::nullopt;
    }
    if (canon->size() > kApprovalWireMaxBytes) {
        return nullFail<ApprovalRequestV1>(
            errorOut,
            QStringLiteral("approval_request exceeds %1 bytes").arg(kApprovalWireMaxBytes)
        );
    }

    const QString path = QStringLiteral("approval_request");
    if (!checkKeys(
            obj,
            {
                "schema",
                "approval_id",
                "gate_tier",
                "origin_app",
                "target_app",
                "action_kind",
                "risk_class",
                "context_id",
                "audience",
                "scopes",
                "max_ops",
                "ttl_ms",
                "created_at_utc",
                "expires_at_utc",
                "summary",
            },
            {
                "challenge_id",
                "origin_agent",
                "target_agent",
                "workflow_id",
                "proposal_digest",
                "txn_context_hash",
                "parent_grant_chain",
            },
            path,
            errorOut)) {
        return std::nullopt;
    }

    ApprovalRequestV1 req;
    if (!readStrictString(obj, QStringLiteral("schema"), 64, true, req.schema, path, errorOut)
        || req.schema != QLatin1String(kApprovalRequestSchemaV1)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid approval_request schema"));
    }
    if (!readStrictString(obj, QStringLiteral("approval_id"), 128, true, req.approvalId, path, errorOut)
        || !req.approvalId.startsWith(QLatin1String("apr_"))
        || !isValidOpaqueId(req.approvalId)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid approval_id (expected apr_...)"));
    }
    if (!readStrictString(obj, QStringLiteral("challenge_id"), 128, false, req.challengeId, path, errorOut)
        || (!req.challengeId.isEmpty() && !isValidOpaqueId(req.challengeId))) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid challenge_id"));
    }
    if (!readStrictString(obj, QStringLiteral("gate_tier"), 32, true, req.gateTier, path, errorOut)
        || !isValidGateTier(req.gateTier)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid gate_tier"));
    }
    if (!readStrictString(obj, QStringLiteral("origin_app"), 64, true, req.originApp, path, errorOut)
        || !isValidOpaqueId(req.originApp, 64)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid origin_app"));
    }
    if (!readStrictString(obj, QStringLiteral("origin_agent"), 64, false, req.originAgent, path, errorOut)
        || (!req.originAgent.isEmpty() && !isValidOpaqueId(req.originAgent, 64))) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid origin_agent"));
    }
    if (!readStrictString(obj, QStringLiteral("target_app"), 64, true, req.targetApp, path, errorOut)
        || !isValidOpaqueId(req.targetApp, 64)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid target_app"));
    }
    if (!readStrictString(obj, QStringLiteral("target_agent"), 64, false, req.targetAgent, path, errorOut)
        || (!req.targetAgent.isEmpty() && !isValidOpaqueId(req.targetAgent, 64))) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid target_agent"));
    }
    if (!readStrictString(obj, QStringLiteral("action_kind"), 128, true, req.actionKind, path, errorOut)
        || !isValidOpaqueId(req.actionKind, 128)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid action_kind"));
    }
    if (!readStrictString(obj, QStringLiteral("risk_class"), 32, true, req.riskClass, path, errorOut)
        || !isValidRiskClass(req.riskClass)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid risk_class"));
    }
    if (!readStrictString(obj, QStringLiteral("context_id"), 48, true, req.contextId, path, errorOut)
        || !isValidContextSlug(req.contextId)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid context_id"));
    }
    if (!readStrictString(obj, QStringLiteral("workflow_id"), 128, false, req.workflowId, path, errorOut)
        || (!req.workflowId.isEmpty() && !isValidOpaqueId(req.workflowId, 128))) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid workflow_id"));
    }
    if (!readStrictString(obj, QStringLiteral("audience"), 128, true, req.audience, path, errorOut)
        || !isValidOpaqueId(req.audience, 128)) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid audience"));
    }

    const QJsonValue scopesVal = obj.value(QStringLiteral("scopes"));
    if (!scopesVal.isArray()) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("scopes must be an array"));
    }
    const QJsonArray scopesArr = scopesVal.toArray();
    if (scopesArr.isEmpty() || scopesArr.size() > kApprovalMaxScopes) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("scopes count must be 1..64"));
    }
    QSet<QString> seenScopes;
    for (const QJsonValue &sv : scopesArr) {
        if (!sv.isString()) {
            return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("scope entry must be a string"));
        }
        const QString s = sv.toString().trimmed();
        if (s.isEmpty() || s != sv.toString() || s.size() > 128 || seenScopes.contains(s)) {
            return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid or duplicate scope entry"));
        }
        seenScopes.insert(s);
        req.scopes.append(s);
    }

    qint64 maxOpsVal = 0;
    if (!readStrictInt64(obj, QStringLiteral("max_ops"), 1, kApprovalMaxOps, maxOpsVal, path, errorOut)) {
        return std::nullopt;
    }
    if (req.gateTier == QLatin1String("exception_gate") && maxOpsVal != 1) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("exception_gate max_ops must be exactly 1"));
    }
    req.maxOps = static_cast<int>(maxOpsVal);

    if (!readStrictInt64(obj, QStringLiteral("ttl_ms"), kApprovalMinTtlMs, kApprovalMaxTtlMs, req.ttlMs, path, errorOut)) {
        return std::nullopt;
    }

    if (!readStrictString(obj, QStringLiteral("created_at_utc"), 64, true, req.createdAtUtc, path, errorOut)
        || !readStrictString(obj, QStringLiteral("expires_at_utc"), 64, true, req.expiresAtUtc, path, errorOut)) {
        return std::nullopt;
    }
    qint64 createdMs = 0;
    qint64 expiresMs = 0;
    if (!AuthorityGrantV1::parseRfc3339UtcMs(req.createdAtUtc, &createdMs)
        || !AuthorityGrantV1::parseRfc3339UtcMs(req.expiresAtUtc, &expiresMs)
        || expiresMs <= createdMs) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("invalid created_at_utc/expires_at_utc timestamps"));
    }

    if (!readStrictString(obj, QStringLiteral("summary"), 512, true, req.summary, path, errorOut)) {
        return std::nullopt;
    }
    if (!readStrictString(obj, QStringLiteral("proposal_digest"), 64, false, req.proposalDigest, path, errorOut)
        || (!req.proposalDigest.isEmpty() && !isLowerHex64(req.proposalDigest))) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("proposal_digest must be 64 lowercase hex chars"));
    }
    if (!readStrictString(obj, QStringLiteral("txn_context_hash"), 64, false, req.txnContextHash, path, errorOut)
        || (!req.txnContextHash.isEmpty() && !isLowerHex64(req.txnContextHash))) {
        return nullFail<ApprovalRequestV1>(errorOut, QStringLiteral("txn_context_hash must be 64 lowercase hex chars"));
    }
    if (!readGrantChain(obj, QStringLiteral("parent_grant_chain"), req.parentGrantChain, path, errorOut)) {
        return std::nullopt;
    }
    return req;
}

// ----------------------------------------------------------------------------
// ApprovalHandbackV1
// ----------------------------------------------------------------------------

void ApprovalHandbackV1::sanitizeTextFields() {
    reason = sanitizeWireText(reason, 512);
}

QJsonObject ApprovalHandbackV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("approval_id"), approvalId},
        {QStringLiteral("challenge_id"), challengeId},
        {QStringLiteral("decision"), decision},
        {QStringLiteral("gate_tier"), gateTier},
        {QStringLiteral("decided_at_utc"), decidedAtUtc},
        {QStringLiteral("max_ops"), maxOps},
    };
    if (!decidedByDoorId.isEmpty()) {
        obj.insert(QStringLiteral("decided_by_door_id"), decidedByDoorId);
    }
    if (!decidedByApp.isEmpty()) {
        obj.insert(QStringLiteral("decided_by_app"), decidedByApp);
    }
    if (!authMethod.isEmpty()) {
        obj.insert(QStringLiteral("auth_method"), authMethod);
    }
    if (!proposalDigest.isEmpty()) {
        obj.insert(QStringLiteral("proposal_digest"), proposalDigest);
    }
    if (!reason.isEmpty()) {
        obj.insert(QStringLiteral("reason"), reason);
    }
    if (!grantChain.isEmpty()) {
        QJsonArray arr;
        for (const auto &g : grantChain) {
            arr.append(g.toJson());
        }
        obj.insert(QStringLiteral("grant_chain"), arr);
    }
    return obj;
}

QByteArray ApprovalHandbackV1::canonicalJsonBytes(QString *errorOut) const {
    const QJsonObject obj = toJson();
    if (!fromJson(obj, errorOut).has_value()) {
        return {};
    }
    const auto canon = JcsCanonicalizer::canonicalize(QJsonValue(obj), errorOut);
    if (!canon.has_value()) {
        return {};
    }
    if (canon->size() > kApprovalWireMaxBytes) {
        setFail(errorOut, QStringLiteral("approval_handback exceeds %1 bytes").arg(kApprovalWireMaxBytes));
        return {};
    }
    return *canon;
}

QString ApprovalHandbackV1::sha256Hex(QString *errorOut) const {
    const QByteArray bytes = canonicalJsonBytes(errorOut);
    return bytes.isEmpty() ? QString() : Crypto::sha256Hex(bytes);
}

std::optional<ApprovalHandbackV1> ApprovalHandbackV1::fromJsonBytes(
    const QByteArray &bytes,
    QString *errorOut
) {
    if (bytes.size() > kApprovalWireMaxBytes) {
        return nullFail<ApprovalHandbackV1>(
            errorOut,
            QStringLiteral("approval_handback exceeds %1 bytes").arg(kApprovalWireMaxBytes)
        );
    }
    const QByteArray stripped = bytes.startsWith("\xef\xbb\xbf") ? bytes.mid(3) : bytes;
    const auto doc = JcsCanonicalizer::parseStrictJson(stripped, errorOut);
    if (!doc.has_value()) {
        return std::nullopt;
    }
    if (!doc->isObject()) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("approval_handback must be a JSON object"));
    }
    return fromJson(doc->object(), errorOut);
}

std::optional<ApprovalHandbackV1> ApprovalHandbackV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut
) {
    const auto canon = JcsCanonicalizer::canonicalize(QJsonValue(obj), errorOut);
    if (!canon.has_value()) {
        return std::nullopt;
    }
    if (canon->size() > kApprovalWireMaxBytes) {
        return nullFail<ApprovalHandbackV1>(
            errorOut,
            QStringLiteral("approval_handback exceeds %1 bytes").arg(kApprovalWireMaxBytes)
        );
    }

    const QString path = QStringLiteral("approval_handback");
    if (!checkKeys(
            obj,
            {
                "schema",
                "approval_id",
                "challenge_id",
                "decision",
                "gate_tier",
                "decided_at_utc",
                "max_ops",
            },
            {
                "decided_by_door_id",
                "decided_by_app",
                "auth_method",
                "proposal_digest",
                "reason",
                "grant_chain",
            },
            path,
            errorOut)) {
        return std::nullopt;
    }

    ApprovalHandbackV1 hb;
    if (!readStrictString(obj, QStringLiteral("schema"), 64, true, hb.schema, path, errorOut)
        || hb.schema != QLatin1String(kApprovalHandbackSchemaV1)) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid approval_handback schema"));
    }
    if (!readStrictString(obj, QStringLiteral("approval_id"), 128, true, hb.approvalId, path, errorOut)
        || !hb.approvalId.startsWith(QLatin1String("apr_"))
        || !isValidOpaqueId(hb.approvalId)) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid approval_id"));
    }
    if (!readStrictString(obj, QStringLiteral("challenge_id"), 128, true, hb.challengeId, path, errorOut)
        || !isValidOpaqueId(hb.challengeId)) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid challenge_id"));
    }
    if (!readStrictString(obj, QStringLiteral("decision"), 32, true, hb.decision, path, errorOut)
        || !isValidDecision(hb.decision)) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid decision"));
    }
    if (!readStrictString(obj, QStringLiteral("gate_tier"), 32, true, hb.gateTier, path, errorOut)
        || !isValidGateTier(hb.gateTier)) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid gate_tier"));
    }
    if (!readStrictString(obj, QStringLiteral("decided_at_utc"), 64, true, hb.decidedAtUtc, path, errorOut)) {
        return std::nullopt;
    }
    qint64 decidedMs = 0;
    if (!AuthorityGrantV1::parseRfc3339UtcMs(hb.decidedAtUtc, &decidedMs)) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid decided_at_utc timestamp"));
    }
    qint64 maxOpsVal = 0;
    if (!readStrictInt64(obj, QStringLiteral("max_ops"), 0, kApprovalMaxOps, maxOpsVal, path, errorOut)) {
        return std::nullopt;
    }
    hb.maxOps = static_cast<int>(maxOpsVal);

    if (!readStrictString(obj, QStringLiteral("decided_by_door_id"), 128, false, hb.decidedByDoorId, path, errorOut)
        || (!hb.decidedByDoorId.isEmpty() && !isValidOpaqueId(hb.decidedByDoorId))) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid decided_by_door_id"));
    }
    if (!readStrictString(obj, QStringLiteral("decided_by_app"), 64, false, hb.decidedByApp, path, errorOut)
        || (!hb.decidedByApp.isEmpty() && !isValidOpaqueId(hb.decidedByApp, 64))) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid decided_by_app"));
    }
    if (!readStrictString(obj, QStringLiteral("auth_method"), 64, false, hb.authMethod, path, errorOut)
        || (!hb.authMethod.isEmpty() && !isValidOpaqueId(hb.authMethod, 64))) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("invalid auth_method"));
    }
    if (!readStrictString(obj, QStringLiteral("proposal_digest"), 64, false, hb.proposalDigest, path, errorOut)
        || (!hb.proposalDigest.isEmpty() && !isLowerHex64(hb.proposalDigest))) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("proposal_digest must be 64 lowercase hex chars"));
    }
    if (!readStrictString(obj, QStringLiteral("reason"), 512, false, hb.reason, path, errorOut)) {
        return std::nullopt;
    }
    if (!readGrantChain(obj, QStringLiteral("grant_chain"), hb.grantChain, path, errorOut)) {
        return std::nullopt;
    }

    if (hb.decision != QLatin1String("approved")) {
        if (!hb.grantChain.isEmpty()) {
            return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("non-approved handback must not carry grant_chain"));
        }
        if (hb.maxOps != 0) {
            return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("non-approved handback must have max_ops == 0"));
        }
    } else if (hb.gateTier == QLatin1String("exception_gate") && hb.maxOps != 1) {
        return nullFail<ApprovalHandbackV1>(errorOut, QStringLiteral("approved exception_gate handback must have max_ops == 1"));
    } else if (hb.gateTier == QLatin1String("session_batch_grant")
               && (hb.grantChain.isEmpty() || hb.maxOps <= 0)) {
        return nullFail<ApprovalHandbackV1>(
            errorOut,
            QStringLiteral("approved session_batch_grant handback requires non-empty grant_chain and max_ops >= 1")
        );
    }
    return hb;
}

} // namespace OmarchyKit::Crypto
