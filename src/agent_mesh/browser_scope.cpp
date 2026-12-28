// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/browser_scope.hpp"

#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QRegularExpression>
#include <QUrl>

#include <algorithm>

namespace OmarchyKit::AgentMesh {

namespace {

bool isValidSessionToken(const QString &s) {
    static const QRegularExpression kRe(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    return kRe.match(s).hasMatch();
}

bool isValidDomainOrLoopback(const QString &host) {
    if (host.isEmpty() || host.size() > 253) {
        return false;
    }
    if (host == QLatin1String("localhost") || host == QLatin1String("127.0.0.1")) {
        return true;
    }
    static const QRegularExpression kDomainRe(
        QStringLiteral("\\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}\\z")
    );
    return kDomainRe.match(host).hasMatch();
}

QString extractHostLower(const QString &urlOrOrigin) {
    const QUrl u(urlOrOrigin.trimmed(), QUrl::StrictMode);
    if (!u.isValid()) {
        return {};
    }
    return u.host().trimmed().toLower();
}

bool isXHost(const QString &host) {
    return host == QLatin1String("x.com") || host == QLatin1String("www.x.com")
        || host == QLatin1String("twitter.com") || host == QLatin1String("www.twitter.com")
        || host == QLatin1String("mobile.x.com");
}

bool isLinkedInHost(const QString &host) {
    return host == QLatin1String("linkedin.com") || host == QLatin1String("www.linkedin.com");
}

QString combinedTargetLabel(const BrowserTargetMetadata &t) {
    QStringList parts;
    if (!t.name.trimmed().isEmpty()) parts.append(t.name.trimmed());
    if (!t.ariaLabel.trimmed().isEmpty()) parts.append(t.ariaLabel.trimmed());
    return parts.join(QLatin1Char(' '));
}

bool isConfirmSubmitKey(const QString &rawKey) {
    const QString k = rawKey.trimmed().toLower();
    return k == QLatin1String("enter") || k == QLatin1String("return")
        || k == QLatin1String("numpadenter") || k == QLatin1String("space") || k == QLatin1String(" ");
}

} // namespace

const QStringList &browserHardDenyFloor() {
    static const QStringList kFloor = {
        QStringLiteral("publish"),
        QStringLiteral("post_all"),
        QStringLiteral("reply_send"),
        QStringLiteral("dm_send"),
        QStringLiteral("delete"),
        QStringLiteral("account_settings"),
        QStringLiteral("oauth_consent"),
        QStringLiteral("payment"),
    };
    return kFloor;
}

const QStringList &browserAllowedActionVocabulary() {
    static const QStringList kVocab = {
        QStringLiteral("read"),
        QStringLiteral("navigate"),
        QStringLiteral("snapshot"),
        QStringLiteral("scroll"),
        QStringLiteral("wait"),
        QStringLiteral("click"),
        QStringLiteral("fill"),
        QStringLiteral("press"),
        QStringLiteral("upload_media"),
        QStringLiteral("stage_draft"),
        QStringLiteral("screenshot"),
    };
    return kVocab;
}

const QStringList &forbiddenWalletExtensionIds() {
    static const QStringList kWallets = {
        QStringLiteral("hnfanknocfeofbddgcijnmhnfnkdnaad"), // Coinbase Wallet
        QStringLiteral("kmhcihpebfmpgmihbkipmjlmmioameka"), // Eternl
        QStringLiteral("nkbihfbeogaeaoehlefnkodbefgpgknn"), // MetaMask
        QStringLiteral("bfnaelmomeimhlpmgjnjophhpkkoljpa"), // Phantom
        QStringLiteral("ojbcfhjmpigfobfclfflafhblgemeidi"), // Lace
    };
    return kWallets;
}

bool isBlockedGmailHost(const QString &host) {
    const QString h = host.trimmed().toLower();
    return h == QLatin1String("mail.google.com")
        || h.endsWith(QStringLiteral(".mail.google.com"))
        || h == QLatin1String("gmail.com")
        || h.endsWith(QStringLiteral(".gmail.com"));
}

std::optional<QString> normalizeAllowedBrowserOrigin(const QString &raw, QString *errorOut) {
    auto fail = [&](const QString &msg) -> std::optional<QString> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };

    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty() || trimmed.size() > 256 || trimmed.contains(QLatin1Char('*')) || trimmed.contains(QChar(u'\0'))) {
        return fail(QStringLiteral("invalid_origin_syntax"));
    }

    const QUrl u(trimmed, QUrl::StrictMode);
    if (!u.isValid() || u.isRelative()) {
        return fail(QStringLiteral("invalid_origin_url"));
    }

    const QString scheme = u.scheme().toLower();
    if (scheme != QLatin1String("https") && scheme != QLatin1String("http")) {
        return fail(QStringLiteral("unsupported_origin_scheme"));
    }

    if (!u.userInfo().isEmpty() || !u.query().isEmpty() || !u.fragment().isEmpty()) {
        return fail(QStringLiteral("origin_must_not_contain_userinfo_query_or_fragment"));
    }
    if (!u.path().isEmpty() && u.path() != QLatin1String("/")) {
        return fail(QStringLiteral("origin_must_not_contain_path"));
    }

    const QString host = u.host().toLower();
    if (host.isEmpty() || !isValidDomainOrLoopback(host)) {
        return fail(QStringLiteral("invalid_origin_host"));
    }
    if (isBlockedGmailHost(host)) {
        return fail(QStringLiteral("gmail_protocol_boundary"));
    }

    const bool isLoopback = (host == QLatin1String("127.0.0.1") || host == QLatin1String("localhost"));
    if (scheme == QLatin1String("http") && !isLoopback) {
        return fail(QStringLiteral("cleartext_http_only_allowed_for_loopback"));
    }

    const int port = u.port(-1);
    if (port != -1 && (port < 1 || port > 65535)) {
        return fail(QStringLiteral("invalid_origin_port"));
    }
    if (isLoopback && port == 9222) {
        return fail(QStringLiteral("forbidden_default_chrome_cdp_port"));
    }

    const int defaultPort = (scheme == QLatin1String("https")) ? 443 : 80;
    if (port == -1 || port == defaultPort) {
        return QStringLiteral("%1://%2").arg(scheme, host);
    }
    return QStringLiteral("%1://%2:%3").arg(scheme, host).arg(port);
}

bool urlMatchesAllowedBrowserOrigins(const QString &url, const QStringList &normalizedOrigins, QString *originOut) {
    const QUrl u(url.trimmed(), QUrl::StrictMode);
    if (!u.isValid() || u.isRelative() || !u.userInfo().isEmpty()) {
        return false;
    }
    const QString scheme = u.scheme().toLower();
    const QString host = u.host().toLower();
    if (scheme != QLatin1String("https") && scheme != QLatin1String("http")) {
        return false;
    }
    if (isBlockedGmailHost(host)) {
        return false;
    }
    const int defaultPort = (scheme == QLatin1String("https")) ? 443 : 80;
    const int port = u.port(defaultPort);
    const QString candidate = (port == defaultPort)
        ? QStringLiteral("%1://%2").arg(scheme, host)
        : QStringLiteral("%1://%2:%3").arg(scheme, host).arg(port);
    if (originOut) {
        *originOut = candidate;
    }
    return normalizedOrigins.contains(candidate);
}

bool isForbiddenChromeProfilePath(const QString &profilePath) {
    const QString raw = profilePath.trimmed();
    if (raw.isEmpty() || raw.contains(QChar(u'\0'))) {
        return true;
    }
    const QString cleaned = QDir::cleanPath(raw);
    if (!QDir::isAbsolutePath(cleaned) || cleaned.split(QLatin1Char('/')).contains(QStringLiteral(".."))) {
        return true;
    }
    QString resolved = QFileInfo(cleaned).canonicalFilePath();
    if (resolved.isEmpty()) {
        resolved = cleaned;
    }
    const QString home = QDir::cleanPath(QDir::homePath());
    const QStringList forbiddenBases = {
        home + QStringLiteral("/.config/google-chrome"),
        home + QStringLiteral("/.config/chromium"),
    };
    for (const QString &base : forbiddenBases) {
        if (cleaned == base || cleaned.startsWith(base + QLatin1Char('/'))
            || resolved == base || resolved.startsWith(base + QLatin1Char('/'))) {
            return true;
        }
    }
    return false;
}

bool containsForbiddenWalletExtension(const QStringList &extensionIds, QString *matchedIdOut) {
    const QStringList &forbidden = forbiddenWalletExtensionIds();
    for (const QString &rawId : extensionIds) {
        const QString id = rawId.trimmed().toLower();
        if (forbidden.contains(id)) {
            if (matchedIdOut) *matchedIdOut = id;
            return true;
        }
    }
    return false;
}

bool isValidBrowserExtensionId(const QString &extensionId) {
    static const QRegularExpression kRe(QStringLiteral("\\A[a-p]{32}\\z"));
    return kRe.match(extensionId).hasMatch();
}

QJsonObject BrowserScopeSubject::toJson() const {
    QJsonObject obj{
        {QStringLiteral("harness"), harness},
        {QStringLiteral("session_id"), sessionId},
    };
    if (!exePath.isEmpty()) {
        obj.insert(QStringLiteral("exe_path"), exePath);
    }
    if (pid > 0) {
        obj.insert(QStringLiteral("pid"), pid);
    }
    if (startTimeTicks > 0) {
        obj.insert(QStringLiteral("start_time_ticks"), static_cast<qint64>(startTimeTicks));
    }
    return obj;
}

std::optional<BrowserScopeSubject> BrowserScopeSubject::fromJson(const QJsonObject &obj, QString *errorOut) {
    BrowserScopeSubject out;
    out.harness = obj.value(QStringLiteral("harness")).toString().trimmed();
    out.sessionId = obj.value(QStringLiteral("session_id")).toString().trimmed();
    out.exePath = obj.value(QStringLiteral("exe_path")).toString().trimmed();
    out.pid = obj.value(QStringLiteral("pid")).toInteger(-1);
    const qint64 st = obj.value(QStringLiteral("start_time_ticks")).toInteger(0);
    out.startTimeTicks = st > 0 ? static_cast<uint64_t>(st) : 0;

    if (!isValidSessionToken(out.harness) || !isValidSessionToken(out.sessionId)) {
        if (errorOut) *errorOut = QStringLiteral("invalid_subject_peer");
        return std::nullopt;
    }
    return out;
}

bool BrowserScopeV1::isValidGrantId(const QString &grantId) {
    static const QRegularExpression kRe(QStringLiteral("\\Abg_[0-9a-f]{16,48}\\z"));
    return kRe.match(grantId).hasMatch();
}

QJsonObject BrowserScopeV1::canonicalBodyObject() const {
    QStringList sortedOrigins = origins;
    std::sort(sortedOrigins.begin(), sortedOrigins.end());
    sortedOrigins.removeDuplicates();

    QStringList sortedAllowed = allowedActions;
    std::sort(sortedAllowed.begin(), sortedAllowed.end());
    sortedAllowed.removeDuplicates();

    QStringList sortedDeny = hardDenyActions;
    for (const QString &f : browserHardDenyFloor()) {
        if (!sortedDeny.contains(f)) sortedDeny.append(f);
    }
    std::sort(sortedDeny.begin(), sortedDeny.end());
    sortedDeny.removeDuplicates();

    return QJsonObject{
        {QStringLiteral("schema"), QString::fromLatin1(kBrowserScopeSchemaV1)},
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("issuer_principal"), issuerPrincipal},
        {QStringLiteral("subject_peer"), subject.toJson()},
        {QStringLiteral("gate_tier"), gateTier},
        {QStringLiteral("origins"), QJsonArray::fromStringList(sortedOrigins)},
        {QStringLiteral("allowed_actions"), QJsonArray::fromStringList(sortedAllowed)},
        {QStringLiteral("hard_deny_actions"), QJsonArray::fromStringList(sortedDeny)},
        {QStringLiteral("max_ops"), maxOps},
        {QStringLiteral("ttl_ms"), ttlMs},
        {QStringLiteral("taint_policy"), taintPolicy},
        {QStringLiteral("privacy_tier"), privacyTier},
    };
}

QJsonObject BrowserScopeV1::toJson() const {
    QJsonObject obj = canonicalBodyObject();
    obj.insert(QStringLiteral("used_ops"), usedOps);
    obj.insert(QStringLiteral("created_at_ms"), createdAtMs);
    obj.insert(QStringLiteral("expires_at_ms"), expiresAtMs);
    obj.insert(QStringLiteral("status"), status);
    if (!approvalId.isEmpty()) {
        obj.insert(QStringLiteral("approval_id"), approvalId);
    }
    if (!proposalDigest.isEmpty()) {
        obj.insert(QStringLiteral("proposal_digest"), proposalDigest);
    }
    return obj;
}

QString BrowserScopeV1::computeProposalDigestHex(QString *errorOut) const {
    const auto jcs = Crypto::JcsCanonicalizer::canonicalize(canonicalBodyObject(), errorOut);
    if (!jcs.has_value() || jcs->isEmpty()) {
        return {};
    }
    return Crypto::sha256Hex(*jcs);
}

QString BrowserScopeV1::sanitizedSummary() const {
    const QString summary = QStringLiteral("Session %1 (%2) | Origins: %3 | Actions: %4 | Max ops: %5")
        .arg(subject.sessionId,
             subject.harness,
             origins.join(QStringLiteral(", ")),
             allowedActions.join(QStringLiteral(", ")))
        .arg(maxOps);
    return Core::PrivacyRedactor::stripInvisibleControls(summary).left(512);
}

std::optional<BrowserScopeV1> BrowserScopeV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    auto fail = [&](const QString &msg) -> std::optional<BrowserScopeV1> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };

    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kBrowserScopeSchemaV1)) {
        return fail(QStringLiteral("invalid_browser_scope_schema"));
    }

    BrowserScopeV1 out;
    out.grantId = obj.value(QStringLiteral("grant_id")).toString().trimmed();
    if (!isValidGrantId(out.grantId)) {
        return fail(QStringLiteral("invalid_grant_id"));
    }

    out.issuerPrincipal = obj.value(QStringLiteral("issuer_principal")).toString(
        QStringLiteral("did:omarchy:operator:local")
    ).trimmed();
    if (out.issuerPrincipal.isEmpty() || out.issuerPrincipal.size() > 160) {
        return fail(QStringLiteral("invalid_issuer_principal"));
    }

    const auto subjOpt = BrowserScopeSubject::fromJson(
        obj.value(QStringLiteral("subject_peer")).toObject(),
        errorOut
    );
    if (!subjOpt.has_value()) {
        return std::nullopt;
    }
    out.subject = *subjOpt;

    out.gateTier = obj.value(QStringLiteral("gate_tier")).toString(QStringLiteral("SessionBatchGrant")).trimmed();
    if (out.gateTier != QLatin1String("SessionBatchGrant") && out.gateTier != QLatin1String("ExceptionGate")) {
        return fail(QStringLiteral("invalid_gate_tier"));
    }

    const QJsonArray originsArr = obj.value(QStringLiteral("origins")).toArray();
    if (originsArr.isEmpty() || originsArr.size() > 32) {
        return fail(QStringLiteral("invalid_origins_count"));
    }
    for (const QJsonValue &ov : originsArr) {
        if (!ov.isString()) {
            return fail(QStringLiteral("origin_must_be_string"));
        }
        QString origErr;
        const auto norm = normalizeAllowedBrowserOrigin(ov.toString(), &origErr);
        if (!norm.has_value()) {
            return fail(origErr);
        }
        if (!out.origins.contains(*norm)) {
            out.origins.append(*norm);
        }
    }
    std::sort(out.origins.begin(), out.origins.end());

    const QStringList &hardFloor = browserHardDenyFloor();
    const QStringList &vocab = browserAllowedActionVocabulary();

    const QJsonArray allowedArr = obj.value(QStringLiteral("allowed_actions")).toArray();
    if (allowedArr.isEmpty() || allowedArr.size() > 32) {
        return fail(QStringLiteral("invalid_allowed_actions_count"));
    }
    for (const QJsonValue &av : allowedArr) {
        if (!av.isString()) {
            return fail(QStringLiteral("allowed_action_must_be_string"));
        }
        const QString act = av.toString().trimmed().toLower();
        if (hardFloor.contains(act)) {
            return fail(QStringLiteral("hard_deny_action_cannot_be_allowed:") + act);
        }
        if (!vocab.contains(act)) {
            return fail(QStringLiteral("unknown_browser_action:") + act);
        }
        if (!out.allowedActions.contains(act)) {
            out.allowedActions.append(act);
        }
    }
    std::sort(out.allowedActions.begin(), out.allowedActions.end());

    QStringList parsedHardDeny;
    const QJsonArray denyArr = obj.value(QStringLiteral("hard_deny_actions")).toArray();
    for (const QJsonValue &dv : denyArr) {
        if (!dv.isString()) {
            return fail(QStringLiteral("hard_deny_action_must_be_string"));
        }
        const QString d = dv.toString().trimmed().toLower();
        if (!d.isEmpty() && !parsedHardDeny.contains(d)) {
            parsedHardDeny.append(d);
        }
    }
    // Fail closed if caller explicitly supplied hard_deny_actions omitting any immutable floor item.
    if (obj.contains(QStringLiteral("hard_deny_actions"))) {
        for (const QString &req : hardFloor) {
            if (!parsedHardDeny.contains(req)) {
                return fail(QStringLiteral("hard_deny_floor_weakened:") + req);
            }
        }
        out.hardDenyActions = parsedHardDeny;
    } else {
        out.hardDenyActions = hardFloor;
    }
    std::sort(out.hardDenyActions.begin(), out.hardDenyActions.end());

    const qint64 maxOpsRaw = obj.value(QStringLiteral("max_ops")).toInteger(-1);
    if (maxOpsRaw < kBrowserScopeMinOps || maxOpsRaw > kBrowserScopeMaxOps) {
        return fail(QStringLiteral("max_ops_out_of_bounds"));
    }
    out.maxOps = static_cast<int>(maxOpsRaw);

    const qint64 usedOpsRaw = obj.value(QStringLiteral("used_ops")).toInteger(0);
    if (usedOpsRaw < 0 || usedOpsRaw > out.maxOps) {
        return fail(QStringLiteral("used_ops_out_of_bounds"));
    }
    out.usedOps = static_cast<int>(usedOpsRaw);

    const qint64 ttlMsRaw = obj.value(QStringLiteral("ttl_ms")).toInteger(-1);
    if (ttlMsRaw < kBrowserScopeMinTtlMs || ttlMsRaw > kBrowserScopeMaxTtlMs) {
        return fail(QStringLiteral("ttl_ms_out_of_bounds"));
    }
    out.ttlMs = ttlMsRaw;

    out.createdAtMs = obj.value(QStringLiteral("created_at_ms")).toInteger(0);
    out.expiresAtMs = obj.value(QStringLiteral("expires_at_ms")).toInteger(0);

    out.taintPolicy = obj.value(QStringLiteral("taint_policy")).toString(QStringLiteral("escalate_on_mutation")).trimmed();
    if (out.taintPolicy != QLatin1String("escalate_on_mutation")) {
        return fail(QStringLiteral("unsupported_taint_policy"));
    }

    out.privacyTier = obj.value(QStringLiteral("privacy_tier")).toString(QStringLiteral("standard")).trimmed().toLower();
    if (out.privacyTier != QLatin1String("standard")) {
        return fail(QStringLiteral("browser_scope_requires_standard_privacy_tier"));
    }

    out.status = obj.value(QStringLiteral("status")).toString(QStringLiteral("pending")).trimmed().toLower();
    static const QStringList kStatuses = {
        QStringLiteral("pending"),
        QStringLiteral("active"),
        QStringLiteral("revoked"),
        QStringLiteral("expired"),
        QStringLiteral("denied"),
    };
    if (!kStatuses.contains(out.status)) {
        return fail(QStringLiteral("invalid_scope_status"));
    }

    out.approvalId = obj.value(QStringLiteral("approval_id")).toString().trimmed();
    out.proposalDigest = obj.value(QStringLiteral("proposal_digest")).toString().trimmed();
    return out;
}

QString browserActionDecisionToString(BrowserActionDecision decision) {
    switch (decision) {
    case BrowserActionDecision::AllowWithinScope:
        return QStringLiteral("allow_within_scope");
    case BrowserActionDecision::RequireExceptionGate:
        return QStringLiteral("require_exception_gate");
    case BrowserActionDecision::HardBlock:
        return QStringLiteral("hard_block");
    }
    return QStringLiteral("require_exception_gate");
}

bool BrowserTargetMetadata::isEffectivelyEmpty() const {
    return role.trimmed().isEmpty()
        && name.trimmed().isEmpty()
        && ariaLabel.trimmed().isEmpty()
        && testId.trimmed().isEmpty()
        && tagName.trimmed().isEmpty();
}

QJsonObject BrowserTargetMetadata::toJson() const {
    return QJsonObject{
        {QStringLiteral("role"), role},
        {QStringLiteral("name"), name},
        {QStringLiteral("aria_label"), ariaLabel},
        {QStringLiteral("test_id"), testId},
        {QStringLiteral("tag_name"), tagName},
        {QStringLiteral("input_type"), inputType},
        {QStringLiteral("form_action"), formAction},
        {QStringLiteral("href"), href},
        {QStringLiteral("key"), key},
    };
}

BrowserTargetMetadata BrowserTargetMetadata::fromJson(const QJsonObject &obj) {
    BrowserTargetMetadata m;
    m.role = obj.value(QStringLiteral("role")).toString().trimmed().left(64);
    m.name = obj.value(QStringLiteral("name")).toString().trimmed().left(256);
    m.ariaLabel = obj.value(QStringLiteral("aria_label")).toString(
        obj.value(QStringLiteral("ariaLabel")).toString()
    ).trimmed().left(256);
    m.testId = obj.value(QStringLiteral("test_id")).toString(
        obj.value(QStringLiteral("testId")).toString()
    ).trimmed().left(128);
    m.tagName = obj.value(QStringLiteral("tag_name")).toString(
        obj.value(QStringLiteral("tagName")).toString()
    ).trimmed().toLower().left(32);
    m.inputType = obj.value(QStringLiteral("input_type")).toString(
        obj.value(QStringLiteral("inputType")).toString()
    ).trimmed().toLower().left(32);
    m.formAction = obj.value(QStringLiteral("form_action")).toString(
        obj.value(QStringLiteral("formAction")).toString()
    ).trimmed().left(256);
    m.href = obj.value(QStringLiteral("href")).toString().trimmed().left(256);
    m.key = obj.value(QStringLiteral("key")).toString().trimmed().left(32);
    return m;
}

QJsonObject BrowserActionClassification::toJson() const {
    return QJsonObject{
        {QStringLiteral("decision"), browserActionDecisionToString(decision)},
        {QStringLiteral("category"), category},
        {QStringLiteral("reason"), reason},
    };
}

QJsonObject BrowserHandoffDetection::toJson() const {
    return QJsonObject{
        {QStringLiteral("requires_handoff"), requiresHandoff},
        {QStringLiteral("reason"), reason},
    };
}

BrowserPageSignals BrowserPageSignals::fromJson(const QJsonObject &obj) {
    BrowserPageSignals s;
    s.title = obj.value(QStringLiteral("title")).toString().trimmed().left(256);
    s.hasPasswordInput = obj.value(QStringLiteral("has_password_input")).toBool(false);
    s.hasOtpInput = obj.value(QStringLiteral("has_otp_input")).toBool(false);
    s.hasCaptchaWidget = obj.value(QStringLiteral("has_captcha_widget")).toBool(false);
    s.hasTurnstileWidget = obj.value(QStringLiteral("has_turnstile_widget")).toBool(false);
    s.hasPasskeyPrompt = obj.value(QStringLiteral("has_passkey_prompt")).toBool(false);
    for (const QJsonValue &mv : obj.value(QStringLiteral("detected_markers")).toArray()) {
        const QString m = mv.toString().trimmed().left(64);
        if (!m.isEmpty()) s.detectedMarkers.append(m);
    }
    return s;
}

bool BrowserActionClassifier::isMutatingActionKind(const QString &actionKind) {
    const QString act = actionKind.trimmed().toLower();
    return act == QLatin1String("click")
        || act == QLatin1String("fill")
        || act == QLatin1String("press")
        || act == QLatin1String("submit")
        || act == QLatin1String("upload")
        || act == QLatin1String("upload_media")
        || act == QLatin1String("stage_draft");
}

BrowserActionClassification BrowserActionClassifier::classifyAction(
    const QString &originOrUrl,
    const QString &actionKind,
    const BrowserTargetMetadata &target
) {
    const QUrl u(originOrUrl.trimmed(), QUrl::StrictMode);
    const QString scheme = u.isValid() ? u.scheme().toLower() : QString();
    const QString host = extractHostLower(originOrUrl);
    if (scheme == QLatin1String("file") || scheme == QLatin1String("chrome")
        || scheme == QLatin1String("chrome-extension") || scheme == QLatin1String("javascript")
        || scheme == QLatin1String("data")) {
        return {BrowserActionDecision::HardBlock, QStringLiteral("forbidden_scheme"), QStringLiteral("scheme_not_allowed")};
    }
    if (isBlockedGmailHost(host)) {
        return {BrowserActionDecision::HardBlock, QStringLiteral("gmail_protocol_boundary"), QStringLiteral("gmail_must_use_auris_mail_oauth2")};
    }

    const QString act = actionKind.trimmed().toLower();
    if (act == QLatin1String("read") || act == QLatin1String("navigate")
        || act == QLatin1String("snapshot") || act == QLatin1String("scroll")
        || act == QLatin1String("wait") || act == QLatin1String("screenshot")) {
        return {BrowserActionDecision::AllowWithinScope, act, QStringLiteral("non_mutating_observation")};
    }

    if (act == QLatin1String("upload") || act == QLatin1String("upload_media")) {
        return {BrowserActionDecision::AllowWithinScope, QStringLiteral("upload_media"), QStringLiteral("media_staging_upload")};
    }

    if (act == QLatin1String("fill")) {
        if (target.inputType == QLatin1String("password")) {
            return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("account_settings"), QStringLiteral("password_input_requires_human_handoff")};
        }
        return {BrowserActionDecision::AllowWithinScope, QStringLiteral("stage_draft"), QStringLiteral("composer_fill")};
    }

    const bool isInteractiveTrigger =
        (act == QLatin1String("click") || act == QLatin1String("submit")
         || (act == QLatin1String("press") && isConfirmSubmitKey(target.key)));

    if (act == QLatin1String("press") && !isInteractiveTrigger) {
        return {BrowserActionDecision::AllowWithinScope, QStringLiteral("press"), QStringLiteral("non_submit_keypress")};
    }

    if (!isInteractiveTrigger) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("unknown_action"), QStringLiteral("unrecognized_action_fail_closed")};
    }

    // Confirm keys (Enter/Return/NumpadEnter/Space) on `press` always require ExceptionGate
    // so an agent cannot Tab onto a Publish/Delete button and confirm via spoofed textbox metadata (INV-BB-07).
    if (act == QLatin1String("press") && isConfirmSubmitKey(target.key)) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("publish"), QStringLiteral("confirm_key_press_requires_exception_gate")};
    }

    // Fail-closed on click/submit/confirm-press when target metadata is missing/unclassified (INV-BB-03).
    if (target.isEffectivelyEmpty()) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("unclassified_target"), QStringLiteral("unclassified_target_fail_closed")};
    }

    const QString label = combinedTargetLabel(target);
    const QString testIdLower = target.testId.trimmed().toLower();
    const QString roleLower = target.role.trimmed().toLower();
    const QString formActionLower = target.formAction.trimmed().toLower();
    const QString hrefLower = target.href.trimmed().toLower();

    // 1. Universal high-risk OAuth / Payment / Account / Destructive checks across ALL origins.
    static const QRegularExpression kOAuthRe(
        QStringLiteral("\\b(authorize(?:\\s+app)?|allow\\s+access|grant\\s+permission|consent|approve\\s+access)\\b"),
        QRegularExpression::CaseInsensitiveOption
    );
    if (kOAuthRe.match(label).hasMatch() || hrefLower.contains(QStringLiteral("/oauth/authorize"))) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("oauth_consent"), QStringLiteral("universal_oauth_consent_gate")};
    }

    static const QRegularExpression kPaymentRe(
        QStringLiteral("\\b(pay(?:\\s+now)?|checkout|purchase|place\\s+order|subscribe|confirm\\s+transfer|buy\\s+now|send\\s+money)\\b"),
        QRegularExpression::CaseInsensitiveOption
    );
    if (kPaymentRe.match(label).hasMatch() || formActionLower.contains(QStringLiteral("checkout")) || formActionLower.contains(QStringLiteral("payment"))) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("payment"), QStringLiteral("universal_payment_gate")};
    }

    static const QRegularExpression kAccountSettingsRe(
        QStringLiteral("\\b(delete\\s+account|deactivate(?:\\s+account)?|change\\s+password|two[- ]factor|2fa|revoke\\s+key|security\\s+settings)\\b"),
        QRegularExpression::CaseInsensitiveOption
    );
    if (kAccountSettingsRe.match(label).hasMatch()) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("account_settings"), QStringLiteral("universal_account_settings_gate")};
    }

    // 2. X / Twitter specific pre-execution action classification (INV-BB-07).
    if (isXHost(host)) {
        static const QStringList kXPublishTestIds = {
            QStringLiteral("tweetbutton"),
            QStringLiteral("tweetbuttoninline"),
        };
        static const QStringList kXConfirmTestIds = {
            QStringLiteral("confirmationsheetconfirm"),
            QStringLiteral("retweetconfirm"),
            QStringLiteral("unfollowconfirm"),
        };
        static const QStringList kXDmTestIds = {
            QStringLiteral("dmcomposersendbutton"),
            QStringLiteral("sendbutton"),
        };

        if (kXPublishTestIds.contains(testIdLower)) {
            const bool isPostAll = label.contains(QStringLiteral("post all"), Qt::CaseInsensitive);
            return {
                BrowserActionDecision::RequireExceptionGate,
                isPostAll ? QStringLiteral("post_all") : QStringLiteral("publish"),
                QStringLiteral("x_publish_testid_gate"),
            };
        }
        if (kXDmTestIds.contains(testIdLower)) {
            return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("dm_send"), QStringLiteral("x_dm_send_testid_gate")};
        }
        if (kXConfirmTestIds.contains(testIdLower)) {
            return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("delete"), QStringLiteral("x_confirm_destructive_gate")};
        }

        // Allow benign draft/composer staging controls explicitly before generic button-name regex.
        static const QRegularExpression kXBenignStagingRe(
            QStringLiteral("\\b(add\\s+another\\s+post|add\\s+photos|add\\s+media|save\\s+draft|what's\\s+happening|compose|add\\s+a\\s+title|start\\s+writing|new\\s+article|apply)\\b"),
            QRegularExpression::CaseInsensitiveOption
        );
        if (!kXBenignStagingRe.match(label).hasMatch()) {
            static const QRegularExpression kXPostAllRe(QStringLiteral("\\bpost\\s+all\\b"), QRegularExpression::CaseInsensitiveOption);
            static const QRegularExpression kXReplyRe(QStringLiteral("\\breply\\b"), QRegularExpression::CaseInsensitiveOption);
            static const QRegularExpression kXDeleteRe(QStringLiteral("\\b(delete|remove|unfollow|block)\\b"), QRegularExpression::CaseInsensitiveOption);
            static const QRegularExpression kXPublishRe(QStringLiteral("\\b(post|publish|repost|retweet|send)\\b"), QRegularExpression::CaseInsensitiveOption);

            if (kXPostAllRe.match(label).hasMatch()) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("post_all"), QStringLiteral("x_post_all_label_gate")};
            }
            if (kXReplyRe.match(label).hasMatch() && (roleLower == QLatin1String("button") || target.tagName == QLatin1String("button"))) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("reply_send"), QStringLiteral("x_reply_label_gate")};
            }
            if (kXDeleteRe.match(label).hasMatch()) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("delete"), QStringLiteral("x_delete_label_gate")};
            }
            if (kXPublishRe.match(label).hasMatch()) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("publish"), QStringLiteral("x_publish_label_gate")};
            }
        }
    }

    // 3. LinkedIn specific pre-execution action classification (INV-BB-07).
    if (isLinkedInHost(host)) {
        if (testIdLower.contains(QStringLiteral("share-actions__primary-action"))
            || testIdLower.contains(QStringLiteral("msg-form__send-button"))) {
            return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("publish"), QStringLiteral("linkedin_primary_submit_gate")};
        }
        static const QRegularExpression kLiBenignRe(
            QStringLiteral("\\b(start\\s+a\\s+post|save\\s+(?:as\\s+)?draft|add\\s+media|add\\s+a\\s+photo|edit\\s+draft|discard)\\b"),
            QRegularExpression::CaseInsensitiveOption
        );
        if (!kLiBenignRe.match(label).hasMatch()) {
            static const QRegularExpression kLiSendRe(QStringLiteral("\\b(send|reply)\\b"), QRegularExpression::CaseInsensitiveOption);
            static const QRegularExpression kLiDeleteRe(QStringLiteral("\\b(delete|withdraw|remove)\\b"), QRegularExpression::CaseInsensitiveOption);
            static const QRegularExpression kLiPublishRe(QStringLiteral("\\b(post|publish|repost|connect|follow)\\b"), QRegularExpression::CaseInsensitiveOption);

            if (kLiSendRe.match(label).hasMatch()) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("dm_send"), QStringLiteral("linkedin_send_gate")};
            }
            if (kLiDeleteRe.match(label).hasMatch()) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("delete"), QStringLiteral("linkedin_delete_gate")};
            }
            if (kLiPublishRe.match(label).hasMatch()) {
                return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("publish"), QStringLiteral("linkedin_publish_gate")};
            }
        }
    }

    // 4. Generic destructive delete button across other origins.
    static const QRegularExpression kGenericDeleteRe(
        QStringLiteral("\\A\\s*(delete|destroy|permanently\\s+remove|drop\\s+database)\\s*\\z"),
        QRegularExpression::CaseInsensitiveOption
    );
    if (kGenericDeleteRe.match(label).hasMatch() && (roleLower == QLatin1String("button") || target.tagName == QLatin1String("button"))) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("delete"), QStringLiteral("generic_destructive_button_gate")};
    }

    if (act == QLatin1String("submit")) {
        return {BrowserActionDecision::RequireExceptionGate, QStringLiteral("publish"), QStringLiteral("form_submit_requires_exception_gate")};
    }

    return {BrowserActionDecision::AllowWithinScope, QStringLiteral("stage_draft"), QStringLiteral("benign_in_scope_interaction")};
}

BrowserHandoffDetection BrowserActionClassifier::detectHandoffWall(
    const QString &url,
    const BrowserPageSignals &pageSignals
) {
    if (pageSignals.hasTurnstileWidget) {
        return {true, QStringLiteral("cloudflare_turnstile_challenge")};
    }
    if (pageSignals.hasCaptchaWidget) {
        return {true, QStringLiteral("captcha_challenge")};
    }
    if (pageSignals.hasPasskeyPrompt) {
        return {true, QStringLiteral("webauthn_passkey_challenge")};
    }
    if (pageSignals.hasOtpInput) {
        return {true, QStringLiteral("two_factor_auth_required")};
    }

    const QUrl u(url.trimmed(), QUrl::StrictMode);
    const QString host = u.isValid() ? u.host().toLower() : QString();
    const QString path = u.isValid() ? u.path().toLower() : QString();

    if (host == QLatin1String("accounts.google.com")
        || host == QLatin1String("login.microsoftonline.com")
        || path.contains(QStringLiteral("/i/flow/login"))
        || path.startsWith(QStringLiteral("/login"))
        || path.startsWith(QStringLiteral("/uas/login"))
        || path.startsWith(QStringLiteral("/checkpoint/challenge"))
        || path.contains(QStringLiteral("/two-factor"))
        || path.contains(QStringLiteral("/mfa"))) {
        return {true, QStringLiteral("login_or_sso_wall")};
    }

    if (pageSignals.hasPasswordInput) {
        return {true, QStringLiteral("password_signin_form")};
    }

    for (const QString &marker : pageSignals.detectedMarkers) {
        const QString m = marker.trimmed().toLower();
        if (m.contains(QStringLiteral("turnstile")) || m.contains(QStringLiteral("captcha"))
            || m.contains(QStringLiteral("challenge")) || m.contains(QStringLiteral("verify_human"))) {
            return {true, QStringLiteral("anti_bot_challenge:") + m};
        }
    }

    static const QRegularExpression kTitleChallengeRe(
        QStringLiteral("\\b(just a moment|verify you are human|security verification|two-step verification)\\b"),
        QRegularExpression::CaseInsensitiveOption
    );
    if (kTitleChallengeRe.match(pageSignals.title).hasMatch()) {
        return {true, QStringLiteral("challenge_page_title")};
    }

    return {false, {}};
}

} // namespace OmarchyKit::AgentMesh
