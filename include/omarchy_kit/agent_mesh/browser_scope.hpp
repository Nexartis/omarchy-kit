// SPDX-License-Identifier: MIT
#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <optional>

namespace OmarchyKit::AgentMesh {

inline constexpr const char *kBrowserScopeSchemaV1 = "browser.scope/v1";
inline constexpr const char *kBrowserBridgeStateSchemaV1 = "omarchy.browser-bridge-state/v1";
inline constexpr const char *kBrowserScopeActionGrant = "browser:scope:grant";
inline constexpr const char *kBrowserActionException = "browser:action:exception";
inline constexpr const char *kDefaultPinnedExtensionId = "fgblnidcdilohfdmofbnngghhlpgdmil";
inline constexpr int kBrowserScopeMinOps = 1;
inline constexpr int kBrowserScopeMaxOps = 500;
inline constexpr qint64 kBrowserScopeMinTtlMs = 60LL * 1000;
inline constexpr qint64 kBrowserScopeMaxTtlMs = 4LL * 3600 * 1000; // 4 hours

const QStringList &browserHardDenyFloor();
const QStringList &browserAllowedActionVocabulary();
const QStringList &forbiddenWalletExtensionIds();

// Strict origin & URL validation (INV-BB-01, INV-BB-03, INV-BB-10).
// Accepts ONLY https://<domain>[:port] or loopback http://127.0.0.1[:port] / http://localhost[:port].
// Unconditionally refuses file://, chrome://, chrome-extension://, javascript:, data:,
// wildcards, userinfo, and mail.google.com / gmail.com.
std::optional<QString> normalizeAllowedBrowserOrigin(
    const QString &raw,
    QString *errorOut = nullptr
);

bool isBlockedGmailHost(const QString &host);
bool urlMatchesAllowedBrowserOrigins(const QString &url, const QStringList &normalizedOrigins, QString *originOut = nullptr);
bool isForbiddenChromeProfilePath(const QString &profilePath);
bool containsForbiddenWalletExtension(const QStringList &extensionIds, QString *matchedIdOut = nullptr);
bool isValidBrowserExtensionId(const QString &extensionId);

struct BrowserScopeSubject {
    QString harness;
    QString sessionId;
    QString exePath;
    qint64 pid = -1;
    uint64_t startTimeTicks = 0;

    QJsonObject toJson() const;
    static std::optional<BrowserScopeSubject> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct BrowserScopeV1 {
    QString schema = QString::fromLatin1(kBrowserScopeSchemaV1);
    QString grantId; // "bg_<24-hex>"
    QString issuerPrincipal = QStringLiteral("did:omarchy:operator:local");
    BrowserScopeSubject subject;
    QString gateTier = QStringLiteral("SessionBatchGrant"); // "SessionBatchGrant" | "ExceptionGate"
    QStringList origins;
    QStringList allowedActions;
    QStringList hardDenyActions = browserHardDenyFloor();
    int maxOps = 50;
    int usedOps = 0;
    qint64 ttlMs = 3600LL * 1000;
    qint64 createdAtMs = 0;
    qint64 expiresAtMs = 0;
    QString taintPolicy = QStringLiteral("escalate_on_mutation");
    QString privacyTier = QStringLiteral("standard");
    QString status = QStringLiteral("pending"); // pending | active | revoked | expired | denied
    QString approvalId;
    QString proposalDigest;

    QJsonObject canonicalBodyObject() const;
    QJsonObject toJson() const;
    QString computeProposalDigestHex(QString *errorOut = nullptr) const;
    QString sanitizedSummary() const;

    static bool isValidGrantId(const QString &grantId);
    static std::optional<BrowserScopeV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

enum class BrowserActionDecision {
    AllowWithinScope,
    RequireExceptionGate,
    HardBlock,
};

QString browserActionDecisionToString(BrowserActionDecision decision);

struct BrowserTargetMetadata {
    QString role;
    QString name;
    QString ariaLabel;
    QString testId;
    QString tagName;
    QString inputType;
    QString formAction;
    QString href;
    QString key; // For "press" action (e.g. "Enter", "Return", "Space", "Tab")

    bool isEffectivelyEmpty() const;
    QJsonObject toJson() const;
    static BrowserTargetMetadata fromJson(const QJsonObject &obj);
};

struct BrowserActionClassification {
    BrowserActionDecision decision = BrowserActionDecision::RequireExceptionGate;
    QString category; // e.g. "publish", "post_all", "reply_send", "delete", "stage_draft", "read"
    QString reason;

    QJsonObject toJson() const;
};

struct BrowserHandoffDetection {
    bool requiresHandoff = false;
    QString reason;

    QJsonObject toJson() const;
};

struct BrowserPageSignals {
    QString title;
    bool hasPasswordInput = false;
    bool hasOtpInput = false;
    bool hasCaptchaWidget = false;
    bool hasTurnstileWidget = false;
    bool hasPasskeyPrompt = false;
    QStringList detectedMarkers;

    static BrowserPageSignals fromJson(const QJsonObject &obj);
};

class BrowserActionClassifier {
public:
    static BrowserActionClassification classifyAction(
        const QString &originOrUrl,
        const QString &actionKind,
        const BrowserTargetMetadata &target
    );

    static BrowserHandoffDetection detectHandoffWall(
        const QString &url,
        const BrowserPageSignals &pageSignals
    );

    static bool isMutatingActionKind(const QString &actionKind);
};

} // namespace OmarchyKit::AgentMesh
