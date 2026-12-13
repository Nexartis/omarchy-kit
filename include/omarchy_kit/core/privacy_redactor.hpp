// SPDX-License-Identifier: MIT
#pragma once

#include <QMap>
#include <QRegularExpression>
#include <QString>

namespace OmarchyKit::Core {

enum class PrivacyTier {
    Standard,
    Confidential,
    LocalOnly,
};

PrivacyTier parsePrivacyTier(const QString &tier);
QString privacyTierToString(PrivacyTier tier);

struct RedactionResult {
    QString text;
    QMap<QString, QString> mapping;
    QMap<QString, int> counts;

    int redactedTotal() const;
    QString restore(const QString &draftedText) const;
};

struct LlmGuardResult {
    QString text;
    QMap<QString, int> counts;
    bool blocked = false;
};

class PrivacyRedactor {
public:
    PrivacyRedactor();

    RedactionResult redact(const QString &text, bool redactContacts = false) const;

    LlmGuardResult guardForLlm(
        const QString &text,
        PrivacyTier tier = PrivacyTier::Standard,
        bool redactContacts = false,
        bool activePrivacyShield = false
    ) const;

    LlmGuardResult guardForLlm(
        const QString &text,
        const QString &privacyTier,
        bool redactContacts = false,
        bool activePrivacyShield = false
    ) const;

    LlmGuardResult guardForLlm(
        const QString &text,
        PrivacyTier tier,
        const QString &lockDir,
        bool redactContacts = false
    ) const;

    static bool hasActivePrivacyShieldLock(const QString &lockDir);
    static bool isLuhnValid(const QString &digits);
    static QString stripInvisibleControls(const QString &text);
    static QString escapeUntrustedTags(const QString &text);
    static QString wrapUntrusted(const QString &text);

private:
    QRegularExpression urlTokenRe_;
    QRegularExpression secretRe_;
    QRegularExpression ssnRe_;
    QRegularExpression cardCandidateRe_;
    QRegularExpression otpContextRe_;
    QRegularExpression emailRe_;
    QRegularExpression phoneRe_;
};

} // namespace OmarchyKit::Core
