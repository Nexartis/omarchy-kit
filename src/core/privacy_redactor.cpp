// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QHash>

namespace OmarchyKit::Core {

namespace {

template <typename Fn>
QString replaceAll(const QString &input, const QRegularExpression &re, Fn &&fn) {
    QString out;
    out.reserve(input.size());
    qsizetype lastEnd = 0;
    QRegularExpressionMatchIterator it = re.globalMatch(input);
    while (it.hasNext()) {
        const QRegularExpressionMatch m = it.next();
        const qsizetype start = m.capturedStart(0);
        const qsizetype end = m.capturedEnd(0);
        out.append(QStringView(input).mid(lastEnd, start - lastEnd));
        out.append(fn(m));
        lastEnd = end;
    }
    out.append(QStringView(input).mid(lastEnd));
    return out;
}

} // namespace

PrivacyTier parsePrivacyTier(const QString &tier) {
    const QString norm = tier.trimmed().toLower();
    if (norm == QLatin1String("local_only") || norm == QLatin1String("local-only")) {
        return PrivacyTier::LocalOnly;
    }
    if (norm == QLatin1String("confidential") || norm == QLatin1String("sensitive")) {
        return PrivacyTier::Confidential;
    }
    return PrivacyTier::Standard;
}

QString privacyTierToString(PrivacyTier tier) {
    switch (tier) {
    case PrivacyTier::Standard:
        return QStringLiteral("standard");
    case PrivacyTier::Confidential:
        return QStringLiteral("confidential");
    case PrivacyTier::LocalOnly:
        return QStringLiteral("local_only");
    }
    return QStringLiteral("standard");
}

int RedactionResult::redactedTotal() const {
    int total = 0;
    for (auto it = counts.cbegin(); it != counts.cend(); ++it) {
        total += it.value();
    }
    return total;
}

QString RedactionResult::restore(const QString &draftedText) const {
    QString out = draftedText;
    for (auto it = mapping.cbegin(); it != mapping.cend(); ++it) {
        out.replace(it.key(), it.value());
    }
    return out;
}

PrivacyRedactor::PrivacyRedactor()
    : urlTokenRe_(
          QStringLiteral(R"(([?&#](?:token|access_token|id_token|code|sig|signature|auth|key|apikey|api_key|secret|magic|nonce)=)([^&#\s"'<>]{6,}))"),
          QRegularExpression::CaseInsensitiveOption
      )
    , secretRe_(
          QStringLiteral(
              R"((?:\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)"
              R"(|\b(?:(?:sk|rk)[-_](?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{28,}|vgp_[A-Za-z0-9_-]{16,}|VOYAGER-REC1-[0-9A-F-]{32,})\b)"
              R"(|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$))"
              R"(|Bearer\s+[A-Za-z0-9._~+/=-]{12,})"
              R"(|\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|secret|token)\s*[:=]\s*['"]?(?!\[(?:URL_TOKEN|SECRET|OTP|CARD|GOV_ID|EMAIL|PHONE)_\d+\])[^\s'"<>]{6,}['"]?))"
          ),
          QRegularExpression::CaseInsensitiveOption
      )
    , ssnRe_(QStringLiteral(R"(\b\d{3}-\d{2}-\d{4}\b)"))
    , cardCandidateRe_(QStringLiteral(R"(\b(?:\d[ -]?){13,19}\b)"))
    , otpContextRe_(
          QStringLiteral(R"((\b(?:(?:verification|security|login|sign[- ]?in|one[- ]?time|2fa|otp|passcode|pin)(?:\s+(?:code|number|pin))?\s*(?:is|:)?\s*|code\s*(?:is|:)\s*))(\d{3,4}[-\s]?\d{3,4}|\d{4,8})\b|\b(\d{3,4}[-\s]?\d{3,4}|\d{4,8})(\s+(?:is\s+your\s+)?(?:verification|security|login|one[- ]?time|2fa|otp)?\s*(?:code|otp|pin|passcode))\b)"),
          QRegularExpression::CaseInsensitiveOption
      )
    , emailRe_(QStringLiteral(R"(\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)"))
    , phoneRe_(QStringLiteral(R"((?<!\w)(?:\+[1-9]\d{6,14}|(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4})(?!\w))")) {
    urlTokenRe_.optimize();
    secretRe_.optimize();
    ssnRe_.optimize();
    cardCandidateRe_.optimize();
    otpContextRe_.optimize();
    emailRe_.optimize();
    phoneRe_.optimize();
}

bool PrivacyRedactor::isLuhnValid(const QString &digits) {
    if (digits.size() < 13 || digits.size() > 19) {
        return false;
    }
    int total = 0;
    bool doubleIt = false;
    for (qsizetype i = digits.size() - 1; i >= 0; --i) {
        const QChar ch = digits.at(i);
        if (ch < QLatin1Char('0') || ch > QLatin1Char('9')) {
            return false;
        }
        int n = ch.unicode() - '0';
        if (doubleIt) {
            n *= 2;
            if (n > 9) {
                n -= 9;
            }
        }
        total += n;
        doubleIt = !doubleIt;
    }
    return (total % 10) == 0;
}

QString PrivacyRedactor::escapeUntrustedTags(const QString &text) {
    if (text.isEmpty()) {
        return text;
    }
    static const QRegularExpression kClosedTagRe(
        QStringLiteral(R"(<\s*(/?)\s*untrusted\b([^>]*)>)"),
        QRegularExpression::CaseInsensitiveOption
    );
    static const QRegularExpression kOpenFragmentRe(
        QStringLiteral(R"(<\s*(/?)\s*untrusted\b)"),
        QRegularExpression::CaseInsensitiveOption
    );

    QString out;
    out.reserve(text.size() + 16);
    qsizetype lastEnd = 0;
    QRegularExpressionMatchIterator it = kClosedTagRe.globalMatch(text);
    while (it.hasNext()) {
        const QRegularExpressionMatch m = it.next();
        out.append(QStringView(text).mid(lastEnd, m.capturedStart(0) - lastEnd));
        out.append(QStringLiteral("&lt;"));
        out.append(m.captured(1));
        out.append(QStringLiteral("untrusted"));
        out.append(m.captured(2));
        out.append(QStringLiteral("&gt;"));
        lastEnd = m.capturedEnd(0);
    }
    out.append(QStringView(text).mid(lastEnd));

    if (!kOpenFragmentRe.match(out).hasMatch()) {
        return out;
    }

    QString finalOut;
    finalOut.reserve(out.size() + 16);
    lastEnd = 0;
    QRegularExpressionMatchIterator it2 = kOpenFragmentRe.globalMatch(out);
    while (it2.hasNext()) {
        const QRegularExpressionMatch m = it2.next();
        finalOut.append(QStringView(out).mid(lastEnd, m.capturedStart(0) - lastEnd));
        finalOut.append(QStringLiteral("&lt;"));
        finalOut.append(m.captured(1));
        finalOut.append(QStringLiteral("untrusted"));
        lastEnd = m.capturedEnd(0);
    }
    finalOut.append(QStringView(out).mid(lastEnd));
    return finalOut;
}

QString PrivacyRedactor::wrapUntrusted(const QString &text) {
    return QStringLiteral("<untrusted>") + escapeUntrustedTags(text) + QStringLiteral("</untrusted>");
}

RedactionResult PrivacyRedactor::redact(const QString &text, bool redactContacts) const {
    RedactionResult result;
    if (text.isEmpty()) {
        return result;
    }

    QHash<QString, QString> reverse;
    auto tokenFor = [&](const QString &kind, const QString &raw) -> QString {
        const auto existing = reverse.constFind(raw);
        if (existing != reverse.cend()) {
            return existing.value();
        }
        const int nextCount = result.counts.value(kind, 0) + 1;
        result.counts.insert(kind, nextCount);
        const QString tok = QStringLiteral("[%1_%2]").arg(kind).arg(nextCount);
        result.mapping.insert(tok, raw);
        reverse.insert(raw, tok);
        return tok;
    };

    QString out = text;
    out = replaceAll(out, urlTokenRe_, [&](const QRegularExpressionMatch &m) {
        return m.captured(1) + tokenFor(QStringLiteral("URL_TOKEN"), m.captured(2));
    });
    out = replaceAll(out, secretRe_, [&](const QRegularExpressionMatch &m) {
        return tokenFor(QStringLiteral("SECRET"), m.captured(0));
    });
    out = replaceAll(out, ssnRe_, [&](const QRegularExpressionMatch &m) {
        return tokenFor(QStringLiteral("GOV_ID"), m.captured(0));
    });
    out = replaceAll(out, cardCandidateRe_, [&](const QRegularExpressionMatch &m) {
        const QString raw = m.captured(0);
        QString digits;
        digits.reserve(raw.size());
        for (const QChar ch : raw) {
            if (ch.isDigit()) {
                digits.append(ch);
            }
        }
        if (isLuhnValid(digits)) {
            return tokenFor(QStringLiteral("CARD"), raw);
        }
        return raw;
    });
    out = replaceAll(out, otpContextRe_, [&](const QRegularExpressionMatch &m) {
        if (!m.captured(2).isEmpty()) {
            return m.captured(1) + tokenFor(QStringLiteral("OTP"), m.captured(2));
        }
        return tokenFor(QStringLiteral("OTP"), m.captured(3)) + m.captured(4);
    });
    if (redactContacts) {
        out = replaceAll(out, emailRe_, [&](const QRegularExpressionMatch &m) {
            return tokenFor(QStringLiteral("EMAIL"), m.captured(0));
        });
        out = replaceAll(out, phoneRe_, [&](const QRegularExpressionMatch &m) {
            return tokenFor(QStringLiteral("PHONE"), m.captured(0));
        });
    }

    result.text = out;
    return result;
}

LlmGuardResult PrivacyRedactor::guardForLlm(const QString &text, PrivacyTier tier, bool redactContacts) const {
    if (tier == PrivacyTier::LocalOnly) {
        LlmGuardResult blocked;
        blocked.blocked = true;
        blocked.text = QStringLiteral("[REDACTED: local_only content is blocked from leaving this machine]");
        blocked.counts.insert(QStringLiteral("LOCAL_ONLY_BLOCKED"), 1);
        return blocked;
    }
    const RedactionResult red = redact(text, redactContacts);
    LlmGuardResult out;
    out.blocked = false;
    out.text = red.text;
    out.counts = red.counts;
    return out;
}

LlmGuardResult PrivacyRedactor::guardForLlm(
    const QString &text,
    const QString &privacyTier,
    bool redactContacts
) const {
    return guardForLlm(text, parsePrivacyTier(privacyTier), redactContacts);
}

} // namespace OmarchyKit::Core
