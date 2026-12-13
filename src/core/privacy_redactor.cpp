// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QDir>
#include <QFile>
#include <QHash>

#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::Core {

namespace {

bool isSmugglingControlCodePoint(char32_t cp) {
    // Unicode Tag block (U+E0000..U+E007F)
    if (cp >= 0xE0000U && cp <= 0xE007FU) {
        return true;
    }
    // BiDi controls: LRE..RLO (U+202A..U+202E), LRI..PDI (U+2066..U+2069),
    // LRM/RLM (U+200E..U+200F), Arabic Letter Mark (U+061C).
    if ((cp >= 0x202AU && cp <= 0x202EU)
        || (cp >= 0x2066U && cp <= 0x2069U)
        || cp == 0x200EU
        || cp == 0x200FU
        || cp == 0x061CU) {
        return true;
    }
    // Zero-width smuggling characters: ZWSP..ZWJ (U+200B..U+200D), BOM/ZWNBSP (U+FEFF).
    if ((cp >= 0x200BU && cp <= 0x200DU) || cp == 0xFEFFU) {
        return true;
    }
    return false;
}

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

QString PrivacyRedactor::stripInvisibleControls(const QString &text) {
    if (text.isEmpty()) {
        return text;
    }
    QString out;
    out.reserve(text.size());
    const qsizetype n = text.size();
    for (qsizetype i = 0; i < n; ++i) {
        const QChar ch = text.at(i);
        if (ch.isHighSurrogate() && i + 1 < n && text.at(i + 1).isLowSurrogate()) {
            const char32_t cp = QChar::surrogateToUcs4(ch, text.at(i + 1));
            if (!isSmugglingControlCodePoint(cp)) {
                out.append(ch);
                out.append(text.at(i + 1));
            }
            ++i;
            continue;
        }
        const char32_t cp = static_cast<char32_t>(ch.unicode());
        if (!isSmugglingControlCodePoint(cp)) {
            out.append(ch);
        }
    }
    return out;
}

QString PrivacyRedactor::escapeUntrustedTags(const QString &text) {
    if (text.isEmpty()) {
        return text;
    }
    // Strip invisible/BiDi/Unicode Tag smuggling chars BEFORE tag escaping so an attacker
    // cannot split "</untrusted>" with zero-width chars to smuggle a breakout tag.
    const QString sanitized = stripInvisibleControls(text);
    if (sanitized.isEmpty()) {
        return sanitized;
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
    out.reserve(sanitized.size() + 16);
    qsizetype lastEnd = 0;
    QRegularExpressionMatchIterator it = kClosedTagRe.globalMatch(sanitized);
    while (it.hasNext()) {
        const QRegularExpressionMatch m = it.next();
        out.append(QStringView(sanitized).mid(lastEnd, m.capturedStart(0) - lastEnd));
        out.append(QStringLiteral("&lt;"));
        out.append(m.captured(1));
        out.append(QStringLiteral("untrusted"));
        out.append(m.captured(2));
        out.append(QStringLiteral("&gt;"));
        lastEnd = m.capturedEnd(0);
    }
    out.append(QStringView(sanitized).mid(lastEnd));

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

bool PrivacyRedactor::hasActivePrivacyShieldLock(const QString &lockDir) {
    const QString cleaned = lockDir.trimmed().isEmpty() ? QString() : QDir::cleanPath(lockDir.trimmed());
    if (cleaned.isEmpty()) {
        return false;
    }
    const QByteArray dirBytes = QFile::encodeName(cleaned);
    struct stat dirSt {};
    if (::lstat(dirBytes.constData(), &dirSt) != 0) {
        if (errno == ENOENT) {
            return false;
        }
        return true; // Fail closed when lockDir cannot be inspected.
    }
    if (!S_ISDIR(dirSt.st_mode) || S_ISLNK(dirSt.st_mode) || dirSt.st_uid != ::geteuid()) {
        return true;
    }

    const int dirFd = ::open(dirBytes.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirFd < 0) {
        return true;
    }
    struct stat dirFdSt {};
    if (::fstat(dirFd, &dirFdSt) != 0 || !S_ISDIR(dirFdSt.st_mode) || dirFdSt.st_uid != ::geteuid()) {
        ::close(dirFd);
        return true;
    }

    DIR *dp = ::fdopendir(dirFd);
    if (!dp) {
        ::close(dirFd);
        return true;
    }

    bool active = false;
    while (struct dirent *ent = ::readdir(dp)) {
        const QString name = QFile::decodeName(ent->d_name);
        if (!name.endsWith(QLatin1String(".lock"))) {
            continue;
        }
        const QString fullPath = cleaned + QLatin1Char('/') + name;
        const QByteArray rawFile = QFile::encodeName(fullPath);
        const int fd = ::open(rawFile.constData(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            if (errno == ENOENT) {
                continue;
            }
            active = true;
            break;
        }
        struct stat st {};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid()) {
            ::close(fd);
            active = true;
            break;
        }
        if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            ::close(fd);
            active = true;
            break;
        }
        (void)::flock(fd, LOCK_UN);
        ::close(fd);
    }
    ::closedir(dp);
    return active;
}

LlmGuardResult PrivacyRedactor::guardForLlm(
    const QString &text,
    PrivacyTier tier,
    bool redactContacts,
    bool activePrivacyShield
) const {
    if (tier == PrivacyTier::LocalOnly) {
        LlmGuardResult blocked;
        blocked.blocked = true;
        blocked.text = QStringLiteral("[REDACTED: local_only content is blocked from leaving this machine]");
        blocked.counts.insert(QStringLiteral("LOCAL_ONLY_BLOCKED"), 1);
        return blocked;
    }
    if (activePrivacyShield) {
        LlmGuardResult blocked;
        blocked.blocked = true;
        blocked.text = QStringLiteral("[REDACTED: privacy shield is active; content is blocked from leaving this machine]");
        blocked.counts.insert(QStringLiteral("PRIVACY_SHIELD_BLOCKED"), 1);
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
    bool redactContacts,
    bool activePrivacyShield
) const {
    return guardForLlm(text, parsePrivacyTier(privacyTier), redactContacts, activePrivacyShield);
}

LlmGuardResult PrivacyRedactor::guardForLlm(
    const QString &text,
    PrivacyTier tier,
    const QString &lockDir,
    bool redactContacts
) const {
    const bool shieldActive = hasActivePrivacyShieldLock(lockDir);
    return guardForLlm(text, tier, redactContacts, shieldActive);
}

} // namespace OmarchyKit::Core
