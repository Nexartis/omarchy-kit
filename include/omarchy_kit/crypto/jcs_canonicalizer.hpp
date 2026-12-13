// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Crypto {

// Strict RFC 8785 JSON Canonicalization Scheme (JCS) parser & serializer:
// - Rejects duplicate object keys (including escaped vs unescaped variants like "a" and "\u0061")
// - Rejects integers outside IEEE 754 safe integer range [-9007199254740991, +9007199254740991] (> 2^53)
// - Rejects unpaired UTF-16 surrogates (\uD800..\uDFFF) and invalid UTF-8
// - Rejects non-finite numbers and enforces ECMAScript Number::toString formatting (-0 -> "0")
// - Sorts object keys by UTF-16 code units (QString::operator<)
class JcsCanonicalizer {
public:
    static constexpr qint64 kMaxSafeInteger = 9007199254740991LL; // 2^53 - 1
    static constexpr int kMaxDepth = 128;
    static constexpr qsizetype kMaxJsonBytes = 16 * 1024 * 1024;

    static std::optional<QJsonDocument> parseStrictJson(
        const QByteArray &rawJson,
        QString *errorOut = nullptr
    );

    static std::optional<QByteArray> canonicalize(
        const QJsonValue &value,
        QString *errorOut = nullptr
    );

    static std::optional<QByteArray> canonicalizeJson(
        const QByteArray &rawJson,
        QString *errorOut = nullptr
    );

    // Convenience wrappers throwing std::invalid_argument on failure.
    static QByteArray canonicalizeOrThrow(const QJsonValue &value);
    static QByteArray canonicalizeJsonOrThrow(const QByteArray &rawJson);
};

} // namespace OmarchyKit::Crypto
