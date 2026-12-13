// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"

#include <QJsonArray>
#include <QMetaType>
#include <QSet>
#include <QStringList>
#include <QVariant>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace OmarchyKit::Crypto {

namespace {

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

void appendUtf8CodePoint(QString &out, uint32_t cp) {
    if (cp <= 0xFFFFU) {
        out.append(QChar(static_cast<char16_t>(cp)));
    } else {
        const uint32_t v = cp - 0x10000U;
        out.append(QChar(static_cast<char16_t>(0xD800U + (v >> 10))));
        out.append(QChar(static_cast<char16_t>(0xDC00U + (v & 0x3FFU))));
    }
}

struct JcsNode {
    enum class Kind { Null, Bool, Int64, Double, String, Array, Object };
    Kind kind = Kind::Null;
    bool boolVal = false;
    qint64 intVal = 0;
    double doubleVal = 0.0;
    QString strVal;
    std::vector<JcsNode> arrVal;
    std::vector<std::pair<QString, JcsNode>> objVal;
};

QJsonValue nodeToJsonValue(const JcsNode &node) {
    switch (node.kind) {
    case JcsNode::Kind::Null:
        return QJsonValue(QJsonValue::Null);
    case JcsNode::Kind::Bool:
        return QJsonValue(node.boolVal);
    case JcsNode::Kind::Int64:
        return QJsonValue(node.intVal);
    case JcsNode::Kind::Double:
        return QJsonValue(node.doubleVal);
    case JcsNode::Kind::String:
        return QJsonValue(node.strVal);
    case JcsNode::Kind::Array: {
        QJsonArray arr;
        for (const JcsNode &elem : node.arrVal) {
            arr.append(nodeToJsonValue(elem));
        }
        return QJsonValue(arr);
    }
    case JcsNode::Kind::Object: {
        QJsonObject obj;
        for (const auto &[k, v] : node.objVal) {
            obj.insert(k, nodeToJsonValue(v));
        }
        return QJsonValue(obj);
    }
    }
    return QJsonValue(QJsonValue::Undefined);
}

class StrictJsonParser {
public:
    explicit StrictJsonParser(const QByteArray &raw) : data_(raw) {}

    JcsNode parseRootNode() {
        if (data_.size() > JcsCanonicalizer::kMaxJsonBytes) {
            throw std::invalid_argument("jcs_parse_failed: JSON exceeds 16 MiB cap");
        }
        skipWs();
        if (pos_ >= data_.size()) {
            throw std::invalid_argument("jcs_parse_failed: empty JSON input");
        }
        const char first = data_.at(pos_);
        if (first != '{' && first != '[') {
            throw std::invalid_argument("jcs_parse_failed: JSON root must be object or array");
        }
        JcsNode root = parseValue(0);
        skipWs();
        if (pos_ != data_.size()) {
            throw std::invalid_argument("jcs_parse_failed: trailing data after JSON root");
        }
        return root;
    }

    QJsonDocument parse() {
        const JcsNode root = parseRootNode();
        const QJsonValue jv = nodeToJsonValue(root);
        if (jv.isObject()) {
            return QJsonDocument(jv.toObject());
        }
        return QJsonDocument(jv.toArray());
    }

private:
    void skipWs() {
        while (pos_ < data_.size()) {
            const char c = data_.at(pos_);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    JcsNode parseValue(int depth) {
        if (depth > JcsCanonicalizer::kMaxDepth) {
            throw std::invalid_argument("jcs_parse_failed: maximum JSON nesting depth exceeded");
        }
        skipWs();
        if (pos_ >= data_.size()) {
            throw std::invalid_argument("jcs_parse_failed: unexpected end of input");
        }
        const char ch = data_.at(pos_);
        JcsNode node;
        switch (ch) {
        case '{':
            node.kind = JcsNode::Kind::Object;
            node.objVal = parseObject(depth + 1);
            return node;
        case '[':
            node.kind = JcsNode::Kind::Array;
            node.arrVal = parseArray(depth + 1);
            return node;
        case '"':
            node.kind = JcsNode::Kind::String;
            node.strVal = parseString();
            return node;
        case 't':
            expectLiteral("true", 4);
            node.kind = JcsNode::Kind::Bool;
            node.boolVal = true;
            return node;
        case 'f':
            expectLiteral("false", 5);
            node.kind = JcsNode::Kind::Bool;
            node.boolVal = false;
            return node;
        case 'n':
            expectLiteral("null", 4);
            node.kind = JcsNode::Kind::Null;
            return node;
        default:
            if (ch == '-' || (ch >= '0' && ch <= '9')) {
                return parseNumber();
            }
            throw std::invalid_argument("jcs_parse_failed: unexpected token in JSON value");
        }
    }

    void expectLiteral(const char *lit, qsizetype len) {
        if (pos_ + len > data_.size() || std::memcmp(data_.constData() + pos_, lit, static_cast<size_t>(len)) != 0) {
            throw std::invalid_argument("jcs_parse_failed: invalid JSON literal");
        }
        pos_ += len;
    }

    uint16_t parseHex4() {
        if (pos_ + 4 > data_.size()) {
            throw std::invalid_argument("jcs_parse_failed: truncated \\uXXXX escape");
        }
        uint16_t val = 0;
        for (int i = 0; i < 4; ++i) {
            const unsigned char c = static_cast<unsigned char>(data_.at(pos_ + i));
            uint16_t d = 0;
            if (c >= '0' && c <= '9') d = static_cast<uint16_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<uint16_t>(10 + (c - 'a'));
            else if (c >= 'A' && c <= 'F') d = static_cast<uint16_t>(10 + (c - 'A'));
            else throw std::invalid_argument("jcs_parse_failed: invalid hex digit in \\uXXXX escape");
            val = static_cast<uint16_t>((val << 4) | d);
        }
        pos_ += 4;
        return val;
    }

    QString parseString() {
        if (pos_ >= data_.size() || data_.at(pos_) != '"') {
            throw std::invalid_argument("jcs_parse_failed: expected opening quote");
        }
        ++pos_;
        QString out;
        while (pos_ < data_.size()) {
            const unsigned char c = static_cast<unsigned char>(data_.at(pos_));
            if (c == '"') {
                ++pos_;
                return out;
            }
            if (c < 0x20) {
                throw std::invalid_argument("jcs_parse_failed: unescaped control character in JSON string");
            }
            if (c == '\\') {
                ++pos_;
                if (pos_ >= data_.size()) {
                    throw std::invalid_argument("jcs_parse_failed: unterminated escape sequence");
                }
                const char esc = data_.at(pos_++);
                switch (esc) {
                case '"': out.append(QLatin1Char('"')); break;
                case '\\': out.append(QLatin1Char('\\')); break;
                case '/': out.append(QLatin1Char('/')); break;
                case 'b': out.append(QLatin1Char('\b')); break;
                case 'f': out.append(QLatin1Char('\f')); break;
                case 'n': out.append(QLatin1Char('\n')); break;
                case 'r': out.append(QLatin1Char('\r')); break;
                case 't': out.append(QLatin1Char('\t')); break;
                case 'u': {
                    const uint16_t u1 = parseHex4();
                    if (u1 >= 0xD800 && u1 <= 0xDBFF) {
                        if (pos_ + 2 > data_.size() || data_.at(pos_) != '\\' || data_.at(pos_ + 1) != 'u') {
                            throw std::invalid_argument("jcs_parse_failed: unpaired high UTF-16 surrogate");
                        }
                        pos_ += 2;
                        const uint16_t u2 = parseHex4();
                        if (u2 < 0xDC00 || u2 > 0xDFFF) {
                            throw std::invalid_argument("jcs_parse_failed: unpaired high UTF-16 surrogate");
                        }
                        out.append(QChar(u1));
                        out.append(QChar(u2));
                    } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
                        throw std::invalid_argument("jcs_parse_failed: unpaired low UTF-16 surrogate");
                    } else {
                        out.append(QChar(u1));
                    }
                    break;
                }
                default:
                    throw std::invalid_argument("jcs_parse_failed: invalid escape character");
                }
                continue;
            }
            if (c < 0x80) {
                out.append(QChar(static_cast<char16_t>(c)));
                ++pos_;
                continue;
            }
            // Strict UTF-8 multi-byte decoding (rejects overlong encodings, surrogates, >U+10FFFF).
            uint32_t cp = 0;
            qsizetype seqLen = 0;
            uint32_t minCp = 0;
            if ((c & 0xE0) == 0xC0) {
                cp = c & 0x1FU;
                seqLen = 2;
                minCp = 0x80U;
            } else if ((c & 0xF0) == 0xE0) {
                cp = c & 0x0FU;
                seqLen = 3;
                minCp = 0x800U;
            } else if ((c & 0xF8) == 0xF0) {
                cp = c & 0x07U;
                seqLen = 4;
                minCp = 0x10000U;
            } else {
                throw std::invalid_argument("jcs_parse_failed: invalid UTF-8 leading byte");
            }
            if (pos_ + seqLen > data_.size()) {
                throw std::invalid_argument("jcs_parse_failed: truncated UTF-8 sequence");
            }
            for (qsizetype i = 1; i < seqLen; ++i) {
                const unsigned char cont = static_cast<unsigned char>(data_.at(pos_ + i));
                if ((cont & 0xC0) != 0x80) {
                    throw std::invalid_argument("jcs_parse_failed: invalid UTF-8 continuation byte");
                }
                cp = (cp << 6) | (cont & 0x3FU);
            }
            if (cp < minCp || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
                throw std::invalid_argument("jcs_parse_failed: invalid or surrogate UTF-8 code point");
            }
            appendUtf8CodePoint(out, cp);
            pos_ += seqLen;
        }
        throw std::invalid_argument("jcs_parse_failed: unterminated JSON string");
    }

    JcsNode parseNumber() {
        const qsizetype start = pos_;
        bool negative = false;
        if (data_.at(pos_) == '-') {
            negative = true;
            ++pos_;
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("jcs_parse_failed: stray minus sign");
            }
        }

        const qsizetype intStart = pos_;
        if (data_.at(pos_) == '0') {
            ++pos_;
            if (pos_ < data_.size() && data_.at(pos_) >= '0' && data_.at(pos_) <= '9') {
                throw std::invalid_argument("jcs_parse_failed: leading zero in JSON number");
            }
        } else if (data_.at(pos_) >= '1' && data_.at(pos_) <= '9') {
            while (pos_ < data_.size() && data_.at(pos_) >= '0' && data_.at(pos_) <= '9') {
                ++pos_;
            }
        } else {
            throw std::invalid_argument("jcs_parse_failed: invalid number syntax");
        }
        const qsizetype intEnd = pos_;

        bool isFloat = false;
        if (pos_ < data_.size() && data_.at(pos_) == '.') {
            isFloat = true;
            ++pos_;
            if (pos_ >= data_.size() || data_.at(pos_) < '0' || data_.at(pos_) > '9') {
                throw std::invalid_argument("jcs_parse_failed: missing digits after decimal point");
            }
            while (pos_ < data_.size() && data_.at(pos_) >= '0' && data_.at(pos_) <= '9') {
                ++pos_;
            }
        }
        if (pos_ < data_.size() && (data_.at(pos_) == 'e' || data_.at(pos_) == 'E')) {
            isFloat = true;
            ++pos_;
            if (pos_ < data_.size() && (data_.at(pos_) == '+' || data_.at(pos_) == '-')) {
                ++pos_;
            }
            if (pos_ >= data_.size() || data_.at(pos_) < '0' || data_.at(pos_) > '9') {
                throw std::invalid_argument("jcs_parse_failed: missing digits in exponent");
            }
            while (pos_ < data_.size() && data_.at(pos_) >= '0' && data_.at(pos_) <= '9') {
                ++pos_;
            }
        }

        JcsNode node;
        if (!isFloat) {
            uint64_t mag = 0;
            for (qsizetype i = intStart; i < intEnd; ++i) {
                const uint64_t digit = static_cast<uint64_t>(data_.at(i) - '0');
                if (mag > (static_cast<uint64_t>(JcsCanonicalizer::kMaxSafeInteger) - digit) / 10ULL) {
                    throw std::invalid_argument("jcs_parse_failed: unsafe integer exceeds 2^53 - 1");
                }
                mag = mag * 10ULL + digit;
            }
            if (mag == 0) {
                if (negative) {
                    node.kind = JcsNode::Kind::Double;
                    node.doubleVal = -0.0;
                } else {
                    node.kind = JcsNode::Kind::Int64;
                    node.intVal = 0;
                }
                return node;
            }
            node.kind = JcsNode::Kind::Int64;
            node.intVal = negative ? -static_cast<qint64>(mag) : static_cast<qint64>(mag);
            return node;
        }

        const std::string numStr(data_.constData() + start, static_cast<size_t>(pos_ - start));
        double d = 0.0;
        const auto [ptr, ec] = std::from_chars(numStr.data(), numStr.data() + numStr.size(), d);
        if (ec != std::errc() || ptr != numStr.data() + numStr.size() || !std::isfinite(d)) {
            throw std::invalid_argument("jcs_parse_failed: non-finite or unparseable JSON number");
        }
        node.kind = JcsNode::Kind::Double;
        node.doubleVal = d;
        return node;
    }

    std::vector<JcsNode> parseArray(int depth) {
        ++pos_; // skip '['
        std::vector<JcsNode> arr;
        skipWs();
        if (pos_ < data_.size() && data_.at(pos_) == ']') {
            ++pos_;
            return arr;
        }
        for (;;) {
            arr.push_back(parseValue(depth));
            skipWs();
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("jcs_parse_failed: unterminated JSON array");
            }
            const char sep = data_.at(pos_);
            if (sep == ']') {
                ++pos_;
                return arr;
            }
            if (sep != ',') {
                throw std::invalid_argument("jcs_parse_failed: expected ',' or ']' in array");
            }
            ++pos_;
        }
    }

    std::vector<std::pair<QString, JcsNode>> parseObject(int depth) {
        ++pos_; // skip '{'
        std::vector<std::pair<QString, JcsNode>> obj;
        QSet<QString> seenKeys;
        skipWs();
        if (pos_ < data_.size() && data_.at(pos_) == '}') {
            ++pos_;
            return obj;
        }
        for (;;) {
            skipWs();
            if (pos_ >= data_.size() || data_.at(pos_) != '"') {
                throw std::invalid_argument("jcs_parse_failed: expected object key string");
            }
            const QString key = parseString();
            if (seenKeys.contains(key)) {
                throw std::invalid_argument("jcs_parse_failed: duplicate object key rejected");
            }
            seenKeys.insert(key);

            skipWs();
            if (pos_ >= data_.size() || data_.at(pos_) != ':') {
                throw std::invalid_argument("jcs_parse_failed: expected ':' after object key");
            }
            ++pos_;
            obj.emplace_back(key, parseValue(depth));

            skipWs();
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("jcs_parse_failed: unterminated JSON object");
            }
            const char sep = data_.at(pos_);
            if (sep == '}') {
                ++pos_;
                return obj;
            }
            if (sep != ',') {
                throw std::invalid_argument("jcs_parse_failed: expected ',' or '}' in object");
            }
            ++pos_;
        }
    }

    const QByteArray &data_;
    qsizetype pos_ = 0;
};

// Exact ECMAScript Number::toString (RFC 8785 §3.2.2.3) using std::to_chars shortest round-trip.
QByteArray formatEcmaNumber(double d) {
    if (!std::isfinite(d)) {
        throw std::invalid_argument("jcs_canonicalization_failed: non-finite number");
    }
    if (d == 0.0) {
        return QByteArrayLiteral("0");
    }

    QByteArray out;
    if (d < 0.0) {
        out.append('-');
        d = -d;
    }

    char buf[64] = {};
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), d, std::chars_format::scientific);
    if (ec != std::errc()) {
        throw std::invalid_argument("jcs_canonicalization_failed: double formatting failed");
    }
    const std::string sci(buf, static_cast<size_t>(ptr - buf));
    const size_t ePos = sci.find('e');
    if (ePos == std::string::npos) {
        out.append(sci.data(), static_cast<qsizetype>(sci.size()));
        return out;
    }

    const std::string mantissa = sci.substr(0, ePos);
    const int expVal = std::stoi(sci.substr(ePos + 1));

    std::string digits;
    digits.reserve(mantissa.size());
    for (char ch : mantissa) {
        if (ch != '.') {
            digits.push_back(ch);
        }
    }
    while (digits.size() > 1 && digits.back() == '0') {
        digits.pop_back();
    }

    const int k = static_cast<int>(digits.size());
    const int n = expVal + 1;

    if (k <= n && n <= 21) {
        out.append(digits.data(), static_cast<qsizetype>(digits.size()));
        for (int i = 0; i < (n - k); ++i) {
            out.append('0');
        }
    } else if (0 < n && n <= 21) {
        out.append(digits.data(), n);
        out.append('.');
        out.append(digits.data() + n, k - n);
    } else if (-6 < n && n <= 0) {
        out.append("0.");
        for (int i = 0; i < -n; ++i) {
            out.append('0');
        }
        out.append(digits.data(), static_cast<qsizetype>(digits.size()));
    } else {
        out.append(digits[0]);
        if (k > 1) {
            out.append('.');
            out.append(digits.data() + 1, k - 1);
        }
        out.append('e');
        const int e = n - 1;
        out.append(e >= 0 ? '+' : '-');
        const std::string absExp = std::to_string(e >= 0 ? e : -e);
        out.append(absExp.data(), static_cast<qsizetype>(absExp.size()));
    }
    return out;
}

void validateNoLoneSurrogates(const QString &str) {
    for (qsizetype i = 0; i < str.size(); ++i) {
        const ushort u = str.at(i).unicode();
        if (u >= 0xD800 && u <= 0xDBFF) {
            if (i + 1 >= str.size()) {
                throw std::invalid_argument("jcs_canonicalization_failed: unpaired high UTF-16 surrogate");
            }
            const ushort lo = str.at(i + 1).unicode();
            if (lo < 0xDC00 || lo > 0xDFFF) {
                throw std::invalid_argument("jcs_canonicalization_failed: unpaired high UTF-16 surrogate");
            }
            ++i;
        } else if (u >= 0xDC00 && u <= 0xDFFF) {
            throw std::invalid_argument("jcs_canonicalization_failed: unpaired low UTF-16 surrogate");
        }
    }
}

QByteArray formatJcsString(const QString &str) {
    validateNoLoneSurrogates(str);
    QByteArray out;
    out.reserve(str.size() + 8);
    out.append('"');
    const QByteArray utf8 = str.toUtf8();
    static constexpr char kHex[] = "0123456789abcdef";
    for (qsizetype i = 0; i < utf8.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(utf8.at(i));
        switch (c) {
        case '"': out.append("\\\""); break;
        case '\\': out.append("\\\\"); break;
        case '\b': out.append("\\b"); break;
        case '\f': out.append("\\f"); break;
        case '\n': out.append("\\n"); break;
        case '\r': out.append("\\r"); break;
        case '\t': out.append("\\t"); break;
        default:
            if (c < 0x20) {
                out.append("\\u00");
                out.append(kHex[(c >> 4) & 0x0F]);
                out.append(kHex[c & 0x0F]);
            } else {
                out.append(static_cast<char>(c));
            }
            break;
        }
    }
    out.append('"');
    return out;
}

void writeJcsNode(QByteArray &out, const JcsNode &node, int depth) {
    if (depth > JcsCanonicalizer::kMaxDepth) {
        throw std::invalid_argument("jcs_canonicalization_failed: maximum JSON nesting depth exceeded");
    }
    switch (node.kind) {
    case JcsNode::Kind::Null:
        out.append("null");
        return;
    case JcsNode::Kind::Bool:
        out.append(node.boolVal ? "true" : "false");
        return;
    case JcsNode::Kind::Int64:
        if (node.intVal < -JcsCanonicalizer::kMaxSafeInteger || node.intVal > JcsCanonicalizer::kMaxSafeInteger) {
            throw std::invalid_argument("jcs_canonicalization_failed: unsafe integer exceeds 2^53 - 1");
        }
        out.append(QByteArray::number(node.intVal));
        return;
    case JcsNode::Kind::Double:
        out.append(formatEcmaNumber(node.doubleVal));
        return;
    case JcsNode::Kind::String:
        out.append(formatJcsString(node.strVal));
        return;
    case JcsNode::Kind::Array:
        out.append('[');
        for (size_t i = 0; i < node.arrVal.size(); ++i) {
            if (i > 0) {
                out.append(',');
            }
            writeJcsNode(out, node.arrVal[i], depth + 1);
        }
        out.append(']');
        return;
    case JcsNode::Kind::Object: {
        std::vector<size_t> order(node.objVal.size());
        for (size_t i = 0; i < order.size(); ++i) {
            order[i] = i;
        }
        // QString::operator< compares UTF-16 code units — exact match to RFC 8785 §3.2.3.
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            return node.objVal[a].first < node.objVal[b].first;
        });
        out.append('{');
        for (size_t i = 0; i < order.size(); ++i) {
            if (i > 0) {
                out.append(',');
            }
            const auto &kv = node.objVal[order[i]];
            out.append(formatJcsString(kv.first));
            out.append(':');
            writeJcsNode(out, kv.second, depth + 1);
        }
        out.append('}');
        return;
    }
    }
}

void writeJcsValue(QByteArray &out, const QJsonValue &val, int depth) {
    if (depth > JcsCanonicalizer::kMaxDepth) {
        throw std::invalid_argument("jcs_canonicalization_failed: maximum JSON nesting depth exceeded");
    }
    switch (val.type()) {
    case QJsonValue::Null:
        out.append("null");
        return;
    case QJsonValue::Bool:
        out.append(val.toBool() ? "true" : "false");
        return;
    case QJsonValue::Double: {
        // Distinguish true integer values (QMetaType::LongLong) from IEEE 754 floating-point
        // numbers (QMetaType::Double), so valid RFC 8785 floats in [2^53, 2^63) like 1e16/1e17/1e18
        // serialize properly while unsafe qint64 integers > 2^53 - 1 fail closed.
        const QVariant var = val.toVariant();
        if (var.metaType().id() == QMetaType::LongLong) {
            const qint64 iVal = var.toLongLong();
            if (iVal < -JcsCanonicalizer::kMaxSafeInteger || iVal > JcsCanonicalizer::kMaxSafeInteger) {
                throw std::invalid_argument("jcs_canonicalization_failed: unsafe integer exceeds 2^53 - 1");
            }
            out.append(QByteArray::number(iVal));
            return;
        }
        out.append(formatEcmaNumber(val.toDouble()));
        return;
    }
    case QJsonValue::String:
        out.append(formatJcsString(val.toString()));
        return;
    case QJsonValue::Array: {
        out.append('[');
        const QJsonArray arr = val.toArray();
        for (qsizetype i = 0; i < arr.size(); ++i) {
            if (i > 0) {
                out.append(',');
            }
            writeJcsValue(out, arr.at(i), depth + 1);
        }
        out.append(']');
        return;
    }
    case QJsonValue::Object: {
        out.append('{');
        const QJsonObject obj = val.toObject();
        QStringList keys = obj.keys();
        // QString::operator< compares UTF-16 code units — exact match to RFC 8785 §3.2.3.
        std::sort(keys.begin(), keys.end());
        bool first = true;
        for (const QString &k : keys) {
            const QJsonValue v = obj.value(k);
            if (v.isUndefined()) {
                continue;
            }
            if (!first) {
                out.append(',');
            }
            first = false;
            out.append(formatJcsString(k));
            out.append(':');
            writeJcsValue(out, v, depth + 1);
        }
        out.append('}');
        return;
    }
    case QJsonValue::Undefined:
        throw std::invalid_argument("jcs_canonicalization_failed: undefined JSON value");
    }
}

} // namespace

std::optional<QJsonDocument> JcsCanonicalizer::parseStrictJson(const QByteArray &rawJson, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    try {
        StrictJsonParser parser(rawJson);
        return parser.parse();
    } catch (const std::exception &ex) {
        setErr(errorOut, QString::fromUtf8(ex.what()));
        return std::nullopt;
    }
}

std::optional<QByteArray> JcsCanonicalizer::canonicalize(const QJsonValue &value, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    try {
        return canonicalizeOrThrow(value);
    } catch (const std::exception &ex) {
        setErr(errorOut, QString::fromUtf8(ex.what()));
        return std::nullopt;
    }
}

std::optional<QByteArray> JcsCanonicalizer::canonicalizeJson(const QByteArray &rawJson, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    try {
        return canonicalizeJsonOrThrow(rawJson);
    } catch (const std::exception &ex) {
        setErr(errorOut, QString::fromUtf8(ex.what()));
        return std::nullopt;
    }
}

QByteArray JcsCanonicalizer::canonicalizeOrThrow(const QJsonValue &value) {
    QByteArray out;
    out.reserve(256);
    writeJcsValue(out, value, 0);
    return out;
}

QByteArray JcsCanonicalizer::canonicalizeJsonOrThrow(const QByteArray &rawJson) {
    StrictJsonParser parser(rawJson);
    const JcsNode root = parser.parseRootNode();
    QByteArray out;
    out.reserve(rawJson.size());
    writeJcsNode(out, root, 0);
    return out;
}

} // namespace OmarchyKit::Crypto
