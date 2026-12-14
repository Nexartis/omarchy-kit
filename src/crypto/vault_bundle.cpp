// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/vault_bundle.hpp"

#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>
#include <QUrlQuery>

#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::Crypto {

namespace {

constexpr qint64 kTarBlockBytes = 512;
constexpr qint64 kMaxManifestJsonBytes = 4 * 1024 * 1024;
constexpr qint64 kStreamBufferBytes = 256 * 1024;

void setErr(QString *errorOut, const QString &msg) {
    if (errorOut) {
        *errorOut = msg;
    }
}

QByteArray encodeLe64(quint64 value) {
    QByteArray out(8, '\0');
    for (int i = 0; i < 8; ++i) {
        out[i] = static_cast<char>((value >> (i * 8)) & 0xFFu);
    }
    return out;
}

bool readStrictInteger(const QJsonObject &obj, const QString &key, qint64 &out, bool required) {
    if (!obj.contains(key)) {
        out = 0;
        return !required;
    }
    const QJsonValue v = obj.value(key);
    if (!v.isDouble()) {
        return false;
    }
    const qint64 i0 = v.toInteger(0);
    const qint64 i1 = v.toInteger(1);
    if (i0 != i1 || i0 < 0 || i0 > JcsCanonicalizer::kMaxSafeInteger) {
        return false;
    }
    out = i0;
    return true;
}

bool computeFileSha256AndSize(const QString &path, QString &sha256Out, qint64 &sizeOut, QString *errorOut) {
    const QByteArray rawPath = QFile::encodeName(path);
    const int fd = ::open(rawPath.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        setErr(errorOut, QStringLiteral("cannot open input file (or symlink rejected): %1").arg(path));
        return false;
    }
    struct FdGuard {
        int fd = -1;
        ~FdGuard() {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    } guard{fd};

    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        setErr(errorOut, QStringLiteral("input path is not a regular file: %1").arg(path));
        return false;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        setErr(errorOut, QStringLiteral("EVP_MD_CTX_new failed"));
        return false;
    }
    struct CtxGuard {
        EVP_MD_CTX *ctx = nullptr;
        ~CtxGuard() {
            if (ctx) {
                EVP_MD_CTX_free(ctx);
            }
        }
    } ctxGuard{ctx};

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        setErr(errorOut, QStringLiteral("EVP_DigestInit_ex failed"));
        return false;
    }

    QByteArray buf(static_cast<qsizetype>(kStreamBufferBytes), Qt::Uninitialized);
    qint64 total = 0;
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), static_cast<size_t>(buf.size()));
        if (n > 0) {
            if (EVP_DigestUpdate(ctx, buf.constData(), static_cast<size_t>(n)) != 1) {
                setErr(errorOut, QStringLiteral("EVP_DigestUpdate failed"));
                return false;
            }
            total += n;
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        setErr(errorOut, QStringLiteral("read failed on %1").arg(path));
        return false;
    }

    unsigned char digest[32];
    unsigned int digestLen = 0;
    if (EVP_DigestFinal_ex(ctx, digest, &digestLen) != 1 || digestLen != 32) {
        setErr(errorOut, QStringLiteral("EVP_DigestFinal_ex failed"));
        return false;
    }
    sha256Out = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(digest), 32).toHex());
    sizeOut = total;
    return true;
}

bool writeAll(QFile &f, const char *data, qint64 len) {
    qint64 written = 0;
    while (written < len) {
        const qint64 n = f.write(data + written, len - written);
        if (n <= 0) {
            return false;
        }
        written += n;
    }
    return true;
}

void writeOctalField(char *dst, int width, quint64 value) {
    // Standard ustar NUL-terminated octal field (width-1 octal digits + NUL).
    std::memset(dst, '0', static_cast<size_t>(width - 1));
    dst[width - 1] = '\0';
    int pos = width - 2;
    while (pos >= 0 && value > 0) {
        dst[pos] = static_cast<char>('0' + (value & 7u));
        value >>= 3;
        --pos;
    }
}

bool splitUstarName(const QByteArray &relPathUtf8, QByteArray &nameOut, QByteArray &prefixOut) {
    if (relPathUtf8.isEmpty()) {
        return false;
    }
    if (relPathUtf8.size() <= 100) {
        nameOut = relPathUtf8;
        prefixOut.clear();
        return true;
    }
    // Find a '/' boundary where prefix <= 155 and name <= 100.
    for (int i = std::min<int>(155, static_cast<int>(relPathUtf8.size()) - 1); i >= 1; --i) {
        if (relPathUtf8.at(i) == '/') {
            const int nameLen = static_cast<int>(relPathUtf8.size()) - i - 1;
            if (nameLen > 0 && nameLen <= 100) {
                prefixOut = relPathUtf8.left(i);
                nameOut = relPathUtf8.mid(i + 1);
                return true;
            }
        }
    }
    return false;
}

bool writeUstarHeader(QFile &out, const QString &relPath, qint64 sizeBytes) {
    if (sizeBytes < 0 || sizeBytes > 077777777777LL) { // ~8 GiB single-entry ustar octal cap
        return false;
    }
    const QByteArray utf8 = relPath.toUtf8();
    QByteArray namePart;
    QByteArray prefixPart;
    if (!splitUstarName(utf8, namePart, prefixPart)) {
        return false;
    }

    char hdr[kTarBlockBytes];
    std::memset(hdr, 0, sizeof(hdr));
    std::memcpy(hdr + 0, namePart.constData(), static_cast<size_t>(namePart.size()));
    writeOctalField(hdr + 100, 8, 0600u);                        // mode
    writeOctalField(hdr + 108, 8, 0u);                           // uid (canonical 0)
    writeOctalField(hdr + 116, 8, 0u);                           // gid (canonical 0)
    writeOctalField(hdr + 124, 12, static_cast<quint64>(sizeBytes));
    writeOctalField(hdr + 136, 12, 0u);                          // mtime (canonical 0)
    std::memset(hdr + 148, ' ', 8);                              // checksum placeholder
    hdr[156] = '0';                                              // regular file
    std::memcpy(hdr + 257, "ustar", 6);                          // magic with NUL
    hdr[263] = '0';
    hdr[264] = '0';                                              // version "00"
    if (!prefixPart.isEmpty()) {
        std::memcpy(hdr + 345, prefixPart.constData(), static_cast<size_t>(prefixPart.size()));
    }

    quint64 chksum = 0;
    for (int i = 0; i < kTarBlockBytes; ++i) {
        chksum += static_cast<unsigned char>(hdr[i]);
    }
    writeOctalField(hdr + 148, 7, chksum);
    hdr[155] = ' ';

    return writeAll(out, hdr, kTarBlockBytes);
}

bool writeTarPadding(QFile &out, qint64 sizeBytes) {
    const qint64 rem = sizeBytes % kTarBlockBytes;
    if (rem == 0) {
        return true;
    }
    char pad[kTarBlockBytes];
    std::memset(pad, 0, sizeof(pad));
    return writeAll(out, pad, kTarBlockBytes - rem);
}

bool parseOctalField(const char *src, int width, quint64 &out) {
    out = 0;
    int i = 0;
    while (i < width && (src[i] == ' ' || src[i] == '\0')) {
        ++i;
    }
    if (i == width) {
        return true;
    }
    bool sawDigit = false;
    for (; i < width; ++i) {
        const char c = src[i];
        if (c == '\0' || c == ' ') {
            break;
        }
        if (c < '0' || c > '7') {
            return false;
        }
        if (out > (UINT64_MAX >> 3)) {
            return false;
        }
        out = (out << 3) | static_cast<quint64>(c - '0');
        sawDigit = true;
    }
    return sawDigit;
}

bool isAllZeroBlock(const char *block) {
    for (int i = 0; i < kTarBlockBytes; ++i) {
        if (block[i] != '\0') {
            return false;
        }
    }
    return true;
}

bool verifyUstarChecksum(const char *hdr) {
    quint64 stored = 0;
    if (!parseOctalField(hdr + 148, 8, stored)) {
        return false;
    }
    quint64 sum = 0;
    for (int i = 0; i < kTarBlockBytes; ++i) {
        if (i >= 148 && i < 156) {
            sum += static_cast<unsigned char>(' ');
        } else {
            sum += static_cast<unsigned char>(hdr[i]);
        }
    }
    return sum == stored;
}

QString readCString(const char *src, int maxLen) {
    int n = 0;
    while (n < maxLen && src[n] != '\0') {
        ++n;
    }
    return QString::fromUtf8(src, n);
}

bool ensureSafeSubdirs(int rootFd, const QStringList &dirParts, int &leafDirFdOut, QString *errorOut) {
    int curFd = ::dup(rootFd);
    if (curFd < 0) {
        setErr(errorOut, QStringLiteral("dup rootFd failed"));
        return false;
    }
    for (const QString &part : dirParts) {
        const QByteArray rawPart = QFile::encodeName(part);
        if (::mkdirat(curFd, rawPart.constData(), 0700) != 0 && errno != EEXIST) {
            ::close(curFd);
            setErr(errorOut, QStringLiteral("mkdirat failed for %1").arg(part));
            return false;
        }
        const int nextFd = ::openat(curFd, rawPart.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ::close(curFd);
        if (nextFd < 0) {
            setErr(errorOut, QStringLiteral("openat directory failed (symlink or non-dir rejected): %1").arg(part));
            return false;
        }
        struct stat st {};
        if (::fstat(nextFd, &st) != 0 || !S_ISDIR(st.st_mode)) {
            ::close(nextFd);
            setErr(errorOut, QStringLiteral("fstat directory check failed for %1").arg(part));
            return false;
        }
        curFd = nextFd;
    }
    leafDirFdOut = curFd;
    return true;
}

QByteArray buildDekWrapAadBytes(const QString &bundleId, const QString &manifestSha256) {
    const QJsonObject aadObj{
        {QStringLiteral("bundle_id"), bundleId},
        {QStringLiteral("manifest_sha256"), manifestSha256},
        {QStringLiteral("schema"), QString::fromLatin1(kVaultDekWrapSchemaV1)},
    };
    QString err;
    const auto jcs = JcsCanonicalizer::canonicalize(aadObj, &err);
    return jcs.value_or(QByteArray{});
}

} // namespace

QJsonObject VaultManifestEntry::toJson() const {
    return QJsonObject{
        {QStringLiteral("content_encoding"), contentEncoding},
        {QStringLiteral("rel_path"), relPath},
        {QStringLiteral("sha256"), sha256Hex},
        {QStringLiteral("size_bytes"), sizeBytes},
    };
}

std::optional<VaultManifestEntry> VaultManifestEntry::fromJson(const QJsonObject &obj, QString *errorOut) {
    const QString relPath = obj.value(QStringLiteral("rel_path")).toString();
    const QString sha = obj.value(QStringLiteral("sha256")).toString().trimmed();
    const QString enc = obj.value(QStringLiteral("content_encoding")).toString(QStringLiteral("store")).trimmed();
    qint64 sizeBytes = 0;
    if (!VaultBundleCrypto::isSafeRelativeEntryPath(relPath)
        || !isLowerHex64(sha)
        || !readStrictInteger(obj, QStringLiteral("size_bytes"), sizeBytes, true)
        || enc != QLatin1String("store")) {
        setErr(errorOut, QStringLiteral("invalid vault manifest entry"));
        return std::nullopt;
    }
    VaultManifestEntry e;
    e.relPath = relPath;
    e.sizeBytes = sizeBytes;
    e.sha256Hex = sha;
    e.contentEncoding = enc;
    return e;
}

QJsonObject VaultManifestV1::toJson() const {
    QJsonArray arr;
    for (const VaultManifestEntry &e : entries) {
        arr.append(e.toJson());
    }
    return QJsonObject{
        {QStringLiteral("entries"), arr},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("total_plaintext_bytes"), totalPlaintextBytes},
        {QStringLiteral("v"), v},
    };
}

QByteArray VaultManifestV1::canonicalJsonBytes(QString *errorOut) const {
    const auto jcs = JcsCanonicalizer::canonicalize(toJson(), errorOut);
    return jcs.value_or(QByteArray{});
}

std::optional<VaultManifestV1> VaultManifestV1::fromJson(const QJsonObject &obj, QString *errorOut) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kVaultBundleSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid vault manifest schema"));
        return std::nullopt;
    }
    qint64 version = 0;
    qint64 totalBytes = 0;
    if (!readStrictInteger(obj, QStringLiteral("v"), version, true)
        || version != 1
        || !readStrictInteger(obj, QStringLiteral("total_plaintext_bytes"), totalBytes, true)) {
        setErr(errorOut, QStringLiteral("invalid vault manifest version or size"));
        return std::nullopt;
    }
    const QJsonValue entriesVal = obj.value(QStringLiteral("entries"));
    if (!entriesVal.isArray()) {
        setErr(errorOut, QStringLiteral("vault manifest missing entries array"));
        return std::nullopt;
    }
    VaultManifestV1 m;
    qint64 summed = 0;
    QSet<QString> seenPaths;
    for (const QJsonValue &ev : entriesVal.toArray()) {
        if (!ev.isObject()) {
            setErr(errorOut, QStringLiteral("vault manifest entry must be object"));
            return std::nullopt;
        }
        auto entry = VaultManifestEntry::fromJson(ev.toObject(), errorOut);
        if (!entry.has_value()) {
            return std::nullopt;
        }
        if (seenPaths.contains(entry->relPath) || entry->relPath == QLatin1String(kVaultManifestEntryName)) {
            setErr(errorOut, QStringLiteral("duplicate or reserved manifest entry path"));
            return std::nullopt;
        }
        seenPaths.insert(entry->relPath);
        summed += entry->sizeBytes;
        m.entries.append(*entry);
    }
    if (summed != totalBytes) {
        setErr(errorOut, QStringLiteral("vault manifest total_plaintext_bytes mismatch"));
        return std::nullopt;
    }
    m.totalPlaintextBytes = totalBytes;
    return m;
}

QJsonObject VaultPointerV1::toJson() const {
    QJsonObject obj{
        {QStringLiteral("bundle_id"), bundleId},
        {QStringLiteral("chunk_size_bytes"), chunkSizeBytes},
        {QStringLiteral("cipher_suite"), cipherSuite},
        {QStringLiteral("ciphertext_merkle_sha256"), ciphertextMerkleSha256},
        {QStringLiteral("cubi_domain"), cubiDomain},
        {QStringLiteral("expires_at"), expiresAt},
        {QStringLiteral("grant_url"), grantUrl},
        {QStringLiteral("item_count"), itemCount},
        {QStringLiteral("manifest_sha256"), manifestSha256},
        {QStringLiteral("ocme_private_ref"), ocmePrivateRef.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(ocmePrivateRef)},
        {QStringLiteral("schema"), schema},
        {QStringLiteral("summary_label"), summaryLabel},
        {QStringLiteral("total_chunks"), totalChunks},
        {QStringLiteral("total_ciphertext_bytes"), totalCiphertextBytes},
        {QStringLiteral("wrapped_dek_b64"), wrappedDekB64},
    };
    if (!vaultScope.isEmpty()) {
        obj.insert(QStringLiteral("vault_scope"), vaultScope);
    }
    return obj;
}

std::optional<VaultPointerV1> VaultPointerV1::fromJson(
    const QJsonObject &obj,
    QString *errorOut,
    bool allowLoopbackHttp
) {
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kVaultPointerSchemaV1)) {
        setErr(errorOut, QStringLiteral("invalid vault pointer schema"));
        return std::nullopt;
    }
    const QString bundleId = obj.value(QStringLiteral("bundle_id")).toString().trimmed();
    const QString cubiDomain = obj.value(QStringLiteral("cubi_domain")).toString().trimmed();
    const QString grantUrl = obj.value(QStringLiteral("grant_url")).toString().trimmed();
    const QString suite = obj.value(QStringLiteral("cipher_suite")).toString().trimmed();
    const QString manifestSha = obj.value(QStringLiteral("manifest_sha256")).toString().trimmed();
    const QString merkleSha = obj.value(QStringLiteral("ciphertext_merkle_sha256")).toString().trimmed();
    const QString wrappedDek = obj.value(QStringLiteral("wrapped_dek_b64")).toString().trimmed();
    const QString summary = obj.value(QStringLiteral("summary_label")).toString();
    const QString expiresAt = obj.value(QStringLiteral("expires_at")).toString().trimmed();

    if (!VaultBundleCrypto::isValidBundleId(bundleId)) {
        setErr(errorOut, QStringLiteral("invalid bundle_id"));
        return std::nullopt;
    }
    if (cubiDomain.isEmpty() || cubiDomain.size() > 253) {
        setErr(errorOut, QStringLiteral("invalid cubi_domain"));
        return std::nullopt;
    }
    if (!VaultBundleCrypto::isSafeGrantUrl(grantUrl, allowLoopbackHttp)) {
        setErr(errorOut, QStringLiteral("unsafe or presigned grant_url rejected"));
        return std::nullopt;
    }
    if (suite != QLatin1String(kVaultCipherSuiteV1)
        && suite != QLatin1String(kVaultCipherSuiteStreamV1)) {
        setErr(errorOut, QStringLiteral("unsupported vault cipher_suite"));
        return std::nullopt;
    }
    if (!isLowerHex64(manifestSha) || !isLowerHex64(merkleSha)) {
        setErr(errorOut, QStringLiteral("invalid sha256 digest in vault pointer"));
        return std::nullopt;
    }
    const auto dekDecoded = QByteArray::fromBase64Encoding(
        wrappedDek.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!dekDecoded || dekDecoded.decoded.size() != kVaultWrappedDekBinaryBytes) {
        setErr(errorOut, QStringLiteral("invalid wrapped_dek_b64 length or encoding"));
        return std::nullopt;
    }
    qint64 chunkSize = 0;
    qint64 totalChunks = 0;
    qint64 totalCiphertext = 0;
    qint64 itemCount = 0;
    if (!readStrictInteger(obj, QStringLiteral("chunk_size_bytes"), chunkSize, true)
        || chunkSize < kVaultMinChunkSizeBytes
        || chunkSize > kVaultMaxChunkSizeBytes
        || !readStrictInteger(obj, QStringLiteral("total_chunks"), totalChunks, true)
        || totalChunks <= 0
        || !readStrictInteger(obj, QStringLiteral("total_ciphertext_bytes"), totalCiphertext, true)
        || totalCiphertext <= 0
        || !readStrictInteger(obj, QStringLiteral("item_count"), itemCount, true)
        || itemCount <= 0
        || itemCount > 100000) {
        setErr(errorOut, QStringLiteral("invalid numeric bounds in vault pointer"));
        return std::nullopt;
    }
    if (summary.size() > 160 || expiresAt.isEmpty() || expiresAt.size() > 64) {
        setErr(errorOut, QStringLiteral("invalid summary_label or expires_at"));
        return std::nullopt;
    }

    VaultPointerV1 ptr;
    ptr.bundleId = bundleId;
    ptr.cubiDomain = cubiDomain;
    ptr.vaultScope = obj.value(QStringLiteral("vault_scope")).toString().trimmed();
    ptr.grantUrl = grantUrl;
    ptr.cipherSuite = suite;
    ptr.manifestSha256 = manifestSha;
    ptr.ciphertextMerkleSha256 = merkleSha;
    ptr.chunkSizeBytes = chunkSize;
    ptr.totalChunks = totalChunks;
    ptr.totalCiphertextBytes = totalCiphertext;
    ptr.wrappedDekB64 = wrappedDek;
    ptr.itemCount = static_cast<int>(itemCount);
    ptr.summaryLabel = summary;
    ptr.expiresAt = expiresAt;
    const QJsonValue refVal = obj.value(QStringLiteral("ocme_private_ref"));
    if (refVal.isString()) {
        ptr.ocmePrivateRef = refVal.toString().trimmed();
    }
    return ptr;
}

bool VaultBundleCrypto::isSafeRelativeEntryPath(const QString &relPath) {
    if (relPath.isEmpty()
        || relPath.size() > 240
        || relPath.startsWith(QLatin1Char('/'))
        || relPath.endsWith(QLatin1Char('/'))
        || relPath.contains(QLatin1Char('\\'))) {
        return false;
    }
    for (const QChar ch : relPath) {
        if (ch.unicode() < 0x20 || ch.unicode() == 0x7F) {
            return false;
        }
    }
    const QStringList parts = relPath.split(QLatin1Char('/'), Qt::KeepEmptyParts);
    if (parts.isEmpty()) {
        return false;
    }
    for (const QString &seg : parts) {
        if (seg.isEmpty() || seg == QLatin1String(".") || seg == QLatin1String("..")) {
            return false;
        }
    }
    // Check ustar split feasibility
    QByteArray namePart;
    QByteArray prefixPart;
    return splitUstarName(relPath.toUtf8(), namePart, prefixPart);
}

bool VaultBundleCrypto::isValidBundleId(const QString &bundleId) {
    static const QRegularExpression re(QStringLiteral("^vb_[A-Za-z0-9_-]{8,64}$"));
    return re.match(bundleId).hasMatch();
}

bool VaultBundleCrypto::isSafeGrantUrl(const QString &grantUrl, bool allowLoopbackHttp) {
    if (grantUrl.isEmpty() || grantUrl.size() > 512) {
        return false;
    }
    const QUrl url(grantUrl, QUrl::StrictMode);
    if (!url.isValid() || !url.userInfo().isEmpty() || url.hasFragment()) {
        return false;
    }
    const QString scheme = url.scheme().toLower();
    const QString host = url.host().toLower();
    if (host.isEmpty()) {
        return false;
    }
    if (scheme == QLatin1String("http")) {
        if (!allowLoopbackHttp
            || (host != QLatin1String("127.0.0.1") && host != QLatin1String("localhost")
                && host != QLatin1String("::1") && host != QLatin1String("[::1]"))) {
            return false;
        }
    } else if (scheme != QLatin1String("https")) {
        return false;
    }
    // Hard invariant: NEVER allow presigned S3/R2 capability query params inside pointers.
    const QUrlQuery query(url);
    for (const auto &kv : query.queryItems()) {
        const QString k = kv.first.toLower();
        if (k.startsWith(QLatin1String("x-amz-"))
            || k == QLatin1String("signature")
            || k == QLatin1String("awsaccesskeyid")
            || k == QLatin1String("token")) {
            return false;
        }
    }
    return true;
}

VaultPackResult VaultBundleCrypto::packCanonicalTar(
    const QVector<VaultInputFile> &inputs,
    const QString &outputTarPath
) {
    VaultPackResult res;
    if (inputs.isEmpty()) {
        res.error = QStringLiteral("cannot pack empty vault bundle");
        return res;
    }

    QVector<VaultInputFile> sorted = inputs;
    std::sort(sorted.begin(), sorted.end(), [](const VaultInputFile &a, const VaultInputFile &b) {
        return a.relPath < b.relPath;
    });

    QSet<QString> seen;
    VaultManifestV1 manifest;
    for (const VaultInputFile &in : sorted) {
        if (!isSafeRelativeEntryPath(in.relPath) || in.relPath == QLatin1String(kVaultManifestEntryName)) {
            res.error = QStringLiteral("unsafe or reserved entry relPath: %1").arg(in.relPath);
            return res;
        }
        if (seen.contains(in.relPath)) {
            res.error = QStringLiteral("duplicate entry relPath: %1").arg(in.relPath);
            return res;
        }
        seen.insert(in.relPath);

        VaultManifestEntry entry;
        entry.relPath = in.relPath;
        QString err;
        if (!computeFileSha256AndSize(in.sourcePath, entry.sha256Hex, entry.sizeBytes, &err)) {
            res.error = err;
            return res;
        }
        manifest.totalPlaintextBytes += entry.sizeBytes;
        manifest.entries.append(entry);
    }

    QString jcsErr;
    const QByteArray manifestBytes = manifest.canonicalJsonBytes(&jcsErr);
    if (manifestBytes.isEmpty()) {
        res.error = QStringLiteral("manifest canonicalization failed: %1").arg(jcsErr);
        return res;
    }
    const QString manifestSha = sha256Hex(manifestBytes);

    const QString partPath = outputTarPath + QStringLiteral(".part");
    QFile::remove(partPath);
    QFile out(partPath);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        res.error = QStringLiteral("cannot open output tar for writing: %1").arg(partPath);
        return res;
    }
    ::fchmod(out.handle(), 0600);

    // 1. Manifest entry is always first.
    if (!writeUstarHeader(out, QString::fromLatin1(kVaultManifestEntryName), manifestBytes.size())
        || !writeAll(out, manifestBytes.constData(), manifestBytes.size())
        || !writeTarPadding(out, manifestBytes.size())) {
        out.close();
        QFile::remove(partPath);
        res.error = QStringLiteral("failed writing manifest tar entry");
        return res;
    }

    // 2. Sorted regular files streamed in 256 KiB chunks.
    QByteArray buf(static_cast<qsizetype>(kStreamBufferBytes), Qt::Uninitialized);
    for (int idx = 0; idx < sorted.size(); ++idx) {
        const VaultInputFile &in = sorted.at(idx);
        const VaultManifestEntry &me = manifest.entries.at(idx);
        if (!writeUstarHeader(out, me.relPath, me.sizeBytes)) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("failed writing ustar header for %1").arg(me.relPath);
            return res;
        }
        const QByteArray rawSrc = QFile::encodeName(in.sourcePath);
        const int srcFd = ::open(rawSrc.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (srcFd < 0) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("failed opening source file %1").arg(in.sourcePath);
            return res;
        }
        qint64 copied = 0;
        bool copyOk = true;
        for (;;) {
            const ssize_t n = ::read(srcFd, buf.data(), static_cast<size_t>(buf.size()));
            if (n > 0) {
                if (!writeAll(out, buf.constData(), n)) {
                    copyOk = false;
                    break;
                }
                copied += n;
                continue;
            }
            if (n == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            copyOk = false;
            break;
        }
        ::close(srcFd);
        if (!copyOk || copied != me.sizeBytes || !writeTarPadding(out, me.sizeBytes)) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("source file read/size mismatch during tar pack: %1").arg(me.relPath);
            return res;
        }
    }

    // 3. Standard two 512-byte EOF zero blocks.
    char eofBlocks[kTarBlockBytes * 2];
    std::memset(eofBlocks, 0, sizeof(eofBlocks));
    if (!writeAll(out, eofBlocks, sizeof(eofBlocks)) || !out.flush()) {
        out.close();
        QFile::remove(partPath);
        res.error = QStringLiteral("failed writing tar EOF blocks");
        return res;
    }
    const qint64 tarSize = out.size();
    out.close();

    QFile::remove(outputTarPath);
    if (!QFile::rename(partPath, outputTarPath)) {
        QFile::remove(partPath);
        res.error = QStringLiteral("atomic tar rename failed");
        return res;
    }

    res.ok = true;
    res.manifest = std::move(manifest);
    res.manifestJsonBytes = manifestBytes;
    res.manifestSha256Hex = manifestSha;
    res.tarSizeBytes = tarSize;
    return res;
}

VaultUnpackResult VaultBundleCrypto::unpackCanonicalTarSafe(
    const QString &inputTarPath,
    const QString &destDir,
    const QString &expectedManifestSha256,
    qint64 maxTotalBytes
) {
    VaultUnpackResult res;
    if (!isLowerHex64(expectedManifestSha256) || maxTotalBytes <= 0) {
        res.error = QStringLiteral("invalid expectedManifestSha256 or maxTotalBytes");
        return res;
    }

    QFile in(inputTarPath);
    if (!in.open(QIODevice::ReadOnly)) {
        res.error = QStringLiteral("cannot open input tar: %1").arg(inputTarPath);
        return res;
    }

    // Create 0700 destination directory (reject symlinks).
    const QString cleanDest = QDir::cleanPath(destDir);
    if (!QDir().mkpath(cleanDest)) {
        res.error = QStringLiteral("cannot create destination directory: %1").arg(cleanDest);
        return res;
    }
    const QByteArray rawDest = QFile::encodeName(cleanDest);
    ::chmod(rawDest.constData(), 0700);
    const int rootFd = ::open(rawDest.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rootFd < 0) {
        res.error = QStringLiteral("cannot open destination dir safely (symlink rejected): %1").arg(cleanDest);
        return res;
    }
    struct FdGuard {
        int fd = -1;
        ~FdGuard() {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    } rootGuard{rootFd};

    bool sawManifest = false;
    QHash<QString, VaultManifestEntry> expectedEntries;
    QSet<QString> extractedSet;
    qint64 totalExtracted = 0;

    char hdr[kTarBlockBytes];
    QByteArray buf(static_cast<qsizetype>(kStreamBufferBytes), Qt::Uninitialized);
    while (true) {
        const qint64 nHdr = in.read(hdr, kTarBlockBytes);
        if (nHdr == 0) {
            break;
        }
        if (nHdr != kTarBlockBytes) {
            res.error = QStringLiteral("truncated tar header");
            return res;
        }
        if (isAllZeroBlock(hdr)) {
            break;
        }
        if (!verifyUstarChecksum(hdr)) {
            res.error = QStringLiteral("invalid ustar header checksum");
            return res;
        }
        const char typeFlag = hdr[156];
        if (typeFlag != '0' && typeFlag != '\0') {
            res.error = QStringLiteral("non-regular tar entry rejected (symlinks/hardlinks/specials forbidden)");
            return res;
        }

        const QString namePart = readCString(hdr + 0, 100);
        const QString prefixPart = readCString(hdr + 345, 155);
        const QString relPath = prefixPart.isEmpty() ? namePart : (prefixPart + QLatin1Char('/') + namePart);

        quint64 entrySizeU64 = 0;
        if (!parseOctalField(hdr + 124, 12, entrySizeU64)) {
            res.error = QStringLiteral("invalid tar entry size");
            return res;
        }
        const qint64 entrySize = static_cast<qint64>(entrySizeU64);

        if (!sawManifest) {
            if (relPath != QLatin1String(kVaultManifestEntryName)) {
                res.error = QStringLiteral("first tar entry must be %1").arg(QLatin1String(kVaultManifestEntryName));
                return res;
            }
            if (entrySize <= 0 || entrySize > kMaxManifestJsonBytes) {
                res.error = QStringLiteral("manifest entry exceeds allowed bounds");
                return res;
            }
            const QByteArray manifestRaw = in.read(entrySize);
            if (manifestRaw.size() != entrySize) {
                res.error = QStringLiteral("truncated manifest entry");
                return res;
            }
            const qint64 pad = (kTarBlockBytes - (entrySize % kTarBlockBytes)) % kTarBlockBytes;
            if (pad > 0 && in.read(pad).size() != pad) {
                res.error = QStringLiteral("truncated manifest padding");
                return res;
            }
            if (sha256Hex(manifestRaw) != expectedManifestSha256) {
                res.error = QStringLiteral("manifest sha256 mismatch");
                return res;
            }
            QJsonParseError jErr;
            const QJsonDocument doc = QJsonDocument::fromJson(manifestRaw, &jErr);
            if (jErr.error != QJsonParseError::NoError || !doc.isObject()) {
                res.error = QStringLiteral("invalid manifest JSON");
                return res;
            }
            QString parseErr;
            auto parsed = VaultManifestV1::fromJson(doc.object(), &parseErr);
            if (!parsed.has_value()) {
                res.error = parseErr;
                return res;
            }
            if (parsed->totalPlaintextBytes > maxTotalBytes) {
                res.error = QStringLiteral("bundle totalPlaintextBytes exceeds extraction budget");
                return res;
            }
            res.manifest = *parsed;
            for (const VaultManifestEntry &e : res.manifest.entries) {
                expectedEntries.insert(e.relPath, e);
            }
            sawManifest = true;
            continue;
        }

        if (!isSafeRelativeEntryPath(relPath)) {
            res.error = QStringLiteral("unsafe path in tar rejected: %1").arg(relPath);
            return res;
        }
        if (!expectedEntries.contains(relPath) || extractedSet.contains(relPath)) {
            res.error = QStringLiteral("unexpected or duplicate tar entry: %1").arg(relPath);
            return res;
        }
        const VaultManifestEntry expected = expectedEntries.value(relPath);
        if (entrySize != expected.sizeBytes) {
            res.error = QStringLiteral("entry size mismatch vs manifest for %1").arg(relPath);
            return res;
        }
        if (totalExtracted + entrySize > maxTotalBytes) {
            res.error = QStringLiteral("extraction byte limit exceeded");
            return res;
        }

        const QStringList segs = relPath.split(QLatin1Char('/'));
        const QString fileName = segs.last();
        QStringList dirParts = segs;
        dirParts.removeLast();

        int parentFd = -1;
        QString dirErr;
        if (!ensureSafeSubdirs(rootFd, dirParts, parentFd, &dirErr)) {
            res.error = dirErr;
            return res;
        }
        FdGuard parentGuard{parentFd};

        const QByteArray rawFileName = QFile::encodeName(fileName);
        const int outFd = ::openat(
            parentFd,
            rawFileName.constData(),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0600
        );
        if (outFd < 0) {
            res.error = QStringLiteral("openat create failed (file exists or symlink rejected): %1").arg(relPath);
            return res;
        }
        FdGuard outGuard{outFd};

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
            if (ctx) {
                EVP_MD_CTX_free(ctx);
            }
            res.error = QStringLiteral("SHA-256 init failed");
            return res;
        }
        struct CtxGuard {
            EVP_MD_CTX *ctx = nullptr;
            ~CtxGuard() {
                if (ctx) {
                    EVP_MD_CTX_free(ctx);
                }
            }
        } ctxGuard{ctx};

        qint64 remaining = entrySize;
        while (remaining > 0) {
            const qint64 toRead = std::min<qint64>(remaining, buf.size());
            const qint64 got = in.read(buf.data(), toRead);
            if (got != toRead) {
                res.error = QStringLiteral("truncated tar payload for %1").arg(relPath);
                return res;
            }
            if (EVP_DigestUpdate(ctx, buf.constData(), static_cast<size_t>(got)) != 1) {
                res.error = QStringLiteral("SHA-256 update failed");
                return res;
            }
            qint64 written = 0;
            while (written < got) {
                const ssize_t w = ::write(outFd, buf.constData() + written, static_cast<size_t>(got - written));
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    res.error = QStringLiteral("write failed for %1").arg(relPath);
                    return res;
                }
                written += w;
            }
            remaining -= got;
        }

        const qint64 pad = (kTarBlockBytes - (entrySize % kTarBlockBytes)) % kTarBlockBytes;
        if (pad > 0 && in.read(pad).size() != pad) {
            res.error = QStringLiteral("truncated tar padding for %1").arg(relPath);
            return res;
        }

        unsigned char digest[32];
        unsigned int digestLen = 0;
        if (EVP_DigestFinal_ex(ctx, digest, &digestLen) != 1 || digestLen != 32) {
            res.error = QStringLiteral("SHA-256 finalize failed");
            return res;
        }
        const QString actualSha = QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(digest), 32).toHex());
        if (actualSha != expected.sha256Hex) {
            ::unlinkat(parentFd, rawFileName.constData(), 0);
            res.error = QStringLiteral("extracted file SHA-256 mismatch for %1").arg(relPath);
            return res;
        }

        extractedSet.insert(relPath);
        totalExtracted += entrySize;
        res.extractedFiles.append(cleanDest + QLatin1Char('/') + relPath);
    }

    if (!sawManifest || extractedSet.size() != expectedEntries.size()) {
        res.error = QStringLiteral("tar archive missing manifest or expected entries");
        return res;
    }

    res.ok = true;
    res.totalExtractedBytes = totalExtracted;
    return res;
}

QByteArray VaultBundleCrypto::buildChunkAadBytes(
    const QString &bundleId,
    const QString &domainId,
    const QString &manifestSha256,
    qint64 chunkIndex,
    qint64 totalChunks,
    bool isFinal
) {
    const QJsonObject obj{
        {QStringLiteral("bundle_id"), bundleId},
        {QStringLiteral("chunk_idx"), chunkIndex},
        {QStringLiteral("domain_id"), domainId},
        {QStringLiteral("is_final"), isFinal},
        {QStringLiteral("manifest_sha256"), manifestSha256},
        {QStringLiteral("total_chunks"), totalChunks},
        {QStringLiteral("v"), 1},
    };
    QString err;
    return JcsCanonicalizer::canonicalize(obj, &err).value_or(QByteArray{});
}

QByteArray VaultBundleCrypto::deriveChunkKey32(
    const QByteArray &dek32,
    const QString &bundleId,
    const QString &manifestSha256,
    qint64 chunkIndex
) {
    const QByteArray salt = (bundleId + QLatin1Char(':') + manifestSha256).toUtf8();
    QByteArray info(kVaultChunkKeyInfoPrefixV1);
    info.append(encodeLe64(static_cast<quint64>(chunkIndex)));
    return hkdfSha256(dek32, salt, info, 32);
}

QByteArray VaultBundleCrypto::deriveChunkNonce12(
    const QByteArray &dek32,
    const QString &bundleId,
    const QString &manifestSha256,
    qint64 chunkIndex
) {
    const QByteArray salt = (bundleId + QLatin1Char(':') + manifestSha256).toUtf8();
    QByteArray info(kVaultChunkNonceInfoPrefixV1);
    info.append(encodeLe64(static_cast<quint64>(chunkIndex)));
    return hkdfSha256(dek32, salt, info, 12);
}

QByteArray VaultBundleCrypto::computeChunkLeafHash32(qint64 chunkIndex, const QByteArray &ciphertextWithTag) {
    QByteArray preimage;
    preimage.reserve(1 + 8 + ciphertextWithTag.size());
    preimage.append('\x00');
    preimage.append(encodeLe64(static_cast<quint64>(chunkIndex)));
    preimage.append(ciphertextWithTag);
    return sha256(preimage);
}

QString VaultBundleCrypto::computeMerkleRootSha256Hex(const QVector<QByteArray> &leafHashes32) {
    if (leafHashes32.isEmpty()) {
        return {};
    }
    QVector<QByteArray> level = leafHashes32;
    while (level.size() > 1) {
        QVector<QByteArray> next;
        next.reserve((level.size() + 1) / 2);
        for (int i = 0; i < level.size(); i += 2) {
            const QByteArray &left = level.at(i);
            const QByteArray &right = (i + 1 < level.size()) ? level.at(i + 1) : left;
            QByteArray combined;
            combined.reserve(1 + 64);
            combined.append('\x01');
            combined.append(left);
            combined.append(right);
            next.append(sha256(combined));
        }
        level = std::move(next);
    }
    return QString::fromLatin1(level.first().toHex());
}

std::optional<VaultMerkleProof> VaultBundleCrypto::buildChunkMerkleProof(
    const QVector<QByteArray> &leafHashes32,
    qint64 chunkIndex
) {
    if (leafHashes32.isEmpty() || chunkIndex < 0 || chunkIndex >= leafHashes32.size()) {
        return std::nullopt;
    }
    for (const QByteArray &leaf : leafHashes32) {
        if (leaf.size() != 32) {
            return std::nullopt;
        }
    }
    VaultMerkleProof proof;
    proof.chunkIndex = chunkIndex;
    proof.totalChunks = leafHashes32.size();
    proof.leafSha256Hex = QString::fromLatin1(leafHashes32.at(static_cast<int>(chunkIndex)).toHex());

    QVector<QByteArray> level = leafHashes32;
    int idx = static_cast<int>(chunkIndex);
    while (level.size() > 1) {
        const bool isRight = (idx % 2) == 1;
        const int siblingIdx = isRight ? (idx - 1) : ((idx + 1 < level.size()) ? (idx + 1) : idx);
        proof.siblings.append(VaultMerkleProofStep{
            isRight ? QStringLiteral("left") : QStringLiteral("right"),
            QString::fromLatin1(level.at(siblingIdx).toHex()),
        });
        QVector<QByteArray> next;
        next.reserve((level.size() + 1) / 2);
        for (int i = 0; i < level.size(); i += 2) {
            const QByteArray &left = level.at(i);
            const QByteArray &right = (i + 1 < level.size()) ? level.at(i + 1) : left;
            QByteArray combined;
            combined.reserve(1 + 64);
            combined.append('\x01');
            combined.append(left);
            combined.append(right);
            next.append(sha256(combined));
        }
        level = std::move(next);
        idx /= 2;
    }
    proof.rootSha256Hex = QString::fromLatin1(level.first().toHex());
    return proof;
}

bool VaultBundleCrypto::verifyChunkMerkleProof(const VaultMerkleProof &proof) {
    if (proof.totalChunks < 1
        || proof.chunkIndex < 0
        || proof.chunkIndex >= proof.totalChunks
        || !isLowerHex64(proof.leafSha256Hex)
        || !isLowerHex64(proof.rootSha256Hex)) {
        return false;
    }
    qint64 width = proof.totalChunks;
    int expectedDepth = 0;
    while (width > 1) {
        ++expectedDepth;
        width = (width + 1) / 2;
    }
    if (proof.siblings.size() != expectedDepth) {
        return false;
    }
    QByteArray cur = QByteArray::fromHex(proof.leafSha256Hex.toLatin1());
    if (cur.size() != 32) {
        return false;
    }
    qint64 idx = proof.chunkIndex;
    qint64 levelWidth = proof.totalChunks;
    for (const VaultMerkleProofStep &step : proof.siblings) {
        if (!isLowerHex64(step.sha256Hex)) {
            return false;
        }
        const QString expectedPos = ((idx % 2) == 1) ? QStringLiteral("left") : QStringLiteral("right");
        if (step.position != expectedPos) {
            return false;
        }
        const QByteArray sib = QByteArray::fromHex(step.sha256Hex.toLatin1());
        if (sib.size() != 32) {
            return false;
        }
        if ((idx % 2) == 0 && idx == levelWidth - 1 && sib != cur) {
            return false;
        }
        QByteArray combined;
        combined.reserve(1 + 64);
        combined.append('\x01');
        if (step.position == QLatin1String("left")) {
            combined.append(sib);
            combined.append(cur);
        } else {
            combined.append(cur);
            combined.append(sib);
        }
        cur = sha256(combined);
        idx /= 2;
        levelWidth = (levelWidth + 1) / 2;
    }
    return QString::fromLatin1(cur.toHex()) == proof.rootSha256Hex;
}

VaultEncryptResult VaultBundleCrypto::encryptFileToChunkedCiphertext(
    const QString &inputTarPath,
    const QString &outputCiphertextPath,
    const QByteArray &dek32,
    const QString &bundleId,
    const QString &domainId,
    const QString &manifestSha256,
    qint64 chunkSizeBytes,
    const std::function<bool()> &shouldAbort
) {
    VaultEncryptResult res;
    if (dek32.size() != kVaultDekBytes
        || !isValidBundleId(bundleId)
        || domainId.trimmed().isEmpty()
        || !isLowerHex64(manifestSha256)
        || chunkSizeBytes < kVaultMinChunkSizeBytes
        || chunkSizeBytes > kVaultMaxChunkSizeBytes) {
        res.error = QStringLiteral("invalid encryption parameters");
        return res;
    }

    QFile in(inputTarPath);
    if (!in.open(QIODevice::ReadOnly)) {
        res.error = QStringLiteral("cannot open plaintext tar: %1").arg(inputTarPath);
        return res;
    }
    const qint64 plainSize = in.size();
    if (plainSize <= 0) {
        res.error = QStringLiteral("plaintext tar is empty");
        return res;
    }
    const qint64 totalChunks = (plainSize + chunkSizeBytes - 1) / chunkSizeBytes;

    const QString partPath = outputCiphertextPath + QStringLiteral(".part");
    QFile::remove(partPath);
    QFile out(partPath);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        res.error = QStringLiteral("cannot open ciphertext output: %1").arg(partPath);
        return res;
    }
    ::fchmod(out.handle(), 0600);

    QVector<QByteArray> leafHashes;
    leafHashes.reserve(static_cast<int>(totalChunks));
    qint64 totalCiphertext = 0;

    for (qint64 idx = 0; idx < totalChunks; ++idx) {
        if (shouldAbort && shouldAbort()) {
            out.close();
            QFile::remove(partPath);
            res.aborted = true;
            res.error = QStringLiteral("encryption aborted by privacy shield or caller");
            return res;
        }
        const qint64 expectedPlain = std::min<qint64>(chunkSizeBytes, plainSize - idx * chunkSizeBytes);
        QByteArray plainChunk = in.read(expectedPlain);
        if (plainChunk.size() != expectedPlain) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("short read at chunk %1").arg(idx);
            return res;
        }

        const bool isFinal = (idx == totalChunks - 1);
        const QByteArray aad = buildChunkAadBytes(bundleId, domainId, manifestSha256, idx, totalChunks, isFinal);
        QByteArray chunkKey = deriveChunkKey32(dek32, bundleId, manifestSha256, idx);
        QByteArray chunkNonce = deriveChunkNonce12(dek32, bundleId, manifestSha256, idx);
        SecretByteArrayGuard keyGuard(chunkKey);
        SecretByteArrayGuard nonceGuard(chunkNonce);

        const AesGcmParts enc = encryptAes256GcmParts(chunkKey, plainChunk, aad, chunkNonce);
        cleanseByteArray(plainChunk);
        if (!enc.ok || enc.tag16.size() != kVaultGcmTagBytes) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("AES-256-GCM failed on chunk %1: %2").arg(idx).arg(enc.error);
            return res;
        }

        QByteArray ctWithTag;
        ctWithTag.reserve(enc.ciphertext.size() + kVaultGcmTagBytes);
        ctWithTag.append(enc.ciphertext);
        ctWithTag.append(enc.tag16);

        if (!writeAll(out, ctWithTag.constData(), ctWithTag.size())) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("failed writing encrypted chunk %1").arg(idx);
            return res;
        }

        const QByteArray leaf = computeChunkLeafHash32(idx, ctWithTag);
        leafHashes.append(leaf);
        totalCiphertext += ctWithTag.size();
        res.chunks.append(VaultEncryptChunkInfo{
            idx,
            expectedPlain,
            ctWithTag.size(),
            QString::fromLatin1(leaf.toHex()),
        });
    }

    if (!out.flush()) {
        out.close();
        QFile::remove(partPath);
        res.error = QStringLiteral("failed flushing encrypted ciphertext");
        return res;
    }
    out.close();

    QFile::remove(outputCiphertextPath);
    if (!QFile::rename(partPath, outputCiphertextPath)) {
        QFile::remove(partPath);
        res.error = QStringLiteral("atomic ciphertext rename failed");
        return res;
    }

    res.ok = true;
    res.ciphertextMerkleSha256 = computeMerkleRootSha256Hex(leafHashes);
    res.chunkSizeBytes = chunkSizeBytes;
    res.totalChunks = totalChunks;
    res.totalCiphertextBytes = totalCiphertext;
    return res;
}

VaultDecryptResult VaultBundleCrypto::decryptChunkedCiphertextToFile(
    const QString &inputCiphertextPath,
    const QString &outputTarPath,
    const QByteArray &dek32,
    const QString &bundleId,
    const QString &domainId,
    const QString &manifestSha256,
    const QString &expectedMerkleRootSha256,
    qint64 chunkSizeBytes,
    qint64 expectedTotalChunks,
    const std::function<bool()> &shouldAbort
) {
    VaultDecryptResult res;
    if (dek32.size() != kVaultDekBytes
        || !isValidBundleId(bundleId)
        || domainId.trimmed().isEmpty()
        || !isLowerHex64(manifestSha256)
        || !isLowerHex64(expectedMerkleRootSha256)
        || chunkSizeBytes < kVaultMinChunkSizeBytes
        || chunkSizeBytes > kVaultMaxChunkSizeBytes) {
        res.error = QStringLiteral("invalid decryption parameters");
        return res;
    }

    QFile in(inputCiphertextPath);
    if (!in.open(QIODevice::ReadOnly)) {
        res.error = QStringLiteral("cannot open ciphertext file: %1").arg(inputCiphertextPath);
        return res;
    }
    const qint64 ctTotal = in.size();
    const qint64 encChunkStride = chunkSizeBytes + kVaultGcmTagBytes;
    if (ctTotal <= kVaultGcmTagBytes) {
        res.error = QStringLiteral("ciphertext file too small");
        return res;
    }
    const qint64 computedChunks = (ctTotal + encChunkStride - 1) / encChunkStride;
    if (expectedTotalChunks > 0 && computedChunks != expectedTotalChunks) {
        res.error = QStringLiteral("ciphertext chunk count mismatch (possible truncation)");
        return res;
    }

    const QString partPath = outputTarPath + QStringLiteral(".part");
    QFile::remove(partPath);
    QFile out(partPath);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        res.error = QStringLiteral("cannot open plaintext tar output: %1").arg(partPath);
        return res;
    }
    ::fchmod(out.handle(), 0600);

    QVector<QByteArray> leafHashes;
    leafHashes.reserve(static_cast<int>(computedChunks));
    qint64 totalPlain = 0;

    for (qint64 idx = 0; idx < computedChunks; ++idx) {
        if (shouldAbort && shouldAbort()) {
            out.close();
            QFile::remove(partPath);
            res.aborted = true;
            res.error = QStringLiteral("decryption aborted by caller");
            return res;
        }
        const qint64 toRead = std::min<qint64>(encChunkStride, ctTotal - idx * encChunkStride);
        if (toRead <= kVaultGcmTagBytes) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("malformed final ciphertext chunk");
            return res;
        }
        const QByteArray ctWithTag = in.read(toRead);
        if (ctWithTag.size() != toRead) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("short read on ciphertext chunk %1").arg(idx);
            return res;
        }

        leafHashes.append(computeChunkLeafHash32(idx, ctWithTag));

        const QByteArray ct = ctWithTag.left(ctWithTag.size() - kVaultGcmTagBytes);
        const QByteArray tag = ctWithTag.right(kVaultGcmTagBytes);
        const bool isFinal = (idx == computedChunks - 1);
        const QByteArray aad = buildChunkAadBytes(bundleId, domainId, manifestSha256, idx, computedChunks, isFinal);
        QByteArray chunkKey = deriveChunkKey32(dek32, bundleId, manifestSha256, idx);
        QByteArray chunkNonce = deriveChunkNonce12(dek32, bundleId, manifestSha256, idx);
        SecretByteArrayGuard keyGuard(chunkKey);
        SecretByteArrayGuard nonceGuard(chunkNonce);

        QString decErr;
        auto plainOpt = decryptAes256GcmParts(chunkKey, chunkNonce, ct, tag, aad, &decErr);
        if (!plainOpt.has_value()) {
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("GCM auth failed on chunk %1: %2").arg(idx).arg(decErr);
            return res;
        }
        if (!writeAll(out, plainOpt->constData(), plainOpt->size())) {
            cleanseByteArray(*plainOpt);
            out.close();
            QFile::remove(partPath);
            res.error = QStringLiteral("failed writing decrypted chunk %1").arg(idx);
            return res;
        }
        totalPlain += plainOpt->size();
        cleanseByteArray(*plainOpt);
    }

    const QString actualMerkle = computeMerkleRootSha256Hex(leafHashes);
    if (!constantTimeEquals(actualMerkle.toLatin1(), expectedMerkleRootSha256.toLatin1())) {
        out.close();
        QFile::remove(partPath);
        res.error = QStringLiteral("ciphertext Merkle root mismatch");
        return res;
    }

    if (!out.flush()) {
        out.close();
        QFile::remove(partPath);
        res.error = QStringLiteral("failed flushing plaintext tar");
        return res;
    }
    out.close();

    QFile::remove(outputTarPath);
    if (!QFile::rename(partPath, outputTarPath)) {
        QFile::remove(partPath);
        res.error = QStringLiteral("atomic plaintext tar rename failed");
        return res;
    }

    res.ok = true;
    res.totalPlaintextBytes = totalPlain;
    res.computedMerkleSha256 = actualMerkle;
    return res;
}

std::optional<QString> VaultBundleCrypto::wrapDekForRecipientXWing(
    const QByteArray &dek32,
    const QByteArray &recipientXWingPub1216,
    const QString &bundleId,
    const QString &manifestSha256,
    const QByteArray &explicitEphemeralSeed64,
    const QByteArray &explicitNonce12,
    QString *errorOut
) {
    if (dek32.size() != kVaultDekBytes
        || recipientXWingPub1216.size() != XWingKem::kPublicKeyBytes
        || !isValidBundleId(bundleId)
        || !isLowerHex64(manifestSha256)) {
        setErr(errorOut, QStringLiteral("invalid DEK wrap parameters"));
        return std::nullopt;
    }

    const XWingKem::EncapResult encap = explicitEphemeralSeed64.isEmpty()
        ? XWingKem::encapsulate(recipientXWingPub1216)
        : XWingKem::encapsulateDeterministic(recipientXWingPub1216, explicitEphemeralSeed64);
    if (!encap.ok || encap.ciphertext1120.size() != XWingKem::kCiphertextBytes || encap.sharedSecret32.size() != 32) {
        setErr(errorOut, QStringLiteral("X-Wing encapsulate failed: %1").arg(encap.error));
        return std::nullopt;
    }

    const QByteArray aad = buildDekWrapAadBytes(bundleId, manifestSha256);
    const QByteArray salt = sha256(aad);
    QByteArray wrapKey = hkdfSha256(encap.sharedSecret32, salt, QByteArray(kVaultDekWrapSchemaV1), 32);
    SecretByteArrayGuard wrapKeyGuard(wrapKey);

    const AesGcmParts wrapped = encryptAes256GcmParts(wrapKey, dek32, aad, explicitNonce12);
    if (!wrapped.ok
        || wrapped.nonce12.size() != kVaultGcmNonceBytes
        || wrapped.ciphertext.size() != kVaultDekBytes
        || wrapped.tag16.size() != kVaultGcmTagBytes) {
        setErr(errorOut, QStringLiteral("DEK wrap AES-256-GCM failed: %1").arg(wrapped.error));
        return std::nullopt;
    }

    QByteArray binary;
    binary.reserve(kVaultWrappedDekBinaryBytes);
    binary.append(encap.ciphertext1120);
    binary.append(wrapped.nonce12);
    binary.append(wrapped.ciphertext);
    binary.append(wrapped.tag16);
    return QString::fromLatin1(binary.toBase64());
}

std::optional<QByteArray> VaultBundleCrypto::unwrapDekForRecipientXWing(
    const QString &wrappedDekB64,
    const XWingKem::KeyPair &recipientKeypair,
    const QString &bundleId,
    const QString &manifestSha256,
    QString *errorOut
) {
    if (!isValidBundleId(bundleId) || !isLowerHex64(manifestSha256)) {
        setErr(errorOut, QStringLiteral("invalid bundleId or manifestSha256"));
        return std::nullopt;
    }
    const auto decoded = QByteArray::fromBase64Encoding(
        wrappedDekB64.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!decoded || decoded.decoded.size() != kVaultWrappedDekBinaryBytes) {
        setErr(errorOut, QStringLiteral("invalid wrapped_dek_b64 size or encoding"));
        return std::nullopt;
    }
    const QByteArray &bin = decoded.decoded;
    const QByteArray kemCt = bin.left(XWingKem::kCiphertextBytes);
    const QByteArray nonce12 = bin.mid(XWingKem::kCiphertextBytes, kVaultGcmNonceBytes);
    const QByteArray ct32 = bin.mid(XWingKem::kCiphertextBytes + kVaultGcmNonceBytes, kVaultDekBytes);
    const QByteArray tag16 = bin.right(kVaultGcmTagBytes);

    const XWingKem::DecapResult decap = XWingKem::decapsulate(recipientKeypair, kemCt);
    if (!decap.ok || decap.sharedSecret32.size() != 32) {
        setErr(errorOut, QStringLiteral("X-Wing decapsulate failed: %1").arg(decap.error));
        return std::nullopt;
    }

    const QByteArray aad = buildDekWrapAadBytes(bundleId, manifestSha256);
    const QByteArray salt = sha256(aad);
    QByteArray wrapKey = hkdfSha256(decap.sharedSecret32, salt, QByteArray(kVaultDekWrapSchemaV1), 32);
    SecretByteArrayGuard wrapKeyGuard(wrapKey);

    return decryptAes256GcmParts(wrapKey, nonce12, ct32, tag16, aad, errorOut);
}

} // namespace OmarchyKit::Crypto
