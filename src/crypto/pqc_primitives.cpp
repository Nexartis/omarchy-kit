// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <cstring>
#include <memory>
#include <stdexcept>

namespace OmarchyKit::Crypto {

namespace {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using EvpMdPtr = std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free_all)>;

void cleanseAndFreeBio(BIO *bio) {
    if (!bio) {
        return;
    }
    BUF_MEM *bptr = nullptr;
    if (BIO_get_mem_ptr(bio, &bptr) == 1 && bptr && bptr->data && bptr->length > 0) {
        OPENSSL_cleanse(bptr->data, bptr->length);
    }
    BIO_free_all(bio);
}

using SecretBioPtr = std::unique_ptr<BIO, decltype(&cleanseAndFreeBio)>;

QString lastOpenSslError() {
    const unsigned long err = ERR_get_error();
    if (err == 0) {
        return QStringLiteral("unknown OpenSSL error");
    }
    char buf[256] = {};
    ERR_error_string_n(err, buf, sizeof(buf));
    ERR_clear_error();
    return QString::fromUtf8(buf);
}

QByteArray bioToBytes(BIO *bio) {
    char *memPtr = nullptr;
    const long memLen = BIO_get_mem_data(bio, &memPtr);
    if (memLen <= 0 || memPtr == nullptr) {
        return {};
    }
    return QByteArray(memPtr, static_cast<qsizetype>(memLen));
}

bool isAllAsciiWhitespace(const QByteArray &buf) {
    for (const char ch : buf) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (u != ' ' && u != '\t' && u != '\n' && u != '\r' && u != '\f' && u != '\v') {
            return false;
        }
    }
    return true;
}

constexpr qsizetype kMlKem768RawPubBytes = 1184;
constexpr qsizetype kMlKem768CiphertextBytes = 1088;
constexpr qsizetype kMlKem768SharedSecretBytes = 32;
constexpr qsizetype kMlKem768SpkiHeaderBytes = 22;
constexpr qsizetype kX25519RawKeyBytes = 32;

bool extractMlKem768RawPublicKey(EVP_PKEY *pkey, QByteArray &rawOut, QString &errOut) {
    rawOut.clear();
    if (!pkey || EVP_PKEY_is_a(pkey, "ML-KEM-768") != 1) {
        errOut = QStringLiteral("key is not an ML-KEM-768 key");
        return false;
    }

    size_t rawLen = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &rawLen) == 1
        && rawLen == static_cast<size_t>(kMlKem768RawPubBytes)) {
        QByteArray raw(kMlKem768RawPubBytes, Qt::Uninitialized);
        if (EVP_PKEY_get_octet_string_param(
                pkey,
                OSSL_PKEY_PARAM_PUB_KEY,
                reinterpret_cast<unsigned char *>(raw.data()),
                static_cast<size_t>(raw.size()),
                &rawLen
            ) == 1 && rawLen == static_cast<size_t>(kMlKem768RawPubBytes)) {
            rawOut = std::move(raw);
            return true;
        }
    }

    rawLen = static_cast<size_t>(kMlKem768RawPubBytes);
    QByteArray rawFallback(kMlKem768RawPubBytes, Qt::Uninitialized);
    if (EVP_PKEY_get_raw_public_key(
            pkey,
            reinterpret_cast<unsigned char *>(rawFallback.data()),
            &rawLen
        ) == 1 && rawLen == static_cast<size_t>(kMlKem768RawPubBytes)) {
        rawOut = std::move(rawFallback);
        return true;
    }

    const int derLen = i2d_PUBKEY(pkey, nullptr);
    if (derLen == static_cast<int>(kMlKem768SpkiHeaderBytes + kMlKem768RawPubBytes)) {
        QByteArray der(derLen, Qt::Uninitialized);
        unsigned char *p = reinterpret_cast<unsigned char *>(der.data());
        if (i2d_PUBKEY(pkey, &p) == derLen) {
            rawOut = der.mid(kMlKem768SpkiHeaderBytes, kMlKem768RawPubBytes);
            return rawOut.size() == kMlKem768RawPubBytes;
        }
    }

    errOut = QStringLiteral("failed to extract 1184-byte raw ML-KEM-768 public key: %1").arg(lastOpenSslError());
    return false;
}

EvpPkeyPtr loadMlKem768PublicKey(const QByteArray &pubPemOrRaw, QString &errOut) {
    if (pubPemOrRaw.isEmpty()) {
        errOut = QStringLiteral("ML-KEM-768 public key is empty");
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }

    ERR_clear_error();
    const bool looksPem = pubPemOrRaw.contains("-----BEGIN");
    if (!looksPem && pubPemOrRaw.size() == kMlKem768RawPubBytes) {
        EvpPkeyPtr pkey(
            EVP_PKEY_new_raw_public_key_ex(
                nullptr,
                "ML-KEM-768",
                nullptr,
                reinterpret_cast<const unsigned char *>(pubPemOrRaw.constData()),
                static_cast<size_t>(pubPemOrRaw.size())
            ),
            &EVP_PKEY_free
        );
        if (pkey) {
            return pkey;
        }
        ERR_clear_error();

        EvpPkeyCtxPtr fromCtx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr), &EVP_PKEY_CTX_free);
        if (fromCtx && EVP_PKEY_fromdata_init(fromCtx.get()) == 1) {
            OSSL_PARAM params[2];
            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_PKEY_PARAM_PUB_KEY,
                const_cast<char *>(pubPemOrRaw.constData()),
                static_cast<size_t>(pubPemOrRaw.size())
            );
            params[1] = OSSL_PARAM_construct_end();
            EVP_PKEY *rawKey = nullptr;
            if (EVP_PKEY_fromdata(fromCtx.get(), &rawKey, EVP_PKEY_PUBLIC_KEY, params) == 1 && rawKey != nullptr) {
                return EvpPkeyPtr(rawKey, &EVP_PKEY_free);
            }
        }
        errOut = QStringLiteral("failed to load raw 1184-byte ML-KEM-768 public key: %1").arg(lastOpenSslError());
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }

    BioPtr bio(BIO_new_mem_buf(pubPemOrRaw.constData(), static_cast<int>(pubPemOrRaw.size())), &BIO_free_all);
    if (!bio) {
        errOut = QStringLiteral("BIO_new_mem_buf failed: %1").arg(lastOpenSslError());
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey || EVP_PKEY_is_a(pkey.get(), "ML-KEM-768") != 1) {
        errOut = QStringLiteral("failed to parse ML-KEM-768 public key PEM: %1").arg(lastOpenSslError());
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    return pkey;
}

EvpPkeyPtr loadX25519PublicKey(const QByteArray &peerPubRawOrPem, QString &errOut) {
    if (peerPubRawOrPem.isEmpty()) {
        errOut = QStringLiteral("X25519 peer public key is empty");
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    ERR_clear_error();
    const bool looksPem = peerPubRawOrPem.contains("-----BEGIN");
    if (!looksPem && peerPubRawOrPem.size() == kX25519RawKeyBytes) {
        EvpPkeyPtr pkey(
            EVP_PKEY_new_raw_public_key(
                EVP_PKEY_X25519,
                nullptr,
                reinterpret_cast<const unsigned char *>(peerPubRawOrPem.constData()),
                static_cast<size_t>(peerPubRawOrPem.size())
            ),
            &EVP_PKEY_free
        );
        if (!pkey) {
            errOut = QStringLiteral("failed to load raw 32-byte X25519 public key: %1").arg(lastOpenSslError());
        }
        return pkey;
    }

    BioPtr bio(BIO_new_mem_buf(peerPubRawOrPem.constData(), static_cast<int>(peerPubRawOrPem.size())), &BIO_free_all);
    if (!bio) {
        errOut = QStringLiteral("BIO_new_mem_buf failed: %1").arg(lastOpenSslError());
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey || EVP_PKEY_is_a(pkey.get(), "X25519") != 1) {
        errOut = QStringLiteral("failed to parse X25519 public key PEM: %1").arg(lastOpenSslError());
        return EvpPkeyPtr(nullptr, &EVP_PKEY_free);
    }
    return pkey;
}

MlKem768KeypairPem serializeMlKem768Keypair(EVP_PKEY *pkey) {
    MlKem768KeypairPem result;
    SecretBioPtr privBio(BIO_new(BIO_s_mem()), &cleanseAndFreeBio);
    BioPtr pubBio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!privBio || !pubBio) {
        result.error = QStringLiteral("failed to allocate OpenSSL memory BIO");
        return result;
    }
    if (PEM_write_bio_PrivateKey(privBio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        result.error = QStringLiteral("PEM_write_bio_PrivateKey(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }
    if (PEM_write_bio_PUBKEY(pubBio.get(), pkey) != 1) {
        result.error = QStringLiteral("PEM_write_bio_PUBKEY(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }
    QString rawErr;
    if (!extractMlKem768RawPublicKey(pkey, result.rawPublicKey1184, rawErr)) {
        result.error = rawErr;
        return result;
    }
    result.privateKeyPem = bioToBytes(privBio.get());
    result.publicKeyPem = bioToBytes(pubBio.get());
    result.fingerprintSha256 = sha256Hex(result.publicKeyPem);
    if (result.privateKeyPem.isEmpty() || result.publicKeyPem.isEmpty()
        || result.rawPublicKey1184.size() != kMlKem768RawPubBytes) {
        cleanseByteArray(result.privateKeyPem);
        result.error = QStringLiteral("ML-KEM-768 key serialization produced invalid output");
        return result;
    }
    result.ok = true;
    return result;
}

X25519KeypairPem serializeX25519Keypair(EVP_PKEY *pkey) {
    X25519KeypairPem result;
    SecretBioPtr privBio(BIO_new(BIO_s_mem()), &cleanseAndFreeBio);
    BioPtr pubBio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!privBio || !pubBio) {
        result.error = QStringLiteral("failed to allocate OpenSSL memory BIO");
        return result;
    }
    if (PEM_write_bio_PrivateKey(privBio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        result.error = QStringLiteral("PEM_write_bio_PrivateKey(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }
    if (PEM_write_bio_PUBKEY(pubBio.get(), pkey) != 1) {
        result.error = QStringLiteral("PEM_write_bio_PUBKEY(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }
    QByteArray rawPriv(kX25519RawKeyBytes, Qt::Uninitialized);
    size_t privLen = static_cast<size_t>(kX25519RawKeyBytes);
    if (EVP_PKEY_get_raw_private_key(pkey, reinterpret_cast<unsigned char *>(rawPriv.data()), &privLen) != 1
        || privLen != static_cast<size_t>(kX25519RawKeyBytes)) {
        cleanseByteArray(rawPriv);
        result.error = QStringLiteral("EVP_PKEY_get_raw_private_key(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }
    QByteArray rawPub(kX25519RawKeyBytes, Qt::Uninitialized);
    size_t pubLen = static_cast<size_t>(kX25519RawKeyBytes);
    if (EVP_PKEY_get_raw_public_key(pkey, reinterpret_cast<unsigned char *>(rawPub.data()), &pubLen) != 1
        || pubLen != static_cast<size_t>(kX25519RawKeyBytes)) {
        cleanseByteArray(rawPriv);
        result.error = QStringLiteral("EVP_PKEY_get_raw_public_key(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }

    result.privateKeyPem = bioToBytes(privBio.get());
    result.publicKeyPem = bioToBytes(pubBio.get());
    result.rawPrivateKey32 = std::move(rawPriv);
    result.rawPublicKey32 = std::move(rawPub);
    if (result.privateKeyPem.isEmpty() || result.publicKeyPem.isEmpty()) {
        cleanseByteArray(result.privateKeyPem);
        cleanseByteArray(result.rawPrivateKey32);
        result.error = QStringLiteral("X25519 key serialization produced empty output");
        return result;
    }
    result.ok = true;
    return result;
}

KemEncapResult mlKem768EncapsulateImpl(const QByteArray &pubPemOrRaw, const QByteArray &ikme32) {
    KemEncapResult result;
    QString loadErr;
    EvpPkeyPtr pkey = loadMlKem768PublicKey(pubPemOrRaw, loadErr);
    if (!pkey) {
        result.error = loadErr;
        return result;
    }

    ERR_clear_error();
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr), &EVP_PKEY_CTX_free);
    if (!ctx) {
        result.error = QStringLiteral("EVP_PKEY_CTX_new_from_pkey(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }

    OSSL_PARAM params[2];
    OSSL_PARAM *paramsPtr = nullptr;
    if (!ikme32.isEmpty()) {
        if (ikme32.size() != 32) {
            result.error = QStringLiteral("ML-KEM-768 deterministic ikme must be 32 bytes");
            return result;
        }
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_KEM_PARAM_IKME,
            const_cast<char *>(ikme32.constData()),
            static_cast<size_t>(ikme32.size())
        );
        params[1] = OSSL_PARAM_construct_end();
        paramsPtr = params;
    }

    if (EVP_PKEY_encapsulate_init(ctx.get(), paramsPtr) != 1) {
        result.error = QStringLiteral("EVP_PKEY_encapsulate_init(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }

    size_t ctLen = 0;
    size_t ssLen = 0;
    if (EVP_PKEY_encapsulate(ctx.get(), nullptr, &ctLen, nullptr, &ssLen) != 1
        || ctLen != static_cast<size_t>(kMlKem768CiphertextBytes)
        || ssLen != static_cast<size_t>(kMlKem768SharedSecretBytes)) {
        result.error = QStringLiteral("EVP_PKEY_encapsulate size query failed: %1").arg(lastOpenSslError());
        return result;
    }

    QByteArray ct(static_cast<qsizetype>(ctLen), Qt::Uninitialized);
    QByteArray ss(static_cast<qsizetype>(ssLen), Qt::Uninitialized);
    if (EVP_PKEY_encapsulate(
            ctx.get(),
            reinterpret_cast<unsigned char *>(ct.data()),
            &ctLen,
            reinterpret_cast<unsigned char *>(ss.data()),
            &ssLen
        ) != 1
        || ctLen != static_cast<size_t>(kMlKem768CiphertextBytes)
        || ssLen != static_cast<size_t>(kMlKem768SharedSecretBytes)) {
        cleanseByteArray(ss);
        result.error = QStringLiteral("EVP_PKEY_encapsulate(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }

    result.ok = true;
    result.ciphertext = std::move(ct);
    result.sharedSecret = std::move(ss);
    return result;
}

} // namespace

SecretByteArrayGuard::~SecretByteArrayGuard() {
    if (buf) {
        cleanseByteArray(*buf);
    }
}

void cleanseByteArray(QByteArray &buf) {
    if (!buf.isEmpty()) {
        buf.detach();
        OPENSSL_cleanse(buf.data(), static_cast<size_t>(buf.size()));
        buf.clear();
    }
}

Ed25519KeyPairRaw::~Ed25519KeyPairRaw() {
    cleanseByteArray(seed32);
}

KeyPairPem::~KeyPairPem() {
    cleanseByteArray(privateKeyPem);
}

MlKem768KeypairPem::~MlKem768KeypairPem() {
    cleanseByteArray(privateKeyPem);
}

KemEncapResult::~KemEncapResult() {
    cleanseByteArray(sharedSecret);
}

KemDecapResult::~KemDecapResult() {
    cleanseByteArray(sharedSecret);
}

X25519KeypairPem::~X25519KeypairPem() {
    cleanseByteArray(privateKeyPem);
    cleanseByteArray(rawPrivateKey32);
}

QByteArray sha256(const QByteArray &data) {
    static constexpr unsigned char kEmpty = 0;
    const void *ptr = data.isEmpty() ? static_cast<const void *>(&kEmpty) : static_cast<const void *>(data.constData());
    unsigned char out[32] = {};
    size_t outLen = 0;
    if (EVP_Q_digest(nullptr, "SHA256", nullptr, ptr, static_cast<size_t>(data.size()), out, &outLen) != 1
        || outLen != 32) {
        OPENSSL_cleanse(out, sizeof(out));
        throw std::runtime_error(QStringLiteral("EVP_Q_digest SHA256 failed: %1").arg(lastOpenSslError()).toStdString());
    }
    QByteArray digest(reinterpret_cast<const char *>(out), 32);
    OPENSSL_cleanse(out, sizeof(out));
    return digest;
}

QString sha256Hex(const QByteArray &data) {
    return QString::fromLatin1(sha256(data).toHex());
}

QByteArray sha3_256(const QByteArray &data) {
    static constexpr unsigned char kEmpty = 0;
    const void *ptr = data.isEmpty() ? static_cast<const void *>(&kEmpty) : static_cast<const void *>(data.constData());
    unsigned char out[32] = {};
    size_t outLen = 0;
    if (EVP_Q_digest(nullptr, "SHA3-256", nullptr, ptr, static_cast<size_t>(data.size()), out, &outLen) != 1
        || outLen != 32) {
        OPENSSL_cleanse(out, sizeof(out));
        throw std::runtime_error(QStringLiteral("EVP_Q_digest SHA3-256 failed: %1").arg(lastOpenSslError()).toStdString());
    }
    QByteArray digest(reinterpret_cast<const char *>(out), 32);
    OPENSSL_cleanse(out, sizeof(out));
    return digest;
}

QString sha3_256Hex(const QByteArray &data) {
    return QString::fromLatin1(sha3_256(data).toHex());
}

QByteArray shake256(const QByteArray &data, int outLen) {
    if (outLen <= 0 || outLen > 65536) {
        throw std::invalid_argument("shake256 outLen must be in 1..65536");
    }
    ERR_clear_error();
    EvpMdPtr md(EVP_MD_fetch(nullptr, "SHAKE256", nullptr), &EVP_MD_free);
    if (!md) {
        throw std::runtime_error(QStringLiteral("EVP_MD_fetch(SHAKE256) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex2(ctx.get(), md.get(), nullptr) != 1) {
        throw std::runtime_error(QStringLiteral("SHAKE256 init failed: %1").arg(lastOpenSslError()).toStdString());
    }
    static constexpr unsigned char kEmpty = 0;
    const void *ptr = data.isEmpty() ? static_cast<const void *>(&kEmpty) : static_cast<const void *>(data.constData());
    if (EVP_DigestUpdate(ctx.get(), ptr, static_cast<size_t>(data.size())) != 1) {
        throw std::runtime_error(QStringLiteral("SHAKE256 update failed: %1").arg(lastOpenSslError()).toStdString());
    }
    QByteArray out(outLen, Qt::Uninitialized);
    if (EVP_DigestFinalXOF(ctx.get(), reinterpret_cast<unsigned char *>(out.data()), static_cast<size_t>(outLen)) != 1) {
        cleanseByteArray(out);
        throw std::runtime_error(QStringLiteral("SHAKE256 finalXOF failed: %1").arg(lastOpenSslError()).toStdString());
    }
    return out;
}

QByteArray hmacSha256(const QByteArray &secret, const QByteArray &msg) {
    static constexpr unsigned char kEmpty = 0;
    const void *keyPtr = secret.isEmpty() ? static_cast<const void *>(&kEmpty) : static_cast<const void *>(secret.constData());
    const unsigned char *msgPtr = msg.isEmpty() ? &kEmpty : reinterpret_cast<const unsigned char *>(msg.constData());
    unsigned char out[EVP_MAX_MD_SIZE] = {};
    size_t outLen = 0;
    if (EVP_Q_mac(
            nullptr, "HMAC", nullptr, "SHA256", nullptr,
            keyPtr, static_cast<size_t>(secret.size()),
            msgPtr, static_cast<size_t>(msg.size()),
            out, sizeof(out), &outLen
        ) == nullptr) {
        throw std::runtime_error(QStringLiteral("EVP_Q_mac HMAC-SHA256 failed: %1").arg(lastOpenSslError()).toStdString());
    }
    return QByteArray(reinterpret_cast<const char *>(out), static_cast<qsizetype>(outLen));
}

QByteArray hkdfSha256(const QByteArray &ikm, const QByteArray &salt, const QByteArray &info, int outLen) {
    if (ikm.isEmpty()) {
        throw std::invalid_argument("hkdfSha256 requires non-empty input key material");
    }
    if (outLen <= 0 || outLen > 255 * 32) {
        throw std::invalid_argument("hkdfSha256 outLen must be in 1..8160");
    }

    ERR_clear_error();
    using EvpKdfPtr = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
    using EvpKdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

    EvpKdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), &EVP_KDF_free);
    if (!kdf) {
        throw std::runtime_error(QStringLiteral("EVP_KDF_fetch(HKDF) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    EvpKdfCtxPtr kctx(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
    if (!kctx) {
        throw std::runtime_error("EVP_KDF_CTX_new failed");
    }

    static constexpr unsigned char kEmpty = 0;
    const unsigned char *saltPtr = salt.isEmpty() ? &kEmpty : reinterpret_cast<const unsigned char *>(salt.constData());
    const unsigned char *infoPtr = info.isEmpty() ? &kEmpty : reinterpret_cast<const unsigned char *>(info.constData());

    char digestName[] = "SHA256";
    OSSL_PARAM params[5];
    int idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string("digest", digestName, 0);
    params[idx++] = OSSL_PARAM_construct_octet_string("key", const_cast<char *>(ikm.constData()), static_cast<size_t>(ikm.size()));
    params[idx++] = OSSL_PARAM_construct_octet_string("salt", const_cast<unsigned char *>(saltPtr), static_cast<size_t>(salt.size()));
    params[idx++] = OSSL_PARAM_construct_octet_string("info", const_cast<unsigned char *>(infoPtr), static_cast<size_t>(info.size()));
    params[idx++] = OSSL_PARAM_construct_end();

    QByteArray out(outLen, Qt::Uninitialized);
    if (EVP_KDF_derive(kctx.get(), reinterpret_cast<unsigned char *>(out.data()), static_cast<size_t>(outLen), params) != 1) {
        cleanseByteArray(out);
        throw std::runtime_error(QStringLiteral("EVP_KDF_derive(HKDF-SHA256) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    return out;
}

QByteArray randomBytes(int count) {
    if (count <= 0) {
        return {};
    }
    QByteArray out(count, Qt::Uninitialized);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(out.data()), count) != 1) {
        throw std::runtime_error(QStringLiteral("RAND_bytes failed: %1").arg(lastOpenSslError()).toStdString());
    }
    return out;
}

bool constantTimeEquals(const QByteArray &a, const QByteArray &b) {
    if (a.size() != b.size()) {
        return false;
    }
    if (a.isEmpty()) {
        return true;
    }
    return CRYPTO_memcmp(a.constData(), b.constData(), static_cast<size_t>(a.size())) == 0;
}

bool isLowerHex64(const QString &s) {
    if (s.size() != 64) {
        return false;
    }
    for (const QChar ch : s) {
        const ushort u = ch.unicode();
        if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f'))) {
            return false;
        }
    }
    return true;
}

AesGcmParts encryptAes256GcmParts(
    const QByteArray &key32,
    const QByteArray &plaintext,
    const QByteArray &aad,
    const QByteArray &explicitNonce12
) {
    AesGcmParts res;
    if (key32.size() != 32) {
        res.error = QStringLiteral("AES-256-GCM requires a 32-byte key");
        return res;
    }
    constexpr int kNonceLen = 12;
    constexpr int kTagLen = 16;

    QByteArray nonce;
    if (explicitNonce12.isEmpty()) {
        nonce = randomBytes(kNonceLen);
    } else {
        if (explicitNonce12.size() != kNonceLen) {
            res.error = QStringLiteral("AES-256-GCM explicit nonce must be 12 bytes");
            return res;
        }
        nonce = explicitNonce12;
    }

    ERR_clear_error();
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        res.error = QStringLiteral("EVP_CIPHER_CTX_new failed");
        return res;
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1
        || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kNonceLen, nullptr) != 1
        || EVP_EncryptInit_ex(
               ctx.get(),
               nullptr,
               nullptr,
               reinterpret_cast<const unsigned char *>(key32.constData()),
               reinterpret_cast<const unsigned char *>(nonce.constData())
           ) != 1) {
        res.error = QStringLiteral("AES-256-GCM init failed: %1").arg(lastOpenSslError());
        return res;
    }

    int len = 0;
    if (!aad.isEmpty()) {
        if (EVP_EncryptUpdate(
                ctx.get(),
                nullptr,
                &len,
                reinterpret_cast<const unsigned char *>(aad.constData()),
                static_cast<int>(aad.size())
            ) != 1) {
            res.error = QStringLiteral("AES-256-GCM AAD failed: %1").arg(lastOpenSslError());
            return res;
        }
    }

    QByteArray ciphertext(plaintext.size(), Qt::Uninitialized);
    int totalCt = 0;
    if (!plaintext.isEmpty()) {
        if (EVP_EncryptUpdate(
                ctx.get(),
                reinterpret_cast<unsigned char *>(ciphertext.data()),
                &len,
                reinterpret_cast<const unsigned char *>(plaintext.constData()),
                static_cast<int>(plaintext.size())
            ) != 1) {
            res.error = QStringLiteral("AES-256-GCM encrypt failed: %1").arg(lastOpenSslError());
            return res;
        }
        totalCt += len;
    }

    unsigned char finalBuf[16] = {};
    if (EVP_EncryptFinal_ex(ctx.get(), finalBuf, &len) != 1) {
        res.error = QStringLiteral("AES-256-GCM final failed: %1").arg(lastOpenSslError());
        return res;
    }
    if (len > 0) {
        ciphertext.resize(totalCt + len);
        std::memcpy(ciphertext.data() + totalCt, finalBuf, static_cast<size_t>(len));
    } else {
        ciphertext.resize(totalCt);
    }

    QByteArray tag(kTagLen, Qt::Uninitialized);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, kTagLen, tag.data()) != 1) {
        res.error = QStringLiteral("AES-256-GCM tag failed: %1").arg(lastOpenSslError());
        return res;
    }

    res.ok = true;
    res.nonce12 = std::move(nonce);
    res.ciphertext = std::move(ciphertext);
    res.tag16 = std::move(tag);
    return res;
}

std::optional<QByteArray> decryptAes256GcmParts(
    const QByteArray &key32,
    const QByteArray &nonce12,
    const QByteArray &ciphertext,
    const QByteArray &tag16,
    const QByteArray &aad,
    QString *errorOut
) {
    if (errorOut) {
        errorOut->clear();
    }
    constexpr int kNonceLen = 12;
    constexpr int kTagLen = 16;
    if (key32.size() != 32 || nonce12.size() != kNonceLen || tag16.size() != kTagLen) {
        if (errorOut) {
            *errorOut = QStringLiteral("invalid AES-256-GCM key/nonce/tag size");
        }
        return std::nullopt;
    }

    ERR_clear_error();
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        if (errorOut) {
            *errorOut = QStringLiteral("EVP_CIPHER_CTX_new failed");
        }
        return std::nullopt;
    }

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1
        || EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kNonceLen, nullptr) != 1
        || EVP_DecryptInit_ex(
               ctx.get(),
               nullptr,
               nullptr,
               reinterpret_cast<const unsigned char *>(key32.constData()),
               reinterpret_cast<const unsigned char *>(nonce12.constData())
           ) != 1) {
        if (errorOut) {
            *errorOut = QStringLiteral("AES-256-GCM decrypt init failed: %1").arg(lastOpenSslError());
        }
        return std::nullopt;
    }

    int len = 0;
    if (!aad.isEmpty()) {
        if (EVP_DecryptUpdate(
                ctx.get(),
                nullptr,
                &len,
                reinterpret_cast<const unsigned char *>(aad.constData()),
                static_cast<int>(aad.size())
            ) != 1) {
            if (errorOut) {
                *errorOut = QStringLiteral("AES-256-GCM AAD verification failed: %1").arg(lastOpenSslError());
            }
            return std::nullopt;
        }
    }

    QByteArray plaintext(ciphertext.size(), Qt::Uninitialized);
    SecretByteArrayGuard ptGuard(plaintext);
    int totalPt = 0;
    if (!ciphertext.isEmpty()) {
        if (EVP_DecryptUpdate(
                ctx.get(),
                reinterpret_cast<unsigned char *>(plaintext.data()),
                &len,
                reinterpret_cast<const unsigned char *>(ciphertext.constData()),
                static_cast<int>(ciphertext.size())
            ) != 1) {
            if (errorOut) {
                *errorOut = QStringLiteral("AES-256-GCM decrypt failed: %1").arg(lastOpenSslError());
            }
            return std::nullopt;
        }
        totalPt += len;
    }

    unsigned char tagBuf[kTagLen] = {};
    std::memcpy(tagBuf, tag16.constData(), kTagLen);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kTagLen, tagBuf) != 1) {
        if (errorOut) {
            *errorOut = QStringLiteral("AES-256-GCM set tag failed: %1").arg(lastOpenSslError());
        }
        return std::nullopt;
    }

    unsigned char finalBuf[16] = {};
    if (EVP_DecryptFinal_ex(ctx.get(), finalBuf, &len) != 1) {
        OPENSSL_cleanse(finalBuf, sizeof(finalBuf));
        ERR_clear_error();
        if (errorOut) {
            *errorOut = QStringLiteral("AES-256-GCM authentication failed");
        }
        return std::nullopt;
    }
    if (len > 0) {
        plaintext.resize(totalPt + len);
        std::memcpy(plaintext.data() + totalPt, finalBuf, static_cast<size_t>(len));
    } else {
        plaintext.resize(totalPt);
    }
    OPENSSL_cleanse(finalBuf, sizeof(finalBuf));

    QByteArray out = std::move(plaintext);
    plaintext.clear();
    return out;
}

QByteArray ed25519PublicFromSeed(const QByteArray &seed32) {
    if (seed32.size() != 32) {
        throw std::invalid_argument("ed25519PublicFromSeed requires a 32-byte seed");
    }
    ERR_clear_error();
    EvpPkeyPtr pkey(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            reinterpret_cast<const unsigned char *>(seed32.constData()),
            32
        ),
        &EVP_PKEY_free
    );
    if (!pkey) {
        throw std::runtime_error(QStringLiteral("EVP_PKEY_new_raw_private_key(ED25519) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    QByteArray pub(32, Qt::Uninitialized);
    size_t pubLen = 32;
    if (EVP_PKEY_get_raw_public_key(pkey.get(), reinterpret_cast<unsigned char *>(pub.data()), &pubLen) != 1 || pubLen != 32) {
        throw std::runtime_error(QStringLiteral("EVP_PKEY_get_raw_public_key(ED25519) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    return pub;
}

Ed25519KeyPairRaw generateEd25519KeypairRaw() {
    Ed25519KeyPairRaw kp;
    kp.seed32 = randomBytes(32);
    kp.pubkey32 = ed25519PublicFromSeed(kp.seed32);
    kp.pubkeyB64 = QString::fromLatin1(kp.pubkey32.toBase64());
    return kp;
}

QByteArray signEd25519Raw(const QByteArray &seed32, const QByteArray &data) {
    if (seed32.size() != 32) {
        throw std::invalid_argument("signEd25519Raw requires a 32-byte seed");
    }
    ERR_clear_error();
    EvpPkeyPtr pkey(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            reinterpret_cast<const unsigned char *>(seed32.constData()),
            32
        ),
        &EVP_PKEY_free
    );
    if (!pkey) {
        throw std::runtime_error(QStringLiteral("EVP_PKEY_new_raw_private_key(ED25519) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    EvpMdCtxPtr mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mctx || EVP_DigestSignInit(mctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        throw std::runtime_error(QStringLiteral("EVP_DigestSignInit(ED25519) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    static constexpr unsigned char kEmptyByte = 0;
    const unsigned char *tbs = data.isEmpty() ? &kEmptyByte : reinterpret_cast<const unsigned char *>(data.constData());
    QByteArray sig(64, Qt::Uninitialized);
    size_t sigLen = 64;
    if (EVP_DigestSign(mctx.get(), reinterpret_cast<unsigned char *>(sig.data()), &sigLen, tbs, static_cast<size_t>(data.size())) != 1
        || sigLen != 64) {
        throw std::runtime_error(QStringLiteral("EVP_DigestSign(ED25519) failed: %1").arg(lastOpenSslError()).toStdString());
    }
    return sig;
}

bool verifyEd25519Raw(const QByteArray &pubkey32, const QByteArray &data, const QByteArray &sig64) {
    if (pubkey32.size() != 32 || sig64.size() != 64) {
        return false;
    }
    ERR_clear_error();
    EvpPkeyPtr pkey(
        EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519,
            nullptr,
            reinterpret_cast<const unsigned char *>(pubkey32.constData()),
            32
        ),
        &EVP_PKEY_free
    );
    if (!pkey) {
        ERR_clear_error();
        return false;
    }
    EvpMdCtxPtr mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mctx || EVP_DigestVerifyInit(mctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        ERR_clear_error();
        return false;
    }
    static constexpr unsigned char kEmptyByte = 0;
    const unsigned char *tbs = data.isEmpty() ? &kEmptyByte : reinterpret_cast<const unsigned char *>(data.constData());
    const int rc = EVP_DigestVerify(
        mctx.get(),
        reinterpret_cast<const unsigned char *>(sig64.constData()),
        64,
        tbs,
        static_cast<size_t>(data.size())
    );
    ERR_clear_error();
    return rc == 1;
}

KeyPairPem generateMlDsa65KeypairPem() {
    KeyPairPem result;
    result.algorithm = QStringLiteral("ML-DSA-65");
    ERR_clear_error();
    EvpPkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"), &EVP_PKEY_free);
    if (!pkey) {
        result.error = QStringLiteral("ML-DSA-65 keygen failed: %1").arg(lastOpenSslError());
        return result;
    }
    SecretBioPtr privBio(BIO_new(BIO_s_mem()), &cleanseAndFreeBio);
    BioPtr pubBio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!privBio || !pubBio) {
        result.error = QStringLiteral("failed to allocate OpenSSL memory BIO");
        return result;
    }
    if (PEM_write_bio_PrivateKey(privBio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        result.error = QStringLiteral("PEM_write_bio_PrivateKey failed: %1").arg(lastOpenSslError());
        return result;
    }
    if (PEM_write_bio_PUBKEY(pubBio.get(), pkey.get()) != 1) {
        result.error = QStringLiteral("PEM_write_bio_PUBKEY failed: %1").arg(lastOpenSslError());
        return result;
    }
    result.privateKeyPem = bioToBytes(privBio.get());
    result.publicKeyPem = bioToBytes(pubBio.get());
    result.fingerprintSha256 = sha256Hex(result.publicKeyPem);
    result.ok = !result.privateKeyPem.isEmpty() && !result.publicKeyPem.isEmpty();
    return result;
}

QByteArray signMlDsa65Pem(const QByteArray &privPemBytes, const QByteArray &data) {
    if (isAllAsciiWhitespace(privPemBytes)) {
        throw std::invalid_argument("ML-DSA-65 private key PEM must not be empty");
    }
    ERR_clear_error();
    BioPtr bio(BIO_new_mem_buf(privPemBytes.constData(), static_cast<int>(privPemBytes.size())), &BIO_free_all);
    if (!bio) {
        throw std::runtime_error("BIO_new_mem_buf failed");
    }
    EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey || EVP_PKEY_is_a(pkey.get(), "ML-DSA-65") != 1) {
        throw std::runtime_error(QStringLiteral("invalid ML-DSA-65 private key PEM: %1").arg(lastOpenSslError()).toStdString());
    }
    EvpMdCtxPtr mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mctx || EVP_DigestSignInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1) {
        throw std::runtime_error(QStringLiteral("EVP_DigestSignInit_ex failed: %1").arg(lastOpenSslError()).toStdString());
    }
    static constexpr unsigned char kEmptyByte = 0;
    const unsigned char *tbs = data.isEmpty() ? &kEmptyByte : reinterpret_cast<const unsigned char *>(data.constData());
    size_t sigLen = 0;
    if (EVP_DigestSign(mctx.get(), nullptr, &sigLen, tbs, static_cast<size_t>(data.size())) != 1 || sigLen == 0) {
        throw std::runtime_error(QStringLiteral("EVP_DigestSign size query failed: %1").arg(lastOpenSslError()).toStdString());
    }
    QByteArray sig(static_cast<qsizetype>(sigLen), Qt::Uninitialized);
    if (EVP_DigestSign(mctx.get(), reinterpret_cast<unsigned char *>(sig.data()), &sigLen, tbs, static_cast<size_t>(data.size())) != 1) {
        throw std::runtime_error(QStringLiteral("EVP_DigestSign failed: %1").arg(lastOpenSslError()).toStdString());
    }
    sig.resize(static_cast<qsizetype>(sigLen));
    return sig;
}

bool verifyMlDsa65Pem(const QByteArray &pubPemBytes, const QByteArray &data, const QByteArray &sig) {
    if (pubPemBytes.trimmed().isEmpty() || sig.isEmpty()) {
        return false;
    }
    ERR_clear_error();
    BioPtr bio(BIO_new_mem_buf(pubPemBytes.constData(), static_cast<int>(pubPemBytes.size())), &BIO_free_all);
    if (!bio) {
        return false;
    }
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey || EVP_PKEY_is_a(pkey.get(), "ML-DSA-65") != 1) {
        ERR_clear_error();
        return false;
    }
    EvpMdCtxPtr mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mctx || EVP_DigestVerifyInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1) {
        ERR_clear_error();
        return false;
    }
    static constexpr unsigned char kEmptyByte = 0;
    const unsigned char *tbs = data.isEmpty() ? &kEmptyByte : reinterpret_cast<const unsigned char *>(data.constData());
    const int rc = EVP_DigestVerify(
        mctx.get(),
        reinterpret_cast<const unsigned char *>(sig.constData()),
        static_cast<size_t>(sig.size()),
        tbs,
        static_cast<size_t>(data.size())
    );
    ERR_clear_error();
    return rc == 1;
}

QString mlDsa65FingerprintSha256(const QByteArray &pubPemBytes) {
    if (pubPemBytes.trimmed().isEmpty()) {
        return {};
    }
    return sha256Hex(pubPemBytes);
}

MlKem768KeypairPem generateMlKem768KeypairPem() {
    MlKem768KeypairPem result;
    ERR_clear_error();
    EvpPkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768"), &EVP_PKEY_free);
    if (!pkey) {
        result.error = QStringLiteral("ML-KEM-768 keygen failed: %1").arg(lastOpenSslError());
        return result;
    }
    return serializeMlKem768Keypair(pkey.get());
}

MlKem768KeypairPem generateMlKem768KeypairFromSeed64(const QByteArray &seed64) {
    MlKem768KeypairPem result;
    if (seed64.size() != 64) {
        result.error = QStringLiteral("ML-KEM-768 seed must be 64 bytes");
        return result;
    }
    ERR_clear_error();
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
        result.error = QStringLiteral("ML-KEM-768 keygen init failed: %1").arg(lastOpenSslError());
        return result;
    }
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_ML_KEM_SEED,
        const_cast<char *>(seed64.constData()),
        static_cast<size_t>(seed64.size())
    );
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(ctx.get(), params) != 1) {
        result.error = QStringLiteral("ML-KEM-768 set seed failed: %1").arg(lastOpenSslError());
        return result;
    }
    EVP_PKEY *rawPkey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &rawPkey) != 1 || !rawPkey) {
        result.error = QStringLiteral("ML-KEM-768 seeded keygen failed: %1").arg(lastOpenSslError());
        return result;
    }
    EvpPkeyPtr pkey(rawPkey, &EVP_PKEY_free);
    return serializeMlKem768Keypair(pkey.get());
}

QByteArray mlKem768RawPublicKeyFromPem(const QByteArray &pubPem, QString *errorOut) {
    if (errorOut) {
        errorOut->clear();
    }
    if (pubPem.trimmed().isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("ML-KEM-768 public key PEM is empty");
        }
        return {};
    }
    ERR_clear_error();
    BioPtr bio(BIO_new_mem_buf(pubPem.constData(), static_cast<int>(pubPem.size())), &BIO_free_all);
    if (!bio) {
        if (errorOut) {
            *errorOut = QStringLiteral("BIO_new_mem_buf failed");
        }
        return {};
    }
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey) {
        if (errorOut) {
            *errorOut = QStringLiteral("failed to parse ML-KEM-768 public key PEM: %1").arg(lastOpenSslError());
        }
        return {};
    }
    QByteArray raw;
    QString err;
    if (!extractMlKem768RawPublicKey(pkey.get(), raw, err)) {
        if (errorOut) {
            *errorOut = err;
        }
        return {};
    }
    return raw;
}

KemEncapResult mlKem768Encapsulate(const QByteArray &pubPemOrRaw) {
    return mlKem768EncapsulateImpl(pubPemOrRaw, {});
}

KemEncapResult mlKem768EncapsulateDeterministic(const QByteArray &pubPemOrRaw, const QByteArray &ikme32) {
    return mlKem768EncapsulateImpl(pubPemOrRaw, ikme32);
}

KemDecapResult mlKem768Decapsulate(const QByteArray &privPem, const QByteArray &ciphertext1088) {
    KemDecapResult result;
    if (isAllAsciiWhitespace(privPem)) {
        result.error = QStringLiteral("ML-KEM-768 private key PEM is empty");
        return result;
    }
    if (ciphertext1088.size() != kMlKem768CiphertextBytes) {
        result.error = QStringLiteral("ML-KEM-768 ciphertext must be 1088 bytes");
        return result;
    }

    ERR_clear_error();
    BioPtr bio(BIO_new_mem_buf(privPem.constData(), static_cast<int>(privPem.size())), &BIO_free_all);
    if (!bio) {
        result.error = QStringLiteral("BIO_new_mem_buf failed");
        return result;
    }
    EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    if (!pkey || EVP_PKEY_is_a(pkey.get(), "ML-KEM-768") != 1) {
        result.error = QStringLiteral("invalid ML-KEM-768 private key PEM: %1").arg(lastOpenSslError());
        return result;
    }

    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) != 1) {
        result.error = QStringLiteral("EVP_PKEY_decapsulate_init(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }

    size_t ssLen = 0;
    if (EVP_PKEY_decapsulate(
            ctx.get(),
            nullptr,
            &ssLen,
            reinterpret_cast<const unsigned char *>(ciphertext1088.constData()),
            static_cast<size_t>(ciphertext1088.size())
        ) != 1 || ssLen != static_cast<size_t>(kMlKem768SharedSecretBytes)) {
        result.error = QStringLiteral("EVP_PKEY_decapsulate size query failed: %1").arg(lastOpenSslError());
        return result;
    }

    QByteArray ss(static_cast<qsizetype>(ssLen), Qt::Uninitialized);
    if (EVP_PKEY_decapsulate(
            ctx.get(),
            reinterpret_cast<unsigned char *>(ss.data()),
            &ssLen,
            reinterpret_cast<const unsigned char *>(ciphertext1088.constData()),
            static_cast<size_t>(ciphertext1088.size())
        ) != 1 || ssLen != static_cast<size_t>(kMlKem768SharedSecretBytes)) {
        cleanseByteArray(ss);
        result.error = QStringLiteral("EVP_PKEY_decapsulate(ML-KEM-768) failed: %1").arg(lastOpenSslError());
        return result;
    }

    result.ok = true;
    result.sharedSecret = std::move(ss);
    return result;
}

X25519KeypairPem generateX25519KeypairPem() {
    X25519KeypairPem result;
    ERR_clear_error();
    EvpPkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), &EVP_PKEY_free);
    if (!pkey) {
        result.error = QStringLiteral("X25519 keygen failed: %1").arg(lastOpenSslError());
        return result;
    }
    return serializeX25519Keypair(pkey.get());
}

X25519KeypairPem x25519KeypairFromRawPrivate32(const QByteArray &rawPriv32) {
    X25519KeypairPem result;
    if (rawPriv32.size() != kX25519RawKeyBytes) {
        result.error = QStringLiteral("X25519 raw private key must be 32 bytes");
        return result;
    }
    ERR_clear_error();
    EvpPkeyPtr pkey(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_X25519,
            nullptr,
            reinterpret_cast<const unsigned char *>(rawPriv32.constData()),
            static_cast<size_t>(rawPriv32.size())
        ),
        &EVP_PKEY_free
    );
    if (!pkey) {
        result.error = QStringLiteral("EVP_PKEY_new_raw_private_key(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }
    return serializeX25519Keypair(pkey.get());
}

KemDecapResult x25519DeriveSharedSecret(const QByteArray &privPemOrRaw32, const QByteArray &peerPubRawOrPem) {
    KemDecapResult result;
    if (privPemOrRaw32.isEmpty()) {
        result.error = QStringLiteral("X25519 private key is empty");
        return result;
    }
    ERR_clear_error();

    EvpPkeyPtr privKey(nullptr, &EVP_PKEY_free);
    if (!privPemOrRaw32.contains("-----BEGIN") && privPemOrRaw32.size() == kX25519RawKeyBytes) {
        privKey.reset(EVP_PKEY_new_raw_private_key(
            EVP_PKEY_X25519,
            nullptr,
            reinterpret_cast<const unsigned char *>(privPemOrRaw32.constData()),
            static_cast<size_t>(privPemOrRaw32.size())
        ));
    } else {
        if (isAllAsciiWhitespace(privPemOrRaw32)) {
            result.error = QStringLiteral("X25519 private key PEM is empty");
            return result;
        }
        BioPtr privBio(BIO_new_mem_buf(privPemOrRaw32.constData(), static_cast<int>(privPemOrRaw32.size())), &BIO_free_all);
        if (privBio) {
            privKey.reset(PEM_read_bio_PrivateKey(privBio.get(), nullptr, nullptr, nullptr));
        }
    }
    if (!privKey || EVP_PKEY_is_a(privKey.get(), "X25519") != 1) {
        result.error = QStringLiteral("invalid X25519 private key: %1").arg(lastOpenSslError());
        return result;
    }

    QString peerErr;
    EvpPkeyPtr peerKey = loadX25519PublicKey(peerPubRawOrPem, peerErr);
    if (!peerKey) {
        result.error = peerErr;
        return result;
    }

    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, privKey.get(), nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peerKey.get()) != 1) {
        result.error = QStringLiteral("EVP_PKEY_derive setup(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }

    size_t ssLen = 0;
    if (EVP_PKEY_derive(ctx.get(), nullptr, &ssLen) != 1 || ssLen != static_cast<size_t>(kX25519RawKeyBytes)) {
        result.error = QStringLiteral("EVP_PKEY_derive size query failed: %1").arg(lastOpenSslError());
        return result;
    }

    QByteArray ss(static_cast<qsizetype>(ssLen), Qt::Uninitialized);
    if (EVP_PKEY_derive(ctx.get(), reinterpret_cast<unsigned char *>(ss.data()), &ssLen) != 1
        || ssLen != static_cast<size_t>(kX25519RawKeyBytes)) {
        cleanseByteArray(ss);
        result.error = QStringLiteral("EVP_PKEY_derive(X25519) failed: %1").arg(lastOpenSslError());
        return result;
    }

    // RFC 7748 Section 6.1: constant-time rejection of all-zero shared secret.
    unsigned char acc = 0;
    for (qsizetype i = 0; i < ss.size(); ++i) {
        acc |= static_cast<unsigned char>(ss.at(i));
    }
    if (acc == 0) {
        cleanseByteArray(ss);
        result.error = QStringLiteral("X25519 derived all-zero shared secret (low-order peer point)");
        return result;
    }

    result.ok = true;
    result.sharedSecret = std::move(ss);
    return result;
}

} // namespace OmarchyKit::Crypto
