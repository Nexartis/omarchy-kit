// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/device_identity.hpp"

#include "omarchy_kit/core/app_identity.hpp"
#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"
#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QDir>
#include <QFile>

#include <cerrno>
#include <openssl/crypto.h>
#include <sys/stat.h>

namespace OmarchyKit::Crypto {

namespace {

namespace FsUtil = OmarchyKit::Core::FsUtil;

} // namespace

DeviceIdentity::DeviceIdentity(const QString &storageDir, bool enableMlDsa65) {
    const QString baseDir = storageDir.trimmed().isEmpty()
        ? FsUtil::xdgDataDir(OmarchyKit::Core::AppIdentity{}.appId)
        : QDir::cleanPath(storageDir.trimmed());
    storageDir_ = baseDir;
    edKeyPath_ = baseDir + QStringLiteral("/device.key");
    mlDsaPrivPath_ = baseDir + QStringLiteral("/device.mldsa65.key.pem");
    mlDsaPubPath_ = baseDir + QStringLiteral("/device.mldsa65.pub.pem");

    if (!FsUtil::ensurePrivateDir0700(baseDir)) {
        return;
    }
    if (!loadOrGenerateEd25519()) {
        cleanse();
        return;
    }
    if (enableMlDsa65) {
        if (!loadOrGenerateMlDsa65()) {
            cleanseByteArray(mlDsa65PrivPem_);
            mlDsa65PubPem_.clear();
            mlDsa65PubFingerprint_.clear();
        }
    }
}

DeviceIdentity::~DeviceIdentity() {
    cleanse();
}

DeviceIdentity::DeviceIdentity(DeviceIdentity &&other) noexcept
    : storageDir_(std::move(other.storageDir_)),
      edKeyPath_(std::move(other.edKeyPath_)),
      mlDsaPrivPath_(std::move(other.mlDsaPrivPath_)),
      mlDsaPubPath_(std::move(other.mlDsaPubPath_)),
      edSeed32_(std::move(other.edSeed32_)),
      edPubKey32_(std::move(other.edPubKey32_)),
      mlDsa65PrivPem_(std::move(other.mlDsa65PrivPem_)),
      mlDsa65PubPem_(std::move(other.mlDsa65PubPem_)),
      mlDsa65PubFingerprint_(std::move(other.mlDsa65PubFingerprint_)) {}

DeviceIdentity &DeviceIdentity::operator=(DeviceIdentity &&other) noexcept {
    if (this != &other) {
        cleanse();
        storageDir_ = std::move(other.storageDir_);
        edKeyPath_ = std::move(other.edKeyPath_);
        mlDsaPrivPath_ = std::move(other.mlDsaPrivPath_);
        mlDsaPubPath_ = std::move(other.mlDsaPubPath_);
        edSeed32_ = std::move(other.edSeed32_);
        edPubKey32_ = std::move(other.edPubKey32_);
        mlDsa65PrivPem_ = std::move(other.mlDsa65PrivPem_);
        mlDsa65PubPem_ = std::move(other.mlDsa65PubPem_);
        mlDsa65PubFingerprint_ = std::move(other.mlDsa65PubFingerprint_);
    }
    return *this;
}

void DeviceIdentity::cleanse() {
    cleanseByteArray(edSeed32_);
    cleanseByteArray(mlDsa65PrivPem_);
    edPubKey32_.clear();
    mlDsa65PubPem_.clear();
    mlDsa65PubFingerprint_.clear();
}

QString DeviceIdentity::toBase64Url(const QByteArray &bytes) {
    return QString::fromLatin1(bytes.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QByteArray DeviceIdentity::fromBase64Url(const QString &encoded) {
    if (encoded.isEmpty()) {
        return {};
    }
    const auto decoded = QByteArray::fromBase64Encoding(
        encoded.toLatin1(),
        QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors
    );
    return decoded ? decoded.decoded : QByteArray();
}

bool DeviceIdentity::loadOrGenerateEd25519() {
    struct stat st {};
    if (::lstat(QFile::encodeName(edKeyPath_).constData(), &st) == 0) {
        // Key exists: fail closed on loose permissions, symlink, foreign owner, or malformed seed.
        const std::optional<QByteArray> raw = FsUtil::readOwnedFileStrict(
            edKeyPath_,
            /*requireOwnerOnlyMode=*/true,
            4096
        );
        if (!raw.has_value()) {
            return false;
        }
        QByteArray seed = fromBase64Url(QString::fromUtf8(*raw).trimmed());
        SecretByteArrayGuard seedGuard(seed);
        if (seed.size() != 32) {
            return false;
        }
        try {
            edPubKey32_ = ed25519PublicFromSeed(seed);
        } catch (...) {
            return false;
        }
        edSeed32_ = std::move(seed);
        return edPubKey32_.size() == 32;
    }

    if (errno != ENOENT) {
        return false;
    }

    Ed25519KeyPairRaw kp = generateEd25519KeypairRaw();
    if (kp.seed32.size() != 32 || kp.pubkey32.size() != 32) {
        return false;
    }
    QByteArray encoded = toBase64Url(kp.seed32).toUtf8() + '\n';
    SecretByteArrayGuard encGuard(encoded);
    if (!FsUtil::writeAtomicFile(edKeyPath_, encoded, /*ownerOnly=*/true)) {
        return false;
    }
    edSeed32_ = std::move(kp.seed32);
    edPubKey32_ = std::move(kp.pubkey32);
    return true;
}

bool DeviceIdentity::loadOrGenerateMlDsa65() {
    struct stat st {};
    if (::lstat(QFile::encodeName(mlDsaPrivPath_).constData(), &st) == 0) {
        const std::optional<QByteArray> priv = FsUtil::readOwnedFileStrict(
            mlDsaPrivPath_,
            /*requireOwnerOnlyMode=*/true,
            64 * 1024
        );
        const std::optional<QByteArray> pub = FsUtil::readOwnedFileStrict(
            mlDsaPubPath_,
            /*requireOwnerOnlyMode=*/false,
            64 * 1024
        );
        if (!priv.has_value() || !pub.has_value() || priv->isEmpty() || pub->isEmpty()) {
            return false;
        }
        // Verify private/public consistency via a quick test sign+verify.
        try {
            const QByteArray probe = QByteArrayLiteral("omarchy-key-check");
            const QByteArray sig = signMlDsa65Pem(*priv, probe);
            if (!verifyMlDsa65Pem(*pub, probe, sig)) {
                return false;
            }
        } catch (...) {
            return false;
        }
        mlDsa65PrivPem_ = *priv;
        mlDsa65PubPem_ = *pub;
        mlDsa65PubFingerprint_ = sha256Hex(mlDsa65PubPem_);
        return true;
    }

    if (errno != ENOENT) {
        return false;
    }

    KeyPairPem kp = generateMlDsa65KeypairPem();
    if (!kp.ok) {
        return false;
    }
    if (!FsUtil::writeAtomicFile(mlDsaPrivPath_, kp.privateKeyPem, /*ownerOnly=*/true)
        || !FsUtil::writeAtomicFile(mlDsaPubPath_, kp.publicKeyPem, /*ownerOnly=*/false)) {
        return false;
    }
    mlDsa65PrivPem_ = std::move(kp.privateKeyPem);
    mlDsa65PubPem_ = std::move(kp.publicKeyPem);
    mlDsa65PubFingerprint_ = std::move(kp.fingerprintSha256);
    return true;
}

QString DeviceIdentity::publicKeyBase64Url() const {
    return edPubKey32_.size() == 32 ? toBase64Url(edPubKey32_) : QString();
}

QString DeviceIdentity::publicKeyBase64() const {
    return edPubKey32_.size() == 32 ? QString::fromLatin1(edPubKey32_.toBase64()) : QString();
}

QString DeviceIdentity::ed25519FingerprintSha256() const {
    return edPubKey32_.size() == 32 ? sha256Hex(edPubKey32_) : QString();
}

QByteArray DeviceIdentity::signEd25519(const QByteArray &message) const {
    if (!isValid()) {
        return {};
    }
    return signEd25519Raw(edSeed32_, message);
}

QString DeviceIdentity::signBase64Url(const QByteArray &message) const {
    const QByteArray sig = signEd25519(message);
    return sig.size() == 64 ? toBase64Url(sig) : QString();
}

bool DeviceIdentity::verifyBase64Url(
    const QString &pubKeyB64Url,
    const QString &sigB64Url,
    const QByteArray &message
) {
    const QByteArray pub = fromBase64Url(pubKeyB64Url);
    const QByteArray sig = fromBase64Url(sigB64Url);
    return verifyEd25519Raw(pub, message, sig);
}

QByteArray DeviceIdentity::signMlDsa65(const QByteArray &message) const {
    if (!hasMlDsa65()) {
        return {};
    }
    return signMlDsa65Pem(mlDsa65PrivPem_, message);
}

bool DeviceIdentity::verifyMlDsa65(
    const QByteArray &pubPem,
    const QByteArray &message,
    const QByteArray &signature
) {
    return verifyMlDsa65Pem(pubPem, message, signature);
}

ReceiptSigner DeviceIdentity::makeReceiptSigner(
    const QString &signerDid,
    const QString &signerKeyRef
) const {
    if (!isValid()) {
        return ReceiptSigner{};
    }
    return ReceiptSigner(
        signerDid,
        signerKeyRef.trimmed().isEmpty() ? QStringLiteral("omarchy:device") : signerKeyRef.trimmed(),
        edSeed32_,
        mlDsa65PrivPem_,
        mlDsa65PubFingerprint_
    );
}

} // namespace OmarchyKit::Crypto
