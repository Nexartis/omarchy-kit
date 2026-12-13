// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QString>

namespace OmarchyKit::Crypto {

class ReceiptSigner;

// Ed25519 + optional ML-DSA-65 hybrid device identity with 0600 atomic storage,
// fstat() ownership verification on reload, zero secret logging, and OPENSSL_cleanse().
class DeviceIdentity {
public:
    explicit DeviceIdentity(const QString &storageDir = {}, bool enableMlDsa65 = true);
    ~DeviceIdentity();

    DeviceIdentity(const DeviceIdentity &) = delete;
    DeviceIdentity &operator=(const DeviceIdentity &) = delete;
    DeviceIdentity(DeviceIdentity &&other) noexcept;
    DeviceIdentity &operator=(DeviceIdentity &&other) noexcept;

    bool isValid() const { return edSeed32_.size() == 32 && edPubKey32_.size() == 32; }
    bool hasMlDsa65() const { return !mlDsa65PrivPem_.isEmpty() && !mlDsa65PubPem_.isEmpty(); }

    QString keyPath() const { return edKeyPath_; }
    QString mlDsa65KeyPath() const { return mlDsaPrivPath_; }
    QString mlDsa65PubPath() const { return mlDsaPubPath_; }

    QByteArray ed25519PublicKey32() const { return edPubKey32_; }
    QString publicKeyBase64Url() const;
    QString publicKeyBase64() const;
    QString ed25519FingerprintSha256() const;

    QByteArray signEd25519(const QByteArray &message) const;
    QString signBase64Url(const QByteArray &message) const;
    static bool verifyBase64Url(
        const QString &pubKeyB64Url,
        const QString &sigB64Url,
        const QByteArray &message
    );

    QByteArray mlDsa65PublicKeyPem() const { return mlDsa65PubPem_; }
    QString mlDsa65FingerprintSha256() const { return mlDsa65PubFingerprint_; }
    QByteArray signMlDsa65(const QByteArray &message) const;
    static bool verifyMlDsa65(
        const QByteArray &pubPem,
        const QByteArray &message,
        const QByteArray &signature
    );

    ReceiptSigner makeReceiptSigner(
        const QString &signerDid,
        const QString &signerKeyRef = {}
    ) const;

    static QString toBase64Url(const QByteArray &bytes);
    static QByteArray fromBase64Url(const QString &encoded);

private:
    bool loadOrGenerateEd25519();
    bool loadOrGenerateMlDsa65();
    void cleanse();

    QString storageDir_;
    QString edKeyPath_;
    QString mlDsaPrivPath_;
    QString mlDsaPubPath_;
    QByteArray edSeed32_;
    QByteArray edPubKey32_;
    QByteArray mlDsa65PrivPem_;
    QByteArray mlDsa65PubPem_;
    QString mlDsa65PubFingerprint_;
};

} // namespace OmarchyKit::Crypto
