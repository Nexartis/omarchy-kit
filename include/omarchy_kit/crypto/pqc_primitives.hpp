// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

namespace OmarchyKit::Crypto {

struct SecretByteArrayGuard {
    QByteArray *buf = nullptr;
    explicit SecretByteArrayGuard(QByteArray &target) : buf(&target) {}
    ~SecretByteArrayGuard();
    SecretByteArrayGuard(const SecretByteArrayGuard &) = delete;
    SecretByteArrayGuard &operator=(const SecretByteArrayGuard &) = delete;
};

void cleanseByteArray(QByteArray &buf);

QByteArray sha256(const QByteArray &data);
QString sha256Hex(const QByteArray &data);
QByteArray sha3_256(const QByteArray &data);
QString sha3_256Hex(const QByteArray &data);
QByteArray shake256(const QByteArray &data, int outLen);

QByteArray hmacSha256(const QByteArray &secret, const QByteArray &msg);
QByteArray hkdfSha256(const QByteArray &ikm, const QByteArray &salt, const QByteArray &info, int outLen = 32);
QByteArray randomBytes(int count);
bool constantTimeEquals(const QByteArray &a, const QByteArray &b);
bool isLowerHex64(const QString &s);

struct AesGcmParts {
    bool ok = false;
    QByteArray nonce12;
    QByteArray ciphertext;
    QByteArray tag16;
    QString error;
};

AesGcmParts encryptAes256GcmParts(
    const QByteArray &key32,
    const QByteArray &plaintext,
    const QByteArray &aad = {},
    const QByteArray &explicitNonce12 = {}
);

std::optional<QByteArray> decryptAes256GcmParts(
    const QByteArray &key32,
    const QByteArray &nonce12,
    const QByteArray &ciphertext,
    const QByteArray &tag16,
    const QByteArray &aad = {},
    QString *errorOut = nullptr
);

struct Ed25519KeyPairRaw {
    QByteArray seed32;
    QByteArray pubkey32;
    QString pubkeyB64;

    ~Ed25519KeyPairRaw();
};

Ed25519KeyPairRaw generateEd25519KeypairRaw();
QByteArray ed25519PublicFromSeed(const QByteArray &seed32);
QByteArray signEd25519Raw(const QByteArray &seed32, const QByteArray &data);
bool verifyEd25519Raw(const QByteArray &pubkey32, const QByteArray &data, const QByteArray &sig64);

struct KeyPairPem {
    bool ok = false;
    QString algorithm;
    QByteArray privateKeyPem;
    QByteArray publicKeyPem;
    QString fingerprintSha256;
    QString error;

    ~KeyPairPem();
};

KeyPairPem generateMlDsa65KeypairPem();
QByteArray signMlDsa65Pem(const QByteArray &privPemBytes, const QByteArray &data);
bool verifyMlDsa65Pem(const QByteArray &pubPemBytes, const QByteArray &data, const QByteArray &sig);
QString mlDsa65FingerprintSha256(const QByteArray &pubPemBytes);

struct MlKem768KeypairPem {
    bool ok = false;
    QByteArray privateKeyPem;
    QByteArray publicKeyPem;
    QByteArray rawPublicKey1184;
    QString fingerprintSha256;
    QString error;

    ~MlKem768KeypairPem();
};

struct KemEncapResult {
    bool ok = false;
    QByteArray ciphertext;
    QByteArray sharedSecret;
    QString error;

    ~KemEncapResult();
};

struct KemDecapResult {
    bool ok = false;
    QByteArray sharedSecret;
    QString error;

    ~KemDecapResult();
};

struct X25519KeypairPem {
    bool ok = false;
    QByteArray privateKeyPem;
    QByteArray publicKeyPem;
    QByteArray rawPrivateKey32;
    QByteArray rawPublicKey32;
    QString error;

    ~X25519KeypairPem();
};

MlKem768KeypairPem generateMlKem768KeypairPem();
MlKem768KeypairPem generateMlKem768KeypairFromSeed64(const QByteArray &seed64);
QByteArray mlKem768RawPublicKeyFromPem(const QByteArray &pubPem, QString *errorOut = nullptr);
KemEncapResult mlKem768Encapsulate(const QByteArray &pubPemOrRaw);
KemEncapResult mlKem768EncapsulateDeterministic(const QByteArray &pubPemOrRaw, const QByteArray &ikme32);
KemDecapResult mlKem768Decapsulate(const QByteArray &privPem, const QByteArray &ciphertext1088);

X25519KeypairPem generateX25519KeypairPem();
X25519KeypairPem x25519KeypairFromRawPrivate32(const QByteArray &rawPriv32);
KemDecapResult x25519DeriveSharedSecret(const QByteArray &privPemOrRaw32, const QByteArray &peerPubRawOrPem);

} // namespace OmarchyKit::Crypto
