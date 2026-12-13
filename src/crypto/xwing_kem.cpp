// SPDX-License-Identifier: MIT
#include "omarchy_kit/crypto/xwing_kem.hpp"

#include "omarchy_kit/crypto/pqc_primitives.hpp"

namespace OmarchyKit::Crypto {

XWingKem::KeyPair::~KeyPair() {
    cleanse();
}

XWingKem::KeyPair::KeyPair(KeyPair &&other) noexcept
    : ok(other.ok),
      seed32(std::move(other.seed32)),
      mlkemPrivPem(std::move(other.mlkemPrivPem)),
      mlkemPubRaw1184(std::move(other.mlkemPubRaw1184)),
      x25519PrivPem(std::move(other.x25519PrivPem)),
      x25519PrivRaw32(std::move(other.x25519PrivRaw32)),
      x25519PubRaw32(std::move(other.x25519PubRaw32)),
      error(std::move(other.error)) {
    other.ok = false;
}

XWingKem::KeyPair &XWingKem::KeyPair::operator=(KeyPair &&other) noexcept {
    if (this != &other) {
        cleanse();
        ok = other.ok;
        seed32 = std::move(other.seed32);
        mlkemPrivPem = std::move(other.mlkemPrivPem);
        mlkemPubRaw1184 = std::move(other.mlkemPubRaw1184);
        x25519PrivPem = std::move(other.x25519PrivPem);
        x25519PrivRaw32 = std::move(other.x25519PrivRaw32);
        x25519PubRaw32 = std::move(other.x25519PubRaw32);
        error = std::move(other.error);
        other.ok = false;
    }
    return *this;
}

void XWingKem::KeyPair::cleanse() {
    cleanseByteArray(seed32);
    cleanseByteArray(mlkemPrivPem);
    cleanseByteArray(x25519PrivPem);
    cleanseByteArray(x25519PrivRaw32);
    ok = false;
}

bool XWingKem::KeyPair::isValid() const {
    return ok
        && !mlkemPrivPem.isEmpty()
        && mlkemPubRaw1184.size() == kMlKem768PublicKeyBytes
        && !x25519PrivPem.isEmpty()
        && x25519PrivRaw32.size() == kX25519KeyBytes
        && x25519PubRaw32.size() == kX25519KeyBytes;
}

QByteArray XWingKem::KeyPair::publicKey1216() const {
    if (mlkemPubRaw1184.size() != kMlKem768PublicKeyBytes || x25519PubRaw32.size() != kX25519KeyBytes) {
        return {};
    }
    QByteArray out;
    out.reserve(kPublicKeyBytes);
    out.append(mlkemPubRaw1184);
    out.append(x25519PubRaw32);
    return out;
}

QString XWingKem::KeyPair::keyFingerprintSha256() const {
    const QByteArray pk = publicKey1216();
    return pk.size() == kPublicKeyBytes ? sha256Hex(pk) : QString();
}

XWingKem::EncapResult::~EncapResult() {
    cleanseByteArray(sharedSecret32);
}

XWingKem::EncapResult::EncapResult(EncapResult &&other) noexcept
    : ok(other.ok),
      ciphertext1120(std::move(other.ciphertext1120)),
      sharedSecret32(std::move(other.sharedSecret32)),
      error(std::move(other.error)) {
    other.ok = false;
}

XWingKem::EncapResult &XWingKem::EncapResult::operator=(EncapResult &&other) noexcept {
    if (this != &other) {
        cleanseByteArray(sharedSecret32);
        ok = other.ok;
        ciphertext1120 = std::move(other.ciphertext1120);
        sharedSecret32 = std::move(other.sharedSecret32);
        error = std::move(other.error);
        other.ok = false;
    }
    return *this;
}

XWingKem::DecapResult::~DecapResult() {
    cleanseByteArray(sharedSecret32);
}

XWingKem::DecapResult::DecapResult(DecapResult &&other) noexcept
    : ok(other.ok),
      sharedSecret32(std::move(other.sharedSecret32)),
      error(std::move(other.error)) {
    other.ok = false;
}

XWingKem::DecapResult &XWingKem::DecapResult::operator=(DecapResult &&other) noexcept {
    if (this != &other) {
        cleanseByteArray(sharedSecret32);
        ok = other.ok;
        sharedSecret32 = std::move(other.sharedSecret32);
        error = std::move(other.error);
        other.ok = false;
    }
    return *this;
}

XWingKem::KeyPair XWingKem::generate() {
    QByteArray seed32 = randomBytes(kSeedBytes);
    SecretByteArrayGuard seedGuard(seed32);
    return deriveKeyPairFromSeed(seed32);
}

XWingKem::KeyPair XWingKem::deriveKeyPairFromSeed(const QByteArray &seed32) {
    KeyPair kp;
    if (seed32.size() != kSeedBytes) {
        kp.error = QStringLiteral("X-Wing seed must be 32 bytes");
        return kp;
    }

    QByteArray expanded96 = shake256(seed32, 96);
    SecretByteArrayGuard expGuard(expanded96);

    QByteArray mlkemSeed64 = expanded96.left(64);
    SecretByteArrayGuard mlkemSeedGuard(mlkemSeed64);
    QByteArray x25519Raw32 = expanded96.mid(64, 32);
    SecretByteArrayGuard x25519RawGuard(x25519Raw32);

    MlKem768KeypairPem mlkem = generateMlKem768KeypairFromSeed64(mlkemSeed64);
    if (!mlkem.ok) {
        kp.error = mlkem.error;
        return kp;
    }

    X25519KeypairPem x25519 = x25519KeypairFromRawPrivate32(x25519Raw32);
    if (!x25519.ok) {
        kp.error = x25519.error;
        return kp;
    }

    kp.ok = true;
    kp.seed32 = seed32;
    kp.mlkemPrivPem = std::move(mlkem.privateKeyPem);
    kp.mlkemPubRaw1184 = std::move(mlkem.rawPublicKey1184);
    kp.x25519PrivPem = std::move(x25519.privateKeyPem);
    kp.x25519PrivRaw32 = std::move(x25519.rawPrivateKey32);
    kp.x25519PubRaw32 = std::move(x25519.rawPublicKey32);
    return kp;
}

QByteArray XWingKem::combine(
    const QByteArray &ssM32,
    const QByteArray &ssX32,
    const QByteArray &ctX32,
    const QByteArray &pkX32
) {
    if (ssM32.size() != 32 || ssX32.size() != 32 || ctX32.size() != 32 || pkX32.size() != 32) {
        return {};
    }
    // draft-connolly-cfrg-xwing-kem §5.3:
    // ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)
    QByteArray input;
    SecretByteArrayGuard inputGuard(input);
    input.reserve(32 + 32 + 32 + 32 + static_cast<qsizetype>(kDomainLabel.size()));
    input.append(ssM32);
    input.append(ssX32);
    input.append(ctX32);
    input.append(pkX32);
    input.append(reinterpret_cast<const char *>(kDomainLabel.data()), static_cast<qsizetype>(kDomainLabel.size()));
    return sha3_256(input);
}

XWingKem::EncapResult XWingKem::encapsulate(const QByteArray &recipientPublicKey1216) {
    return encapsulateDeterministic(recipientPublicKey1216, {});
}

XWingKem::EncapResult XWingKem::encapsulateDeterministic(
    const QByteArray &recipientPublicKey1216,
    const QByteArray &eseed64
) {
    EncapResult res;
    if (recipientPublicKey1216.size() != kPublicKeyBytes) {
        res.error = QStringLiteral("X-Wing public key must be 1216 bytes");
        return res;
    }

    const QByteArray pkM = recipientPublicKey1216.left(kMlKem768PublicKeyBytes);
    const QByteArray pkX = recipientPublicKey1216.mid(kMlKem768PublicKeyBytes, kX25519KeyBytes);

    KemEncapResult mlkemEncap;
    X25519KeypairPem ephX;
    if (eseed64.isEmpty()) {
        mlkemEncap = mlKem768Encapsulate(pkM);
        ephX = generateX25519KeypairPem();
    } else {
        if (eseed64.size() != kEncapSeedBytes) {
            res.error = QStringLiteral("X-Wing deterministic encapsulation seed must be 64 bytes");
            return res;
        }
        QByteArray ikme32 = eseed64.left(32);
        SecretByteArrayGuard ikmeGuard(ikme32);
        QByteArray ekX32 = eseed64.mid(32, 32);
        SecretByteArrayGuard ekXGuard(ekX32);
        mlkemEncap = mlKem768EncapsulateDeterministic(pkM, ikme32);
        ephX = x25519KeypairFromRawPrivate32(ekX32);
    }

    if (!mlkemEncap.ok) {
        res.error = mlkemEncap.error;
        return res;
    }
    if (!ephX.ok) {
        res.error = ephX.error;
        return res;
    }

    KemDecapResult dh = x25519DeriveSharedSecret(ephX.rawPrivateKey32, pkX);
    if (!dh.ok) {
        res.error = dh.error;
        return res;
    }

    const QByteArray &ctX = ephX.rawPublicKey32;
    QByteArray ss = combine(mlkemEncap.sharedSecret, dh.sharedSecret, ctX, pkX);
    if (ss.size() != kSharedSecretBytes) {
        res.error = QStringLiteral("X-Wing SHA3-256 combiner failed");
        return res;
    }

    QByteArray ct;
    ct.reserve(kCiphertextBytes);
    ct.append(mlkemEncap.ciphertext);
    ct.append(ctX);

    res.ok = true;
    res.ciphertext1120 = std::move(ct);
    res.sharedSecret32 = std::move(ss);
    return res;
}

XWingKem::DecapResult XWingKem::decapsulate(
    const KeyPair &recipientKeyPair,
    const QByteArray &ciphertext1120
) {
    DecapResult res;
    if (!recipientKeyPair.isValid()) {
        res.error = QStringLiteral("invalid recipient X-Wing keypair");
        return res;
    }
    if (ciphertext1120.size() != kCiphertextBytes) {
        res.error = QStringLiteral("X-Wing ciphertext must be 1120 bytes");
        return res;
    }

    const QByteArray ctM = ciphertext1120.left(kMlKem768CiphertextBytes);
    const QByteArray ctX = ciphertext1120.mid(kMlKem768CiphertextBytes, kX25519KeyBytes);

    KemDecapResult mlkemDecap = mlKem768Decapsulate(recipientKeyPair.mlkemPrivPem, ctM);
    if (!mlkemDecap.ok) {
        res.error = mlkemDecap.error;
        return res;
    }

    KemDecapResult dh = x25519DeriveSharedSecret(recipientKeyPair.x25519PrivRaw32, ctX);
    if (!dh.ok) {
        res.error = dh.error;
        return res;
    }

    QByteArray ss = combine(
        mlkemDecap.sharedSecret,
        dh.sharedSecret,
        ctX,
        recipientKeyPair.x25519PubRaw32
    );
    if (ss.size() != kSharedSecretBytes) {
        res.error = QStringLiteral("X-Wing SHA3-256 combiner failed");
        return res;
    }

    res.ok = true;
    res.sharedSecret32 = std::move(ss);
    return res;
}

} // namespace OmarchyKit::Crypto
