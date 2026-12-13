// SPDX-License-Identifier: MIT
#pragma once

#include <QByteArray>
#include <QString>

#include <array>

namespace OmarchyKit::Crypto {

// Exact X-Wing KEM (draft-connolly-cfrg-xwing-kem §5.3) composed explicitly from
// OpenSSL 4.1.1 EVP_PKEY ML-KEM-768 + X25519 + SHA3-256.
//
// Combiner:
//   ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)
// where 0x5c2e2f2f5e5c is the 6-byte domain separator "\.//^\"
class XWingKem {
public:
    static constexpr qsizetype kSeedBytes = 32;
    static constexpr qsizetype kEncapSeedBytes = 64;
    static constexpr qsizetype kMlKem768PublicKeyBytes = 1184;
    static constexpr qsizetype kMlKem768CiphertextBytes = 1088;
    static constexpr qsizetype kX25519KeyBytes = 32;
    static constexpr qsizetype kPublicKeyBytes = kMlKem768PublicKeyBytes + kX25519KeyBytes; // 1216
    static constexpr qsizetype kCiphertextBytes = kMlKem768CiphertextBytes + kX25519KeyBytes; // 1120
    static constexpr qsizetype kSharedSecretBytes = 32;
    static constexpr std::array<unsigned char, 6> kDomainLabel = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

    struct KeyPair {
        bool ok = false;
        QByteArray seed32;
        QByteArray mlkemPrivPem;
        QByteArray mlkemPubRaw1184;
        QByteArray x25519PrivPem;
        QByteArray x25519PrivRaw32;
        QByteArray x25519PubRaw32;
        QString error;

        KeyPair() = default;
        ~KeyPair();
        KeyPair(const KeyPair &) = delete;
        KeyPair &operator=(const KeyPair &) = delete;
        KeyPair(KeyPair &&other) noexcept;
        KeyPair &operator=(KeyPair &&other) noexcept;

        bool isValid() const;
        QByteArray publicKey1216() const;
        QString keyFingerprintSha256() const;
        void cleanse();
    };

    struct EncapResult {
        bool ok = false;
        QByteArray ciphertext1120;
        QByteArray sharedSecret32;
        QString error;

        EncapResult() = default;
        ~EncapResult();
        EncapResult(const EncapResult &) = delete;
        EncapResult &operator=(const EncapResult &) = delete;
        EncapResult(EncapResult &&other) noexcept;
        EncapResult &operator=(EncapResult &&other) noexcept;
    };

    struct DecapResult {
        bool ok = false;
        QByteArray sharedSecret32;
        QString error;

        DecapResult() = default;
        ~DecapResult();
        DecapResult(const DecapResult &) = delete;
        DecapResult &operator=(const DecapResult &) = delete;
        DecapResult(DecapResult &&other) noexcept;
        DecapResult &operator=(DecapResult &&other) noexcept;
    };

    static KeyPair generate();
    static KeyPair deriveKeyPairFromSeed(const QByteArray &seed32);

    static EncapResult encapsulate(const QByteArray &recipientPublicKey1216);
    static EncapResult encapsulateDeterministic(
        const QByteArray &recipientPublicKey1216,
        const QByteArray &eseed64
    );

    static DecapResult decapsulate(
        const KeyPair &recipientKeyPair,
        const QByteArray &ciphertext1120
    );

    // Pure combiner exposed for direct vector & cross-check verification:
    // SHA3-256(ssM32 || ssX32 || ctX32 || pkX32 || 0x5c2e2f2f5e5c)
    static QByteArray combine(
        const QByteArray &ssM32,
        const QByteArray &ssX32,
        const QByteArray &ctX32,
        const QByteArray &pkX32
    );
};

} // namespace OmarchyKit::Crypto
