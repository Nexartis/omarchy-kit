// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/xwing_kem.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QVector>

#include <cstdint>
#include <functional>
#include <optional>

namespace OmarchyKit::Crypto {

inline constexpr const char *kVaultBundleSchemaV1 = "omarchy.vault-bundle/v1";
inline constexpr const char *kVaultManifestEntryName = ".omarchy-vault-manifest.json";
inline constexpr const char *kVaultPointerSchemaV1 = "omarchy.vault-pointer/v1";
inline constexpr const char *kVaultCipherSuiteV1 = "hkdf-sha256+aes-256-gcm-4m";
inline constexpr const char *kVaultCipherSuiteStreamV1 = "hkdf-sha256+aes-256-gcm-512k";
inline constexpr const char *kVaultChunkKeyInfoPrefixV1 = "omarchy.vault-chunk/v1";
inline constexpr const char *kVaultChunkNonceInfoPrefixV1 = "omarchy.vault-nonce/v1";
inline constexpr const char *kVaultDekWrapSchemaV1 = "omarchy.vault-dek-wrap/v1";

inline constexpr qint64 kVaultMinChunkSizeBytes = 64 * 1024;
inline constexpr qint64 kVaultStreamChunkSizeBytes = 512 * 1024;
inline constexpr qint64 kVaultDefaultChunkSizeBytes = 4 * 1024 * 1024;
inline constexpr qint64 kVaultMaxChunkSizeBytes = 16 * 1024 * 1024;
inline constexpr int kVaultDekBytes = 32;
inline constexpr int kVaultGcmNonceBytes = 12;
inline constexpr int kVaultGcmTagBytes = 16;
inline constexpr int kVaultWrappedDekBinaryBytes =
    static_cast<int>(XWingKem::kCiphertextBytes) + kVaultGcmNonceBytes + kVaultDekBytes + kVaultGcmTagBytes; // 1180

struct VaultManifestEntry {
    QString relPath;
    qint64 sizeBytes = 0;
    QString sha256Hex;
    QString contentEncoding = QStringLiteral("store"); // "store" for media/default

    QJsonObject toJson() const;
    static std::optional<VaultManifestEntry> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct VaultManifestV1 {
    QString schema = QString::fromLatin1(kVaultBundleSchemaV1);
    int v = 1;
    QVector<VaultManifestEntry> entries;
    qint64 totalPlaintextBytes = 0;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    static std::optional<VaultManifestV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct VaultInputFile {
    QString relPath;
    QString sourcePath;
};

struct VaultPackResult {
    bool ok = false;
    VaultManifestV1 manifest;
    QByteArray manifestJsonBytes;
    QString manifestSha256Hex;
    qint64 tarSizeBytes = 0;
    QString error;
};

struct VaultEncryptChunkInfo {
    qint64 chunkIndex = 0;
    qint64 plaintextBytes = 0;
    qint64 ciphertextBytes = 0; // plaintextBytes + 16B GCM tag
    QString leafHashHex;        // SHA-256(0x00 || le64(idx) || ct_with_tag)
};

struct VaultEncryptResult {
    bool ok = false;
    QString ciphertextMerkleSha256;
    qint64 chunkSizeBytes = kVaultDefaultChunkSizeBytes;
    qint64 totalChunks = 0;
    qint64 totalCiphertextBytes = 0;
    QVector<VaultEncryptChunkInfo> chunks;
    bool aborted = false;
    QString error;
};

struct VaultDecryptResult {
    bool ok = false;
    qint64 totalPlaintextBytes = 0;
    QString computedMerkleSha256;
    bool aborted = false;
    QString error;
};

struct VaultUnpackResult {
    bool ok = false;
    VaultManifestV1 manifest;
    QStringList extractedFiles;
    qint64 totalExtractedBytes = 0;
    QString error;
};

// Flat depth-1 claim-check pointer (`<= 4 KiB`) carried inside `omarchy.sealed-box/v1`.
// SECURITY INVARIANT: Never carries presigned R2 URLs; `grantUrl` is an authenticated
// Creator Cubi endpoint that enforces live ACL + PoP lease before minting a <=300s GET URL.
struct VaultMerkleProofStep {
    QString position; // "left" | "right"
    QString sha256Hex;
};

struct VaultMerkleProof {
    qint64 chunkIndex = 0;
    qint64 totalChunks = 0;
    QString leafSha256Hex;
    QString rootSha256Hex;
    QVector<VaultMerkleProofStep> siblings;
};

struct VaultPointerV1 {
    QString schema = QString::fromLatin1(kVaultPointerSchemaV1);
    QString bundleId;
    QString cubiDomain;
    QString vaultScope; // Optional canonical scope ("op:<id>", "org:<id>", "dom:<id>")
    QString grantUrl;
    QString cipherSuite = QString::fromLatin1(kVaultCipherSuiteV1);
    QString manifestSha256;
    QString ciphertextMerkleSha256;
    qint64 chunkSizeBytes = kVaultDefaultChunkSizeBytes;
    qint64 totalChunks = 0;
    qint64 totalCiphertextBytes = 0;
    QString wrappedDekB64;
    int itemCount = 0;
    QString summaryLabel;
    QString expiresAt;
    QString ocmePrivateRef; // Reserved empty/null for future private OCME registration wave

    QJsonObject toJson() const;
    static std::optional<VaultPointerV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr,
        bool allowLoopbackHttp = false
    );
};

class VaultBundleCrypto {
public:
    static bool isSafeRelativeEntryPath(const QString &relPath);
    static bool isValidBundleId(const QString &bundleId);
    static bool isSafeGrantUrl(const QString &grantUrl, bool allowLoopbackHttp = false);

    // Canonical POSIX ustar packing (sorted regular files, zeroed mtime/uid/gid,
    // `.omarchy-vault-manifest.json` always first). Constant memory via streaming.
    static VaultPackResult packCanonicalTar(
        const QVector<VaultInputFile> &inputs,
        const QString &outputTarPath
    );

    // Fail-closed safe tar extraction into `0700` destDir using O_NOFOLLOW + O_EXCL.
    // Rejects `..`, leading `/`, symlinks, hardlinks, special files, duplicate paths,
    // size-cap overruns, and per-file SHA-256 mismatches against the manifest.
    static VaultUnpackResult unpackCanonicalTarSafe(
        const QString &inputTarPath,
        const QString &destDir,
        const QString &expectedManifestSha256,
        qint64 maxTotalBytes = 64LL * 1024 * 1024 * 1024
    );

    static QByteArray buildChunkAadBytes(
        const QString &bundleId,
        const QString &domainId,
        const QString &manifestSha256,
        qint64 chunkIndex,
        qint64 totalChunks,
        bool isFinal
    );

    static QByteArray deriveChunkKey32(
        const QByteArray &dek32,
        const QString &bundleId,
        const QString &manifestSha256,
        qint64 chunkIndex
    );

    static QByteArray deriveChunkNonce12(
        const QByteArray &dek32,
        const QString &bundleId,
        const QString &manifestSha256,
        qint64 chunkIndex
    );

    // Domain-separated binary SHA-256 Merkle tree:
    // Leaf: SHA256(0x00 || le64(chunkIdx) || ciphertext_with_tag)
    // Node: SHA256(0x01 || left32 || right32) (odd tail duplicated)
    static QByteArray computeChunkLeafHash32(qint64 chunkIndex, const QByteArray &ciphertextWithTag);
    static QString computeMerkleRootSha256Hex(const QVector<QByteArray> &leafHashes32);
    static std::optional<VaultMerkleProof> buildChunkMerkleProof(
        const QVector<QByteArray> &leafHashes32,
        qint64 chunkIndex
    );
    static bool verifyChunkMerkleProof(const VaultMerkleProof &proof);

    // Streaming chunked AEAD encryption from inputTarPath -> outputCiphertextPath.
    // `shouldAbort` (optional) is polled before every chunk (e.g., PrivacyShieldLock guard).
    static VaultEncryptResult encryptFileToChunkedCiphertext(
        const QString &inputTarPath,
        const QString &outputCiphertextPath,
        const QByteArray &dek32,
        const QString &bundleId,
        const QString &domainId,
        const QString &manifestSha256,
        qint64 chunkSizeBytes = kVaultDefaultChunkSizeBytes,
        const std::function<bool()> &shouldAbort = {}
    );

    // Streaming chunked AEAD decryption with mandatory full Merkle root verification
    // before finalizing outputTarPath. Deletes partial output on any error or abort.
    static VaultDecryptResult decryptChunkedCiphertextToFile(
        const QString &inputCiphertextPath,
        const QString &outputTarPath,
        const QByteArray &dek32,
        const QString &bundleId,
        const QString &domainId,
        const QString &manifestSha256,
        const QString &expectedMerkleRootSha256,
        qint64 chunkSizeBytes = kVaultDefaultChunkSizeBytes,
        qint64 expectedTotalChunks = 0,
        const std::function<bool()> &shouldAbort = {}
    );

    // X-Wing DEK wrapping: `base64(kemCt1120 || nonce12 || ct32 || tag16)` (1180 bytes raw).
    static std::optional<QString> wrapDekForRecipientXWing(
        const QByteArray &dek32,
        const QByteArray &recipientXWingPub1216,
        const QString &bundleId,
        const QString &manifestSha256,
        const QByteArray &explicitEphemeralSeed64 = {},
        const QByteArray &explicitNonce12 = {},
        QString *errorOut = nullptr
    );

    static std::optional<QByteArray> unwrapDekForRecipientXWing(
        const QString &wrappedDekB64,
        const XWingKem::KeyPair &recipientKeypair,
        const QString &bundleId,
        const QString &manifestSha256,
        QString *errorOut = nullptr
    );
};

} // namespace OmarchyKit::Crypto
