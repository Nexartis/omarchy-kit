// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/receipt_signer.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>
#include <functional>
#include <optional>

namespace OmarchyKit::Crypto {

inline constexpr const char *kAuthorityGrantSchemaV1 = "authority-grant/1";

struct AuthorityGrantProof {
    QString signerEd25519PubkeyB64;
    QString ed25519SigB64;
    QString mldsa65PubkeyFpSha256;
    QString mldsa65SigB64;

    QJsonObject toJson() const;
    static std::optional<AuthorityGrantProof> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
};

struct AuthorityGrantV1 {
    QString schema = QString::fromLatin1(kAuthorityGrantSchemaV1);
    QString grantId;
    QString delegator;
    QString delegate;
    QString audience;
    QStringList scopes;
    QString issuedAtIso;
    QString expiresAtIso;
    qint64 issuedAtMs = 0;
    qint64 expiresAtMs = 0;
    bool revocable = true;
    int coarAssuranceRung = 0;     // 0..4
    QString txnContextHash;        // Optional WIMSE 64-hex SHA-256
    QString parHashSha256;         // Empty on root; 64-hex sha256(JCS(parent.toJson())) on child
    std::optional<AuthorityGrantProof> proof;

    QJsonObject bodyObject() const; // Without "proof"
    QJsonObject toJson() const;     // Complete object including "proof"
    QString fullGrantHashSha256() const;

    static std::optional<AuthorityGrantV1> fromJson(const QJsonObject &obj, QString *errorOut = nullptr);
    static bool parseRfc3339UtcMs(const QString &isoStr, qint64 *msOut);
};

struct PinnedSignerKey {
    bool found = false;
    bool revoked = false;
    QString ed25519PubkeyB64;
    QByteArray mlDsa65PubPem;
};

struct DelegationVerifyPolicy {
    qint64 nowMs = 0;
    QString expectedAudience;
    QStringList requiredScopes;
    QString expectedTxnContextHash;
    bool requirePqcSignature = false;
};

struct DelegationVerifyResult {
    bool ok = false;
    QString errorCode;
    QString reason;
    int failedHopIndex = -1;
    QString effectiveAudience;
    QStringList effectiveScopes;
    qint64 effectiveExpiresAtMs = 0;
    int minCoarAssuranceRung = 0;
};

// Pure-crypto verifier for chained AuthorityGrantV1 delegations:
// - MAX_DELEGATION_DEPTH = 10 (per nandatown#167)
// - par_hash_sha256 parent full-byte commitment anti-splicing
// - assertChainNarrowing: scope subset, expires_at <=, audience ==,
//   delegator == parent.delegate, revocable non-flip (true cannot flip to false),
//   COAR assurance rung 0..4, optional WIMSE txn_context_hash propagation.
class DelegationChainVerifier {
public:
    static constexpr int kMaxDelegationDepth = 10; // nandatown#167
    static constexpr int kMinCoarRung = 0;
    static constexpr int kMaxCoarRung = 4;

    using KeyResolver = std::function<PinnedSignerKey(const QString &delegatorDid)>;

    static AuthorityGrantV1 signGrant(
        AuthorityGrantV1 grant,
        const ReceiptSigner &signer,
        const AuthorityGrantV1 *parentGrant = nullptr
    );

    static bool assertChainNarrowing(
        const AuthorityGrantV1 &parent,
        const AuthorityGrantV1 &child,
        QString *errorCodeOut = nullptr,
        QString *reasonOut = nullptr
    );

    static DelegationVerifyResult verifyChain(
        const QVector<AuthorityGrantV1> &chain,
        const KeyResolver &keyResolver,
        const DelegationVerifyPolicy &policy = {}
    );
};

} // namespace OmarchyKit::Crypto
