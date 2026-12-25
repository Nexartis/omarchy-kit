// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/crypto/delegation_chain_verifier.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>
#include <optional>

namespace OmarchyKit::Crypto {

inline constexpr const char *kApprovalRequestSchemaV1 = "omarchy.approval-request/v1";
inline constexpr const char *kApprovalHandbackSchemaV1 = "omarchy.approval-handback/v1";
inline constexpr int kApprovalWireMaxBytes = 65536;
inline constexpr int kApprovalMaxScopes = 64;
inline constexpr int kApprovalMaxOps = 10000;
inline constexpr qint64 kApprovalMinTtlMs = 1000;
inline constexpr qint64 kApprovalMaxTtlMs = 86400000; // 24h

// Wire contract for HITL Active-Door approval requests (Tier 1 SessionBatchGrant
// or Tier 2 ExceptionGate). Never carries single-use challenge nonces or local
// secret material.
struct ApprovalRequestV1 {
    QString schema = QString::fromLatin1(kApprovalRequestSchemaV1);
    QString approvalId;   // "apr_..."
    QString challengeId;  // Optional prior to daemon creation; "sb_..." or "eg_..."
    QString gateTier = QStringLiteral("exception_gate"); // "session_batch_grant" | "exception_gate"
    QString originApp;
    QString originAgent;
    QString targetApp;
    QString targetAgent;
    QString actionKind;
    QString riskClass = QStringLiteral("destructive"); // "read" | "write" | "destructive" | "egress" | "publish" | "system"
    QString contextId = QStringLiteral("personal");
    QString workflowId;
    QString audience;
    QStringList scopes;
    int maxOps = 1;
    qint64 ttlMs = 300000;
    QString createdAtUtc;
    QString expiresAtUtc;
    QString summary;
    QString proposalDigest; // Optional 64-hex SHA-256
    QString txnContextHash; // Optional WIMSE 64-hex SHA-256
    QVector<AuthorityGrantV1> parentGrantChain; // Optional escalation lineage (<= 10 hops)

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    void sanitizeTextFields();

    static std::optional<ApprovalRequestV1> fromJsonBytes(
        const QByteArray &bytes,
        QString *errorOut = nullptr
    );
    static std::optional<ApprovalRequestV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr
    );
};

// Wire contract for Active-Door approval handback carrying the operator decision
// and (on approval) the attenuated AuthorityGrantV1 delegation chain.
struct ApprovalHandbackV1 {
    QString schema = QString::fromLatin1(kApprovalHandbackSchemaV1);
    QString approvalId;
    QString challengeId;
    QString decision = QStringLiteral("denied"); // "approved" | "denied" | "cancelled" | "expired"
    QString gateTier = QStringLiteral("exception_gate"); // "session_batch_grant" | "exception_gate"
    QString decidedAtUtc;
    QString decidedByDoorId;
    QString decidedByApp;
    QString authMethod;
    QString proposalDigest;
    QString reason;
    int maxOps = 0;
    QVector<AuthorityGrantV1> grantChain;

    QJsonObject toJson() const;
    QByteArray canonicalJsonBytes(QString *errorOut = nullptr) const;
    QString sha256Hex(QString *errorOut = nullptr) const;
    void sanitizeTextFields();

    static std::optional<ApprovalHandbackV1> fromJsonBytes(
        const QByteArray &bytes,
        QString *errorOut = nullptr
    );
    static std::optional<ApprovalHandbackV1> fromJson(
        const QJsonObject &obj,
        QString *errorOut = nullptr
    );
};

} // namespace OmarchyKit::Crypto
