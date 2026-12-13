// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/peer_admission_policy.hpp"

#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <optional>

namespace OmarchyKit::AgentMesh {

enum class ContextTaintLevel {
    CleanOperator = 0,
    VerifiedPeerIndexed = 1,
    EphemeralRemote = 2,
    UntrustedQuarantined = 3,
};

QString contextTaintLevelToString(ContextTaintLevel level);
std::optional<ContextTaintLevel> parseContextTaintLevel(const QString &raw);
ContextTaintLevel taintLevelForMemoryAdmissionMode(MemoryAdmissionMode mode);

// Monotonic upward-only context taint latch for turn/session prompt-injection defense.
// Once a turn observes untrusted or ephemeral remote content (>= EphemeralRemote),
// it permanently blocks persistent memory writes and forces ExceptionGate on mutations
// for the remainder of that turn/context.
class TaintLatch {
public:
    TaintLatch() = default;
    explicit TaintLatch(ContextTaintLevel initialLevel);

    // Strictly monotonic upward latch: level can only increase, never downgrade.
    void observe(
        ContextTaintLevel level,
        const QString &sourceReceiptId = {},
        const QString &originDid = {}
    );

    ContextTaintLevel level() const { return level_; }
    QStringList sourceReceipts() const { return sourceReceipts_; }
    QStringList origins() const { return origins_; }

    // True when level >= ContextTaintLevel::EphemeralRemote.
    bool blocksPersistentMemoryWrite() const;

    // True when level >= ContextTaintLevel::EphemeralRemote.
    bool forcesExceptionGateForMutation() const;

    QJsonObject toJson() const;
    static std::optional<TaintLatch> fromJson(const QJsonObject &obj);

private:
    ContextTaintLevel level_ = ContextTaintLevel::CleanOperator;
    QStringList sourceReceipts_;
    QStringList origins_;
};

} // namespace OmarchyKit::AgentMesh
