// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/taint_latch.hpp"

#include <QJsonArray>

namespace OmarchyKit::AgentMesh {

QString contextTaintLevelToString(ContextTaintLevel level) {
    switch (level) {
    case ContextTaintLevel::CleanOperator:
        return QStringLiteral("clean_operator");
    case ContextTaintLevel::VerifiedPeerIndexed:
        return QStringLiteral("verified_peer_indexed");
    case ContextTaintLevel::EphemeralRemote:
        return QStringLiteral("ephemeral_remote");
    case ContextTaintLevel::UntrustedQuarantined:
        return QStringLiteral("untrusted_quarantined");
    }
    return QStringLiteral("untrusted_quarantined");
}

std::optional<ContextTaintLevel> parseContextTaintLevel(const QString &raw) {
    const QString s = raw.trimmed().toLower();
    if (s == QLatin1String("clean_operator")) return ContextTaintLevel::CleanOperator;
    if (s == QLatin1String("verified_peer_indexed")) return ContextTaintLevel::VerifiedPeerIndexed;
    if (s == QLatin1String("ephemeral_remote")) return ContextTaintLevel::EphemeralRemote;
    if (s == QLatin1String("untrusted_quarantined")) return ContextTaintLevel::UntrustedQuarantined;
    return std::nullopt;
}

ContextTaintLevel taintLevelForMemoryAdmissionMode(MemoryAdmissionMode mode) {
    switch (mode) {
    case MemoryAdmissionMode::AdmitIndexed:
        return ContextTaintLevel::VerifiedPeerIndexed;
    case MemoryAdmissionMode::EphemeralTurn:
        return ContextTaintLevel::EphemeralRemote;
    case MemoryAdmissionMode::QuarantineUntrusted:
        return ContextTaintLevel::UntrustedQuarantined;
    }
    return ContextTaintLevel::UntrustedQuarantined;
}

TaintLatch::TaintLatch(ContextTaintLevel initialLevel)
    : level_(initialLevel) {}

void TaintLatch::observe(
    ContextTaintLevel level,
    const QString &sourceReceiptId,
    const QString &originDid
) {
    if (static_cast<int>(level) > static_cast<int>(level_)) {
        level_ = level;
    }
    const QString rid = sourceReceiptId.trimmed();
    if (!rid.isEmpty() && !sourceReceipts_.contains(rid)) {
        sourceReceipts_.append(rid);
    }
    const QString did = originDid.trimmed();
    if (!did.isEmpty() && !origins_.contains(did)) {
        origins_.append(did);
    }
}

bool TaintLatch::blocksPersistentMemoryWrite() const {
    return static_cast<int>(level_) >= static_cast<int>(ContextTaintLevel::EphemeralRemote);
}

bool TaintLatch::forcesExceptionGateForMutation() const {
    return static_cast<int>(level_) >= static_cast<int>(ContextTaintLevel::EphemeralRemote);
}

QJsonObject TaintLatch::toJson() const {
    QJsonArray receipts;
    for (const QString &r : sourceReceipts_) {
        receipts.append(r);
    }
    QJsonArray origins;
    for (const QString &o : origins_) {
        origins.append(o);
    }
    return QJsonObject{
        {QStringLiteral("level"), contextTaintLevelToString(level_)},
        {QStringLiteral("level_rank"), static_cast<int>(level_)},
        {QStringLiteral("blocks_persistent_memory_write"), blocksPersistentMemoryWrite()},
        {QStringLiteral("forces_exception_gate_for_mutation"), forcesExceptionGateForMutation()},
        {QStringLiteral("source_receipts"), receipts},
        {QStringLiteral("origins"), origins},
    };
}

std::optional<TaintLatch> TaintLatch::fromJson(const QJsonObject &obj) {
    if (!obj.contains(QStringLiteral("level")) || !obj.value(QStringLiteral("level")).isString()) {
        return std::nullopt;
    }
    const auto parsedLevel = parseContextTaintLevel(obj.value(QStringLiteral("level")).toString());
    if (!parsedLevel.has_value()) {
        return std::nullopt;
    }
    TaintLatch latch(*parsedLevel);
    if (obj.contains(QStringLiteral("source_receipts"))) {
        if (!obj.value(QStringLiteral("source_receipts")).isArray()) {
            return std::nullopt;
        }
        for (const QJsonValue &v : obj.value(QStringLiteral("source_receipts")).toArray()) {
            const QString s = v.toString().trimmed();
            if (!s.isEmpty() && !latch.sourceReceipts_.contains(s)) {
                latch.sourceReceipts_.append(s);
            }
        }
    }
    if (obj.contains(QStringLiteral("origins"))) {
        if (!obj.value(QStringLiteral("origins")).isArray()) {
            return std::nullopt;
        }
        for (const QJsonValue &v : obj.value(QStringLiteral("origins")).toArray()) {
            const QString s = v.toString().trimmed();
            if (!s.isEmpty() && !latch.origins_.contains(s)) {
                latch.origins_.append(s);
            }
        }
    }
    return latch;
}

} // namespace OmarchyKit::AgentMesh
