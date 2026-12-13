// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/agent_mesh/sqlite_store.hpp"
#include "omarchy_kit/core/cancellation_registry.hpp"

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>

#include <functional>
#include <memory>
#include <optional>
#include <stop_token>

namespace OmarchyKit::AgentMesh {

enum class GroupPolicy {
    CollectAll,
    FailFast,
    FirstSuccess,
};

QString groupPolicyToString(GroupPolicy policy);
std::optional<GroupPolicy> parseGroupPolicy(const QString &raw);

struct TaskGroupItemResult {
    int index = 0;
    bool completed = false;
    bool succeeded = false;
    bool cancelled = false;
    QString error;
    QJsonObject result;

    QJsonObject toJson() const;
};

struct TaskGroupSummary {
    QString groupId;
    QString parentTaskId;
    GroupPolicy policy = GroupPolicy::CollectAll;
    int maxConcurrency = 4;
    QString status = QStringLiteral("running"); // running | completed | failed | cancelled
    int winnerIndex = -1;
    int totalItems = 0;
    int completedItems = 0;
    int failedItems = 0;
    int cancelledItems = 0;
    QList<TaskGroupItemResult> results; // Strictly sorted in submission index order 0..N-1

    QJsonObject toJson() const;
};

// Structured multi-agent fan-out/fan-in coordinator backed by Core::CancellationRegistry
// and optional SqliteStore (`task_groups` table).
// - Bounded FIFO concurrency (`maxConcurrency` clamped to [1, 32], default 4).
// - Async-friendly (zero blocking QEventLoop): each work item invokes its CompletionCallback.
// - Cascade cancellation via CancellationRegistry::cancel(groupId) on FailFast, FirstSuccess,
//   or explicit cancelGroup(groupId).
// - Deterministic index-ordered fan-in (0..N-1).
class TaskGroupCoordinator {
public:
    static constexpr int kDefaultMaxConcurrency = 4;
    static constexpr int kMinConcurrency = 1;
    static constexpr int kMaxConcurrency = 32;

    using CompletionCallback = std::function<void(bool ok, const QJsonObject &result, const QString &error)>;
    using WorkItem = std::function<void(int index, std::stop_token token, CompletionCallback done)>;
    using GroupDoneCallback = std::function<void(const QList<TaskGroupItemResult> &results)>;

    explicit TaskGroupCoordinator(
        Core::CancellationRegistry *cancellationRegistry = nullptr,
        SqliteStore *store = nullptr
    );
    ~TaskGroupCoordinator();

    TaskGroupCoordinator(const TaskGroupCoordinator &) = delete;
    TaskGroupCoordinator &operator=(const TaskGroupCoordinator &) = delete;

    // Submits a group of work items for bounded FIFO fan-out/fan-in execution.
    // Returns the assigned groupId.
    QString submitGroup(
        const QList<WorkItem> &items,
        GroupPolicy policy = GroupPolicy::CollectAll,
        int maxConcurrency = kDefaultMaxConcurrency,
        GroupDoneCallback onDone = {},
        const QString &explicitGroupId = {},
        const QString &parentTaskId = {}
    );

    // Explicitly cancels an active group, cascading to all child stop_tokens via CancellationRegistry.
    bool cancelGroup(const QString &groupId);

    bool isGroupActive(const QString &groupId) const;
    int activeGroupCount() const;
    std::optional<TaskGroupSummary> groupSummary(const QString &groupId) const;

private:
    struct CoreState;
    struct GroupState;

    static void pump(const std::shared_ptr<CoreState> &core, const std::shared_ptr<GroupState> &group);
    static void finalizeGroup(const std::shared_ptr<CoreState> &core, const std::shared_ptr<GroupState> &group);

    std::unique_ptr<Core::CancellationRegistry> ownedRegistry_;
    std::shared_ptr<CoreState> core_;
};

} // namespace OmarchyKit::AgentMesh
