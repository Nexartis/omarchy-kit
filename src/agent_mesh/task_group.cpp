// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/task_group.hpp"

#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QHash>

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <utility>
#include <vector>

namespace OmarchyKit::AgentMesh {

QString groupPolicyToString(GroupPolicy policy) {
    switch (policy) {
    case GroupPolicy::CollectAll:
        return QStringLiteral("collect_all");
    case GroupPolicy::FailFast:
        return QStringLiteral("fail_fast");
    case GroupPolicy::FirstSuccess:
        return QStringLiteral("first_success");
    }
    return QStringLiteral("collect_all");
}

std::optional<GroupPolicy> parseGroupPolicy(const QString &raw) {
    const QString s = raw.trimmed().toLower();
    if (s == QLatin1String("collect_all")) return GroupPolicy::CollectAll;
    if (s == QLatin1String("fail_fast")) return GroupPolicy::FailFast;
    if (s == QLatin1String("first_success")) return GroupPolicy::FirstSuccess;
    return std::nullopt;
}

QJsonObject TaskGroupItemResult::toJson() const {
    return QJsonObject{
        {QStringLiteral("index"), index},
        {QStringLiteral("completed"), completed},
        {QStringLiteral("succeeded"), succeeded},
        {QStringLiteral("cancelled"), cancelled},
        {QStringLiteral("error"), error},
        {QStringLiteral("result"), result},
    };
}

QJsonObject TaskGroupSummary::toJson() const {
    QJsonArray resArr;
    for (const TaskGroupItemResult &r : results) {
        resArr.append(r.toJson());
    }
    return QJsonObject{
        {QStringLiteral("group_id"), groupId},
        {QStringLiteral("parent_task_id"), parentTaskId},
        {QStringLiteral("policy"), groupPolicyToString(policy)},
        {QStringLiteral("max_concurrency"), maxConcurrency},
        {QStringLiteral("status"), status},
        {QStringLiteral("winner_index"), winnerIndex},
        {QStringLiteral("total_items"), totalItems},
        {QStringLiteral("completed_items"), completedItems},
        {QStringLiteral("failed_items"), failedItems},
        {QStringLiteral("cancelled_items"), cancelledItems},
        {QStringLiteral("results"), resArr},
    };
}

struct TaskGroupCoordinator::GroupState {
    QString groupId;
    QString parentTaskId;
    GroupPolicy policy = GroupPolicy::CollectAll;
    int maxConcurrency = kDefaultMaxConcurrency;
    int totalItems = 0;
    qint64 createdAtMs = 0;

    std::mutex mutex;
    QList<WorkItem> items;
    QList<TaskGroupItemResult> results;
    std::vector<bool> itemFinished;
    GroupDoneCallback onDone;

    int nextToLaunch = 0;
    int inFlight = 0;
    int completedItems = 0;
    int failedItems = 0;
    int cancelledItems = 0;
    int winnerIndex = -1;
    bool halted = false;
    bool explicitlyCancelled = false;
    bool cancelRequested = false;
    bool pumping = false;
    bool pumpNeeded = false;
    bool finalized = false;
};

struct TaskGroupCoordinator::CoreState {
    Core::CancellationRegistry *registry = nullptr; // non-owning (drained via activeCalls/drainCv before teardown)
    SqliteStore *store = nullptr;                   // non-owning (drained via activeCalls/drainCv before teardown)

    mutable std::mutex mutex;
    std::condition_variable drainCv;
    int activeCalls = 0;
    bool alive = true;
    QHash<QString, std::shared_ptr<GroupState>> activeGroups;
    QHash<QString, TaskGroupSummary> completedSummaries;

    // RAII scope guard pairing an increment of CoreState::activeCalls (performed under core->mutex)
    // with a guaranteed decrement and drainCv notification on scope exit or explicit release().
    class ActiveCallGuard {
    public:
        ActiveCallGuard() = default;
        explicit ActiveCallGuard(std::shared_ptr<CoreState> core)
            : core_(std::move(core)), active_(true) {}

        ~ActiveCallGuard() {
            release();
        }

        ActiveCallGuard(const ActiveCallGuard &) = delete;
        ActiveCallGuard &operator=(const ActiveCallGuard &) = delete;

        ActiveCallGuard(ActiveCallGuard &&other) noexcept
            : core_(std::move(other.core_)), active_(other.active_) {
            other.active_ = false;
        }

        ActiveCallGuard &operator=(ActiveCallGuard &&other) noexcept {
            if (this != &other) {
                release();
                core_ = std::move(other.core_);
                active_ = other.active_;
                other.active_ = false;
            }
            return *this;
        }

        void release() {
            if (!active_ || !core_) {
                return;
            }
            active_ = false;
            bool drained = false;
            {
                std::lock_guard<std::mutex> lk(core_->mutex);
                if (core_->activeCalls > 0) {
                    --core_->activeCalls;
                }
                drained = (core_->activeCalls == 0);
            }
            if (drained) {
                core_->drainCv.notify_all();
            }
            core_.reset();
        }

    private:
        std::shared_ptr<CoreState> core_;
        bool active_ = false;
    };
};

TaskGroupCoordinator::TaskGroupCoordinator(
    Core::CancellationRegistry *cancellationRegistry,
    SqliteStore *store
)
    : core_(std::make_shared<CoreState>()) {
    if (!cancellationRegistry) {
        ownedRegistry_ = std::make_unique<Core::CancellationRegistry>();
        core_->registry = ownedRegistry_.get();
    } else {
        core_->registry = cancellationRegistry;
    }
    core_->store = store;
}

TaskGroupCoordinator::~TaskGroupCoordinator() {
    QStringList toCancel;
    Core::CancellationRegistry *reg = nullptr;
    {
        std::lock_guard<std::mutex> lk(core_->mutex);
        core_->alive = false;
        reg = core_->registry;
        toCancel = core_->activeGroups.keys();
        core_->activeGroups.clear();
    }
    if (reg) {
        for (const QString &gid : toCancel) {
            reg->cancel(gid);
        }
    }
    // Wait until every in-flight callback/pump/finalize holding registry or store drains
    // before nulling pointers and destroying ownedRegistry_.
    {
        std::unique_lock<std::mutex> lk(core_->mutex);
        core_->drainCv.wait(lk, [&]() { return core_->activeCalls == 0; });
        core_->registry = nullptr;
        core_->store = nullptr;
    }
    if (reg) {
        for (const QString &gid : toCancel) {
            reg->unregister(gid);
        }
    }
}

QString TaskGroupCoordinator::submitGroup(
    const QList<WorkItem> &items,
    GroupPolicy policy,
    int maxConcurrency,
    GroupDoneCallback onDone,
    const QString &explicitGroupId,
    const QString &parentTaskId
) {
    const int clampedConc = std::clamp(maxConcurrency, kMinConcurrency, kMaxConcurrency);
    const QString gid = !explicitGroupId.trimmed().isEmpty()
        ? explicitGroupId.trimmed()
        : (QStringLiteral("grp_") + QString::fromLatin1(Crypto::randomBytes(12).toHex()));
    const QString cleanParent = parentTaskId.trimmed();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    auto group = std::make_shared<GroupState>();
    group->groupId = gid;
    group->parentTaskId = cleanParent;
    group->policy = policy;
    group->maxConcurrency = clampedConc;
    group->totalItems = static_cast<int>(items.size());
    group->createdAtMs = now;
    group->items = items;
    group->onDone = std::move(onDone);
    group->results.resize(items.size());
    group->itemFinished.assign(static_cast<size_t>(items.size()), false);
    for (int i = 0; i < group->totalItems; ++i) {
        group->results[i].index = i;
    }

    Core::CancellationRegistry *reg = nullptr;
    SqliteStore *store = nullptr;
    CoreState::ActiveCallGuard callGuard;
    {
        std::lock_guard<std::mutex> lk(core_->mutex);
        if (!core_->alive) {
            return {};
        }
        reg = core_->registry;
        store = core_->store;
        core_->activeGroups.insert(gid, group);
        ++core_->activeCalls;
        callGuard = CoreState::ActiveCallGuard(core_);
    }

    if (reg) {
        (void)reg->registerToken(gid, cleanParent);
    }

    if (store && store->isOpen()) {
        TaskGroupRow row;
        row.groupId = gid;
        row.parentTaskId = cleanParent;
        row.policy = groupPolicyToString(policy);
        row.maxConcurrency = clampedConc;
        row.totalItems = group->totalItems;
        row.status = QStringLiteral("running");
        row.createdAtMs = now;
        row.updatedAtMs = now;
        (void)store->upsertTaskGroup(row);
    }

    callGuard.release();
    pump(core_, group);
    return gid;
}

bool TaskGroupCoordinator::cancelGroup(const QString &groupId) {
    const QString gid = groupId.trimmed();
    if (gid.isEmpty()) {
        return false;
    }

    std::shared_ptr<GroupState> group;
    Core::CancellationRegistry *reg = nullptr;
    CoreState::ActiveCallGuard callGuard;
    {
        std::lock_guard<std::mutex> lk(core_->mutex);
        if (!core_->alive) {
            return false;
        }
        auto it = core_->activeGroups.constFind(gid);
        if (it == core_->activeGroups.cend()) {
            return false;
        }
        group = it.value();
        reg = core_->registry;
        ++core_->activeCalls;
        callGuard = CoreState::ActiveCallGuard(core_);
    }

    bool shouldCancelRegistry = false;
    {
        std::lock_guard<std::mutex> glk(group->mutex);
        if (group->finalized) {
            return false;
        }
        group->halted = true;
        group->explicitlyCancelled = true;
        if (!group->cancelRequested) {
            group->cancelRequested = true;
            shouldCancelRegistry = true;
        }
    }

    if (shouldCancelRegistry && reg) {
        reg->cancel(gid);
    }

    callGuard.release();
    pump(core_, group);
    return true;
}

bool TaskGroupCoordinator::isGroupActive(const QString &groupId) const {
    std::lock_guard<std::mutex> lk(core_->mutex);
    return core_->activeGroups.contains(groupId.trimmed());
}

int TaskGroupCoordinator::activeGroupCount() const {
    std::lock_guard<std::mutex> lk(core_->mutex);
    return static_cast<int>(core_->activeGroups.size());
}

std::optional<TaskGroupSummary> TaskGroupCoordinator::groupSummary(const QString &groupId) const {
    const QString gid = groupId.trimmed();
    std::shared_ptr<GroupState> active;
    {
        std::lock_guard<std::mutex> lk(core_->mutex);
        if (const auto cit = core_->completedSummaries.constFind(gid); cit != core_->completedSummaries.cend()) {
            return cit.value();
        }
        if (const auto ait = core_->activeGroups.constFind(gid); ait != core_->activeGroups.cend()) {
            active = ait.value();
        }
    }
    if (!active) {
        return std::nullopt;
    }
    std::lock_guard<std::mutex> glk(active->mutex);
    TaskGroupSummary sum;
    sum.groupId = active->groupId;
    sum.parentTaskId = active->parentTaskId;
    sum.policy = active->policy;
    sum.maxConcurrency = active->maxConcurrency;
    sum.status = active->explicitlyCancelled ? QStringLiteral("cancelled") : QStringLiteral("running");
    sum.winnerIndex = active->winnerIndex;
    sum.totalItems = active->totalItems;
    sum.completedItems = active->completedItems;
    sum.failedItems = active->failedItems;
    sum.cancelledItems = active->cancelledItems;
    sum.results = active->results;
    return sum;
}

void TaskGroupCoordinator::pump(
    const std::shared_ptr<CoreState> &core,
    const std::shared_ptr<GroupState> &group
) {
    {
        std::lock_guard<std::mutex> glk(group->mutex);
        if (group->finalized) {
            return;
        }
        if (group->pumping) {
            group->pumpNeeded = true;
            return;
        }
        group->pumping = true;
    }

    for (;;) {
        int launchIdx = -1;
        WorkItem launchFn;
        std::stop_token launchToken;
        QString childTokenId;
        bool shouldFinalize = false;

        Core::CancellationRegistry *reg = nullptr;
        CoreState::ActiveCallGuard callGuard;
        bool notAlive = false;
        {
            std::lock_guard<std::mutex> clk(core->mutex);
            if (!core->alive) {
                notAlive = true;
            } else {
                reg = core->registry;
                ++core->activeCalls;
                callGuard = CoreState::ActiveCallGuard(core);
            }
        }
        if (notAlive) {
            std::lock_guard<std::mutex> glk(group->mutex);
            group->pumping = false;
            return;
        }

        {
            std::lock_guard<std::mutex> glk(group->mutex);
            group->pumpNeeded = false;

            if (group->halted) {
                while (group->nextToLaunch < group->totalItems) {
                    const int cIdx = group->nextToLaunch++;
                    if (!group->itemFinished[static_cast<size_t>(cIdx)]) {
                        auto &r = group->results[cIdx];
                        r.index = cIdx;
                        r.completed = false;
                        r.succeeded = false;
                        r.cancelled = true;
                        r.error = QStringLiteral("cancelled");
                        group->itemFinished[static_cast<size_t>(cIdx)] = true;
                        ++group->cancelledItems;
                    }
                    group->items[cIdx] = {};
                }
                if (group->inFlight == 0 && !group->finalized) {
                    group->finalized = true;
                    group->pumping = false;
                    shouldFinalize = true;
                }
            } else if (group->inFlight < group->maxConcurrency && group->nextToLaunch < group->totalItems) {
                launchIdx = group->nextToLaunch++;
                launchFn = std::move(group->items[launchIdx]);
                ++group->inFlight;
                childTokenId = group->groupId + QLatin1Char(':') + QString::number(launchIdx);
                if (reg) {
                    launchToken = reg->registerToken(childTokenId, group->groupId);
                }
            } else if (group->inFlight == 0 && group->nextToLaunch == group->totalItems && !group->finalized) {
                group->finalized = true;
                group->pumping = false;
                shouldFinalize = true;
            }

            if (!shouldFinalize && launchIdx < 0) {
                if (group->pumpNeeded) {
                    continue;
                }
                group->pumping = false;
                return;
            }
        }

        callGuard.release();

        if (shouldFinalize) {
            finalizeGroup(core, group);
            return;
        }

        std::weak_ptr<CoreState> weakCore = core;
        CompletionCallback doneCb = [weakCore, group, launchIdx, childTokenId, launchToken](
                                        bool ok,
                                        const QJsonObject &result,
                                        const QString &error
                                    ) {
            const auto lockedCore = weakCore.lock();
            if (!lockedCore) {
                return;
            }
            Core::CancellationRegistry *cbReg = nullptr;
            CoreState::ActiveCallGuard cbGuard;
            {
                std::lock_guard<std::mutex> clk(lockedCore->mutex);
                if (!lockedCore->alive) {
                    return;
                }
                cbReg = lockedCore->registry;
                ++lockedCore->activeCalls;
                cbGuard = CoreState::ActiveCallGuard(lockedCore);
            }

            bool triggerCancel = false;
            {
                std::lock_guard<std::mutex> glk(group->mutex);
                if (group->itemFinished[static_cast<size_t>(launchIdx)]) {
                    return; // Guard against duplicate completion callbacks
                }
                group->itemFinished[static_cast<size_t>(launchIdx)] = true;
                if (group->inFlight > 0) {
                    --group->inFlight;
                }

                TaskGroupItemResult &r = group->results[launchIdx];
                r.index = launchIdx;
                if (ok) {
                    r.completed = true;
                    r.succeeded = true;
                    r.cancelled = false;
                    r.result = result;
                    r.error.clear();
                    ++group->completedItems;

                    if (group->policy == GroupPolicy::FirstSuccess && !group->halted) {
                        group->halted = true;
                        group->winnerIndex = launchIdx;
                        if (!group->cancelRequested) {
                            group->cancelRequested = true;
                            triggerCancel = true;
                        }
                    }
                } else {
                    const bool wasCancelled = group->halted
                        && (launchToken.stop_requested() || error.trimmed().toLower() == QLatin1String("cancelled"));
                    if (wasCancelled) {
                        r.completed = false;
                        r.succeeded = false;
                        r.cancelled = true;
                        r.error = error.isEmpty() ? QStringLiteral("cancelled") : error;
                        ++group->cancelledItems;
                    } else {
                        r.completed = true;
                        r.succeeded = false;
                        r.cancelled = false;
                        r.result = result;
                        r.error = error.isEmpty() ? QStringLiteral("failed") : error;
                        ++group->failedItems;

                        if (group->policy == GroupPolicy::FailFast && !group->halted) {
                            group->halted = true;
                            if (!group->cancelRequested) {
                                group->cancelRequested = true;
                                triggerCancel = true;
                            }
                        }
                    }
                }
            }

            if (cbReg) {
                cbReg->unregister(childTokenId);
                if (triggerCancel) {
                    cbReg->cancel(group->groupId);
                }
            }

            cbGuard.release();
            pump(lockedCore, group);
        };

        if (!launchFn) {
            doneCb(false, {}, QStringLiteral("empty_work_item"));
        } else {
            launchFn(launchIdx, launchToken, std::move(doneCb));
        }
    }
}

void TaskGroupCoordinator::finalizeGroup(
    const std::shared_ptr<CoreState> &core,
    const std::shared_ptr<GroupState> &group
) {
    TaskGroupSummary summary;
    GroupDoneCallback onDone;
    qint64 createdAtMs = 0;

    {
        std::lock_guard<std::mutex> glk(group->mutex);
        summary.groupId = group->groupId;
        summary.parentTaskId = group->parentTaskId;
        summary.policy = group->policy;
        summary.maxConcurrency = group->maxConcurrency;
        summary.winnerIndex = group->winnerIndex;
        summary.totalItems = group->totalItems;
        summary.completedItems = group->completedItems;
        summary.failedItems = group->failedItems;
        summary.cancelledItems = group->cancelledItems;
        summary.results = group->results;
        createdAtMs = group->createdAtMs;
        onDone = std::move(group->onDone);

        if (group->explicitlyCancelled) {
            summary.status = QStringLiteral("cancelled");
        } else if (group->policy == GroupPolicy::FirstSuccess) {
            summary.status = (group->winnerIndex >= 0 || group->totalItems == 0)
                ? QStringLiteral("completed")
                : QStringLiteral("failed");
        } else {
            summary.status = (group->failedItems == 0)
                ? QStringLiteral("completed")
                : QStringLiteral("failed");
        }
    }

    // Results are pre-indexed 0..N-1; enforce deterministic index order defensively.
    std::sort(summary.results.begin(), summary.results.end(), [](const TaskGroupItemResult &a, const TaskGroupItemResult &b) {
        return a.index < b.index;
    });

    Core::CancellationRegistry *reg = nullptr;
    SqliteStore *store = nullptr;
    CoreState::ActiveCallGuard callGuard;
    {
        std::lock_guard<std::mutex> clk(core->mutex);
        if (!core->alive) {
            return;
        }
        reg = core->registry;
        store = core->store;
        core->activeGroups.remove(summary.groupId);
        core->completedSummaries.insert(summary.groupId, summary);
        ++core->activeCalls;
        callGuard = CoreState::ActiveCallGuard(core);
    }

    if (reg) {
        reg->unregister(summary.groupId);
    }

    if (store && store->isOpen()) {
        TaskGroupRow row;
        row.groupId = summary.groupId;
        row.parentTaskId = summary.parentTaskId;
        row.policy = groupPolicyToString(summary.policy);
        row.maxConcurrency = summary.maxConcurrency;
        row.totalItems = summary.totalItems;
        row.completedItems = summary.completedItems;
        row.failedItems = summary.failedItems;
        row.cancelledItems = summary.cancelledItems;
        row.status = summary.status;
        row.summary = summary.toJson();
        row.createdAtMs = createdAtMs;
        row.updatedAtMs = QDateTime::currentMSecsSinceEpoch();
        (void)store->upsertTaskGroup(row);
    }

    callGuard.release();

    if (onDone) {
        onDone(summary.results);
    }
}

} // namespace OmarchyKit::AgentMesh
