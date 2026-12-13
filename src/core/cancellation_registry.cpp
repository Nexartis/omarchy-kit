// SPDX-License-Identifier: MIT
#include "omarchy_kit/core/cancellation_registry.hpp"

#include <QQueue>

#include <vector>

namespace OmarchyKit::Core {

namespace {

std::stop_token makeStoppedToken() {
    std::stop_source src;
    src.request_stop();
    return src.get_token();
}

} // namespace

std::stop_token CancellationRegistry::registerToken(const QString &id, const QString &parentId) {
    const QString cleanId = id.trimmed();
    const QString cleanParent = parentId.trimmed();

    std::stop_source replacedOldSource;
    bool stopReplaced = false;

    std::stop_token resultToken;
    {
        std::lock_guard<std::mutex> lock(mutex_);

        if (!cleanParent.isEmpty()) {
            const auto pit = entries_.constFind(cleanParent);
            if (pit != entries_.cend() && pit.value().cancelled) {
                return makeStoppedToken();
            }
        }

        if (cleanId.isEmpty()) {
            return {};
        }

        // If `cleanId` is already registered, detach from its previous parent and prepare
        // to stop its superseded source outside the lock.
        auto existingIt = entries_.find(cleanId);
        if (existingIt != entries_.end()) {
            if (!existingIt.value().parentId.isEmpty()) {
                auto oldParentIt = entries_.find(existingIt.value().parentId);
                if (oldParentIt != entries_.end()) {
                    oldParentIt.value().children.remove(cleanId);
                }
            }
            replacedOldSource = std::move(existingIt.value().source);
            stopReplaced = true;

            // Preserve existing children links on re-registration unless overwritten.
            QSet<QString> preservedChildren = std::move(existingIt.value().children);
            entries_.erase(existingIt);

            Entry entry;
            entry.children = std::move(preservedChildren);
            if (!cleanParent.isEmpty() && cleanParent != cleanId) {
                auto parentIt = entries_.find(cleanParent);
                if (parentIt != entries_.end()) {
                    entry.parentId = cleanParent;
                    parentIt.value().children.insert(cleanId);
                }
            }
            resultToken = entry.source.get_token();
            entries_.insert(cleanId, std::move(entry));
        } else {
            Entry entry;
            if (!cleanParent.isEmpty() && cleanParent != cleanId) {
                auto parentIt = entries_.find(cleanParent);
                if (parentIt != entries_.end()) {
                    entry.parentId = cleanParent;
                    parentIt.value().children.insert(cleanId);
                }
            }
            resultToken = entry.source.get_token();
            entries_.insert(cleanId, std::move(entry));
        }
    }

    if (stopReplaced) {
        replacedOldSource.request_stop();
    }
    return resultToken;
}

bool CancellationRegistry::cancel(const QString &id) {
    const QString cleanId = id.trimmed();
    if (cleanId.isEmpty()) {
        return false;
    }

    std::vector<std::stop_source> toStop;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto rootIt = entries_.find(cleanId);
        if (rootIt == entries_.end()) {
            return false;
        }

        QQueue<QString> queue;
        QSet<QString> visited;
        queue.enqueue(cleanId);
        visited.insert(cleanId);

        while (!queue.isEmpty()) {
            const QString curId = queue.dequeue();
            auto it = entries_.find(curId);
            if (it == entries_.end()) {
                continue;
            }
            if (!it.value().cancelled) {
                it.value().cancelled = true;
                toStop.push_back(it.value().source);
            }
            for (const QString &childId : std::as_const(it.value().children)) {
                if (!visited.contains(childId)) {
                    visited.insert(childId);
                    queue.enqueue(childId);
                }
            }
        }
    }

    // Invoke stop callbacks strictly outside the lock to prevent re-entrant deadlocks.
    for (std::stop_source &src : toStop) {
        src.request_stop();
    }
    return true;
}

void CancellationRegistry::cancelAll() {
    std::vector<std::stop_source> toStop;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        toStop.reserve(entries_.size());
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (!it.value().cancelled) {
                it.value().cancelled = true;
                toStop.push_back(it.value().source);
            }
        }
    }

    for (std::stop_source &src : toStop) {
        src.request_stop();
    }
}

void CancellationRegistry::unregister(const QString &id) {
    const QString cleanId = id.trimmed();
    if (cleanId.isEmpty()) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(cleanId);
    if (it == entries_.end()) {
        return;
    }

    const QString parentId = it.value().parentId;
    const QSet<QString> children = it.value().children;
    entries_.erase(it);

    bool parentExists = false;
    if (!parentId.isEmpty()) {
        auto parentIt = entries_.find(parentId);
        if (parentIt != entries_.end()) {
            parentIt.value().children.remove(cleanId);
            parentExists = true;
        }
    }

    for (const QString &childId : children) {
        auto childIt = entries_.find(childId);
        if (childIt == entries_.end()) {
            continue;
        }
        if (parentExists && childId != parentId) {
            childIt.value().parentId = parentId;
            entries_[parentId].children.insert(childId);
        } else {
            childIt.value().parentId.clear();
        }
    }
}

bool CancellationRegistry::isCancelled(const QString &id) const {
    const QString cleanId = id.trimmed();
    if (cleanId.isEmpty()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = entries_.constFind(cleanId);
    if (it == entries_.cend()) {
        return false;
    }
    return it.value().cancelled || it.value().source.stop_requested();
}

qsizetype CancellationRegistry::activeCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}

} // namespace OmarchyKit::Core
