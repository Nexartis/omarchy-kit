// SPDX-License-Identifier: MIT
#pragma once

#include <QHash>
#include <QSet>
#include <QString>

#include <mutex>
#include <stop_token>

namespace OmarchyKit::Core {

// Thread-safe hierarchical cancellation registry backed by C++20 std::stop_source.
// Cancelling a parent ID recursively cancels all registered descendant IDs.
// Stop callbacks are always invoked outside the internal mutex to prevent deadlocks.
class CancellationRegistry {
public:
    CancellationRegistry() = default;
    ~CancellationRegistry() = default;

    CancellationRegistry(const CancellationRegistry &) = delete;
    CancellationRegistry &operator=(const CancellationRegistry &) = delete;

    // Registers a cancellable token keyed by `id` with an optional `parentId`.
    // If `parentId` is already cancelled at registration time, immediately returns
    // an already-stopped std::stop_token without inserting a stale entry.
    std::stop_token registerToken(const QString &id, const QString &parentId = {});

    // Recursively cancels `id` and all descendant IDs.
    // Returns true if `id` was registered, false if unknown.
    bool cancel(const QString &id);

    // Cancels all currently registered tokens outside the internal lock.
    void cancelAll();

    // Removes `id` from the registry, reparenting any remaining children to `id`'s parent.
    void unregister(const QString &id);

    // Returns true if `id` is registered and has been cancelled.
    bool isCancelled(const QString &id) const;

    // Returns the number of currently registered entries (from registerToken until unregister).
    qsizetype activeCount() const;

private:
    struct Entry {
        std::stop_source source;
        QString parentId;
        QSet<QString> children;
        bool cancelled = false;
    };

    mutable std::mutex mutex_;
    QHash<QString, Entry> entries_;
};

} // namespace OmarchyKit::Core
