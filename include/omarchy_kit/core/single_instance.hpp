// SPDX-License-Identifier: MIT
#pragma once

#include <QLocalServer>
#include <QLockFile>
#include <QObject>
#include <QString>

#include <memory>

namespace OmarchyKit::Core {

// Lightweight single-instance AF_UNIX IPC bridge using a 0700 runtime directory,
// QLockFile exclusion, SO_PEERCRED UID verification, and stale-socket recovery.
class SingleInstance : public QObject {
    Q_OBJECT

public:
    explicit SingleInstance(const QString &serverName = {}, QObject *parent = nullptr);
    ~SingleInstance() override;

    QString socketPath() const { return socketPath_; }
    QString lockPath() const { return lockPath_; }
    bool isListening() const { return server_.isListening(); }

    bool tryNotifyExisting(const QString &command = QStringLiteral("activate"), int timeoutMs = 250);
    bool listen(QString *errorOut = nullptr);
    void stop();

signals:
    void commandReceived(const QString &command);

private:
    QString socketPath_;
    QString lockPath_;
    std::unique_ptr<QLockFile> lockFile_;
    QLocalServer server_;
};

} // namespace OmarchyKit::Core
