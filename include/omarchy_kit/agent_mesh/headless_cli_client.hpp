// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/app_identity.hpp"
#include "omarchy_kit/core/pidfd_process_guard.hpp"
#include "omarchy_kit/core/privacy_redactor.hpp"

#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>

#include <memory>

namespace OmarchyKit::AgentMesh {

class HeadlessCliClient : public QObject {
    Q_OBJECT

public:
    struct CommandSpec {
        QString program;
        QStringList args;
        bool valid = false;
    };

    explicit HeadlessCliClient(
        const Core::AppIdentity &identity = {},
        const QString &mcpServerName = {},
        const QString &toolPrefix = {},
        QObject *parent = nullptr
    );
    ~HeadlessCliClient() override;

    bool isBusy() const { return proc_ != nullptr; }
    void setPrivacyPolicy(
        Core::PrivacyTier tier,
        const QString &privacyLockDir = {},
        bool redactContacts = false
    );
    void cancel();
    void runPrompt(
        const QString &harnessId,
        const QString &modelId,
        const QString &workspaceDir,
        const QString &selfExePath,
        const QString &liveOrigin,
        const QString &bearerToken,
        const QString &systemContext,
        const QString &userMessage
    );

    static CommandSpec buildCommandSpec(
        const QString &harnessId,
        const QString &modelId,
        const QString &mcpConfigPath,
        const QString &systemContext,
        const QString &userMessage,
        const Core::AppIdentity &identity = {},
        const QString &mcpServerName = {},
        const QString &toolPrefix = {}
    );

signals:
    void completed(const QString &fullText);
    void failed(const QString &error);

private:
    QString writeTempMcpConfig(
        const QString &workspaceDir,
        const QString &selfExePath,
        const QString &liveOrigin,
        const QString &bearerToken
    ) const;

    Core::AppIdentity identity_;
    QString mcpServerName_;
    QString toolPrefix_;
    Core::PrivacyTier privacyTier_ = Core::PrivacyTier::Standard;
    QString privacyLockDir_;
    bool redactContacts_ = false;
    Core::PidfdProcessGuard processGuard_;
    std::unique_ptr<QTemporaryDir> tempConfigDir_;
    QProcess *proc_ = nullptr;
    QTimer timeout_;
};

} // namespace OmarchyKit::AgentMesh
