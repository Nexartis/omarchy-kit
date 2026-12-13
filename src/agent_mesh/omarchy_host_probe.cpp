// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/omarchy_host_probe.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>

namespace OmarchyKit::AgentMesh {

namespace {

struct CmdResult {
    bool ok = false;
    QString stdoutText;
    QString stderrText;
};

CmdResult runQuick(const QString &program, const QStringList &args, int timeoutMs = 2000) {
    CmdResult out;
    QProcess proc;
    proc.start(program, args);
    if (!proc.waitForStarted(qMin(timeoutMs, 1000))) {
        return out;
    }
    if (!proc.waitForFinished(timeoutMs)) {
        proc.kill();
        proc.waitForFinished(500);
        return out;
    }
    out.ok = (proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0);
    out.stdoutText = QString::fromUtf8(proc.readAllStandardOutput()).trimmed();
    out.stderrText = QString::fromUtf8(proc.readAllStandardError()).trimmed();
    return out;
}

QString readTrimmedFile(const QString &path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QString::fromUtf8(f.readAll()).trimmed();
}

QString effectiveServerName(const Core::AppIdentity &identity, const QString &mcpServerName) {
    return mcpServerName.trimmed().isEmpty() ? identity.appId : mcpServerName.trimmed();
}

} // namespace

QVariantMap HarnessDescriptor::toVariantMap() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("label"), label},
        {QStringLiteral("transport"), transport},
        {QStringLiteral("installed"), installed},
        {QStringLiteral("mcpSupported"), mcpSupported},
    };
}

QVariantMap OmarchyHostInfo::toVariantMap() const {
    QVariantList harnessList;
    for (const HarnessDescriptor &h : harnesses) {
        harnessList.append(h.toVariantMap());
    }
    return {
        {QStringLiteral("isOmarchy"), isOmarchy},
        {QStringLiteral("defaultAgent"), defaultAgent},
        {QStringLiteral("defaultLocalModel"), defaultLocalModel},
        {QStringLiteral("installedAgents"), installedAgents},
        {QStringLiteral("acpCapableAgents"), acpCapableAgents},
        {QStringLiteral("harnesses"), harnessList},
        {QStringLiteral("dictationBackend"), dictationBackend},
        {QStringLiteral("localModels"), localModels},
        {QStringLiteral("mcpCliAvailable"), mcpCliAvailable},
        {QStringLiteral("mcpRegistered"), mcpRegistered},
        {QStringLiteral("legacyMcpRegistered"), legacyMcpRegistered},
        {QStringLiteral("legacyMcpServerName"), legacyMcpServerName},
    };
}

QString OmarchyHostProbe::readDefaultAgentFile(const QString &path) {
    const QString target = path.isEmpty() ? (QDir::homePath() + QStringLiteral("/.config/omarchy/defaults/agent")) : path;
    return readTrimmedFile(target);
}

QString OmarchyHostProbe::harnessDisplayName(const QString &harnessId) {
    const QString id = harnessId.trimmed().toLower();
    if (id == QLatin1String("agy")) return QStringLiteral("Antigravity (Gemini)");
    if (id == QLatin1String("opencode")) return QStringLiteral("OpenCode");
    if (id == QLatin1String("claude")) return QStringLiteral("Claude Code");
    if (id == QLatin1String("codex")) return QStringLiteral("Codex");
    if (id == QLatin1String("pi")) return QStringLiteral("Pi");
    if (id == QLatin1String("local")) return QStringLiteral("Omarchy Local AI");
    if (id == QLatin1String("curator")) return QStringLiteral("Local Curator");
    return harnessId;
}

QString OmarchyHostProbe::harnessTransport(const QString &harnessId) {
    const QString id = harnessId.trimmed().toLower();
    if (id == QLatin1String("agy") || id == QLatin1String("opencode")) {
        return QStringLiteral("acp");
    }
    if (id == QLatin1String("claude") || id == QLatin1String("codex") || id == QLatin1String("pi")) {
        return QStringLiteral("cli");
    }
    if (id == QLatin1String("local")) {
        return QStringLiteral("local");
    }
    return QStringLiteral("curator");
}

OmarchyHostInfo OmarchyHostProbe::probe(
    const Core::AppIdentity &identity,
    const QStringList &legacyAppIds,
    const QString &mcpServerName,
    bool mockMode
) {
    OmarchyHostInfo info;
    if (mockMode || identity.envFallback(QStringLiteral("MOCK")) == QLatin1String("1")) {
        info.isOmarchy = true;
        info.defaultAgent = QStringLiteral("agy");
        info.installedAgents = {QStringLiteral("agy"), QStringLiteral("pi")};
        info.acpCapableAgents = {QStringLiteral("agy")};
        info.harnesses = {
            {QStringLiteral("agy"), harnessDisplayName(QStringLiteral("agy")), QStringLiteral("acp"), true, true},
            {QStringLiteral("pi"), harnessDisplayName(QStringLiteral("pi")), QStringLiteral("cli"), true, false},
        };
        info.dictationBackend = QStringLiteral("superwhisper");
        info.mcpCliAvailable = true;
        info.mcpRegistered = false;
        return info;
    }

    const QString defaultAgentBin = QStandardPaths::findExecutable(QStringLiteral("omarchy-default-agent"));
    info.isOmarchy = QFileInfo::exists(QStringLiteral("/usr/share/omarchy")) || !defaultAgentBin.isEmpty();

    info.defaultAgent = readDefaultAgentFile();
    if (info.defaultAgent.isEmpty() && !defaultAgentBin.isEmpty()) {
        const auto res = runQuick(defaultAgentBin, {}, 1500);
        if (res.ok && !res.stdoutText.isEmpty()) {
            info.defaultAgent = res.stdoutText;
        }
    }
    info.defaultLocalModel = readTrimmedFile(QDir::homePath() + QStringLiteral("/.config/omarchy/defaults/local-model"));

    static const QStringList kHarnesses{
        QStringLiteral("agy"),
        QStringLiteral("opencode"),
        QStringLiteral("claude"),
        QStringLiteral("codex"),
        QStringLiteral("pi"),
        QStringLiteral("local"),
    };

    for (const QString &h : kHarnesses) {
        bool installed = false;
        if (h == QLatin1String("local")) {
            installed = !QStandardPaths::findExecutable(QStringLiteral("omarchy-local-ai")).isEmpty();
        } else if (!defaultAgentBin.isEmpty()) {
            installed = runQuick(defaultAgentBin, {QStringLiteral("--installed"), h}, 1000).ok;
        } else {
            installed = !QStandardPaths::findExecutable(h).isEmpty();
        }
        const QString transport = harnessTransport(h);
        if (installed) {
            info.installedAgents.append(h);
            if (transport == QLatin1String("acp")) {
                info.acpCapableAgents.append(h);
            }
            info.harnesses.append({
                h,
                harnessDisplayName(h),
                transport,
                true,
                h == QLatin1String("agy") || h == QLatin1String("opencode") || h == QLatin1String("claude"),
            });
        }
    }
    if (info.defaultAgent.isEmpty() && !info.installedAgents.isEmpty()) {
        info.defaultAgent = info.installedAgents.first();
    }

    const QString dictBin = QStandardPaths::findExecutable(QStringLiteral("omarchy-default-dictation"));
    if (!dictBin.isEmpty()) {
        const auto res = runQuick(dictBin, {}, 1200);
        if (res.ok && !res.stdoutText.isEmpty()) {
            info.dictationBackend = res.stdoutText;
        }
    }

    const QString localAiBin = QStandardPaths::findExecutable(QStringLiteral("omarchy-local-ai"));
    if (!localAiBin.isEmpty()) {
        const auto res = runQuick(localAiBin, {QStringLiteral("status"), QStringLiteral("--json")}, 1500);
        if (res.ok && res.stdoutText.startsWith(QLatin1Char('{'))) {
            const QJsonObject obj = QJsonDocument::fromJson(res.stdoutText.toUtf8()).object();
            const QJsonObject models = obj.value(QStringLiteral("models")).toObject();
            info.localModels = models.keys();
        }
    }

    const QString serverName = effectiveServerName(identity, mcpServerName);
    const QString agyBin = QStandardPaths::findExecutable(QStringLiteral("agy"));
    info.mcpCliAvailable = !agyBin.isEmpty();
    if (info.mcpCliAvailable) {
        const auto listRes = runQuick(agyBin, {QStringLiteral("mcp"), QStringLiteral("list")}, 2000);
        if (listRes.ok) {
            bool enabled = false;
            QString cmd;
            QString type;
            if (parseAgyMcpListEntry(listRes.stdoutText, serverName, &enabled, &cmd, &type) && enabled) {
                const bool isUrl = cmd.startsWith(QLatin1String("http://"), Qt::CaseInsensitive)
                    || cmd.startsWith(QLatin1String("https://"), Qt::CaseInsensitive)
                    || cmd.startsWith(QLatin1String("ws://"), Qt::CaseInsensitive)
                    || cmd.startsWith(QLatin1String("wss://"), Qt::CaseInsensitive);
                const bool isNonStdio = !type.isEmpty()
                    && type.compare(QLatin1String("stdio"), Qt::CaseInsensitive) != 0;
                bool cmdValid = false;
                if (isNonStdio || isUrl) {
                    cmdValid = true;
                } else if (cmd.startsWith(QLatin1Char('/'))) {
                    cmdValid = QFileInfo::exists(cmd);
                } else if (!cmd.isEmpty()) {
                    cmdValid = !QStandardPaths::findExecutable(cmd).isEmpty();
                }
                info.mcpRegistered = cmdValid;
            }
            QString legacyServer;
            if (detectLegacyEnabledRegistration(
                    listRes.stdoutText,
                    serverName,
                    legacyAppIds,
                    QCoreApplication::applicationFilePath(),
                    &legacyServer
                )) {
                info.legacyMcpRegistered = true;
                info.legacyMcpServerName = legacyServer;
            }
        }
    }

    return info;
}

QPair<bool, QString> OmarchyHostProbe::registerMcpServer(
    const QString &selfExecutablePath,
    const Core::AppIdentity &identity,
    const QString &mcpServerName,
    bool mockMode
) {
    const QString serverName = effectiveServerName(identity, mcpServerName);
    if (mockMode || identity.envFallback(QStringLiteral("MOCK")) == QLatin1String("1")) {
        return {true, QStringLiteral("Registered mock MCP server in agy")};
    }

    const QString agyBin = QStandardPaths::findExecutable(QStringLiteral("agy"));
    if (agyBin.isEmpty()) {
        return {false, QStringLiteral("agy CLI not found on PATH")};
    }

    const QString exe = selfExecutablePath.isEmpty() ? identity.appId : selfExecutablePath;
    const auto addRes = runQuick(
        agyBin,
        {QStringLiteral("mcp"), QStringLiteral("add"), serverName, QStringLiteral("--"), exe, QStringLiteral("--mcp-bridge")},
        4000
    );
    if (!addRes.ok) {
        return {false, addRes.stderrText.isEmpty() ? QStringLiteral("agy mcp add failed") : addRes.stderrText};
    }

    runQuick(agyBin, {QStringLiteral("mcp"), QStringLiteral("enable"), serverName}, 3000);
    return {true, QStringLiteral("Registered & enabled %1 (%2 --mcp-bridge)").arg(serverName, exe)};
}

bool OmarchyHostProbe::parseAgyMcpListEntry(
    const QString &listOutput,
    const QString &serverName,
    bool *enabledOut,
    QString *commandOut,
    QString *typeOut
) {
    if (enabledOut) *enabledOut = false;
    if (commandOut) commandOut->clear();
    if (typeOut) typeOut->clear();
    const QString target = serverName.trimmed();
    if (target.isEmpty()) {
        return false;
    }

    static const QRegularExpression wsRe(QStringLiteral("\\s+"));
    for (const QString &rawLine : listOutput.split(QLatin1Char('\n'))) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1String("NAME"))) {
            continue;
        }
        const QStringList cols = line.split(wsRe, Qt::SkipEmptyParts);
        if (cols.size() < 4) {
            continue;
        }
        if (cols.at(0) != target) {
            continue;
        }
        if (typeOut) *typeOut = cols.at(1);
        if (enabledOut) *enabledOut = (cols.at(2).compare(QLatin1String("enabled"), Qt::CaseInsensitive) == 0);
        if (commandOut) *commandOut = cols.at(3);
        return true;
    }
    return false;
}

bool OmarchyHostProbe::shouldRemoveStaleRegistration(
    const QString &registeredCommand,
    const QString &selfExecutablePath,
    bool allowCanonicalSelfMatch,
    const QString &transportType
) {
    const QString type = transportType.trimmed();
    if (!type.isEmpty() && type.compare(QLatin1String("stdio"), Qt::CaseInsensitive) != 0) {
        return false;
    }

    const QString cmd = registeredCommand.trimmed();
    if (cmd.isEmpty()) {
        return true;
    }
    if (cmd.startsWith(QLatin1String("http://"), Qt::CaseInsensitive)
        || cmd.startsWith(QLatin1String("https://"), Qt::CaseInsensitive)
        || cmd.startsWith(QLatin1String("ws://"), Qt::CaseInsensitive)
        || cmd.startsWith(QLatin1String("wss://"), Qt::CaseInsensitive)) {
        return false;
    }

    QString resolvedPath;
    if (cmd.startsWith(QLatin1Char('/'))) {
        if (!QFileInfo::exists(cmd)) {
            return true;
        }
        resolvedPath = cmd;
    } else {
        resolvedPath = QStandardPaths::findExecutable(cmd);
        if (resolvedPath.isEmpty()) {
            return true;
        }
    }

    if (!allowCanonicalSelfMatch) {
        return false;
    }

    const QString regCanon = QFileInfo(resolvedPath).canonicalFilePath();
    const QString selfCanon = QFileInfo(selfExecutablePath).canonicalFilePath();
    return !regCanon.isEmpty() && !selfCanon.isEmpty() && regCanon == selfCanon;
}

bool OmarchyHostProbe::detectLegacyEnabledRegistration(
    const QString &listOutput,
    const QString &canonicalServerName,
    const QStringList &legacyAppIds,
    const QString &selfExecutablePath,
    QString *legacyServerNameOut
) {
    if (legacyServerNameOut) {
        legacyServerNameOut->clear();
    }
    for (const QString &legacyId : legacyAppIds) {
        if (legacyId.isEmpty() || legacyId == canonicalServerName) {
            continue;
        }
        bool legEnabled = false;
        QString legCmd;
        QString legType;
        if (parseAgyMcpListEntry(listOutput, legacyId, &legEnabled, &legCmd, &legType)
            && legEnabled
            && shouldRemoveStaleRegistration(legCmd, selfExecutablePath, /*allowCanonicalSelfMatch=*/true, legType)) {
            if (legacyServerNameOut) {
                *legacyServerNameOut = legacyId;
            }
            return true;
        }
    }
    return false;
}

QPair<bool, QString> OmarchyHostProbe::unregisterStaleMcpServer(
    const QString &serverName,
    bool mockMode,
    bool allowCanonicalSelfMatch
) {
    const QString name = serverName.trimmed();
    static const QRegularExpression validServerNameRe(QStringLiteral("\\A[A-Za-z0-9._-]{1,64}\\z"));
    if (name.isEmpty() || !validServerNameRe.match(name).hasMatch()) {
        return {false, QStringLiteral("invalid_server_name")};
    }
    if (mockMode) {
        return {true, QStringLiteral("Removed stale mock MCP server %1").arg(name)};
    }

    const QString agyBin = QStandardPaths::findExecutable(QStringLiteral("agy"));
    if (agyBin.isEmpty()) {
        return {false, QStringLiteral("agy CLI not installed")};
    }

    const auto listRes = runQuick(agyBin, {QStringLiteral("mcp"), QStringLiteral("list")}, 2000);
    if (!listRes.ok) {
        return {false, QStringLiteral("agy mcp list failed")};
    }

    QString cmd;
    QString type;
    if (!parseAgyMcpListEntry(listRes.stdoutText, name, nullptr, &cmd, &type)) {
        return {false, QStringLiteral("not_registered")};
    }
    if (!shouldRemoveStaleRegistration(cmd, QCoreApplication::applicationFilePath(), allowCanonicalSelfMatch, type)) {
        return {false, QStringLiteral("binary_still_exists")};
    }

    const auto res = runQuick(agyBin, {QStringLiteral("mcp"), QStringLiteral("remove"), QStringLiteral("--"), name}, 4000);
    return {res.ok, res.ok ? QStringLiteral("Removed stale MCP server %1").arg(name) : res.stderrText};
}

QPair<bool, QString> OmarchyHostProbe::unregisterMcpServer(
    const Core::AppIdentity &identity,
    const QString &mcpServerName,
    bool mockMode
) {
    const QString serverName = effectiveServerName(identity, mcpServerName);
    if (mockMode || identity.envFallback(QStringLiteral("MOCK")) == QLatin1String("1")) {
        return {true, QStringLiteral("Removed mock MCP server from agy")};
    }

    const QString agyBin = QStandardPaths::findExecutable(QStringLiteral("agy"));
    if (agyBin.isEmpty()) {
        return {true, QStringLiteral("agy CLI not installed")};
    }

    const auto res = runQuick(agyBin, {QStringLiteral("mcp"), QStringLiteral("remove"), QStringLiteral("--"), serverName}, 4000);
    return {res.ok, res.ok ? QStringLiteral("Removed %1 from agy MCP").arg(serverName) : res.stderrText};
}

OmarchyAgentWatcher::OmarchyAgentWatcher(const QString &defaultsDir, QObject *parent)
    : QObject(parent),
      defaultsDir_(defaultsDir.isEmpty() ? (QDir::homePath() + QStringLiteral("/.config/omarchy/defaults")) : defaultsDir) {
    debounce_.setSingleShot(true);
    debounce_.setInterval(80);
    connect(&watcher_, &QFileSystemWatcher::directoryChanged, this, [this] { debounce_.start(); });
    connect(&watcher_, &QFileSystemWatcher::fileChanged, this, [this] { debounce_.start(); });
    connect(&debounce_, &QTimer::timeout, this, &OmarchyAgentWatcher::reload);
    reload();
}

void OmarchyAgentWatcher::reload() {
    const QStringList paths = watcher_.files() + watcher_.directories();
    if (!paths.isEmpty()) {
        watcher_.removePaths(paths);
    }

    QString ancestor = defaultsDir_;
    while (!QFileInfo::exists(ancestor) && ancestor != QLatin1String("/")) {
        ancestor = QFileInfo(ancestor).absolutePath();
    }
    QStringList candidates{
        ancestor,
        QFileInfo(ancestor).absolutePath(),
        defaultsDir_,
        defaultsDir_ + QStringLiteral("/agent"),
        defaultsDir_ + QStringLiteral("/local-model"),
    };
    candidates.removeDuplicates();
    for (const QString &p : candidates) {
        if (QFileInfo::exists(p)) {
            watcher_.addPath(p);
        }
    }

    const QString nextAgent = readTrimmedFile(defaultsDir_ + QStringLiteral("/agent"));
    const QString nextLocalModel = readTrimmedFile(defaultsDir_ + QStringLiteral("/local-model"));
    if (nextAgent != defaultAgent_ || nextLocalModel != defaultLocalModel_) {
        defaultAgent_ = nextAgent;
        defaultLocalModel_ = nextLocalModel;
        emit changed();
    }
}

} // namespace OmarchyKit::AgentMesh
