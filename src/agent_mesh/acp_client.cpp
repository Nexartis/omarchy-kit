// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/acp_client.hpp"

#include "acp_permission_p.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTimer>

#include <cmath>
#include <limits>
#include <sys/stat.h>

namespace OmarchyKit::AgentMesh {

namespace {

bool isValidServerName(const QString &srv) {
    static const QRegularExpression kServerRe(QStringLiteral("\\A[a-z0-9][a-z0-9._-]*\\z"));
    return kServerRe.match(srv).hasMatch() && !srv.contains(QLatin1String(".."));
}

bool isValidToolPrefix(const QString &prefix) {
    static const QRegularExpression kPrefixRe(QStringLiteral("\\A[a-z0-9][a-z0-9_.-]*\\z"));
    return kPrefixRe.match(prefix).hasMatch() && !prefix.contains(QLatin1String(".."));
}

bool isValidDirectTail(const QString &tail) {
    static const QRegularExpression kTailRe(QStringLiteral("\\A[a-z0-9_]+\\z"));
    return kTailRe.match(tail).hasMatch();
}

bool isValidMcpInnerSyntax(const QString &inner, const QString &tail) {
    static const QRegularExpression kInnerRe(QStringLiteral("\\A[a-z0-9_.-]+\\z"));
    return kInnerRe.match(inner).hasMatch()
        && !inner.contains(QLatin1String(".."))
        && !tail.startsWith(QLatin1Char('-'))
        && !tail.startsWith(QLatin1Char('.'));
}

bool isDangerousKind(const QString &kind) {
    return kind == QLatin1String("execute")
        || kind == QLatin1String("edit")
        || kind == QLatin1String("delete")
        || kind == QLatin1String("move")
        || kind == QLatin1String("switch_mode")
        || kind == QLatin1String("write")
        || kind == QLatin1String("terminal")
        || kind == QLatin1String("exec")
        || kind == QLatin1String("shell")
        || kind == QLatin1String("patch");
}

bool isSafeDirectMcpKind(const QString &kind) {
    return kind.isEmpty()
        || kind == QLatin1String("other")
        || kind == QLatin1String("read")
        || kind == QLatin1String("search")
        || kind == QLatin1String("think")
        || kind == QLatin1String("fetch");
}

bool isToolCallMetaKey(const QString &kl) {
    return kl == QLatin1String("toolcallid")
        || kl == QLatin1String("id")
        || kl == QLatin1String("name")
        || kl == QLatin1String("title")
        || kl == QLatin1String("kind")
        || kl == QLatin1String("status");
}

bool isArgContainerKey(const QString &kl) {
    return kl == QLatin1String("arguments")
        || kl == QLatin1String("args")
        || kl == QLatin1String("rawinput")
        || kl == QLatin1String("input")
        || kl == QLatin1String("params")
        || kl == QLatin1String("parameters")
        || kl == QLatin1String("toolinput");
}

bool isReadFilePathKey(const QString &kl) {
    return kl == QLatin1String("path")
        || kl == QLatin1String("file_path")
        || kl == QLatin1String("filepath");
}

bool isReadFileOptScalarKey(const QString &kl) {
    return kl == QLatin1String("startline")
        || kl == QLatin1String("start_line")
        || kl == QLatin1String("endline")
        || kl == QLatin1String("end_line")
        || kl == QLatin1String("byteoffset")
        || kl == QLatin1String("byte_offset")
        || kl == QLatin1String("offset")
        || kl == QLatin1String("limit")
        || kl == QLatin1String("linestart")
        || kl == QLatin1String("lineend");
}

bool isLocationOptScalarKey(const QString &kl) {
    return kl == QLatin1String("line")
        || kl == QLatin1String("column")
        || kl == QLatin1String("startline")
        || kl == QLatin1String("start_line")
        || kl == QLatin1String("endline")
        || kl == QLatin1String("end_line");
}

bool isCallMcpServerKey(const QString &kl) {
    return kl == QLatin1String("servername")
        || kl == QLatin1String("server_name")
        || kl == QLatin1String("server");
}

bool isCallMcpToolKey(const QString &kl) {
    return kl == QLatin1String("toolname")
        || kl == QLatin1String("tool_name")
        || kl == QLatin1String("tool")
        || kl == QLatin1String("name");
}

bool isCallMcpArgsKey(const QString &kl) {
    return kl == QLatin1String("arguments")
        || kl == QLatin1String("args")
        || kl == QLatin1String("input")
        || kl == QLatin1String("params")
        || kl == QLatin1String("parameters");
}

bool isNestedServerKey(const QString &kl) {
    return kl == QLatin1String("servername")
        || kl == QLatin1String("server_name")
        || kl == QLatin1String("serverid")
        || kl == QLatin1String("server_id")
        || kl == QLatin1String("mcpserver")
        || kl == QLatin1String("mcp_server")
        || kl == QLatin1String("server");
}

bool isIntScalar(const QJsonValue &val) {
    if (val.isNull()) {
        return true;
    }
    if (!val.isDouble()) {
        return false;
    }
    const double d = val.toDouble();
    return std::isfinite(d)
        && std::floor(d) == d
        && d >= -9007199254740991.0
        && d <= 9007199254740991.0;
}

bool parseArgContainer(const QJsonValue &val, QVector<QJsonObject> &out) {
    if (val.isNull() || val.isUndefined()) {
        return true;
    }
    if (val.isObject()) {
        const QJsonObject obj = val.toObject();
        if (!obj.isEmpty()) {
            out.append(obj);
        }
        return true;
    }
    if (val.isString()) {
        const QString text = val.toString().trimmed();
        if (text.isEmpty()) {
            return true;
        }
        const auto doc = Crypto::JcsCanonicalizer::parseStrictJson(text.toUtf8());
        if (!doc.has_value() || !doc->isObject()) {
            return false;
        }
        const QJsonObject obj = doc->object();
        if (!obj.isEmpty()) {
            out.append(obj);
        }
        return true;
    }
    return false;
}

bool collectAllArgContainers(const QJsonObject &toolCall, QVector<QJsonObject> &out) {
    for (auto it = toolCall.constBegin(); it != toolCall.constEnd(); ++it) {
        const QString kl = it.key().trimmed().toLower();
        if (!isArgContainerKey(kl)) {
            continue;
        }
        if (!parseArgContainer(it.value(), out)) {
            return false;
        }
    }
    return true;
}

bool isSchemaFilename(const QString &path) {
    const QString fileName = QFileInfo(path).fileName().toLower();
    return (fileName.endsWith(QLatin1String(".json")) && fileName != QLatin1String(".json"))
        || fileName == QLatin1String("instructions.md");
}

bool isCleanAbsoluteSchemaInput(const QString &rawPath) {
    if (rawPath.isEmpty() || rawPath != rawPath.trimmed() || rawPath.endsWith(QLatin1Char('/'))) {
        return false;
    }
    for (const QChar ch : rawPath) {
        if (ch == QChar(u'\0') || ch == QLatin1Char('\n') || ch == QLatin1Char('\r') || ch == QLatin1Char('\\')) {
            return false;
        }
    }
    if (!rawPath.startsWith(QLatin1Char('/'))) {
        return false;
    }
    const QStringList parts = rawPath.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (parts.isEmpty() || parts.contains(QStringLiteral("..")) || parts.contains(QStringLiteral("."))) {
        return false;
    }
    return isSchemaFilename(rawPath);
}

QString resolveCanonicalOrAncestorPath(const QString &rawPath) {
    if (rawPath.isEmpty() || !rawPath.startsWith(QLatin1Char('/'))) {
        return {};
    }
    const QFileInfo fi(rawPath);
    if (!fi.isAbsolute() || fi.isSymLink()) {
        return {};
    }
    if (fi.exists()) {
        return fi.canonicalFilePath();
    }
    QString cur = QDir::cleanPath(fi.absoluteFilePath());
    QStringList tailParts;
    while (!cur.isEmpty() && cur != QLatin1String("/") && !QFileInfo::exists(cur)) {
        const QFileInfo curFi(cur);
        if (curFi.isSymLink()) {
            return {};
        }
        tailParts.prepend(curFi.fileName());
        const QString parent = curFi.path();
        if (parent == cur) {
            break;
        }
        cur = parent;
    }
    const QString canonAncestor = QFileInfo(cur).canonicalFilePath();
    if (canonAncestor.isEmpty()) {
        return {};
    }
    if (tailParts.isEmpty()) {
        return canonAncestor;
    }
    if (canonAncestor == QLatin1String("/")) {
        return QLatin1Char('/') + tailParts.join(QLatin1Char('/'));
    }
    return QDir::cleanPath(canonAncestor + QLatin1Char('/') + tailParts.join(QLatin1Char('/')));
}

QString xdgDirOrDefault(const char *varName, const QString &defaultDir) {
    if (!qEnvironmentVariableIsSet(varName)) {
        return defaultDir;
    }
    const QString val = qEnvironmentVariable(varName);
    if (val.isEmpty() || val != val.trimmed() || !val.startsWith(QLatin1Char('/'))) {
        return defaultDir;
    }
    const QStringList parts = val.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (parts.isEmpty() || parts.contains(QStringLiteral("..")) || parts.contains(QStringLiteral("."))) {
        return defaultDir;
    }
    const QString clean = QDir::cleanPath(val);
    if (clean == QLatin1String("/")) {
        return defaultDir;
    }
    return clean;
}

QStringList allowedMcpServerRoots(const QString &server) {
    if (!isValidServerName(server)) {
        return {};
    }
    const QString rawHome = qEnvironmentVariableIsSet("HOME")
        ? qEnvironmentVariable("HOME")
        : QDir::homePath();
    if (rawHome.isEmpty() || rawHome != rawHome.trimmed() || !rawHome.startsWith(QLatin1Char('/'))) {
        return {};
    }
    const QStringList homeParts = rawHome.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (homeParts.isEmpty() || homeParts.contains(QStringLiteral("..")) || homeParts.contains(QStringLiteral("."))) {
        return {};
    }
    const QString cleanHome = QDir::cleanPath(rawHome);
    const QString canonHome = QFileInfo(cleanHome).exists()
        ? QFileInfo(cleanHome).canonicalFilePath()
        : resolveCanonicalOrAncestorPath(cleanHome);
    if (canonHome.isEmpty() || canonHome == QLatin1String("/")) {
        return {};
    }

    const QString cfg = xdgDirOrDefault("XDG_CONFIG_HOME", cleanHome + QStringLiteral("/.config"));
    const QString data = xdgDirOrDefault("XDG_DATA_HOME", cleanHome + QStringLiteral("/.local/share"));
    const QString cache = xdgDirOrDefault("XDG_CACHE_HOME", cleanHome + QStringLiteral("/.cache"));

    QStringList candidates;
    candidates << (cleanHome + QStringLiteral("/.gemini/antigravity-cli/mcp/") + server)
               << (cleanHome + QStringLiteral("/.gemini/antigravity/mcp/") + server)
               << (cleanHome + QStringLiteral("/.gemini/config/mcp/") + server)
               << (cleanHome + QStringLiteral("/.gemini/mcp/") + server)
               << (cfg + QStringLiteral("/mcp/") + server)
               << (cfg + QStringLiteral("/opencode/mcp/") + server)
               << (data + QStringLiteral("/mcp/") + server)
               << (data + QStringLiteral("/opencode/mcp/") + server)
               << (cache + QStringLiteral("/opencode/mcp/") + server);

    QStringList resolvedRoots;
    for (const QString &cand : candidates) {
        const QString r = resolveCanonicalOrAncestorPath(cand);
        if (!r.isEmpty() && r != QLatin1String("/")) {
            const QString normalized = r.endsWith(QLatin1Char('/')) ? r : (r + QLatin1Char('/'));
            if (!resolvedRoots.contains(normalized)) {
                resolvedRoots.append(normalized);
            }
        }
    }
    return resolvedRoots;
}

bool isAllowedMcpSchemaPath(const QString &rawPath, const QStringList &allowedRoots) {
    if (allowedRoots.isEmpty() || !isCleanAbsoluteSchemaInput(rawPath)) {
        return false;
    }
    const QString resolvedPath = resolveCanonicalOrAncestorPath(rawPath);
    if (resolvedPath.isEmpty() || !isSchemaFilename(resolvedPath)) {
        return false;
    }

    struct stat st {};
    if (::lstat(QFile::encodeName(resolvedPath).constData(), &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            return false;
        }
    }
    const QFileInfo resolvedFi(resolvedPath);
    if (resolvedFi.exists() && !resolvedFi.isFile()) {
        return false;
    }

    for (const QString &root : allowedRoots) {
        if (root.isEmpty() || root == QLatin1String("/")) {
            continue;
        }
        if (resolvedPath.startsWith(root)) {
            return true;
        }
    }
    return false;
}

bool validateLocations(const QJsonValue &locationsVal, const QStringList &allowedRoots, QStringList &pathsOut) {
    if (locationsVal.isNull() || locationsVal.isUndefined()) {
        return true;
    }
    if (!locationsVal.isArray()) {
        return false;
    }
    const QJsonArray arr = locationsVal.toArray();
    for (const QJsonValue &itemVal : arr) {
        if (!itemVal.isObject()) {
            return false;
        }
        const QJsonObject item = itemVal.toObject();
        QStringList itemPaths;
        for (auto it = item.constBegin(); it != item.constEnd(); ++it) {
            const QString kl = it.key().trimmed().toLower();
            if (kl == QLatin1String("path")) {
                if (!itemPaths.isEmpty() || !it.value().isString()) {
                    return false;
                }
                const QString p = it.value().toString();
                if (!isAllowedMcpSchemaPath(p, allowedRoots)) {
                    return false;
                }
                itemPaths.append(p);
            } else if (isLocationOptScalarKey(kl)) {
                if (!isIntScalar(it.value())) {
                    return false;
                }
            } else {
                return false;
            }
        }
        if (itemPaths.isEmpty()) {
            return false;
        }
        pathsOut.append(itemPaths);
    }
    return true;
}

bool validateNestedMcpArgs(const QJsonValue &val, const QString &expectedServer, int depth = 0) {
    if (depth > 16) {
        return false;
    }
    if (val.isObject()) {
        const QJsonObject obj = val.toObject();
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            const QString kl = it.key().trimmed().toLower();
            if (isNestedServerKey(kl)) {
                if (!it.value().isString()
                    || it.value().toString().trimmed().toLower() != expectedServer) {
                    return false;
                }
            }
            if (!validateNestedMcpArgs(it.value(), expectedServer, depth + 1)) {
                return false;
            }
        }
        return true;
    }
    if (val.isArray()) {
        for (const QJsonValue &item : val.toArray()) {
            if (!validateNestedMcpArgs(item, expectedServer, depth + 1)) {
                return false;
            }
        }
        return true;
    }
    return true;
}

} // namespace

AcpClient::AcpClient(
    const Core::AppIdentity &identity,
    const QString &toolPrefix,
    const QStringList &legacyServerNames,
    QObject *parent
)
    : QObject(parent),
      identity_(identity),
      toolPrefix_(toolPrefix),
      legacyServerNames_(legacyServerNames) {}

AcpClient::~AcpClient() {
    disconnectClient();
}

const QStringList &AcpClient::deniedToolNames() {
    static const QStringList kDeniedTools{
        QStringLiteral("run_command"),
        QStringLiteral("bash"),
        QStringLiteral("shell"),
        QStringLiteral("exec"),
        QStringLiteral("terminal"),
        QStringLiteral("write_file"),
        QStringLiteral("edit_file"),
        QStringLiteral("delete_file"),
        QStringLiteral("patch_file"),
        QStringLiteral("run_workflow"),
        QStringLiteral("invoke_subagent"),
        QStringLiteral("swarm"),
    };
    return kDeniedTools;
}

bool AcpClient::isPermittedToolCall(
    const QJsonObject &toolCall,
    const QString &toolPrefix,
    const QString &mcpServerName,
    const QStringList &legacyServerNames
) {
    // 1. Validate server allowlist fail-closed.
    const QString server = mcpServerName.trimmed().toLower();
    if (!isValidServerName(server)) {
        return false;
    }
    QStringList allowedServers{server};
    for (const QString &leg : legacyServerNames) {
        const QString clean = leg.trimmed().toLower();
        if (!clean.isEmpty()) {
            if (!isValidServerName(clean)) {
                return false;
            }
            if (!allowedServers.contains(clean)) {
                allowedServers.append(clean);
            }
        }
    }

    // 2. Require explicit non-empty string `name` (never fall back to untrusted `title` or case aliases).
    int nameKeyCount = 0;
    int kindKeyCount = 0;
    QJsonValue rawKindVal;
    for (auto it = toolCall.constBegin(); it != toolCall.constEnd(); ++it) {
        const QString kl = it.key().trimmed().toLower();
        if (kl == QLatin1String("name")) {
            if (it.key() != QLatin1String("name") || ++nameKeyCount > 1) {
                return false;
            }
        } else if (kl == QLatin1String("kind")) {
            if (++kindKeyCount > 1) {
                return false;
            }
            rawKindVal = it.value();
        }
    }
    const QJsonValue nameVal = toolCall.value(QStringLiteral("name"));
    if (!nameVal.isString()) {
        return false;
    }
    const QString effectiveName = nameVal.toString().trimmed().toLower();
    const QStringList &kDenied = deniedToolNames();
    if (effectiveName.isEmpty() || kDenied.contains(effectiveName)) {
        return false;
    }

    // 3. Reject non-string and dangerous ACP kinds unconditionally regardless of tool name.
    QString kind;
    if (!rawKindVal.isUndefined() && !rawKindVal.isNull()) {
        if (!rawKindVal.isString()) {
            return false;
        }
        kind = rawKindVal.toString().trimmed().toLower();
        if (isDangerousKind(kind)) {
            return false;
        }
    }

    const QString prefix = toolPrefix.trimmed().toLower();
    auto isAllowedInnerTool = [&](const QString &inner, bool directSyntax) -> bool {
        if (prefix.isEmpty() || !isValidToolPrefix(prefix) || inner.isEmpty() || kDenied.contains(inner)) {
            return false;
        }
        if (!inner.startsWith(prefix)) {
            return false;
        }
        const QString tail = inner.mid(prefix.size());
        if (tail.isEmpty() || kDenied.contains(tail)) {
            return false;
        }
        return directSyntax ? isValidDirectTail(tail) : isValidMcpInnerSyntax(inner, tail);
    };

    const bool isGenericWrapper =
        (effectiveName == QLatin1String("read_file") || effectiveName == QLatin1String("call_mcp_tool"));

    // 4. Direct MCP tool matching app's prefix or server-namespaced MCP prefixes.
    if (!isGenericWrapper) {
        if (!prefix.isEmpty() && isValidToolPrefix(prefix) && effectiveName.startsWith(prefix)) {
            return isSafeDirectMcpKind(kind) && isAllowedInnerTool(effectiveName, /*directSyntax=*/true);
        }
        for (const QString &srv : allowedServers) {
            const QStringList namespaces{
                QStringLiteral("mcp__") + srv + QStringLiteral("__"),
                QStringLiteral("mcp_") + srv + QLatin1Char('_'),
                srv + QStringLiteral("__"),
                srv + QLatin1Char('_'),
            };
            for (const QString &ns : namespaces) {
                if (effectiveName.startsWith(ns)) {
                    return isSafeDirectMcpKind(kind) && isAllowedInnerTool(effectiveName.mid(ns.size()), /*directSyntax=*/true);
                }
            }
        }
    }

    // 5. Parse and validate all argument containers (arguments, args, rawInput, input, params, parameters, toolInput).
    QVector<QJsonObject> argDicts;
    if (!collectAllArgContainers(toolCall, argDicts)) {
        return false;
    }

    // 6. Generic call_mcp_tool wrapper strictly scoped to allowed server, toolPrefix, and non-overridden nested args.
    if (effectiveName == QLatin1String("call_mcp_tool")) {
        if (!kind.isEmpty() && kind != QLatin1String("other")) {
            return false;
        }
        QStringList targets;
        QStringList innerTools;
        QVector<QJsonValue> nestedArgsPayloads;

        for (auto it = toolCall.constBegin(); it != toolCall.constEnd(); ++it) {
            const QString kl = it.key().trimmed().toLower();
            if (isToolCallMetaKey(kl) || isArgContainerKey(kl)) {
                continue;
            }
            if (isCallMcpServerKey(kl)) {
                if (!it.value().isString()) {
                    return false;
                }
                const QString srvVal = it.value().toString().trimmed().toLower();
                if (!allowedServers.contains(srvVal)) {
                    return false;
                }
                targets.append(srvVal);
            } else {
                return false;
            }
        }

        for (const QJsonObject &d : argDicts) {
            for (auto it = d.constBegin(); it != d.constEnd(); ++it) {
                const QString kl = it.key().trimmed().toLower();
                if (isCallMcpServerKey(kl)) {
                    if (!it.value().isString()) {
                        return false;
                    }
                    const QString srvVal = it.value().toString().trimmed().toLower();
                    if (!allowedServers.contains(srvVal)) {
                        return false;
                    }
                    targets.append(srvVal);
                } else if (isCallMcpToolKey(kl)) {
                    if (!it.value().isString()) {
                        return false;
                    }
                    const QString toolVal = it.value().toString().trimmed().toLower();
                    if (!isAllowedInnerTool(toolVal, /*directSyntax=*/false)) {
                        return false;
                    }
                    innerTools.append(toolVal);
                } else if (isCallMcpArgsKey(kl)) {
                    if (!it.value().isNull()) {
                        if (!it.value().isObject()) {
                            return false;
                        }
                        nestedArgsPayloads.append(it.value());
                    }
                } else {
                    return false;
                }
            }
        }

        if (targets.isEmpty() || innerTools.isEmpty()) {
            return false;
        }
        const QString &resolvedServer = targets.first();
        for (const QString &t : targets) {
            if (t != resolvedServer) {
                return false;
            }
        }
        const QString &resolvedTool = innerTools.first();
        for (const QString &tl : innerTools) {
            if (tl != resolvedTool) {
                return false;
            }
        }
        for (const QJsonValue &nested : nestedArgsPayloads) {
            if (!validateNestedMcpArgs(nested, resolvedServer)) {
                return false;
            }
        }
        return true;
    }

    // 7. Read-only MCP schema lookup strictly contained under canonical MCP schema roots (regular JSON or instructions.md only).
    if (effectiveName == QLatin1String("read_file")) {
        if (!kind.isEmpty() && kind != QLatin1String("read") && kind != QLatin1String("other")) {
            return false;
        }
        QStringList allowedRoots;
        for (const QString &srv : allowedServers) {
            allowedRoots.append(allowedMcpServerRoots(srv));
        }
        if (allowedRoots.isEmpty()) {
            return false;
        }

        QStringList paths;
        bool seenTopPathKey = false;
        for (auto it = toolCall.constBegin(); it != toolCall.constEnd(); ++it) {
            const QString kl = it.key().trimmed().toLower();
            if (isToolCallMetaKey(kl) || isArgContainerKey(kl)) {
                continue;
            }
            if (kl == QLatin1String("locations")) {
                if (!validateLocations(it.value(), allowedRoots, paths)) {
                    return false;
                }
            } else if (isReadFilePathKey(kl)) {
                if (seenTopPathKey || !it.value().isString()) {
                    return false;
                }
                seenTopPathKey = true;
                const QString p = it.value().toString();
                if (!isAllowedMcpSchemaPath(p, allowedRoots)) {
                    return false;
                }
                paths.append(p);
            } else {
                return false;
            }
        }

        for (const QJsonObject &d : argDicts) {
            bool seenDictPathKey = false;
            for (auto it = d.constBegin(); it != d.constEnd(); ++it) {
                const QString kl = it.key().trimmed().toLower();
                if (isReadFilePathKey(kl)) {
                    if (seenDictPathKey || !it.value().isString()) {
                        return false;
                    }
                    seenDictPathKey = true;
                    const QString p = it.value().toString();
                    if (!isAllowedMcpSchemaPath(p, allowedRoots)) {
                        return false;
                    }
                    paths.append(p);
                } else if (isReadFileOptScalarKey(kl)) {
                    if (!isIntScalar(it.value())) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
        }

        return !paths.isEmpty();
    }

    return false;
}

void AcpClient::connectTransport(
    OutboundSender sender,
    const QString &workspaceDir,
    int preferredProtocolVersion
) {
    disconnectClient();
    customSender_ = std::move(sender);
    activeHarness_ = QStringLiteral("transport");
    performInitialize(workspaceDir, {}, {}, {}, true, {}, preferredProtocolVersion);
}

void AcpClient::setAllowedHarnesses(const QStringList &harnesses) {
    QStringList clean;
    for (const QString &raw : harnesses) {
        const QString h = raw.trimmed().toLower();
        if (h.isEmpty() || h.contains(QLatin1Char('/')) || h.contains(QLatin1Char('\\')) || h.contains(QLatin1String(".."))) {
            continue;
        }
        if (!clean.contains(h)) {
            clean.append(h);
        }
    }
    allowedHarnesses_ = clean;
}

void AcpClient::setPrivacyPolicy(
    Core::PrivacyTier tier,
    const QString &privacyLockDir,
    bool redactContacts
) {
    privacyTier_ = tier;
    privacyLockDir_ = privacyLockDir.trimmed();
    redactContacts_ = redactContacts;
}

void AcpClient::cancel() {
    // Outbound transports may synchronously deliver another permission request.
    permissionDeadline_ = QDeadlineTimer{};
    cancelledThroughId_ = nextId_ - 1;
    if (!connected_ || sessionId_.isEmpty() || (!proc_ && !customSender_)) {
        return;
    }
    writeJsonObject(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("method"), QStringLiteral("session/cancel")},
        {QStringLiteral("params"), QJsonObject{{QStringLiteral("sessionId"), sessionId_}}},
    });
}

void AcpClient::connectAsync(
    const QString &harness,
    const QString &workspaceDir,
    const QString &selfExePath,
    const QString &liveOrigin,
    const QString &bearerToken,
    bool mcpAlreadyRegistered,
    const QString &preferredModel,
    bool mockMode
) {
    const QString targetHarness = harness.trimmed().isEmpty() ? QStringLiteral("agy") : harness.trimmed().toLower();
    if (!allowedHarnesses_.contains(targetHarness)) {
        disconnectClient();
        return;
    }
    if (connected_ && activeHarness_ == targetHarness) {
        if (!preferredModel.isEmpty() && preferredModel != modelId_) {
            setModel(preferredModel);
        }
        return;
    }

    mockMode_ = mockMode || (identity_.envFallback(QStringLiteral("MOCK")) == QLatin1String("1"));
    if (mockMode_) {
        connected_ = true;
        activeHarness_ = targetHarness;
        sessionId_ = QStringLiteral("mock-acp-session");
        agentName_ = QStringLiteral("Antigravity ACP (Mock)");
        agentVersion_ = QStringLiteral("1.5.22");
        tierName_ = QStringLiteral("Omarchy OS");
        availableModels_ = {
            QVariantMap{{QStringLiteral("modelId"), QStringLiteral("gemini-flash")}, {QStringLiteral("name"), QStringLiteral("Gemini Flash")}},
            QVariantMap{{QStringLiteral("modelId"), QStringLiteral("gemini-pro")}, {QStringLiteral("name"), QStringLiteral("Gemini Pro")}},
        };
        modelId_ = preferredModel.isEmpty() ? QStringLiteral("gemini-flash") : preferredModel;
        emit connectedChanged();
        return;
    }

    const QString binPath = QStandardPaths::findExecutable(targetHarness);
    if (binPath.isEmpty()) {
        emit promptFailed(targetHarness + QStringLiteral(" CLI not found on PATH"));
        return;
    }

    disconnectClient();
    activeHarness_ = targetHarness;
    QDir().mkpath(workspaceDir);

    proc_ = new QProcess(this);
    Core::PidfdProcessGuard::installChildModifier(*proc_, /*killOnParentDeath=*/true);
    proc_->setWorkingDirectory(workspaceDir);
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    if (!bearerToken.isEmpty()) {
        env.insert(identity_.envVarName(QStringLiteral("TOKEN")), bearerToken);
    }
    if (!liveOrigin.isEmpty()) {
        env.insert(identity_.envVarName(QStringLiteral("LIVE_URL")), liveOrigin);
    }
    proc_->setProcessEnvironment(env);

    connect(proc_, &QProcess::readyReadStandardOutput, this, &AcpClient::handleStdout);
    connect(proc_, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, [this] {
        permissionDeadline_ = QDeadlineTimer{};
        activePromptId_ = 0;
        processGuard_.reset();
        const auto callbacks = pending_;
        pending_.clear();
        for (const auto &cb : callbacks) {
            cb(false, {}, QStringLiteral("acp_process_exited"));
        }
        if (connected_) {
            connected_ = false;
            sessionId_.clear();
            emit connectedChanged();
        }
    });

    proc_->start(binPath, {QStringLiteral("acp")});
    if (!proc_->waitForStarted(3000)) {
        disconnectClient();
        emit promptFailed(QStringLiteral("Failed to start %1 acp").arg(targetHarness));
        return;
    }
    (void)processGuard_.attach(proc_->processId());

    performInitialize(workspaceDir, selfExePath, liveOrigin, bearerToken, mcpAlreadyRegistered, preferredModel, 1);
}

void AcpClient::performInitialize(
    const QString &workspaceDir,
    const QString &selfExePath,
    const QString &liveOrigin,
    const QString &bearerToken,
    bool mcpAlreadyRegistered,
    const QString &preferredModel,
    int preferredProtocolVersion
) {
    if (preferredProtocolVersion != 1) {
        disconnectClient();
        emit promptFailed(QStringLiteral("Unsupported ACP protocol version"));
        return;
    }
    QJsonObject initParams;
    initParams.insert(QStringLiteral("protocolVersion"), preferredProtocolVersion);
    initParams.insert(QStringLiteral("clientCapabilities"), QJsonObject{});

    sendRpc(QStringLiteral("initialize"), initParams,
            [this, workspaceDir, selfExePath, liveOrigin, bearerToken, mcpAlreadyRegistered, preferredModel](
                bool ok, const QJsonValue &res, const QString &err) {
                if (!ok) {
                    disconnectClient();
                    emit promptFailed(QStringLiteral("ACP initialize failed: ") + err);
                    return;
                }
                const QJsonObject obj = res.toObject();
                if (obj.value(QStringLiteral("protocolVersion")).toInt() != 1) {
                    disconnectClient();
                    emit promptFailed(QStringLiteral("Unsupported ACP protocol version"));
                    return;
                }
                protocolVersion_ = 1;
                const QJsonObject info = obj.value(QStringLiteral("agentInfo")).toObject();
                agentName_ = info.value(QStringLiteral("name")).toString(QStringLiteral("ACP Agent"));
                agentVersion_ = info.value(QStringLiteral("version")).toString(QStringLiteral("1.0"));

                QJsonArray mcpServers;
                if (!mcpAlreadyRegistered && !selfExePath.isEmpty()) {
                    QJsonArray envArr;
                    if (!bearerToken.isEmpty()) {
                        envArr.append(QJsonObject{
                            {QStringLiteral("name"), identity_.envVarName(QStringLiteral("TOKEN"))},
                            {QStringLiteral("value"), bearerToken},
                        });
                    }
                    if (!liveOrigin.isEmpty()) {
                        envArr.append(QJsonObject{
                            {QStringLiteral("name"), identity_.envVarName(QStringLiteral("LIVE_URL"))},
                            {QStringLiteral("value"), liveOrigin},
                        });
                    }
                    mcpServers.append(QJsonObject{
                        {QStringLiteral("name"), identity_.appId},
                        {QStringLiteral("command"), selfExePath},
                        {QStringLiteral("args"), QJsonArray{QStringLiteral("--mcp-bridge")}},
                        {QStringLiteral("env"), envArr},
                    });
                }

                QJsonObject sessParams;
                sessParams.insert(QStringLiteral("cwd"), workspaceDir);
                sessParams.insert(QStringLiteral("mcpServers"), mcpServers);

                sendRpc(QStringLiteral("session/new"), sessParams,
                        [this, preferredModel](bool sOk, const QJsonValue &sRes, const QString &sErr) {
                            if (!sOk) {
                                disconnectClient();
                                emit promptFailed(QStringLiteral("ACP session/new failed: ") + sErr);
                                return;
                            }
                            const QJsonObject sObj = sRes.toObject();
                            sessionId_ = sObj.value(QStringLiteral("sessionId")).toString();
                            if (sessionId_.isEmpty() || sessionId_ != sessionId_.trimmed()) {
                                disconnectClient();
                                emit promptFailed(QStringLiteral("ACP session missing sessionId"));
                                return;
                            }
                            const QJsonObject models = sObj.value(QStringLiteral("models")).toObject();
                            modelId_ = models.value(QStringLiteral("currentModelId")).toString();
                            availableModels_.clear();
                            const QJsonArray avail = models.value(QStringLiteral("availableModels")).toArray();
                            for (int i = 0; i < avail.size() && i < 16; ++i) {
                                const QJsonObject m = avail.at(i).toObject();
                                const QString mid = m.value(QStringLiteral("modelId")).toString();
                                const QString mname = m.value(QStringLiteral("name")).toString(mid);
                                if (!mid.isEmpty()) {
                                    availableModels_.append(QVariantMap{
                                        {QStringLiteral("modelId"), mid},
                                        {QStringLiteral("name"), mname},
                                    });
                                }
                            }
                            const QJsonObject modes = sObj.value(QStringLiteral("modes")).toObject();
                            if (!modes.value(QStringLiteral("currentModeId")).toString().isEmpty()) {
                                modeId_ = modes.value(QStringLiteral("currentModeId")).toString();
                            }

                            const QJsonObject meta = sObj.value(QStringLiteral("_meta")).toObject();
                            tierName_ = meta.value(QStringLiteral("antigravity"))
                                            .toObject()
                                            .value(QStringLiteral("tier"))
                                            .toObject()
                                            .value(QStringLiteral("name"))
                                            .toString();

                            connected_ = true;
                            if (!preferredModel.isEmpty() && preferredModel != modelId_) {
                                setModel(preferredModel);
                            }
                            emit connectedChanged();
                        },
                        25000);
            },
            15000);
}

void AcpClient::setModel(const QString &modelId) {
    const QString target = modelId.trimmed();
    if (target.isEmpty() || !connected_) {
        return;
    }
    if (mockMode_) {
        modelId_ = target;
        emit connectedChanged();
        return;
    }
    if (sessionId_.isEmpty()) {
        return;
    }
    sendRpc(QStringLiteral("session/set_model"),
            QJsonObject{{QStringLiteral("sessionId"), sessionId_}, {QStringLiteral("modelId"), target}},
            [this, target](bool ok, const QJsonValue &, const QString &) {
                if (ok) {
                    modelId_ = target;
                    emit connectedChanged();
                } else {
                    setConfigOption(QStringLiteral("model"), target);
                }
            },
            5000);
}

void AcpClient::setMode(const QString &modeId) {
    const QString target = modeId.trimmed();
    if (target.isEmpty() || !connected_ || sessionId_.isEmpty()) {
        return;
    }
    sendRpc(QStringLiteral("session/set_mode"),
            QJsonObject{{QStringLiteral("sessionId"), sessionId_}, {QStringLiteral("modeId"), target}},
            [this, target](bool ok, const QJsonValue &, const QString &) {
                if (ok) {
                    modeId_ = target;
                    emit modeChanged(target);
                }
            },
            5000);
}

void AcpClient::setConfigOption(const QString &configId, const QString &value) {
    const QString key = configId.trimmed();
    if (key.isEmpty() || !connected_ || sessionId_.isEmpty()) {
        return;
    }
    sendRpc(QStringLiteral("session/set_config_option"),
            QJsonObject{
                {QStringLiteral("sessionId"), sessionId_},
                {QStringLiteral("configId"), key},
                {QStringLiteral("value"), value},
            },
            [this, key, value](bool ok, const QJsonValue &, const QString &) {
                if (ok) {
                    if (key == QLatin1String("model")) {
                        modelId_ = value;
                        emit connectedChanged();
                    }
                    emit configOptionChanged(key, value);
                }
            },
            4000);
}

void AcpClient::disconnectClient() {
    if (connected_ && !sessionId_.isEmpty() && (proc_ || customSender_)) {
        cancel();
    }
    pending_.clear();
    readBuf_.clear();
    sessionId_.clear();
    protocolVersion_ = 0;
    permissionDeadline_ = QDeadlineTimer{};
    activePromptId_ = 0;
    customSender_ = nullptr;
    if (proc_) {
        QProcess *oldProc = proc_;
        proc_ = nullptr;
        oldProc->disconnect();
        if (oldProc->state() != QProcess::NotRunning) {
            if (!processGuard_.isAttached() && oldProc->processId() > 0) {
                (void)processGuard_.attach(oldProc->processId());
            }
            if (processGuard_.isAttached()) {
                (void)processGuard_.terminateGroupGracefully(nullptr, 500);
            } else {
                oldProc->terminate();
            }
            connect(oldProc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), oldProc, &QObject::deleteLater);
            QTimer::singleShot(1500, oldProc, [oldProc]() {
                if (oldProc->state() != QProcess::NotRunning) {
                    oldProc->kill();
                }
                oldProc->deleteLater();
            });
        } else {
            oldProc->deleteLater();
        }
    }
    processGuard_.reset();
    if (connected_) {
        connected_ = false;
        emit connectedChanged();
    }
}

void AcpClient::setPromptTimeoutMs(int timeoutMs) {
    promptTimeoutMs_ = qBound(0, timeoutMs, 120000);
}

void AcpClient::sendPrompt(const QString &systemContext, const QString &userMessage) {
    // Permission requests identify only the session. A second prompt cannot
    // share it until the first terminal arrives, even after session/cancel.
    if (activePromptId_ != 0) {
        return;
    }
    const LockDirInspection shield = PrivacyShieldLock::inspectLockDir(privacyLockDir_, /*unlinkStale=*/false);
    const Core::PrivacyRedactor redactor;
    const Core::LlmGuardResult sysGuard = redactor.guardForLlm(systemContext, privacyTier_, redactContacts_, shield.shieldActive);
    const Core::LlmGuardResult usrGuard = redactor.guardForLlm(userMessage, privacyTier_, redactContacts_, shield.shieldActive);
    if (sysGuard.blocked || usrGuard.blocked) {
        emit promptFailed(QStringLiteral("privacy_egress_blocked"));
        return;
    }
    const QString safeSystem = sysGuard.text;
    const QString safeUser = usrGuard.text;

    if (mockMode_ && connected_) {
        QTimer::singleShot(40, this, [this, safeUser] {
            const QString reply = QStringLiteral("OS Agent ready: \"%1\".").arg(safeUser);
            emit chunkReceived(reply);
            emit promptCompleted(reply);
        });
        return;
    }
    if (!connected_ || sessionId_.isEmpty() || (!proc_ && !customSender_)) {
        emit promptFailed(QStringLiteral("ACP session is not connected"));
        return;
    }

    accumulatedText_.clear();
    const QString fullPrompt = safeSystem.isEmpty()
        ? safeUser
        : (safeSystem + QStringLiteral("\n\nOperator request: ") + safeUser);
    QJsonArray content;
    content.append(QJsonObject{
        {QStringLiteral("type"), QStringLiteral("text")},
        {QStringLiteral("text"), fullPrompt},
    });

    QJsonObject params;
    params.insert(QStringLiteral("sessionId"), sessionId_);
    params.insert(QStringLiteral("prompt"), content);

    activePromptId_ = nextId_;
    permissionDeadline_ = QDeadlineTimer(promptTimeoutMs_, Qt::PreciseTimer);
    sendRpc(QStringLiteral("session/prompt"), params,
            [this, promptId = activePromptId_, deadline = permissionDeadline_](
                bool ok, const QJsonValue &result, const QString &) {
                const auto reason = result.toObject().value(QStringLiteral("stopReason")).toString();
                const bool cancelled = promptId <= cancelledThroughId_ || reason == QLatin1String("cancelled");
                const bool expired = deadline.hasExpired();
                if (activePromptId_ == promptId) {
                    permissionDeadline_ = QDeadlineTimer{};
                    if (expired || (ok && reason.isEmpty())) {
                        // Without a timely terminal, a later prompt must start
                        // on a fresh session to exclude delayed permission calls.
                        disconnectClient();
                    } else {
                        activePromptId_ = 0;
                    }
                }
                if (cancelled) {
                    emit promptInterrupted(QStringLiteral("cancelled"));
                } else if (!ok || expired || reason != QLatin1String("end_turn")) {
                    emit promptInterrupted(QStringLiteral("interrupted"));
                } else {
                    emit promptCompleted(accumulatedText_.trimmed());
                }
            },
            promptTimeoutMs_);
}

void AcpClient::sendRpc(const QString &method, const QJsonObject &params, RpcCallback cb, int timeoutMs) {
    if (!proc_ && !customSender_) {
        if (cb) cb(false, {}, QStringLiteral("acp_not_started"));
        return;
    }
    const int id = nextId_++;
    pending_.insert(id, cb);
    QTimer::singleShot(timeoutMs, Qt::PreciseTimer, this, [this, id, method] {
        if (auto it = pending_.find(id); it != pending_.end()) {
            const RpcCallback fn = it.value();
            pending_.erase(it);
            fn(false, {}, QStringLiteral("acp_timeout:") + method);
        }
    });
    writeJsonObject(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    });
}

void AcpClient::writeJsonObject(const QJsonObject &obj) {
    if (customSender_) {
        // A synchronous terminal may disconnect while this callback is active.
        const auto sender = customSender_;
        sender(obj);
        return;
    }
    if (proc_) {
        proc_->write(QJsonDocument(obj).toJson(QJsonDocument::Compact) + '\n');
    }
}

void AcpClient::feedMessage(const QJsonObject &msg) {
    handleMessage(msg);
}

void AcpClient::handleStdout() {
    if (!proc_) {
        return;
    }
    readBuf_.append(proc_->readAllStandardOutput());
    while (true) {
        const qsizetype nl = readBuf_.indexOf('\n');
        if (nl < 0) {
            break;
        }
        const QByteArray line = readBuf_.left(nl).trimmed();
        readBuf_.remove(0, nl + 1);
        if (line.isEmpty()) {
            continue;
        }
        QJsonParseError err;
        const QJsonDocument doc = QJsonDocument::fromJson(line, &err);
        if (err.error == QJsonParseError::NoError && doc.isObject()) {
            handleMessage(doc.object());
        }
    }
}

void AcpClient::handleMessage(const QJsonObject &msg) {
    const QString method = msg.value(QStringLiteral("method")).toString();
    const QJsonValue idVal = msg.value(QStringLiteral("id"));
    const bool hasId = msg.contains(QStringLiteral("id")) && !idVal.isUndefined() && !idVal.isNull();

    if (hasId && method.isEmpty() && idVal.isDouble()) {
        const int id = idVal.toInt();
        if (auto it = pending_.find(id); it != pending_.end()) {
            const RpcCallback fn = it.value();
            pending_.erase(it);
            if (msg.contains(QStringLiteral("error"))) {
                const QString errMsg = msg.value(QStringLiteral("error"))
                                           .toObject()
                                           .value(QStringLiteral("message"))
                                           .toString(QStringLiteral("acp_rpc_error"));
                fn(false, {}, errMsg);
            } else {
                fn(true, msg.value(QStringLiteral("result")), {});
            }
        }
        return;
    }

    if (method == QLatin1String("session/update")) {
        handleSessionUpdate(msg.value(QStringLiteral("params")).toObject());
    } else if (method == QLatin1String("session/request_permission") && hasId) {
        handlePermissionRequest(idVal, msg.value(QStringLiteral("params")).toObject());
    }
}

void AcpClient::handleSessionUpdate(const QJsonObject &params) {
    const QString msgSid = params.value(QStringLiteral("sessionId")).toString();
    if (sessionId_.isEmpty() || msgSid.isEmpty() || msgSid != sessionId_) {
        return;
    }

    const QJsonObject update = params.contains(QStringLiteral("update"))
        ? params.value(QStringLiteral("update")).toObject()
        : params;
    const QString kind = update.value(QStringLiteral("sessionUpdate"))
                             .toString(update.value(QStringLiteral("type")).toString());

    if (kind == QLatin1String("agent_message_chunk") || kind == QLatin1String("text")) {
        QString text = update.value(QStringLiteral("content")).toObject().value(QStringLiteral("text")).toString();
        if (text.isEmpty()) {
            text = update.value(QStringLiteral("text")).toString();
        }
        if (!text.isEmpty()) {
            accumulatedText_ += text;
            emit chunkReceived(text);
        }
    } else if (kind == QLatin1String("agent_thought_chunk")) {
        QString text = update.value(QStringLiteral("content")).toObject().value(QStringLiteral("text")).toString();
        if (text.isEmpty()) {
            text = update.value(QStringLiteral("text")).toString();
        }
        if (!text.isEmpty()) {
            emit thoughtChunkReceived(text);
        }
    } else if (kind == QLatin1String("tool_call")) {
        const QString name = update.value(QStringLiteral("name")).toString();
        QString label = update.value(QStringLiteral("title")).toString();
        if (label.isEmpty() && !name.isEmpty()) {
            label = QStringLiteral("Running ") + name + QStringLiteral("...");
        }
        if (label.isEmpty()) {
            label = QStringLiteral("Running tool...");
        }
        emit toolCallStarted(label);
    } else if (kind == QLatin1String("tool_call_update")) {
        emit toolCallUpdated(update);
    } else if (kind == QLatin1String("plan")) {
        emit planUpdated(update);
    } else if (kind == QLatin1String("session_info_update")) {
        emit sessionInfoUpdated(update);
    }
}

void AcpClient::handlePermissionRequest(const QJsonValue &id, const QJsonObject &params) {
    const QString msgSid = params.value(QStringLiteral("sessionId")).toString();
    if (sessionId_.isEmpty() || msgSid != sessionId_ || permissionDeadline_.hasExpired()) {
        writeJsonObject(QJsonObject{
            {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
            {QStringLiteral("id"), id},
            {QStringLiteral("result"),
             QJsonObject{{QStringLiteral("outcome"), QJsonObject{{QStringLiteral("outcome"), QStringLiteral("cancelled")}}}}},
        });
        return;
    }
    const QJsonObject toolCall = params.value(QStringLiteral("toolCall")).toObject();
    const QJsonArray options = params.value(QStringLiteral("options")).toArray();

    const bool permitted = isPermittedToolCall(toolCall, toolPrefix_, identity_.appId, legacyServerNames_);
    const QString chosen = Detail::singleUseOptionId(options, permitted);
    QJsonObject outcome;
    if (!chosen.isEmpty() && !permissionDeadline_.hasExpired()) {
        outcome.insert(QStringLiteral("outcome"), QStringLiteral("selected"));
        outcome.insert(QStringLiteral("optionId"), chosen);
    } else {
        outcome.insert(QStringLiteral("outcome"), QStringLiteral("cancelled"));
    }

    writeJsonObject(QJsonObject{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), id},
        {QStringLiteral("result"), QJsonObject{{QStringLiteral("outcome"), outcome}}},
    });
}

} // namespace OmarchyKit::AgentMesh
