// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/agents_dir_projection.hpp"

#include "omarchy_kit/core/fs_util.hpp"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>

#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

bool isSafeStaticHttpOrUnixUrl(const QString &url) {
    const QString u = url.trimmed();
    if (u.isEmpty()) {
        return false;
    }
    const QUrl parsed(u, QUrl::StrictMode);
    if (!parsed.isValid() || !parsed.userInfo().isEmpty()) {
        return false;
    }
    const QString scheme = parsed.scheme().toLower();
    if (scheme == QLatin1String("unix")) {
        return parsed.host().isEmpty() && parsed.path().startsWith(QLatin1Char('/')) && parsed.path().size() > 1;
    }
    const QString host = parsed.host().toLower();
    if (host.isEmpty()) {
        return false;
    }
    if (scheme == QLatin1String("https")) {
        return true;
    }
    if (scheme == QLatin1String("http")) {
        return host == QLatin1String("localhost")
            || host == QLatin1String("127.0.0.1")
            || host == QLatin1String("::1");
    }
    return false;
}

} // namespace

QJsonObject AcpAgentManifest::toManifestJson() const {
    QJsonArray caps;
    for (const QString &c : capabilities) {
        caps.append(c);
    }
    return QJsonObject{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("agent_id"), agentId},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("version"), version},
        {QStringLiteral("transport"), transport},
        {QStringLiteral("url"), url},
        {QStringLiteral("socket_path"), socketPath},
        {QStringLiteral("did"), did},
        {QStringLiteral("min_assurance_rung"), minAssuranceRung},
        {QStringLiteral("auth_required"), authRequired},
        {QStringLiteral("capabilities"), caps},
        {QStringLiteral("skills"), skills},
    };
}

QJsonObject AcpAgentManifest::toUnsignedA2aCard(const QString &baseUrl) const {
    QString cardUrl = url;
    if (cardUrl.isEmpty() && !socketPath.isEmpty()) {
        cardUrl = QStringLiteral("unix://") + socketPath;
    }
    if (cardUrl.isEmpty() && !baseUrl.isEmpty()) {
        cardUrl = baseUrl;
    }
    if (cardUrl.isEmpty()) {
        cardUrl = QStringLiteral("unix:///run/user/%1/omarchy/mesh.sock").arg(static_cast<qulonglong>(::getuid()));
    }

    QJsonArray a2aSkills = skills;
    if (a2aSkills.isEmpty() && !capabilities.isEmpty()) {
        for (const QString &cap : capabilities) {
            a2aSkills.append(QJsonObject{
                {QStringLiteral("id"), cap},
                {QStringLiteral("name"), cap},
                {QStringLiteral("description"), QStringLiteral("Capability: ") + cap},
            });
        }
    }

    QJsonObject card{
        {QStringLiteral("schema"), QStringLiteral("a2a.agent-card/v1")},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description.isEmpty() ? name : description},
        {QStringLiteral("url"), cardUrl},
        {QStringLiteral("version"), version},
        {QStringLiteral("protocolVersion"), QStringLiteral("0.3.0")},
        {QStringLiteral("defaultInputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("defaultOutputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("capabilities"),
         QJsonObject{
             {QStringLiteral("streaming"), false},
             {QStringLiteral("pushNotifications"), false},
             {QStringLiteral("stateTransitionHistory"), true},
         }},
        {QStringLiteral("skills"), a2aSkills},
        {QStringLiteral("omarchy_agent_id"), agentId},
        {QStringLiteral("omarchy_transport"), transport},
        {QStringLiteral("min_assurance_rung"), minAssuranceRung},
    };
    if (!did.isEmpty()) {
        card.insert(QStringLiteral("did"), did);
    }
    if (authRequired) {
        card.insert(QStringLiteral("securitySchemes"),
                    QJsonObject{{QStringLiteral("omarchy_auth"), QJsonObject{{QStringLiteral("type"), QStringLiteral("peer_provenance")}}}});
        card.insert(QStringLiteral("auth_state"), QString::fromLatin1(kA2aTaskStateAuthRequired));
    }
    return card;
}

std::optional<AcpAgentManifest> AcpAgentManifest::fromJson(const QJsonObject &obj, QString *errorOut) {
    auto fail = [&](const QString &msg) -> std::optional<AcpAgentManifest> {
        if (errorOut) *errorOut = msg;
        return std::nullopt;
    };
    if (obj.value(QStringLiteral("schema")).toString() != QLatin1String(kAcpAgentManifestSchemaV1)) {
        return fail(QStringLiteral("invalid schema; expected omarchy.acp-agent/v1"));
    }
    const QString aid = obj.value(QStringLiteral("agent_id")).toString().trimmed();
    const QString name = obj.value(QStringLiteral("name")).toString().trimmed();
    const QString ver = obj.value(QStringLiteral("version")).toString(QStringLiteral("0.1.0")).trimmed();
    const QString transport = obj.value(QStringLiteral("transport")).toString(QStringLiteral("unix")).trimmed().toLower();
    if (!AgentsDirProjection::isValidAgentId(aid) || name.isEmpty() || ver.isEmpty()) {
        return fail(QStringLiteral("missing or invalid agent_id, name, or version"));
    }
    if (transport != QLatin1String("unix")
        && transport != QLatin1String("acp")
        && transport != QLatin1String("http")
        && transport != QLatin1String("mcp")) {
        return fail(QStringLiteral("unsupported transport: ") + transport);
    }

    // Refuse arbitrary command execution keys in static agents.d manifests.
    if (obj.contains(QStringLiteral("command")) || obj.contains(QStringLiteral("exec")) || obj.contains(QStringLiteral("shell"))) {
        return fail(QStringLiteral("static agents.d manifests cannot declare executable commands"));
    }

    AcpAgentManifest m;
    m.agentId = aid;
    m.name = name;
    m.description = obj.value(QStringLiteral("description")).toString().trimmed();
    m.version = ver;
    m.transport = transport;
    m.url = obj.value(QStringLiteral("url")).toString().trimmed();
    if (!m.url.isEmpty() && !isSafeStaticHttpOrUnixUrl(m.url)) {
        return fail(QStringLiteral("unsafe url in agents.d manifest"));
    }
    m.socketPath = obj.value(QStringLiteral("socket_path")).toString().trimmed();
    m.did = obj.value(QStringLiteral("did")).toString().trimmed();
    m.minAssuranceRung = qBound(0, obj.value(QStringLiteral("min_assurance_rung")).toInt(0), 4);
    m.authRequired = obj.value(QStringLiteral("auth_required")).toBool(false);
    for (const QJsonValue &v : obj.value(QStringLiteral("capabilities")).toArray()) {
        const QString c = v.toString().trimmed();
        if (!c.isEmpty()) {
            m.capabilities.append(c);
        }
    }
    m.skills = obj.value(QStringLiteral("skills")).toArray();
    return m;
}

QString AgentsDirProjection::defaultAgentsDir() {
    return Core::FsUtil::xdgConfigDir(QStringLiteral("omarchy")) + QStringLiteral("/agents.d");
}

bool AgentsDirProjection::isValidAgentId(const QString &agentId) {
    static const QRegularExpression kAgentIdRe(QStringLiteral("\\A[a-z0-9][a-z0-9._-]{0,63}\\z"));
    return kAgentIdRe.match(agentId.trimmed()).hasMatch() && !agentId.contains(QLatin1String(".."));
}

QVector<AcpAgentManifest> AgentsDirProjection::loadAgentsDir(
    const QString &agentsDir,
    QStringList *warningsOut
) {
    QVector<AcpAgentManifest> out;
    const QString dirPath = agentsDir.trimmed().isEmpty() ? defaultAgentsDir() : agentsDir.trimmed();
    struct stat dirSt {};
    const QByteArray rawDir = QFile::encodeName(dirPath);
    if (::lstat(rawDir.constData(), &dirSt) != 0) {
        if (errno != ENOENT && warningsOut) {
            warningsOut->append(QStringLiteral("agents.d lstat failed: ") + dirPath);
        }
        return out;
    }
    if (!S_ISDIR(dirSt.st_mode)
        || S_ISLNK(dirSt.st_mode)
        || dirSt.st_uid != ::geteuid()
        || (dirSt.st_mode & 0022) != 0) {
        if (warningsOut) {
            warningsOut->append(QStringLiteral("agents.d failed directory/symlink/ownership/mode check: ") + dirPath);
        }
        return out;
    }
    const QDir dir(dirPath);
    if (!dir.exists()) {
        return out;
    }

    // Pure static file reading (O_NOFOLLOW + fstat) with ZERO subprocess execution.
    const QStringList files = dir.entryList({QStringLiteral("*.json")}, QDir::Files | QDir::NoSymLinks, QDir::Name);
    for (const QString &fileName : files) {
        const QString fullPath = dir.filePath(fileName);
        QString readErr;
        const auto raw = Core::FsUtil::readOwnedFileStrict(fullPath, /*requireOwnerOnlyMode=*/false, kMaxManifestBytes, &readErr);
        if (!raw.has_value()) {
            if (warningsOut) warningsOut->append(fileName + QStringLiteral(": ") + readErr);
            continue;
        }
        QJsonParseError jErr;
        const QJsonDocument doc = QJsonDocument::fromJson(*raw, &jErr);
        if (jErr.error != QJsonParseError::NoError || !doc.isObject()) {
            if (warningsOut) warningsOut->append(fileName + QStringLiteral(": invalid JSON"));
            continue;
        }
        QString parseErr;
        auto parsed = AcpAgentManifest::fromJson(doc.object(), &parseErr);
        if (!parsed.has_value()) {
            if (warningsOut) warningsOut->append(fileName + QStringLiteral(": ") + parseErr);
            continue;
        }
        parsed->sourceFile = fullPath;
        out.append(*parsed);
    }
    return out;
}

QJsonObject AgentsDirProjection::projectSignedAgentCard(
    const AcpAgentManifest &manifest,
    const Crypto::ReceiptSigner &signer,
    const QString &baseUrl,
    const QString &keyId,
    qint64 issuedAtMs
) {
    const QJsonObject card = manifest.toUnsignedA2aCard(baseUrl);
    if (!signer.isValid()) {
        return card;
    }
    return signer.signAgentCard(card, keyId, issuedAtMs);
}

QJsonObject AgentsDirProjection::projectCombinedWellKnownCard(
    const QString &agentsDir,
    const Crypto::ReceiptSigner &signer,
    const QString &serviceName,
    const QString &serviceUrl,
    const QString &keyId,
    qint64 issuedAtMs
) {
    const QVector<AcpAgentManifest> manifests = loadAgentsDir(agentsDir);
    QJsonArray skills;
    QJsonArray subAgents;
    bool anyAuthRequired = false;

    for (const AcpAgentManifest &m : manifests) {
        if (m.authRequired) {
            anyAuthRequired = true;
        }
        subAgents.append(QJsonObject{
            {QStringLiteral("agent_id"), m.agentId},
            {QStringLiteral("name"), m.name},
            {QStringLiteral("version"), m.version},
            {QStringLiteral("transport"), m.transport},
            {QStringLiteral("auth_required"), m.authRequired},
        });
        if (!m.skills.isEmpty()) {
            for (const QJsonValue &sv : m.skills) {
                skills.append(sv);
            }
        } else {
            for (const QString &cap : m.capabilities) {
                skills.append(QJsonObject{
                    {QStringLiteral("id"), m.agentId + QLatin1Char(':') + cap},
                    {QStringLiteral("name"), cap},
                    {QStringLiteral("description"), m.name + QStringLiteral(" — ") + cap},
                });
            }
        }
    }

    QJsonObject card{
        {QStringLiteral("schema"), QStringLiteral("a2a.agent-card/v1")},
        {QStringLiteral("name"), serviceName},
        {QStringLiteral("description"), QStringLiteral("Omarchy Local Mesh Agent Directory Projection")},
        {QStringLiteral("url"), serviceUrl},
        {QStringLiteral("version"), QStringLiteral("0.1.1")},
        {QStringLiteral("protocolVersion"), QStringLiteral("0.3.0")},
        {QStringLiteral("defaultInputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("defaultOutputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("capabilities"),
         QJsonObject{
             {QStringLiteral("streaming"), false},
             {QStringLiteral("pushNotifications"), false},
             {QStringLiteral("stateTransitionHistory"), true},
         }},
        {QStringLiteral("skills"), skills},
        {QStringLiteral("omarchy_agents"), subAgents},
    };
    if (anyAuthRequired) {
        card.insert(QStringLiteral("auth_state"), QString::fromLatin1(kA2aTaskStateAuthRequired));
    }

    if (!signer.isValid()) {
        return card;
    }
    return signer.signAgentCard(card, keyId, issuedAtMs);
}

QString AgentsDirProjection::mapToA2aTaskState(const QString &internalState, bool isAuthOrGate) {
    const QString s = internalState.trimmed().toLower();
    if (isAuthOrGate
        || s == QLatin1String("auth_required")
        || s == QLatin1String("exception_gate_pending")
        || s == QLatin1String("exception_gate_required")) {
        return QString::fromLatin1(kA2aTaskStateAuthRequired);
    }
    if (s == QLatin1String("input_required") || s == QLatin1String("elicitation_pending")) {
        return QString::fromLatin1(kA2aTaskStateInputRequired);
    }
    if (s == QLatin1String("working") || s == QLatin1String("running") || s == QLatin1String("pending")) {
        return QString::fromLatin1(kA2aTaskStateWorking);
    }
    if (s == QLatin1String("completed") || s == QLatin1String("approved") || s == QLatin1String("done")) {
        return QString::fromLatin1(kA2aTaskStateCompleted);
    }
    if (s == QLatin1String("cancelled") || s == QLatin1String("canceled")) {
        return QString::fromLatin1(kA2aTaskStateCanceled);
    }
    return QString::fromLatin1(kA2aTaskStateFailed);
}

QJsonObject AgentsDirProjection::buildAuthRequiredTask(
    const QString &taskId,
    const QString &contextId,
    const QString &reason,
    const QString &authUri,
    const QString &challengeId
) {
    QJsonObject meta;
    if (!authUri.isEmpty()) {
        meta.insert(QStringLiteral("auth_url"), authUri);
    }
    if (!challengeId.isEmpty()) {
        meta.insert(QStringLiteral("challenge_id"), challengeId);
    }
    return QJsonObject{
        {QStringLiteral("id"), taskId},
        {QStringLiteral("contextId"), contextId},
        {QStringLiteral("status"),
         QJsonObject{
             {QStringLiteral("state"), QString::fromLatin1(kA2aTaskStateAuthRequired)},
             {QStringLiteral("message"),
              QJsonObject{
                  {QStringLiteral("role"), QStringLiteral("agent")},
                  {QStringLiteral("parts"), QJsonArray{QJsonObject{{QStringLiteral("text"), reason}}}},
              }},
         }},
        {QStringLiteral("metadata"), meta},
    };
}

} // namespace OmarchyKit::AgentMesh
