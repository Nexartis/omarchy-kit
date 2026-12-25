// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/agents_dir_projection.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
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
        if (!parsed.host().isEmpty() || parsed.hasQuery() || parsed.hasFragment()) {
            return false;
        }
        const QString path = parsed.path();
        if (!path.startsWith(QLatin1Char('/')) || path.size() <= 1 || path.contains(QLatin1String(".."))) {
            return false;
        }
        if (QDir::cleanPath(path) != path) {
            return false;
        }
        for (const QChar ch : path) {
            if (ch.unicode() < 0x20 || ch.unicode() == 0x7F || ch.isSpace()) {
                return false;
            }
        }
        return true;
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

bool isSafeSocketPath(const QString &socketPath) {
    if (socketPath.isEmpty() || !socketPath.startsWith(QLatin1Char('/')) || socketPath.size() <= 1) {
        return false;
    }
    if (socketPath.contains(QLatin1String("..")) || socketPath.endsWith(QLatin1Char('/'))) {
        return false;
    }
    for (const QChar ch : socketPath) {
        if (ch.unicode() < 0x20
            || ch.unicode() == 0x7F
            || ch.isSpace()
            || ch == QLatin1Char('?')
            || ch == QLatin1Char('#')) {
            return false;
        }
    }
    if (QDir::cleanPath(socketPath) != socketPath) {
        return false;
    }
    return isSafeStaticHttpOrUnixUrl(QStringLiteral("unix://") + socketPath);
}

QString defaultMeshUnixUrl() {
    return QStringLiteral("unix:///run/user/%1/omarchy/mesh.sock").arg(static_cast<qulonglong>(::getuid()));
}

QJsonArray buildSupportedInterfaces(const QString &cardUrl) {
    const QString binding = cardUrl.startsWith(QLatin1String("unix://"))
        ? QStringLiteral("OMARCHY-UNIX")
        : QStringLiteral("JSONRPC");
    return QJsonArray{
        QJsonObject{
            {QStringLiteral("url"), cardUrl},
            {QStringLiteral("protocolBinding"), binding},
            {QStringLiteral("protocolVersion"), QStringLiteral("1.0")},
        },
    };
}

QJsonObject normalizeA2aSkill(
    const QJsonObject &rawSkill,
    const AcpAgentManifest &manifest,
    const QString &fallbackId,
    const QString &fallbackName,
    const QString &fallbackDescription
) {
    QJsonObject skill = rawSkill;
    QString id = skill.value(QStringLiteral("id")).toString().trimmed();
    if (id.isEmpty()) {
        id = fallbackId;
    }
    QString name = skill.value(QStringLiteral("name")).toString().trimmed();
    if (name.isEmpty()) {
        name = fallbackName.isEmpty() ? id : fallbackName;
    }
    QString desc = skill.value(QStringLiteral("description")).toString().trimmed();
    if (desc.isEmpty()) {
        desc = fallbackDescription.isEmpty() ? name : fallbackDescription;
    }
    skill.insert(QStringLiteral("id"), id);
    skill.insert(QStringLiteral("name"), name);
    skill.insert(QStringLiteral("description"), desc);

    QStringList cleanTags;
    for (const QJsonValue &tv : skill.value(QStringLiteral("tags")).toArray()) {
        const QString t = tv.toString().trimmed();
        if (!t.isEmpty() && !cleanTags.contains(t)) {
            cleanTags.append(t);
        }
    }
    if (cleanTags.isEmpty()) {
        for (const QString &defTag : {manifest.agentId.trimmed(), manifest.transport.trimmed(), QStringLiteral("omarchy")}) {
            if (!defTag.isEmpty() && !cleanTags.contains(defTag)) {
                cleanTags.append(defTag);
            }
        }
        if (cleanTags.isEmpty()) {
            cleanTags.append(QStringLiteral("omarchy"));
        }
    }
    QJsonArray tagsArr;
    for (const QString &t : cleanTags) {
        tagsArr.append(t);
    }
    skill.insert(QStringLiteral("tags"), tagsArr);

    QStringList cleanExamples;
    for (const QJsonValue &ev : skill.value(QStringLiteral("examples")).toArray()) {
        const QString ex = ev.toString().trimmed();
        if (!ex.isEmpty() && !cleanExamples.contains(ex)) {
            cleanExamples.append(ex);
        }
    }
    if (cleanExamples.isEmpty()) {
        const QString agentLabel = manifest.name.trimmed().isEmpty() ? manifest.agentId.trimmed() : manifest.name.trimmed();
        cleanExamples.append(
            agentLabel.isEmpty()
                ? QStringLiteral("Invoke %1").arg(name)
                : QStringLiteral("Use %1 via %2").arg(name, agentLabel)
        );
    }
    QJsonArray examplesArr;
    for (const QString &ex : cleanExamples) {
        examplesArr.append(ex);
    }
    skill.insert(QStringLiteral("examples"), examplesArr);

    return skill;
}

} // namespace

QJsonObject AcpAgentManifest::toUnsignedManifestJson() const {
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

QJsonObject AcpAgentManifest::toManifestJson() const {
    QJsonObject obj = toUnsignedManifestJson();
    if (!signerEd25519PubkeyB64.isEmpty() && !signatureEd25519B64.isEmpty()) {
        obj.insert(
            QStringLiteral("signature"),
            QJsonObject{
                {QStringLiteral("alg"), QStringLiteral("ed25519")},
                {QStringLiteral("signer_ed25519_pk_b64"), signerEd25519PubkeyB64},
                {QStringLiteral("sig_ed25519_b64"), signatureEd25519B64},
            }
        );
    }
    return obj;
}

QJsonObject AcpAgentManifest::toUnsignedA2aCard(const QString &baseUrl) const {
    QString cardUrl = url;
    if (cardUrl.isEmpty() && !socketPath.isEmpty() && isSafeSocketPath(socketPath)) {
        cardUrl = QStringLiteral("unix://") + socketPath;
    }
    if (cardUrl.isEmpty() && !baseUrl.isEmpty()) {
        cardUrl = baseUrl;
    }
    if (cardUrl.isEmpty()) {
        cardUrl = defaultMeshUnixUrl();
    }

    QJsonArray a2aSkills;
    if (!skills.isEmpty()) {
        int idx = 0;
        for (const QJsonValue &sv : skills) {
            if (!sv.isObject()) {
                continue;
            }
            const QString fallbackId = agentId.isEmpty()
                ? QStringLiteral("skill-%1").arg(idx)
                : QStringLiteral("%1:skill-%2").arg(agentId).arg(idx);
            a2aSkills.append(normalizeA2aSkill(sv.toObject(), *this, fallbackId, name, description));
            ++idx;
        }
    } else if (!capabilities.isEmpty()) {
        for (const QString &cap : capabilities) {
            const QString sid = cap;
            const QJsonObject raw{
                {QStringLiteral("id"), sid},
                {QStringLiteral("name"), cap},
                {QStringLiteral("description"), QStringLiteral("Capability: ") + cap},
            };
            a2aSkills.append(normalizeA2aSkill(raw, *this, cap, cap, QStringLiteral("Capability: ") + cap));
        }
    }
    if (a2aSkills.isEmpty()) {
        const QString fallbackId = agentId.trimmed().isEmpty()
            ? QStringLiteral("default")
            : (agentId.trimmed() + QStringLiteral(":default"));
        a2aSkills.append(normalizeA2aSkill(QJsonObject{}, *this, fallbackId, name, description));
    }

    QJsonObject card{
        {QStringLiteral("schema"), QStringLiteral("a2a.agent-card/v1")},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description.isEmpty() ? name : description},
        {QStringLiteral("version"), version},
        {QStringLiteral("supportedInterfaces"), buildSupportedInterfaces(cardUrl)},
        {QStringLiteral("defaultInputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("defaultOutputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("capabilities"),
         QJsonObject{
             {QStringLiteral("streaming"), false},
             {QStringLiteral("pushNotifications"), false},
             {QStringLiteral("extendedAgentCard"), false},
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
    const QString rawSocketPath = obj.value(QStringLiteral("socket_path")).toString();
    if (!rawSocketPath.isEmpty() && !isSafeSocketPath(rawSocketPath)) {
        return fail(QStringLiteral("unsafe socket_path in agents.d manifest"));
    }
    m.socketPath = rawSocketPath;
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
    if (obj.contains(QStringLiteral("signature"))) {
        const QJsonValue sigVal = obj.value(QStringLiteral("signature"));
        if (!sigVal.isObject()) {
            return fail(QStringLiteral("invalid signature object in agents.d manifest"));
        }
        const QJsonObject sigObj = sigVal.toObject();
        const QString alg = sigObj.value(QStringLiteral("alg")).toString().trimmed().toLower();
        if (alg != QLatin1String("ed25519")) {
            return fail(QStringLiteral("unsupported manifest signature alg: ") + alg);
        }
        m.signerEd25519PubkeyB64 = sigObj.value(QStringLiteral("signer_ed25519_pk_b64")).toString().trimmed();
        m.signatureEd25519B64 = sigObj.value(QStringLiteral("sig_ed25519_b64")).toString().trimmed();
    }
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
    const QString rawInput = agentsDir.trimmed().isEmpty() ? defaultAgentsDir() : agentsDir.trimmed();
    if (rawInput.contains(QChar(u'\0'))) {
        if (warningsOut) {
            warningsOut->append(QStringLiteral("agents.d path contains NUL byte"));
        }
        return out;
    }
    const QString dirPath = QDir::cleanPath(rawInput);
    if (dirPath.isEmpty() || !QDir::isAbsolutePath(dirPath) || dirPath == QLatin1String("/")) {
        if (warningsOut) {
            warningsOut->append(QStringLiteral("agents.d path must be a non-root absolute directory: ") + rawInput);
        }
        return out;
    }

    const QByteArray rawDir = QFile::encodeName(dirPath);
    const int dirFd = ::open(rawDir.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirFd < 0) {
        if (errno != ENOENT && warningsOut) {
            warningsOut->append(
                QStringLiteral("agents.d open failed (%1): %2")
                    .arg(QString::fromLocal8Bit(std::strerror(errno)), dirPath)
            );
        }
        return out;
    }

    struct stat dirSt {};
    if (::fstat(dirFd, &dirSt) != 0
        || !S_ISDIR(dirSt.st_mode)
        || dirSt.st_uid != ::geteuid()
        || (dirSt.st_mode & 0022) != 0) {
        ::close(dirFd);
        if (warningsOut) {
            warningsOut->append(QStringLiteral("agents.d failed directory/symlink/ownership/mode check: ") + dirPath);
        }
        return out;
    }

    DIR *dirStream = ::fdopendir(dirFd);
    if (!dirStream) {
        const int errNo = errno;
        ::close(dirFd);
        if (warningsOut) {
            warningsOut->append(
                QStringLiteral("agents.d fdopendir failed (%1): %2")
                    .arg(QString::fromLocal8Bit(std::strerror(errNo)), dirPath)
            );
        }
        return out;
    }
    struct DirGuard {
        DIR *ptr = nullptr;
        ~DirGuard() {
            if (ptr) {
                ::closedir(ptr);
            }
        }
    } dirGuard{dirStream};

    struct EntryName {
        QByteArray raw;
        QString decoded;
    };
    QVector<EntryName> entries;
    while (dirent *ent = ::readdir(dirStream)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        const QByteArray rawName(ent->d_name);
        if (!rawName.endsWith(".json")) {
            continue;
        }
        entries.append(EntryName{rawName, QFile::decodeName(rawName)});
    }
    std::sort(entries.begin(), entries.end(), [](const EntryName &a, const EntryName &b) {
        return a.decoded < b.decoded;
    });

    const int verifiedDirFd = ::dirfd(dirStream);
    // Pure static fd-based reading (openat + O_NOFOLLOW + fstat) with ZERO subprocess execution.
    for (const EntryName &entry : entries) {
        const int fileFd = ::openat(
            verifiedDirFd,
            entry.raw.constData(),
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        );
        if (fileFd < 0) {
            if (warningsOut) {
                warningsOut->append(
                    entry.decoded + QStringLiteral(": openat failed: ")
                    + QString::fromLocal8Bit(std::strerror(errno))
                );
            }
            continue;
        }
        struct FdGuard {
            int fd = -1;
            ~FdGuard() {
                if (fd >= 0) {
                    ::close(fd);
                }
            }
        } fileGuard{fileFd};

        QString readErr;
        if (!Core::FsUtil::verifyOwnedRegularFileFd(
                fileFd,
                ::geteuid(),
                /*requireOwnerOnlyMode=*/false,
                kMaxManifestBytes,
                &readErr)) {
            if (warningsOut) {
                warningsOut->append(entry.decoded + QStringLiteral(": ") + readErr);
            }
            continue;
        }

        QByteArray raw;
        char buf[8192];
        bool readOk = true;
        for (;;) {
            const ssize_t n = ::read(fileFd, buf, sizeof(buf));
            if (n > 0) {
                if (static_cast<qint64>(raw.size() + n) > kMaxManifestBytes) {
                    readErr = QStringLiteral("file exceeded maximum read cap");
                    readOk = false;
                    break;
                }
                raw.append(buf, static_cast<qsizetype>(n));
                continue;
            }
            if (n == 0) {
                break;
            }
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            readErr = QStringLiteral("read failed: ") + QString::fromLocal8Bit(std::strerror(errno));
            readOk = false;
            break;
        }
        if (!readOk) {
            if (warningsOut) {
                warningsOut->append(entry.decoded + QStringLiteral(": ") + readErr);
            }
            continue;
        }

        QJsonParseError jErr;
        const QJsonDocument doc = QJsonDocument::fromJson(raw, &jErr);
        if (jErr.error != QJsonParseError::NoError || !doc.isObject()) {
            if (warningsOut) {
                warningsOut->append(entry.decoded + QStringLiteral(": invalid JSON"));
            }
            continue;
        }
        QString parseErr;
        auto parsed = AcpAgentManifest::fromJson(doc.object(), &parseErr);
        if (!parsed.has_value()) {
            if (warningsOut) {
                warningsOut->append(entry.decoded + QStringLiteral(": ") + parseErr);
            }
            continue;
        }
        parsed->sourceFile = dirPath + QLatin1Char('/') + entry.decoded;
        out.append(*parsed);
    }
    return out;
}

bool AgentsDirProjection::signManifest(
    AcpAgentManifest &manifest,
    const Crypto::ReceiptSigner &signer,
    QString *errorOut
) {
    if (!signer.isValid()) {
        if (errorOut) *errorOut = QStringLiteral("invalid ReceiptSigner");
        return false;
    }
    QString jcsErr;
    const auto canonical = Crypto::JcsCanonicalizer::canonicalize(manifest.toUnsignedManifestJson(), &jcsErr);
    if (!canonical.has_value()) {
        if (errorOut) *errorOut = QStringLiteral("manifest canonicalization failed: ") + jcsErr;
        return false;
    }
    const QByteArray sig = signer.signRawEd25519(*canonical);
    if (sig.size() != 64) {
        if (errorOut) *errorOut = QStringLiteral("Ed25519 manifest signing failed");
        return false;
    }
    manifest.signerEd25519PubkeyB64 = signer.ed25519PubkeyB64();
    manifest.signatureEd25519B64 = QString::fromLatin1(sig.toBase64());
    return true;
}

bool AgentsDirProjection::verifyManifestSignature(
    const AcpAgentManifest &manifest,
    const QStringList &pinnedPubkeysB64,
    QString *errorOut
) {
    if (manifest.signerEd25519PubkeyB64.isEmpty() || manifest.signatureEd25519B64.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("manifest signature missing");
        return false;
    }
    if (!pinnedPubkeysB64.isEmpty() && !pinnedPubkeysB64.contains(manifest.signerEd25519PubkeyB64)) {
        if (errorOut) *errorOut = QStringLiteral("manifest signer pubkey is not in pinned allowlist");
        return false;
    }
    const auto pkDec = QByteArray::fromBase64Encoding(
        manifest.signerEd25519PubkeyB64.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    const auto sigDec = QByteArray::fromBase64Encoding(
        manifest.signatureEd25519B64.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors
    );
    if (!pkDec || pkDec.decoded.size() != 32 || !sigDec || sigDec.decoded.size() != 64) {
        if (errorOut) *errorOut = QStringLiteral("malformed Ed25519 pubkey or signature encoding");
        return false;
    }
    QString jcsErr;
    const auto canonical = Crypto::JcsCanonicalizer::canonicalize(manifest.toUnsignedManifestJson(), &jcsErr);
    if (!canonical.has_value()) {
        if (errorOut) *errorOut = QStringLiteral("manifest canonicalization failed: ") + jcsErr;
        return false;
    }
    if (!Crypto::verifyEd25519Raw(pkDec.decoded, *canonical, sigDec.decoded)) {
        if (errorOut) *errorOut = QStringLiteral("Ed25519 manifest signature verification failed");
        return false;
    }
    return true;
}

QVector<AcpAgentManifest> AgentsDirProjection::loadAgentsDirVerified(
    const QString &agentsDir,
    const QHash<QString, QStringList> &requiredPinnedPubkeysByAgentId,
    QStringList *warningsOut
) {
    const QVector<AcpAgentManifest> loaded = loadAgentsDir(agentsDir, warningsOut);
    QVector<AcpAgentManifest> verified;
    verified.reserve(loaded.size());
    for (const AcpAgentManifest &m : loaded) {
        const auto it = requiredPinnedPubkeysByAgentId.constFind(m.agentId);
        if (it != requiredPinnedPubkeysByAgentId.constEnd()) {
            QString sigErr;
            if (!verifyManifestSignature(m, it.value(), &sigErr)) {
                if (warningsOut) {
                    warningsOut->append(
                        QStringLiteral("%1: rejected untrusted/unsigned manifest (%2)")
                            .arg(m.agentId, sigErr)
                    );
                }
                continue;
            }
        }
        verified.append(m);
    }
    return verified;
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
    const QString effectiveUrl = serviceUrl.trimmed().isEmpty() ? defaultMeshUnixUrl() : serviceUrl.trimmed();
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
            int idx = 0;
            for (const QJsonValue &sv : m.skills) {
                if (!sv.isObject()) {
                    continue;
                }
                const QString fallbackId = QStringLiteral("%1:skill-%2").arg(m.agentId).arg(idx);
                skills.append(normalizeA2aSkill(sv.toObject(), m, fallbackId, m.name, m.description));
                ++idx;
            }
        } else {
            for (const QString &cap : m.capabilities) {
                const QString sid = m.agentId + QLatin1Char(':') + cap;
                const QString desc = m.name + QStringLiteral(" — ") + cap;
                const QJsonObject raw{
                    {QStringLiteral("id"), sid},
                    {QStringLiteral("name"), cap},
                    {QStringLiteral("description"), desc},
                };
                skills.append(normalizeA2aSkill(raw, m, sid, cap, desc));
            }
        }
    }

    if (skills.isEmpty()) {
        skills.append(QJsonObject{
            {QStringLiteral("id"), QStringLiteral("mesh:discover")},
            {QStringLiteral("name"), QStringLiteral("Mesh Discovery & Health")},
            {QStringLiteral("description"),
             QStringLiteral("Query local Omarchy mesh status, privacy shield state, and registered agent capabilities.")},
            {QStringLiteral("tags"),
             QJsonArray{
                 QStringLiteral("omarchy"),
                 QStringLiteral("mesh"),
                 QStringLiteral("discovery"),
                 QStringLiteral("health"),
             }},
            {QStringLiteral("examples"),
             QJsonArray{QStringLiteral("Query local mesh health and privacy status via omarchy-meshd")}},
        });
    }

    QJsonObject card{
        {QStringLiteral("schema"), QStringLiteral("a2a.agent-card/v1")},
        {QStringLiteral("name"), serviceName},
        {QStringLiteral("description"), QStringLiteral("Omarchy Local Mesh Agent Directory Projection")},
        {QStringLiteral("version"), QStringLiteral("0.4.0")},
        {QStringLiteral("supportedInterfaces"), buildSupportedInterfaces(effectiveUrl)},
        {QStringLiteral("defaultInputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("defaultOutputModes"), QJsonArray{QStringLiteral("text/plain"), QStringLiteral("application/json")}},
        {QStringLiteral("capabilities"),
         QJsonObject{
             {QStringLiteral("streaming"), false},
             {QStringLiteral("pushNotifications"), false},
             {QStringLiteral("extendedAgentCard"), false},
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
