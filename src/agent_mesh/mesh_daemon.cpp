// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"
#include "approval_routing.hpp"

#include "omarchy_kit/agent_mesh/mesh_client.hpp"
#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/posix_listen_fds.hpp"
#include "omarchy_kit/crypto/approval_request_wire.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"
#include "omarchy_kit/crypto/sealed_box.hpp"
#include "omarchy_kit/crypto/vault_bundle.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QTimeZone>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

bool isValidContextSlug(const QString &slug) {
    static const QRegularExpression kRe(QStringLiteral("\\A[a-z0-9][a-z0-9_-]{0,47}\\z"));
    return kRe.match(slug).hasMatch();
}

int privacyTierRank(Core::PrivacyTier tier) {
    switch (tier) {
    case Core::PrivacyTier::Standard:
        return 0;
    case Core::PrivacyTier::Confidential:
        return 1;
    case Core::PrivacyTier::LocalOnly:
        return 2;
    }
    return 2;
}

Core::PrivacyTier stricterTier(Core::PrivacyTier a, Core::PrivacyTier b) {
    return privacyTierRank(a) >= privacyTierRank(b) ? a : b;
}

std::optional<Core::PrivacyTier> parseStrictShieldTier(const QJsonObject &params) {
    if (!params.contains(QStringLiteral("tier"))) {
        return Core::PrivacyTier::LocalOnly;
    }
    const QJsonValue tv = params.value(QStringLiteral("tier"));
    if (!tv.isString()) {
        return std::nullopt;
    }
    const QString norm = tv.toString().trimmed().toLower();
    if (norm == QLatin1String("local_only") || norm == QLatin1String("local-only")) {
        return Core::PrivacyTier::LocalOnly;
    }
    if (norm == QLatin1String("confidential") || norm == QLatin1String("sensitive")) {
        return Core::PrivacyTier::Confidential;
    }
    return std::nullopt;
}

QString readHostBootId() {
    QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    if (f.open(QIODevice::ReadOnly)) {
        const QString id = QString::fromUtf8(f.readAll()).trimmed();
        if (!id.isEmpty()) {
            return id;
        }
    }
    return QStringLiteral("boot-") + QString::fromLatin1(Crypto::randomBytes(8).toHex());
}

QString computeAgentsDirCacheKey(const QString &agentsDir, const QString &socketPath) {
    const QString rawInput = agentsDir.trimmed().isEmpty()
        ? AgentsDirProjection::defaultAgentsDir()
        : agentsDir.trimmed();
    if (rawInput.contains(QChar(u'\0'))) {
        return QStringLiteral("invalid:") + socketPath;
    }
    const QString dirPath = QDir::cleanPath(rawInput);
    if (dirPath.isEmpty() || !QDir::isAbsolutePath(dirPath) || dirPath == QLatin1String("/")) {
        return QStringLiteral("invalid:") + dirPath + QLatin1Char('|') + socketPath;
    }

    const QByteArray rawDir = QFile::encodeName(dirPath);
    const int dirFd = ::open(rawDir.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirFd < 0) {
        return QStringLiteral("absent:%1:%2|%3").arg(errno).arg(dirPath, socketPath);
    }

    struct stat dirSt {};
    if (::fstat(dirFd, &dirSt) != 0
        || !S_ISDIR(dirSt.st_mode)
        || dirSt.st_uid != ::geteuid()
        || (dirSt.st_mode & 0022) != 0) {
        ::close(dirFd);
        return QStringLiteral("rejected:%1|%2").arg(dirPath, socketPath);
    }

    DIR *dirStream = ::fdopendir(dirFd);
    if (!dirStream) {
        ::close(dirFd);
        return QStringLiteral("err:%1|%2").arg(dirPath, socketPath);
    }
    struct DirGuard {
        DIR *ptr = nullptr;
        ~DirGuard() {
            if (ptr) {
                ::closedir(ptr);
            }
        }
    } dirGuard{dirStream};

    QStringList fileSigs;
    const int verifiedFd = ::dirfd(dirStream);
    while (dirent *ent = ::readdir(dirStream)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        const QByteArray rawName(ent->d_name);
        if (!rawName.endsWith(".json")) {
            continue;
        }
        struct stat st {};
        if (::fstatat(verifiedFd, rawName.constData(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
            fileSigs.append(QFile::decodeName(rawName) + QStringLiteral(":err"));
            continue;
        }
        fileSigs.append(QStringLiteral("%1:%2:%3:%4.%5:%6.%7")
                            .arg(QFile::decodeName(rawName))
                            .arg(static_cast<qulonglong>(st.st_ino))
                            .arg(static_cast<qlonglong>(st.st_size))
                            .arg(static_cast<qlonglong>(st.st_mtim.tv_sec))
                            .arg(static_cast<qlonglong>(st.st_mtim.tv_nsec))
                            .arg(static_cast<qlonglong>(st.st_ctim.tv_sec))
                            .arg(static_cast<qlonglong>(st.st_ctim.tv_nsec)));
    }
    std::sort(fileSigs.begin(), fileSigs.end());

    return QStringLiteral("dir:%1:%2:%3.%4:%5.%6|%7|%8")
        .arg(dirPath)
        .arg(static_cast<qulonglong>(dirSt.st_ino))
        .arg(static_cast<qlonglong>(dirSt.st_mtim.tv_sec))
        .arg(static_cast<qlonglong>(dirSt.st_mtim.tv_nsec))
        .arg(static_cast<qlonglong>(dirSt.st_ctim.tv_sec))
        .arg(static_cast<qlonglong>(dirSt.st_ctim.tv_nsec))
        .arg(socketPath, fileSigs.join(QLatin1Char(';')));
}

} // namespace

MeshDaemon::MeshDaemon(QObject *parent)
    : QObject(parent),
      bootId_(readHostBootId()) {}

MeshDaemon::~MeshDaemon() {
    stop();
}

bool MeshDaemon::start(const MeshDaemonOptions &options, QString *errorOut) {
    stop();

    options_ = options;
    if (options_.activeContextId.trimmed().isEmpty()) {
        options_.activeContextId = QStringLiteral("personal");
    }
    if (!isValidContextSlug(options_.activeContextId)) {
        if (errorOut) *errorOut = QStringLiteral("invalid activeContextId");
        return false;
    }
    if (options_.socketPath.trimmed().isEmpty()) {
        options_.socketPath = MeshClient::resolveSocketPath();
    }
    options_.dbPath = options_.dbPath.trimmed();
    if (options_.dbPath.isEmpty()) {
        options_.dbPath = Core::FsUtil::xdgStateDir(QStringLiteral("omarchy-meshd")) + QStringLiteral("/mesh.db");
    }
    if (options_.encryptionKeyHex.trimmed().isEmpty() && options_.dbPath.trimmed() != QLatin1String(":memory:")) {
        QString keyErr;
        const QString provisioned = SqliteStore::loadOrProvisionKeyHex(
            options_.dbPath,
            QStringLiteral("omarchy-meshd-db-key"),
            QStringLiteral("OMARCHY_MESHD_DB_KEY"),
            &keyErr
        );
        if (provisioned.isEmpty()) {
            if (errorOut) *errorOut = keyErr;
            return false;
        }
        options_.encryptionKeyHex = provisioned;
    }
    if (options_.lockDir.trimmed().isEmpty()) {
        options_.lockDir = PrivacyShieldLock::defaultLockDir();
    }
    {
        struct stat lockSt {};
        if (::lstat(QFile::encodeName(options_.lockDir).constData(), &lockSt) != 0 && errno == ENOENT) {
            (void)Core::FsUtil::ensurePrivateDir0700(options_.lockDir);
        }
    }
    if (options_.agentsDir.trimmed().isEmpty()) {
        options_.agentsDir = AgentsDirProjection::defaultAgentsDir();
    }
    if (options_.identityDir.trimmed().isEmpty()) {
        options_.identityDir = Core::FsUtil::xdgDataDir(QStringLiteral("omarchy-meshd")) + QStringLiteral("/identity");
    }

    // Route/resolve serialization covers one owner. Keep the same ownership
    // fence for every socket serving this store, including after a restart.
    std::unique_ptr<QLockFile> ownership;
    if (options_.dbPath != QLatin1String(":memory:")) {
        const QFileInfo db(options_.dbPath);
        if (!db.dir().exists() && !Core::FsUtil::ensurePrivateDir0700(db.absolutePath())) {
            if (errorOut) *errorOut = QStringLiteral("approval_store_directory_unavailable");
            return false;
        }
        const QString canonical = db.exists() ? db.canonicalFilePath()
            : db.dir().canonicalPath() + QLatin1Char('/') + db.fileName();
        ownership = std::make_unique<QLockFile>(canonical + QStringLiteral(".broker.lock"));
        ownership->setStaleLockTime(0);
        if (canonical.isEmpty() || !ownership->tryLock(0)) {
            if (errorOut) *errorOut = QStringLiteral("approval_store_busy");
            return false;
        }
    }
    SqliteStoreOpenOptions dbOpts;
    dbOpts.dbPath = options_.dbPath;
    dbOpts.contextId = options_.activeContextId;
    dbOpts.privacyTier = options_.activePrivacyTier;
    dbOpts.existenceHidden = options_.existenceHidden;
    dbOpts.encryptionKeyHex = options_.encryptionKeyHex;
    dbOpts.hlcNodeId = QStringLiteral("meshd");
    const SqliteOpenResult openRes = store_.open(dbOpts);
    if (!options_.encryptionKeyHex.isEmpty()) {
        OPENSSL_cleanse(
            options_.encryptionKeyHex.data(),
            static_cast<size_t>(options_.encryptionKeyHex.size()) * sizeof(QChar)
        );
        options_.encryptionKeyHex.clear();
    }
    if (!dbOpts.encryptionKeyHex.isEmpty()) {
        OPENSSL_cleanse(
            dbOpts.encryptionKeyHex.data(),
            static_cast<size_t>(dbOpts.encryptionKeyHex.size()) * sizeof(QChar)
        );
        dbOpts.encryptionKeyHex.clear();
    }
    if (!openRes.ok) {
        if (errorOut) *errorOut = openRes.errorCode + QStringLiteral(": ") + openRes.message;
        return false;
    }

    ownership_ = std::move(ownership);
    deviceIdentity_ = std::make_unique<Crypto::DeviceIdentity>(options_.identityDir, /*enableMlDsa65=*/true);
    if (!deviceIdentity_->isValid()) {
        if (errorOut) *errorOut = QStringLiteral("Failed to initialize DeviceIdentity");
        stop();
        return false;
    }
    const QString did = QStringLiteral("did:omarchy:meshd:") + deviceIdentity_->ed25519FingerprintSha256().left(16);
    signer_ = std::make_unique<Crypto::ReceiptSigner>(
        deviceIdentity_->makeReceiptSigner(did, QStringLiteral("omarchy:meshd"))
    );

    grantStore_ = std::make_unique<RuntimeGrantStore>(&store_);
    admissionStore_ = std::make_unique<PeerAdmissionPolicyStore>(&store_);
    actionGate_ = std::make_unique<ActionGate>(&store_, signer_.get());
    peerKeyStore_ = std::make_unique<Crypto::PeerKeyStore>();

    rpcServer_ = std::make_unique<Core::UnixJsonRpcServer>(Core::kDefaultMaxJsonRpcFrameBytes, this);
    rpcServer_->setExtraTrustedUiBinaries(options_.extraTrustedUiBinaries);
    rpcServer_->setRequestHandler(
        [this](const QString &method, const QJsonValue &params, const QJsonValue &id, const Core::PeerProvenance &peer) {
            return dispatchRpc(method, params, id, peer);
        }
    );

    // Check systemd socket activation first (PosixListenFds)
    const Core::ListenFdsResult listenFds = Core::PosixListenFds::parseFromEnvironment(/*unsetEnvironment=*/true);
    int activatedFd = -1;
    if (listenFds.activated) {
        if (!listenFds.valid) {
            if (errorOut) {
                *errorOut = listenFds.error.isEmpty() ? QStringLiteral("invalid LISTEN_FDS environment") : listenFds.error;
            }
            for (const auto &entry : listenFds.fds) {
                if (entry.fd >= 0) {
                    ::close(entry.fd);
                }
            }
            stop();
            return false;
        }
        activatedFd = listenFds.findFdByName(QStringLiteral("mesh"));
        if (activatedFd < 0 && !listenFds.fds.isEmpty() && listenFds.fds.first().isSocket) {
            activatedFd = listenFds.fds.first().fd;
        }
        for (const auto &entry : listenFds.fds) {
            if (entry.fd >= 0 && entry.fd != activatedFd) {
                ::close(entry.fd);
            }
        }
        if (activatedFd < 0) {
            if (errorOut) {
                *errorOut = QStringLiteral("systemd socket activation provided no usable mesh socket fd");
            }
            stop();
            return false;
        }
    }

    bool listenOk = false;
    if (activatedFd >= 0) {
        listenOk = rpcServer_->listenSocketDescriptor(activatedFd, errorOut);
    } else {
        listenOk = rpcServer_->listen(options_.socketPath, errorOut);
    }

    if (!listenOk) {
        stop();
        return false;
    }

    running_ = true;
    return true;
}

void MeshDaemon::stop() {
    running_ = false;
    cachedAgentsCardKey_.clear();
    cachedAgentsCard_ = QJsonObject{};
    heldLocks_.clear();
    doorRegistry_.clear();
    if (rpcServer_) {
        rpcServer_->stop();
        rpcServer_.reset();
    }
    actionGate_.reset();
    admissionStore_.reset();
    grantStore_.reset();
    signer_.reset();
    deviceIdentity_.reset();
    store_.close();
    ownership_.reset();
}

bool MeshDaemon::isRunning() const {
    return running_ && rpcServer_ && rpcServer_->isListening();
}

QString MeshDaemon::socketPath() const {
    return rpcServer_ ? rpcServer_->socketPath() : options_.socketPath;
}

Core::HealthV2Report MeshDaemon::healthReport() const {
    Core::HealthV2Report rep;
    rep.service = QStringLiteral("omarchy-meshd");
    rep.version = QStringLiteral("0.4.0");
    rep.bootId = bootId_;
    rep.epoch = 1;
    rep.activeContextId = options_.activeContextId;
    rep.generatedAtIso = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);

    const LockDirInspection lockState = PrivacyShieldLock::inspectLockDir(options_.lockDir, /*unlinkStale=*/false);
    rep.capabilities = QJsonObject{
        {QStringLiteral("sqlcipher"), SqliteStore::hasSqlCipherSupport()},
        {QStringLiteral("pqc_mldsa65"), signer_ ? signer_->hasPqcCosigner() : false},
        {QStringLiteral("privacy_shield"), true},
        {QStringLiteral("approval_inbox_v2"), true},
        {QStringLiteral("approval_movable_v2"), true},
        {QStringLiteral("dual_negotiation_mcp"), true},
    };
    rep.metrics = QJsonObject{
        {QStringLiteral("db_open"), store_.isOpen()},
        {QStringLiteral("schema_version"), store_.schemaVersion()},
        {QStringLiteral("active_shield_locks"), static_cast<int>(lockState.activeLocks.size())},
        {QStringLiteral("held_daemon_locks"), static_cast<int>(heldLocks_.size())},
    };
    if (!SqliteStore::hasSqlCipherSupport()) {
        rep.addDegradation(
            QStringLiteral("sqlcipher_dev_fallback"),
            QStringLiteral("sqlite_store"),
            QStringLiteral("warn"),
            QStringLiteral("SQLCipher not compiled; local_only and existence_hidden contexts remain fail-closed")
        );
    }
    if (!store_.isOpen()) {
        rep.addDegradation(
            QStringLiteral("db_closed"),
            QStringLiteral("sqlite_store"),
            QStringLiteral("critical"),
            QStringLiteral("SqliteStore is not open")
        );
    }
    return rep;
}

QJsonObject MeshDaemon::dispatchRpc(
    const QString &method,
    const QJsonValue &params,
    const QJsonValue &id,
    const Core::PeerProvenance &peer
) {
    if (!peer.verified || peer.uid != ::geteuid()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("peer provenance verification failed"));
    }

    const QJsonObject p = params.toObject();
    const bool routing = method == QLatin1String("approval.inbox") || method == QLatin1String("approval.preferences")
        || method == QLatin1String("approval.move") || method == QLatin1String("door.attend");
    // The purpose-built Voyager presenter does not administer grants, shields, transport or standalone gates.
    if (Routing::application(peer) == QLatin1String("auris") && !routing
        && method != QLatin1String("door.register") && method != QLatin1String("door.heartbeat")
        && method != QLatin1String("door.unregister") && method != QLatin1String("approval.poll")
        && method != QLatin1String("approval.resolve") && method != QLatin1String("approval.status")
        && method != QLatin1String("privacy.status") && method != QLatin1String("health")
        && method != QLatin1String("health.v2")) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("presenter_scope_only"));
    }
    const bool isPrivilegedStateOrInboxMethod = routing ||
        (method == QLatin1String("privacy.shield.enable"))
        || (method == QLatin1String("privacy.shield.disable"))
        || (method == QLatin1String("grants.mint"))
        || (method == QLatin1String("grants.revoke"))
        || (method == QLatin1String("grants.list"))
        || (method == QLatin1String("mesh.send"))
        || (method == QLatin1String("mesh.receive_envelope"))
        || (method == QLatin1String("mesh.poll"))
        || (method == QLatin1String("mesh.ack"))
        || (method == QLatin1String("mesh.threads"))
        || (method == QLatin1String("mesh.admission.upsert"))
        || (method == QLatin1String("gate.challenge"))
        || (method == QLatin1String("gate.list"))
        || (method == QLatin1String("gate.resolve"))
        || (method == QLatin1String("door.register"))
        || (method == QLatin1String("door.heartbeat"))
        || (method == QLatin1String("door.unregister"))
        || (method == QLatin1String("door.list"))
        || (method == QLatin1String("approval.create"))
        || (method == QLatin1String("approval.create_movable"))
        || (method == QLatin1String("approval.poll"))
        || (method == QLatin1String("approval.resolve"))
        || (method == QLatin1String("approval.status"));

    if (isPrivilegedStateOrInboxMethod && (peer.isSandboxProcess || peer.isBrowserOrigin)) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("sandboxed or browser peer denied access to privileged method")
        );
    }

    if ((method == QLatin1String("privacy.shield.disable") && options_.requireTrustedUiForShieldDisable && !peer.isTrustedUiScope)
        || (method == QLatin1String("gate.resolve") && !peer.isTrustedUiScope)
        || (method == QLatin1String("grants.mint") && !peer.isTrustedUiScope)
        || (method == QLatin1String("grants.revoke") && !peer.isTrustedUiScope)
        || (method == QLatin1String("approval.poll") && !peer.isTrustedUiScope)
        || (method == QLatin1String("approval.resolve") && !peer.isTrustedUiScope)) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("trusted UI scope required")
        );
    }

    const bool approval = method.startsWith(QLatin1String("approval."));
    std::unique_lock lock(routingMutex_, std::defer_lock);
    if (approval || method.startsWith(QLatin1String("door.")) || method.startsWith(QLatin1String("gate."))
        || method.startsWith(QLatin1String("privacy.shield."))) {
        lock.lock();
    }
    if (routing || approval || method.startsWith(QLatin1String("gate."))
        || method == QLatin1String("door.list") || method == QLatin1String("door.register")
        || method == QLatin1String("door.heartbeat")) {
        if (isApprovalRoutingPrivacyBlocked()
            || p.contains(QStringLiteral("privacyTier")) || p.contains(QStringLiteral("existenceHidden"))
            || (p.contains(QStringLiteral("privacy_tier"))
                && p.value(QStringLiteral("privacy_tier")).toString() != QLatin1String("standard"))
            || (p.contains(QStringLiteral("existence_hidden"))
                && p.value(QStringLiteral("existence_hidden")).toBool(true))) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_routing_privacy_blocked"));
        }
    }
    if (routing && Routing::application(peer).isEmpty()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted_presenter_required"));
    }
    if (routing || approval || method.startsWith(QLatin1String("gate.")) || (method.startsWith(QLatin1String("door.")) && method != QLatin1String("door.unregister"))) {
        if (p.contains(QStringLiteral("context_id")) && p.value(QStringLiteral("context_id")).toString() != options_.activeContextId) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_context_mismatch"));
        }
    }
    if (routing) {
        if (!params.isObject()) return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("object_required"));
        return handleApprovalRouting(method, id, p, peer);
    }
    if (method == QLatin1String("privacy.status")) {
        return handlePrivacyStatus(id, p, peer);
    }
    if (method == QLatin1String("privacy.shield.enable")) {
        return handlePrivacyShieldEnable(id, p, peer);
    }
    if (method == QLatin1String("privacy.shield.disable")) {
        return handlePrivacyShieldDisable(id, p, peer);
    }
    if (method == QLatin1String("mesh.send")) {
        return handleMeshSend(id, p);
    }
    if (method == QLatin1String("mesh.receive_envelope")) {
        return handleMeshReceiveEnvelope(id, p, peer);
    }
    if (method == QLatin1String("mesh.poll")) {
        return handleMeshPoll(id, p);
    }
    if (method == QLatin1String("mesh.ack")) {
        return handleMeshAck(id, p);
    }
    if (method == QLatin1String("mesh.threads")) {
        return handleMeshThreads(id, p);
    }
    if (method == QLatin1String("mesh.admission.upsert")) {
        return handleMeshAdmissionUpsert(id, p, peer);
    }
    if (method == QLatin1String("grants.mint")) {
        return handleGrantsMint(id, p, peer);
    }
    if (method == QLatin1String("grants.verify")) {
        return handleGrantsVerify(id, p);
    }
    if (method == QLatin1String("grants.revoke")) {
        return handleGrantsRevoke(id, p, peer);
    }
    if (method == QLatin1String("grants.list")) {
        return handleGrantsList(id, p);
    }
    if (method == QLatin1String("gate.challenge")) {
        return handleGateChallenge(id, p);
    }
    if (method == QLatin1String("gate.list")) {
        return handleGateList(id, p, peer);
    }
    if (method == QLatin1String("gate.resolve")) {
        return handleGateResolve(id, p, peer);
    }
    if (method == QLatin1String("door.register")) {
        return handleDoorRegister(id, p, peer);
    }
    if (method == QLatin1String("door.heartbeat")) {
        return handleDoorHeartbeat(id, p, peer);
    }
    if (method == QLatin1String("door.unregister")) {
        return handleDoorUnregister(id, p, peer);
    }
    if (method == QLatin1String("door.list")) {
        if (!peer.isTrustedUiScope) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted UI scope required"));
        }
        return handleDoorList(id);
    }
    if (method == QLatin1String("approval.create") || method == QLatin1String("approval.create_movable")) {
        if (p.contains(QStringLiteral("allow_presentation_move"))) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("unsupported_route_flag"));
        }
        return handleApprovalCreate(id, p, peer, method == QLatin1String("approval.create_movable"));
    }
    if (method == QLatin1String("approval.poll")) {
        return handleApprovalPoll(id, p, peer);
    }
    if (method == QLatin1String("approval.resolve")) {
        return handleApprovalResolve(id, p, peer);
    }
    if (method == QLatin1String("approval.status")) {
        return handleApprovalStatus(id, p, peer);
    }
    if (method == QLatin1String("agents.card")) {
        return handleAgentsCard(id);
    }
    if (method == QLatin1String("health") || method == QLatin1String("health.v2")) {
        QJsonObject reportJson = healthReport().toJson();
        if (!peer.isTrustedUiScope) {
            reportJson.remove(QStringLiteral("active_context_id"));
            reportJson.insert(QStringLiteral("redacted"), true);
        }
        return Core::makeJsonRpcResult(id, reportJson);
    }

    return Core::makeJsonRpcError(id, Core::kJsonRpcMethodNotFound, QStringLiteral("Method not found: ") + method);
}

QJsonObject MeshDaemon::handlePrivacyStatus(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    QString ctxId = options_.activeContextId;
    if (params.contains(QStringLiteral("context_id"))) {
        if (!peer.isTrustedUiScope) {
            return Core::makeJsonRpcError(
                id,
                Core::kJsonRpcAccessDenied,
                QStringLiteral("trusted UI scope required to query context_id")
            );
        }
        const QJsonValue cv = params.value(QStringLiteral("context_id"));
        if (!cv.isString()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid context_id parameter"));
        }
        const QString requested = cv.toString();
        if (!requested.isEmpty()) {
            if (!isValidContextSlug(requested)) {
                return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid context_id parameter"));
            }
            ctxId = requested;
        }
    }

    const LockDirInspection insp = PrivacyShieldLock::inspectLockDir(options_.lockDir, /*unlinkStale=*/true);
    QJsonArray locksArr;
    bool hasLocalOnlyLock = false;
    bool hasConfidentialLock = false;
    for (const ActiveShieldLockInfo &info : insp.activeLocks) {
        locksArr.append(info.toJson());
        if (info.tier == QLatin1String("local_only")) {
            hasLocalOnlyLock = true;
        } else if (info.tier == QLatin1String("confidential")) {
            hasConfidentialLock = true;
        }
    }

    QString effectiveTier = Core::privacyTierToString(options_.activePrivacyTier);
    if (hasLocalOnlyLock || insp.dirInvalidOrUnreadable) {
        effectiveTier = QStringLiteral("local_only");
    } else if (hasConfidentialLock && effectiveTier == QLatin1String("standard")) {
        effectiveTier = QStringLiteral("confidential");
    }

    const bool shieldActive = insp.shieldActive || (effectiveTier == QLatin1String("local_only"));
    const bool egressBlocked = (effectiveTier == QLatin1String("local_only")) || insp.dirInvalidOrUnreadable;

    QString reason = insp.reason;
    if (reason == QLatin1String("clear") && effectiveTier == QLatin1String("local_only")) {
        reason = QStringLiteral("active_context_local_only");
    }

    if (!peer.isTrustedUiScope) {
        return Core::makeJsonRpcResult(id, QJsonObject{
            {QStringLiteral("schema"), QStringLiteral("omarchy.privacy-status/v1")},
            {QStringLiteral("shield_active"), shieldActive},
            {QStringLiteral("egress_blocked"), egressBlocked},
            {QStringLiteral("reason"), reason},
            {QStringLiteral("redacted"), true},
        });
    }

    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("omarchy.privacy-status/v1")},
        {QStringLiteral("shield_active"), shieldActive},
        {QStringLiteral("effective_tier"), effectiveTier},
        {QStringLiteral("egress_blocked"), egressBlocked},
        {QStringLiteral("reason"), reason},
        {QStringLiteral("redacted"), false},
        {QStringLiteral("context_id"), ctxId},
        {QStringLiteral("lock_dir"), insp.lockDir},
        {QStringLiteral("lock_dir_mode"), QStringLiteral("0700")},
        {QStringLiteral("active_locks"), locksArr},
        {QStringLiteral("peer_provenance_verified"), peer.verified},
    });
}

QJsonObject MeshDaemon::handlePrivacyShieldEnable(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (peer.isSandboxProcess || peer.isBrowserOrigin) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("sandboxed or browser peer denied access to privacy.shield.enable")
        );
    }
    QString shieldId = params.value(QStringLiteral("shield_id")).toString().trimmed();
    if (shieldId.isEmpty()) {
        shieldId = QStringLiteral("omarchy-meshd");
    }
    QString ctxId = params.value(QStringLiteral("context_id")).toString().trimmed();
    if (ctxId.isEmpty()) {
        ctxId = options_.activeContextId;
    }
    const std::optional<Core::PrivacyTier> parsedTier = parseStrictShieldTier(params);
    if (!parsedTier.has_value()) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcInvalidParams,
            QStringLiteral("invalid privacy shield tier (expected local_only, confidential, or sensitive)")
        );
    }
    const Core::PrivacyTier tier = *parsedTier;
    if (!PrivacyShieldLock::isValidLockId(shieldId) || !isValidContextSlug(ctxId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid shield_id or context_id"));
    }

    ActiveShieldLockInfo info;
    if (auto it = heldLocks_.find(shieldId); it != heldLocks_.end() && it->second && it->second->isHeld()) {
        const ActiveShieldLockInfo existingInfo = it->second->info();
        const Core::PrivacyTier existingTier = Core::parsePrivacyTier(existingInfo.tier);
        if (privacyTierRank(tier) < privacyTierRank(existingTier) && !peer.isTrustedUiScope) {
            return Core::makeJsonRpcError(
                id,
                Core::kJsonRpcAccessDenied,
                QStringLiteral("trusted UI scope required to downgrade active privacy shield tier")
            );
        }
        if (ctxId != existingInfo.contextId && !peer.isTrustedUiScope) {
            return Core::makeJsonRpcError(
                id,
                Core::kJsonRpcAccessDenied,
                QStringLiteral("trusted UI scope required to change context_id on active privacy shield lock")
            );
        }
        QString err;
        if (!it->second->updateHeld(ctxId, tier, &err)) {
            return Core::makeJsonRpcError(id, -32002, err);
        }
        info = it->second->info();
    } else {
        auto lock = std::make_unique<PrivacyShieldLock>(options_.lockDir);
        QString err;
        if (!lock->acquire(shieldId, ctxId, tier, &err)) {
            return Core::makeJsonRpcError(id, -32002, err);
        }
        info = lock->info();
        heldLocks_.insert_or_assign(shieldId, std::move(lock));
    }

    QJsonObject detail = info.toJson();
    const QString reason = params.value(QStringLiteral("reason")).toString().trimmed();
    if (!reason.isEmpty()) {
        detail.insert(QStringLiteral("reason"), reason.left(256));
    }

    store_.appendOplog(
        ctxId,
        QStringLiteral("privacy.shield.enable"),
        shieldId,
        QStringLiteral("enabled"),
        {},
        detail,
        signer_.get()
    );
    QJsonObject lockJson = info.toJson();
    if (!peer.isTrustedUiScope) {
        lockJson.remove(QStringLiteral("context_id"));
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("lock"), lockJson}});
}

QJsonObject MeshDaemon::handlePrivacyShieldDisable(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (options_.requireTrustedUiForShieldDisable && !peer.isTrustedUiScope) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted UI scope required to disable privacy shield"));
    }
    const QString shieldId = params.value(QStringLiteral("shield_id")).toString(QStringLiteral("omarchy-meshd")).trimmed();
    if (!heldLocks_.contains(shieldId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("shield lock not held by daemon"));
    }
    heldLocks_.erase(shieldId);
    store_.appendOplog(
        options_.activeContextId,
        QStringLiteral("privacy.shield.disable"),
        shieldId,
        QStringLiteral("disabled"),
        {},
        QJsonObject{{QStringLiteral("shield_id"), shieldId}},
        signer_.get()
    );
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("shield_id"), shieldId}});
}

QJsonObject MeshDaemon::handleMeshSend(const QJsonValue &id, const QJsonObject &params) {
    const QString msgId = params.value(QStringLiteral("message_id")).toString().trimmed();
    const QString wireDigest = params.value(QStringLiteral("wire_digest")).toString().trimmed();
    const QString senderDid = params.value(QStringLiteral("sender_did")).toString().trimmed();
    const QString recipientDid = params.value(QStringLiteral("recipient_did")).toString().trimmed();
    const QString ctxId = params.value(QStringLiteral("context_id")).toString(options_.activeContextId).trimmed();
    const QString threadId = params.value(QStringLiteral("thread_id")).toString().trimmed();
    const QString kind = params.value(QStringLiteral("kind")).toString(QStringLiteral("message")).trimmed();
    // SECURITY INVARIANT: Never trust caller-supplied `assurance_rung > 0` without a verified
    // cryptographic proof. Local unverified mesh.send callers are clamped to rung 0.
    const int requestedRung = params.value(QStringLiteral("assurance_rung")).toInt(0);
    const int rung = 0;
    const Core::PrivacyTier msgTier = Core::parsePrivacyTier(params.value(QStringLiteral("message_tier")).toString(QStringLiteral("standard")));
    const bool writeOrOverride = params.value(QStringLiteral("requests_remote_write_or_override")).toBool(false);

    if (!isValidContextSlug(ctxId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid context_id"));
    }

    Core::PrivacyTier effectiveContextTier = options_.activePrivacyTier;
    const LockDirInspection lockInsp = PrivacyShieldLock::inspectLockDir(options_.lockDir, /*unlinkStale=*/true);
    if (lockInsp.dirInvalidOrUnreadable) {
        effectiveContextTier = Core::PrivacyTier::LocalOnly;
    } else {
        for (const ActiveShieldLockInfo &lk : lockInsp.activeLocks) {
            const Core::PrivacyTier lkTier = Core::parsePrivacyTier(lk.tier);
            if (lkTier == Core::PrivacyTier::LocalOnly) {
                effectiveContextTier = Core::PrivacyTier::LocalOnly;
                break;
            }
            if (lk.contextId == ctxId || lk.shieldId == QLatin1String("omarchy-meshd")) {
                effectiveContextTier = stricterTier(effectiveContextTier, lkTier);
            }
        }
    }
    if (!threadId.isEmpty()) {
        if (const auto th = store_.getThread(threadId); th.has_value()) {
            if (th->contextId.trimmed() != ctxId) {
                return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("thread context_id mismatch"));
            }
            effectiveContextTier = stricterTier(effectiveContextTier, Core::parsePrivacyTier(th->privacyTier));
        }
    }

    // UNCONDITIONAL ADMISSION POLICY ENFORCEMENT (no `enforce_admission_policy: false` opt-out!):
    // Evaluates local_only safe-read allowlist, policy presence/enablement, assurance rung (clamped),
    // kind allowlist, tier ceiling, and memory mode downgrade.
    InboundAdmissionRequest admReq;
    admReq.peerDid = senderDid;
    admReq.contextId = ctxId;
    admReq.contextPrivacyTier = effectiveContextTier;
    admReq.presentedAssuranceRung = rung;
    admReq.kind = kind;
    admReq.messageTier = msgTier;
    admReq.requestsRemoteWriteOrOverride = writeOrOverride;
    const InboundAdmissionDecision dec = admissionStore_->evaluateAndLog(admReq, signer_.get());
    if (!dec.admitted) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, dec.refusalCodeString, dec.toJson());
    }
    const QString memoryMode = memoryAdmissionModeToString(dec.effectiveMemoryMode);

    QStringList strippedKeys;
    const QJsonObject filteredPayload = InboundSchemaFilter::filterPayload(
        kind,
        params.value(QStringLiteral("payload")).toObject(),
        &strippedKeys
    );

    InboundMessageRecord rec;
    rec.messageId = msgId.isEmpty() ? (QStringLiteral("msg_") + QString::fromLatin1(Crypto::randomBytes(12).toHex())) : msgId;
    rec.wireDigest = wireDigest.isEmpty() ? Crypto::sha256Hex(QJsonDocument(params).toJson(QJsonDocument::Compact)) : wireDigest;
    rec.senderDid = senderDid;
    rec.recipientDid = recipientDid;
    rec.contextId = ctxId;
    rec.threadId = threadId;
    rec.threadTitle = Core::PrivacyRedactor::escapeUntrustedTags(params.value(QStringLiteral("thread_title")).toString());
    rec.kind = kind;
    rec.capability = params.value(QStringLiteral("capability")).toString();
    rec.assuranceRung = rung;
    rec.memoryAdmissionMode = memoryMode;
    rec.payload = filteredPayload;
    rec.receipt = params.value(QStringLiteral("receipt")).toObject();
    rec.jti = params.value(QStringLiteral("jti")).toString();
    rec.expiresAtMs = params.value(QStringLiteral("expires_at_ms")).toInteger(0);

    const InboundDeliverResult res = store_.deliverVerifiedInboundMessage(rec);
    if (!res.ok) {
        return Core::makeJsonRpcError(id, res.status == InboundDeliverStatus::ReplayDetected ? -32003 : Core::kJsonRpcInvalidParams, res.errorCode, QJsonObject{{QStringLiteral("message"), res.message}});
    }

    if (!strippedKeys.isEmpty() || requestedRung > 0) {
        QJsonObject filterMeta{
            {QStringLiteral("kind"), kind},
            {QStringLiteral("sender_did"), senderDid},
        };
        if (!strippedKeys.isEmpty()) {
            filterMeta.insert(QStringLiteral("stripped_keys"), QJsonArray::fromStringList(strippedKeys));
        }
        if (requestedRung > 0) {
            filterMeta.insert(QStringLiteral("requested_assurance_rung"), requestedRung);
            filterMeta.insert(QStringLiteral("clamped_assurance_rung"), rung);
        }
        store_.appendOplog(
            ctxId,
            QStringLiteral("mesh.inbound_filter"),
            res.messageId,
            QStringLiteral("sanitized"),
            {},
            filterMeta,
            signer_.get()
        );
    }

    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("message_id"), res.messageId},
        {QStringLiteral("thread_id"), res.threadId},
        {QStringLiteral("thread_created"), res.threadCreated},
        {QStringLiteral("memory_admission_mode"), memoryMode},
        {QStringLiteral("assurance_rung"), rung},
        {QStringLiteral("stripped_keys"), QJsonArray::fromStringList(strippedKeys)},
    });
}

QJsonObject MeshDaemon::handleMeshReceiveEnvelope(const QJsonValue &id, const QJsonObject &params, const Core::PeerProvenance &peer) {
    if (!peerKeyStore_) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("peer key store unavailable"));
    }
    const QString ctxId = params.value(QStringLiteral("context_id")).toString(options_.activeContextId).trimmed();
    if (!isValidContextSlug(ctxId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid context_id"));
    }
    const QString expectedRecipientDid = params.value(QStringLiteral("expected_recipient_did")).toString().trimmed();
    const bool requirePqc = params.value(QStringLiteral("require_pqc_sender_sig")).toBool(false);
    // Only trusted UI scope may permit loopback HTTP grant URLs (prevents non-sandboxed
    // same-UID peers from admitting cleartext loopback pointers into mesh_inbox).
    const bool allowLoopbackHttp = peer.isTrustedUiScope && params.value(QStringLiteral("allow_loopback_http")).toBool(false);

    QString envErr;
    const auto envOpt = Crypto::RelayEnvelopeV1::fromJson(
        params.value(QStringLiteral("envelope")).toObject(),
        &envErr
    );
    if (!envOpt.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid relay envelope: ") + envErr);
    }

    const Crypto::OpenEnvelopeResult openRes = peerKeyStore_->openAndVerifyEnvelope(
        *envOpt,
        expectedRecipientDid,
        requirePqc
    );
    if (openRes.status != Crypto::OpenEnvelopeStatus::Ok || !openRes.unseal.ok) {
        const int code = (openRes.status == Crypto::OpenEnvelopeStatus::ReplayDetected)
            ? -32003
            : Core::kJsonRpcAccessDenied;
        return Core::makeJsonRpcError(
            id,
            code,
            openRes.unseal.errorCode.isEmpty() ? QStringLiteral("envelope_verification_failed") : openRes.unseal.errorCode,
            QJsonObject{{QStringLiteral("message"), openRes.unseal.error}}
        );
    }

    // SECURITY INVARIANT: assurance_rung is elevated ONLY inside omarchy-meshd after
    // cryptographic X-Wing unsealing + KERI/Ed25519 (+ optional ML-DSA-65) verification.
    const int verifiedRung = openRes.unseal.pqcVerified ? 3 : 2;
    const Crypto::MeshPayloadV1 &mp = openRes.unseal.payload;
    const QJsonObject body = mp.body;
    const QString kind = body.value(QStringLiteral("kind")).toString(
        body.value(QStringLiteral("schema")).toString() == QLatin1String(Crypto::kVaultPointerSchemaV1)
            ? QStringLiteral("vault_pointer")
            : QStringLiteral("message")
    ).trimmed();
    const Core::PrivacyTier msgTier = Core::parsePrivacyTier(
        params.value(QStringLiteral("message_tier")).toString(QStringLiteral("standard"))
    );

    if (kind == QLatin1String("vault_pointer")) {
        QString ptrErr;
        if (!Crypto::VaultPointerV1::fromJson(body, &ptrErr, allowLoopbackHttp).has_value()) {
            return Core::makeJsonRpcError(
                id,
                Core::kJsonRpcInvalidParams,
                QStringLiteral("invalid_vault_pointer"),
                QJsonObject{{QStringLiteral("message"), ptrErr}}
            );
        }
    }

    Core::PrivacyTier effectiveContextTier = options_.activePrivacyTier;
    const LockDirInspection lockInsp = PrivacyShieldLock::inspectLockDir(options_.lockDir, /*unlinkStale=*/true);
    if (lockInsp.dirInvalidOrUnreadable) {
        effectiveContextTier = Core::PrivacyTier::LocalOnly;
    } else {
        for (const ActiveShieldLockInfo &lk : lockInsp.activeLocks) {
            const Core::PrivacyTier lkTier = Core::parsePrivacyTier(lk.tier);
            if (lkTier == Core::PrivacyTier::LocalOnly) {
                effectiveContextTier = Core::PrivacyTier::LocalOnly;
                break;
            }
            if (lk.contextId == ctxId || lk.shieldId == QLatin1String("omarchy-meshd")) {
                effectiveContextTier = stricterTier(effectiveContextTier, lkTier);
            }
        }
    }

    InboundAdmissionRequest admReq;
    admReq.peerDid = openRes.unseal.senderDid;
    admReq.contextId = ctxId;
    admReq.contextPrivacyTier = effectiveContextTier;
    admReq.presentedAssuranceRung = verifiedRung;
    admReq.kind = kind;
    admReq.messageTier = msgTier;
    admReq.requestsRemoteWriteOrOverride = false;
    const InboundAdmissionDecision dec = admissionStore_->evaluateAndLog(admReq, signer_.get());
    if (!dec.admitted) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, dec.refusalCodeString, dec.toJson());
    }
    const QString memoryMode = memoryAdmissionModeToString(dec.effectiveMemoryMode);

    QStringList strippedKeys;
    const QJsonObject filteredPayload = InboundSchemaFilter::filterPayload(kind, body, &strippedKeys);

    InboundMessageRecord rec;
    rec.messageId = mp.messageId;
    rec.wireDigest = openRes.unseal.wireDigest;
    rec.senderDid = openRes.unseal.senderDid;
    rec.recipientDid = mp.recipientDid;
    rec.contextId = ctxId;
    rec.threadId = mp.threadId;
    rec.threadTitle = Core::PrivacyRedactor::escapeUntrustedTags(
        params.value(QStringLiteral("thread_title")).toString()
    );
    rec.kind = kind;
    rec.capability = mp.capability;
    rec.assuranceRung = verifiedRung;
    rec.memoryAdmissionMode = memoryMode;
    rec.payload = filteredPayload;
    rec.expiresAtMs = mp.expiresAtMs;

    const InboundDeliverResult res = store_.deliverVerifiedInboundMessage(rec);
    if (!res.ok) {
        return Core::makeJsonRpcError(
            id,
            res.status == InboundDeliverStatus::ReplayDetected ? -32003 : Core::kJsonRpcInvalidParams,
            res.errorCode,
            QJsonObject{{QStringLiteral("message"), res.message}}
        );
    }

    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("message_id"), res.messageId},
        {QStringLiteral("thread_id"), res.threadId},
        {QStringLiteral("thread_created"), res.threadCreated},
        {QStringLiteral("sender_did"), openRes.unseal.senderDid},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("memory_admission_mode"), memoryMode},
        {QStringLiteral("assurance_rung"), verifiedRung},
        {QStringLiteral("pqc_verified"), openRes.unseal.pqcVerified},
        {QStringLiteral("stripped_keys"), QJsonArray::fromStringList(strippedKeys)},
    });
}

QJsonObject MeshDaemon::handleMeshPoll(const QJsonValue &id, const QJsonObject &params) {
    const QString ctxId = params.value(QStringLiteral("context_id")).toString().trimmed();
    const QString threadId = params.value(QStringLiteral("thread_id")).toString().trimmed();
    const bool onlyPending = params.value(QStringLiteral("only_pending")).toBool(true);
    const int limit = params.value(QStringLiteral("limit")).toInt(100);

    const QVector<InboundMessageRecord> msgs = store_.pollInbox(ctxId, threadId, onlyPending, limit);
    QJsonArray arr;
    for (const auto &m : msgs) {
        arr.append(m.toJson());
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("messages"), arr}});
}

QJsonObject MeshDaemon::handleMeshAck(const QJsonValue &id, const QJsonObject &params) {
    const QString mid = params.value(QStringLiteral("message_id")).toString().trimmed();
    QString err;
    if (!store_.ackInboxMessage(mid, &err)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err.isEmpty() ? QStringLiteral("message_not_found") : err);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("message_id"), mid}});
}

QJsonObject MeshDaemon::handleMeshThreads(const QJsonValue &id, const QJsonObject &params) {
    const QString action = params.value(QStringLiteral("action")).toString(QStringLiteral("list")).trimmed().toLower();
    if (action == QLatin1String("get")) {
        const auto th = store_.getThread(params.value(QStringLiteral("thread_id")).toString());
        if (!th.has_value()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("thread_not_found"));
        }
        return Core::makeJsonRpcResult(id, th->toJson());
    }
    if (action == QLatin1String("create")) {
        ThreadRow row;
        row.threadId = params.value(QStringLiteral("thread_id")).toString().trimmed();
        if (row.threadId.isEmpty()) {
            row.threadId = QStringLiteral("thr_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
        }
        row.contextId = params.value(QStringLiteral("context_id")).toString(options_.activeContextId).trimmed();
        row.kind = params.value(QStringLiteral("kind")).toString(QStringLiteral("task"));
        row.title = params.value(QStringLiteral("title")).toString();
        QString err;
        if (!store_.upsertThread(row, &err)) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err);
        }
        const auto stored = store_.getThread(row.threadId);
        return Core::makeJsonRpcResult(id, stored.has_value() ? stored->toJson() : row.toJson());
    }

    const QVector<ThreadRow> list = store_.listThreads(params.value(QStringLiteral("context_id")).toString(), params.value(QStringLiteral("limit")).toInt(100));
    QJsonArray arr;
    for (const auto &t : list) {
        arr.append(t.toJson());
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("threads"), arr}});
}

QJsonObject MeshDaemon::handleMeshAdmissionUpsert(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (!peer.verified || peer.isSandboxProcess || peer.isBrowserOrigin) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("peer denied access to mesh.admission.upsert"));
    }

    const QString peerDid = params.value(QStringLiteral("peer_did")).toString().trimmed();
    if (peerDid.isEmpty() || peerDid.size() > 256) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("peer_did is required"));
    }
    const QString ctxId = params.value(QStringLiteral("context_id")).toString(options_.activeContextId).trimmed();
    if (!PeerAdmissionPolicyStore::isValidContextSlug(ctxId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid context_id"));
    }

    QStringList admitKinds;
    const QJsonValue kindsVal = params.contains(QStringLiteral("allowed_kinds"))
        ? params.value(QStringLiteral("allowed_kinds"))
        : params.value(QStringLiteral("admit_kinds"));
    if (kindsVal.isArray()) {
        for (const QJsonValue &kv : kindsVal.toArray()) {
            const QString k = kv.toString().trimmed().toLower();
            if (!k.isEmpty()) {
                admitKinds.append(k);
            }
        }
    }
    if (admitKinds.isEmpty()) {
        admitKinds = QStringList{QStringLiteral("message")};
    }

    const QString decision = params.value(QStringLiteral("decision")).toString(QStringLiteral("allow")).trimmed().toLower();
    PeerAdmissionPolicy policy;
    policy.peerDid = peerDid;
    policy.contextId = ctxId;
    policy.minAssuranceRung = qBound(0, params.value(QStringLiteral("min_assurance_rung")).toInt(0), 4);
    policy.admitKinds = admitKinds;
    policy.maxInboundTier = Core::parsePrivacyTier(
        params.value(QStringLiteral("max_inbound_tier")).toString(QStringLiteral("standard"))
    );
    const auto parsedMem = parseMemoryAdmissionMode(
        params.value(QStringLiteral("memory_admission_mode")).toString(QStringLiteral("quarantine_untrusted"))
    );
    if (!parsedMem.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid memory_admission_mode"));
    }
    policy.memoryAdmissionMode = *parsedMem;
    policy.enabled = params.value(QStringLiteral("enabled")).toBool(decision != QLatin1String("deny"));

    QString err;
    if (!admissionStore_->upsertPolicy(policy, &err)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("peer_did"), peerDid},
        {QStringLiteral("context_id"), ctxId},
    });
}

QJsonObject MeshDaemon::handleGrantsMint(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (!peer.verified || !peer.isTrustedUiScope) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted UI scope required"));
    }
    MintRuntimeGrantRequest req;
    req.explicitGrantId = params.value(QStringLiteral("grant_id")).toString();
    req.subjectId = params.value(QStringLiteral("subject_id")).toString();
    req.missionId = params.value(QStringLiteral("mission_id")).toString();
    req.audience = params.value(QStringLiteral("audience")).toString();
    req.trustTier = params.value(QStringLiteral("trust_tier")).toString(QStringLiteral("T1"));
    req.txnContextHash = params.value(QStringLiteral("txn_context_hash")).toString();
    req.grantChainRef = params.value(QStringLiteral("grant_chain_ref")).toString();
    if (params.contains(QStringLiteral("expires_in_ms"))) {
        req.expiresInMs = params.value(QStringLiteral("expires_in_ms")).toInteger();
    }
    for (const QJsonValue &v : params.value(QStringLiteral("capabilities")).toArray()) {
        req.capabilities.append(v.toString());
    }

    QString err;
    const auto grant = grantStore_->mintLocalGrant(req, *signer_, 0, &err);
    if (!grant.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, err);
    }
    return Core::makeJsonRpcResult(id, grant->toJson());
}

QJsonObject MeshDaemon::handleGrantsVerify(const QJsonValue &id, const QJsonObject &params) {
    const QJsonObject grantObj = params.value(QStringLiteral("grant")).toObject();
    QString parseErr;
    const auto grant = RuntimeGrant::fromJson(grantObj, &parseErr);
    if (!grant.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, parseErr);
    }
    RuntimeGrantVerifyOptions opts;
    opts.trustedPublicKeysB64 = QStringList{signer_->ed25519PubkeyB64()};
    opts.requiredMissionId = params.value(QStringLiteral("required_mission_id")).toString();
    opts.requiredSubjectId = params.value(QStringLiteral("required_subject_id")).toString();
    opts.requiredAudience = params.value(QStringLiteral("required_audience")).toString();
    opts.requiredTxnContextHash = params.value(QStringLiteral("required_txn_context_hash")).toString();
    for (const QJsonValue &v : params.value(QStringLiteral("required_capabilities")).toArray()) {
        opts.requiredCapabilities.append(v.toString());
    }
    const RuntimeGrantVerifyResult res = grantStore_->verifyLocalGrant(*grant, opts);
    return Core::makeJsonRpcResult(id, res.toJson());
}

QJsonObject MeshDaemon::handleGrantsRevoke(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (!peer.verified || !peer.isTrustedUiScope) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted UI scope required"));
    }
    const QString gid = params.value(QStringLiteral("grant_id")).toString().trimmed();
    const QString reason = params.value(QStringLiteral("reason")).toString(QStringLiteral("operator_revoked"));
    const RevokeGrantResult res = grantStore_->revokeGrant(gid, reason, signer_.get());
    if (!res.ok) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, res.error);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("grant_id"), res.grantId},
        {QStringLiteral("cascade_count"), res.cascadeCount},
        {QStringLiteral("receipt_id"), res.receiptId},
    });
}

QJsonObject MeshDaemon::handleGrantsList(const QJsonValue &id, const QJsonObject &params) {
    const bool includeRevoked = params.value(QStringLiteral("include_revoked")).toBool(false);
    const bool includeExpired = params.value(QStringLiteral("include_expired")).toBool(false);
    const int limit = params.value(QStringLiteral("limit")).toInt(100);
    const QVector<StoredGrantRecord> list = grantStore_->listGrants(includeRevoked, limit, includeExpired);
    QJsonArray arr;
    for (const auto &g : list) {
        arr.append(g.toJson());
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("grants"), arr}});
}

QJsonObject MeshDaemon::handleGateChallenge(const QJsonValue &id, const QJsonObject &params) {
    GateChallengeRequest req;
    req.tier = parseGateTier(params.value(QStringLiteral("tier")).toString(QStringLiteral("exception_gate"))).value_or(GateTier::ExceptionGate);
    req.actionKind = params.value(QStringLiteral("action_kind")).toString();
    req.riskClass = params.value(QStringLiteral("risk_class")).toString(QStringLiteral("destructive"));
    req.contextId = params.value(QStringLiteral("context_id")).toString(options_.activeContextId);
    req.scope = params.value(QStringLiteral("scope")).toString();
    req.summary = params.value(QStringLiteral("summary")).toString();
    req.payload = params.value(QStringLiteral("payload")).toObject();
    if (params.contains(QStringLiteral("ttl_ms"))) {
        req.ttlMs = params.value(QStringLiteral("ttl_ms")).toInteger(ActionGate::kDefaultChallengeTtlMs);
    }
    req.maxOps = params.value(QStringLiteral("max_ops")).toInt(0);
    for (const QJsonValue &sv : params.value(QStringLiteral("scopes")).toArray()) {
        const QString s = sv.toString().trimmed();
        if (!s.isEmpty()) req.scopes.append(s);
    }
    req.audience = params.value(QStringLiteral("audience")).toString().trimmed();
    req.txnContextHash = params.value(QStringLiteral("txn_context_hash")).toString().trimmed();
    req.originApp = params.value(QStringLiteral("origin_app")).toString().trimmed();
    req.targetApp = params.value(QStringLiteral("target_app")).toString().trimmed();

    const GateChallenge ch = actionGate_->createChallenge(req);
    if (!store_.admitStandaloneChallenge(ch.challengeId, options_.activeContextId)) {
        (void)actionGate_->invalidateChallenge(ch.challengeId, QStringLiteral("failed"));
        return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("standalone_gate_unavailable"));
    }
    // SECURITY INVARIANT: NEVER return secret `ch.nonce` from gate.challenge!
    // Nonces are delivered ONLY to Trusted UI peers via gate.list / approval.poll.
    return Core::makeJsonRpcResult(id, ch.toPublicJson());
}

QJsonObject MeshDaemon::handleGateList(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    const int limit = params.value(QStringLiteral("limit")).toInt(100);
    const auto now = QDateTime::currentMSecsSinceEpoch();
    const auto pending = store_.standaloneChallenges(options_.activeContextId, now, limit);
    if (!pending) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("standalone_gates_unavailable"));
    }
    QJsonArray arr;
    for (const auto &cid : *pending) {
        const auto ch = actionGate_->getChallenge(cid);
        if (!ch || ch->status != QLatin1String("pending") || ch->expiresAtMs <= now) continue;
        QJsonObject obj = ch->toPublicJson();
        if (peer.verified && peer.isTrustedUiScope) {
            obj.insert(QStringLiteral("nonce"), ch->nonce);
        }
        arr.append(obj);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("challenges"), arr}});
}

QJsonObject MeshDaemon::handleGateResolve(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    const QString cid = params.value(QStringLiteral("challenge_id")).toString();
    const QString nonce = params.value(QStringLiteral("nonce")).toString();
    const QString decisionStr = params.value(QStringLiteral("decision")).toString(QStringLiteral("deny")).trimmed().toLower();
    const QString authMethod = params.value(QStringLiteral("auth_method")).toString(QStringLiteral("trusted_ui"));
    GateResolutionAction act = GateResolutionAction::Deny;
    if (decisionStr == QLatin1String("approve")) {
        act = GateResolutionAction::Approve;
    } else if (decisionStr == QLatin1String("cancel")) {
        act = GateResolutionAction::Cancel;
    }

    if (!store_.isStandaloneChallenge(cid, options_.activeContextId)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_route_required"));
    }
    const auto existing = actionGate_->getChallenge(cid);
    const GateVerdict v = (existing.has_value() && existing->tier == GateTier::SessionBatchGrant)
        ? actionGate_->resolveSessionBatchGrant(cid, nonce, act, peer, authMethod, /*allowCliOptIn=*/false)
        : actionGate_->resolveExceptionGate(cid, nonce, act, peer, authMethod);
    if (!v.ok) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, v.errorCode, v.toJson());
    }
    return Core::makeJsonRpcResult(id, v.toJson());
}

QJsonObject MeshDaemon::handleDoorRegister(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    DoorRegistration reg;
    reg.doorId = params.value(QStringLiteral("door_id")).toString().trimmed();
    reg.appId = params.value(QStringLiteral("app_id")).toString().trimmed();
    reg.windowClass = params.value(QStringLiteral("window_class")).toString().trimmed();
    reg.surfaceKind = params.value(QStringLiteral("surface_kind")).toString(QStringLiteral("desktop_app")).trimmed().toLower();
    reg.supportsTier1 = params.value(QStringLiteral("supports_tier1")).toBool(true);
    reg.supportsTier2 = params.value(QStringLiteral("supports_tier2")).toBool(true);
    if (params.contains(QStringLiteral("ttl_ms"))) {
        reg.ttlMs = params.value(QStringLiteral("ttl_ms")).toInteger(DoorPresenceRegistry::kDefaultDoorTtlMs);
    }

    QString err;
    if (reg.surfaceKind == QLatin1String("cli") || !Routing::configureDoor(reg, peer, params)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("door_identity_mismatch"));
    }
    const auto registered = doorRegistry_.registerDoor(reg, peer, &err);
    if (!registered.has_value()) {
        const int code = (err == QLatin1String("door_trusted_ui_required")
                          || err == QLatin1String("door_registration_peer_denied")
                          || err == QLatin1String("door_id_owned_by_another_process"))
            ? Core::kJsonRpcAccessDenied
            : Core::kJsonRpcInvalidParams;
        return Core::makeJsonRpcError(id, code, err);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("door"), registered->toJson()},
    });
}

QJsonObject MeshDaemon::handleDoorHeartbeat(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    const QString doorId = params.value(QStringLiteral("door_id")).toString().trimmed();
    const qint64 ttlMs = params.value(QStringLiteral("ttl_ms")).toInteger(0);
    QString err;
    if (!doorRegistry_.heartbeat(doorId, peer, ttlMs, &err)) {
        const int code = (err == QLatin1String("door_ownership_mismatch") || err == QLatin1String("door_peer_denied"))
            ? Core::kJsonRpcAccessDenied
            : Core::kJsonRpcInvalidParams;
        return Core::makeJsonRpcError(id, code, err);
    }
    const auto updated = doorRegistry_.getDoor(doorId);
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("door"), updated.has_value() ? updated->toJson() : QJsonObject{{QStringLiteral("door_id"), doorId}}},
    });
}

QJsonObject MeshDaemon::handleDoorUnregister(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    const QString doorId = params.value(QStringLiteral("door_id")).toString().trimmed();
    QString err;
    if (!doorRegistry_.unregister(doorId, peer, &err)) {
        const int code = (err == QLatin1String("door_ownership_mismatch") || err == QLatin1String("door_peer_denied"))
            ? Core::kJsonRpcAccessDenied
            : Core::kJsonRpcInvalidParams;
        return Core::makeJsonRpcError(id, code, err);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("door_id"), doorId},
    });
}

bool MeshDaemon::isApprovalRoutingPrivacyBlocked(QString *reasonOut) const {
    auto block = [&](const QString &r) -> bool {
        if (reasonOut) *reasonOut = r;
        return true;
    };
    if (options_.activePrivacyTier != Core::PrivacyTier::Standard) {
        return block(QStringLiteral("Active context does not admit approval routing"));
    }
    if (options_.existenceHidden) {
        return block(QStringLiteral("Active context is existence_hidden; approval routing refused"));
    }
    const QString lockDir = options_.lockDir.trimmed();
    if (lockDir.isEmpty()
        || !QDir::isAbsolutePath(lockDir)
        || lockDir != QDir::cleanPath(lockDir)
        || lockDir.contains(QChar::Null)) {
        return block(QStringLiteral("Privacy shield lock directory invalid or unspecified"));
    }
    struct stat dirSt {};
    if (::lstat(QFile::encodeName(lockDir).constData(), &dirSt) != 0
        || S_ISLNK(dirSt.st_mode)
        || !S_ISDIR(dirSt.st_mode)
        || dirSt.st_uid != ::geteuid()
        || (dirSt.st_mode & 0777) != 0700) {
        return block(QStringLiteral("Privacy shield lock directory missing, symlinked, or not 0700"));
    }
    const LockDirInspection insp = PrivacyShieldLock::inspectLockDir(lockDir, /*unlinkStale=*/true);
    if (insp.dirInvalidOrUnreadable || !insp.errors.isEmpty()) {
        return block(QStringLiteral("Privacy shield lock directory invalid or unreadable"));
    }
    if (!insp.activeLocks.isEmpty()) {
        return block(QStringLiteral("Active privacy shield blocks approval routing"));
    }
    return false;
}

QJsonObject MeshDaemon::handleDoorList(const QJsonValue &id) {
    QString privReason;
    if (isApprovalRoutingPrivacyBlocked(&privReason)) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("approval_routing_privacy_blocked"),
            QJsonObject{{QStringLiteral("reason"), privReason}}
        );
    }
    const QVector<DoorRegistration> doors = doorRegistry_.listDoors(/*pruneStale=*/true);
    QJsonArray arr;
    for (const auto &d : doors) {
        arr.append(d.toJson());
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("doors"), arr}});
}

QJsonObject MeshDaemon::handleApprovalCreate(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    bool movable
) {
    if (peer.pid <= 0 || !peer.startTimeTicks) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_requester_unverified"));
    }
    const QString tierStr = params.value(QStringLiteral("gate_tier"))
                                .toString(params.value(QStringLiteral("tier")).toString(QStringLiteral("exception_gate")))
                                .trimmed()
                                .toLower();
    const auto parsedTier = parseGateTier(tierStr);
    if (!parsedTier.has_value()
        || (*parsedTier != GateTier::SessionBatchGrant && *parsedTier != GateTier::ExceptionGate)) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcInvalidParams,
            QStringLiteral("invalid gate_tier (expected session_batch_grant or exception_gate)")
        );
    }

    const QString originApp = params.value(QStringLiteral("origin_app")).toString().trimmed();
    const QString originAgent = params.value(QStringLiteral("origin_agent")).toString().trimmed();
    const QString targetApp = params.value(QStringLiteral("target_app")).toString().trimmed();
    const QString targetAgent = params.value(QStringLiteral("target_agent")).toString().trimmed();
    const QString actionKind = params.value(QStringLiteral("action_kind")).toString().trimmed();
    const QString riskClass = params.value(QStringLiteral("risk_class")).toString(
        *parsedTier == GateTier::SessionBatchGrant ? QStringLiteral("write") : QStringLiteral("destructive")
    ).trimmed().toLower();
    const QString ctxId = params.value(QStringLiteral("context_id")).toString(options_.activeContextId).trimmed();
    const QString workflowId = params.value(QStringLiteral("workflow_id")).toString().trimmed();
    const QString audience = params.value(QStringLiteral("audience")).toString(
        (!targetApp.isEmpty() && !targetAgent.isEmpty()) ? (targetApp + QLatin1Char(':') + targetAgent) : targetApp
    ).trimmed();
    const QString txnContextHash = params.value(QStringLiteral("txn_context_hash")).toString().trimmed();
    const QString summary = params.value(QStringLiteral("summary")).toString().trimmed();
    const int maxOps = (*parsedTier == GateTier::ExceptionGate)
        ? 1
        : std::clamp(params.value(QStringLiteral("max_ops")).toInt(1), 1, Crypto::kApprovalMaxOps);
    const qint64 ttlMs = std::clamp(
        params.value(QStringLiteral("ttl_ms")).toInteger(ActionGate::kDefaultChallengeTtlMs),
        Crypto::kApprovalMinTtlMs,
        Crypto::kApprovalMaxTtlMs
    );
    if (params.value(QStringLiteral("allow_cli_fallback_for_tier1")).toBool(false)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("cli_route_unavailable"));
    }

    QStringList scopes;
    for (const QJsonValue &sv : params.value(QStringLiteral("scopes")).toArray()) {
        const QString s = sv.toString().trimmed();
        if (!s.isEmpty() && !scopes.contains(s)) {
            scopes.append(s);
        }
    }
    if (scopes.isEmpty()) {
        const QString singleScope = params.value(QStringLiteral("scope")).toString().trimmed();
        if (!singleScope.isEmpty()) {
            scopes.append(singleScope);
        } else if (!actionKind.isEmpty()) {
            scopes.append(QStringLiteral("mcp.tool:") + actionKind);
        }
    }

    // Validate ApprovalRequestV1 shape BEFORE creating an ActionGate challenge (no orphan challenges on invalid input).
    const qint64 preNowMs = QDateTime::currentMSecsSinceEpoch();
    Crypto::ApprovalRequestV1 wireReq;
    wireReq.approvalId = params.value(QStringLiteral("approval_id")).toString().trimmed();
    if (wireReq.approvalId.isEmpty()) {
        wireReq.approvalId = QStringLiteral("apr_") + QString::fromLatin1(Crypto::randomBytes(12).toHex());
    }
    wireReq.gateTier = gateTierToString(*parsedTier);
    wireReq.originApp = originApp;
    wireReq.originAgent = originAgent;
    wireReq.targetApp = targetApp;
    wireReq.targetAgent = targetAgent;
    wireReq.actionKind = actionKind;
    wireReq.riskClass = riskClass;
    wireReq.contextId = ctxId;
    wireReq.workflowId = workflowId;
    wireReq.audience = audience;
    wireReq.scopes = scopes;
    wireReq.maxOps = maxOps;
    wireReq.ttlMs = ttlMs;
    wireReq.createdAtUtc = QDateTime::fromMSecsSinceEpoch(preNowMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    wireReq.expiresAtUtc = QDateTime::fromMSecsSinceEpoch(preNowMs + ttlMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    wireReq.summary = summary;
    wireReq.txnContextHash = txnContextHash;
    wireReq.sanitizeTextFields();

    if (params.contains(QStringLiteral("parent_grant_chain"))) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("delegated_approval_unsupported"));
    }

    QString wireErr;
    if (wireReq.canonicalJsonBytes(&wireErr).isEmpty()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, wireErr);
    }

    // Refuse duplicate caller-supplied approval_id BEFORE door routing or ActionGate creation!
    if (store_.getApprovalRequest(wireReq.approvalId).has_value()) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcInvalidParams,
            QStringLiteral("approval_id_already_exists")
        );
    }

    // Active-Door routing + Privacy Hard-Stop BEFORE creating any challenge or DB row!
    DoorSelectRequest selReq;
    selReq.tier = *parsedTier;
    selReq.originApp = originApp;
    selReq.targetApp = targetApp;
    selReq.lockDir = options_.lockDir;
    selReq.activePrivacyTier = options_.activePrivacyTier;
    selReq.existenceHidden = options_.existenceHidden;
    selReq.allowCliFallbackForTier1 = false;

    const auto policy = store_.approvalPolicy(ctxId);
    if (!policy) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_policy_unavailable"));
    }
    selReq.preference = policy->actionApps.value(actionKind).toString(policy->defaultApp);
    selReq.onlyApp = policy->onlyApp;
    selReq.actionKind = actionKind;
    ApprovalRequestRow row;
    row.gateTier = wireReq.gateTier;
    row.originApp = wireReq.originApp;
    row.originAgent = wireReq.originAgent;
    row.targetApp = wireReq.targetApp;
    row.targetAgent = wireReq.targetAgent;
    row.actionKind = wireReq.actionKind;
    row.riskClass = wireReq.riskClass;
    row.workflowId = wireReq.workflowId;
    row.audience = wireReq.audience;
    row.scopes = wireReq.scopes;
    row.maxOps = wireReq.maxOps;
    row.txnContextHash = wireReq.txnContextHash;
    const auto requesterApp = Routing::requesterApplication(peer, options_.extraBrowserRequesterBinaries);
    selReq.isSquircleReview = Routing::isSquircleReview(row, requesterApp)
        && params.value("context_id") == options_.activeContextId && params.value("origin_app") == requesterApp
        && params.value("max_ops").toInteger() == 1 && params.value("scopes").toArray() == QJsonArray{row.actionKind}
        && !params.contains("payload");
    selReq.isBrowserApproval = Routing::isBrowserApproval(row, requesterApp)
        && params.value("context_id") == options_.activeContextId && params.value("origin_app") == requesterApp
        && params.value("scopes").toArray() == QJsonArray{row.actionKind}
        && !params.contains("payload");
    // A general-purpose presenter must not widen the owner's admitted contract.
    if (movable && !selReq.isSquircleReview && !selReq.isBrowserApproval) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("unsupported_movable_request"));
    }

    const DoorSelectionResult sel = doorRegistry_.selectActiveDoor(selReq);
    if (!sel.ok || !sel.door.has_value()) {
        const int code = (sel.errorCode == QLatin1String("approval_routing_privacy_blocked"))
            ? Core::kJsonRpcAccessDenied
            : Core::kJsonRpcInvalidParams;
        return Core::makeJsonRpcError(id, code, sel.errorCode, sel.toJson());
    }

    GateChallengeRequest chReq;
    chReq.tier = *parsedTier;
    chReq.actionKind = actionKind;
    chReq.riskClass = riskClass;
    chReq.contextId = ctxId;
    chReq.scope = scopes.isEmpty() ? QString() : scopes.join(QLatin1Char(','));
    chReq.summary = wireReq.summary;
    chReq.payload = params.value(QStringLiteral("payload")).toObject();
    chReq.ttlMs = ttlMs;
    chReq.maxOps = maxOps;
    chReq.scopes = scopes;
    chReq.audience = audience;
    chReq.txnContextHash = txnContextHash;
    chReq.originApp = originApp;
    chReq.targetApp = targetApp;

    const GateChallenge ch = actionGate_->createChallenge(chReq);
    wireReq.challengeId = ch.challengeId;
    wireReq.ttlMs = ch.expiresAtMs - ch.createdAtMs;
    wireReq.createdAtUtc = QDateTime::fromMSecsSinceEpoch(ch.createdAtMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    wireReq.expiresAtUtc = QDateTime::fromMSecsSinceEpoch(ch.expiresAtMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    wireReq.proposalDigest = ch.proposalDigest;
    if (wireReq.canonicalJsonBytes(&wireErr).isEmpty()) {
        (void)actionGate_->invalidateChallenge(ch.challengeId, QStringLiteral("failed"));
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, wireErr);
    }

    row.approvalId = wireReq.approvalId;
    row.challengeId = ch.challengeId;
    row.status = QStringLiteral("pending");
    row.routedDoorId = sel.door->doorId;
    row.routedDoorApp = sel.door->appId;
    row.contextId = wireReq.contextId;
    row.proposalDigest = ch.proposalDigest;
    row.summary = wireReq.summary;
    row.requestJson = wireReq.toJson();
    row.createdAtMs = ch.createdAtMs;
    row.updatedAtMs = ch.createdAtMs;
    row.expiresAtMs = ch.expiresAtMs;

    QString dbErr;
    const ApprovalPresentation binding{sel.door->epoch, 1, bootId_, peer.pid, QString::number(peer.startTimeTicks),
                                       requesterApp, movable};
    if (!store_.insertApprovalRequest(row, &dbErr, &binding)) {
        (void)actionGate_->invalidateChallenge(ch.challengeId, QStringLiteral("failed"));
        const bool dup = store_.getApprovalRequest(row.approvalId).has_value();
        return Core::makeJsonRpcError(
            id,
            dup ? Core::kJsonRpcInvalidParams : Core::kJsonRpcInternalError,
            dup ? QStringLiteral("approval_id_already_exists") : dbErr
        );
    }

    store_.appendOplog(
        ctxId,
        movable ? QStringLiteral("approval.create_movable") : QStringLiteral("approval.create"),
        row.approvalId,
        QStringLiteral("pending"),
        {},
        QJsonObject{
            {QStringLiteral("challenge_id"), ch.challengeId},
            {QStringLiteral("gate_tier"), row.gateTier},
            {QStringLiteral("routed_door_id"), row.routedDoorId},
            {QStringLiteral("routed_door_app"), row.routedDoorApp},
            {QStringLiteral("selection_reason"), sel.selectionReason},
        },
        signer_.get()
    );

    // SECURITY INVARIANT: NEVER return secret `ch.nonce` in approval.create!
    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("approval_id"), row.approvalId},
        {QStringLiteral("challenge_id"), ch.challengeId},
        {QStringLiteral("status"), QStringLiteral("pending")},
        {QStringLiteral("generation"), binding.generation},
        {QStringLiteral("movable"), binding.movable},
        {QStringLiteral("gate_tier"), row.gateTier},
        {QStringLiteral("routed_door_id"), row.routedDoorId},
        {QStringLiteral("routed_door_app"), row.routedDoorApp},
        {QStringLiteral("selection_reason"), sel.selectionReason},
        {QStringLiteral("proposal_digest"), ch.proposalDigest},
        {QStringLiteral("expires_at_ms"), ch.expiresAtMs},
        {QStringLiteral("request"), wireReq.toJson()},
    });
}

QJsonObject MeshDaemon::handleApprovalPoll(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (!peer.verified || !peer.isTrustedUiScope) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted UI scope required"));
    }
    QString privReason;
    if (isApprovalRoutingPrivacyBlocked(&privReason)) {
        return Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("approval_routing_privacy_blocked"),
            QJsonObject{{QStringLiteral("reason"), privReason}}
        );
    }
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    (void)store_.pruneExpiredApprovalRequests(nowMs);

    const QString doorId = params.value(QStringLiteral("door_id")).toString().trimmed();
    const int limit = params.value(QStringLiteral("limit")).toInt(50);
    const auto door = doorRegistry_.getDoor(doorId);
    if (!door || door->pid != peer.pid || door->startTimeTicks != peer.startTimeTicks
        || door->appId != Routing::application(peer)) {
        return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("approvals"), QJsonArray{}}});
    }
    const auto rows = store_.listApprovalRequests(doorId, QStringLiteral("pending"), limit,
                                                   options_.activeContextId, door->epoch);

    QJsonArray arr;
    for (const ApprovalRequestRow &row : rows) {
        if (row.expiresAtMs > 0 && nowMs >= row.expiresAtMs) {
            continue;
        }
        const auto ch = actionGate_->getChallenge(row.challengeId);
        if (!ch.has_value() || ch->status != QLatin1String("pending")) {
            continue;
        }
        const auto binding = store_.approvalPresentation(row.approvalId);
        if (!binding || doorId != row.routedDoorId || !isCurrentPresenter(row, *binding, peer)
            || ch->proposalDigest != row.proposalDigest || ch->contextId != row.contextId) continue;
        QJsonObject item = row.toJson();
        item.insert(QStringLiteral("generation"), binding->generation);
        item.insert(QStringLiteral("nonce"), ch->nonce);
        arr.append(item);
    }
    return Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("approvals"), arr}});
}

QJsonObject MeshDaemon::handleApprovalResolve(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer
) {
    if (!peer.verified || !peer.isTrustedUiScope) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted UI scope required"));
    }
    const QString approvalId = params.value(QStringLiteral("approval_id")).toString().trimmed();
    const QString nonce = params.value(QStringLiteral("nonce")).toString().trimmed();
    const QString decisionStr = params.value(QStringLiteral("decision")).toString().trimmed().toLower();
    const QString doorId = params.value(QStringLiteral("door_id")).toString().trimmed();
    const QString authMethod = params.value(QStringLiteral("auth_method")).toString(QStringLiteral("trusted_ui")).trimmed();
    const QString reason = params.value(QStringLiteral("reason")).toString().trimmed();
    const QString delegateDidParam = params.value(QStringLiteral("delegate_did")).toString().trimmed();

    const auto rowOpt = store_.getApprovalRequest(approvalId);
    if (!rowOpt.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("approval_not_found"));
    }
    const ApprovalRequestRow &row = *rowOpt;
    if (row.status != QLatin1String("pending")) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("approval_already_resolved"));
    }

    const auto binding = store_.approvalPresentation(approvalId);
    const bool requireRevision = (binding && binding->movable) || Routing::application(peer) == QLatin1String("auris");
    if (!binding || doorId != row.routedDoorId || !isCurrentPresenter(row, *binding, peer)
        || ((requireRevision || params.contains(QStringLiteral("generation")))
            && params.value(QStringLiteral("generation")).toInteger(-1) != binding->generation)
        || ((requireRevision || params.contains(QStringLiteral("proposal_digest")))
            && params.value(QStringLiteral("proposal_digest")).toString() != row.proposalDigest)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_presentation_changed"));
    }
    if (decisionStr != QLatin1String("deny") && decisionStr != QLatin1String("denied")
        && decisionStr != QLatin1String("approve") && decisionStr != QLatin1String("approved")
        && decisionStr != QLatin1String("cancel") && decisionStr != QLatin1String("cancelled")) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid approval decision"));
    }
    GateResolutionAction act = GateResolutionAction::Deny;
    QString finalDecision = QStringLiteral("denied");
    if (decisionStr == QLatin1String("approve") || decisionStr == QLatin1String("approved")) {
        act = GateResolutionAction::Approve;
        finalDecision = QStringLiteral("approved");
    } else if (decisionStr == QLatin1String("cancel") || decisionStr == QLatin1String("cancelled")) {
        act = GateResolutionAction::Cancel;
        finalDecision = QStringLiteral("cancelled");
    }

    // Pre-validate handback parameters & wire invariants BEFORE consuming the single-use ActionGate nonce!
    static const QRegularExpression kOpaqueTokenRe(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    static const QRegularExpression kDidRe(QStringLiteral("\\Adid:[a-z0-9]+:[A-Za-z0-9._:-]{1,192}\\z"));
    const QString effectiveDoorId = row.routedDoorId;
    const QString effectiveAuthMethod = authMethod.isEmpty() ? QStringLiteral("trusted_ui") : authMethod;
    if (!effectiveDoorId.isEmpty() && (!kOpaqueTokenRe.match(effectiveDoorId).hasMatch() || effectiveDoorId.size() > 128)) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid door_id"));
    }
    if (!kOpaqueTokenRe.match(effectiveAuthMethod).hasMatch() || effectiveAuthMethod.size() > 64) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid auth_method"));
    }
    const QString effectiveDelegateDid = QStringLiteral("did:omarchy:agent:%1").arg(
        row.targetAgent.isEmpty() ? row.targetApp : (row.targetApp + QLatin1Char(':') + row.targetAgent)
    );
    if (!delegateDidParam.isEmpty() && delegateDidParam != effectiveDelegateDid) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid delegate_did"));
    }
    if (finalDecision == QLatin1String("approved")) {
        if (!kDidRe.match(effectiveDelegateDid).hasMatch()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid delegate_did"));
        }
        if (row.gateTier == QLatin1String("session_batch_grant") && (row.scopes.isEmpty() || row.maxOps <= 0)) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid session_batch_grant scopes or max_ops"));
        }
        if (row.gateTier == QLatin1String("exception_gate") && row.maxOps != 1) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid exception_gate max_ops"));
        }
        if (!signer_ || !signer_->isValid()) {
            return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("daemon signer unavailable"));
        }
    }

    const auto tierOpt = parseGateTier(row.gateTier);
    const GateVerdict v = (tierOpt.has_value() && *tierOpt == GateTier::SessionBatchGrant)
        ? actionGate_->resolveSessionBatchGrant(row.challengeId, nonce, act, peer, effectiveAuthMethod, /*allowCliOptIn=*/false)
        : actionGate_->resolveExceptionGate(row.challengeId, nonce, act, peer, effectiveAuthMethod);

    if (!v.ok) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, v.errorCode, v.toJson());
    }

    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    Crypto::ApprovalHandbackV1 handback;
    handback.approvalId = row.approvalId;
    handback.challengeId = row.challengeId;
    handback.decision = finalDecision;
    handback.gateTier = row.gateTier;
    handback.decidedAtUtc = QDateTime::fromMSecsSinceEpoch(nowMs, QTimeZone::utc()).toString(Qt::ISODateWithMs);
    handback.decidedByDoorId = effectiveDoorId;
    handback.decidedByApp = row.routedDoorApp;
    handback.authMethod = effectiveAuthMethod;
    handback.proposalDigest = row.proposalDigest;
    handback.reason = reason.isEmpty() ? v.reason : reason;
    handback.maxOps = (finalDecision == QLatin1String("approved"))
        ? (row.gateTier == QLatin1String("exception_gate") ? 1 : std::max(1, row.maxOps))
        : 0;
    handback.sanitizeTextFields();

    QString mintedGrantId;
    auto rollbackOnFailure = [&]() {
        (void)actionGate_->invalidateChallenge(row.challengeId, QStringLiteral("failed"));
        if (!mintedGrantId.isEmpty()) {
            (void)grantStore_->revokeGrant(mintedGrantId, QStringLiteral("approval_resolve_rollback"), signer_.get(), nowMs);
        }
    };

    if (finalDecision == QLatin1String("approved") && !row.scopes.isEmpty()) {
        const qint64 remainingTtl = row.expiresAtMs - nowMs;
        if (remainingTtl <= 0) {
            rollbackOnFailure();
            return Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("approval_deadline_too_close"));
        }
        MintHandbackGrantRequest mintReq;
        mintReq.delegatorDid = signer_->signerDid();
        mintReq.delegateDid = effectiveDelegateDid;
        mintReq.audience = row.audience.isEmpty() ? row.targetApp : row.audience;
        mintReq.scopes = row.scopes;
        mintReq.ttlMs = remainingTtl;
        mintReq.maxOps = handback.maxOps;
        mintReq.coarAssuranceRung = 2;
        mintReq.revocable = true;
        mintReq.txnContextHash = row.txnContextHash;

        QString mintErr;
        const auto minted = grantStore_->mintAttenuatedHandbackGrant(mintReq, *signer_, nowMs, &mintErr);
        if (!minted.has_value()) {
            rollbackOnFailure();
            return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("handback_grant_mint_failed: ") + mintErr);
        }
        mintedGrantId = minted->grantId;
        handback.grantChain.append(*minted);
    }

    QString hbWireErr;
    if (handback.canonicalJsonBytes(&hbWireErr).isEmpty()) {
        rollbackOnFailure();
        return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("invalid_handback_wire: ") + hbWireErr);
    }

    QString resErr;
    if (!store_.resolveApprovalRequest(
            row.approvalId,
            finalDecision,
            finalDecision,
            handback.decidedByDoorId,
            peer.pid,
            handback.toJson(),
            &resErr)) {
        rollbackOnFailure();
        return Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, resErr);
    }

    store_.appendOplog(
        row.contextId,
        QStringLiteral("approval.resolve"),
        row.approvalId,
        finalDecision,
        {},
        QJsonObject{
            {QStringLiteral("challenge_id"), row.challengeId},
            {QStringLiteral("gate_tier"), row.gateTier},
            {QStringLiteral("decided_by_door_id"), handback.decidedByDoorId},
            {QStringLiteral("grant_chain_len"), static_cast<int>(handback.grantChain.size())},
        },
        signer_.get()
    );

    return Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("approval_id"), row.approvalId},
        {QStringLiteral("challenge_id"), row.challengeId},
        {QStringLiteral("status"), finalDecision},
        {QStringLiteral("verdict"), v.toJson()},
        {QStringLiteral("handback"), handback.toJson()},
    });
}

QJsonObject MeshDaemon::handleApprovalStatus(const QJsonValue &id, const QJsonObject &params,
                                               const Core::PeerProvenance &peer) {
    const QString approvalId = params.value(QStringLiteral("approval_id")).toString().trimmed();
    if (approvalId.isEmpty()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("approval_id is required"));
    }
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    (void)store_.pruneExpiredApprovalRequests(nowMs);
    const auto rowOpt = store_.getApprovalRequest(approvalId);
    if (!rowOpt.has_value()) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("approval_not_found"));
    }
    const ApprovalRequestRow &row = *rowOpt;
    const auto binding = store_.approvalPresentation(approvalId);
    if (!binding || row.contextId != options_.activeContextId
        || !((binding->requesterBoot == bootId_ && binding->requesterPid == peer.pid
              && binding->requesterStart == QString::number(peer.startTimeTicks))
             || isCurrentPresenter(row, *binding, peer))) {
        return Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("approval_not_found"));
    }
    QString effectiveStatus = row.status;
    if (effectiveStatus == QLatin1String("pending") && row.expiresAtMs > 0 && nowMs >= row.expiresAtMs) {
        effectiveStatus = QStringLiteral("expired");
    }

    // Durable lost-reply reconciliation without replay; NEVER includes secret nonce!
    QJsonObject out{
        {QStringLiteral("ok"), true},
        {QStringLiteral("approval_id"), row.approvalId},
        {QStringLiteral("challenge_id"), row.challengeId},
        {QStringLiteral("status"), effectiveStatus},
        {QStringLiteral("gate_tier"), row.gateTier},
        {QStringLiteral("routed_door_id"), row.routedDoorId},
        {QStringLiteral("routed_door_app"), row.routedDoorApp},
        {QStringLiteral("proposal_digest"), row.proposalDigest},
        {QStringLiteral("created_at_ms"), row.createdAtMs},
        {QStringLiteral("updated_at_ms"), row.updatedAtMs},
        {QStringLiteral("generation"), binding->generation},
        {QStringLiteral("movable"), binding->movable},
        {QStringLiteral("expires_at_ms"), row.expiresAtMs},
        {QStringLiteral("decision"), row.decision},
    };
    if (!row.handbackJson.isEmpty()) {
        out.insert(QStringLiteral("handback"), row.handbackJson);
    }
    return Core::makeJsonRpcResult(id, out);
}

QJsonObject MeshDaemon::handleAgentsCard(const QJsonValue &id) {
    const QString sock = socketPath();
    const QString cacheKey = computeAgentsDirCacheKey(options_.agentsDir, sock);
    if (!cachedAgentsCard_.isEmpty() && cacheKey == cachedAgentsCardKey_) {
        return Core::makeJsonRpcResult(id, cachedAgentsCard_);
    }

    const QJsonObject card = AgentsDirProjection::projectCombinedWellKnownCard(
        options_.agentsDir,
        *signer_,
        QStringLiteral("Omarchy Mesh"),
        QStringLiteral("unix://") + sock
    );
    cachedAgentsCardKey_ = cacheKey;
    cachedAgentsCard_ = card;
    return Core::makeJsonRpcResult(id, card);
}

} // namespace OmarchyKit::AgentMesh
