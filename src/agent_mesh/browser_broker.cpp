// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/browser_broker.hpp"

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/hyprland_ipc.hpp"
#include "omarchy_kit/core/posix_listen_fds.hpp"
#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto/jcs_canonicalizer.hpp"
#include "omarchy_kit/crypto/pqc_primitives.hpp"

#include <QDateTime>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

#include <openssl/crypto.h>

#include <algorithm>
#include <sys/stat.h>
#include <unistd.h>

namespace OmarchyKit::AgentMesh {

namespace {

bool isValidToken(const QString &s, int maxLen = 128) {
    static const QRegularExpression kRe(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\\z"));
    return !s.isEmpty() && s.size() <= maxLen && kRe.match(s).hasMatch();
}

QString readHostBootId() {
    QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    if (f.open(QIODevice::ReadOnly)) {
        const QString id = QString::fromUtf8(f.readAll()).trimmed();
        if (!id.isEmpty()) return id;
    }
    return QStringLiteral("boot-") + QString::fromLatin1(Crypto::randomBytes(8).toHex());
}

QString sanitizeNoSecrets(const QString &raw) {
    static const Core::PrivacyRedactor kRedactor;
    const QString clean = Core::PrivacyRedactor::stripInvisibleControls(raw);
    return kRedactor.redact(clean).text;
}

QJsonValue sanitizeBridgeValue(const QJsonValue &val);

QJsonObject sanitizeBridgePayload(const QJsonObject &obj) {
    // Strip any forbidden credential keys if a buggy or rogue bridge ever attempted to include them (INV-BB-02).
    static const QStringList kForbiddenKeys = {
        QStringLiteral("cookies"),
        QStringLiteral("cookie"),
        QStringLiteral("localStorage"),
        QStringLiteral("local_storage"),
        QStringLiteral("sessionStorage"),
        QStringLiteral("session_storage"),
        QStringLiteral("authorization"),
        QStringLiteral("password"),
        QStringLiteral("token"),
        QStringLiteral("access_token"),
        QStringLiteral("refresh_token"),
        QStringLiteral("set-cookie"),
    };
    QJsonObject out;
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        if (kForbiddenKeys.contains(it.key().toLower())) {
            continue;
        }
        out.insert(it.key(), sanitizeBridgeValue(it.value()));
    }
    return out;
}

QJsonValue sanitizeBridgeValue(const QJsonValue &val) {
    if (val.isString()) {
        return sanitizeNoSecrets(val.toString());
    }
    if (val.isObject()) {
        return sanitizeBridgePayload(val.toObject());
    }
    if (val.isArray()) {
        QJsonArray arr;
        for (const QJsonValue &elem : val.toArray()) {
            arr.append(sanitizeBridgeValue(elem));
        }
        return arr;
    }
    return val;
}

bool pathIsInsideDir(const QString &canonicalFile, const QString &canonicalDir) {
    if (canonicalFile.isEmpty() || canonicalDir.isEmpty()) return false;
    QString dir = QDir::cleanPath(canonicalDir);
    if (dir == QLatin1String("/")) return false;
    if (!dir.endsWith(QLatin1Char('/'))) dir.append(QLatin1Char('/'));
    return canonicalFile.startsWith(dir);
}

bool validateUploadFilePaths(
    const QJsonArray &rawFiles,
    const QStringList &configuredAllowedDirs,
    QStringList *canonicalOut,
    QString *errorOut
) {
    if (rawFiles.isEmpty() || rawFiles.size() > 10) {
        if (errorOut) *errorOut = QStringLiteral("upload_files_count_invalid");
        return false;
    }

    const QString home = QDir::cleanPath(QDir::homePath());
    const QString runtimeOmarchy = QDir::cleanPath(Core::FsUtil::xdgRuntimeDir(QStringLiteral("omarchy")));
    const QStringList denyDirs = {
        home + QStringLiteral("/.ssh"),
        home + QStringLiteral("/.gnupg"),
        home + QStringLiteral("/.config/google-chrome"),
        home + QStringLiteral("/.config/chromium"),
        home + QStringLiteral("/.local/share/omarchy-browserd"),
        home + QStringLiteral("/.local/state/omarchy-browserd"),
        home + QStringLiteral("/.local/share/omarchy-meshd"),
        home + QStringLiteral("/.local/state/omarchy-meshd"),
        runtimeOmarchy,
        QStringLiteral("/etc"),
        QStringLiteral("/proc"),
        QStringLiteral("/sys"),
    };

    QStringList allowDirs;
    const QStringList sourceDirs = configuredAllowedDirs.isEmpty()
        ? QStringList{
            home + QStringLiteral("/Work"),
            home + QStringLiteral("/Media"),
            home + QStringLiteral("/Pictures"),
            home + QStringLiteral("/Videos"),
            home + QStringLiteral("/Downloads"),
            home + QStringLiteral("/.local/tmp"),
        }
        : configuredAllowedDirs;
    for (const QString &d : sourceDirs) {
        const QString c = QFileInfo(d).canonicalFilePath();
        if (!c.isEmpty() && c != QLatin1String("/")) {
            allowDirs.append(c);
        }
    }

    QStringList resolved;
    for (const QJsonValue &fv : rawFiles) {
        const QString raw = fv.toString().trimmed();
        if (raw.isEmpty() || !raw.startsWith(QLatin1Char('/'))) {
            if (errorOut) *errorOut = QStringLiteral("upload_path_must_be_absolute");
            return false;
        }
        struct stat lst {};
        if (::lstat(QFile::encodeName(raw).constData(), &lst) != 0
            || !S_ISREG(lst.st_mode)
            || lst.st_uid != ::geteuid()) {
            if (errorOut) *errorOut = QStringLiteral("upload_path_must_be_owned_regular_file");
            return false;
        }
        const QString canonical = QFileInfo(raw).canonicalFilePath();
        if (canonical.isEmpty()) {
            if (errorOut) *errorOut = QStringLiteral("upload_path_unresolvable");
            return false;
        }
        for (const QString &denied : denyDirs) {
            const QString cd = QFileInfo(denied).canonicalFilePath();
            if (pathIsInsideDir(canonical, denied) || (!cd.isEmpty() && pathIsInsideDir(canonical, cd))) {
                if (errorOut) *errorOut = QStringLiteral("upload_path_denied_sensitive_location");
                return false;
            }
        }
        bool inAllowed = false;
        for (const QString &ad : allowDirs) {
            if (pathIsInsideDir(canonical, ad)) {
                inAllowed = true;
                break;
            }
        }
        if (!inAllowed) {
            if (errorOut) *errorOut = QStringLiteral("upload_path_outside_staging_allowlist");
            return false;
        }
        resolved.append(canonical);
    }
    if (canonicalOut) *canonicalOut = resolved;
    return true;
}

} // namespace

QJsonObject BrowserTabLease::toJson() const {
    QJsonObject obj{
        {QStringLiteral("lease_id"), leaseId},
        {QStringLiteral("session_id"), sessionId},
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("initial_origin"), initialOrigin},
        {QStringLiteral("current_origin"), currentOrigin},
        {QStringLiteral("group_color"), groupColor},
        {QStringLiteral("tab_id"), tabId},
        {QStringLiteral("group_id"), groupId},
        {QStringLiteral("state"), state},
        {QStringLiteral("taint_level"), contextTaintLevelToString(taintLatch.level())},
        {QStringLiteral("created_at_ms"), createdAtMs},
    };
    if (!handoffId.isEmpty()) {
        obj.insert(QStringLiteral("handoff_id"), handoffId);
        obj.insert(QStringLiteral("handoff_reason"), handoffReason);
        obj.insert(QStringLiteral("handoff_review_ref"), handoffReviewRef);
    }
    return obj;
}

BrowserBrokerDaemon::BrowserBrokerDaemon(QObject *parent)
    : QObject(parent),
      bootId_(readHostBootId()) {}

BrowserBrokerDaemon::~BrowserBrokerDaemon() {
    stop();
}

QString BrowserBrokerDaemon::defaultSocketPath() {
    return Core::FsUtil::xdgRuntimeDir(QStringLiteral("omarchy")) + QStringLiteral("/browser.sock");
}

QString BrowserBrokerDaemon::resolveSocketPath(const QString &explicitOverride) {
    if (!explicitOverride.trimmed().isEmpty()) {
        return explicitOverride.trimmed();
    }
    const QString envSock = qEnvironmentVariable("OMARCHY_BROWSER_SOCK").trimmed();
    if (!envSock.isEmpty()) {
        return envSock;
    }
    return defaultSocketPath();
}

bool BrowserBrokerDaemon::start(const BrowserBrokerOptions &options, QString *errorOut) {
    stop();
    options_ = options;

    if (options_.socketPath.trimmed().isEmpty()) {
        options_.socketPath = resolveSocketPath();
    }
    if (options_.meshSocketPath.trimmed().isEmpty()) {
        options_.meshSocketPath = MeshClient::resolveSocketPath();
    }
    if (options_.dbPath.trimmed().isEmpty()) {
        options_.dbPath = Core::FsUtil::xdgStateDir(QStringLiteral("omarchy-browserd")) + QStringLiteral("/browser.db");
    }
    if (options_.lockDir.trimmed().isEmpty()) {
        options_.lockDir = PrivacyShieldLock::defaultLockDir();
    }
    if (options_.identityDir.trimmed().isEmpty()) {
        options_.identityDir = Core::FsUtil::xdgDataDir(QStringLiteral("omarchy-browserd")) + QStringLiteral("/identity");
    }
    if (options_.bridgeStatePath.trimmed().isEmpty()) {
        options_.bridgeStatePath = Core::FsUtil::xdgRuntimeDir(QStringLiteral("omarchy")) + QStringLiteral("/browser-bridge.json");
    }
    if (options_.profileDir.trimmed().isEmpty()) {
        options_.profileDir = QDir::homePath() + QStringLiteral("/.local/share/nexartis-agent-chrome");
    }
    if (options_.pinnedExtensionId.trimmed().isEmpty()) {
        options_.pinnedExtensionId = QString::fromLatin1(kDefaultPinnedExtensionId);
    }
    if (options_.activeContextId.trimmed().isEmpty()) {
        options_.activeContextId = QStringLiteral("personal");
    }

    // INV-BB-01: Refuse Default Chrome/Chromium profiles and port 9222 at startup.
    if (isForbiddenChromeProfilePath(options_.profileDir)) {
        if (errorOut) *errorOut = QStringLiteral("INV-BB-01: refusing forbidden Chrome profile path");
        return false;
    }
    if (options_.wsPort == 9222) {
        if (errorOut) *errorOut = QStringLiteral("INV-BB-01: refusing forbidden port 9222");
        return false;
    }

    // Acquire single-instance ownership lock next to DB (unless :memory:).
    if (options_.dbPath.trimmed() != QLatin1String(":memory:")) {
        const QFileInfo dbFi(options_.dbPath);
        QString dirErr;
        if (!Core::FsUtil::ensurePrivateDir0700(dbFi.absolutePath(), &dirErr)) {
            if (errorOut) *errorOut = dirErr;
            return false;
        }
        ownership_ = std::make_unique<QLockFile>(options_.dbPath + QStringLiteral(".lock"));
        ownership_->setStaleLockTime(0);
        if (!ownership_->tryLock(100)) {
            if (errorOut) *errorOut = QStringLiteral("another omarchy-browserd instance owns ") + options_.dbPath;
            ownership_.reset();
            return false;
        }
    }

    if (options_.encryptionKeyHex.trimmed().isEmpty() && options_.dbPath.trimmed() != QLatin1String(":memory:")) {
        QString keyErr;
        const QString provisioned = SqliteStore::loadOrProvisionKeyHex(
            options_.dbPath,
            QStringLiteral("omarchy-browserd-db-key"),
            QStringLiteral("OMARCHY_BROWSERD_DB_KEY"),
            &keyErr
        );
        if (provisioned.isEmpty()) {
            if (errorOut) *errorOut = keyErr;
            stop();
            return false;
        }
        options_.encryptionKeyHex = provisioned;
    }

    SqliteStoreOpenOptions dbOpts;
    dbOpts.dbPath = options_.dbPath;
    dbOpts.contextId = options_.activeContextId;
    dbOpts.privacyTier = Core::PrivacyTier::Standard;
    dbOpts.encryptionKeyHex = options_.encryptionKeyHex;
    dbOpts.hlcNodeId = QStringLiteral("browserd");
    const SqliteOpenResult openRes = store_.open(dbOpts);
    if (!options_.encryptionKeyHex.isEmpty()) {
        OPENSSL_cleanse(options_.encryptionKeyHex.data(), static_cast<size_t>(options_.encryptionKeyHex.size()) * sizeof(QChar));
        options_.encryptionKeyHex.clear();
    }
    if (!dbOpts.encryptionKeyHex.isEmpty()) {
        OPENSSL_cleanse(dbOpts.encryptionKeyHex.data(), static_cast<size_t>(dbOpts.encryptionKeyHex.size()) * sizeof(QChar));
        dbOpts.encryptionKeyHex.clear();
    }
    if (!openRes.ok) {
        if (errorOut) *errorOut = openRes.errorCode + QStringLiteral(": ") + openRes.message;
        stop();
        return false;
    }

    deviceIdentity_ = std::make_unique<Crypto::DeviceIdentity>(options_.identityDir, /*enableMlDsa65=*/true);
    if (!deviceIdentity_->isValid()) {
        if (errorOut) *errorOut = QStringLiteral("Failed to initialize browserd DeviceIdentity");
        stop();
        return false;
    }
    const QString did = QStringLiteral("did:omarchy:browserd:") + deviceIdentity_->ed25519FingerprintSha256().left(16);
    signer_ = std::make_unique<Crypto::ReceiptSigner>(
        deviceIdentity_->makeReceiptSigner(did, QStringLiteral("omarchy:browserd"))
    );

    meshClient_ = std::make_unique<MeshClient>(options_.meshSocketPath);

    wsBridge_ = std::make_unique<LoopbackWsBridge>(this);
    wsBridge_->setEventHandler([this](const QString &ev, const QJsonObject &payload) {
        handleBridgeEvent(ev, payload);
    });
    LoopbackWsBridgeOptions wsOpts;
    wsOpts.pinnedExtensionId = options_.pinnedExtensionId;
    wsOpts.bridgeStatePath = options_.bridgeStatePath;
    wsOpts.port = options_.wsPort;
    QString wsErr;
    if (!wsBridge_->start(wsOpts, &wsErr)) {
        if (errorOut) *errorOut = wsErr;
        stop();
        return false;
    }

    Core::UnixJsonRpcServer::Options rpcOpts;
    rpcOpts.maxClients = 64;
    rpcOpts.maxConnectionsPerPid = 16;
    rpcOpts.maxInFlightPerClient = 16;
    rpcServer_ = std::make_unique<Core::UnixJsonRpcServer>(rpcOpts, this);
    rpcServer_->setExtraTrustedUiBinaries(options_.extraTrustedUiBinaries);
    rpcServer_->setAsyncRequestHandler(
        [this](const QString &method,
               const QJsonObject &params,
               const QJsonValue &id,
               const Core::PeerProvenance &peer,
               quint64 connId,
               Core::RpcResponder responder) {
            handleAsyncRpc(method, params, id, peer, connId, std::move(responder));
        }
    );

    // Support systemd socket activation (`LISTEN_FDNAMES=browser`) or standalone 0600 socket.
    QString listenErr;
    bool listened = false;
    const Core::ListenFdsResult listenFds = Core::PosixListenFds::parseFromEnvironment(/*unsetEnvironment=*/true);
    int inheritedFd = listenFds.activated && listenFds.valid ? listenFds.findFdByName(QStringLiteral("browser")) : -1;
    if (inheritedFd < 0 && listenFds.activated && listenFds.valid && !listenFds.fds.isEmpty() && listenFds.fds.first().isSocket) {
        inheritedFd = listenFds.fds.first().fd;
    }
    if (inheritedFd >= 0) {
        listened = rpcServer_->listenSocketDescriptor(inheritedFd, &listenErr);
    } else {
        listened = rpcServer_->listen(options_.socketPath, &listenErr);
    }
    if (!listened) {
        if (errorOut) *errorOut = listenErr;
        stop();
        return false;
    }

    shieldMonitorTimer_ = new QTimer(this);
    connect(shieldMonitorTimer_, &QTimer::timeout, this, [this]() {
        QString reason;
        if (checkPrivacyShield(&reason)) {
            freezeAllLeasesForShield();
        } else {
            shieldFrozen_ = false;
        }
    });
    shieldMonitorTimer_->start(1000);

    running_ = true;
    return true;
}

void BrowserBrokerDaemon::stop() {
    running_ = false;

    if (shieldMonitorTimer_) {
        shieldMonitorTimer_->stop();
        shieldMonitorTimer_->deleteLater();
        shieldMonitorTimer_ = nullptr;
    }

    for (auto &w : scopeWaiters_) {
        if (w->pollTimer) { w->pollTimer->stop(); w->pollTimer->deleteLater(); }
        if (w->deadlineTimer) { w->deadlineTimer->stop(); w->deadlineTimer->deleteLater(); }
    }
    scopeWaiters_.clear();

    for (auto &w : handoffWaiters_) {
        if (w->deadlineTimer) { w->deadlineTimer->stop(); w->deadlineTimer->deleteLater(); }
    }
    handoffWaiters_.clear();

    if (wsBridge_) {
        if (wsBridge_->isBridgeConnected()) {
            wsBridge_->sendBridgeNotification(QStringLiteral("lease.release_all"), QJsonObject{{QStringLiteral("reason"), QStringLiteral("broker_shutdown")}});
        }
        wsBridge_->stop();
        wsBridge_.reset();
    }
    if (rpcServer_) {
        rpcServer_->stop();
        rpcServer_.reset();
    }
    meshClient_.reset();
    signer_.reset();
    deviceIdentity_.reset();
    store_.close();
    if (ownership_) {
        ownership_->unlock();
        ownership_.reset();
    }
    scopes_.clear();
    leases_.clear();
    cleanseAllSecrets(grantSecrets_);
    cleanseAllSecrets(leaseSecrets_);
    pendingExceptions_.clear();
    consumedExceptionApprovals_.clear();
    shieldFrozen_ = false;
}

Core::HealthV2Report BrowserBrokerDaemon::healthReport() const {
    Core::HealthV2Report report;
    report.service = QStringLiteral("omarchy-browserd");
    report.version = QStringLiteral("0.4.0");
    report.bootId = bootId_;
    report.epoch = 1;
    report.activeContextId = options_.activeContextId;

    const LockDirInspection shield = PrivacyShieldLock::inspectLockDir(options_.lockDir, false);
    const bool shieldActive = shield.shieldActive || shield.dirInvalidOrUnreadable || !shield.errors.isEmpty();

    int activeScopes = 0;
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (const auto &s : scopes_) {
        if (s.status == QLatin1String("active") && (s.expiresAtMs <= 0 || s.expiresAtMs > now)) {
            ++activeScopes;
        }
    }
    int activeLeases = 0;
    int handoffLeases = 0;
    for (const auto &l : leases_) {
        if (l.state == QLatin1String("active")) ++activeLeases;
        else if (l.state == QLatin1String("awaiting_human_handoff")) ++handoffLeases;
    }

    report.capabilities = QJsonObject{
        {QStringLiteral("browser_scope_v1"), true},
        {QStringLiteral("loopback_ws_bridge"), true},
        {QStringLiteral("taint_latch"), true},
        {QStringLiteral("privacy_shield_killswitch"), true},
        {QStringLiteral("wallet_airgap"), true},
        {QStringLiteral("gmail_protocol_boundary"), true},
    };
    report.metrics = QJsonObject{
        {QStringLiteral("bridge_connected"), isBridgeConnected()},
        {QStringLiteral("bridge_port"), static_cast<int>(bridgePort())},
        {QStringLiteral("active_scopes"), activeScopes},
        {QStringLiteral("active_leases"), activeLeases},
        {QStringLiteral("handoff_leases"), handoffLeases},
        {QStringLiteral("shield_active"), shieldActive},
        {QStringLiteral("wallet_airgap_ok"), !isForbiddenChromeProfilePath(options_.profileDir)},
    };
    if (!running_) {
        report.addDegradation(QStringLiteral("stopped"), QStringLiteral("broker"), QStringLiteral("critical"), QStringLiteral("Broker not running"));
    }
    return report;
}

bool BrowserBrokerDaemon::checkPrivacyShield(QString *reasonOut) {
    const LockDirInspection insp = PrivacyShieldLock::inspectLockDir(options_.lockDir, /*unlinkStale=*/true);
    if (insp.dirInvalidOrUnreadable || !insp.errors.isEmpty()) {
        if (reasonOut) *reasonOut = QStringLiteral("privacy_shield_lock_dir_unreadable");
        return true;
    }
    for (const ActiveShieldLockInfo &lk : insp.activeLocks) {
        if (Core::parsePrivacyTier(lk.tier) == Core::PrivacyTier::LocalOnly) {
            if (reasonOut) *reasonOut = QStringLiteral("privacy_shield_local_only_active");
            return true;
        }
    }
    return false;
}

void BrowserBrokerDaemon::freezeAllLeasesForShield() {
    if (!shieldFrozen_) {
        shieldFrozen_ = true;
        if (wsBridge_ && wsBridge_->isBridgeConnected()) {
            wsBridge_->sendBridgeNotification(
                QStringLiteral("lease.release_all"),
                QJsonObject{{QStringLiteral("reason"), QStringLiteral("privacy_shield_active")}}
            );
        }
        for (auto it = leases_.begin(); it != leases_.end(); ++it) {
            if (it->state == QLatin1String("active") || it->state == QLatin1String("awaiting_human_handoff")) {
                it->state = QStringLiteral("frozen");
            }
        }
        cleanseAllSecrets(leaseSecrets_);
        // Wake and fail any blocked handoff waiters immediately.
        auto waiters = std::move(handoffWaiters_);
        handoffWaiters_.clear();
        for (auto &w : waiters) {
            if (w->deadlineTimer) { w->deadlineTimer->stop(); w->deadlineTimer->deleteLater(); }
            if (w->responder.isValid()) {
                w->responder.sendReply(Core::makeJsonRpcError(
                    w->requestId,
                    Core::kJsonRpcAccessDenied,
                    QStringLiteral("privacy_shield_active")
                ));
            }
        }
        store_.appendOplog(
            options_.activeContextId,
            QStringLiteral("browser.shield.freeze"),
            QStringLiteral("all_leases"),
            QStringLiteral("frozen"),
            {},
            QJsonObject{{QStringLiteral("lease_count"), static_cast<int>(leases_.size())}},
            signer_.get()
        );
    }
}

bool BrowserBrokerDaemon::constantTimeSecretMatch(const QByteArray &expectedHex, const QString &presentedHex) {
    const QByteArray presented = presentedHex.trimmed().toLatin1();
    if (expectedHex.size() != 64 || presented.size() != 64) {
        return false;
    }
    for (int i = 0; i < 64; ++i) {
        const char c = presented.at(i);
        const bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!isHex) return false;
    }
    return CRYPTO_memcmp(expectedHex.constData(), presented.constData(), 64) == 0;
}

void BrowserBrokerDaemon::cleanseAndEraseSecret(QHash<QString, QByteArray> &map, const QString &key) {
    auto it = map.find(key);
    if (it == map.end()) return;
    if (!it->isEmpty()) {
        OPENSSL_cleanse(it->data(), static_cast<size_t>(it->size()));
    }
    map.erase(it);
}

void BrowserBrokerDaemon::cleanseAllSecrets(QHash<QString, QByteArray> &map) {
    for (auto it = map.begin(); it != map.end(); ++it) {
        if (!it->isEmpty()) {
            OPENSSL_cleanse(it->data(), static_cast<size_t>(it->size()));
        }
    }
    map.clear();
}

bool BrowserBrokerDaemon::isScopeOwnerOrTrusted(
    const BrowserScopeV1 &scope,
    const Core::PeerProvenance &peer,
    const QJsonObject &params
) const {
    if (!peer.verified || peer.pid <= 0 || peer.startTimeTicks == 0 || peer.isBrowserOrigin || peer.isSandboxProcess) {
        return false;
    }
    if (peer.isTrustedUiScope) {
        return true;
    }
    if (scope.subject.pid > 0 && scope.subject.startTimeTicks > 0
        && scope.subject.pid == peer.pid && scope.subject.startTimeTicks == peer.startTimeTicks) {
        return true;
    }
    const auto secIt = grantSecrets_.constFind(scope.grantId);
    if (secIt != grantSecrets_.constEnd()) {
        return constantTimeSecretMatch(*secIt, params.value(QStringLiteral("grant_secret")).toString());
    }
    return false;
}

bool BrowserBrokerDaemon::isLeaseOwnerOrTrusted(
    const BrowserTabLease &lease,
    const Core::PeerProvenance &peer,
    const QJsonObject &params
) const {
    if (!peer.verified || peer.pid <= 0 || peer.startTimeTicks == 0 || peer.isBrowserOrigin || peer.isSandboxProcess) {
        return false;
    }
    if (peer.isTrustedUiScope) {
        return true;
    }
    if (lease.ownerPeer.matchesSameProcess(peer)) {
        return true;
    }
    const auto secIt = leaseSecrets_.constFind(lease.leaseId);
    if (secIt != leaseSecrets_.constEnd()) {
        return constantTimeSecretMatch(*secIt, params.value(QStringLiteral("lease_secret")).toString());
    }
    return false;
}

QString BrowserBrokerDaemon::assignLeaseColor(const QString &sessionId) const {
    static const QStringList kColors = {
        QStringLiteral("blue"),
        QStringLiteral("green"),
        QStringLiteral("purple"),
        QStringLiteral("orange"),
        QStringLiteral("cyan"),
    };
    const QByteArray h = Crypto::sha256(sessionId.toUtf8());
    const unsigned char idx = h.isEmpty() ? 0u : static_cast<unsigned char>(h.at(0));
    return kColors.at(static_cast<int>(idx % static_cast<unsigned char>(kColors.size())));
}

QJsonObject BrowserBrokerDaemon::wrapUntrustedSnapshot(const QJsonObject &rawResult) const {
    const QString nonce = QString::fromLatin1(Crypto::randomBytes(16).toHex());
    QJsonObject clean = sanitizeBridgePayload(rawResult);
    const QString rawTree = clean.value(QStringLiteral("snapshot_text")).toString();
    const QString escapedTree = Core::PrivacyRedactor::escapeUntrustedTags(rawTree);
    const QString wrapped = QStringLiteral("<untrusted-web nonce=\"%1\">\n%2\n</untrusted-web>")
        .arg(nonce, escapedTree);
    clean.insert(QStringLiteral("boundary_nonce"), nonce);
    clean.insert(QStringLiteral("snapshot_text"), wrapped);
    return clean;
}

void BrowserBrokerDaemon::notifyDesktopHandoff(const BrowserTabLease &lease) const {
    // Best-effort non-blocking desktop notification with opaque review ref (zero cookies/secrets).
    QDBusInterface notify(
        QStringLiteral("org.freedesktop.Notifications"),
        QStringLiteral("/org/freedesktop/Notifications"),
        QStringLiteral("org.freedesktop.Notifications"),
        QDBusConnection::sessionBus()
    );
    if (!notify.isValid()) {
        return;
    }
    const QString body = QStringLiteral("Sign in required on %1 for session %2 (ref: %3)")
        .arg(sanitizeNoSecrets(lease.currentOrigin),
             sanitizeNoSecrets(lease.sessionId),
             lease.handoffReviewRef);
    QVariantMap hints;
    hints.insert(QStringLiteral("urgency"), static_cast<uchar>(1));
    notify.asyncCall(
        QStringLiteral("Notify"),
        QStringLiteral("Omarchy Browser Broker"),
        static_cast<uint>(0),
        QStringLiteral("dialog-password"),
        QStringLiteral("Agent sign-in handoff needed"),
        body,
        QStringList{},
        hints,
        15000
    );
}

void BrowserBrokerDaemon::handleBridgeEvent(const QString &eventType, const QJsonObject &payload) {
    if (eventType == QLatin1String("bridge.handoff_detected")) {
        const QString leaseId = payload.value(QStringLiteral("lease_id")).toString().trimmed();
        auto it = leases_.find(leaseId);
        if (it == leases_.end()) return;
        it->state = QStringLiteral("awaiting_human_handoff");
        it->handoffId = QStringLiteral("ho_") + QString::fromLatin1(Crypto::randomBytes(8).toHex());
        it->handoffReason = sanitizeNoSecrets(payload.value(QStringLiteral("reason")).toString(QStringLiteral("auth_required"))).left(128);
        it->handoffReviewRef = QString::fromLatin1(Crypto::randomBytes(16).toHex());
        notifyDesktopHandoff(*it);
        return;
    }

    if (eventType == QLatin1String("bridge.handoff_completed")) {
        const QString leaseId = payload.value(QStringLiteral("lease_id")).toString().trimmed();
        auto it = leases_.find(leaseId);
        if (it == leases_.end()) return;
        const QString rawOrigin = payload.value(QStringLiteral("origin")).toString().trimmed();
        bool originValid = false;
        QString validatedOrigin = it->currentOrigin;
        auto sit = scopes_.find(it->grantId);
        if (sit != scopes_.end() && sit->status == QLatin1String("active") && !shieldFrozen_) {
            if (rawOrigin.isEmpty()) {
                originValid = !isBlockedGmailHost(QUrl(validatedOrigin).host().toLower())
                    && sit->origins.contains(validatedOrigin);
            } else {
                const auto norm = normalizeAllowedBrowserOrigin(rawOrigin);
                if (norm.has_value() && sit->origins.contains(*norm)
                    && (!it->taintLatch.forcesExceptionGateForMutation() || *norm == it->initialOrigin)) {
                    validatedOrigin = *norm;
                    originValid = true;
                }
            }
        }
        if (it->state == QLatin1String("awaiting_human_handoff")) {
            if (originValid) {
                it->state = QStringLiteral("active");
                it->currentOrigin = validatedOrigin;
                it->snapshotRefs.clear();
                it->handoffId.clear();
                it->handoffReason.clear();
                it->handoffReviewRef.clear();
            } else {
                it->state = QStringLiteral("frozen");
                cleanseAndEraseSecret(leaseSecrets_, leaseId);
            }
        }
        // Resume or fail waiting browser.handoff.wait callers for this lease.
        for (auto wit = handoffWaiters_.begin(); wit != handoffWaiters_.end();) {
            if ((*wit)->leaseId == leaseId) {
                auto w = *wit;
                wit = handoffWaiters_.erase(wit);
                if (w->deadlineTimer) { w->deadlineTimer->stop(); w->deadlineTimer->deleteLater(); }
                if (w->responder.isValid()) {
                    if (originValid) {
                        w->responder.sendReply(Core::makeJsonRpcResult(
                            w->requestId,
                            QJsonObject{
                                {QStringLiteral("ok"), true},
                                {QStringLiteral("status"), QStringLiteral("resumed")},
                                {QStringLiteral("lease_id"), leaseId},
                                {QStringLiteral("origin"), it->currentOrigin},
                            }
                        ));
                    } else {
                        w->responder.sendReply(Core::makeJsonRpcError(
                            w->requestId,
                            Core::kJsonRpcAccessDenied,
                            QStringLiteral("post_handoff_origin_outside_scope")
                        ));
                    }
                }
            } else {
                ++wit;
            }
        }
        return;
    }

    if (eventType == QLatin1String("bridge.tab_closed")) {
        const QString leaseId = payload.value(QStringLiteral("lease_id")).toString().trimmed();
        auto it = leases_.find(leaseId);
        if (it != leases_.end()) {
            it->state = QStringLiteral("released");
        }
        cleanseAndEraseSecret(leaseSecrets_, leaseId);
        return;
    }
}

bool BrowserBrokerDaemon::refreshScopeApprovalStatus(BrowserScopeV1 &scope, QString *decisionOut) {
    if (scope.status != QLatin1String("pending") || scope.approvalId.isEmpty() || !meshClient_) {
        return false;
    }
    QString err;
    const QJsonObject resp = meshClient_->approvalStatus(scope.approvalId, 1500, &err);
    if (resp.isEmpty() || resp.contains(QStringLiteral("error"))) {
        return false;
    }
    const QJsonObject res = resp.value(QStringLiteral("result")).toObject();
    const QString st = res.value(QStringLiteral("status")).toString().trimmed().toLower();
    if (decisionOut) *decisionOut = st;
    if (st == QLatin1String("approved")) {
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        scope.status = QStringLiteral("active");
        scope.createdAtMs = now;
        scope.expiresAtMs = now + scope.ttlMs;
        scope.usedOps = 0;
        store_.appendOplog(
            options_.activeContextId,
            QStringLiteral("browser.scope.activated"),
            scope.grantId,
            QStringLiteral("active"),
            {},
            QJsonObject{{QStringLiteral("approval_id"), scope.approvalId}, {QStringLiteral("max_ops"), scope.maxOps}},
            signer_.get()
        );
        return true;
    }
    if (st == QLatin1String("denied") || st == QLatin1String("cancelled") || st == QLatin1String("expired")) {
        scope.status = (st == QLatin1String("expired")) ? QStringLiteral("expired") : QStringLiteral("denied");
        return true;
    }
    return false;
}

void BrowserBrokerDaemon::handleAsyncRpc(
    const QString &method,
    const QJsonObject &params,
    const QJsonValue &id,
    const Core::PeerProvenance &peer,
    quint64,
    Core::RpcResponder responder
) {
    // INV-BB-04: Every RPC MUST pass kernel PeerProvenance verification.
    if (!peer.verified || peer.pid <= 0 || peer.startTimeTicks == 0 || peer.isBrowserOrigin || peer.isSandboxProcess) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("peer_provenance_unverified")));
        return;
    }

    if (method == QLatin1String("health.v2") || method == QLatin1String("browser.status")) {
        handleStatus(id, std::move(responder));
        return;
    }

    // INV-BB-08: Privacy Shield kill-switch blocks all browser operations immediately (except status & revoke).
    QString shieldReason;
    if (method != QLatin1String("browser.scope.revoke") && checkPrivacyShield(&shieldReason)) {
        freezeAllLeasesForShield();
        responder.sendReply(Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("privacy_shield_active"),
            QJsonObject{{QStringLiteral("reason"), shieldReason}}
        ));
        return;
    }

    if (method == QLatin1String("browser.scope.request")) {
        handleScopeRequest(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.scope.wait")) {
        handleScopeWait(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.scope.list")) {
        handleScopeList(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.scope.revoke")) {
        handleScopeRevoke(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.lease.acquire")) {
        handleLeaseAcquire(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.lease.release")) {
        handleLeaseRelease(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.navigate")) {
        handleNavigate(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.snapshot")) {
        handleSnapshot(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.act")) {
        handleAct(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.handoff.wait")) {
        handleHandoffWait(id, params, peer, std::move(responder));
    } else if (method == QLatin1String("browser.handoff.focus")) {
        handleHandoffFocus(id, params, peer, std::move(responder));
    } else {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcMethodNotFound, QStringLiteral("unknown_method")));
    }
}

void BrowserBrokerDaemon::handleStatus(const QJsonValue &id, Core::RpcResponder responder) {
    QJsonObject res = healthReport().toJson();
    res.insert(QStringLiteral("ok"), true);
    res.insert(QStringLiteral("socket"), options_.socketPath);
    res.insert(QStringLiteral("bridge_connected"), isBridgeConnected());
    res.insert(QStringLiteral("bridge_port"), static_cast<int>(bridgePort()));
    res.insert(QStringLiteral("pinned_extension_id"), options_.pinnedExtensionId);
    res.insert(QStringLiteral("wallet_airgap_ok"), !isForbiddenChromeProfilePath(options_.profileDir));
    responder.sendReply(Core::makeJsonRpcResult(id, res));
}

void BrowserBrokerDaemon::handleScopeRequest(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString sessionId = params.value(QStringLiteral("session_id")).toString().trimmed();
    const QString harness = params.value(QStringLiteral("harness")).toString(peer.callerLabel).trimmed();
    if (!isValidToken(sessionId) || !isValidToken(harness)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid_session_or_harness")));
        return;
    }

    QJsonObject candidate;
    candidate.insert(QStringLiteral("schema"), QString::fromLatin1(kBrowserScopeSchemaV1));
    candidate.insert(QStringLiteral("grant_id"), QStringLiteral("bg_") + QString::fromLatin1(Crypto::randomBytes(12).toHex()));
    candidate.insert(QStringLiteral("issuer_principal"), QStringLiteral("did:omarchy:operator:local"));
    candidate.insert(QStringLiteral("subject_peer"), QJsonObject{
        {QStringLiteral("harness"), harness},
        {QStringLiteral("session_id"), sessionId},
        {QStringLiteral("exe_path"), peer.exePath},
        {QStringLiteral("pid"), static_cast<qint64>(peer.pid)},
        {QStringLiteral("start_time_ticks"), static_cast<qint64>(peer.startTimeTicks)},
    });
    candidate.insert(QStringLiteral("gate_tier"), QStringLiteral("SessionBatchGrant"));
    candidate.insert(QStringLiteral("origins"), params.value(QStringLiteral("origins")).toArray());
    candidate.insert(QStringLiteral("allowed_actions"), params.value(QStringLiteral("allowed_actions")).toArray());
    if (params.contains(QStringLiteral("hard_deny_actions"))) {
        candidate.insert(QStringLiteral("hard_deny_actions"), params.value(QStringLiteral("hard_deny_actions")));
    }
    candidate.insert(QStringLiteral("max_ops"), params.value(QStringLiteral("max_ops")).toInt(50));
    candidate.insert(QStringLiteral("ttl_ms"), params.value(QStringLiteral("ttl_ms")).toInteger(3600LL * 1000));
    candidate.insert(QStringLiteral("taint_policy"), QStringLiteral("escalate_on_mutation"));
    candidate.insert(QStringLiteral("privacy_tier"), QStringLiteral("standard"));
    candidate.insert(QStringLiteral("status"), QStringLiteral("pending"));

    QString parseErr;
    auto scopeOpt = BrowserScopeV1::fromJson(candidate, &parseErr);
    if (!scopeOpt.has_value()) {
        const int code = (parseErr == QLatin1String("gmail_protocol_boundary")
                          || parseErr.startsWith(QStringLiteral("hard_deny_")))
            ? Core::kJsonRpcAccessDenied
            : Core::kJsonRpcInvalidParams;
        responder.sendReply(Core::makeJsonRpcError(id, code, parseErr));
        return;
    }

    BrowserScopeV1 scope = *scopeOpt;
    QString digErr;
    const QString digestHex = scope.computeProposalDigestHex(&digErr);
    if (digestHex.isEmpty()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, digErr));
        return;
    }
    scope.proposalDigest = digestHex;
    scope.createdAtMs = QDateTime::currentMSecsSinceEpoch();

    // Submit Tier-1 SessionBatchGrant approval request to omarchy-meshd -> Voyager Approvals.
    QJsonObject apprParams{
        {QStringLiteral("gate_tier"), QStringLiteral("session_batch_grant")},
        {QStringLiteral("origin_app"), QStringLiteral("omarchy-browserd")},
        {QStringLiteral("origin_agent"), sessionId},
        {QStringLiteral("target_app"), QStringLiteral("omarchy-browserd")},
        {QStringLiteral("target_agent"), QStringLiteral("broker")},
        {QStringLiteral("audience"), QStringLiteral("omarchy-browserd:broker")},
        {QStringLiteral("action_kind"), QString::fromLatin1(kBrowserScopeActionGrant)},
        {QStringLiteral("risk_class"), QStringLiteral("write")},
        {QStringLiteral("context_id"), options_.activeContextId},
        {QStringLiteral("workflow_id"), scope.grantId},
        {QStringLiteral("scopes"), QJsonArray{QString::fromLatin1(kBrowserScopeActionGrant)}},
        {QStringLiteral("max_ops"), scope.maxOps},
        {QStringLiteral("ttl_ms"), std::min<qint64>(scope.ttlMs, 15LL * 60 * 1000)},
        {QStringLiteral("txn_context_hash"), scope.proposalDigest},
        {QStringLiteral("summary"), scope.sanitizedSummary()},
    };

    QString meshErr;
    const QJsonObject meshResp = meshClient_->approvalCreate(apprParams, 2000, &meshErr);
    if (meshResp.isEmpty() || meshResp.contains(QStringLiteral("error"))) {
        const QString errMsg = meshResp.contains(QStringLiteral("error"))
            ? meshResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString()
            : meshErr;
        responder.sendReply(Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("approval_submission_failed:") + errMsg
        ));
        return;
    }

    const QJsonObject meshRes = meshResp.value(QStringLiteral("result")).toObject();
    scope.approvalId = meshRes.value(QStringLiteral("approval_id")).toString().trimmed();
    scopes_.insert(scope.grantId, scope);
    const QByteArray grantSecretHex = Crypto::randomBytes(32).toHex();
    grantSecrets_.insert(scope.grantId, grantSecretHex);

    store_.appendOplog(
        options_.activeContextId,
        QStringLiteral("browser.scope.request"),
        scope.grantId,
        QStringLiteral("pending"),
        {},
        QJsonObject{{QStringLiteral("approval_id"), scope.approvalId}, {QStringLiteral("origins"), QJsonArray::fromStringList(scope.origins)}},
        signer_.get()
    );

    responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("grant_id"), scope.grantId},
        {QStringLiteral("grant_secret"), QString::fromLatin1(grantSecretHex)},
        {QStringLiteral("approval_id"), scope.approvalId},
        {QStringLiteral("status"), scope.status},
        {QStringLiteral("proposal_digest"), scope.proposalDigest},
        {QStringLiteral("routed_door_app"), meshRes.value(QStringLiteral("routed_door_app")).toString()},
        {QStringLiteral("scope"), scope.toJson()},
    }));
}

void BrowserBrokerDaemon::handleScopeWait(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString grantId = params.value(QStringLiteral("grant_id")).toString().trimmed();
    auto it = scopes_.find(grantId);
    if (it == scopes_.end() || !isScopeOwnerOrTrusted(*it, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_not_found")));
        return;
    }

    (void)refreshScopeApprovalStatus(*it);
    if (it->status != QLatin1String("pending")) {
        responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
            {QStringLiteral("ok"), it->status == QLatin1String("active")},
            {QStringLiteral("grant_id"), it->grantId},
            {QStringLiteral("status"), it->status},
            {QStringLiteral("scope"), it->toJson()},
        }));
        return;
    }

    const int timeoutMs = std::clamp(params.value(QStringLiteral("timeout_ms")).toInt(60000), 250, 300000);
    auto waiter = std::make_shared<PendingScopeWaiter>();
    waiter->grantId = grantId;
    waiter->approvalId = it->approvalId;
    waiter->responder = std::move(responder);
    waiter->pollTimer = new QTimer(this);
    waiter->deadlineTimer = new QTimer(this);
    waiter->deadlineTimer->setSingleShot(true);

    auto finishWaiter = [this, waiter, id](const QJsonObject &reply) {
        if (waiter->pollTimer) { waiter->pollTimer->stop(); waiter->pollTimer->deleteLater(); waiter->pollTimer = nullptr; }
        if (waiter->deadlineTimer) { waiter->deadlineTimer->stop(); waiter->deadlineTimer->deleteLater(); waiter->deadlineTimer = nullptr; }
        scopeWaiters_.erase(std::remove(scopeWaiters_.begin(), scopeWaiters_.end(), waiter), scopeWaiters_.end());
        if (waiter->responder.isValid()) {
            waiter->responder.sendReply(reply);
        }
    };

    connect(waiter->pollTimer, &QTimer::timeout, this, [this, waiter, id, finishWaiter]() {
        if (!waiter->responder.isValid() || waiter->responder.stopToken().stop_requested()) {
            finishWaiter(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("cancelled")));
            return;
        }
        QString shieldReason;
        if (checkPrivacyShield(&shieldReason)) {
            freezeAllLeasesForShield();
            finishWaiter(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("privacy_shield_active")));
            return;
        }
        auto sit = scopes_.find(waiter->grantId);
        if (sit == scopes_.end()) {
            finishWaiter(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("scope_removed")));
            return;
        }
        (void)refreshScopeApprovalStatus(*sit);
        if (sit->status != QLatin1String("pending")) {
            finishWaiter(Core::makeJsonRpcResult(id, QJsonObject{
                {QStringLiteral("ok"), sit->status == QLatin1String("active")},
                {QStringLiteral("grant_id"), sit->grantId},
                {QStringLiteral("status"), sit->status},
                {QStringLiteral("scope"), sit->toJson()},
            }));
        }
    });

    connect(waiter->deadlineTimer, &QTimer::timeout, this, [this, waiter, id, finishWaiter]() {
        auto sit = scopes_.find(waiter->grantId);
        const QString status = (sit != scopes_.end()) ? sit->status : QStringLiteral("unknown");
        finishWaiter(Core::makeJsonRpcResult(id, QJsonObject{
            {QStringLiteral("ok"), false},
            {QStringLiteral("grant_id"), waiter->grantId},
            {QStringLiteral("status"), status},
            {QStringLiteral("timed_out"), true},
        }));
    });

    scopeWaiters_.push_back(waiter);
    waiter->pollTimer->start(150);
    waiter->deadlineTimer->start(timeoutMs);
}

void BrowserBrokerDaemon::handleScopeList(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    QStringList presentedGrantSecrets;
    for (const QJsonValue &sv : params.value(QStringLiteral("grant_secrets")).toArray()) {
        if (presentedGrantSecrets.size() >= 64) break;
        const QString s = sv.toString().trimmed();
        if (s.size() == 64) presentedGrantSecrets.append(s);
    }
    QStringList presentedLeaseSecrets;
    for (const QJsonValue &sv : params.value(QStringLiteral("lease_secrets")).toArray()) {
        if (presentedLeaseSecrets.size() >= 64) break;
        const QString s = sv.toString().trimmed();
        if (s.size() == 64) presentedLeaseSecrets.append(s);
    }

    QJsonArray scopeArr;
    for (auto it = scopes_.begin(); it != scopes_.end(); ++it) {
        (void)refreshScopeApprovalStatus(*it);
        if (it->status == QLatin1String("active") && it->expiresAtMs > 0 && now >= it->expiresAtMs) {
            it->status = QStringLiteral("expired");
        }
        bool authorized = isScopeOwnerOrTrusted(*it, peer, params);
        if (!authorized && grantSecrets_.contains(it->grantId)) {
            const QByteArray expected = grantSecrets_.value(it->grantId);
            for (const QString &cand : presentedGrantSecrets) {
                if (constantTimeSecretMatch(expected, cand)) {
                    authorized = true;
                    break;
                }
            }
        }
        if (!authorized) {
            continue;
        }
        QJsonObject sObj = it->toJson();
        sObj.insert(QStringLiteral("summary"), it->sanitizedSummary());
        scopeArr.append(sObj);
    }

    QJsonArray leaseArr;
    QJsonArray handoffArr;
    for (const auto &l : leases_) {
        bool authorized = isLeaseOwnerOrTrusted(l, peer, params);
        if (!authorized && leaseSecrets_.contains(l.leaseId)) {
            const QByteArray expected = leaseSecrets_.value(l.leaseId);
            for (const QString &cand : presentedLeaseSecrets) {
                if (constantTimeSecretMatch(expected, cand)) {
                    authorized = true;
                    break;
                }
            }
        }
        if (!authorized) {
            continue;
        }
        leaseArr.append(l.toJson());
        if (l.state == QLatin1String("awaiting_human_handoff")) {
            handoffArr.append(QJsonObject{
                {QStringLiteral("lease_id"), l.leaseId},
                {QStringLiteral("session_id"), l.sessionId},
                {QStringLiteral("origin"), l.currentOrigin},
                {QStringLiteral("reason"), l.handoffReason},
                {QStringLiteral("review_ref"), l.handoffReviewRef},
            });
        }
    }

    responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("bridge_connected"), isBridgeConnected()},
        {QStringLiteral("scopes"), scopeArr},
        {QStringLiteral("leases"), leaseArr},
        {QStringLiteral("handoffs"), handoffArr},
    }));
}

void BrowserBrokerDaemon::handleScopeRevoke(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString grantId = params.value(QStringLiteral("grant_id")).toString().trimmed();
    auto it = scopes_.find(grantId);
    if (it == scopes_.end()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("scope_not_found")));
        return;
    }
    if (!isScopeOwnerOrTrusted(*it, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("revoke_unauthorized")));
        return;
    }

    it->status = QStringLiteral("revoked");
    cleanseAndEraseSecret(grantSecrets_, grantId);
    int detached = 0;
    for (auto lit = leases_.begin(); lit != leases_.end(); ++lit) {
        if (lit->grantId == grantId && lit->state != QLatin1String("released")) {
            lit->state = QStringLiteral("released");
            cleanseAndEraseSecret(leaseSecrets_, lit->leaseId);
            ++detached;
            if (wsBridge_ && wsBridge_->isBridgeConnected()) {
                wsBridge_->sendBridgeNotification(QStringLiteral("lease.release"), QJsonObject{
                    {QStringLiteral("lease_id"), lit->leaseId},
                    {QStringLiteral("close_tabs"), false},
                    {QStringLiteral("reason"), QStringLiteral("scope_revoked")},
                });
            }
        }
    }

    store_.appendOplog(
        options_.activeContextId,
        QStringLiteral("browser.scope.revoke"),
        grantId,
        QStringLiteral("revoked"),
        {},
        QJsonObject{{QStringLiteral("detached_leases"), detached}, {QStringLiteral("by_trusted_ui"), peer.isTrustedUiScope}},
        signer_.get()
    );

    responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
        {QStringLiteral("ok"), true},
        {QStringLiteral("grant_id"), grantId},
        {QStringLiteral("status"), QStringLiteral("revoked")},
        {QStringLiteral("detached_leases"), detached},
    }));
}

void BrowserBrokerDaemon::handleLeaseAcquire(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString grantId = params.value(QStringLiteral("grant_id")).toString().trimmed();
    const QString rawOrigin = params.value(QStringLiteral("origin")).toString().trimmed();
    auto sit = scopes_.find(grantId);
    if (sit == scopes_.end() || !isScopeOwnerOrTrusted(*sit, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_not_found")));
        return;
    }
    (void)refreshScopeApprovalStatus(*sit);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (sit->status != QLatin1String("active") || (sit->expiresAtMs > 0 && now >= sit->expiresAtMs)) {
        if (sit->status == QLatin1String("active") && sit->expiresAtMs > 0 && now >= sit->expiresAtMs) {
            sit->status = QStringLiteral("expired");
        }
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_not_active:") + sit->status));
        return;
    }
    if (sit->usedOps >= sit->maxOps) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_op_budget_exhausted")));
        return;
    }

    QString origErr;
    const auto normOrigin = normalizeAllowedBrowserOrigin(rawOrigin, &origErr);
    if (!normOrigin.has_value()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, origErr));
        return;
    }
    if (!sit->origins.contains(*normOrigin)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("origin_outside_scope")));
        return;
    }

    if (options_.requireBridgeForExecution && !isBridgeConnected()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("bridge_disconnected")));
        return;
    }

    const QString leaseId = QStringLiteral("bl_") + QString::fromLatin1(Crypto::randomBytes(10).toHex());
    const QString sessionId = params.value(QStringLiteral("session_id")).toString(sit->subject.sessionId).trimmed();
    if (!isValidToken(sessionId)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("invalid_session_id")));
        return;
    }
    const QString color = params.value(QStringLiteral("color")).toString(assignLeaseColor(sessionId)).trimmed();

    auto respHolder = std::make_shared<Core::RpcResponder>(std::move(responder));
    wsBridge_->sendBridgeCall(
        QStringLiteral("lease.acquire"),
        QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("session_id"), sessionId},
            {QStringLiteral("color"), color},
            {QStringLiteral("origin"), *normOrigin},
        },
        10000,
        [this, id, leaseId, sessionId, grantId, normOrigin = *normOrigin, color, peer, respHolder](const BridgeCallResult &br) {
            if (!br.ok) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, br.errorCode, QJsonObject{{QStringLiteral("message"), br.errorMessage}}));
                return;
            }
            // M1: Re-check Privacy Shield and grant status in case either changed while acquire was in flight.
            auto sitNow = scopes_.find(grantId);
            const qint64 nowCheck = QDateTime::currentMSecsSinceEpoch();
            if (!running_ || shieldFrozen_ || checkPrivacyShield()
                || sitNow == scopes_.end() || sitNow->status != QLatin1String("active")
                || (sitNow->expiresAtMs > 0 && nowCheck >= sitNow->expiresAtMs)) {
                if (wsBridge_ && wsBridge_->isBridgeConnected()) {
                    wsBridge_->sendBridgeNotification(QStringLiteral("lease.release"), QJsonObject{
                        {QStringLiteral("lease_id"), leaseId},
                        {QStringLiteral("close_tabs"), true},
                        {QStringLiteral("reason"), QStringLiteral("invalidated_in_flight")},
                    });
                }
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_invalidated_in_flight")));
                return;
            }
            BrowserTabLease lease;
            lease.leaseId = leaseId;
            lease.sessionId = sessionId;
            lease.grantId = grantId;
            lease.initialOrigin = normOrigin;
            lease.currentOrigin = normOrigin;
            lease.groupColor = color;
            lease.tabId = br.result.value(QStringLiteral("tab_id")).toInt(-1);
            lease.groupId = br.result.value(QStringLiteral("group_id")).toInt(-1);
            lease.ownerPeer = peer;
            lease.createdAtMs = QDateTime::currentMSecsSinceEpoch();
            leases_.insert(leaseId, lease);
            const QByteArray leaseSecretHex = Crypto::randomBytes(32).toHex();
            leaseSecrets_.insert(leaseId, leaseSecretHex);

            respHolder->sendReply(Core::makeJsonRpcResult(id, QJsonObject{
                {QStringLiteral("ok"), true},
                {QStringLiteral("lease_secret"), QString::fromLatin1(leaseSecretHex)},
                {QStringLiteral("lease"), lease.toJson()},
            }));
        }
    );
}

void BrowserBrokerDaemon::handleLeaseRelease(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString leaseId = params.value(QStringLiteral("lease_id")).toString().trimmed();
    auto lit = leases_.find(leaseId);
    if (lit == leases_.end()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("lease_not_found")));
        return;
    }
    if (!isLeaseOwnerOrTrusted(*lit, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("cross_lease_denied")));
        return;
    }

    const bool closeTabs = params.value(QStringLiteral("close_tabs")).toBool(false);
    lit->state = QStringLiteral("released");
    cleanseAndEraseSecret(leaseSecrets_, leaseId);

    if (!isBridgeConnected()) {
        responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("lease_id"), leaseId}}));
        return;
    }

    auto respHolder = std::make_shared<Core::RpcResponder>(std::move(responder));
    wsBridge_->sendBridgeCall(
        QStringLiteral("lease.release"),
        QJsonObject{{QStringLiteral("lease_id"), leaseId}, {QStringLiteral("close_tabs"), closeTabs}},
        5000,
        [id, leaseId, respHolder](const BridgeCallResult &br) {
            if (!br.ok) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, br.errorCode));
                return;
            }
            respHolder->sendReply(Core::makeJsonRpcResult(id, QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("lease_id"), leaseId}}));
        }
    );
}

void BrowserBrokerDaemon::handleNavigate(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString leaseId = params.value(QStringLiteral("lease_id")).toString().trimmed();
    const QString url = params.value(QStringLiteral("url")).toString().trimmed();
    auto lit = leases_.find(leaseId);
    if (lit == leases_.end()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("lease_not_found")));
        return;
    }
    if (!isLeaseOwnerOrTrusted(*lit, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("cross_lease_denied")));
        return;
    }
    if (lit->state != QLatin1String("active")) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_not_active:") + lit->state));
        return;
    }

    auto sit = scopes_.find(lit->grantId);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (sit == scopes_.end() || sit->status != QLatin1String("active")
        || (sit->expiresAtMs > 0 && now >= sit->expiresAtMs)
        || sit->usedOps >= sit->maxOps) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_inactive_or_exhausted")));
        return;
    }
    if (!sit->allowedActions.contains(QStringLiteral("navigate"))) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("action_not_in_scope:navigate")));
        return;
    }

    // INV-BB-10 + origin allowlist check.
    QString targetOrigin;
    if (!urlMatchesAllowedBrowserOrigins(url, sit->origins, &targetOrigin)) {
        const auto cls = BrowserActionClassifier::classifyAction(url, QStringLiteral("navigate"), {});
        const QString code = (cls.decision == BrowserActionDecision::HardBlock) ? cls.category : QStringLiteral("origin_outside_scope");
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, code));
        return;
    }

    // INV-BB-06: After TaintLatch triggers, cross-origin navigation requires explicit ExceptionGate.
    if (lit->taintLatch.forcesExceptionGateForMutation() && targetOrigin != lit->initialOrigin) {
        responder.sendReply(Core::makeJsonRpcError(
            id,
            Core::kJsonRpcAccessDenied,
            QStringLiteral("taint_cross_origin_navigation_blocked")
        ));
        return;
    }

    if (!isBridgeConnected()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("bridge_disconnected")));
        return;
    }

    ++sit->usedOps;
    auto respHolder = std::make_shared<Core::RpcResponder>(std::move(responder));
    wsBridge_->sendBridgeCall(
        QStringLiteral("page.navigate"),
        QJsonObject{{QStringLiteral("lease_id"), leaseId}, {QStringLiteral("url"), url}},
        15000,
        [this, id, leaseId, targetOrigin, respHolder](const BridgeCallResult &br) {
            if (!br.ok) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, br.errorCode, QJsonObject{{QStringLiteral("message"), br.errorMessage}}));
                return;
            }
            auto it = leases_.find(leaseId);
            if (it == leases_.end() || !running_ || shieldFrozen_ || checkPrivacyShield() || it->state != QLatin1String("active")) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_invalidated_in_flight")));
                return;
            }
            auto sitNow = scopes_.find(it->grantId);
            if (sitNow == scopes_.end() || sitNow->status != QLatin1String("active")) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_inactive")));
                return;
            }
            const QString finalUrl = br.result.value(QStringLiteral("url")).toString().trimmed();
            QString actualOrigin = targetOrigin;
            if (!finalUrl.isEmpty()) {
                if (!urlMatchesAllowedBrowserOrigins(finalUrl, sitNow->origins, &actualOrigin)) {
                    const auto cls = BrowserActionClassifier::classifyAction(finalUrl, QStringLiteral("navigate"), {});
                    const QString code = (cls.decision == BrowserActionDecision::HardBlock)
                        ? cls.category
                        : QStringLiteral("redirect_origin_outside_scope");
                    it->snapshotRefs.clear();
                    respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, code));
                    return;
                }
                if (it->taintLatch.forcesExceptionGateForMutation() && actualOrigin != it->initialOrigin) {
                    it->snapshotRefs.clear();
                    respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("taint_cross_origin_redirect_blocked")));
                    return;
                }
            }
            it->currentOrigin = actualOrigin;
            it->snapshotRefs.clear();
            const auto pageSignals = BrowserPageSignals::fromJson(br.result.value(QStringLiteral("page_signals")).toObject());
            const auto handoff = BrowserActionClassifier::detectHandoffWall(finalUrl.isEmpty() ? actualOrigin : finalUrl, pageSignals);
            if (handoff.requiresHandoff) {
                it->state = QStringLiteral("awaiting_human_handoff");
                it->handoffId = QStringLiteral("ho_") + QString::fromLatin1(Crypto::randomBytes(8).toHex());
                it->handoffReason = handoff.reason;
                it->handoffReviewRef = QString::fromLatin1(Crypto::randomBytes(16).toHex());
                notifyDesktopHandoff(*it);
                respHolder->sendReply(Core::makeJsonRpcResult(id, QJsonObject{
                    {QStringLiteral("ok"), true},
                    {QStringLiteral("status"), QStringLiteral("awaiting_human_handoff")},
                    {QStringLiteral("lease_id"), leaseId},
                    {QStringLiteral("handoff_id"), it->handoffId},
                    {QStringLiteral("reason"), it->handoffReason},
                    {QStringLiteral("review_ref"), it->handoffReviewRef},
                }));
                return;
            }

            QJsonObject clean = sanitizeBridgePayload(br.result);
            clean.insert(QStringLiteral("ok"), true);
            clean.insert(QStringLiteral("lease_id"), leaseId);
            clean.insert(QStringLiteral("origin"), it->currentOrigin);
            respHolder->sendReply(Core::makeJsonRpcResult(id, clean));
        }
    );
}

void BrowserBrokerDaemon::handleSnapshot(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString leaseId = params.value(QStringLiteral("lease_id")).toString().trimmed();
    auto lit = leases_.find(leaseId);
    if (lit == leases_.end()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("lease_not_found")));
        return;
    }
    if (!isLeaseOwnerOrTrusted(*lit, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("cross_lease_denied")));
        return;
    }
    if (lit->state != QLatin1String("active")) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_not_active:") + lit->state));
        return;
    }

    auto sit = scopes_.find(lit->grantId);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (sit == scopes_.end() || sit->status != QLatin1String("active")
        || (sit->expiresAtMs > 0 && now >= sit->expiresAtMs)
        || sit->usedOps >= sit->maxOps) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_inactive_or_exhausted")));
        return;
    }
    if (!sit->allowedActions.contains(QStringLiteral("snapshot")) && !sit->allowedActions.contains(QStringLiteral("read"))) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("action_not_in_scope:snapshot")));
        return;
    }
    if (!isBridgeConnected()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("bridge_disconnected")));
        return;
    }

    ++sit->usedOps;
    auto respHolder = std::make_shared<Core::RpcResponder>(std::move(responder));
    wsBridge_->sendBridgeCall(
        QStringLiteral("page.snapshot"),
        QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("interactive_only"), params.value(QStringLiteral("interactive_only")).toBool(true)},
        },
        15000,
        [this, id, leaseId, respHolder](const BridgeCallResult &br) {
            if (!br.ok) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, br.errorCode, QJsonObject{{QStringLiteral("message"), br.errorMessage}}));
                return;
            }
            auto it = leases_.find(leaseId);
            if (it == leases_.end() || !running_ || shieldFrozen_ || checkPrivacyShield() || it->state != QLatin1String("active")) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_invalidated_in_flight")));
                return;
            }
            auto sitNow = scopes_.find(it->grantId);
            if (sitNow == scopes_.end() || sitNow->status != QLatin1String("active")) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_inactive")));
                return;
            }

            const QString pageUrl = br.result.value(QStringLiteral("url")).toString().trimmed();
            if (!pageUrl.isEmpty()) {
                QString liveOrigin;
                if (!urlMatchesAllowedBrowserOrigins(pageUrl, sitNow->origins, &liveOrigin)) {
                    const auto cls = BrowserActionClassifier::classifyAction(pageUrl, QStringLiteral("snapshot"), {});
                    const QString code = (cls.decision == BrowserActionDecision::HardBlock)
                        ? cls.category
                        : QStringLiteral("origin_outside_scope");
                    respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, code));
                    return;
                }
                it->currentOrigin = liveOrigin;
            }

            // Cache authoritative DOM ref metadata server-side (C1) and strip raw `refs` from returned payload (H2).
            it->snapshotRefs.clear();
            const QJsonObject rawRefs = br.result.value(QStringLiteral("refs")).toObject();
            int refCount = 0;
            for (auto rit = rawRefs.constBegin(); rit != rawRefs.constEnd(); ++rit) {
                if (refCount >= 512) break;
                if (rit.value().isObject()) {
                    it->snapshotRefs.insert(rit.key(), BrowserTargetMetadata::fromJson(rit.value().toObject()));
                    ++refCount;
                }
            }

            // INV-BB-06: Reading third-party web DOM permanently latches session taint upward.
            const QString snapReceipt = QStringLiteral("snap_") + QString::fromLatin1(Crypto::randomBytes(8).toHex());
            it->taintLatch.observe(ContextTaintLevel::UntrustedQuarantined, snapReceipt, it->currentOrigin);

            const auto pageSignals = BrowserPageSignals::fromJson(br.result.value(QStringLiteral("page_signals")).toObject());
            const auto handoff = BrowserActionClassifier::detectHandoffWall(pageUrl.isEmpty() ? it->currentOrigin : pageUrl, pageSignals);
            if (handoff.requiresHandoff) {
                it->state = QStringLiteral("awaiting_human_handoff");
                it->handoffId = QStringLiteral("ho_") + QString::fromLatin1(Crypto::randomBytes(8).toHex());
                it->handoffReason = handoff.reason;
                it->handoffReviewRef = QString::fromLatin1(Crypto::randomBytes(16).toHex());
                notifyDesktopHandoff(*it);
            }

            QJsonObject strippedBridge = br.result;
            strippedBridge.remove(QStringLiteral("refs"));
            QJsonObject wrapped = wrapUntrustedSnapshot(strippedBridge);
            wrapped.insert(QStringLiteral("ok"), true);
            wrapped.insert(QStringLiteral("lease_id"), leaseId);
            wrapped.insert(QStringLiteral("taint_level"), contextTaintLevelToString(it->taintLatch.level()));
            wrapped.insert(QStringLiteral("state"), it->state);
            if (handoff.requiresHandoff) {
                wrapped.insert(QStringLiteral("handoff_id"), it->handoffId);
                wrapped.insert(QStringLiteral("handoff_reason"), it->handoffReason);
            }
            respHolder->sendReply(Core::makeJsonRpcResult(id, wrapped));
        }
    );
}

void BrowserBrokerDaemon::handleAct(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString leaseId = params.value(QStringLiteral("lease_id")).toString().trimmed();
    const QString action = params.value(QStringLiteral("action")).toString().trimmed().toLower();
    const QString ref = params.value(QStringLiteral("ref")).toString().trimmed();
    BrowserTargetMetadata targetMeta = BrowserTargetMetadata::fromJson(params.value(QStringLiteral("target")).toObject());
    if (targetMeta.key.isEmpty() && params.contains(QStringLiteral("key"))) {
        targetMeta.key = params.value(QStringLiteral("key")).toString().trimmed().left(32);
    }

    auto lit = leases_.find(leaseId);
    if (lit == leases_.end()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("lease_not_found")));
        return;
    }
    if (!isLeaseOwnerOrTrusted(*lit, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("cross_lease_denied")));
        return;
    }
    if (lit->state != QLatin1String("active")) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_not_active:") + lit->state));
        return;
    }

    // C1: Resolve authoritative target metadata from server-cached snapshot refs whenever cached refs exist.
    if (!ref.isEmpty() && !lit->snapshotRefs.isEmpty()) {
        auto refIt = lit->snapshotRefs.constFind(ref);
        if (refIt == lit->snapshotRefs.constEnd()) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("unknown_snapshot_ref")));
            return;
        }
        const QString preservedKey = targetMeta.key;
        targetMeta = *refIt;
        if (action == QLatin1String("press")) {
            targetMeta.key = preservedKey;
        }
    }

    auto sit = scopes_.find(lit->grantId);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (sit == scopes_.end() || sit->status != QLatin1String("active")
        || (sit->expiresAtMs > 0 && now >= sit->expiresAtMs)
        || sit->usedOps >= sit->maxOps) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("scope_inactive_or_exhausted")));
        return;
    }

    // C2: Validate upload_media local file paths before classification/execution.
    QStringList validatedFiles;
    if (action == QLatin1String("upload") || action == QLatin1String("upload_media")) {
        QString fileErr;
        if (!validateUploadFilePaths(params.value(QStringLiteral("files")).toArray(), options_.allowedUploadDirs, &validatedFiles, &fileErr)) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, fileErr));
            return;
        }
    }

    const BrowserActionClassification cls = BrowserActionClassifier::classifyAction(lit->currentOrigin, action, targetMeta);
    if (cls.decision == BrowserActionDecision::HardBlock) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, cls.category, cls.toJson()));
        return;
    }

    // Check if action requires ExceptionGate:
    // 1. Classifier flagged RequireExceptionGate (Publish, Post, Reply, Delete, OAuth, Payment, Unclassified, Confirm press).
    // 2. Action category is not allowed by scope.
    // 3. Tainted session attempting upload_media or a cross-origin formAction.
    bool needsExceptionGate = (cls.decision == BrowserActionDecision::RequireExceptionGate);
    QString gateCategory = cls.category;
    QString gateReason = cls.reason;

    if (!needsExceptionGate) {
        const bool actionAllowed = sit->allowedActions.contains(action) || sit->allowedActions.contains(cls.category);
        if (!actionAllowed) {
            needsExceptionGate = true;
            gateReason = QStringLiteral("action_outside_granted_scope");
        }
    }
    if (!needsExceptionGate && (action == QLatin1String("upload") || action == QLatin1String("upload_media"))
        && lit->taintLatch.forcesExceptionGateForMutation()) {
        needsExceptionGate = true;
        gateCategory = QStringLiteral("upload_media");
        gateReason = QStringLiteral("taint_upload_media_requires_exception_gate");
    }
    if (!needsExceptionGate && lit->taintLatch.forcesExceptionGateForMutation() && !targetMeta.formAction.isEmpty()) {
        if (!urlMatchesAllowedBrowserOrigins(targetMeta.formAction, sit->origins)) {
            needsExceptionGate = true;
            gateCategory = QStringLiteral("publish");
            gateReason = QStringLiteral("taint_cross_origin_form_action");
        }
    }

    // Deterministic binding digest for this exact action target and payload (C1).
    const QString valueHash = params.contains(QStringLiteral("value"))
        ? Crypto::sha256Hex(params.value(QStringLiteral("value")).toString().toUtf8())
        : QString();
    const QJsonObject actionBindObj{
        {QStringLiteral("lease_id"), leaseId},
        {QStringLiteral("origin"), lit->currentOrigin},
        {QStringLiteral("action"), action},
        {QStringLiteral("ref"), ref},
        {QStringLiteral("category"), gateCategory},
        {QStringLiteral("target_role"), targetMeta.role},
        {QStringLiteral("target_name"), targetMeta.name},
        {QStringLiteral("target_aria_label"), targetMeta.ariaLabel},
        {QStringLiteral("target_test_id"), targetMeta.testId},
        {QStringLiteral("target_form_action"), targetMeta.formAction},
        {QStringLiteral("target_href"), targetMeta.href},
        {QStringLiteral("target_key"), targetMeta.key},
        {QStringLiteral("value_sha256"), valueHash},
        {QStringLiteral("files"), QJsonArray::fromStringList(validatedFiles)},
    };
    const auto actionBindJcsOpt = Crypto::JcsCanonicalizer::canonicalize(actionBindObj);
    const QString actionBindDigest = Crypto::sha256Hex(actionBindJcsOpt.value_or(QByteArray{}));

    if (needsExceptionGate) {
        const QString approvedExceptionId = params.value(QStringLiteral("approved_exception_id")).toString().trimmed();
        if (approvedExceptionId.isEmpty()) {
            // Raise Tier-2 ExceptionGate on omarchy-meshd -> Voyager Approvals (INV-BB-07).
            const bool isPublishClass = (gateCategory == QLatin1String("publish")
                                         || gateCategory == QLatin1String("post_all")
                                         || gateCategory == QLatin1String("reply_send")
                                         || gateCategory == QLatin1String("dm_send"));
            const QString riskClass = isPublishClass ? QStringLiteral("publish") : QStringLiteral("destructive");
            const QString targetLabel = sanitizeNoSecrets(
                !targetMeta.name.isEmpty() ? targetMeta.name
                : (!targetMeta.ariaLabel.isEmpty() ? targetMeta.ariaLabel : targetMeta.testId)
            ).left(128);
            const QString summary = QStringLiteral("Action: %1 (%2) | Origin: %3 | Target: %4 | Session: %5")
                .arg(action, gateCategory, lit->currentOrigin, targetLabel.isEmpty() ? QStringLiteral("<unclassified>") : targetLabel, lit->sessionId);

            const QJsonObject apprParams{
                {QStringLiteral("gate_tier"), QStringLiteral("exception_gate")},
                {QStringLiteral("origin_app"), QStringLiteral("omarchy-browserd")},
                {QStringLiteral("origin_agent"), lit->sessionId},
                {QStringLiteral("target_app"), QStringLiteral("omarchy-browserd")},
                {QStringLiteral("target_agent"), QStringLiteral("broker")},
                {QStringLiteral("audience"), QStringLiteral("omarchy-browserd:broker")},
                {QStringLiteral("action_kind"), QString::fromLatin1(kBrowserActionException)},
                {QStringLiteral("risk_class"), riskClass},
                {QStringLiteral("context_id"), options_.activeContextId},
                {QStringLiteral("workflow_id"), leaseId},
                {QStringLiteral("scopes"), QJsonArray{QString::fromLatin1(kBrowserActionException)}},
                {QStringLiteral("max_ops"), 1},
                {QStringLiteral("ttl_ms"), 300000},
                {QStringLiteral("txn_context_hash"), actionBindDigest},
                {QStringLiteral("summary"), summary},
            };

            QString meshErr;
            const QJsonObject meshResp = meshClient_->approvalCreate(apprParams, 2000, &meshErr);
            if (meshResp.isEmpty() || meshResp.contains(QStringLiteral("error"))) {
                const QString errMsg = meshResp.contains(QStringLiteral("error"))
                    ? meshResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString()
                    : meshErr;
                responder.sendReply(Core::makeJsonRpcError(
                    id,
                    Core::kJsonRpcAccessDenied,
                    QStringLiteral("exception_gate_submission_failed:") + errMsg,
                    cls.toJson()
                ));
                return;
            }
            const QJsonObject meshRes = meshResp.value(QStringLiteral("result")).toObject();
            const QString apprId = meshRes.value(QStringLiteral("approval_id")).toString().trimmed();
            const QString meshDigest = meshRes.value(QStringLiteral("proposal_digest")).toString().trimmed();

            PendingExceptionRecord rec;
            rec.approvalId = apprId;
            rec.leaseId = leaseId;
            rec.proposalDigest = meshDigest;
            rec.actionBindDigest = actionBindDigest;
            rec.category = gateCategory;
            rec.expiresAtMs = meshRes.value(QStringLiteral("expires_at_ms")).toInteger(now + 300000);
            pendingExceptions_.insert(apprId, rec);

            responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
                {QStringLiteral("ok"), false},
                {QStringLiteral("status"), QStringLiteral("exception_gate_required")},
                {QStringLiteral("approval_id"), apprId},
                {QStringLiteral("proposal_digest"), meshDigest},
                {QStringLiteral("action_digest"), actionBindDigest},
                {QStringLiteral("category"), gateCategory},
                {QStringLiteral("reason"), gateReason},
            }));
            return;
        }

        // Single-use redemption verification (INV-BB-07).
        if (consumedExceptionApprovals_.contains(approvedExceptionId)) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("exception_approval_already_consumed")));
            return;
        }
        auto pit = pendingExceptions_.find(approvedExceptionId);
        if (pit == pendingExceptions_.end() || pit->leaseId != leaseId || (pit->expiresAtMs > 0 && now >= pit->expiresAtMs)) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("exception_approval_invalid_or_expired")));
            return;
        }
        QString stErr;
        const QJsonObject stResp = meshClient_->approvalStatus(approvedExceptionId, 1500, &stErr);
        const QJsonObject stRes = stResp.value(QStringLiteral("result")).toObject();
        if (stResp.isEmpty() || stResp.contains(QStringLiteral("error"))
            || stRes.value(QStringLiteral("status")).toString() != QLatin1String("approved")
            || stRes.value(QStringLiteral("decision")).toString() != QLatin1String("approved")
            || stRes.value(QStringLiteral("proposal_digest")).toString() != pit->proposalDigest) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("exception_approval_not_approved")));
            return;
        }
        // Verify exact actionBindDigest and category match (defeats C1 target-swap attacks).
        if (pit->category != gateCategory
            || !constantTimeSecretMatch(pit->actionBindDigest.toLatin1(), actionBindDigest)) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("exception_target_mismatch")));
            return;
        }
        const QString approvedBinding = stRes.value(QStringLiteral("handback")).toObject().value(QStringLiteral("proposal_digest")).toString();
        if (!approvedBinding.isEmpty() && approvedBinding != pit->proposalDigest) {
            responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("exception_digest_mismatch")));
            return;
        }
        consumedExceptionApprovals_.insert(approvedExceptionId);
        pendingExceptions_.erase(pit);
    }

    if (!isBridgeConnected()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("bridge_disconnected")));
        return;
    }

    ++sit->usedOps;
    QJsonObject bridgeParams{
        {QStringLiteral("lease_id"), leaseId},
        {QStringLiteral("action"), action},
        {QStringLiteral("ref"), ref},
        {QStringLiteral("target"), targetMeta.toJson()},
        {QStringLiteral("exception_approved"), needsExceptionGate},
    };
    if (params.contains(QStringLiteral("value"))) {
        bridgeParams.insert(QStringLiteral("value"), params.value(QStringLiteral("value")).toString());
    }
    if (!validatedFiles.isEmpty()) {
        bridgeParams.insert(QStringLiteral("files"), QJsonArray::fromStringList(validatedFiles));
    }
    if (params.contains(QStringLiteral("delta_y"))) {
        bridgeParams.insert(QStringLiteral("delta_y"), params.value(QStringLiteral("delta_y")).toInt(0));
    }
    if (action == QLatin1String("press") && !targetMeta.key.isEmpty()) {
        bridgeParams.insert(QStringLiteral("key"), targetMeta.key);
    }

    auto respHolder = std::make_shared<Core::RpcResponder>(std::move(responder));
    wsBridge_->sendBridgeCall(
        QStringLiteral("page.act"),
        bridgeParams,
        15000,
        [this, id, leaseId, action, gateCategory, needsExceptionGate, respHolder](const BridgeCallResult &br) {
            if (!br.ok) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, br.errorCode, QJsonObject{{QStringLiteral("message"), br.errorMessage}}));
                return;
            }
            store_.appendOplog(
                options_.activeContextId,
                QStringLiteral("browser.act"),
                leaseId,
                QStringLiteral("executed"),
                {},
                QJsonObject{{QStringLiteral("action"), action}, {QStringLiteral("category"), gateCategory}, {QStringLiteral("exception_gated"), needsExceptionGate}},
                signer_.get()
            );
            QJsonObject clean = sanitizeBridgePayload(br.result);
            clean.insert(QStringLiteral("ok"), true);
            clean.insert(QStringLiteral("lease_id"), leaseId);
            respHolder->sendReply(Core::makeJsonRpcResult(id, clean));
        }
    );
}

void BrowserBrokerDaemon::handleHandoffWait(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    const QString leaseId = params.value(QStringLiteral("lease_id")).toString().trimmed();
    auto lit = leases_.find(leaseId);
    if (lit == leases_.end()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("lease_not_found")));
        return;
    }
    if (!isLeaseOwnerOrTrusted(*lit, peer, params)) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("cross_lease_denied")));
        return;
    }
    if (lit->state == QLatin1String("active")) {
        responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
            {QStringLiteral("ok"), true},
            {QStringLiteral("status"), QStringLiteral("resumed")},
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("origin"), lit->currentOrigin},
        }));
        return;
    }
    if (lit->state != QLatin1String("awaiting_human_handoff")) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("lease_not_awaiting_handoff:") + lit->state));
        return;
    }

    const int timeoutMs = std::clamp(params.value(QStringLiteral("timeout_ms")).toInt(120000), 250, 300000);
    auto waiter = std::make_shared<PendingHandoffWaiter>();
    waiter->leaseId = leaseId;
    waiter->requestId = id;
    waiter->responder = std::move(responder);
    waiter->deadlineTimer = new QTimer(this);
    waiter->deadlineTimer->setSingleShot(true);
    connect(waiter->deadlineTimer, &QTimer::timeout, this, [this, waiter, id]() {
        if (waiter->deadlineTimer) { waiter->deadlineTimer->deleteLater(); waiter->deadlineTimer = nullptr; }
        handoffWaiters_.erase(std::remove(handoffWaiters_.begin(), handoffWaiters_.end(), waiter), handoffWaiters_.end());
        if (waiter->responder.isValid()) {
            waiter->responder.sendReply(Core::makeJsonRpcResult(id, QJsonObject{
                {QStringLiteral("ok"), false},
                {QStringLiteral("status"), QStringLiteral("awaiting_human_handoff")},
                {QStringLiteral("timed_out"), true},
                {QStringLiteral("lease_id"), waiter->leaseId},
            }));
        }
    });
    handoffWaiters_.push_back(waiter);
    waiter->deadlineTimer->start(timeoutMs);
}

void BrowserBrokerDaemon::handleHandoffFocus(
    const QJsonValue &id,
    const QJsonObject &params,
    const Core::PeerProvenance &peer,
    Core::RpcResponder responder
) {
    if (!peer.verified || !peer.isTrustedUiScope) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcAccessDenied, QStringLiteral("trusted_ui_required")));
        return;
    }
    const QString leaseId = params.value(QStringLiteral("lease_id")).toString().trimmed();
    auto lit = leases_.find(leaseId);
    if (lit == leases_.end() || lit->state != QLatin1String("awaiting_human_handoff")) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInvalidParams, QStringLiteral("handoff_lease_not_found")));
        return;
    }
    if (!isBridgeConnected()) {
        responder.sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, QStringLiteral("bridge_disconnected")));
        return;
    }

    auto respHolder = std::make_shared<Core::RpcResponder>(std::move(responder));
    wsBridge_->sendBridgeCall(
        QStringLiteral("handoff.focus"),
        QJsonObject{{QStringLiteral("lease_id"), leaseId}, {QStringLiteral("tab_id"), lit->tabId}},
        5000,
        [id, leaseId, respHolder](const BridgeCallResult &br) {
            if (!br.ok) {
                respHolder->sendReply(Core::makeJsonRpcError(id, Core::kJsonRpcInternalError, br.errorCode));
                return;
            }
            respHolder->sendReply(Core::makeJsonRpcResult(id, QJsonObject{
                {QStringLiteral("ok"), true},
                {QStringLiteral("lease_id"), leaseId},
                {QStringLiteral("focused"), true},
            }));
        }
    );
}

} // namespace OmarchyKit::AgentMesh
