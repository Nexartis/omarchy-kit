// SPDX-License-Identifier: MIT
#include <QtTest>

#include "omarchy_kit/agent_mesh/browser_broker.hpp"
#include "omarchy_kit/agent_mesh/browser_scope.hpp"
#include "omarchy_kit/agent_mesh/loopback_ws_bridge.hpp"
#include "omarchy_kit/agent_mesh/mesh_daemon.hpp"
#include "omarchy_kit/agent_mesh/privacy_shield_lock.hpp"
#include "omarchy_kit/core/peer_provenance.hpp"
#include "omarchy_kit/core/unix_json_rpc_transport.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QThread>

#include <functional>
#include <unistd.h>

using namespace OmarchyKit;
using namespace OmarchyKit::AgentMesh;

namespace {

// Minimal masked RFC 6455 test client for exercising LoopbackWsBridge & BrowserBrokerDaemon.
class TestWsClient : public QObject {
    Q_OBJECT

public:
    explicit TestWsClient(QObject *parent = nullptr) : QObject(parent) {}

    bool connectAndUpgrade(quint16 port, const QString &originHeader, const QString &path = QStringLiteral("/bridge")) {
        sock_ = new QTcpSocket(this);
        sock_->connectToHost(QHostAddress::LocalHost, port);
        if (!sock_->waitForConnected(2000)) return false;

        QByteArray req;
        req.append("GET " + path.toUtf8() + " HTTP/1.1\r\n");
        req.append("Host: 127.0.0.1:" + QByteArray::number(port) + "\r\n");
        req.append("Upgrade: websocket\r\n");
        req.append("Connection: Upgrade\r\n");
        req.append("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n");
        req.append("Sec-WebSocket-Version: 13\r\n");
        if (!originHeader.isEmpty()) {
            req.append("Origin: " + originHeader.toUtf8() + "\r\n");
        }
        req.append("\r\n");
        sock_->write(req);
        sock_->flush();

        QElapsedTimer t;
        t.start();
        while (!buf_.contains("\r\n\r\n") && t.elapsed() < 2000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            if (sock_->bytesAvailable() > 0) {
                buf_.append(sock_->readAll());
            } else if (sock_->state() != QAbstractSocket::ConnectedState) {
                break;
            }
        }
        const qsizetype end = buf_.indexOf("\r\n\r\n");
        if (end < 0) return false;
        const QByteArray hdr = buf_.left(end);
        buf_.remove(0, end + 4);
        lastHttpStatus_ = hdr.split('\n').first().trimmed();
        if (!lastHttpStatus_.contains("101")) return false;

        connect(sock_, &QTcpSocket::readyRead, this, &TestWsClient::onReadyRead);
        if (!buf_.isEmpty()) drainFrames();
        return true;
    }

    void sendJson(const QJsonObject &obj, bool masked = true) {
        const QByteArray payload = QJsonDocument(obj).toJson(QJsonDocument::Compact);
        QByteArray frame;
        frame.append(static_cast<char>(0x81));
        const quint64 len = static_cast<quint64>(payload.size());
        const quint8 maskBit = masked ? 0x80u : 0x00u;
        if (len <= 125) {
            frame.append(static_cast<char>(maskBit | len));
        } else {
            frame.append(static_cast<char>(maskBit | 126u));
            frame.append(static_cast<char>((len >> 8) & 0xFFu));
            frame.append(static_cast<char>(len & 0xFFu));
        }
        if (masked) {
            const unsigned char mk[4] = {0x12, 0x34, 0x56, 0x78};
            frame.append(reinterpret_cast<const char *>(mk), 4);
            for (qsizetype i = 0; i < payload.size(); ++i) {
                frame.append(static_cast<char>(static_cast<unsigned char>(payload[i]) ^ mk[i & 3]));
            }
        } else {
            frame.append(payload);
        }
        sock_->write(frame);
        sock_->flush();
    }

    bool waitForDisconnect(int timeoutMs = 1500) {
        QElapsedTimer t;
        t.start();
        while (sock_ && sock_->state() == QAbstractSocket::ConnectedState && t.elapsed() < timeoutMs) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        }
        return !sock_ || sock_->state() != QAbstractSocket::ConnectedState;
    }

    bool waitForMessage(int timeoutMs = 2000) {
        QElapsedTimer t;
        t.start();
        while (received_.isEmpty() && t.elapsed() < timeoutMs) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        }
        return !received_.isEmpty();
    }

    QJsonObject takeMessage() {
        if (received_.isEmpty()) return {};
        return received_.takeFirst();
    }

    QByteArray lastHttpStatus() const { return lastHttpStatus_; }
    std::function<void(const QJsonObject &)> onMessage;

private:
    void onReadyRead() {
        buf_.append(sock_->readAll());
        drainFrames();
    }

    void drainFrames() {
        while (buf_.size() >= 2) {
            const auto *b = reinterpret_cast<const unsigned char *>(buf_.constData());
            const quint8 opcode = static_cast<quint8>(b[0] & 0x0Fu);
            quint64 len = static_cast<quint64>(b[1] & 0x7Fu);
            qsizetype hdr = 2;
            if (len == 126) {
                if (buf_.size() < 4) return;
                len = (static_cast<quint64>(b[2]) << 8) | static_cast<quint64>(b[3]);
                hdr = 4;
            } else if (len == 127) {
                if (buf_.size() < 10) return;
                len = 0;
                for (int i = 0; i < 8; ++i) len = (len << 8) | static_cast<quint64>(b[2 + i]);
                hdr = 10;
            }
            if (buf_.size() < hdr + static_cast<qsizetype>(len)) return;
            const QByteArray payload = buf_.mid(hdr, static_cast<qsizetype>(len));
            buf_.remove(0, hdr + static_cast<qsizetype>(len));
            if (opcode == 0x1) {
                const QJsonObject obj = QJsonDocument::fromJson(payload).object();
                if (onMessage) {
                    onMessage(obj);
                } else {
                    received_.append(obj);
                }
            }
        }
    }

    QTcpSocket *sock_ = nullptr;
    QByteArray buf_;
    QByteArray lastHttpStatus_;
    QList<QJsonObject> received_;
};

Core::PeerProvenance makeVoyagerApprovalsPeer() {
    Core::PeerProvenance p;
    p.verified = true;
    p.uid = ::geteuid();
    p.gid = ::getegid();
    p.pid = ::getpid();
    p.startTimeTicks = Core::PeerProvenance::readProcStartTimeTicks(p.pid).value_or(1);
    p.exePath = QStringLiteral("/usr/bin/voyager-approvals");
    p.inInitUserNs = true;
    p.isTrustedUiScope = true;
    p.callerLabel = QStringLiteral("voyager-approvals");
    p.authChannel = Core::PeerAuthChannel::KernelUnixPeer;
    return p;
}

QJsonObject callUnixAsyncEventPump(const QString &sockPath, const QString &method, const QJsonObject &params = {}, int timeoutMs = 4000) {
    QLocalSocket sock;
    sock.connectToServer(sockPath);
    QElapsedTimer t;
    t.start();
    while (sock.state() != QLocalSocket::ConnectedState && t.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    }
    if (sock.state() != QLocalSocket::ConnectedState) return {};

    const QJsonObject req{
        {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
        {QStringLiteral("id"), 1},
        {QStringLiteral("method"), method},
        {QStringLiteral("params"), params},
    };
    sock.write(QJsonDocument(req).toJson(QJsonDocument::Compact) + '\n');
    sock.flush();

    QByteArray buf;
    while (!buf.contains('\n') && t.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        if (sock.bytesAvailable() > 0) buf.append(sock.readAll());
        if (sock.state() == QLocalSocket::UnconnectedState && sock.bytesAvailable() == 0) break;
    }
    const qsizetype nl = buf.indexOf('\n');
    if (nl < 0) return {};
    return QJsonDocument::fromJson(buf.left(nl)).object();
}

} // namespace

class BrowserBrokerTest : public QObject {
    Q_OBJECT

private slots:
    void testSharedVectorsAndClassifier() {
        const QString vecPath = QStringLiteral(OMARCHYKIT_SOURCE_DIR) + QStringLiteral("/spec/vectors/browser_scope_v1.json");
        QFile f(vecPath);
        QVERIFY2(f.open(QIODevice::ReadOnly), qPrintable(vecPath));
        const QJsonObject doc = QJsonDocument::fromJson(f.readAll()).object();
        QCOMPARE(doc.value(QStringLiteral("pinned_extension_id")).toString(), QString::fromLatin1(kDefaultPinnedExtensionId));

        for (const QJsonValue &v : doc.value(QStringLiteral("valid_scopes")).toArray()) {
            const QJsonObject item = v.toObject();
            QString err;
            const auto sc = BrowserScopeV1::fromJson(item.value(QStringLiteral("scope")).toObject(), &err);
            QVERIFY2(sc.has_value(), qPrintable(item.value(QStringLiteral("name")).toString() + ": " + err));
            QVERIFY(!sc->computeProposalDigestHex().isEmpty());
        }

        for (const QJsonValue &v : doc.value(QStringLiteral("invalid_scopes")).toArray()) {
            const QJsonObject item = v.toObject();
            QString err;
            const auto sc = BrowserScopeV1::fromJson(item.value(QStringLiteral("scope")).toObject(), &err);
            QVERIFY2(!sc.has_value(), qPrintable(item.value(QStringLiteral("name")).toString()));
            QCOMPARE(err, item.value(QStringLiteral("expected_error")).toString());
        }

        for (const QJsonValue &v : doc.value(QStringLiteral("classifier_cases")).toArray()) {
            const QJsonObject c = v.toObject();
            const auto cls = BrowserActionClassifier::classifyAction(
                c.value(QStringLiteral("origin")).toString(),
                c.value(QStringLiteral("action")).toString(),
                BrowserTargetMetadata::fromJson(c.value(QStringLiteral("target")).toObject())
            );
            QCOMPARE(browserActionDecisionToString(cls.decision), c.value(QStringLiteral("expected_decision")).toString());
            QCOMPARE(cls.category, c.value(QStringLiteral("expected_category")).toString());
        }

        for (const QJsonValue &v : doc.value(QStringLiteral("handoff_cases")).toArray()) {
            const QJsonObject c = v.toObject();
            const auto ho = BrowserActionClassifier::detectHandoffWall(
                c.value(QStringLiteral("url")).toString(),
                BrowserPageSignals::fromJson(c.value(QStringLiteral("signals")).toObject())
            );
            QCOMPARE(ho.requiresHandoff, c.value(QStringLiteral("expected_handoff")).toBool());
        }

        // INV-BB-01: Default Chrome profile path refusal
        QVERIFY(isForbiddenChromeProfilePath(QDir::homePath() + QStringLiteral("/.config/google-chrome")));
        QVERIFY(isForbiddenChromeProfilePath(QDir::homePath() + QStringLiteral("/.config/google-chrome/Default")));
        QVERIFY(isForbiddenChromeProfilePath(QDir::homePath() + QStringLiteral("/.config/chromium")));
        QVERIFY(!isForbiddenChromeProfilePath(QDir::homePath() + QStringLiteral("/.local/share/nexartis-agent-chrome")));
    }

    void testLoopbackWsBridgeHardening() {
        QTemporaryDir td;
        QVERIFY(td.isValid());
        LoopbackWsBridge bridge;
        LoopbackWsBridgeOptions opts;
        opts.pinnedExtensionId = QString::fromLatin1(kDefaultPinnedExtensionId);
        opts.bridgeStatePath = td.path() + QStringLiteral("/bridge.json");
        opts.port = 0;

        QString err;
        QVERIFY2(bridge.start(opts, &err), qPrintable(err));
        QVERIFY(bridge.isListening());
        QVERIFY(bridge.port() > 0);
        QVERIFY(QFileInfo::exists(opts.bridgeStatePath));

        // 1. Wrong Origin rejected with 403
        {
            TestWsClient badOrigin;
            QVERIFY(!badOrigin.connectAndUpgrade(bridge.port(), QStringLiteral("https://evil.example")));
            QVERIFY(badOrigin.lastHttpStatus().contains("403"));
        }

        // 2. Unmasked client frame rejected (RFC 6455 §5.1)
        {
            TestWsClient unmasked;
            QVERIFY(unmasked.connectAndUpgrade(bridge.port(), QStringLiteral("chrome-extension://") + opts.pinnedExtensionId));
            unmasked.sendJson(QJsonObject{{QStringLiteral("type"), QStringLiteral("bridge.hello")}}, /*masked=*/false);
            QVERIFY(unmasked.waitForDisconnect());
            QVERIFY(!bridge.isBridgeConnected());
        }

        // 3. Wrong bearer token rejected
        {
            TestWsClient badTok;
            QVERIFY(badTok.connectAndUpgrade(bridge.port(), QStringLiteral("chrome-extension://") + opts.pinnedExtensionId));
            badTok.sendJson(QJsonObject{
                {QStringLiteral("type"), QStringLiteral("bridge.hello")},
                {QStringLiteral("token"), QString(64, QLatin1Char('0'))},
                {QStringLiteral("extension_id"), opts.pinnedExtensionId},
                {QStringLiteral("profile_is_default"), false},
                {QStringLiteral("wallet_extensions"), QJsonArray{}},
            });
            QVERIFY(badTok.waitForDisconnect());
            QVERIFY(!bridge.isBridgeConnected());
        }

        // 4. INV-BB-01: Wallet extension detected -> immediate disconnect
        {
            TestWsClient walletExt;
            QVERIFY(walletExt.connectAndUpgrade(bridge.port(), QStringLiteral("chrome-extension://") + opts.pinnedExtensionId));
            walletExt.sendJson(QJsonObject{
                {QStringLiteral("type"), QStringLiteral("bridge.hello")},
                {QStringLiteral("token"), bridge.bearerTokenHex()},
                {QStringLiteral("extension_id"), opts.pinnedExtensionId},
                {QStringLiteral("profile_is_default"), false},
                {QStringLiteral("wallet_extensions"), QJsonArray{}},
                {QStringLiteral("installed_extension_ids"), QJsonArray{QStringLiteral("hnfanknocfeofbddgcijnmhnfnkdnaad")}},
            });
            QVERIFY(walletExt.waitForDisconnect());
            QVERIFY(!bridge.isBridgeConnected());
        }

        // 5. Valid hello succeeds & receives bridge.hello_ack
        {
            TestWsClient good;
            QVERIFY(good.connectAndUpgrade(bridge.port(), QStringLiteral("chrome-extension://") + opts.pinnedExtensionId));
            good.sendJson(QJsonObject{
                {QStringLiteral("type"), QStringLiteral("bridge.hello")},
                {QStringLiteral("token"), bridge.bearerTokenHex()},
                {QStringLiteral("extension_id"), opts.pinnedExtensionId},
                {QStringLiteral("profile_is_default"), false},
                {QStringLiteral("wallet_extensions"), QJsonArray{}},
                {QStringLiteral("installed_extension_ids"), QJsonArray{opts.pinnedExtensionId}},
            });
            QVERIFY(good.waitForMessage());
            const QJsonObject ack = good.takeMessage();
            QCOMPARE(ack.value(QStringLiteral("type")).toString(), QStringLiteral("bridge.hello_ack"));
            QVERIFY(ack.value(QStringLiteral("ok")).toBool());
            QVERIFY(bridge.isBridgeConnected());
        }
    }

    void testEndToEndBrokerWithMeshdAndAllInvariants() {
        QTemporaryDir td;
        QVERIFY(td.isValid());
        const QString lockDir = td.path() + QStringLiteral("/shield.d");
        QDir().mkpath(lockDir);
        QFile::setPermissions(lockDir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);

        // Start real MeshDaemon on its own QThread so synchronous MeshClient RPCs
        // from BrowserBrokerDaemon never block MeshDaemon's own Qt event loop.
        QThread meshThread;
        MeshDaemon *meshd = new MeshDaemon();
        meshd->moveToThread(&meshThread);
        meshThread.start();
        auto cleanupMesh = qScopeGuard([&]() {
            QMetaObject::invokeMethod(meshd, [&]() {
                meshd->stop();
                delete meshd;
            }, Qt::BlockingQueuedConnection);
            meshThread.quit();
            meshThread.wait();
        });

        MeshDaemonOptions mOpts;
        mOpts.socketPath = td.path() + QStringLiteral("/mesh.sock");
        mOpts.dbPath = td.path() + QStringLiteral("/mesh.db");
        mOpts.lockDir = lockDir;
        mOpts.identityDir = td.path() + QStringLiteral("/mesh-id");
        mOpts.activeContextId = QStringLiteral("personal");
        const QString selfBinName = QFileInfo(QCoreApplication::applicationFilePath()).fileName();
        mOpts.extraBrowserRequesterBinaries = {selfBinName};
        bool meshStarted = false;
        QString mErr;
        QMetaObject::invokeMethod(meshd, [&]() {
            meshStarted = meshd->start(mOpts, &mErr);
        }, Qt::BlockingQueuedConnection);
        QVERIFY2(meshStarted, qPrintable(mErr));

        auto meshRpc = [&](const QString &method, const QJsonObject &params, int id, const Core::PeerProvenance &peer) {
            QJsonObject out;
            QMetaObject::invokeMethod(meshd, [&]() {
                out = meshd->dispatchRpc(method, params, id, peer);
            }, Qt::BlockingQueuedConnection);
            return out;
        };

        // Register Voyager Approvals ("auris") door supporting both Tier 1 browser:scope:grant & Tier 2 browser:action:exception.
        const Core::PeerProvenance voyagerPeer = makeVoyagerApprovalsPeer();
        const QJsonObject doorReg = meshRpc(
            QStringLiteral("door.register"),
            QJsonObject{
                {QStringLiteral("door_id"), QStringLiteral("door_voyager_test")},
                {QStringLiteral("app_id"), QStringLiteral("auris")},
                {QStringLiteral("surface_kind"), QStringLiteral("overlay")},
                {QStringLiteral("supports_tier1"), true},
                {QStringLiteral("supports_tier2"), true},
                {QStringLiteral("supported_actions"), QJsonArray{
                    QStringLiteral("playlist:review:stage"),
                    QStringLiteral("browser:scope:grant"),
                    QStringLiteral("browser:action:exception"),
                }},
            },
            1,
            voyagerPeer
        );
        QVERIFY2(doorReg.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(),
                 qPrintable(QJsonDocument(doorReg).toJson(QJsonDocument::Compact)));

        // Start real BrowserBrokerDaemon.
        BrowserBrokerDaemon broker;
        BrowserBrokerOptions bOpts;
        bOpts.socketPath = td.path() + QStringLiteral("/browser.sock");
        bOpts.meshSocketPath = mOpts.socketPath;
        bOpts.dbPath = td.path() + QStringLiteral("/browser.db");
        bOpts.lockDir = lockDir;
        bOpts.identityDir = td.path() + QStringLiteral("/browser-id");
        bOpts.bridgeStatePath = td.path() + QStringLiteral("/bridge.json");
        bOpts.profileDir = td.path() + QStringLiteral("/agent-chrome");
        bOpts.activeContextId = QStringLiteral("personal");
        bOpts.extraTrustedUiBinaries = {selfBinName};
        QString bErr;
        QVERIFY2(broker.start(bOpts, &bErr), qPrintable(bErr));

        // Connect mock MV3 bridge client.
        TestWsClient ext;
        QStringList bridgeMethodsSeen;
        ext.onMessage = [&](const QJsonObject &msg) {
            const QString type = msg.value(QStringLiteral("type")).toString();
            if (type == QLatin1String("bridge.notify")) {
                bridgeMethodsSeen.append(msg.value(QStringLiteral("method")).toString());
                return;
            }
            if (type != QLatin1String("bridge.request")) return;
            const QString reqId = msg.value(QStringLiteral("id")).toString();
            const QString method = msg.value(QStringLiteral("method")).toString();
            const QJsonObject p = msg.value(QStringLiteral("params")).toObject();
            bridgeMethodsSeen.append(method);

            QJsonObject result;
            if (method == QLatin1String("lease.acquire")) {
                result = QJsonObject{{QStringLiteral("tab_id"), 101}, {QStringLiteral("group_id"), 7}};
            } else if (method == QLatin1String("page.navigate")) {
                const QString navUrl = p.value(QStringLiteral("url")).toString();
                result = QJsonObject{{QStringLiteral("url"), navUrl}};
                if (navUrl.contains(QStringLiteral("/i/flow/login"))) {
                    result.insert(QStringLiteral("page_signals"), QJsonObject{{QStringLiteral("title"), QStringLiteral("Log in to X")}});
                }
            } else if (method == QLatin1String("page.snapshot")) {
                // Intentionally include a rogue cookie field & secret to verify INV-BB-02 redaction.
                result = QJsonObject{
                    {QStringLiteral("url"), QStringLiteral("https://x.com/compose/post")},
                    {QStringLiteral("cookies"), QStringLiteral("auth_token=SUPERSECRET")},
                    {QStringLiteral("snapshot_text"), QStringLiteral("@e1 textbox \"What's happening?\"\n@e2 button \"Post\"")},
                };
            } else if (method == QLatin1String("page.act")) {
                result = QJsonObject{{QStringLiteral("performed"), true}};
            } else if (method == QLatin1String("lease.release")) {
                result = QJsonObject{{QStringLiteral("released"), true}};
            }
            ext.sendJson(QJsonObject{
                {QStringLiteral("type"), QStringLiteral("bridge.response")},
                {QStringLiteral("id"), reqId},
                {QStringLiteral("ok"), true},
                {QStringLiteral("result"), result},
            });
        };
        QVERIFY(ext.connectAndUpgrade(broker.bridgePort(), QStringLiteral("chrome-extension://") + bOpts.pinnedExtensionId));
        ext.sendJson(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("bridge.hello")},
            {QStringLiteral("token"), broker.bridgeBearerTokenHex()},
            {QStringLiteral("extension_id"), bOpts.pinnedExtensionId},
            {QStringLiteral("profile_is_default"), false},
            {QStringLiteral("wallet_extensions"), QJsonArray{}},
        });
        QElapsedTimer wt;
        wt.start();
        while (!broker.isBridgeConnected() && wt.elapsed() < 2000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        }
        QVERIFY(broker.isBridgeConnected());

        // 1. INV-BB-10: Requesting mail.google.com scope is rejected fail-closed.
        const QJsonObject gmailResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.scope.request"), QJsonObject{
            {QStringLiteral("session_id"), QStringLiteral("wt_bad_gmail")},
            {QStringLiteral("origins"), QJsonArray{QStringLiteral("https://mail.google.com")}},
            {QStringLiteral("allowed_actions"), QJsonArray{QStringLiteral("read")}},
        });
        QVERIFY(gmailResp.contains(QStringLiteral("error")));
        QCOMPARE(gmailResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("gmail_protocol_boundary"));

        // 2. Request valid X staging scope -> routed to Voyager Approvals ("auris").
        const QJsonObject scopeReq = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.scope.request"), QJsonObject{
            {QStringLiteral("session_id"), QStringLiteral("wt_x_launch_01")},
            {QStringLiteral("harness"), QStringLiteral("agy")},
            {QStringLiteral("origins"), QJsonArray{QStringLiteral("https://x.com"), QStringLiteral("https://pbs.twimg.com")}},
            {QStringLiteral("allowed_actions"), QJsonArray{QStringLiteral("navigate"), QStringLiteral("snapshot"), QStringLiteral("fill"), QStringLiteral("stage_draft")}},
            {QStringLiteral("max_ops"), 20},
            {QStringLiteral("ttl_ms"), 300000},
        });
        QVERIFY2(scopeReq.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(),
                 qPrintable(QJsonDocument(scopeReq).toJson(QJsonDocument::Compact)));
        const QString grantId = scopeReq.value(QStringLiteral("result")).toObject().value(QStringLiteral("grant_id")).toString();
        const QString grantSecret = scopeReq.value(QStringLiteral("result")).toObject().value(QStringLiteral("grant_secret")).toString();
        QCOMPARE(grantSecret.size(), 64);
        QVERIFY(!scopeReq.value(QStringLiteral("result")).toObject().value(QStringLiteral("scope")).toObject().contains(QStringLiteral("grant_secret")));
        const QString apprId = scopeReq.value(QStringLiteral("result")).toObject().value(QStringLiteral("approval_id")).toString();
        QCOMPARE(scopeReq.value(QStringLiteral("result")).toObject().value(QStringLiteral("routed_door_app")).toString(),
                 QStringLiteral("auris"));

        // Approve once via Voyager Approvals (after >=400ms arming delay).
        const QJsonObject poll1 = meshRpc(
            QStringLiteral("approval.poll"),
            QJsonObject{{QStringLiteral("door_id"), QStringLiteral("door_voyager_test")}, {QStringLiteral("context_id"), QStringLiteral("personal")}},
            2,
            voyagerPeer
        );
        const QJsonArray pending1 = poll1.value(QStringLiteral("result")).toObject().value(QStringLiteral("approvals")).toArray();
        QCOMPARE(pending1.size(), 1);
        const QJsonObject apprItem = pending1.first().toObject();
        QCOMPARE(apprItem.value(QStringLiteral("approval_id")).toString(), apprId);
        QTest::qWait(430);
        const QJsonObject res1 = meshRpc(
            QStringLiteral("approval.resolve"),
            QJsonObject{
                {QStringLiteral("approval_id"), apprId},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("door_id"), QStringLiteral("door_voyager_test")},
                {QStringLiteral("generation"), apprItem.value(QStringLiteral("generation")).toInteger()},
                {QStringLiteral("nonce"), apprItem.value(QStringLiteral("nonce")).toString()},
                {QStringLiteral("proposal_digest"), apprItem.value(QStringLiteral("proposal_digest")).toString()},
                {QStringLiteral("decision"), QStringLiteral("approve")},
            },
            3,
            voyagerPeer
        );
        QVERIFY2(res1.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(),
                 qPrintable(QJsonDocument(res1).toJson(QJsonDocument::Compact)));

        // 3. Acquire lease & verify snapshot latches TaintLatch + strips cookies + wraps in nonce boundary (INV-BB-02, INV-BB-06).
        const QJsonObject leaseResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.lease.acquire"), QJsonObject{
            {QStringLiteral("grant_id"), grantId},
            {QStringLiteral("origin"), QStringLiteral("https://x.com")},
        });
        QVERIFY(leaseResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());
        const QString leaseId = leaseResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("lease")).toObject().value(QStringLiteral("lease_id")).toString();
        const QString leaseSecret = leaseResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("lease_secret")).toString();
        QCOMPARE(leaseSecret.size(), 64);
        QVERIFY(!leaseResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("lease")).toObject().contains(QStringLiteral("lease_secret")));

        // Verify browser.scope.list NEVER leaks grant_secret or lease_secret.
        const QJsonObject listResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.scope.list"), QJsonObject{});
        const QByteArray listRaw = QJsonDocument(listResp).toJson(QJsonDocument::Compact);
        QVERIFY(!listRaw.contains(grantSecret.toLatin1()));
        QVERIFY(!listRaw.contains(leaseSecret.toLatin1()));

        // INV-BB-05 cross-PID capability verification using a distinct child process (different PID):
        auto callFromChildPid = [&](const QString &method, const QJsonObject &params) -> QJsonObject {
            const QByteArray payload = QJsonDocument(QJsonObject{
                {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                {QStringLiteral("id"), 1},
                {QStringLiteral("method"), method},
                {QStringLiteral("params"), params},
            }).toJson(QJsonDocument::Compact) + "\n";
            QProcess proc;
            proc.start(QStringLiteral("python3"), {
                QStringLiteral("-I"),
                QStringLiteral("-c"),
                QStringLiteral("import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); data=b''; \nwhile b'\\n' not in data:\n c=s.recv(65536)\n if not c: break\n data+=c\nsys.stdout.buffer.write(data)"),
                bOpts.socketPath,
            });
            if (!proc.waitForStarted(3000)) return {};
            proc.write(payload);
            proc.closeWriteChannel();
            QElapsedTimer t;
            t.start();
            while (proc.state() != QProcess::NotRunning && t.elapsed() < 5000) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            }
            return QJsonDocument::fromJson(proc.readAllStandardOutput()).object();
        };

        // Different PID WITHOUT lease_secret -> cross_lease_denied!
        const QJsonObject crossNoSec = callFromChildPid(QStringLiteral("browser.snapshot"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
        });
        QCOMPARE(crossNoSec.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("cross_lease_denied"));

        // Different PID WITH wrong lease_secret -> cross_lease_denied!
        const QJsonObject crossBadSec = callFromChildPid(QStringLiteral("browser.snapshot"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("lease_secret"), QString(64, QLatin1Char('0'))},
        });
        QCOMPARE(crossBadSec.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("cross_lease_denied"));

        // Different PID WITH valid lease_secret -> succeeds!
        const QJsonObject crossGoodSec = callFromChildPid(QStringLiteral("browser.snapshot"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("lease_secret"), leaseSecret},
        });
        QVERIFY2(crossGoodSec.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool(),
                 qPrintable(QJsonDocument(crossGoodSec).toJson(QJsonDocument::Compact)));

        const QJsonObject snapResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.snapshot"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
        });
        const QJsonObject snapRes = snapResp.value(QStringLiteral("result")).toObject();
        QVERIFY(snapRes.value(QStringLiteral("ok")).toBool());
        QCOMPARE(snapRes.value(QStringLiteral("taint_level")).toString(), QStringLiteral("untrusted_quarantined"));
        QVERIFY(!snapRes.contains(QStringLiteral("cookies")));
        QVERIFY(!snapRes.contains(QStringLiteral("refs"))); // H2: raw untrusted refs never escape nonce boundary
        QVERIFY(snapRes.value(QStringLiteral("snapshot_text")).toString().startsWith(QStringLiteral("<untrusted-web nonce=\"")));

        // C2: Attempting upload_media with sensitive/non-staging local path MUST fail closed!
        const QJsonObject badUpload = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("action"), QStringLiteral("upload_media")},
            {QStringLiteral("ref"), QStringLiteral("@e1")},
            {QStringLiteral("files"), QJsonArray{QStringLiteral("/etc/passwd")}},
        });
        QVERIFY(badUpload.contains(QStringLiteral("error")));

        // H3: Confirm key (NumpadEnter) press on benign textbox target MUST still require ExceptionGate!
        const QJsonObject confirmPress = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("action"), QStringLiteral("press")},
            {QStringLiteral("ref"), QStringLiteral("@e1")},
            {QStringLiteral("key"), QStringLiteral("NumpadEnter")},
            {QStringLiteral("target"), QJsonObject{{QStringLiteral("role"), QStringLiteral("textbox")}, {QStringLiteral("name"), QStringLiteral("What's happening?")}}},
        });
        QCOMPARE(confirmPress.value(QStringLiteral("result")).toObject().value(QStringLiteral("status")).toString(),
                 QStringLiteral("exception_gate_required"));

        // 4. INV-BB-06: Tainted session cross-origin navigation to pbs.twimg.com is blocked!
        const QJsonObject crossOrigNav = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.navigate"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("url"), QStringLiteral("https://pbs.twimg.com/media/test.jpg")},
        });
        QVERIFY(crossOrigNav.contains(QStringLiteral("error")));
        QCOMPARE(crossOrigNav.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("taint_cross_origin_navigation_blocked"));

        // 5. Benign draft fill within scope succeeds silently with zero extra clicks.
        const QJsonObject fillResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("action"), QStringLiteral("fill")},
            {QStringLiteral("ref"), QStringLiteral("@e1")},
            {QStringLiteral("value"), QStringLiteral("Draft announcement")},
            {QStringLiteral("target"), QJsonObject{{QStringLiteral("role"), QStringLiteral("textbox")}, {QStringLiteral("name"), QStringLiteral("What's happening?")}}},
        });
        QVERIFY(fillResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        // 6. INV-BB-07: Clicking Post ("tweetButton") is blocked into ExceptionGate, requires 400ms trusted UI approval, and replay is denied!
        const QJsonObject postParams{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("action"), QStringLiteral("click")},
            {QStringLiteral("ref"), QStringLiteral("@e2")},
            {QStringLiteral("target"), QJsonObject{
                {QStringLiteral("role"), QStringLiteral("button")},
                {QStringLiteral("name"), QStringLiteral("Post")},
                {QStringLiteral("test_id"), QStringLiteral("tweetButton")},
                {QStringLiteral("tag_name"), QStringLiteral("button")},
            }},
        };
        const QJsonObject postBlocked = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), postParams);
        const QJsonObject postBlockedRes = postBlocked.value(QStringLiteral("result")).toObject();
        QVERIFY(!postBlockedRes.value(QStringLiteral("ok")).toBool());
        QCOMPARE(postBlockedRes.value(QStringLiteral("status")).toString(), QStringLiteral("exception_gate_required"));
        const QString exApprId = postBlockedRes.value(QStringLiteral("approval_id")).toString();
        QVERIFY(!exApprId.isEmpty());

        // Approve ExceptionGate via Voyager Approvals after 400ms arming delay.
        const QJsonObject poll2 = meshRpc(
            QStringLiteral("approval.poll"),
            QJsonObject{{QStringLiteral("door_id"), QStringLiteral("door_voyager_test")}, {QStringLiteral("context_id"), QStringLiteral("personal")}},
            4,
            voyagerPeer
        );
        const QJsonArray pending2 = poll2.value(QStringLiteral("result")).toObject().value(QStringLiteral("approvals")).toArray();
        QCOMPARE(pending2.size(), 2); // confirmPress (H3) + postBlocked (tweetButton)
        QJsonObject exItem;
        for (const QJsonValue &pv : pending2) {
            if (pv.toObject().value(QStringLiteral("approval_id")).toString() == exApprId) {
                exItem = pv.toObject();
                break;
            }
        }
        QCOMPARE(exItem.value(QStringLiteral("approval_id")).toString(), exApprId);
        QTest::qWait(430);
        const QJsonObject res2 = meshRpc(
            QStringLiteral("approval.resolve"),
            QJsonObject{
                {QStringLiteral("approval_id"), exApprId},
                {QStringLiteral("context_id"), QStringLiteral("personal")},
                {QStringLiteral("door_id"), QStringLiteral("door_voyager_test")},
                {QStringLiteral("generation"), exItem.value(QStringLiteral("generation")).toInteger()},
                {QStringLiteral("nonce"), exItem.value(QStringLiteral("nonce")).toString()},
                {QStringLiteral("proposal_digest"), exItem.value(QStringLiteral("proposal_digest")).toString()},
                {QStringLiteral("decision"), QStringLiteral("approve")},
            },
            5,
            voyagerPeer
        );
        QVERIFY(res2.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        // C1: Target-swap redemption with a DIFFERENT action/target using the approved exception MUST fail closed!
        const QJsonObject swappedParams{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("action"), QStringLiteral("click")},
            {QStringLiteral("ref"), QStringLiteral("@e9")},
            {QStringLiteral("approved_exception_id"), exApprId},
            {QStringLiteral("target"), QJsonObject{
                {QStringLiteral("role"), QStringLiteral("button")},
                {QStringLiteral("name"), QStringLiteral("Delete account")},
                {QStringLiteral("tag_name"), QStringLiteral("button")},
            }},
        };
        const QJsonObject swappedResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), swappedParams);
        QVERIFY(swappedResp.contains(QStringLiteral("error")));
        QCOMPARE(swappedResp.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("exception_target_mismatch"));

        // Redeem approved ExceptionGate once -> succeeds!
        QJsonObject redeemParams = postParams;
        redeemParams.insert(QStringLiteral("approved_exception_id"), exApprId);
        const QJsonObject postAllowed = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), redeemParams);
        QVERIFY(postAllowed.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());

        // Replay of the exact same approved_exception_id MUST fail closed!
        const QJsonObject postReplay = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.act"), redeemParams);
        QVERIFY(postReplay.contains(QStringLiteral("error")));
        QCOMPARE(postReplay.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("exception_approval_already_consumed"));

        // 7. INV-BB-09: Login wall triggers awaiting_human_handoff and resumes on bridge.handoff_completed.
        const QJsonObject loginNav = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.navigate"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
            {QStringLiteral("url"), QStringLiteral("https://x.com/i/flow/login")},
        });
        QCOMPARE(loginNav.value(QStringLiteral("result")).toObject().value(QStringLiteral("status")).toString(),
                 QStringLiteral("awaiting_human_handoff"));

        ext.sendJson(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("bridge.event")},
            {QStringLiteral("event"), QStringLiteral("bridge.handoff_completed")},
            {QStringLiteral("payload"), QJsonObject{{QStringLiteral("lease_id"), leaseId}, {QStringLiteral("origin"), QStringLiteral("https://x.com")}}},
        });
        QTest::qWait(80);
        const QJsonObject afterHandoff = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.handoff.wait"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
        });
        QCOMPARE(afterHandoff.value(QStringLiteral("result")).toObject().value(QStringLiteral("status")).toString(),
                 QStringLiteral("resumed"));

        // 8. INV-BB-08: PrivacyShieldLock immediately blocks RPCs and triggers lease.release_all!
        PrivacyShieldLock shieldLock(lockDir);
        QVERIFY(shieldLock.acquire(QStringLiteral("test-shield"), QStringLiteral("personal"), Core::PrivacyTier::LocalOnly));
        const QJsonObject shieldBlocked = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.snapshot"), QJsonObject{
            {QStringLiteral("lease_id"), leaseId},
        });
        QVERIFY(shieldBlocked.contains(QStringLiteral("error")));
        QCOMPARE(shieldBlocked.value(QStringLiteral("error")).toObject().value(QStringLiteral("message")).toString(),
                 QStringLiteral("privacy_shield_active"));
        QTest::qWait(80);
        QVERIFY(bridgeMethodsSeen.contains(QStringLiteral("lease.release_all")));
        shieldLock.release();

        // 9. Scope revoke works cleanly even after shield release and purges secrets.
        const QJsonObject revResp = callUnixAsyncEventPump(bOpts.socketPath, QStringLiteral("browser.scope.revoke"), QJsonObject{
            {QStringLiteral("grant_id"), grantId},
        });
        QVERIFY(revResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("ok")).toBool());
        QCOMPARE(revResp.value(QStringLiteral("result")).toObject().value(QStringLiteral("status")).toString(),
                 QStringLiteral("revoked"));
        const QJsonObject afterRevoke = callFromChildPid(QStringLiteral("browser.lease.acquire"), QJsonObject{
            {QStringLiteral("grant_id"), grantId},
            {QStringLiteral("grant_secret"), grantSecret},
            {QStringLiteral("origin"), QStringLiteral("https://x.com")},
        });
        QVERIFY(afterRevoke.contains(QStringLiteral("error")));
    }
};

QTEST_MAIN(BrowserBrokerTest)
#include "test_browser_broker.moc"
