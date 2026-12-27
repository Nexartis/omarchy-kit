// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/acp_client.hpp"
#include "omarchy_kit/agent_mesh/acp_server.hpp"

#include <QtTest/QtTest>

using namespace OmarchyKit::AgentMesh;

namespace {
QJsonObject request(QJsonValue id, const QString &method, const QJsonObject &params) {
    return {{"jsonrpc", "2.0"}, {"id", id}, {"method", method}, {"params", params}};
}

QJsonObject selected(const QJsonValue &id, const QString &optionId) {
    const QJsonObject outcome{{"outcome", "selected"}, {"optionId", optionId}};
    return {{"jsonrpc", "2.0"}, {"id", id}, {"result", QJsonObject{{"outcome", outcome}}}};
}

const QJsonObject init = request(1, "initialize", {{"protocolVersion", 1}, {"clientCapabilities", QJsonObject{}}});
const QJsonObject create = request(2, "session/new", {{"cwd", "/synthetic"}, {"mcpServers", QJsonArray{}}});
const QJsonObject once{{"kind", "allow_once"}, {"optionId", "B-47"}, {"name", "Preview once"}};
const QJsonObject remembered{{"kind", "allow_always"}, {"optionId", "Q-19"}, {"name", "Remember"}};
const QJsonObject reject{{"kind", "reject_once"}, {"optionId", "Z-08"}, {"name", "Decline"}};
const QJsonObject tool{{"name", "bezz_get_state"}, {"kind", "read"}, {"toolCallId", "read-P"}};

struct Peer {
    QVector<QJsonObject> out;
    AcpServer server;

    explicit Peer(const AcpServerInfo &info = {}) : server(info) {
        server.setOutboundSender([this](const QJsonObject &message) { out.append(message); });
    }

    QString startSession() {
        server.handleMessage(init);
        server.handleMessage(create);
        const auto sid = out.last().value("result").toObject().value("sessionId").toString();
        out.clear();
        return sid;
    }
};
} // namespace

class TestAcp : public QObject {
    Q_OBJECT
private slots:
    void initializationOrder() {
        Peer peer;
        QSignalSpy created(&peer.server, &AcpServer::sessionCreated);
        auto notification = init;
        notification.remove("id");
        peer.server.handleMessage(notification);
        QVERIFY(peer.out.isEmpty());
        for (const QJsonValue &version : QJsonArray{2, "1", 1.5, QJsonValue::Null}) {
            peer.server.handleMessage(request(1, "initialize", {{"protocolVersion", version}}));
            QVERIFY(peer.out.last().contains("error"));
            peer.server.handleMessage(create);
            QVERIFY(peer.out.last().contains("error"));
            QCOMPARE(peer.out.last().value("id").toInt(), 2);
            QCOMPARE(peer.server.negotiatedProtocolVersion(), 0);
            QCOMPARE(created.count(), 0);
        }
        peer.server.handleMessage(init);
        QCOMPARE(peer.server.negotiatedProtocolVersion(), 1);
        const auto caps = peer.out.last().value("result").toObject().value("agentCapabilities").toObject();
        QCOMPARE(caps.value("loadSession"), QJsonValue(false));
        peer.server.handleMessage(init);
        QVERIFY(peer.out.last().contains("error"));
        peer.server.handleMessage(create);
        QCOMPARE(created.count(), 1);
        peer.server.handleMessage(request("load", "session/load", {}));
        QCOMPARE(peer.out.last().value("error").toObject().value("code").toInt(), -32601);
    }

    void clientRequiresStablePeer() {
        for (const QJsonValue &version : QJsonArray{2, "1", 1.5, QJsonValue::Null}) {
            QVector<QJsonObject> out;
            AcpClient client;
            QSignalSpy failures(&client, &AcpClient::promptFailed);
            client.connectTransport([&](const auto &message) { out.append(message); }, "/synthetic");
            QCOMPARE(out, QVector<QJsonObject>{init});
            client.feedMessage({{"jsonrpc", "2.0"}, {"id", 1}, {"result", QJsonObject{{"protocolVersion", version}}}});
            QCOMPARE(failures.count(), 1);
            QVERIFY(!client.isConnected());
            QCOMPARE(out.size(), 1);
        }
    }

    void clientSelectsOnlyUnambiguousOneTimeChoices() {
        OmarchyKit::Core::AppIdentity app;
        app.appId = "bezz";
        QVector<QJsonObject> out;
        AcpClient client(app, "bezz_");
        client.connectTransport([&](const auto &message) { out.append(message); }, "/synthetic");
        QCOMPARE(out, QVector<QJsonObject>{init});
        client.feedMessage({{"jsonrpc", "2.0"}, {"id", 1}, {"result", QJsonObject{{"protocolVersion", 1}}}});
        QCOMPARE(out.last(), create);
        client.feedMessage({{"jsonrpc", "2.0"}, {"id", 2}, {"result", QJsonObject{{"sessionId", "session-K"}}}});
        QVERIFY(client.isConnected());
        const auto choose = [&](QJsonArray options, const QString &sid = "session-K") {
            out.clear();
            client.feedMessage(request("ask-A", "session/request_permission",
                                       {{"sessionId", sid}, {"toolCall", tool}, {"options", options}}));
            if (out.size() != 1 || out.first().value("id") != "ask-A") return QJsonObject{};
            return out.first().value("result").toObject().value("outcome").toObject();
        };
        const QJsonObject cancelled{{"outcome", "cancelled"}};
        const QJsonObject granted{{"outcome", "selected"}, {"optionId", "B-47"}};
        QCOMPARE(choose({once}), cancelled);
        client.sendPrompt({}, "Preview the draft");
        QCOMPARE(choose({remembered, reject, once}), granted);
        QCOMPARE(choose({once, remembered, reject}), granted);
        QCOMPARE(choose({remembered}), cancelled);
        QCOMPARE(choose({}), cancelled);
        QCOMPARE(choose({once, once}), cancelled);
        QCOMPARE(choose({once, QJsonObject{{"kind", "allow_once"}, {"optionId", "B-48"}}}), cancelled);
        QCOMPARE(choose({once, QJsonObject{{"kind", "reject_once"}, {"optionId", "B-47"}}}), cancelled);
        QCOMPARE(choose({once}, "foreign"), cancelled);
        QCOMPARE(choose({once}, " session-K"), cancelled);
    }

    void clientClosesPermissionWindowBeforeCancelAndAtDeadline() {
        OmarchyKit::Core::AppIdentity app;
        app.appId = "bezz";
        const auto ask = request("ask", "session/request_permission", {
            {"sessionId", "session-K"}, {"toolCall", tool}, {"options", QJsonArray{once}}
        });
        QVector<QJsonObject> out;
        AcpClient client(app, "bezz_");
        QSignalSpy failures(&client, &AcpClient::promptFailed);
        QSignalSpy completed(&client, &AcpClient::promptCompleted);
        QSignalSpy interrupted(&client, &AcpClient::promptInterrupted);
        client.connectTransport([&](const QJsonObject &message) {
            out.append(message);
            if (message.value("method") == "session/cancel") {
                client.feedMessage(ask); // synchronous transport re-entry
            }
        });
        client.feedMessage({{"jsonrpc", "2.0"}, {"id", 1}, {"result", QJsonObject{{"protocolVersion", 1}}}});
        client.feedMessage({{"jsonrpc", "2.0"}, {"id", 2}, {"result", QJsonObject{{"sessionId", "session-K"}}}});
        QVERIFY(client.isConnected());
        const auto outcome = [&] {
            return out.last().value("result").toObject().value("outcome").toObject();
        };
        const QJsonObject cancelled{{"outcome", "cancelled"}};
        client.sendPrompt({}, "First");
        const auto first = out.last().value("id");
        const auto beforeOverlap = out.size();
        client.sendPrompt({}, "Overlap");
        QCOMPARE(out.size(), beforeOverlap);
        client.cancel();
        QCOMPARE(outcome(), cancelled);
        const auto beforeRetry = out.size();
        client.sendPrompt({}, "Still cancelling");
        QCOMPARE(out.size(), beforeRetry);
        client.feedMessage(ask);
        QCOMPARE(outcome(), cancelled);
        client.feedMessage({{"jsonrpc", "2.0"}, {"id", first}, {"result", QJsonObject{{"stopReason", "cancelled"}}}});
        QCOMPARE(interrupted.count(), 1);
        QCOMPARE(interrupted.first().first().toString(), "cancelled");
        client.feedMessage(ask);
        QCOMPARE(outcome(), cancelled);
        client.sendPrompt({}, "Next");
        const auto second = out.last().value("id");
        client.feedMessage(ask);
        QCOMPARE(outcome().value("optionId"), QJsonValue("B-47"));
        client.feedMessage({{"jsonrpc", "2.0"}, {"id", second}, {"result", QJsonObject{{"stopReason", "end_turn"}}}});
        QCOMPARE(completed.count(), 1);
        client.feedMessage(ask);
        QCOMPARE(outcome(), cancelled);
        client.setPromptTimeoutMs(20);
        client.sendPrompt({}, "Expire");
        QTest::qSleep(40); // the RPC timeout has not yet run on the event loop
        QCOMPARE(interrupted.count(), 1);
        client.feedMessage(ask);
        QCOMPARE(outcome(), cancelled);
        QTRY_COMPARE_WITH_TIMEOUT(interrupted.count(), 2, 1000);
        QCOMPARE(interrupted.last().first().toString(), "interrupted");
        QVERIFY(!client.isConnected());
        QVERIFY(client.sessionId().isEmpty());
        const auto afterTimeout = out.size();
        client.feedMessage(ask);
        QCOMPARE(out.size(), afterTimeout);
        QCOMPARE(completed.count(), 1);
        QCOMPARE(failures.count(), 0);
        client.disconnectClient();
    }

    void missingTerminalInterruptsWithoutRetrying() {
        AcpClient client;
        QSignalSpy failures(&client, &AcpClient::promptFailed);
        QSignalSpy completed(&client, &AcpClient::promptCompleted);
        QSignalSpy interrupted(&client, &AcpClient::promptInterrupted);
        client.connectTransport([&](const QJsonObject &message) {
            const auto method = message.value("method").toString();
            if (method == "session/cancel") return;
            QJsonObject reply;
            if (method == "initialize") reply.insert("protocolVersion", 1);
            if (method == "session/new") reply.insert("sessionId", "session-K");
            client.feedMessage({{"jsonrpc", "2.0"}, {"id", message.value("id")}, {"result", reply}});
        });
        QVERIFY(client.isConnected());
        client.sendPrompt({}, "Interrupted");
        QVERIFY(!client.isConnected());
        QCOMPARE(failures.count(), 0);
        QCOMPARE(completed.count(), 0);
        QCOMPARE(interrupted.count(), 1);
        QCOMPARE(interrupted.first().first().toString(), "interrupted");
    }

    void serverExpiresUnansweredAndDelayedPermissionOnce() {
        AcpServerInfo info;
        info.permissionTimeoutMs = 20;
        Peer peer(info);
        const auto sid = peer.startSession();
        QVERIFY(!sid.isEmpty());
        QList<bool> grants;
        const auto decision = [&](bool ok, const QString &) { grants.append(ok); };
        peer.server.requestPermission(sid, tool, {once}, decision);
        const auto delayed = selected(peer.out.last().value("id"), "B-47");
        QTest::qSleep(40);
        QVERIFY(grants.isEmpty());
        peer.server.handleMessage(delayed);
        QCOMPARE(grants, QList<bool>{false});
        peer.server.requestPermission(sid, tool, {once}, decision);
        const auto late = selected(peer.out.last().value("id"), "B-47");
        QTRY_COMPARE_WITH_TIMEOUT(grants.size(), 2, 1000);
        peer.server.handleMessage(delayed);
        peer.server.handleMessage(late);
        QCOMPARE(grants, (QList<bool>{false, false}));
    }

    void serverValidatesExactReplyOnce() {
        Peer peer;
        const auto sid = peer.startSession();
        QVERIFY(!sid.isEmpty());
        for (const QString &choice : QStringList{"Q-19", "Z-08", "B-47 ", "unknown", "B-47"}) {
            int replies = 0;
            bool granted = false;
            peer.server.requestPermission(sid, tool, {remembered, reject, once}, [&](bool ok, const QString &) {
                ++replies;
                granted = ok;
            });
            const auto id = peer.out.last().value("id");
            peer.server.handleMessage(selected(id, choice));
            peer.server.handleMessage(selected(id, "B-47"));
            QCOMPARE(replies, 1);
            QCOMPARE(granted, choice == "B-47");
        }
    }

    void cancellationWinsReentrantCompletion() {
        Peer peer;
        const auto sid = peer.startSession();
        QVERIFY(!sid.isEmpty());
        int decisions = 0;
        int effects = 0;
        std::stop_token stop;
        std::function<void(bool, const QString &)> lateFinish;
        peer.server.setCancellablePromptHandler(
            [&](const auto &, const auto &, std::stop_token token, const auto &chunk, const auto &ask, auto finish) {
                stop = token;
                lateFinish = finish;
                ask(tool, {once}, [&, chunk, finish](bool granted, const QString &) {
                    ++decisions;
                    if (granted) ++effects;
                    chunk("late text");
                    finish(true, "end_turn");
                });
            });
        peer.server.handleMessage(request("turn", "session/prompt", {{"sessionId", sid}, {"prompt", QJsonArray{}}}));
        QCOMPARE(peer.out.size(), 1);
        const auto late = selected(peer.out.first().value("id"), "B-47");
        std::stop_callback onStop(stop, [&] {
            lateFinish(false, "stopped");
            peer.server.handleMessage(late);
        });
        const auto cancel = request(QJsonValue::Undefined, "session/cancel", {{"sessionId", sid}});
        peer.server.handleMessage(cancel);
        peer.server.handleMessage(cancel);
        peer.server.handleMessage(late);
        lateFinish(true, "end_turn");
        QVERIFY(stop.stop_requested());
        QCOMPARE(decisions, 1);
        QCOMPARE(effects, 0);
        QCOMPARE(peer.server.cancellationRegistry().activeCount(), 0);
        QCOMPARE(peer.out.size(), 2);
        QCOMPARE(peer.out.last().value("id"), QJsonValue("turn"));
        QCOMPARE(peer.out.last().value("result").toObject().value("stopReason"), QJsonValue("cancelled"));
    }

    void cancelOnlyTheTargetedRequest() {
        Peer peer;
        const auto sid = peer.startSession();
        QVERIFY(!sid.isEmpty());
        QList<bool> replies;
        peer.server.setPromptHandler([&](const auto &, const auto &, const auto &, const auto &ask, auto finish) {
            ask(tool, {once}, [&, finish](bool granted, const QString &) {
                replies.append(granted);
                finish(true, "end_turn");
            });
        });
        for (const auto &id : QJsonArray{7, "7"}) {
            peer.server.handleMessage(request(id, "session/prompt", {{"sessionId", sid}, {"prompt", QJsonArray{}}}));
        }
        QCOMPARE(peer.out.size(), 2);
        const auto second = selected(peer.out.last().value("id"), "B-47");
        peer.server.handleMessage(request(QJsonValue::Undefined, "$/cancel_request", {{"id", 7}}));
        QCOMPARE(replies, QList<bool>{false});
        QCOMPARE(peer.server.cancellationRegistry().activeCount(), 1);
        QCOMPARE(peer.out.last().value("id"), QJsonValue(7));
        peer.server.handleMessage(second);
        QCOMPARE(replies, (QList<bool>{false, true}));
        QCOMPARE(peer.server.cancellationRegistry().activeCount(), 0);
        QCOMPARE(peer.out.last().value("id"), QJsonValue("7"));
        QCOMPARE(peer.out.last().value("result").toObject().value("stopReason"), QJsonValue("end_turn"));
    }
};
QTEST_GUILESS_MAIN(TestAcp)
#include "test_acp.moc"
