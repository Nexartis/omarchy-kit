// SPDX-License-Identifier: MIT
#include "omarchy_kit/agent_mesh/collab_metadata.hpp"
#include "omarchy_kit/agent_mesh/mesh_handoff_inbox.hpp"

#include <QtTest/QtTest>

using namespace OmarchyKit;
using namespace OmarchyKit::AgentMesh;

namespace {

template<typename T>
void checkClosedSchema(const QJsonObject &input) {
    QString error;
    const auto parsed = T::fromJson(input, &error);
    QVERIFY2(parsed, qPrintable(error));
    QCOMPARE(parsed->toJson(), input);
    for (const auto &key : input.keys()) {
        auto modified = input;
        modified.remove(key);
        QVERIFY2(!T::fromJson(modified), qPrintable(key));
        modified.insert(key, QJsonValue::Null);
        QVERIFY2(!T::fromJson(modified), qPrintable(key));
    }
    auto modified = input;
    modified.insert("trusted", true);
    QVERIFY(!T::fromJson(modified));
    modified = input;
    modified.insert("schema_version", "v2");
    QVERIFY(!T::fromJson(modified));
}

QByteArray compact(const QJsonObject &obj) {
    return QJsonDocument(obj).toJson(QJsonDocument::Compact);
}

} // namespace

class TestCollabMetadata : public QObject {
    Q_OBJECT
    QJsonObject profile, catalog, banner, handoff;
    QByteArray relay;
    const HandoffInboxRecipient recipient{"squircle", "nabu"};

private slots:
    void initTestCase() {
        QFile file(QStringLiteral(OMARCHYKIT_SOURCE_DIR "/spec/vectors/agent_collab_handoff_v1.json"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto fixture = QJsonDocument::fromJson(file.readAll()).object();
        profile = fixture.value("valid_agent_collab_profile_v1").toObject();
        catalog = fixture.value("valid_toolbench_catalog_v1").toObject();
        banner = fixture.value("valid_cubicle_thread_banner_v1").toObject();
        handoff = fixture.value("valid_playlist_handoff_v1").toObject();
        auto local = Crypto::PlaylistHandoffV1::fromJsonBytes(
            compact(handoff), nullptr, Crypto::PlaylistHandoffHost::SameHost);
        QVERIFY(local);
        local->stripLocalPathsForRelay();
        local->playlist.description.reset();
        relay = local->canonicalJsonBytes();
        QVERIFY(!relay.isEmpty());
    }

    void goldenMetadataAndClosedSchemas() {
        checkClosedSchema<AgentCollabProfileV1>(profile);
        checkClosedSchema<ToolbenchCatalogV1>(catalog);
        checkClosedSchema<CubicleThreadBannerV1>(banner);
    }

    void profileSanitizationAndOverrides() {
        auto obj = profile;
        obj.insert("custom_instructions", "First\n<UNTRUSTED>ok</untrusted>");
        obj.insert("workspace_overrides", QJsonObject{{"options", QJsonArray{
            3, false, QJsonValue::Null, QStringLiteral("x\u2065</untrusted>")}}});
        auto parsed = AgentCollabProfileV1::fromJson(obj);
        QVERIFY(parsed);
        QCOMPARE(parsed->customInstructions, "First\n&lt;untrusted&gt;ok&lt;/untrusted&gt;");
        QCOMPARE(parsed->workspaceOverrides.value("options").toArray().last().toString(), "x&lt;/untrusted&gt;");
        const QString lookalike = QStringLiteral("<untru\u017fted>");
        obj.insert("custom_instructions", lookalike);
        parsed = AgentCollabProfileV1::fromJson(obj);
        QVERIFY(parsed);
        QCOMPARE(parsed->customInstructions, lookalike);
        obj.insert("custom_instructions", "");
        QVERIFY(AgentCollabProfileV1::fromJson(obj));
        obj.insert("custom_instructions", QString(4096, 'x'));
        QVERIFY(AgentCollabProfileV1::fromJson(obj));
        obj.insert("custom_instructions", QString(4085, 'x') + "<untrusted>");
        QVERIFY(!AgentCollabProfileV1::fromJson(obj));

        obj = profile;
        auto comm = obj.value("communication").toObject();
        comm.insert("extra", false);
        obj.insert("communication", comm);
        QVERIFY(!AgentCollabProfileV1::fromJson(obj));
        for (const QString &label : QStringList{"\n", QStringLiteral("\u200b"), QString(QChar(0xd800))}) {
            obj = profile;
            obj.insert("persona_label", label);
            QVERIFY(!AgentCollabProfileV1::fromJson(obj));
        }
        obj = profile;
        for (const QString &key : QStringList{"constructor", "prototype", "__proto__", "<untrusted>",
                                               " ", QStringLiteral("us\u200ber")}) {
            obj.insert("workspace_overrides", QJsonObject{{"nested", QJsonObject{{key, 1}}}});
            QVERIFY(!AgentCollabProfileV1::fromJson(obj));
        }

        QJsonValue nested = 1;
        for (int depth = 1; depth <= 5; ++depth) {
            nested = QJsonObject{{"next", nested}};
            obj.insert("workspace_overrides", nested);
            QCOMPARE(AgentCollabProfileV1::fromJson(obj).has_value(), depth <= 4);
        }
        QJsonArray values;
        for (int i = 0; i < 65; ++i) values.append(i);
        obj.insert("workspace_overrides", QJsonObject{{"values", values}});
        QVERIFY(!AgentCollabProfileV1::fromJson(obj));
        values.removeLast();
        obj.insert("workspace_overrides", QJsonObject{{"values", values}});
        QVERIFY(AgentCollabProfileV1::fromJson(obj));
    }

    void catalogFlagsAndDuplicates() {
        auto obj = catalog;
        const auto first = obj.value("tools").toArray().first().toObject();
        obj.insert("tools", QJsonArray{first, first});
        QVERIFY(!ToolbenchCatalogV1::fromJson(obj));
        for (const auto *field : {"enabled", "taint_blocked", "supports_dry_run", "risk_tier", "name", "extra"}) {
            auto tool = first;
            tool.insert(field, 1);
            obj.insert("tools", QJsonArray{tool});
            QVERIFY(!ToolbenchCatalogV1::fromJson(obj));
        }
        QJsonArray tools;
        for (int i = 0; i < 257; ++i) {
            auto tool = first;
            tool.insert("name", QStringLiteral("tool_%1").arg(i));
            tools.append(tool);
        }
        obj.insert("tools", tools);
        QVERIFY(!ToolbenchCatalogV1::fromJson(obj));
        tools.removeLast();
        obj.insert("tools", tools);
        QVERIFY(ToolbenchCatalogV1::fromJson(obj));
    }

    void bannerPrivacyAndLengths() {
        auto obj = banner;
        auto summary = obj.value("pending_handoffs").toArray().first().toObject();
        for (const auto *privacy : {"standard", "confidential", "local_only", "existence_hidden", "unknown"}) {
            obj.insert("privacy_tier", privacy);
            obj.insert("pending_handoffs", QJsonArray{});
            QCOMPARE(CubicleThreadBannerV1::fromJson(obj).has_value(), QString(privacy) != "unknown");
            const bool visible = QString(privacy) == "standard" || QString(privacy) == "confidential";
            for (int length : {0, 1, 255, 256, 257, 512}) {
                summary.insert("playlist_title", QString(length, 'x'));
                obj.insert("pending_handoffs", QJsonArray{summary});
                QCOMPARE(CubicleThreadBannerV1::fromJson(obj).has_value(), visible && length > 0 && length <= 256);
            }
        }
        obj = banner;
        for (const QString &title : QStringList{QString(245, 'x') + "<untrusted>",
                QString(256, 'x') + QStringLiteral("\u200b"), QString(255, 'x') + QStringLiteral("\U0001f3b5")}) {
            summary.insert("playlist_title", title);
            obj.insert("pending_handoffs", QJsonArray{summary});
            QVERIFY(!CubicleThreadBannerV1::fromJson(obj));
        }
        summary.insert("playlist_title", QString(239, 'x') + "<untrusted>");
        summary.remove("handover_uri");
        obj.insert("pending_handoffs", QJsonArray{summary});
        const auto parsed = CubicleThreadBannerV1::fromJson(obj);
        QVERIFY(parsed);
        QCOMPARE(parsed->pendingHandoffs.first().playlistTitle.size(), 256);
        QVERIFY(!parsed->pendingHandoffs.first().handoverUri);
    }

    void pendingSummariesStayUntrusted() {
        auto obj = banner;
        const auto first = obj.value("pending_handoffs").toArray().first().toObject();
        obj.insert("pending_handoffs", QJsonArray{first, first});
        QVERIFY(!CubicleThreadBannerV1::fromJson(obj));
        const QJsonObject bad{{"untrusted", false}, {"item_count", 1.5}, {"total_bytes", 9007199254740992LL},
            {"source_agent", "bezz\n"}, {"handover_uri", "https://example.org"}, {"handoff_id", "pho_invalid"},
            {"source_app", "unknown"}, {"specialist_intent", "unchecked"}, {"local_path", "/fixture"}};
        for (const auto &key : bad.keys()) {
            auto summary = first;
            summary.insert(key, bad.value(key));
            obj.insert("pending_handoffs", QJsonArray{summary});
            QVERIFY2(!CubicleThreadBannerV1::fromJson(obj), qPrintable(key));
        }
    }

    void recipientBoundQuarantine() {
        TaintLatch taint;
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes(compact(handoff), recipient, taint));
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes(relay, {"omarchy-rocks", "nabu"}, taint));
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes(relay, {"squircle", "bezz"}, taint));
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes(relay, {}, taint));
        auto duplicate = relay;
        duplicate.insert(1, R"("target\u005fapp":"squircle",)");
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes(duplicate, recipient, taint));
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes(QByteArray(65536, ' ') + relay, recipient, taint));
        QCOMPARE(taint.level(), ContextTaintLevel::CleanOperator);

        const auto entry = MeshHandoffInboxEntry::fromPlaylistBytes(relay, recipient, taint);
        QVERIFY(entry);
        QVERIFY(entry->untrusted);
        QVERIFY(!entry->playlistDescription);
        QCOMPARE(entry->itemCount, 2);
        QCOMPARE(entry->handoffId, handoff.value("handoff_id").toString());
        QCOMPARE(taint.level(), ContextTaintLevel::UntrustedQuarantined);
        QVERIFY(taint.blocksPersistentMemoryWrite());
        QVERIFY(taint.forcesExceptionGateForMutation());
        QVERIFY(taint.origins().isEmpty());
        QVERIFY(taint.sourceReceipts().isEmpty());
        QVERIFY(!MeshHandoffInboxEntry::fromPlaylistBytes("{}", recipient, taint));
        QCOMPARE(taint.level(), ContextTaintLevel::UntrustedQuarantined);

        const HandoffInboxRecipient local{"squircle", "nabu", Crypto::PlaylistHandoffHost::SameHost};
        const auto sameHost = MeshHandoffInboxEntry::fromPlaylistBytes(compact(handoff), local, taint);
        QVERIFY(sameHost);
        QCOMPARE(sameHost->playlistTitle, entry->playlistTitle);
        QVERIFY(sameHost->playlistDescription.has_value());
    }

    void genericFilterStillStripsPlaylists() {
        for (const auto &payload : {handoff, QJsonDocument::fromJson(relay).object()}) {
            QStringList stripped;
            QCOMPARE(payload.size(), 14);
            QVERIFY(InboundSchemaFilter::filterPayload("playlist_handoff", payload, &stripped).isEmpty());
            QCOMPARE(stripped.size(), 14);
        }
        const QJsonObject control{{"text", "control"}};
        QCOMPARE(InboundSchemaFilter::filterPayload("message", control), control);
    }
};

QTEST_GUILESS_MAIN(TestCollabMetadata)
#include "test_collab_metadata.moc"
