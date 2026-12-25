// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/platform_gui.hpp"

#ifdef OMARCHYKIT_HAS_UI
#include "omarchy_kit/ui.hpp"
#include <QKeyEvent>
#include <QQmlComponent>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickWindow>
#endif

#include <QDir>
#include <QFile>
#include <QImage>
#include <QSignalSpy>
#include <QTemporaryDir>

#include <unistd.h>

using namespace OmarchyKit::PlatformGui;
using namespace OmarchyKit::Core;

class TestPlatformGui : public QObject {
    Q_OBJECT

private slots:
    void testThemeFstatOwnershipCapAndTonalLadder() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString themeDir = tmp.path() + QStringLiteral("/theme");
        QVERIFY(QDir().mkpath(themeDir));

        const QString colorsPath = themeDir + QStringLiteral("/colors.toml");
        QVERIFY(FsUtil::writeAtomicFile(
            colorsPath,
            QByteArrayLiteral("accent = \"#38bdf8\"\nbackground = \"#09090b\"\nforeground = \"#f8fafc\"\nmode = \"dark\"\n"),
            false
        ));

        const Theme::Palette pal = Theme::readThemeColors(colorsPath);
        QCOMPARE(pal.colors.value(QStringLiteral("accent")), QColor(QStringLiteral("#38bdf8")));
        QVERIFY(!pal.light);

        Theme t(tmp.path());
        QCOMPARE(t.accent(), QColor(QStringLiteral("#38bdf8")));
        QVERIFY(!t.light());
        QVERIFY(t.glassFill().alpha() > 0);
        QVERIFY(t.surface1().isValid());

        // Symlink colors.toml MUST be refused (O_NOFOLLOW)!
        const QString symPath = tmp.path() + QStringLiteral("/sym-colors.toml");
        QCOMPARE(::symlink(QFile::encodeName(colorsPath).constData(), QFile::encodeName(symPath).constData()), 0);
        QVERIFY(Theme::readThemeColors(symPath).colors.isEmpty());

        // Oversized (> 256 KiB) colors.toml MUST be refused!
        const QString bigPath = tmp.path() + QStringLiteral("/big-colors.toml");
        QByteArray bigData(Theme::kMaxColorsTomlBytes + 1024, ' ');
        QVERIFY(FsUtil::writeAtomicFile(bigPath, bigData, false));
        QVERIFY(Theme::readThemeColors(bigPath).colors.isEmpty());
    }

    void testTranslatorPluralRulesAndLookup() {
        QCOMPARE(Translator::pluralCategory(QStringLiteral("en"), 1), QStringLiteral("one"));
        QCOMPARE(Translator::pluralCategory(QStringLiteral("en"), 2), QStringLiteral("other"));
        QCOMPARE(Translator::pluralCategory(QStringLiteral("pl"), 3), QStringLiteral("few"));
        QCOMPARE(Translator::pluralCategory(QStringLiteral("ja"), 1), QStringLiteral("other"));
        QCOMPARE(Translator::pluralCategory(QStringLiteral("ar"), 0), QStringLiteral("zero"));

        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString langFile = tmp.path() + QStringLiteral("/language");
        const QString catDir = tmp.path() + QStringLiteral("/i18n");
        QVERIFY(QDir().mkpath(catDir));
        QVERIFY(FsUtil::writeAtomicFile(langFile, QByteArrayLiteral("da\n"), false));
        QVERIFY(FsUtil::writeAtomicFile(
            catDir + QStringLiteral("/da.json"),
            QByteArrayLiteral("{\"Save\":\"Gem\"}"),
            false
        ));

        Translator tr(langFile, catDir);
        QCOMPARE(tr.language(), QStringLiteral("da"));
        QCOMPARE(tr.translate(nullptr, "Save"), QStringLiteral("Gem"));
    }

    void testMprisIdleInhibitorAndDesktopWindowController() {
        AppIdentity id;
        id.appId = QStringLiteral("omarchy-test");
        id.displayName = QStringLiteral("Omarchy Test");

        MprisService mpris(id);
        mpris.setPlaybackState(QStringLiteral("Playing"), QStringLiteral("tr1"), QStringLiteral("Jazz"), QStringLiteral("Radio"), true);
        QCOMPARE(mpris.playbackStatus(), QStringLiteral("Playing"));
        QVERIFY(mpris.canGoNext());

        IdleInhibitor inhibitor(id.displayName, QStringLiteral("Test"));
        inhibitor.setActive(true);
        QVERIFY(inhibitor.isActive());
        inhibitor.setActive(false);
        QVERIFY(!inhibitor.isActive());

        QVERIFY(DesktopWindowController::isSafeHyprAddress(QStringLiteral("0x1a2b3c4d")));
        QVERIFY(!DesktopWindowController::isSafeHyprAddress(QStringLiteral("0x1a2b;rm")));

        const QRect mon(0, 32, 1920, 1048);
        const QSize exp = DesktopWindowController::computeContextualShellSize(QSize(1000, 700), QSize(480, 270), mon);
        QVERIFY(exp.width() >= 1000 && exp.height() >= 700);
        const auto plan = DesktopWindowController::planExpandTransition(false, true, false);
        QVERIFY(plan.shouldTile);
        QVERIFY(!plan.shouldFloat);
    }

#ifdef OMARCHYKIT_HAS_UI
    void testOmarchyUiQmlComponentsAndExceptionGateInvariants() {
        QQmlEngine engine;

        // Verify FractalBackdrop & WavingFlag C++ QQuickItems
        OmarchyKit::UI::FractalBackdrop backdrop;
        const QImage preview = backdrop.renderPreviewImage(64, 64, 0.5);
        QCOMPARE(preview.size(), QSize(64, 64));
        QCOMPARE(preview.format(), QImage::Format_ARGB32_Premultiplied);

        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        QImage flagSrc(64, 40, QImage::Format_ARGB32_Premultiplied);
        flagSrc.fill(QColor(QStringLiteral("#38bdf8")));
        const QString flagPath = tmp.path() + QStringLiteral("/flag.png");
        QVERIFY(flagSrc.save(flagPath));
        OmarchyKit::UI::WavingFlag flag;
        flag.setSource(QUrl::fromLocalFile(flagPath));
        const QImage flagFrame = flag.renderPreviewImage(80, 50, 0.4);
        QCOMPARE(flagFrame.size(), QSize(80, 50));

        // Verify ALL QML components in Omarchy.UI compile and instantiate cleanly
        const QStringList components{
            QStringLiteral("CornerFlowController"),
            QStringLiteral("GlassPanel"),
            QStringLiteral("Keycap"),
            QStringLiteral("PillBadge"),
            QStringLiteral("ActionButton"),
            QStringLiteral("IconButton"),
            QStringLiteral("TouchpadWheelAccumulator"),
            QStringLiteral("ExceptionGateSheet"),
            QStringLiteral("InlineElicitation"),
            QStringLiteral("ThreadHandoverBanner"),
            QStringLiteral("ToolbenchRail"),
            QStringLiteral("AgentProfileSettingsSheet"),
            QStringLiteral("AgentCollabDrawer"),
            QStringLiteral("FractalBackdrop"),
            QStringLiteral("WavingFlag"),
        };

        for (const QString &compName : components) {
            const QByteArray qmlCode = QStringLiteral("import QtQuick\nimport Omarchy.UI 1.0\n%1 {}\n").arg(compName).toUtf8();
            QQmlComponent comp(&engine);
            comp.setData(qmlCode, QUrl(QStringLiteral("qrc:/test/%1.qml").arg(compName)));
            QVERIFY2(!comp.isError(), qPrintable(comp.errorString()));
            std::unique_ptr<QObject> obj(comp.create());
            QVERIFY2(obj != nullptr, qPrintable(compName + QStringLiteral(" failed to instantiate")));
        }

        {
            QQmlComponent dragComp(&engine);
            dragComp.setData(
                "import QtQuick\nimport Omarchy.UI 1.0\n"
                "Item { id: host; DragHandle { coordinateSpace: host; targetX: 0; targetY: 0; maximumX: 100; maximumY: 100 } }\n",
                QUrl(QStringLiteral("qrc:/test/DragHandleHost.qml"))
            );
            QVERIFY2(!dragComp.isError(), qPrintable(dragComp.errorString()));
            std::unique_ptr<QObject> dragObj(dragComp.create());
            QVERIFY(dragObj != nullptr);
        }

        // Verify ExceptionGateSheet 400ms arming delay + Ctrl+Enter only (NEVER bare Enter!)
        QQmlComponent gateComp(&engine);
        gateComp.setData(
            "import QtQuick\nimport Omarchy.UI 1.0\n"
            "ExceptionGateSheet {\n"
            "  proposalId: 'eg_1'; nonce: 'n_1'; visible: true; focus: true\n"
            "}\n",
            QUrl(QStringLiteral("qrc:/test/gate.qml"))
        );
        QVERIFY2(!gateComp.isError(), qPrintable(gateComp.errorString()));

        QQuickWindow win;
        win.resize(600, 600);
        std::unique_ptr<QObject> gateObj(gateComp.create());
        auto *gateItem = qobject_cast<QQuickItem *>(gateObj.get());
        QVERIFY(gateItem != nullptr);
        gateItem->setParentItem(win.contentItem());
        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));
        gateItem->forceActiveFocus();

        QSignalSpy approvedSpy(gateItem, SIGNAL(approved(QString,QString,QString)));

        // 1. Immediately (< 400ms): armed MUST be false; attemptApprove MUST fail!
        QCOMPARE(gateItem->property("armed").toBool(), false);
        bool earlyOk = false;
        QVERIFY(QMetaObject::invokeMethod(gateItem, "attemptApprove", Q_RETURN_ARG(bool, earlyOk), Q_ARG(QString, QStringLiteral("click"))));
        QVERIFY(!earlyOk);
        QCOMPARE(approvedSpy.count(), 0);

        // 2. Bare Enter MUST NEVER approve even before or after 400ms!
        QTest::qWait(460);
        QCOMPARE(gateItem->property("armed").toBool(), true);
        QTest::keyClick(&win, Qt::Key_Return);
        QCOMPARE(approvedSpy.count(), 0);

        // 3. Ctrl+Enter MUST approve once armed!
        QTest::keyClick(&win, Qt::Key_Return, Qt::ControlModifier);
        QCOMPARE(approvedSpy.count(), 1);

        // 4. resetArming() resets armed back to false for 400ms
        QVERIFY(QMetaObject::invokeMethod(gateItem, "resetArming"));
        QCOMPARE(gateItem->property("armed").toBool(), false);

        // 5. Window deactivation / WindowChanged MUST immediately disarm an armed sheet!
        QTest::qWait(460);
        QCOMPARE(gateItem->property("armed").toBool(), true);
        gateItem->setParentItem(nullptr);
        QCOMPARE(gateItem->property("armed").toBool(), false);
        gateItem->setParentItem(win.contentItem());

        // Verify CornerFlowController lean-back + wheelHeld manual override
        QQmlComponent flowComp(&engine);
        flowComp.setData(
            "import QtQuick\nimport Omarchy.UI 1.0\nCornerFlowController {}\n",
            QUrl(QStringLiteral("qrc:/test/flow.qml"))
        );
        QVERIFY2(!flowComp.isError(), qPrintable(flowComp.errorString()));
        std::unique_ptr<QObject> flowObj(flowComp.create());
        QVERIFY(flowObj != nullptr);
        flowObj->setProperty("fullscreenMode", true);
        flowObj->setProperty("playing", true);
        QCOMPARE(flowObj->property("leanBackGuardActive").toBool(), true);
        QVERIFY(QMetaObject::invokeMethod(flowObj.get(), "engageWheelHold"));
        QCOMPARE(flowObj->property("wheelHeld").toBool(), true);
        bool arbDown = true;
        QVERIFY(QMetaObject::invokeMethod(flowObj.get(), "arbitrateCorner", Q_RETURN_ARG(bool, arbDown), Q_ARG(int, 0), Q_ARG(QString, QStringLiteral("other"))));
        QVERIFY(!arbDown);

        // Verify ThreadHandoverBanner 44px height & summary formatting
        {
            QQmlComponent bannerComp(&engine);
            bannerComp.setData(
                "import QtQuick\nimport Omarchy.UI 1.0\n"
                "ThreadHandoverBanner {\n"
                "  handoffId: 'pho_1'; messageId: 'msg_1'; sourceAgent: 'bezz';\n"
                "  playlistTitle: 'Wave 1 Sets'; itemCount: 2; totalBytes: 1073741824\n"
                "}\n",
                QUrl(QStringLiteral("qrc:/test/banner.qml"))
            );
            QVERIFY2(!bannerComp.isError(), qPrintable(bannerComp.errorString()));
            std::unique_ptr<QObject> bannerObj(bannerComp.create());
            QVERIFY(bannerObj != nullptr);
            QCOMPARE(bannerObj->property("height").toInt(), 44);
            const QString summary = bannerObj->property("summaryText").toString();
            QVERIFY(summary.contains(QStringLiteral("bezz")));
            QVERIFY(summary.contains(QStringLiteral("Wave 1 Sets")));
            QVERIFY(summary.contains(QStringLiteral("2 items")));
            QVERIFY(summary.contains(QStringLiteral("1.00 GiB")));
        }

        // Verify AgentCollabDrawer collapsed height = 40px and receipt badge mapping
        {
            QQmlComponent drawerComp(&engine);
            drawerComp.setData(
                "import QtQuick\nimport Omarchy.UI 1.0\n"
                "AgentCollabDrawer { collapsed: true }\n",
                QUrl(QStringLiteral("qrc:/test/drawer.qml"))
            );
            QVERIFY2(!drawerComp.isError(), qPrintable(drawerComp.errorString()));
            std::unique_ptr<QObject> drawerObj(drawerComp.create());
            QVERIFY(drawerObj != nullptr);
            QCOMPARE(drawerObj->property("implicitHeight").toInt(), 40);
            QString badge;
            QVERIFY(QMetaObject::invokeMethod(drawerObj.get(), "receiptBadgeLabel", Q_RETURN_ARG(QString, badge), Q_ARG(QString, QStringLiteral("verified"))));
            QCOMPARE(badge, QStringLiteral("VERIFIED"));
            QVERIFY(QMetaObject::invokeMethod(drawerObj.get(), "receiptBadgeLabel", Q_RETURN_ARG(QString, badge), Q_ARG(QString, QStringLiteral("unverified"))));
            QCOMPARE(badge, QStringLiteral("UNVERIFIED"));
            QVERIFY(QMetaObject::invokeMethod(drawerObj.get(), "receiptBadgeLabel", Q_RETURN_ARG(QString, badge), Q_ARG(QString, QStringLiteral("none"))));
            QCOMPARE(badge, QStringLiteral("NONE"));
        }
    }
#endif
};

QTEST_MAIN(TestPlatformGui)
#include "test_platform_gui.moc"
