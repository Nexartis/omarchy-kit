// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/dbus.hpp"

#include <QDBusConnection>
#include <QDBusUnixFileDescriptor>
#include <QVariantMap>

#include <unistd.h>

using namespace OmarchyKit::Dbus;
using namespace OmarchyKit::Core;

class TestDbus : public QObject {
    Q_OBJECT

private slots:
    void testCredentialsMapValidation() {
        // Missing fields -> fail closed
        QVERIFY(!DbusPeerProvenance::inspectCredentialsMap(QVariantMap{}).verified);

        // Wrong UID -> fail closed
        QVERIFY(!DbusPeerProvenance::inspectCredentialsMap(QVariantMap{
            {QStringLiteral("UnixUserID"), static_cast<uint>(::geteuid() + 1U)},
            {QStringLiteral("ProcessID"), static_cast<uint>(::getpid())},
        }).verified);

        // Invalid PID 0 -> fail closed
        QVERIFY(!DbusPeerProvenance::inspectCredentialsMap(QVariantMap{
            {QStringLiteral("UnixUserID"), static_cast<uint>(::geteuid())},
            {QStringLiteral("ProcessID"), 0U},
        }).verified);

        // P2-9b: ProcessFD lacking Pid: (or non-pidfd) MUST fail closed!
        int pipeFds[2] = {-1, -1};
        QCOMPARE(::pipe(pipeFds), 0);
        {
            QDBusUnixFileDescriptor badProcessFd(pipeFds[0]);
            QVERIFY(badProcessFd.isValid());
            const PeerProvenance badFdProv = DbusPeerProvenance::inspectCredentialsMap(QVariantMap{
                {QStringLiteral("UnixUserID"), static_cast<uint>(::geteuid())},
                {QStringLiteral("ProcessID"), static_cast<uint>(::getpid())},
                {QStringLiteral("ProcessFD"), QVariant::fromValue(badProcessFd)},
            });
            QVERIFY(!badFdProv.verified);
        }
        ::close(pipeFds[0]);
        ::close(pipeFds[1]);

        // Valid self credentials map -> resolves cleanly into OmarchyKit::Core::PeerProvenance
        const PeerProvenance selfProv = DbusPeerProvenance::inspectCredentialsMap(QVariantMap{
            {QStringLiteral("UnixUserID"), static_cast<uint>(::geteuid())},
            {QStringLiteral("ProcessID"), static_cast<uint>(::getpid())},
        });
        QVERIFY(selfProv.verified);
        QCOMPARE(selfProv.uid, static_cast<uint32_t>(::geteuid()));
        QCOMPARE(selfProv.pid, static_cast<int64_t>(::getpid()));
        QCOMPARE(selfProv.pidfd, -1);
        QVERIFY(selfProv.startTimeTicks > 0);
        QVERIFY(!selfProv.exePath.isEmpty());
    }

    void testLiveSessionBusGetConnectionCredentials() {
        const QDBusConnection bus = QDBusConnection::sessionBus();
        if (!bus.isConnected() || bus.baseService().isEmpty()) {
            QSKIP("Session D-Bus is not active in this test environment");
        }

        const PeerProvenance prov = DbusPeerProvenance::inspectService(bus, bus.baseService());
        QVERIFY(prov.verified);
        QCOMPARE(prov.uid, static_cast<uint32_t>(::geteuid()));
        QCOMPARE(prov.pid, static_cast<int64_t>(::getpid()));
        QCOMPARE(prov.pidfd, -1);
        QVERIFY(prov.startTimeTicks > 0);
        QVERIFY(prov.inInitUserNs);
        QVERIFY(!prov.exePath.isEmpty());

        // Non-existent D-Bus service MUST fail closed.
        const PeerProvenance bogus = DbusPeerProvenance::inspectService(
            bus,
            QStringLiteral("org.omarchy.NonExistentPeer99999")
        );
        QVERIFY(!bogus.verified);
    }
};

QTEST_GUILESS_MAIN(TestDbus)
#include "test_dbus.moc"
