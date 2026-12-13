// SPDX-License-Identifier: MIT
#include "omarchy_kit/dbus/dbus_peer_provenance.hpp"

#include <QDBusArgument>
#include <QDBusMessage>
#include <QDBusUnixFileDescriptor>
#include <QFile>

#include <optional>
#include <unistd.h>

namespace OmarchyKit::Dbus {

namespace {

std::optional<int64_t> readPidFromFdInfo(int fd) {
    if (fd < 0) {
        return std::nullopt;
    }
    QFile f(QStringLiteral("/proc/self/fdinfo/%1").arg(fd));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return std::nullopt;
    }
    const QByteArray raw = f.readAll();
    const QList<QByteArray> lines = raw.split('\n');
    for (const QByteArray &rawLine : lines) {
        const QString line = QString::fromUtf8(rawLine).trimmed();
        if (line.startsWith(QStringLiteral("Pid:"))) {
            bool ok = false;
            const qint64 pid = line.mid(4).trimmed().toLongLong(&ok);
            if (ok && pid > 0) {
                return static_cast<int64_t>(pid);
            }
        }
    }
    return std::nullopt;
}

std::optional<uint32_t> extractFirstUnixGroupId(const QVariant &val) {
    if (!val.isValid()) {
        return std::nullopt;
    }
    if (val.canConvert<QDBusArgument>()) {
        const QDBusArgument arg = val.value<QDBusArgument>();
        if (arg.currentType() == QDBusArgument::ArrayType) {
            arg.beginArray();
            if (!arg.atEnd()) {
                uint32_t gid = 0;
                arg >> gid;
                arg.endArray();
                return gid;
            }
            arg.endArray();
        }
    }
    const QVariantList list = val.toList();
    if (!list.isEmpty()) {
        bool ok = false;
        const uint g = list.at(0).toUInt(&ok);
        if (ok) {
            return static_cast<uint32_t>(g);
        }
    }
    return std::nullopt;
}

} // namespace

OmarchyKit::Core::PeerProvenance DbusPeerProvenance::inspectService(
    const QDBusConnection &bus,
    const QString &serviceName,
    const QStringList &extraTrustedUiBinaries,
    int timeoutMs
) {
    OmarchyKit::Core::PeerProvenance out;
    const QString cleanService = serviceName.trimmed();
    if (!bus.isConnected() || cleanService.isEmpty()) {
        return out;
    }

    QDBusMessage call = QDBusMessage::createMethodCall(
        QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("/org/freedesktop/DBus"),
        QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("GetConnectionCredentials")
    );
    call << cleanService;

    const QDBusMessage reply = bus.call(call, QDBus::Block, timeoutMs > 0 ? timeoutMs : 2000);
    const QVariantList args = reply.arguments();
    if (reply.type() != QDBusMessage::ReplyMessage || args.isEmpty()) {
        return out;
    }

    QVariantMap creds;
    const QVariant &firstArg = args.at(0);
    if (firstArg.canConvert<QDBusArgument>()) {
        const QDBusArgument arg = firstArg.value<QDBusArgument>();
        arg >> creds;
    } else if (firstArg.canConvert<QVariantMap>()) {
        creds = firstArg.toMap();
    } else {
        return out;
    }

    return inspectCredentialsMap(creds, extraTrustedUiBinaries);
}

OmarchyKit::Core::PeerProvenance DbusPeerProvenance::inspectCredentialsMap(
    const QVariantMap &credentials,
    const QStringList &extraTrustedUiBinaries
) {
    OmarchyKit::Core::PeerProvenance out;
    if (!credentials.contains(QStringLiteral("UnixUserID"))
        || !credentials.contains(QStringLiteral("ProcessID"))) {
        return out;
    }

    bool uidOk = false;
    bool pidOk = false;
    const uint32_t peerUid = credentials.value(QStringLiteral("UnixUserID")).toUInt(&uidOk);
    const uint32_t peerPid = credentials.value(QStringLiteral("ProcessID")).toUInt(&pidOk);
    if (!uidOk || !pidOk || peerPid == 0 || peerUid != static_cast<uint32_t>(::geteuid())) {
        return out;
    }

    int borrowedPidfd = -1;
    QDBusUnixFileDescriptor processFdHolder;
    if (credentials.contains(QStringLiteral("ProcessFD"))) {
        const QVariant fdVar = credentials.value(QStringLiteral("ProcessFD"));
        if (fdVar.canConvert<QDBusUnixFileDescriptor>()) {
            processFdHolder = fdVar.value<QDBusUnixFileDescriptor>();
            if (processFdHolder.isValid()) {
                borrowedPidfd = processFdHolder.fileDescriptor();
                const std::optional<int64_t> fdInfoPid = readPidFromFdInfo(borrowedPidfd);
                if (fdInfoPid.has_value() && *fdInfoPid != static_cast<int64_t>(peerPid)) {
                    // ProcessFD and ProcessID disagree: fail closed!
                    return out;
                }
            }
        }
    }

    const std::optional<uint32_t> gidOpt = extractFirstUnixGroupId(
        credentials.value(QStringLiteral("UnixGroupIDs"))
    );

    return OmarchyKit::Core::PeerProvenance::inspectPid(
        static_cast<int64_t>(peerPid),
        peerUid,
        borrowedPidfd,
        gidOpt.value_or(0),
        gidOpt.has_value(),
        extraTrustedUiBinaries
    );
}

} // namespace OmarchyKit::Dbus
