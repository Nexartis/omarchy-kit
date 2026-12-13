// SPDX-License-Identifier: MIT
#pragma once

#include "omarchy_kit/core/peer_provenance.hpp"

#include <QDBusConnection>
#include <QString>
#include <QStringList>
#include <QVariantMap>

namespace OmarchyKit::Dbus {

// Resolves D-Bus peer credentials via org.freedesktop.DBus.GetConnectionCredentials
// (ProcessFD / UnixUserID / ProcessID / UnixGroupIDs) cleanly into
// OmarchyKit::Core::PeerProvenance without pulling Qt6::Gui into headless daemons.
class DbusPeerProvenance {
public:
    static OmarchyKit::Core::PeerProvenance inspectService(
        const QDBusConnection &bus,
        const QString &serviceName,
        const QStringList &extraTrustedUiBinaries = {},
        int timeoutMs = 2000
    );

    static OmarchyKit::Core::PeerProvenance inspectCredentialsMap(
        const QVariantMap &credentials,
        const QStringList &extraTrustedUiBinaries = {}
    );
};

} // namespace OmarchyKit::Dbus
