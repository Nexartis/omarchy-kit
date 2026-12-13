# Changelog

All notable changes to Nexartis OmarchyKit are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-13

### Added
- **`OmarchyKit::Core`:** `AppIdentity`, `FsUtil` (`0600` atomic writes, `O_NOFOLLOW`, `migrateLegacyFiles`), `SingleInstance`, `PosixListenFds`, `UnixJsonRpcTransport`, `HyprlandIpc`, `PrivacyRedactor`, `HealthV2`, and hardened `PeerProvenance` (`SO_PEERCRED` + `SO_PEERPIDFD` + 3-namespace isolation + trusted UI allowlist including `omarchy-rocks` and `voyager-mail`).
- **`OmarchyKit::Dbus`:** `DbusPeerProvenance` resolving `org.freedesktop.DBus.GetConnectionCredentials` into `PeerProvenance`.
- **`OmarchyKit::Crypto`:** `XWingKem` (`ML-KEM-768` + `X25519` + `SHA3-256`), `DeviceIdentity`, `JcsCanonicalizer` (strict RFC 8785), `ReceiptSigner`, `SealedBox` / `RelayEnvelopeV1` (64-hex `wire_digest`), `PeerKeyStore` (KERI pre-rotation/revocation & OPK lifecycle), and `DelegationChainVerifier`.
- **`OmarchyKit::AgentMesh`:** SQLCipher-capable `SqliteStore` (fail-closed encrypted contexts, `0600` DB and WAL/SHM sidecars), kernel `flock` `PrivacyShieldLock`, `MeshDaemon`, `MeshClient`, `RuntimeGrantStore`, `PeerAdmissionPolicy`, `ActionGate`, `ConsentStore`, `AgentsDirProjection`, `OmarchyHostProbe`, `AcpClient`, `AcpServer`, `McpServer`, and `HeadlessCliClient`.
- **`OmarchyKit::PlatformGui` & `OmarchyKit::UI`:** Omarchy `Theme`, `Translator`, `DesktopWindowController`, `IdleInhibitor`, `MprisService`, and the static `Omarchy.UI` QML component library.
- **`omarchy-meshd`:** Headless local mesh broker daemon, operator CLI subcommands (`status`, `shield status`, `shield on`, `shield off`), and socket-activated systemd user units (`omarchy-meshd.socket`, `omarchy-meshd.service`).
- **Specification & Test Vectors:** `spec/vectors/` (`xwing_kem`, `jcs_rfc8785`, `sealed_box_v1`, `delegation_chain_adversarial`, `privacy_status_rpc`) with independent `verify_vectors.py` cross-checker.
