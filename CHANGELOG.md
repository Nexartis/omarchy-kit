# Changelog

All notable changes to Nexartis OmarchyKit are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-13

### Added
- **4-Plane Protocol Convergence:**
  - **A2A v1.0 Agent Card Lock (`AgentsDirProjection`):** Upgraded `toUnsignedA2aCard()` and `projectCombinedWellKnownCard()` to A2A v1.0 (`supportedInterfaces[]` with `OMARCHY-UNIX` / `JSONRPC` binding and `protocolVersion: "1.0"`, `capabilities.extendedAgentCard`, non-empty `skills[].tags[]` and `examples[]` normalized across both explicit and fallback skills, dynamic `getuid()` fallback URL, and dual `EdDSA` + `ML-DSA-65` RFC 8785 JCS JWS `signatures[]`). Added golden vector `spec/vectors/a2a_agent_card_v1.json` verified in `spec/vectors/verify_vectors.py`.
  - **MCP `2025-11-25` & `2026-07-28` / SEP-2663 (`McpServer`):** Added `registerAsyncTool()` and `handleJsonRpcAsync()`, `capabilities.extensions["io.modelcontextprotocol/tasks"]`, SEP-2663 `tasks/update`, durable SQLite-backed `pending_elicitations` with `elicitation/respond` task sync, 24h `mcp_tasks` TTL ceiling (`86400000 ms`), `_meta["io.modelcontextprotocol/idempotencyKey"]` task deduplication, unconditional `server/discover`, `notifications/progress` (`_meta.progressToken`), `notifications/cancelled` wired to `CancellationRegistry`, `TaintLatch` non-read-only escalation to `ExceptionGate`, HTTP `503 Service Unavailable` + `Retry-After: 1` overload shedding, and `DELETE /mcp` session teardown.
  - **Zed ACP v1/v2 Cancellation, Demux & Rich Updates (`AcpServer` & `AcpClient`):** Wired `CancellationRegistry` into active prompt turns, implemented real `session/cancel` (request and notification forms) and `$/cancel_request` aborting pending permission calls with `stopReason: "cancelled"`, added `sendTypedSessionUpdate()` (`agent_thought_chunk`, `tool_call`, `tool_call_update`, `plan`, `session_info_update`), added `AcpClient::cancel()`, strict `params.sessionId` demuxing, extensible `setAllowedHarnesses()`, `PidfdProcessGuard` process-group teardown, and `PrivacyRedactor::guardForLlm()` + `PrivacyShieldLock` egress guarding.
- **Structured Multi-Agent Parallelism & Async Core (`OmarchyKit::Core`, `OmarchyKit::AgentMesh`):**
  - `CancellationRegistry` — thread-safe hierarchical C++20 `std::stop_token` cancellation tree.
  - `PidfdProcessGuard` — async-signal-safe `setpgid(0, 0)` + `PR_SET_PDEATHSIG` + `pidfd_open()` / `pidfd_send_signal(PIDFD_SIGNAL_PROCESS_GROUP)` non-blocking subprocess group teardown (wired into `AcpClient` and `HeadlessCliClient`).
  - `UnixJsonRpcServer` async `RpcResponder` + `sendNotification()` support.
  - `TaskGroupCoordinator` — bounded-concurrency parallel fan-out/fan-in (`CollectAll`, `FailFast`, `FirstSuccess`) with deterministic result ordering and SQLite `task_groups` persistence.
- **Zero-Trust Context-In & Durable SQLite v2 (`OmarchyKit::AgentMesh`, `OmarchyKit::Crypto`):**
  - `TaintLatch` — strictly monotonic upward context taint latch forcing `ExceptionGate` on mutations and blocking persistent memory writes once remote/untrusted input is observed.
  - `InboundSchemaFilter` — per-kind inbound JSON allowlist, unknown-key stripping, invisible-control/tag escaping, and byte cap enforcement.
  - SQLite schema `v2` live migration (`pending_elicitations`, `gate_challenges`, `consumed_nonces`, `task_groups`, and `mcp_tasks.{idempotency_key,parent_task_id,group_id}`) plus pre-transaction PQC oplog signing.
  - `DelegationChainVerifier` monotonic narrowing checks and `PrivacyRedactor` invisible/BiDi/Unicode-tag stripping before `<untrusted>` escaping.

### Fixed
- **MCP Protocol Negotiation (`McpServer`):** Honored `params.protocolVersion == "2026-07-28"` directly in `initialize`, added `McpRequestContext::transportDefaultProtocolVersion`, persisted `Mcp-Protocol-Version` in `runStdioBridge()`, gated unscoped `tasks/list` (`-32001`), and failed headerless/sessionless HTTP calls closed to `2025-11-25` (`-32001 mcp_session_required`).

## [0.1.2] - 2026-12-13

### Security
- **Restored `PeerProvenance` Kernel Verification Under `systemd --user` (`systemd/omarchy-meshd.service.in`):** Removed `PrivateTmp=yes` (which forces a child user+mount namespace under unprivileged `systemd --user`, breaking kernel `/proc/<pid>/exe` and `/proc/<pid>/ns/*` `PeerProvenance` checks against host desktop callers) while retaining `UMask=0077`, `NoNewPrivileges=yes`, `LockPersonality=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LimitCORE=0`, `MemoryDenyWriteExecute=yes`, `RestrictNamespaces=yes`, `RestrictAddressFamilies=AF_UNIX`, and `SystemCallArchitectures=native`.
- **Blocked Non-UI `context_id` Mutation on Active Shield Locks (`MeshDaemon::handlePrivacyShieldEnable`):** When `heldLocks_` already holds `shield_id`, non-trusted-UI callers are refused (`kJsonRpcAccessDenied`) if the requested `context_id` differs from the active lock's `context_id`, in addition to tier-downgrade refusal.
- **Eliminated Trailing-Slash Symlink & Directory TOCTOU in `AgentsDirProjection::loadAgentsDir()`:** Normalized paths with `QDir::cleanPath()`, refused empty/relative/`"/"` paths, opened the directory with `open(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `fstat()` (`S_ISDIR`, `st_uid == geteuid()`, `(st_mode & 0022) == 0`) + `fdopendir()`/`readdir()`, and read manifest files strictly via `openat(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` + `verifyOwnedRegularFileFd()`.

## [0.1.1] - 2026-12-13

### Security
- **Closed Privacy Shield Tier-Downgrade Bypass (`MeshDaemon::handlePrivacyShieldEnable` & `PrivacyShieldLock::acquire`):** Rejected `PrivacyTier::Standard` and unrecognized tier strings fail-closed; refused lowering an active held shield lock tier (e.g., `local_only` -> `confidential`) with `kJsonRpcAccessDenied` unless the caller holds `isTrustedUiScope`; added in-place `PrivacyShieldLock::updateHeld()` so valid tier updates never drop `flock`.
- **Aligned `privacy.status` Redaction (`MeshDaemon::handlePrivacyStatus`):** Always returns `"reason"` and `"redacted"`; for non-trusted-UI callers, rejects `params.context_id` queries fail-closed (`kJsonRpcAccessDenied`) and redacts `context_id`, `lock_dir`, and `active_locks` while preserving full telemetry for `isTrustedUiScope` callers. Updated `spec/vectors/privacy_status_rpc.json` and `spec/vectors/verify_vectors.py`.
- **Symlink & Directory Hardening:** Switched `PeerProvenance::isTrustedUiExePath` checks on `dirPath` and `exePath` from `stat()` to `lstat()`; hardened `AgentsDirProjection::loadAgentsDir()` with `lstat()` (`S_ISDIR`, `!S_ISLNK`, `st_uid == geteuid()`, `(st_mode & 0022) == 0`) and replaced hardcoded UID `1000` fallback with `getuid()`.
- **Systemd Service Hardening (`systemd/omarchy-meshd.service.in`):** Added `PrivateTmp=yes`, `LockPersonality=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LimitCORE=0`, `MemoryDenyWriteExecute=yes`, `RestrictNamespaces=yes`, `RestrictAddressFamilies=AF_UNIX`, and `SystemCallArchitectures=native`.

### Fixed
- **CMake `find_package(OmarchyKit COMPONENTS ...)` Support (`cmake/OmarchyKitConfig.cmake.in`):** Populated `OmarchyKit_<Comp>_FOUND` for all 6 components before `check_required_components(OmarchyKit)` and gated `Qt6::Gui`/`Qml`/`Quick`/`QuickControls2` `find_dependency` calls so headless consumers requesting `COMPONENTS Core Dbus Crypto AgentMesh` never require `Qt6::Quick`.
- **User-Prefix Systemd Unit Install Path (`CMakeLists.txt`):** Added `-DOMARCHYKIT_SYSTEMD_USER_DIR=` cache option and defaulted installs under `*/.local` prefixes to `share/systemd/user` so `systemd --user` discovers user-installed units automatically.
- **Showcase Site Accuracy & Deduplication (`site/`):** Replaced non-existent target names with real `OmarchyKit::*` CMake targets, corrected IPC/crypto/HITL labels, separated Built-on-OmarchyKit apps from Protocol & Ecosystem Interop peers, fixed Quickstart & Scope Note, added Omacut/Omarchy MIT lineage notice, and removed 3 byte-identical duplicate JPEGs.

### Added
- **Arch Packaging & User Install Scripts:** Added `packaging/PKGBUILD`, `scripts/install.sh`, and `scripts/uninstall.sh`.
- **Minimal Headless Consumer Example & CI Verification:** Added `examples/minimal-daemon/` demonstrating `find_package(OmarchyKit REQUIRED CONFIG COMPONENTS Core Dbus Crypto AgentMesh)` + `MeshClient::status()`, and wired installed-package consumer verification into `.github/workflows/ci.yml`.
- **`MeshClient::status()`:** Convenience helper combining `health.v2` and `privacy.status`.

## [0.1.0] - 2026-12-13

### Added
- **`OmarchyKit::Core`:** `AppIdentity`, `FsUtil` (`0600` atomic writes, `O_NOFOLLOW`, `migrateLegacyFiles`), `SingleInstance`, `PosixListenFds`, `UnixJsonRpcTransport`, `HyprlandIpc`, `PrivacyRedactor`, `HealthV2`, and hardened `PeerProvenance` (`SO_PEERCRED` + `SO_PEERPIDFD` + 3-namespace isolation + trusted UI allowlist including `omarchy-rocks` and `voyager-mail`).
- **`OmarchyKit::Dbus`:** `DbusPeerProvenance` resolving `org.freedesktop.DBus.GetConnectionCredentials` into `PeerProvenance`.
- **`OmarchyKit::Crypto`:** `XWingKem` (`ML-KEM-768` + `X25519` + `SHA3-256`), `DeviceIdentity`, `JcsCanonicalizer` (strict RFC 8785), `ReceiptSigner`, `SealedBox` / `RelayEnvelopeV1` (64-hex `wire_digest`), `PeerKeyStore` (KERI pre-rotation/revocation & OPK lifecycle), and `DelegationChainVerifier`.
- **`OmarchyKit::AgentMesh`:** SQLCipher-capable `SqliteStore` (fail-closed encrypted contexts, `0600` DB and WAL/SHM sidecars), kernel `flock` `PrivacyShieldLock`, `MeshDaemon`, `MeshClient`, `RuntimeGrantStore`, `PeerAdmissionPolicy`, `ActionGate`, `ConsentStore`, `AgentsDirProjection`, `OmarchyHostProbe`, `AcpClient`, `AcpServer`, `McpServer`, and `HeadlessCliClient`.
- **`OmarchyKit::PlatformGui` & `OmarchyKit::UI`:** Omarchy `Theme`, `Translator`, `DesktopWindowController`, `IdleInhibitor`, `MprisService`, and the static `Omarchy.UI` QML component library.
- **`omarchy-meshd`:** Headless local mesh broker daemon, operator CLI subcommands (`status`, `shield status`, `shield on`, `shield off`), and socket-activated systemd user units (`omarchy-meshd.socket`, `omarchy-meshd.service`).
- **Specification & Test Vectors:** `spec/vectors/` (`xwing_kem`, `jcs_rfc8785`, `sealed_box_v1`, `delegation_chain_adversarial`, `privacy_status_rpc`) with independent `verify_vectors.py` cross-checker.
