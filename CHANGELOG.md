# Changelog

All notable changes to Nexartis OmarchyKit are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - Unreleased

### Changed
- Require ACP v1 initialization before session creation. Clients using preview protocol versions must switch to the stable handshake.
- Only a unique one-time option may authorize a tool. The client and server enforce local deadlines even when event delivery is delayed.
- Cancel pending permissions before delivering a single cancelled prompt terminal. Consumers should handle `AcpClient::promptInterrupted` by clearing the turn without retrying.

## [0.3.2] - 2026-12-14

### Added & Changed
- **Automatic SQLCipher Keying & Migration (`SqliteStore::loadOrProvisionKeyHex`, `omarchy-meshd`):** Resolved DB keys in order (env var / `OMARCHY_MESHD_DB_KEY` -> `$CREDENTIALS_DIRECTORY/omarchy-meshd-db-key` via `LoadCredentialEncrypted=` -> auto-provisioned `0600` `O_NOFOLLOW | O_CREAT | O_EXCL` sibling `.<db>.key` + `OPENSSL_cleanse`) and added atomic in-place `sqlcipher_export` migration from legacy plaintext SQLite databases.
- **Dynamic Peer Admission & Nonce Pruning (`MeshDaemon`, `ActionGate`):** Added `mesh.admission.upsert` JSON-RPC method (blocking sandboxed/browser peers) to upsert `PeerAdmissionPolicy`, and bounded `ActionGate::consumedNonces_` (`kMaxConsumedNonces = 10000` + TTL expiry pruning via `ActionGate::pruneExpired()` and `SqliteStore::pruneExpiredNonces()`).
- **`MediaCompanionV1` `v1.1-rc` Wire Parity:** Extended `vault_ref` with optional `plaintext_total_bytes`, `payload_offset_bytes`, `payload_length_bytes`, and `mime_type` fields and regenerated `spec/vectors/media_companion_v1.json` with real X-Wing wrapping (all 8 vectors verified in `spec/vectors/verify_vectors.py`).

### Fixed & Security
- **Systemd Socket-Activation Preservation (`UnixJsonRpcServer`):** Adopted `LISTEN_FDS` descriptors via `QSocketNotifier` + `::accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)` instead of `QLocalServer::listen(qintptr)` so `UnixJsonRpcServer::stop()` never unlinks systemd-managed sockets via `QLocalServer::close()`, and made `MeshDaemon::start` fail closed on invalid `LISTEN_FDS`.
- **Merkle Odd-Tail Truncation Equivocation (`VaultBundleCrypto::verifyChunkMerkleProof`):** Enforced `(idx % 2) == 0 && idx == levelWidth - 1 && sib != cur` across levels so trees cannot equivocate across `[2^(k-1)+1, 2^k]`.
- **`InboundSchemaFilter` & `MeshDaemon` Access Control:** Preserved `vault_scope` in `vault_pointer` payloads and blocked sandboxed/browser peers (`-32001`) from `grants.list` and all `mesh.threads` actions.
- **`PrivacyShieldLock::inspectLockDir` Stale Unlink Race:** Verified `fstat`/`lstat` identity and unlinked stale lock files while still holding `LOCK_EX` before unlocking/closing.
- **Release Metadata Parity:** Aligned `CMakeLists.txt`, `packaging/PKGBUILD`, daemon/card version strings, and `CHANGELOG.md` at `0.3.2`.

## [0.3.1] - 2026-12-14

### Security
- **Chunk Merkle Proof Depth & Bit-Path Parity (`VaultBundleCrypto::verifyChunkMerkleProof`, PR #3):** Enforced `totalChunks >= 1`, `0 <= chunkIndex < totalChunks`, exact tree depth `siblings.size() == expectedDepth` (`ceil(log2(totalChunks))`), and bit-path parity (`(idx % 2) == 1 ? "left" : "right"`) at every Merkle level to prevent sibling-order malleability and truncated/padded proof forgery.

## [0.3.0] - 2026-12-14

### Added
- **Share Vault Wire Contract & Golden Vector (`VaultBundleCrypto`, `spec/vectors/vault_wire_v1.json`, PR #1):**
  - Added machine-agnostic `omarchy.vault-bundle/v1` canonical POSIX ustar packing (`packCanonicalTar`) and `O_NOFOLLOW` / `O_EXCL` safe extraction (`unpackCanonicalTarSafe`), `omarchy.vault-pointer/v1` claim-check pointers with optional `vault_scope` and SSRF-safe `grant_url` validation, and chunked HKDF-SHA256 + AES-256-GCM streaming suites (`hkdf-sha256+aes-256-gcm-4m` and `hkdf-sha256+aes-256-gcm-512k`).
  - Added domain-separated SHA-256 chunk Merkle tree construction/proof verification (`computeChunkLeafHash32`, `computeMerkleRootSha256Hex`, `buildChunkMerkleProof`, `verifyChunkMerkleProof`) and 1180-byte X-Wing DEK wrapping (`wrapDekForRecipientXWing`, `unwrapDekForRecipientXWing`).
- **Mesh Hardening & Tainted Read Escalation (`MeshDaemon`, `AgentsDirProjection`, `PeerAdmissionPolicyStore`, `McpServer`, PR #1):**
  - Added `mesh.receive_envelope` RPC with X-Wing/KERI verification, `VaultPointerV1` validation (restricting `allow_loopback_http` to `peer.isTrustedUiScope`), `InboundSchemaFilter` allowlist for `vault_pointer`, and forced `QuarantineUntrusted` memory admission mode.
  - Added detached Ed25519 manifest signing and pinned-pubkey verification (`AgentsDirProjection::loadAgentsDirVerified`, `signManifest`, `verifyManifestSignature`).
  - Added `McpToolSpec::sensitiveReadHint` so `TaintLatch` escalates sensitive read tools to `ExceptionGate` alongside mutations.
- **Media Companion & Linked Playlist Wire Codecs (`MediaCompanionCrypto`, `spec/vectors/media_companion_v1.json`, PR #2):**
  - Added MIT wire codecs for `omarchy.media-sidecar/v1`, `omarchy.linked-playlist/v1`, `omarchy.linked-playlist-ping/v1`, `omarchy.playlist-sync-settings/v1`, `omarchy.transfer-progress/v1`, and `omarchy.screening-marker/v1`.
  - Added 60-byte AES-256-GCM epoch-wrapped item DEKs (`wrapItemDekWithEpochDek`, `unwrapItemDekWithEpochDek`) and monotonic role-checked manifest transitions (`validateManifestTransition`) verified against `spec/vectors/media_companion_v1.json`.

## [0.2.1] - 2026-12-13

### Security
- **ACP Tool Call Hardening (`AcpClient::isPermittedToolCall`):** Ported all fail-closed invariants: require explicit non-empty string `name` (never fall back to untrusted `title` or case aliases); unconditionally reject dangerous ACP `kind` values (`execute`, `edit`, `delete`, `move`, `switch_mode`, non-strings) across direct MCP tools, `call_mcp_tool`, and `read_file`; validate all argument containers (`arguments`, `args`, `rawInput` as object or JSON string, `input`, `params`, `parameters`, `toolInput`), case-variant duplicate keys, `locations[]` array entries, and nested server-routing overrides in `call_mcp_tool`; require existing `read_file` targets to be canonical regular files (`QFileInfo::isFile()` + `S_ISREG`), rejecting directories, FIFOs, and device nodes named `*.json`; add `run_workflow`, `invoke_subagent`, and `swarm` to `deniedToolNames()`.
- **MCP Cancellation Namespacing & Authentication (`McpServer`):** Namespaced request cancellation keys by normalized `(callerId, sessionId, connectionId, requestId)` so concurrent clients sharing `"id": 1` cannot abort each other; moved `notifications/cancelled` dispatch after session/caller authentication (`validateSessionContext` + `mcp_session_required`); enforced caller ownership (`getTaskForCaller`) before cancelling `task:<taskId>` via `notifications/cancelled`.
- **MeshDaemon Non-UI Redaction & Sandbox DoS Prevention (`MeshDaemon`):** Redacted `active_context_id` in `health` / `health.v2` and `lock.context_id` in `privacy.shield.enable` responses for non-UI callers (`!peer.isTrustedUiScope`), and blocked sandboxed/browser peers (`isSandboxProcess || isBrowserOrigin`) from invoking `privacy.shield.enable` (`-32001`) to prevent persistent lock-out DoS.

### Fixed
- **MCP HTTP Idle Timer & Cross-Thread Response Delivery (`McpServer`):** Stopped `idleTimer` once HTTP request parsing hands off to `processHttpRequest` so async tools exceeding 5 seconds are not disconnected prematurely; marshaled `sendHttpJson` onto the socket thread via `QMetaObject::invokeMethod(..., Qt::QueuedConnection)` with lifecycle synchronization when async tool handlers complete on background threads.
- **Empty `agents.d` A2A v1.0 Card Conformance (`AgentsDirProjection`):** Injected a default `mesh:discover` skill (with non-empty `tags[]` and `examples[]`) when `agents.d` yields zero valid manifests or empty skills so `projectCombinedWellKnownCard()` always produces a valid A2A v1.0 Agent Card.

### Changed & Community
- **Packaging, CI & Community Templates:** Bumped version to `0.2.1` across CMake, `omarchy-meshd`, `packaging/PKGBUILD`, `examples/minimal-daemon`, and docs (`find_package(OmarchyKit 0.2 ...)`, `SECURITY.md` `0.2.x`); added `qt6-wayland`, `python`, `python-cryptography`, and `PATH="$HOME/.local/bin:$PATH"` to `site/index.html` Arch quickstart; added ASan+UBSan+LSan CI job in `.github/workflows/ci.yml`, tagged release workflow in `.github/workflows/release.yml`, issue/PR templates, `CODEOWNERS`, `examples/minimal-daemon/README.md`, and expanded `REUSE.toml` coverage to `.github/**`.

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
