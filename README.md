# Nexartis OmarchyKit

Pure MIT-licensed C++20 / Qt 6 (`6.8+`) / OpenSSL (`3.5+`) foundational SDK for headless Omarchy daemons, post-quantum cryptographic identity and delegation, 4-plane local agent mesh orchestration, and Omarchy desktop UI integration.

## 4-Plane Agentic Architecture

OmarchyKit converges four open agentic planes over a single zero-trust local substrate:

1. **Agent ↔ Harness Plane — Zed ACP v1 (`AcpServer`, `AcpClient`, `HeadlessCliClient`):** Bidirectional JSON-RPC 2.0 sessions with mandatory v1 initialization and unambiguous one-time permissions, hierarchical `CancellationRegistry` (`session/cancel` & `$/cancel_request`), strict `sessionId` demuxing, rich typed updates (`agent_thought_chunk`, `tool_call`, `tool_call_update`, `plan`, `session_info_update`), extensible harness allowlists, `PidfdProcessGuard` kernel process-group isolation, and `PrivacyRedactor` + `PrivacyShieldLock` egress blocking.
2. **Agent ↔ Tools Plane — MCP `2025-11-25` & `2026-07-28` / SEP-2663 (`McpServer`):** Dual-negotiation stateful + stateless core (`server/discover`), async tool execution (`registerAsyncTool` / `handleJsonRpcAsync`), `capabilities.extensions["io.modelcontextprotocol/tasks"]` (`tasks/get`, `tasks/result`, `tasks/update`, `tasks/cancel`, `tasks/list`), SQLite-durable `pending_elicitations`, 24h task TTL, `_meta["io.modelcontextprotocol/idempotencyKey"]` deduplication, `notifications/progress`, `notifications/cancelled`, `TaintLatch` mutation & `sensitiveReadHint` escalation, and HTTP `503 Retry-After` backpressure.
3. **Agent ↔ Agent Plane — A2A v1.0 & Post-Quantum Mesh (`AgentsDirProjection`, `MeshDaemon`, `SealedBox`, `DelegationChainVerifier`):** Static `O_NOFOLLOW` `agents.d/*.json` projection into A2A v1.0 Agent Cards (`supportedInterfaces[]` with `OMARCHY-UNIX` / `JSONRPC` binding, `capabilities.extendedAgentCard`, normalized `skills[].tags[]` & `examples[]`, dual `EdDSA` + `ML-DSA-65` JWS `signatures[]`), `X-Wing` hybrid KEM sealed boxes, and depth-bounded attenuated delegations.
4. **Agent ↔ Operator Plane — AG-UI / Trusted `Omarchy.UI` (`ActionGate`, `ExceptionGateSheet`, `InlineElicitation`, `Omarchy.UI`):** Split human-in-the-loop consent separating non-blocking inline elicitations from kernel-provenance-enforced (`isTrustedUiScope`) `ExceptionGate` approvals with 400ms arming delay and zero bare-Enter confirmation.

### ACP prompt lifecycle

Only an active prompt may authorize a one-time permission. The client closes the permission window before sending `session/cancel` and on completion, interruption or timeout. Wait for the terminal signal before sending another prompt. The client ignores overlapping calls and disconnects on timeout or missing stop reason. Client prompt and server permission deadlines default to two minutes. Applications may shorten them with `AcpClient::setPromptTimeoutMs` and `AcpServerInfo::permissionTimeoutMs`.

Connect `AcpClient::promptInterrupted(const QString &reason)` to clear the active turn without replaying the prompt. The reason is `cancelled` after explicit cancellation or `interrupted` after other incomplete outcomes, including transport errors, timeouts and malformed terminal replies. Only `end_turn` emits `promptCompleted` for a dispatched ACP prompt.

## Targets & Dependency DAG

OmarchyKit splits cleanly into six static/QML library targets plus the headless `omarchy-meshd` daemon so background services never pull in GUI dependencies (`Qt6::Gui = 0`):

1. **`OmarchyKit::Core`** (`STATIC`, links `Qt6::Core`, `Qt6::Network` — zero `Qt6::Gui`, zero `Qt6::DBus`):
   - `AppIdentity` — generic application identity & environment variable fallback
   - `CancellationRegistry` — thread-safe hierarchical C++20 `std::stop_token` cancellation tree with recursive parent-to-child cancellation
   - `PidfdProcessGuard` — async-signal-safe `setpgid(0, 0)` + `PR_SET_PDEATHSIG` + `pidfd_open()` / `pidfd_send_signal(PIDFD_SIGNAL_PROCESS_GROUP)` non-blocking process-group teardown
   - `FsUtil` — `mkstemp` `0600` atomic writes, `fstat()` ownership/mode checks, `O_NOFOLLOW` strict reads, parameterized `migrateLegacyFiles()` preserving `0600` without skipping populated directories
   - `SingleInstance` — `0700` runtime directory, `QLockFile` exclusion, `SO_PEERCRED` verification, stale socket recovery
   - `PosixListenFds` — pure-POSIX `LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES` systemd socket activation parser
   - `UnixJsonRpcTransport` — newline-delimited JSON-RPC 2.0 over `AF_UNIX` `0600` sockets with async `RpcResponder`, `sendNotification()`, strict frame size cap, and kernel peer verification
   - `HyprlandIpc` — validated `HYPRLAND_INSTANCE_SIGNATURE`, absolute `XDG_RUNTIME_DIR`, `SO_PEERCRED`, 2 MiB reply cap
   - `PrivacyRedactor` — sensitive token, secret, SSN, Luhn card, OTP, and contact redaction, privacy tier parsing (`standard`, `confidential`/`sensitive`, `local_only`), invisible/BiDi/Unicode-tag stripping, and `<untrusted>` tag escaping
   - `HealthV2` — structured `omarchy-health/2` degradation snapshot
   - `PeerProvenance` — Linux `SO_PEERCRED` + `SO_PEERPIDFD` + `/proc/<pid>/stat` `starttime` + host init-userns 3-namespace (`user`/`pid`/`mnt`) check, zero `cmdline`/`comm` fallback, and `isTrustedUiScope` allowlist (`auris-mail`, `voyager-mail`, `auris-core`, `aurisd`, `cubicle-open`, `voyager`, `aimvc`, `omarchy-rocks`, `qs`, `quickshell`, `omarchy-mesh-ui`)

2. **`OmarchyKit::Dbus`** (`STATIC`, links `OmarchyKit::Core`, `Qt6::DBus` — zero `Qt6::Gui`):
   - `DbusPeerProvenance` — `org.freedesktop.DBus.GetConnectionCredentials` (`ProcessFD`, `UnixUserID`, `ProcessID`, `UnixGroupIDs`) resolved into `OmarchyKit::Core::PeerProvenance`

3. **`OmarchyKit::Crypto`** (`STATIC`, links `OmarchyKit::Core`, `OpenSSL::Crypto` — zero `Qt6::Gui`, zero `Qt6::DBus`):
   - `XWingKem` — exact `draft-connolly-cfrg-xwing-kem` §5.3 composition (`ML-KEM-768` + `X25519` + `SHA3-256` with domain label `0x5c2e2f2f5e5c`, `\.//^\`)
   - `DeviceIdentity` — Ed25519 + optional ML-DSA-65 hybrid custody (`0600` atomic storage, `OPENSSL_cleanse`)
   - `JcsCanonicalizer` — strict RFC 8785 parser & serializer rejecting duplicate keys, `> 2^53 - 1` unsafe integers, and lone UTF-16 surrogates
   - `ReceiptSigner` — Ed25519 + ML-DSA-65 hybrid JCS receipts (`TrustBundle`) and A2A v1.0 Signed Agent Cards
   - `SealedBox` — Sign-then-Encrypt-then-Authenticate pipeline (`omarchy.mesh-payload/v1` -> `omarchy.signed-payload/v1` -> `omarchy.sealed-box/v1` -> metadata-stripped `omarchy.relay-envelope/v1` with lowercase 64-hex `wire_digest`)
   - `PeerKeyStore` — KERI pre-rotation & fail-closed revocation, `>= 7d` previous SPK retention window, OPK exhaustion fallback to `spk-N` with replenish signal, atomic post-verify OPK purge, `wire_digest` replay vs expiry differentiation
   - `DelegationChainVerifier` — chained `AuthorityGrantV1` verification (`MAX_DELEGATION_DEPTH = 10`, `par_hash_sha256` anti-splicing, `assertChainNarrowing`, COAR assurance rungs `0..4`, optional WIMSE `txn_context_hash`)
   - `VaultBundleCrypto` (`vault_wire_v1` / `spec/vectors/vault_wire_v1.json`) — machine-agnostic Share Vault wire contract (`omarchy.vault-bundle/v1`, `omarchy.vault-pointer/v1`, `hkdf-sha256+aes-256-gcm-4m` and `hkdf-sha256+aes-256-gcm-512k` streaming cipher suites, canonical POSIX ustar packing & `O_NOFOLLOW`/`O_EXCL` safe unpack, 1180-byte X-Wing DEK wrapping, and domain-separated SHA-256 chunk Merkle tree with enforced `ceil(log2(totalChunks))` proof depth and index bit-path parity in `verifyChunkMerkleProof`)
   - `MediaCompanionCrypto` (`media_companion_v1` / `spec/vectors/media_companion_v1.json`) — MIT media companion and linked playlist wire codecs (`omarchy.media-sidecar/v1`, `omarchy.linked-playlist/v1`, `omarchy.linked-playlist-ping/v1`, `omarchy.playlist-sync-settings/v1`, `omarchy.transfer-progress/v1`, `omarchy.screening-marker/v1`), exact 60-byte epoch-wrapped item DEKs (`12B nonce || 32B ciphertext || 16B tag`), and monotonic role-checked manifest transition validation (`validateManifestTransition`)

4. **`OmarchyKit::AgentMesh`** (`STATIC`, links `OmarchyKit::Core`, `OmarchyKit::Dbus`, `OmarchyKit::Crypto`, `PkgConfig::SQLCIPHER` or `SQLite3::SQLite3` — zero `Qt6::Gui`):
   - `SqliteStore` — WAL-mode SQLite/SQLCipher store (schema `v2`) with `SqliteStore::loadOrProvisionKeyHex()` (env var -> `$CREDENTIALS_DIRECTORY/<credential>` via `LoadCredentialEncrypted=` -> auto-provisioned `0600` `O_NOFOLLOW | O_CREAT | O_EXCL` sibling `.<db>.key` + `OPENSSL_cleanse`), automatic atomic `sqlcipher_export` migration of legacy plaintext SQLite DBs, fail-closed `SqlCipherRequired` enforcement for `local_only` and `existence_hidden` contexts, `0600` enforcement on DB + `-wal`/`-shm` sidecars, HLC timestamps, durable `pending_elicitations` / `gate_challenges` / `consumed_nonces` / `task_groups`, atomic thread/inbox delivery, replay rejection, and pre-TX PQC signed oplog
   - `TaskGroupCoordinator` — structured multi-agent parallelism with bounded concurrency (`CollectAll`, `FailFast`, `FirstSuccess`), deterministic fan-in ordering, and hierarchical `CancellationRegistry` wiring
   - `TaintLatch` & `InboundSchemaFilter` — zero-trust context-in defenses: strictly monotonic upward taint latch forcing `ExceptionGate` on mutations / blocking persistent memory writes, plus per-kind inbound JSON allowlisting and tag/control-char sanitization
   - `PrivacyShieldLock` — kernel-backed `flock(LOCK_EX | LOCK_NB)` locks under `/run/user/$UID/omarchy/privacy-shield.d` (`0700` dir, `0600` lock files, automatic kernel release on crash)
   - `MeshDaemon` & `MeshClient` — local `AF_UNIX` NDJSON-RPC 2.0 broker (`privacy.status`, `privacy.shield.enable`, `privacy.shield.disable`, `mesh.send`, `mesh.receive_envelope`, `mesh.poll`, `mesh.ack`, `mesh.threads`, `mesh.admission.upsert`, `grants.*`, `gate.*`, `agents.card`, `health.v2`)
   - `RuntimeGrantStore`, `PeerAdmissionPolicy`, `ActionGate` (with TTL-expired & bounded `kMaxConsumedNonces = 10000` `consumedNonces` pruning via `ActionGate::pruneExpired()` + `SqliteStore::pruneExpiredNonces()`), `ConsentStore`, `AgentsDirProjection` (with detached Ed25519 manifest signature verification via `loadAgentsDirVerified`), `OmarchyHostProbe`
   - `AcpClient`, `AcpServer`, `McpServer`, `HeadlessCliClient` — converged ACP v1, MCP `2025-11-25` & `2026-07-28`/SEP-2663, and headless CLI integration with strict allowlisting, `PidfdProcessGuard`, `PrivacyRedactor` egress guard, and fail-closed peer checks

5. **`OmarchyKit::PlatformGui`** (`STATIC`, links `OmarchyKit::Core`, `OmarchyKit::Dbus`, `Qt6::Gui`, `Qt6::Quick`):
   - `Theme` — live Omarchy theme palette watcher (`colors.toml`)
   - `Translator` — JSON catalog i18n loader with live language switching and RTL layout direction
   - `DesktopWindowController`, `IdleInhibitor`, `MprisService` — Hyprland/Wayland window management, D-Bus idle inhibition, and MPRIS2 media metadata

6. **`OmarchyKit::UI`** (`STATIC` QML module URI `Omarchy.UI` `1.0`, links `OmarchyKit::PlatformGui`, `Qt6::Qml`, `Qt6::Quick`, `Qt6::QuickControls2`):
   - Reusable `QtQuick.Controls.Basic` components (`Tokens`, `Sanitize.js`, `CornerFlowController`, `GlassPanel`, `Keycap`, `PillBadge`, `ActionButton`, `IconButton`, `DragHandle`, `TouchpadWheelAccumulator`, `ExceptionGateSheet`, `InlineElicitation`) plus C++ visual items (`FractalBackdrop`, `WavingFlag`)

7. **`omarchy-meshd`** (`EXECUTABLE`, links `OmarchyKit::AgentMesh` — zero `Qt6::Gui`):
   - Headless local mesh broker daemon and operator CLI backed by `MeshDaemon` and `MeshClient`

> **Architecture Scope Note:** `MeshDaemon` (`omarchy-meshd`) handles local `AF_UNIX` IPC, kernel-backed Privacy Shield locks, runtime grants, action gates, and A2A Signed Agent Cards today. `RelayEnvelopeV1`, `XWingKem`, and `PeerKeyStore` in `OmarchyKit::Crypto` provide the verified post-quantum wire primitives for cross-machine blind relay transport.

## Requirements

- **Compiler:** C++20 (`GCC 13+` or `Clang 17+`), CMake `>= 3.24`, Ninja (recommended)
- **Qt 6 (`>= 6.8`):**
  - Core: `Qt6::Core`, `Qt6::Network`
  - Dbus / AgentMesh / PlatformGui: `Qt6::DBus`
  - PlatformGui: `Qt6::Gui`, `Qt6::Quick`
  - UI: `Qt6::Gui`, `Qt6::Qml`, `Qt6::Quick`, `Qt6::QuickControls2`
  - Tests: `Qt6::Test`
- **OpenSSL (`>= 3.5`):** Required by `OmarchyKit::Crypto` and `OmarchyKit::AgentMesh` for native `ML-KEM-768` (`X-Wing`) and `ML-DSA-65`
- **SQLCipher (`sqlcipher` via `pkg-config`):** Required at build and runtime for encrypted `local_only` and `existence_hidden` contexts. By default `OMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=ON` allows building with vanilla `SQLite3` for unencrypted `standard` dev contexts (while still failing closed with `SqlCipherRequired` on encrypted contexts). Set `-DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF` for production builds to require `libsqlcipher`.

## Build, Sanitizers & Verification

```bash
# Release build (require SQLCipher for production)
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF
cmake --build build -j
ctest --test-dir build --output-on-failure

# AddressSanitizer + UndefinedBehaviorSanitizer build
cmake -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DOMARCHYKIT_SANITIZERS=ON \
  -DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure

# Independent Python protocol & crypto vector verification
python3 spec/vectors/verify_vectors.py

# Static QML lint (Omarchy.UI)
cmake --build build --target omarchy_kit_ui_qml_qmllint
```

### CMake Options

| Option | Default | Description |
| --- | --- | --- |
| `OMARCHYKIT_BUILD_TESTS` | `ON` (top-level) | Build QtTest unit & integration suites |
| `OMARCHYKIT_BUILD_DBUS` | `ON` | Build `OmarchyKit::Dbus` |
| `OMARCHYKIT_BUILD_CRYPTO` | `ON` | Build `OmarchyKit::Crypto` |
| `OMARCHYKIT_BUILD_AGENT_MESH` | `ON` | Build `OmarchyKit::AgentMesh` |
| `OMARCHYKIT_BUILD_MESHD` | `ON` | Build `omarchy-meshd` and install systemd user units |
| `OMARCHYKIT_BUILD_PLATFORM_GUI` | `ON` | Build `OmarchyKit::PlatformGui` |
| `OMARCHYKIT_BUILD_UI` | `ON` | Build `OmarchyKit::UI` (`Omarchy.UI` QML module) |
| `OMARCHYKIT_BUILD_CRYPTO_ONLY` | `OFF` | Build only `Core` + `Crypto` (forces Linux-only targets `OFF`) |
| `OMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK` | `ON` | Allow vanilla `SQLite3` when `sqlcipher` is absent |
| `OMARCHYKIT_SANITIZERS` | `OFF` | Enable `-fsanitize=address,undefined` |
| `OMARCHYKIT_SYSTEMD_USER_DIR` | auto | Systemd user unit install path (`share/systemd/user` for `*/.local` prefixes, else `${CMAKE_INSTALL_LIBDIR}/systemd/user`) |

## Consuming via `find_package(OmarchyKit)`

```bash
# Quick user install into ~/.local (binaries, libraries, CMake config, user systemd units)
./scripts/install.sh

# Clean uninstall (zero orphans)
./scripts/uninstall.sh
```

```cmake
# Headless daemon (zero Qt6::Gui / Qt6::Quick required):
find_package(OmarchyKit 0.3 REQUIRED CONFIG COMPONENTS Core Dbus Crypto AgentMesh)
target_link_libraries(my_daemon PRIVATE OmarchyKit::AgentMesh)

# Desktop app with Omarchy theme + QML components:
find_package(OmarchyKit 0.3 REQUIRED CONFIG COMPONENTS Core Dbus Crypto AgentMesh PlatformGui UI)
target_link_libraries(my_app PRIVATE OmarchyKit::UI OmarchyKit::AgentMesh)
```

See [examples/minimal-daemon](examples/minimal-daemon) for a minimal standalone consumer using `MeshClient::status()`, and [packaging/PKGBUILD](packaging/PKGBUILD) for Arch Linux packaging.

## `omarchy-meshd` Daemon, Operator CLI & Systemd User Units

### Daemon Mode (default when invoked with no subcommand)

```bash
omarchy-meshd \
  [--socket <path>] \
  [--db <path>] \
  [--lock-dir <path>] \
  [--agents-dir <path>] \
  [--identity-dir <path>] \
  [--context <slug>] \
  [--tier standard|confidential|local_only] \
  [--encryption-key-env <ENV_VAR>] \
  [--trusted-ui-binary <basename>]
```

When `--encryption-key-env` is omitted, `omarchy-meshd` resolves the DB key in priority order via `SqliteStore::loadOrProvisionKeyHex`: `OMARCHY_MESHD_DB_KEY` -> `$CREDENTIALS_DIRECTORY/omarchy-meshd-db-key` (`LoadCredentialEncrypted=`) -> auto-provisioned `0600` sibling `.<db>.key` file, migrating any legacy plaintext DB in place via `sqlcipher_export`. Supports systemd socket activation (`LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES=mesh`) via `UnixJsonRpcServer::listenSocketDescriptor` (`adoptedListenFd_` + `QSocketNotifier` + `::accept4`, `ownsSocketFile_ = false`) so daemon restarts never unlink systemd-managed sockets.

### Operator CLI Subcommands

All subcommands connect to `--socket` or `$OMARCHY_MESH_SOCK` (default `/run/user/$UID/omarchy/mesh.sock`) via `MeshClient` and print concise JSON:

```bash
# Daemon health.v2 + privacy.status summary
omarchy-meshd status [--socket <path>] [--context <slug>]

# Query active Privacy Shield locks and effective tier
omarchy-meshd shield status [--socket <path>] [--context <slug>]

# Activate a kernel-backed Privacy Shield lock (default tier: local_only)
omarchy-meshd shield on [--tier local_only|sensitive] [--reason "text"] [--shield-id <id>] [--context <slug>]

# Request Privacy Shield release (enforces daemon trusted-UI provenance policy)
omarchy-meshd shield off [--shield-id <id>]
```

### Systemd User Units

When `OMARCHYKIT_BUILD_MESHD=ON`, `cmake --install` installs `omarchy-meshd.socket` (`ListenStream=%t/omarchy/mesh.sock`, `FileDescriptorName=mesh`, `SocketMode=0600`, `DirectoryMode=0700`) and hardened `omarchy-meshd.service` (`LoadCredentialEncrypted=omarchy-meshd-db-key:...`, `UMask=0077`, `NoNewPrivileges=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_UNIX`) into `share/systemd/user` for `*/.local` prefixes (or `${CMAKE_INSTALL_LIBDIR}/systemd/user` for `/usr` system packages, overridable via `-DOMARCHYKIT_SYSTEMD_USER_DIR=`). Systemd sockets survive service-only restarts without unlinking `%t/omarchy/mesh.sock`.

```bash
systemctl --user daemon-reload
systemctl --user enable --now omarchy-meshd.socket
```

## License

Pure MIT License ([LICENSE](LICENSE)). See [NOTICE](NOTICE) for Nexartis and Omarchy/Omacut MIT lineage notices, and [REUSE.toml](REUSE.toml) for SPDX metadata.
