# Nexartis OmarchyKit (`OmarchyKit`)

Pure MIT-licensed C++20 / Qt 6 (`6.8+`) / OpenSSL (`3.5+` / `4.1+`) foundational SDK for headless Omarchy daemons, cryptographic identity/delegation, and desktop integration.

## Targets & Dependency DAG

- **`OmarchyKit::Core`** (`STATIC`, links `Qt6::Core`, `Qt6::Network` — zero `Qt6::Gui`, zero `Qt6::DBus`):
  - `AppIdentity` — generic application identity & environment variable fallback
  - `FsUtil` — `mkstemp` `0600` atomic writes, `fstat()` ownership/mode checks, `O_NOFOLLOW` strict reads, parameterized `migrateLegacyFiles(oldDir, newDir, entries, markerPath)` preserving `0600` without skipping populated target directories
  - `SingleInstance` — `0700` runtime directory, `QLockFile` exclusion, `SO_PEERCRED` check, stale socket recovery
  - `PosixListenFds` — pure-POSIX `LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES` systemd socket activation parser
  - `UnixJsonRpcTransport` — newline-delimited JSON-RPC 2.0 over `AF_UNIX` `0600` sockets with strict frame size cap and kernel peer verification
  - `HyprlandIpc` — validated `\A[A-Za-z0-9._-]+\z` `HYPRLAND_INSTANCE_SIGNATURE`, non-empty absolute `XDG_RUNTIME_DIR`, `SO_PEERCRED`, 2 MiB reply cap
  - `PrivacyRedactor` — sensitive token, secret, SSN, Luhn card, OTP, contact redaction and `<untrusted>` tag escaping
  - `HealthV2` — structured `omarchy-health/2` degradation snapshot
  - `PeerProvenance` — Linux `SO_PEERCRED` + `SO_PEERPIDFD` + `/proc/<pid>/stat` `starttime` + host init-userns 3-namespace (`user`/`pid`/`mnt`) check, zero `cmdline`/`comm` fallback, `isTrustedUiScope` classification

- **`OmarchyKit::Dbus`** (`STATIC`, links `OmarchyKit::Core`, `Qt6::DBus` — zero `Qt6::Gui`):
  - `DbusPeerProvenance` — `org.freedesktop.DBus.GetConnectionCredentials` (`ProcessFD` / `UnixUserID` / `ProcessID` / `UnixGroupIDs`) resolving into `OmarchyKit::Core::PeerProvenance`

- **`OmarchyKit::Crypto`** (`STATIC`, links `OmarchyKit::Core`, `OpenSSL::Crypto` — zero `Qt6::Gui`, zero `Qt6::DBus`):
  - `XWingKem` — exact `draft-connolly-cfrg-xwing-kem` §5.3 composition (`ML-KEM-768` + `X25519` + `SHA3-256` with domain label `0x5c2e2f2f5e5c`, `\.//^\`)
  - `DeviceIdentity` — Ed25519 + optional ML-DSA-65 hybrid custody (`0600` atomic storage, `OPENSSL_cleanse`)
  - `JcsCanonicalizer` — strict RFC 8785 parser & serializer rejecting duplicate keys, `> 2^53 - 1` unsafe integers, and lone UTF-16 surrogates
  - `ReceiptSigner` — Ed25519 + ML-DSA-65 hybrid JCS receipts (`TrustBundle`) and A2A Signed Agent Cards
  - `SealedBox` — Sign-then-Encrypt-then-Authenticate pipeline (`omarchy.mesh-payload/v1` -> `omarchy.signed-payload/v1` -> `omarchy.sealed-box/v1` -> metadata-stripped `omarchy.relay-envelope/v1`)
  - `PeerKeyStore` — KERI pre-rotation & fail-closed revocation, `>= 7d` previous SPK retention window, OPK exhaustion fallback to `spk-N` with replenish signal, atomic post-verify OPK purge, `wire_digest` replay vs expiry differentiation
  - `DelegationChainVerifier` — chained `AuthorityGrantV1` verification (`MAX_DELEGATION_DEPTH = 10`, `par_hash_sha256` anti-splicing, `assertChainNarrowing`, COAR assurance rungs `0..4`, optional WIMSE `txn_context_hash`)

## Build & Verification

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure

python3 spec/vectors/verify_vectors.py
```

## License

Pure MIT License (`LICENSE`). See `NOTICE` for Nexartis and Omarchy/Omacut MIT lineage notices.
