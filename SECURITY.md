# Security Policy

## Security Architecture

Nexartis OmarchyKit is designed around fail-closed local-first security invariants for Omarchy Linux daemons and desktop applications:

- **Owner-Only Filesystem & Runtime Isolation (`FsUtil`, `SingleInstance`, `PrivacyShieldLock`):** Secret files, device identity keys, runtime grants, and database files use `0700` parent directories and `0600` regular files with `O_NOFOLLOW`, `fstat()` ownership checks, and `fsync` before atomic rename. `SqliteStore` enforces `0600` on the primary database and `-wal`/`-shm` sidecars before and after WAL initialization, and refuses to open `local_only` or `existence_hidden` contexts without SQLCipher and a validated 64-hex key (`SqlCipherRequired`).
- **Kernel-Backed Peer Provenance (`PeerProvenance`, `DbusPeerProvenance`):** Local `AF_UNIX` and D-Bus RPC servers verify `SO_PEERCRED` (`uid == geteuid()`), `SO_PEERPIDFD`, `/proc/<pid>/stat` `starttime`, and host init-userns 3-namespace equality (`user`, `pid`, `mnt`) with zero `cmdline`/`comm` fallback. Privileged operations (`privacy.shield.disable`, `gate.resolve`) require a verified binary in the trusted UI allowlist and deny sandboxed or browser-originated callers.
- **Post-Quantum & Hybrid Cryptography (`OmarchyKit::Crypto`):** Implements `draft-connolly-cfrg-xwing-kem` (`ML-KEM-768` + `X25519` + `SHA3-256`), Ed25519 + ML-DSA-65 hybrid signatures, strict RFC 8785 JCS canonicalization, metadata-stripped `RelayEnvelopeV1` with constant-time 64-hex `wire_digest` verification, KERI pre-rotation/revocation in `PeerKeyStore`, and bounded `DelegationChainVerifier` narrowing. Private key material and SQLCipher key pragmas are wiped with `OPENSSL_cleanse`.
- **Kernel-Backed Privacy Shield (`PrivacyShieldLock`, `MeshDaemon`):** Active shields hold non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` locks in `/run/user/$UID/omarchy/privacy-shield.d`, automatically released by the kernel on process crash so stale locks cannot wedge the host while active `local_only` locks fail closed against remote writes and egress.
- **Hardened Builds:** Targets compile with `-fstack-protector-strong`, `-fstack-clash-protection`, `-D_GLIBCXX_ASSERTIONS`, `-Werror=format-security`, `_FORTIFY_SOURCE=3` (non-Debug, non-sanitizer builds), and CI/local verification under `-fsanitize=address,undefined`.

## Supported Versions

Security fixes are applied to the current `0.1.x` series on `main`.

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@nexartis.com** (or via GitHub Private Vulnerability Reporting) rather than opening a public issue. Include reproduction steps, affected target/component, and the commit hash or `omarchy-meshd --version` output.
