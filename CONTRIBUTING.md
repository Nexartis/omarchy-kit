# Contributing to Nexartis OmarchyKit

Thank you for contributing to `OmarchyKit`! This repository provides pure MIT-licensed C++20 / Qt 6 foundational libraries and the `omarchy-meshd` broker for Omarchy Linux applications.

## Prerequisites (Arch / Omarchy Linux)

```bash
sudo pacman -S --needed base-devel cmake ninja pkgconf openssl sqlcipher \
  qt6-base qt6-declarative qt6-wayland python python-cryptography
```

OpenSSL `>= 3.5` is required for `ML-KEM-768` (`X-Wing`) and `ML-DSA-65`.

## Build & Verification Loop

```bash
# 1. Release build with SQLCipher required
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF
cmake --build build -j
ctest --test-dir build --output-on-failure

# 2. ASan + UBSan build
cmake -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DOMARCHYKIT_SANITIZERS=ON \
  -DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure

# 3. Verify protocol & cryptographic test vectors
python3 spec/vectors/verify_vectors.py

# 4. Lint QML module
cmake --build build --target omarchy_kit_ui_qml_qmllint

# 5. Verify headless binary has SQLCipher and zero Qt6::Gui
ldd build/omarchy-meshd
```

## Architecture & Quality Rules

1. **Preserve the dependency DAG:** `OmarchyKit::Core`, `OmarchyKit::Dbus`, `OmarchyKit::Crypto`, `OmarchyKit::AgentMesh`, and `omarchy-meshd` must never link `Qt6::Gui` or `Qt6::Qml`. `OmarchyKit::Core` and `OmarchyKit::Crypto` must also never link `Qt6::DBus`.
2. **Maintain fail-closed security invariants:**
   - Never weaken `0700`/`0600` filesystem checks, `O_NOFOLLOW`, `PeerProvenance` 3-namespace isolation, trusted-UI gating, or `SqlCipherRequired` enforcement.
   - Cleanse private key material and database key buffers with `OPENSSL_cleanse`.
   - Any wire-contract change under `OmarchyKit::Crypto` or `privacy.status` must keep `spec/vectors/` and `verify_vectors.py` synchronized.
3. **Zero warnings:** All targets compile with `-Wall -Wextra -Wpedantic -Wnon-virtual-dtor` and hardening flags; QML files must pass `qmllint` cleanly.
4. **Pure MIT & SPDX hygiene:** Every source file must carry an `SPDX-License-Identifier: MIT` header or be covered by `REUSE.toml`.

## Pull Request Checklist

- [ ] Release and ASan+UBSan `ctest --output-on-failure` pass 100%
- [ ] `python3 spec/vectors/verify_vectors.py` passes
- [ ] `cmake --build build --target omarchy_kit_ui_qml_qmllint` passes with 0 warnings
- [ ] `ldd build/omarchy-meshd` links `libsqlcipher` with zero `libsqlite3` and zero `libQt6Gui`
- [ ] New security or protocol behavior includes focused unit tests in `tests/`
