#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

PREFIX="${HOME}/.local"
BUILD_DIR=""
RUN_TESTS=1
RELOAD_SYSTEMD=1

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [options]

Options:
  --prefix <dir>      Install prefix (default: ~/.local)
  --build-dir <dir>   CMake build directory (default: <repo>/build-install)
  --skip-tests        Skip running ctest before installing
  --no-systemd        Skip systemctl --user daemon-reload
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      [[ $# -ge 2 ]] || { echo "ERROR: --prefix requires a path" >&2; exit 2; }
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#*=}"
      shift
      ;;
    --build-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --build-dir requires a path" >&2; exit 2; }
      BUILD_DIR="$2"
      shift 2
      ;;
    --build-dir=*)
      BUILD_DIR="${1#*=}"
      shift
      ;;
    --skip-tests)
      RUN_TESTS=0
      shift
      ;;
    --no-systemd)
      RELOAD_SYSTEMD=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

mkdir -p "${PREFIX}"
PREFIX="$(cd -- "${PREFIX}" && pwd)"
if [[ -z "${BUILD_DIR}" ]]; then
  BUILD_DIR="${REPO_ROOT}/build-install"
fi

echo "==> Configuring OmarchyKit (prefix: ${PREFIX})"
cmake -S "${REPO_ROOT}" -B "${BUILD_DIR}" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="${PREFIX}" \
  -DOMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK=OFF \
  -DOMARCHYKIT_BUILD_TESTS=$([[ "${RUN_TESTS}" -eq 1 ]] && echo ON || echo OFF)

echo "==> Building OmarchyKit"
cmake --build "${BUILD_DIR}" -j"$(nproc)"

if [[ "${RUN_TESTS}" -eq 1 ]]; then
  echo "==> Running CTest suite"
  QT_QPA_PLATFORM=offscreen ctest --test-dir "${BUILD_DIR}" --output-on-failure --no-tests=error
fi

echo "==> Installing OmarchyKit into ${PREFIX}"
cmake --install "${BUILD_DIR}"

MANIFEST_DIR="${PREFIX}/share/omarchy-kit"
MANIFEST_FILE="${MANIFEST_DIR}/install_manifest.txt"
mkdir -p "${MANIFEST_DIR}"
if [[ -f "${BUILD_DIR}/install_manifest.txt" ]]; then
  cp "${BUILD_DIR}/install_manifest.txt" "${MANIFEST_FILE}"
  if ! grep -Fqx "${MANIFEST_FILE}" "${MANIFEST_FILE}"; then
    printf '%s\n' "${MANIFEST_FILE}" >> "${MANIFEST_FILE}"
  fi
fi

if [[ "${RELOAD_SYSTEMD}" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
  fi
fi

echo "✓ Installed OmarchyKit to ${PREFIX}"
if [[ "${PREFIX}" == "${HOME}/.local" ]]; then
  echo "  Enable socket activation: systemctl --user enable --now omarchy-meshd.socket"
fi
