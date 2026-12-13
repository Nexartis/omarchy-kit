#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

PREFIX="${HOME}/.local"
RELOAD_SYSTEMD=1

usage() {
  cat <<'EOF'
Usage: scripts/uninstall.sh [options]

Options:
  --prefix <dir>      Install prefix to uninstall from (default: ~/.local)
  --no-systemd        Skip stopping/disabling or reloading systemd user units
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

if [[ ! -d "${PREFIX}" ]]; then
  echo "Prefix directory does not exist: ${PREFIX} (nothing to uninstall)"
  exit 0
fi

PREFIX="$(cd -- "${PREFIX}" && pwd)"

if [[ "${RELOAD_SYSTEMD}" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user disable --now omarchy-meshd.socket omarchy-meshd.service >/dev/null 2>&1 || true
  fi
fi

MANIFEST_FILE="${PREFIX}/share/omarchy-kit/install_manifest.txt"
if [[ -f "${MANIFEST_FILE}" ]]; then
  while IFS= read -r file_path; do
    [[ -n "${file_path}" ]] || continue
    case "${file_path}" in
      "${PREFIX}"/*)
        rm -f -- "${file_path}"
        ;;
    esac
  done < "${MANIFEST_FILE}"
  rm -f -- "${MANIFEST_FILE}"
fi

# Fallback cleanup for any known installed paths not listed in a manifest
rm -f -- \
  "${PREFIX}/bin/omarchy-meshd" \
  "${PREFIX}/share/systemd/user/omarchy-meshd.service" \
  "${PREFIX}/share/systemd/user/omarchy-meshd.socket" \
  "${PREFIX}/lib/systemd/user/omarchy-meshd.service" \
  "${PREFIX}/lib/systemd/user/omarchy-meshd.socket" \
  "${PREFIX}/lib64/systemd/user/omarchy-meshd.service" \
  "${PREFIX}/lib64/systemd/user/omarchy-meshd.socket"

for libdir in "${PREFIX}/lib" "${PREFIX}/lib64"; do
  rm -f -- "${libdir}"/libomarchy_kit_*.a 2>/dev/null || true
  rm -rf -- "${libdir}/cmake/OmarchyKit" "${libdir}/omarchy-kit"
done

rm -rf -- \
  "${PREFIX}/include/omarchy_kit" \
  "${PREFIX}/share/licenses/omarchy-kit" \
  "${PREFIX}/share/omarchy-kit"

# Remove empty directories created by install (never deleting non-empty dirs or PREFIX itself)
for d in \
  "${PREFIX}/bin" \
  "${PREFIX}/include" \
  "${PREFIX}/lib/cmake" \
  "${PREFIX}/lib/systemd/user" \
  "${PREFIX}/lib/systemd" \
  "${PREFIX}/lib" \
  "${PREFIX}/lib64/cmake" \
  "${PREFIX}/lib64/systemd/user" \
  "${PREFIX}/lib64/systemd" \
  "${PREFIX}/lib64" \
  "${PREFIX}/share/licenses" \
  "${PREFIX}/share/systemd/user" \
  "${PREFIX}/share/systemd" \
  "${PREFIX}/share"; do
  if [[ -d "${d}" ]]; then
    rmdir "${d}" 2>/dev/null || true
  fi
done

if [[ "${RELOAD_SYSTEMD}" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
  fi
fi

echo "✓ Uninstalled OmarchyKit from ${PREFIX}"
