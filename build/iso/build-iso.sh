#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Dual-Track Pop!_OS 24.04 (noble) systemd-boot + kernelstub ISO Builder Skeleton
# Reads manifests/flavors.yaml and constructs either 'core' or 'full' ISOs for amd64/amd64-nvidia/arm64.

set -euo pipefail

VERSION="0.0.1-alpha"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FLAVORS_FILE="${REPO_ROOT}/manifests/flavors.yaml"

FLAVOR="core"
ARCH="amd64"
DRY_RUN=true

usage() {
    cat <<EOF
Hack the Planet OS ISO Builder v${VERSION}

Usage:
  build-iso.sh --flavor <core|full> --arch <amd64|amd64-nvidia|arm64> [--dry-run|--execute]

Options:
  --flavor   ISO flavor tier (core ~4.5 GB, full ~11 GB air-gap ready)
  --arch     Target architecture profile (amd64, amd64-nvidia, arm64)
  --dry-run  Print validated build plan without invoking live-build (default)
  --execute  Run live-build + distinst + systemd-boot ISO assembly (requires root & Pop!_OS build deps)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --flavor)
            FLAVOR="${2:?missing flavor}"
            shift 2
            ;;
        --arch)
            ARCH="${2:?missing arch}"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --execute)
            DRY_RUN=false
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${FLAVOR}" in
    core|full) ;;
    *) echo "Invalid --flavor '${FLAVOR}' (expected core or full)" >&2; exit 2 ;;
esac

case "${ARCH}" in
    amd64|amd64-nvidia|arm64) ;;
    *) echo "Invalid --arch '${ARCH}' (expected amd64, amd64-nvidia, or arm64)" >&2; exit 2 ;;
esac

FLAVOR_ID="${FLAVOR}-${ARCH}"

if [[ ! -f "${FLAVORS_FILE}" ]]; then
    echo "Missing flavors manifest: ${FLAVORS_FILE}" >&2
    exit 1
fi

# Verify flavor exists in manifests/flavors.yaml using python3 + PyYAML
FLAVOR_SUMMARY="$(python3 - "${FLAVORS_FILE}" "${FLAVOR_ID}" <<'PY'
import sys, yaml
path, target = sys.argv[1], sys.argv[2]
data = yaml.safe_load(open(path, "r", encoding="utf-8"))
flavors = data.get("flavors", {})
if target not in flavors:
    sys.exit(1)
cfg = flavors[target]
print(f"flavor={target} arch={cfg['arch']} bootloader={cfg['bootloader']} budget={cfg['size_budget_gb']}GB boxes={','.join(cfg.get('prebaked_toolboxes', [])) or 'none'} ai_tier={cfg.get('prebaked_ai_tier') or 'on-demand'}")
PY
)" || {
    echo "Flavor '${FLAVOR_ID}' not found in ${FLAVORS_FILE}" >&2
    exit 1
}

OUT_DIR="${REPO_ROOT}/build/out"
ISO_NAME="htp-os-${VERSION}-${FLAVOR_ID}.iso"

echo "=== Hack the Planet OS ISO Pipeline v${VERSION} ==="
echo "Profile : ${FLAVOR_SUMMARY}"
echo "Output  : ${OUT_DIR}/${ISO_NAME}"
echo "Boot    : UEFI systemd-boot + kernelstub (Pop!_OS 24.04 noble base)"

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Bootstrap Pop!_OS 24.04 (noble) chroot via live-build + APT/Flatpak policy (no Snap)"
    echo "[DRY-RUN] Step 2: Run htp-setup manifest provisioning inside chroot (${FLAVOR_ID})"
    if [[ "${FLAVOR}" == "full" ]]; then
        echo "[DRY-RUN] Step 3: Export & seed multi-arch OCI toolboxes (htp-box-*) + quantized GGUF weights"
    else
        echo "[DRY-RUN] Step 3: Seed core native tools + uv AI red-team environments (on-demand pull)"
    fi
    echo "[DRY-RUN] Step 4: Configure distinst installer + systemd-boot / kernelstub EFI image"
    echo "[DRY-RUN] Step 5: Generate squashfs + ${ISO_NAME} + SHA256SUMS"
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: --execute requires root privileges for live-build chroot assembly." >&2
    exit 1
fi

echo "Error: Live ISO build execution requires Pop!_OS live-build/distinst chroot tooling configured in Phase 4." >&2
exit 1
