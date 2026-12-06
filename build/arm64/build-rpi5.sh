#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Raspberry Pi 5 (arm64) SD-Card Image (.img.xz) Builder Skeleton

set -euo pipefail

VERSION="0.0.1-alpha"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
DRY_RUN=true

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --execute) DRY_RUN=false; shift ;;
        -h|--help)
            echo "Usage: build-rpi5.sh [--dry-run|--execute]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

IMG_OUT="${REPO_ROOT}/build/out/htp-os-${VERSION}-rpi5-arm64.img.xz"
echo "=== Hack the Planet OS Raspberry Pi 5 Builder v${VERSION} ==="
echo "Flavor     : rpi5-arm64 (arm64, rpi-uboot)"
echo "Toolboxes  : htp-box-net, htp-box-web"
echo "AI Profile : cpu-lite (3B Q4 local model)"
echo "Artifact   : ${IMG_OUT}"

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Assemble Ubuntu/Pop 24.04 arm64 rootfs + RPi5 kernel/firmware"
    echo "[DRY-RUN] Step 2: Provision native core + htp-box-net + htp-box-web + htp-eng/htp-mcp"
    echo "[DRY-RUN] Step 3: Write U-Boot/firmware boot partition and compress ${IMG_OUT}"
    exit 0
fi

echo "Error: RPi5 image assembly requires arm64 binfmt/chroot image tools configured in Phase 4." >&2
exit 1
