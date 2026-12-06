#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# NVIDIA Jetson (arm64 JetPack CUDA) Edge AI Hacking Appliance Provisioner Skeleton

set -euo pipefail

VERSION="0.0.1-alpha"
DRY_RUN=true

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --execute) DRY_RUN=false; shift ;;
        -h|--help)
            echo "Usage: setup-jetson.sh [--dry-run|--execute]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

echo "=== Hack the Planet OS Jetson Edge AI Overlay v${VERSION} ==="
echo "Flavor     : jetson-arm64 (arm64, jetson-uefi, JetPack CUDA)"
echo "Toolboxes  : htp-box-ai (CUDA passthrough)"
echo "AI Profile : jetson-cuda (7B-8B Q4_K_M local inference)"

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Verify /etc/nv_tegra_release and NVIDIA JetPack CUDA toolkit"
    echo "[DRY-RUN] Step 2: Configure Ollama CUDA backend + pull jetson-cuda model tier"
    echo "[DRY-RUN] Step 3: Install htp-eng, htp-mcp, uv AI red-team suite, and htp-box-ai"
    exit 0
fi

if [[ ! -f /etc/nv_tegra_release ]]; then
    echo "Error: /etc/nv_tegra_release not found. Run this on an NVIDIA Jetson arm64 system." >&2
    exit 1
fi

echo "Error: Live Jetson overlay provisioning is gated to Phase 2/4." >&2
exit 1
