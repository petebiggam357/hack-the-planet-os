#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# NVIDIA Jetson (arm64 JetPack CUDA) Edge AI Hacking Appliance Provisioner

set -euo pipefail

# Default stays the source pin. HTP_VERSION or --version stamps a release tag.
VERSION="${HTP_VERSION:-0.0.1-alpha}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FLAVORS_FILE="${REPO_ROOT}/manifests/flavors.yaml"
TOOLBOXES_FILE="${REPO_ROOT}/manifests/toolboxes.yaml"

DRY_RUN=true
TARGET_ROOT_DIR=""

usage() {
    cat <<EOF
Hack the Planet OS Jetson Edge AI Overlay v${VERSION}

Usage:
  setup-jetson.sh [--version VER] [--dry-run|--execute] [--target-root DIR]

Options:
  --version VER       Product version stamped into the overlay (default: HTP_VERSION, else 0.0.1-alpha)
  --dry-run           Print validated Jetson provisioning plan without mutating host (default)
  --execute           Apply Jetson CUDA Ollama + htp-box-ai overlay on Jetson hardware
  --target-root DIR   Stage JetPack CUDA Ollama systemd units, manifests, and htp-box-ai overlay descriptor into DIR (non-root, offline-safe)
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --execute) DRY_RUN=false; shift ;;
        --target-root)
            TARGET_ROOT_DIR="${2:?missing directory after --target-root}"
            shift 2
            ;;
        --version)
            VERSION="${2:?missing version after --version}"
            shift 2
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

stage_jetson_overlay() {
    local target_dir="$1"
    local manifests_src="${REPO_ROOT}/manifests"

    if [[ ! -d "${manifests_src}" || ! -f "${FLAVORS_FILE}" || ! -f "${TOOLBOXES_FILE}" ]]; then
        echo "Missing required manifests in ${manifests_src}" >&2
        exit 1
    fi

    mkdir -p \
        "${target_dir}/etc/systemd/system" \
        "${target_dir}/etc/htp-os/toolboxes" \
        "${target_dir}/usr/share/htp-os/manifests"

    cp -a "${manifests_src}/." "${target_dir}/usr/share/htp-os/manifests/"

    cat > "${target_dir}/etc/htp-os/ollama-jetson.env" <<EOF
# Hack the Planet OS (htp-os) v${VERSION} — JetPack CUDA Ollama Environment
HTP_VERSION=${VERSION}
HTP_FLAVOR_ID=jetson-arm64
HTP_ARCH=arm64
HTP_BOOTLOADER=jetson-uefi
HTP_AI_TIER=jetson-cuda
JETPACK_CUDA=true
OLLAMA_HOST=127.0.0.1:11434
OLLAMA_MODELS=/var/lib/htp-os/models
OLLAMA_NUM_GPU=999
CUDA_VISIBLE_DEVICES=0
EOF

    cat > "${target_dir}/etc/systemd/system/htp-ollama-jetson.service" <<EOF
[Unit]
Description=Hack the Planet OS JetPack CUDA Ollama Service (v${VERSION})
After=network-online.target nvidia-persistenced.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/htp-os/ollama-jetson.env
ExecStart=/usr/local/bin/ollama serve
Restart=on-failure
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

    cat > "${target_dir}/etc/systemd/system/htp-jetson-ai-init.service" <<EOF
[Unit]
Description=Hack the Planet OS Jetson Edge AI Tier & htp-box-ai Bootstrap (v${VERSION})
After=htp-ollama-jetson.service
Requires=htp-ollama-jetson.service

[Service]
Type=oneshot
EnvironmentFile=/etc/htp-os/ollama-jetson.env
ExecStart=/usr/bin/env bash -c 'test -f /etc/nv_tegra_release && test -f /etc/htp-os/toolboxes/htp-box-ai.yaml'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

    python3 - "${FLAVORS_FILE}" "${TOOLBOXES_FILE}" "${VERSION}" "${target_dir}" <<'PY'
import pathlib
import sys
import yaml

flavors_path, toolboxes_path, version, target_root = sys.argv[1:5]
target = pathlib.Path(target_root)

with open(flavors_path, "r", encoding="utf-8") as fh:
    flavors_data = yaml.safe_load(fh)
with open(toolboxes_path, "r", encoding="utf-8") as fh:
    toolboxes_data = yaml.safe_load(fh)

flavor_cfg = flavors_data["flavors"]["jetson-arm64"]
box_cfg = toolboxes_data["toolboxes"]["htp-box-ai"]

env_lines = [
    "# Hack the Planet OS Jetson Overlay Descriptor",
    f"HTP_VERSION={version}",
    f"HTP_FLAVOR={flavor_cfg['tier']}",
    "HTP_FLAVOR_ID=jetson-arm64",
    f"HTP_ARCH={flavor_cfg['arch']}",
    f"HTP_FORMAT={flavor_cfg['format']}",
    f"HTP_BOOTLOADER={flavor_cfg['bootloader']}",
    "HTP_NVIDIA_DRIVER=true",
    'HTP_PREBAKED_TOOLBOXES="htp-box-ai"',
    'HTP_PREBAKED_AI_TIER="jetson-cuda"',
]
(target / "etc" / "htp-os" / "htp-flavor.env").write_text("\n".join(env_lines) + "\n", encoding="utf-8")

overlay_descriptor = {
    "version": version,
    "flavor": "jetson-arm64",
    "bootloader": flavor_cfg["bootloader"],
    "ai_tier": flavor_cfg["prebaked_ai_tier"],
    "jetpack_cuda": True,
    "nvidia_container_runtime": True,
    "systemd_units": [
        "htp-ollama-jetson.service",
        "htp-jetson-ai-init.service",
    ],
    "toolbox": {
        "name": "htp-box-ai",
        "image": box_cfg["image"],
        "containerfile": box_cfg["containerfile"],
        "platforms": box_cfg["platforms"],
        "gpu_passthrough": box_cfg["gpu_passthrough"],
        "host_network": box_cfg["host_network"],
        "exported_binaries": box_cfg["exported_binaries"],
        "description": box_cfg["description"],
    },
}
(target / "etc" / "htp-os" / "toolboxes" / "htp-box-ai.yaml").write_text(
    yaml.safe_dump(overlay_descriptor, sort_keys=False),
    encoding="utf-8",
)
PY

    echo "Staged Jetson arm64 overlay target root: ${target_dir}"
    echo "  - etc/systemd/system/htp-ollama-jetson.service (JetPack CUDA Ollama)"
    echo "  - etc/systemd/system/htp-jetson-ai-init.service"
    echo "  - etc/htp-os/ollama-jetson.env & etc/htp-os/htp-flavor.env"
    echo "  - etc/htp-os/toolboxes/htp-box-ai.yaml"
    echo "  - usr/share/htp-os/manifests/"
}

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi

echo "=== Hack the Planet OS Jetson Edge AI Overlay v${VERSION} ==="
echo "Flavor     : jetson-arm64 (arm64, jetson-uefi, JetPack CUDA)"
echo "Toolboxes  : htp-box-ai (CUDA passthrough)"
echo "AI Profile : jetson-cuda (7B-8B Q4_K_M local inference)"

if [[ -n "${TARGET_ROOT_DIR}" ]]; then
    stage_jetson_overlay "${TARGET_ROOT_DIR}"
fi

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

echo "Error: Live Jetson overlay provisioning requires root privileges on Jetson target." >&2
exit 1
