#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Raspberry Pi 5 (arm64) SD-Card Image (.img.xz) Builder

set -euo pipefail

# Default stays the source pin. HTP_VERSION or --version stamps a release tag.
VERSION="${HTP_VERSION:-0.0.1-alpha}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FLAVORS_FILE="${REPO_ROOT}/manifests/flavors.yaml"
TOOLBOXES_FILE="${REPO_ROOT}/manifests/toolboxes.yaml"

DRY_RUN=true
PREPARE_TREE_DIR=""

usage() {
    cat <<EOF
Hack the Planet OS Raspberry Pi 5 Builder v${VERSION}

Usage:
  build-rpi5.sh [--version VER] [--dry-run|--execute] [--prepare-tree DIR]

Options:
  --version VER        Product version stamped into the tree (default: HTP_VERSION, else 0.0.1-alpha)
  --dry-run            Print validated RPi5 build plan without building image (default)
  --execute            Assemble RPi5 arm64 image (requires root & arm64 image tooling)
  --prepare-tree DIR   Stage rpi-uboot config, manifests/, htp-flavor.env, and htp-box-{net,web} descriptors into DIR (non-root, offline-safe)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --execute) DRY_RUN=false; shift ;;
        --prepare-tree)
            PREPARE_TREE_DIR="${2:?missing directory after --prepare-tree}"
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

prepare_rpi5_tree() {
    local target_dir="$1"
    local manifests_src="${REPO_ROOT}/manifests"

    if [[ ! -d "${manifests_src}" || ! -f "${FLAVORS_FILE}" || ! -f "${TOOLBOXES_FILE}" ]]; then
        echo "Missing required manifests in ${manifests_src}" >&2
        exit 1
    fi

    mkdir -p \
        "${target_dir}/boot/firmware" \
        "${target_dir}/boot/uboot/extlinux" \
        "${target_dir}/manifests" \
        "${target_dir}/toolboxes" \
        "${target_dir}/rootfs/etc/htp-os/toolboxes" \
        "${target_dir}/rootfs/usr/share/htp-os/manifests"

    cp -a "${manifests_src}/." "${target_dir}/manifests/"
    cp -a "${manifests_src}/." "${target_dir}/rootfs/usr/share/htp-os/manifests/"

    cat > "${target_dir}/boot/firmware/config.txt" <<EOF
# Hack the Planet OS (htp-os) v${VERSION} — Raspberry Pi 5 (rpi5-arm64)
# Bootloader: rpi-uboot
arm_64bit=1
enable_uart=1
kernel=u-boot.bin
dtoverlay=vc4-kms-v3d
disable_overscan=1
EOF

    cat > "${target_dir}/boot/firmware/cmdline.txt" <<'EOF'
console=serial0,115200 console=tty1 root=LABEL=HTP_RPI5_ROOT rootfstype=ext4 fsck.repair=yes rootwait quiet
EOF

    cat > "${target_dir}/boot/uboot/extlinux/extlinux.conf" <<EOF
# Hack the Planet OS (htp-os) v${VERSION} — rpi-uboot extlinux configuration
TIMEOUT 30
DEFAULT htp-os-rpi5

LABEL htp-os-rpi5
    MENU LABEL Hack the Planet OS v${VERSION} (rpi5-arm64)
    KERNEL /Image
    INITRD /initrd.img
    FDTDIR /dtbs/
    APPEND console=ttyAMA0,115200 console=tty1 root=LABEL=HTP_RPI5_ROOT rw rootwait quiet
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

cfg = flavors_data["flavors"]["rpi5-arm64"]
boxes = cfg.get("prebaked_toolboxes", []) or []
ai_tier = cfg.get("prebaked_ai_tier") or "cpu-lite"
img_name = f"htp-os-{version}-rpi5-arm64.img.xz"
desc = str(cfg.get("description", "")).replace('"', '\\"')

env_lines = [
    "# Hack the Planet OS Raspberry Pi 5 Flavor Descriptor",
    f"HTP_VERSION={version}",
    "HTP_BASE_OS=pop-os-24.04",
    "HTP_CODENAME=noble",
    f"HTP_FLAVOR={cfg['tier']}",
    "HTP_FLAVOR_ID=rpi5-arm64",
    f"HTP_ARCH={cfg['arch']}",
    f"HTP_FORMAT={cfg['format']}",
    f"HTP_BOOTLOADER={cfg['bootloader']}",
    f"HTP_SIZE_BUDGET_GB={cfg['size_budget_gb']}",
    "HTP_NVIDIA_DRIVER=false",
    f'HTP_PREBAKED_TOOLBOXES="{",".join(boxes)}"',
    f'HTP_PREBAKED_AI_TIER="{ai_tier}"',
    f'HTP_IMG_NAME="{img_name}"',
    f'HTP_DESCRIPTION="{desc}"',
]
env_text = "\n".join(env_lines) + "\n"
(target / "htp-flavor.env").write_text(env_text, encoding="utf-8")
(target / "rootfs" / "etc" / "htp-os" / "htp-flavor.env").write_text(env_text, encoding="utf-8")

all_toolboxes = toolboxes_data.get("toolboxes", {})
for box_name in ("htp-box-net", "htp-box-web"):
    box_cfg = all_toolboxes[box_name]
    descriptor = {
        "version": version,
        "flavor": "rpi5-arm64",
        "name": box_name,
        "image": box_cfg["image"],
        "containerfile": box_cfg["containerfile"],
        "platforms": box_cfg["platforms"],
        "gpu_passthrough": box_cfg["gpu_passthrough"],
        "host_network": box_cfg["host_network"],
        "exported_binaries": box_cfg["exported_binaries"],
        "description": box_cfg["description"],
    }
    rendered = yaml.safe_dump(descriptor, sort_keys=False)
    (target / "toolboxes" / f"{box_name}.yaml").write_text(rendered, encoding="utf-8")
    (target / "rootfs" / "etc" / "htp-os" / "toolboxes" / f"{box_name}.yaml").write_text(rendered, encoding="utf-8")
PY

    echo "Staged Raspberry Pi 5 arm64 workspace: ${target_dir}"
    echo "  - boot/firmware/{config.txt,cmdline.txt} & boot/uboot/extlinux/extlinux.conf (rpi-uboot)"
    echo "  - manifests/ & rootfs/usr/share/htp-os/manifests/"
    echo "  - htp-flavor.env & rootfs/etc/htp-os/htp-flavor.env (rpi5-arm64)"
    echo "  - toolboxes/{htp-box-net,htp-box-web}.yaml"
}

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi

IMG_OUT="${REPO_ROOT}/build/out/htp-os-${VERSION}-rpi5-arm64.img.xz"
echo "=== Hack the Planet OS Raspberry Pi 5 Builder v${VERSION} ==="
echo "Flavor     : rpi5-arm64 (arm64, rpi-uboot)"
echo "Toolboxes  : htp-box-net, htp-box-web"
echo "AI Profile : cpu-lite (3B Q4 local model)"
echo "Artifact   : ${IMG_OUT}"

if [[ -n "${PREPARE_TREE_DIR}" ]]; then
    prepare_rpi5_tree "${PREPARE_TREE_DIR}"
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Assemble Ubuntu/Pop 24.04 arm64 rootfs + RPi5 kernel/firmware"
    echo "[DRY-RUN] Step 2: Provision native core + htp-box-net + htp-box-web + htp-eng/htp-mcp"
    echo "[DRY-RUN] Step 3: Write U-Boot/firmware boot partition and compress ${IMG_OUT}"
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: --execute requires root privileges for arm64 RPi5 disk image assembly." >&2
    exit 1
fi

for cmd in parted losetup mkfs.vfat mkfs.ext4 blkid xz; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Error: required tool '${cmd}' is not installed for RPi5 .img.xz assembly." >&2
        exit 1
    fi
done

OUT_DIR="${REPO_ROOT}/build/out"
mkdir -p "${OUT_DIR}"
WORK_DIR="${PREPARE_TREE_DIR:-${OUT_DIR}/rpi5-work-arm64}"
if [[ -z "${PREPARE_TREE_DIR}" ]]; then
    prepare_rpi5_tree "${WORK_DIR}"
fi

RAW_IMG="${WORK_DIR}/htp-rpi5-arm64-raw.img"
MNT_DIR="${WORK_DIR}/mnt"
LOOP_DEV=""
cleanup_rpi5() {
    set +e
    if mountpoint -q "${MNT_DIR}/boot/firmware" 2>/dev/null; then
        umount -lf "${MNT_DIR}/boot/firmware" 2>/dev/null || true
    fi
    if mountpoint -q "${MNT_DIR}" 2>/dev/null; then
        umount -lf "${MNT_DIR}" 2>/dev/null || true
    fi
    if [[ -n "${LOOP_DEV}" ]]; then
        losetup -d "${LOOP_DEV}" 2>/dev/null || true
    fi
}
trap cleanup_rpi5 EXIT

rm -f "${RAW_IMG}"
truncate -s 6G "${RAW_IMG}"
parted -s "${RAW_IMG}" \
    mklabel gpt \
    mkpart RPiBoot fat32 1MiB 513MiB \
    set 1 boot on \
    mkpart root ext4 513MiB 100%

LOOP_DEV="$(losetup -fP --show "${RAW_IMG}")"
partprobe "${LOOP_DEV}" >/dev/null 2>&1 || true
sleep 1

BOOT_PART="${LOOP_DEV}p1"
ROOT_PART="${LOOP_DEV}p2"
mkfs.vfat -F 32 -n HTP_BOOT "${BOOT_PART}" >/dev/null
mkfs.ext4 -F -L HTP_RPI5_ROOT "${ROOT_PART}" >/dev/null

mkdir -p "${MNT_DIR}"
mount "${ROOT_PART}" "${MNT_DIR}"
mkdir -p "${MNT_DIR}/boot/firmware"
mount "${BOOT_PART}" "${MNT_DIR}/boot/firmware"

"${REPO_ROOT}/build/scripts/assemble-rootfs.sh" \
    --rootfs "${MNT_DIR}" \
    --arch arm64 \
    --flavor rpi5-arm64 \
    --version "${VERSION}" \
    --staged-tree "${WORK_DIR}" \
    --headless \
    --execute

ROOT_UUID="$(blkid -s UUID -o value "${ROOT_PART}")"
BOOT_UUID="$(blkid -s UUID -o value "${BOOT_PART}")"
cat <<EOF > "${MNT_DIR}/etc/fstab"
UUID=${ROOT_UUID} / ext4 errors=remount-ro 0 1
UUID=${BOOT_UUID} /boot/firmware vfat defaults 0 2
EOF

mkdir -p "${MNT_DIR}/boot/firmware/extlinux"
cp "${WORK_DIR}/boot/firmware/config.txt" "${MNT_DIR}/boot/firmware/config.txt"
cp "${WORK_DIR}/boot/firmware/cmdline.txt" "${MNT_DIR}/boot/firmware/cmdline.txt"
cp "${WORK_DIR}/boot/uboot/extlinux/extlinux.conf" "${MNT_DIR}/boot/firmware/extlinux/extlinux.conf"

VMLINUZ="$(ls -1t "${MNT_DIR}"/boot/vmlinuz* | head -n 1)"
INITRD="$(ls -1t "${MNT_DIR}"/boot/initrd.img* | head -n 1)"
cp -L "${VMLINUZ}" "${MNT_DIR}/boot/firmware/Image"
cp -L "${INITRD}" "${MNT_DIR}/boot/firmware/initrd.img"

sync
umount "${MNT_DIR}/boot/firmware"
umount "${MNT_DIR}"
losetup -d "${LOOP_DEV}"
LOOP_DEV=""
trap - EXIT

echo "[build-rpi5] Compressing ${RAW_IMG} -> ${IMG_OUT}..."
xz -T0 -6 -c "${RAW_IMG}" > "${IMG_OUT}"
rm -f "${RAW_IMG}"
(cd "${OUT_DIR}" && sha256sum "$(basename "${IMG_OUT}")" > "$(basename "${IMG_OUT}").sha256")
echo "Built RPi5 image: ${IMG_OUT}"
