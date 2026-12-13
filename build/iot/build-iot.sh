#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Sub-1 GB Headless IoT Nano Builder (iot-arm64 .img.xz / iot-amd64 .iso)
# Stages non-root offline-safe headless IoT drop-box & Blue Team edge sensor trees.

set -euo pipefail

# Default stays the source pin. HTP_VERSION or --version stamps a release tag.
VERSION="${HTP_VERSION:-0.0.1-alpha}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FLAVORS_FILE="${REPO_ROOT}/manifests/flavors.yaml"
IOT_MANIFEST_FILE="${REPO_ROOT}/manifests/iot-nano.yaml"
TOOLBOXES_FILE="${REPO_ROOT}/manifests/toolboxes.yaml"

ARCH="arm64"
DRY_RUN=true
PREPARE_TREE_DIR=""

usage() {
    cat <<EOF
Hack the Planet OS Headless IoT Nano Builder v${VERSION}

Usage:
  build-iot.sh [--arch <arm64|amd64>] [--version VER] [--dry-run|--execute] [--prepare-tree DIR]

Options:
  --arch               Target architecture (arm64 -> iot-arm64 .img.xz, amd64 -> iot-amd64 .iso) [default: arm64]
  --version VER        Product version stamped into the tree (default: HTP_VERSION, else 0.0.1-alpha)
  --dry-run            Print validated headless IoT build plan without modifying host or building image (default)
  --execute            Assemble sub-1 GB headless IoT image (requires root & target image tooling)
  --prepare-tree DIR   Stage htp-flavor.env, manifests/iot-nano.yaml, boot/cmdline-headless.txt,
                       etc/systemd/system/htp-iot-sensor.service, etc/nftables.d/htp-iot-drop.nft,
                       and htp-box-iot descriptor into DIR (non-root, offline-safe)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="${2:?missing architecture after --arch}"
            shift 2
            ;;
        --version)
            VERSION="${2:?missing version after --version}"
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
        --prepare-tree)
            PREPARE_TREE_DIR="${2:?missing directory after --prepare-tree}"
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

case "${ARCH}" in
    arm64|amd64) ;;
    *)
        echo "Invalid --arch '${ARCH}' (expected arm64 or amd64)" >&2
        exit 2
        ;;
esac

FLAVOR_ID="iot-${ARCH}"

for req_file in "${FLAVORS_FILE}" "${IOT_MANIFEST_FILE}" "${TOOLBOXES_FILE}"; do
    if [[ ! -f "${req_file}" ]]; then
        echo "Missing required manifest: ${req_file}" >&2
        exit 1
    fi
done

FLAVOR_SUMMARY="$(python3 - "${FLAVORS_FILE}" "${IOT_MANIFEST_FILE}" "${FLAVOR_ID}" <<'PY'
import sys, yaml
flavors_path, iot_path, target = sys.argv[1:4]
flavors_doc = yaml.safe_load(open(flavors_path, "r", encoding="utf-8"))
iot_doc = yaml.safe_load(open(iot_path, "r", encoding="utf-8"))
flavors = flavors_doc.get("flavors", {})
if target not in flavors:
    sys.exit(1)
cfg = flavors[target]
budget_mb = iot_doc.get("size_budget_mb", 850)
print(
    f"flavor={target} tier={cfg['tier']} arch={cfg['arch']} format={cfg['format']} "
    f"bootloader={cfg['bootloader']} budget={cfg['size_budget_gb']}GB ({budget_mb}MB rootfs) "
    f"boxes={','.join(cfg.get('prebaked_toolboxes', []))} ai_tier={cfg.get('prebaked_ai_tier')}"
)
PY
)" || {
    echo "Flavor '${FLAVOR_ID}' not found in ${FLAVORS_FILE}" >&2
    exit 1
}

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi

if [[ "${ARCH}" == "arm64" ]]; then
    ARTIFACT_NAME="htp-os-${VERSION}-iot-arm64.img.xz"
    HEADLESS_CMDLINE="console=ttyAMA0,115200 console=ttyS0,115200 root=LABEL=HTP_IOT_ROOT rootfstype=ext4 fsck.repair=yes rootwait systemd.unit=multi-user.target net.ifnames=0 quiet"
else
    ARTIFACT_NAME="htp-os-${VERSION}-iot-amd64.iso"
    HEADLESS_CMDLINE="console=ttyS0,115200 console=tty0 root=LABEL=HTP_IOT_ROOT ro systemd.unit=multi-user.target net.ifnames=0 quiet"
fi

prepare_iot_tree() {
    local target_dir="$1"
    local manifests_src="${REPO_ROOT}/manifests"

    mkdir -p \
        "${target_dir}/boot" \
        "${target_dir}/manifests" \
        "${target_dir}/toolboxes" \
        "${target_dir}/etc/systemd/system" \
        "${target_dir}/etc/nftables.d" \
        "${target_dir}/etc/htp-os/toolboxes" \
        "${target_dir}/rootfs/etc/systemd/system" \
        "${target_dir}/rootfs/etc/nftables.d" \
        "${target_dir}/rootfs/etc/htp-os/toolboxes" \
        "${target_dir}/rootfs/usr/share/htp-os/manifests"

    cp -a "${manifests_src}/." "${target_dir}/manifests/"
    cp -a "${manifests_src}/." "${target_dir}/rootfs/usr/share/htp-os/manifests/"

    cat > "${target_dir}/boot/cmdline-headless.txt" <<EOF
${HEADLESS_CMDLINE}
EOF

    cat > "${target_dir}/etc/systemd/system/htp-iot-sensor.service" <<EOF
# Hack the Planet OS (htp-os) v${VERSION} — Headless IoT Sensor & Drop-Box Service (${FLAVOR_ID})
[Unit]
Description=Hack the Planet OS Headless IoT Sensor Service (${FLAVOR_ID} v${VERSION})
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
Environment=HTP_IOT_FLAVOR=${FLAVOR_ID}
Environment=HTP_IOT_MODE=blue-sensor
ExecStart=/usr/local/bin/htp-iot bus-check --json
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
EOF
    cp -a "${target_dir}/etc/systemd/system/htp-iot-sensor.service" \
        "${target_dir}/rootfs/etc/systemd/system/htp-iot-sensor.service"

    cat > "${target_dir}/etc/nftables.d/htp-iot-drop.nft" <<EOF
#!/usr/sbin/nft -f
# Hack the Planet OS (htp-os) v${VERSION} — Headless IoT Drop-Box & Edge Sensor Firewall Policy (${FLAVOR_ID})

table inet htp_iot_drop {
    chain input {
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        tcp dport 22 accept comment "Allow MCP-over-SSH / management access"
        udp dport 51820 accept comment "Allow WireGuard sensor tunnel"
        icmp type echo-request limit rate 5/second accept
        icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
        log prefix "HTP-IOT-INPUT-DROP: " drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF
    cp -a "${target_dir}/etc/nftables.d/htp-iot-drop.nft" \
        "${target_dir}/rootfs/etc/nftables.d/htp-iot-drop.nft"

    python3 - "${FLAVORS_FILE}" "${IOT_MANIFEST_FILE}" "${TOOLBOXES_FILE}" "${VERSION}" "${FLAVOR_ID}" "${ARTIFACT_NAME}" "${target_dir}" <<'PY'
import pathlib
import sys
import yaml

flavors_path, iot_path, toolboxes_path, version, flavor_id, artifact_name, target_root = sys.argv[1:8]
target = pathlib.Path(target_root)

flavors_data = yaml.safe_load(open(flavors_path, "r", encoding="utf-8"))
iot_data = yaml.safe_load(open(iot_path, "r", encoding="utf-8"))
toolboxes_data = yaml.safe_load(open(toolboxes_path, "r", encoding="utf-8"))

cfg = flavors_data["flavors"][flavor_id]
boxes = cfg.get("prebaked_toolboxes", []) or []
ai_tier = cfg.get("prebaked_ai_tier") or "edge-nano"
desc = str(cfg.get("description", "")).replace('"', '\\"')

env_lines = [
    "# Hack the Planet OS Headless IoT Nano Flavor Descriptor",
    f"HTP_VERSION={version}",
    "HTP_BASE_OS=pop-os-24.04-headless",
    "HTP_CODENAME=noble",
    f"HTP_FLAVOR={cfg['tier']}",
    f"HTP_FLAVOR_ID={flavor_id}",
    f"HTP_ARCH={cfg['arch']}",
    f"HTP_FORMAT={cfg['format']}",
    f"HTP_BOOTLOADER={cfg['bootloader']}",
    f"HTP_DESKTOP_ENVIRONMENT={iot_data.get('desktop_environment', 'none (headless)')}",
    f"HTP_SIZE_BUDGET_GB={cfg['size_budget_gb']}",
    f"HTP_SIZE_BUDGET_MB={iot_data.get('size_budget_mb', 850)}",
    "HTP_NVIDIA_DRIVER=false",
    f'HTP_PREBAKED_TOOLBOXES="{",".join(boxes)}"',
    f'HTP_PREBAKED_AI_TIER="{ai_tier}"',
    f'HTP_ARTIFACT_NAME="{artifact_name}"',
    f'HTP_DESCRIPTION="{desc}"',
]
env_text = "\n".join(env_lines) + "\n"
(target / "htp-flavor.env").write_text(env_text, encoding="utf-8")
(target / "rootfs" / "etc" / "htp-os" / "htp-flavor.env").write_text(env_text, encoding="utf-8")

box_cfg = toolboxes_data["toolboxes"]["htp-box-iot"]
descriptor = {
    "version": version,
    "flavor": flavor_id,
    "tier": cfg["tier"],
    "name": "htp-box-iot",
    "image": box_cfg["image"],
    "containerfile": box_cfg["containerfile"],
    "platforms": box_cfg["platforms"],
    "gpu_passthrough": box_cfg["gpu_passthrough"],
    "host_network": box_cfg["host_network"],
    "exported_binaries": box_cfg["exported_binaries"],
    "description": box_cfg["description"],
}
rendered = yaml.safe_dump(descriptor, sort_keys=False)
(target / "toolboxes" / "htp-box-iot.yaml").write_text(rendered, encoding="utf-8")
(target / "etc" / "htp-os" / "toolboxes" / "htp-box-iot.yaml").write_text(rendered, encoding="utf-8")
(target / "rootfs" / "etc" / "htp-os" / "toolboxes" / "htp-box-iot.yaml").write_text(rendered, encoding="utf-8")
PY

    echo "Staged headless IoT workspace (${FLAVOR_ID}): ${target_dir}"
    echo "  - htp-flavor.env & rootfs/etc/htp-os/htp-flavor.env"
    echo "  - manifests/iot-nano.yaml & rootfs/usr/share/htp-os/manifests/iot-nano.yaml"
    echo "  - boot/cmdline-headless.txt"
    echo "  - etc/systemd/system/htp-iot-sensor.service"
    echo "  - etc/nftables.d/htp-iot-drop.nft"
    echo "  - toolboxes/htp-box-iot.yaml & etc/htp-os/toolboxes/htp-box-iot.yaml"
}

OUT_PATH="${REPO_ROOT}/build/out/${ARTIFACT_NAME}"
echo "=== Hack the Planet OS Headless IoT Nano Builder v${VERSION} ==="
echo "Profile    : ${FLAVOR_SUMMARY}"
echo "Desktop    : none (headless)"
echo "Toolboxes  : htp-box-iot"
echo "AI Tier    : edge-nano (qwen2.5:0.5b-instruct-q4_K_M / MCP-over-SSH)"
echo "Artifact   : ${OUT_PATH}"

if [[ -n "${PREPARE_TREE_DIR}" ]]; then
    prepare_iot_tree "${PREPARE_TREE_DIR}"
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Assemble ultra-lean headless ${ARCH} rootfs (< 900 MB, zero desktop)"
    echo "[DRY-RUN] Step 2: Install manifests/iot-nano.yaml packages + htp-iot CLI + htp-box-iot OCI container"
    echo "[DRY-RUN] Step 3: Apply htp-iot-sensor.service, htp-iot-drop.nft, and boot/cmdline-headless.txt"
    echo "[DRY-RUN] Step 4: Emit ${OUT_PATH} + SHA256SUMS"
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: --execute requires root privileges for headless IoT image assembly." >&2
    exit 1
fi

OUT_DIR="${REPO_ROOT}/build/out"
mkdir -p "${OUT_DIR}"
WORK_DIR="${PREPARE_TREE_DIR:-${OUT_DIR}/iot-work-${ARCH}}"
if [[ -z "${PREPARE_TREE_DIR}" ]]; then
    prepare_iot_tree "${WORK_DIR}"
fi

if [[ "${ARCH}" == "arm64" ]]; then
    for cmd in parted losetup mkfs.vfat mkfs.ext4 blkid xz; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            echo "Error: required tool '${cmd}' is not installed for iot-arm64 image assembly." >&2
            exit 1
        fi
    done

    RAW_IMG="${WORK_DIR}/htp-iot-arm64-raw.img"
    MNT_DIR="${WORK_DIR}/mnt"
    LOOP_DEV=""
    cleanup_iot() {
        set +e
        if mountpoint -q "${MNT_DIR}/boot/efi" 2>/dev/null; then
            umount -lf "${MNT_DIR}/boot/efi" 2>/dev/null || true
        fi
        if mountpoint -q "${MNT_DIR}" 2>/dev/null; then
            umount -lf "${MNT_DIR}" 2>/dev/null || true
        fi
        if [[ -n "${LOOP_DEV}" ]]; then
            losetup -d "${LOOP_DEV}" 2>/dev/null || true
        fi
    }
    trap cleanup_iot EXIT

    rm -f "${RAW_IMG}"
    truncate -s 3G "${RAW_IMG}"
    parted -s "${RAW_IMG}" \
        mklabel gpt \
        mkpart ESP fat32 1MiB 257MiB \
        set 1 esp on \
        mkpart root ext4 257MiB 100%

    LOOP_DEV="$(losetup -fP --show "${RAW_IMG}")"
    partprobe "${LOOP_DEV}" >/dev/null 2>&1 || true
    sleep 1

    BOOT_PART="${LOOP_DEV}p1"
    ROOT_PART="${LOOP_DEV}p2"
    mkfs.vfat -F 32 -n HTP_IOTBOOT "${BOOT_PART}" >/dev/null
    mkfs.ext4 -F -L HTP_IOT_ROOT "${ROOT_PART}" >/dev/null

    mkdir -p "${MNT_DIR}"
    mount "${ROOT_PART}" "${MNT_DIR}"
    mkdir -p "${MNT_DIR}/boot/efi"
    mount "${BOOT_PART}" "${MNT_DIR}/boot/efi"

    "${REPO_ROOT}/build/scripts/assemble-rootfs.sh" \
        --rootfs "${MNT_DIR}" \
        --arch arm64 \
        --flavor "${FLAVOR_ID}" \
        --version "${VERSION}" \
        --staged-tree "${WORK_DIR}" \
        --headless \
        --execute

    mkdir -p "${MNT_DIR}/etc/systemd/system/multi-user.target.wants"
    ln -sf /etc/systemd/system/htp-iot-sensor.service \
        "${MNT_DIR}/etc/systemd/system/multi-user.target.wants/htp-iot-sensor.service"

    ROOT_UUID="$(blkid -s UUID -o value "${ROOT_PART}")"
    BOOT_UUID="$(blkid -s UUID -o value "${BOOT_PART}")"
    cat <<EOF > "${MNT_DIR}/etc/fstab"
UUID=${ROOT_UUID} / ext4 errors=remount-ro 0 1
UUID=${BOOT_UUID} /boot/efi vfat umask=0077 0 1
EOF

    VMLINUZ="$(ls -1t "${MNT_DIR}"/boot/vmlinuz* | head -n 1)"
    INITRD="$(ls -1t "${MNT_DIR}"/boot/initrd.img* | head -n 1)"
    EFI_SRC="${MNT_DIR}/usr/lib/systemd/boot/efi/systemd-bootaa64.efi"
    if [[ ! -f "${EFI_SRC}" ]]; then
        echo "Error: missing systemd-bootaa64.efi at ${EFI_SRC}" >&2
        exit 1
    fi

    mkdir -p "${MNT_DIR}/boot/efi/EFI/BOOT" "${MNT_DIR}/boot/efi/loader/entries" "${MNT_DIR}/boot/efi/htp-os"
    cp "${EFI_SRC}" "${MNT_DIR}/boot/efi/EFI/BOOT/BOOTAA64.EFI"
    cp -L "${VMLINUZ}" "${MNT_DIR}/boot/efi/htp-os/vmlinuz"
    cp -L "${INITRD}" "${MNT_DIR}/boot/efi/htp-os/initrd.img"
    cp "${WORK_DIR}/boot/cmdline-headless.txt" "${MNT_DIR}/boot/efi/cmdline-headless.txt"

    cat <<'EOF' > "${MNT_DIR}/boot/efi/loader/loader.conf"
default htp-iot.conf
timeout 2
editor no
EOF
    cat <<EOF > "${MNT_DIR}/boot/efi/loader/entries/htp-iot.conf"
title   Hack the Planet OS IoT Nano v${VERSION} (${FLAVOR_ID})
linux   /htp-os/vmlinuz
initrd  /htp-os/initrd.img
options ${HEADLESS_CMDLINE}
EOF

    sync
    umount "${MNT_DIR}/boot/efi"
    umount "${MNT_DIR}"
    losetup -d "${LOOP_DEV}"
    LOOP_DEV=""
    trap - EXIT

    echo "[build-iot] Compressing ${RAW_IMG} -> ${OUT_PATH}..."
    xz -T0 -6 -c "${RAW_IMG}" > "${OUT_PATH}"
    rm -f "${RAW_IMG}"
else
    for cmd in mksquashfs xorriso mkfs.vfat mmd mcopy; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            echo "Error: required tool '${cmd}' is not installed for iot-amd64 ISO assembly." >&2
            exit 1
        fi
    done

    ROOTFS_DIR="${WORK_DIR}/live-rootfs"
    ISO_STAGE="${WORK_DIR}/iso"

    "${REPO_ROOT}/build/scripts/assemble-rootfs.sh" \
        --rootfs "${ROOTFS_DIR}" \
        --arch amd64 \
        --flavor "${FLAVOR_ID}" \
        --version "${VERSION}" \
        --staged-tree "${WORK_DIR}" \
        --headless \
        --live \
        --execute

    mkdir -p "${ROOTFS_DIR}/etc/systemd/system/multi-user.target.wants"
    ln -sf /etc/systemd/system/htp-iot-sensor.service \
        "${ROOTFS_DIR}/etc/systemd/system/multi-user.target.wants/htp-iot-sensor.service"

    rm -rf "${ISO_STAGE}"
    mkdir -p "${ISO_STAGE}/casper" "${ISO_STAGE}/boot" "${ISO_STAGE}/EFI/BOOT" "${ISO_STAGE}/loader/entries"

    VMLINUZ="$(ls -1t "${ROOTFS_DIR}"/boot/vmlinuz* | head -n 1)"
    INITRD="$(ls -1t "${ROOTFS_DIR}"/boot/initrd.img* | head -n 1)"
    cp -L "${VMLINUZ}" "${ISO_STAGE}/casper/vmlinuz"
    cp -L "${INITRD}" "${ISO_STAGE}/casper/initrd"

    mksquashfs "${ROOTFS_DIR}" "${ISO_STAGE}/casper/filesystem.squashfs" -comp xz -noappend -e boot
    du -sx --block-size=1 "${ROOTFS_DIR}" | awk '{print $1}' > "${ISO_STAGE}/casper/filesystem.size"

    EFI_SRC="${ROOTFS_DIR}/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    if [[ ! -f "${EFI_SRC}" ]]; then
        echo "Error: missing systemd-bootx64.efi at ${EFI_SRC}" >&2
        exit 1
    fi
    cp "${EFI_SRC}" "${ISO_STAGE}/EFI/BOOT/BOOTX64.EFI"

    cat <<'EOF' > "${ISO_STAGE}/loader/loader.conf"
default htp-iot-live.conf
timeout 3
editor no
EOF
    cat <<EOF > "${ISO_STAGE}/loader/entries/htp-iot-live.conf"
title   Hack the Planet OS IoT Nano v${VERSION} (${FLAVOR_ID})
linux   /casper/vmlinuz
initrd  /casper/initrd
options boot=casper systemd.unit=multi-user.target net.ifnames=0 console=ttyS0,115200 console=tty0 quiet ---
EOF

    BOOT_MB="$(du -sm "${ISO_STAGE}/casper/vmlinuz" "${ISO_STAGE}/casper/initrd" | awk '{s+=$1} END {print s+64}')"
    if [[ "${BOOT_MB}" -lt 256 ]]; then
        BOOT_MB=256
    fi
    EFI_IMG="${ISO_STAGE}/boot/efiboot.img"
    dd if=/dev/zero of="${EFI_IMG}" bs=1M count="${BOOT_MB}" status=none
    mkfs.vfat -F 32 "${EFI_IMG}" >/dev/null
    mmd -i "${EFI_IMG}" ::/EFI ::/EFI/BOOT ::/loader ::/loader/entries ::/casper
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/loader/loader.conf" ::/loader/loader.conf
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/loader/entries/htp-iot-live.conf" ::/loader/entries/htp-iot-live.conf
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/casper/vmlinuz" ::/casper/vmlinuz
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/casper/initrd" ::/casper/initrd

    xorriso -as mkisofs \
        -r \
        -V "HTP-IOT-${VERSION}" \
        -o "${OUT_PATH}" \
        -J -joliet-long \
        -e boot/efiboot.img \
        -no-emul-boot \
        -isohybrid-gpt-basdat \
        "${ISO_STAGE}"
fi

(cd "${OUT_DIR}" && sha256sum "$(basename "${OUT_PATH}")" > "$(basename "${OUT_PATH}").sha256")
echo "Built IoT Nano artifact: ${OUT_PATH}"
