#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Dual-Track Pop!_OS 24.04 (noble) systemd-boot + kernelstub ISO Builder Skeleton
# Reads manifests/flavors.yaml and constructs 'core', 'full', or 'system76' ISOs for amd64/amd64-nvidia/arm64.

set -euo pipefail

# Default stays the source pin. HTP_VERSION or --version stamps a release tag.
VERSION="${HTP_VERSION:-0.0.1-alpha}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FLAVORS_FILE="${REPO_ROOT}/manifests/flavors.yaml"

FLAVOR="core"
ARCH="amd64"
BACKEND="debootstrap"
TOOL_PROFILE_OVERRIDE=""
DRY_RUN=true
PREPARE_TREE_DIR=""

usage() {
    cat <<EOF
Hack the Planet OS ISO Builder v${VERSION}

Usage:
  build-iso.sh --flavor <core|full|system76> --arch <amd64|amd64-nvidia|arm64> [--version VER] [--tool-profile <top25|default|large|arsenal>] [--backend <debootstrap|live-build>] [--dry-run|--execute] [--prepare-tree DIR]

Options:
  --flavor             ISO flavor tier (core ~4.5 GB, full ~11-12 GB air-gap ready, system76 ~11.6-12.4 GB System76-tuned)
  --arch               Target architecture profile (amd64, amd64-nvidia, arm64)
  --version VER        Product version stamped into the tree (default: HTP_VERSION, else 0.0.1-alpha)
  --tool-profile       Override flavor tool profile (top25, default, large, arsenal)
  --backend BACKEND    ISO assembly backend (debootstrap [default] or live-build)
  --dry-run            Print validated build plan without invoking live-build (default)
  --execute            Run ISO assembly (--backend debootstrap or live-build) (requires root)
  --prepare-tree DIR   Stage a complete Pop!_OS 24.04 live-build workspace into DIR (non-root, offline-safe)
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
        --version)
            VERSION="${2:?missing version after --version}"
            shift 2
            ;;
        --tool-profile)
            TOOL_PROFILE_OVERRIDE="${2:?missing tool profile}"
            shift 2
            ;;
        --backend)
            BACKEND="${2:?missing backend after --backend}"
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

case "${FLAVOR}" in
    core|full|system76) ;;
    *) echo "Invalid --flavor '${FLAVOR}' (expected core, full, or system76)" >&2; exit 2 ;;
esac

case "${ARCH}" in
    amd64|amd64-nvidia|arm64) ;;
    *) echo "Invalid --arch '${ARCH}' (expected amd64, amd64-nvidia, or arm64)" >&2; exit 2 ;;
esac

case "${BACKEND}" in
    debootstrap|live-build) ;;
    *) echo "Invalid --backend '${BACKEND}' (expected debootstrap or live-build)" >&2; exit 2 ;;
esac

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi
export HTP_VERSION="${VERSION}"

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

prepare_live_build_tree() {
    local target_dir="$1"
    local lb_src="${REPO_ROOT}/build/iso/live-build-config"
    local manifests_src="${REPO_ROOT}/manifests"
    local schemas_src="${REPO_ROOT}/schemas"
    local theme_src="${REPO_ROOT}/cosmic/theme"
    local plymouth_src="${REPO_ROOT}/cosmic/plymouth"
    local greeter_src="${REPO_ROOT}/cosmic/greeter"
    local pqc_src="${REPO_ROOT}/cosmic/pqc"
    local system76_src="${REPO_ROOT}/cosmic/system76"

    for req_dir in "${lb_src}" "${manifests_src}" "${schemas_src}" "${theme_src}" "${plymouth_src}" "${greeter_src}" "${pqc_src}"; do
        if [[ ! -d "${req_dir}" ]]; then
            echo "Missing required staging source directory: ${req_dir}" >&2
            exit 1
        fi
    done

    mkdir -p \
        "${target_dir}/config/includes.chroot/etc/htp-os" \
        "${target_dir}/config/includes.chroot/usr/share/htp-os/manifests" \
        "${target_dir}/config/includes.chroot/usr/share/htp-os/schemas" \
        "${target_dir}/config/includes.chroot/usr/share/htp-os/theme" \
        "${target_dir}/config/includes.chroot/usr/share/htp-os/greeter" \
        "${target_dir}/config/includes.chroot/usr/share/htp-os/pqc" \
        "${target_dir}/config/includes.chroot/usr/share/plymouth/themes" \
        "${target_dir}/manifests" \
        "${target_dir}/schemas" \
        "${target_dir}/cosmic/theme" \
        "${target_dir}/cosmic/plymouth" \
        "${target_dir}/cosmic/greeter" \
        "${target_dir}/cosmic/pqc"

    cp -a "${lb_src}/." "${target_dir}/config/"
    chmod +x "${target_dir}/config/hooks/normal/"*.hook.chroot

    cp -a "${manifests_src}/." "${target_dir}/manifests/"
    cp -a "${manifests_src}/." "${target_dir}/config/includes.chroot/usr/share/htp-os/manifests/"

    cp -a "${schemas_src}/." "${target_dir}/schemas/"
    cp -a "${schemas_src}/." "${target_dir}/config/includes.chroot/usr/share/htp-os/schemas/"

    cp -a "${theme_src}/." "${target_dir}/cosmic/theme/"
    cp -a "${theme_src}/." "${target_dir}/config/includes.chroot/usr/share/htp-os/theme/"

    cp -a "${plymouth_src}/." "${target_dir}/cosmic/plymouth/"
    cp -a "${plymouth_src}/." "${target_dir}/config/includes.chroot/usr/share/plymouth/themes/"

    cp -a "${greeter_src}/." "${target_dir}/cosmic/greeter/"
    cp -a "${greeter_src}/." "${target_dir}/config/includes.chroot/usr/share/htp-os/greeter/"

    cp -a "${pqc_src}/." "${target_dir}/cosmic/pqc/"
    cp -a "${pqc_src}/." "${target_dir}/config/includes.chroot/usr/share/htp-os/pqc/"

    if [[ -d "${system76_src}" ]]; then
        mkdir -p \
            "${target_dir}/cosmic/system76" \
            "${target_dir}/config/includes.chroot/usr/share/htp-os/system76"
        cp -a "${system76_src}/." "${target_dir}/cosmic/system76/"
        cp -a "${system76_src}/." "${target_dir}/config/includes.chroot/usr/share/htp-os/system76/"
    fi

    python3 - "${FLAVORS_FILE}" "${FLAVOR_ID}" "${FLAVOR}" "${ARCH}" "${VERSION}" "${ISO_NAME}" "${target_dir}/htp-flavor.env" "${TOOL_PROFILE_OVERRIDE}" <<'PY'
import sys
import yaml

flavors_path, flavor_id, flavor_tier, target_arch, version, iso_name, env_path, tool_profile_override = sys.argv[1:9]
with open(flavors_path, "r", encoding="utf-8") as fh:
    data = yaml.safe_load(fh)

cfg = data["flavors"][flavor_id]
boxes = ",".join(cfg.get("prebaked_toolboxes", []) or [])
wordlists = ",".join(cfg.get("prebaked_wordlists", []) or [])
tool_profile = tool_profile_override or cfg.get("tool_profile") or ("large" if flavor_tier in ("full", "system76") else "default")
lazy_shims = "true" if cfg.get("lazy_arsenal_shims", True) else "false"
ai_tier = cfg.get("prebaked_ai_tier") or "on-demand"
nvidia = "true" if cfg.get("nvidia_driver") else "false"
s76_drivers = "true" if cfg.get("system76_drivers") else "false"
desc = str(cfg.get("description", "")).replace('"', '\\"')

lines = [
    "# Hack the Planet OS live-build Flavor Descriptor",
    f"HTP_VERSION={version}",
    "HTP_BASE_OS=pop-os-24.04",
    "HTP_CODENAME=noble",
    f"HTP_FLAVOR={flavor_tier}",
    f"HTP_FLAVOR_ID={flavor_id}",
    f"HTP_ARCH={cfg['arch']}",
    f"HTP_TARGET_ARCH={target_arch}",
    f"HTP_TIER={cfg['tier']}",
    f"HTP_FORMAT={cfg['format']}",
    f"HTP_BOOTLOADER={cfg['bootloader']}",
    f"HTP_SIZE_BUDGET_GB={cfg['size_budget_gb']}",
    f"HTP_NVIDIA_DRIVER={nvidia}",
    f"HTP_SYSTEM76_DRIVERS={s76_drivers}",
    "HTP_PQC_MANDATORY=true",
    "HTP_ALLOW_DOWNGRADE=false",
    f"HTP_TOOL_PROFILE={tool_profile}",
    f"HTP_LAZY_ARSENAL_SHIMS={lazy_shims}",
    f'HTP_PREBAKED_WORDLISTS="{wordlists}"',
    f'HTP_PREBAKED_TOOLBOXES="{boxes}"',
    f'HTP_PREBAKED_AI_TIER="{ai_tier}"',
    f'HTP_ISO_NAME="{iso_name}"',
    f'HTP_DESCRIPTION="{desc}"',
]
with open(env_path, "w", encoding="utf-8") as out:
    out.write("\n".join(lines) + "\n")
PY

    cp -a "${target_dir}/htp-flavor.env" "${target_dir}/config/includes.chroot/etc/htp-os/htp-flavor.env"

    echo "Staged Pop!_OS 24.04 live-build workspace: ${target_dir}"
    echo "  - config/ (bootloaders, hooks, package-lists, includes.chroot)"
    echo "  - manifests/ & schemas/"
    echo "  - cosmic/{theme,plymouth,greeter,pqc}"
    echo "  - Mandatory Quantum-First PQC (LUKS2 XTS-512 + Argon2id + ML-KEM-1024, zero downgrade)"
    if [[ -d "${system76_src}" ]]; then
        echo "  - cosmic/system76 (System76 DKMS, modprobe, udev & scheduler configs)"
    fi
    echo "  - htp-flavor.env (${FLAVOR_ID})"
}

echo "=== Hack the Planet OS ISO Pipeline v${VERSION} ==="
echo "Profile : ${FLAVOR_SUMMARY}"
echo "Output  : ${OUT_DIR}/${ISO_NAME}"
echo "Backend : ${BACKEND}"
echo "Boot    : UEFI systemd-boot + kernelstub (Pop!_OS 24.04 noble base)"

if [[ -n "${PREPARE_TREE_DIR}" ]]; then
    prepare_live_build_tree "${PREPARE_TREE_DIR}"
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Bootstrap Pop!_OS 24.04 (noble) chroot via ${BACKEND} + APT/Flatpak policy (no Snap)"
    echo "[DRY-RUN] Step 2: Run htp-setup manifest provisioning inside chroot (${FLAVOR_ID})"
    if [[ "${FLAVOR}" == "system76" ]]; then
        echo "[DRY-RUN] Step 2b: Apply System76 DKMS/ACPI/IO drivers, power profiles & scheduler /etc configs"
    fi
    if [[ "${FLAVOR}" == "full" || "${FLAVOR}" == "system76" ]]; then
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

LIVE_BUILD_WORK_DIR="${PREPARE_TREE_DIR:-${OUT_DIR}/live-build-${FLAVOR_ID}}"
if [[ -z "${PREPARE_TREE_DIR}" ]]; then
    prepare_live_build_tree "${LIVE_BUILD_WORK_DIR}"
fi

case "${ARCH}" in
    amd64|amd64-nvidia) LB_ARCH="amd64" ;;
    arm64) LB_ARCH="arm64" ;;
esac

mkdir -p "${OUT_DIR}"

if [[ "${BACKEND}" == "live-build" ]]; then
    if ! command -v lb >/dev/null 2>&1; then
        echo "Error: 'lb' (live-build) is required for --backend live-build on Pop!_OS 24.04." >&2
        exit 1
    fi

    echo "Running live-build (lb config + lb build) in ${LIVE_BUILD_WORK_DIR} (arch=${LB_ARCH})..."
    (
        cd "${LIVE_BUILD_WORK_DIR}"
        lb config \
            --distribution noble \
            --architectures "${LB_ARCH}" \
            --archive-areas "main restricted universe multiverse" \
            --bootloaders "systemd-boot" \
            --debian-installer none \
            --iso-application "Hack the Planet OS" \
            --iso-publisher "Hack the Planet OS (${VERSION})" \
            --iso-volume "HTP-OS-${VERSION}"
        lb build
    )

    BUILT_ISO=""
    for candidate in \
        "${LIVE_BUILD_WORK_DIR}/live-image-${LB_ARCH}.hybrid.iso" \
        "${LIVE_BUILD_WORK_DIR}/binary.hybrid.iso"; do
        if [[ -f "${candidate}" ]]; then
            BUILT_ISO="${candidate}"
            break
        fi
    done

    if [[ -z "${BUILT_ISO}" ]]; then
        echo "Error: lb build completed without producing a hybrid ISO in ${LIVE_BUILD_WORK_DIR}" >&2
        exit 1
    fi

    mv -f "${BUILT_ISO}" "${OUT_DIR}/${ISO_NAME}"
else
    for cmd in mksquashfs xorriso mkfs.vfat mmd mcopy; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            echo "Error: required tool '${cmd}' is not installed for debootstrap ISO assembly." >&2
            exit 1
        fi
    done

    ROOTFS_DIR="${LIVE_BUILD_WORK_DIR}/rootfs"
    ISO_STAGE="${LIVE_BUILD_WORK_DIR}/iso"

    "${REPO_ROOT}/build/scripts/assemble-rootfs.sh" \
        --rootfs "${ROOTFS_DIR}" \
        --arch "${LB_ARCH}" \
        --flavor "${FLAVOR_ID}" \
        --version "${VERSION}" \
        --staged-tree "${LIVE_BUILD_WORK_DIR}" \
        --desktop \
        --live \
        --execute

    rm -rf "${ISO_STAGE}"
    mkdir -p "${ISO_STAGE}/casper" "${ISO_STAGE}/boot" "${ISO_STAGE}/EFI/BOOT" "${ISO_STAGE}/loader/entries"

    VMLINUZ="$(ls -1t "${ROOTFS_DIR}"/boot/vmlinuz* 2>/dev/null | head -n 1 || true)"
    INITRD="$(ls -1t "${ROOTFS_DIR}"/boot/initrd.img* 2>/dev/null | head -n 1 || true)"
    if [[ -z "${VMLINUZ}" || -z "${INITRD}" ]]; then
        echo "Error: missing kernel or initrd in ${ROOTFS_DIR}/boot" >&2
        exit 1
    fi
    cp -L "${VMLINUZ}" "${ISO_STAGE}/casper/vmlinuz"
    cp -L "${INITRD}" "${ISO_STAGE}/casper/initrd"

    echo "Creating live squashfs filesystem..."
    mksquashfs "${ROOTFS_DIR}" "${ISO_STAGE}/casper/filesystem.squashfs" \
        -comp xz -noappend -e boot
    du -sx --block-size=1 "${ROOTFS_DIR}" | awk '{print $1}' > "${ISO_STAGE}/casper/filesystem.size"

    if [[ "${LB_ARCH}" == "amd64" ]]; then
        EFI_SRC="${ROOTFS_DIR}/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
        EFI_DST="BOOTX64.EFI"
    else
        EFI_SRC="${ROOTFS_DIR}/usr/lib/systemd/boot/efi/systemd-bootaa64.efi"
        EFI_DST="BOOTAA64.EFI"
    fi
    if [[ ! -f "${EFI_SRC}" ]]; then
        echo "Error: missing systemd-boot EFI binary at ${EFI_SRC}" >&2
        exit 1
    fi
    cp "${EFI_SRC}" "${ISO_STAGE}/EFI/BOOT/${EFI_DST}"

    cat <<EOF > "${ISO_STAGE}/loader/loader.conf"
default htp-os-live.conf
timeout 5
editor no
EOF
    cat <<EOF > "${ISO_STAGE}/loader/entries/htp-os-live.conf"
title   Hack the Planet OS v${VERSION} (${FLAVOR_ID})
linux   /casper/vmlinuz
initrd  /casper/initrd
options boot=casper console=ttyS0,115200 console=tty0 quiet splash ---
EOF

    BOOT_MB="$(du -sm "${ISO_STAGE}/casper/vmlinuz" "${ISO_STAGE}/casper/initrd" | awk '{s+=$1} END {print s+64}')"
    if [[ "${BOOT_MB}" -lt 256 ]]; then
        BOOT_MB=256
    fi
    EFI_IMG="${ISO_STAGE}/boot/efiboot.img"
    dd if=/dev/zero of="${EFI_IMG}" bs=1M count="${BOOT_MB}" status=none
    mkfs.vfat -F 32 "${EFI_IMG}" >/dev/null
    mmd -i "${EFI_IMG}" ::/EFI ::/EFI/BOOT ::/loader ::/loader/entries ::/casper
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/EFI/BOOT/${EFI_DST}" "::/EFI/BOOT/${EFI_DST}"
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/loader/loader.conf" ::/loader/loader.conf
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/loader/entries/htp-os-live.conf" ::/loader/entries/htp-os-live.conf
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/casper/vmlinuz" ::/casper/vmlinuz
    mcopy -i "${EFI_IMG}" "${ISO_STAGE}/casper/initrd" ::/casper/initrd

    echo "Assembling hybrid UEFI ISO via xorriso..."
    xorriso -as mkisofs \
        -r \
        -V "HTP-OS-${VERSION}" \
        -o "${OUT_DIR}/${ISO_NAME}" \
        -J -joliet-long \
        -e boot/efiboot.img \
        -no-emul-boot \
        -isohybrid-gpt-basdat \
        "${ISO_STAGE}"
fi

(cd "${OUT_DIR}" && sha256sum "${ISO_NAME}" > "${ISO_NAME}.sha256")
echo "Built ISO: ${OUT_DIR}/${ISO_NAME}"
