#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Pure-Linux VM Image Builder: produces bootable UEFI .qcow2 (QEMU/KVM/Proxmox)
# and VirtualBox OVF 1.0 + stream-optimized VMDK .ova archives without requiring kernel VBox/KVM.

set -euo pipefail

VERSION="${HTP_VERSION:-0.0.1-alpha}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FLAVORS_FILE="${REPO_ROOT}/manifests/flavors.yaml"

FORMAT="both"
ARCH="amd64"
DISK_SIZE_GB=10
DRY_RUN=true
PREPARE_TREE_DIR=""

usage() {
    cat <<EOF
Hack the Planet OS VM Image Builder v${VERSION}

Usage:
  build-vm-images.sh --format <qcow2|ova|both> [--arch amd64] [--version VER] [--disk-size-gb N] [--dry-run|--execute] [--prepare-tree DIR]

Options:
  --format FMT         Output VM format: qcow2, ova, or both [default: both]
  --arch ARCH          Target architecture (amd64) [default: amd64]
  --version VER        Product version string (default: HTP_VERSION or 0.0.1-alpha)
  --disk-size-gb N     Virtual disk size in GiB [default: 10]
  --dry-run            Print VM image assembly plan without mutating host or disk images (default)
  --execute            Assemble UEFI GPT disk, install rootfs + systemd-boot, and emit .qcow2/.ova (requires root)
  --prepare-tree DIR   Stage htp-flavor.env, manifests/, and OVF 1.0 XML descriptor into DIR (non-root, offline-safe)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --format)
            FORMAT="${2:?missing format after --format}"
            shift 2
            ;;
        --arch)
            ARCH="${2:?missing arch after --arch}"
            shift 2
            ;;
        --version)
            VERSION="${2:?missing version after --version}"
            shift 2
            ;;
        --disk-size-gb)
            DISK_SIZE_GB="${2:?missing size after --disk-size-gb}"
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

case "${FORMAT}" in
    qcow2|ova|both) ;;
    *)
        echo "Invalid --format '${FORMAT}' (expected qcow2, ova, or both)" >&2
        exit 2
        ;;
esac

case "${ARCH}" in
    amd64) ;;
    *)
        echo "Invalid --arch '${ARCH}' (VM images currently target amd64)" >&2
        exit 2
        ;;
esac

if [[ ! "${DISK_SIZE_GB}" =~ ^[0-9]+$ ]] || [[ "${DISK_SIZE_GB}" -lt 4 ]]; then
    echo "Invalid --disk-size-gb '${DISK_SIZE_GB}' (expected integer >= 4)" >&2
    exit 2
fi

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi
export HTP_VERSION="${VERSION}"

if [[ ! -f "${FLAVORS_FILE}" ]]; then
    echo "Missing flavors manifest: ${FLAVORS_FILE}" >&2
    exit 1
fi

PRIMARY_FLAVOR="qemu-qcow2-amd64"
if [[ "${FORMAT}" == "ova" ]]; then
    PRIMARY_FLAVOR="vbox-ova-amd64"
fi

python3 - "${FLAVORS_FILE}" "${FORMAT}" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], "r", encoding="utf-8"))
flavors = doc.get("flavors", {})
fmt = sys.argv[2]
needed = ["qemu-qcow2-amd64", "vbox-ova-amd64"] if fmt == "both" else (["qemu-qcow2-amd64"] if fmt == "qcow2" else ["vbox-ova-amd64"])
for name in needed:
    if name not in flavors:
        sys.stderr.write(f"Flavor '{name}' not found in {sys.argv[1]}\n")
        sys.exit(1)
PY

render_ovf() {
    local ovf_path="$1"
    local vmdk_name="$2"
    local vmdk_bytes="$3"
    local cap_bytes="$((DISK_SIZE_GB * 1073741824))"
    cat <<EOF > "${ovf_path}"
<?xml version="1.0" encoding="UTF-8"?>
<Envelope ovf:version="1.0" xml:lang="en-US"
  xmlns="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"
  xmlns:vbox="http://www.virtualbox.org/ovf/machine">
  <References>
    <File ovf:id="file1" ovf:href="${vmdk_name}" ovf:size="${vmdk_bytes}"/>
  </References>
  <DiskSection>
    <Info>Hack the Planet OS Virtual Disk Section</Info>
    <Disk ovf:capacity="${cap_bytes}" ovf:capacityAllocationUnits="byte" ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <NetworkSection>
    <Info>Virtual Network Section</Info>
    <Network ovf:name="NAT">
      <Description>VirtualBox NAT Adapter</Description>
    </Network>
  </NetworkSection>
  <VirtualSystem ovf:id="htp-os-${VERSION}-amd64">
    <Info>Hack the Planet OS v${VERSION} Virtual Appliance</Info>
    <Name>htp-os-${VERSION}-amd64</Name>
    <OperatingSystemSection ovf:id="94" vbox:ostype="Ubuntu_64">
      <Info>Ubuntu 24.04 (64-bit) Pop!_OS COSMIC Base</Info>
      <Description>Ubuntu_64</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>Virtual hardware requirements (UEFI + 4 vCPU + 8192 MiB RAM)</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>htp-os-${VERSION}-amd64</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>virtualbox-2.2</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:Caption>4 virtual CPU</rasd:Caption>
        <rasd:ElementName>4 virtual CPU</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>4</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>MegaBytes</rasd:AllocationUnits>
        <rasd:Caption>8192 MB memory</rasd:Caption>
        <rasd:ElementName>8192 MB memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>8192</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:Caption>SATA Controller (AHCI)</rasd:Caption>
        <rasd:ElementName>SATA Controller</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>AHCI</rasd:ResourceSubType>
        <rasd:ResourceType>20</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>0</rasd:AddressOnParent>
        <rasd:Caption>Virtual Disk</rasd:Caption>
        <rasd:ElementName>Virtual Disk</rasd:ElementName>
        <rasd:HostResource>/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AutomaticAllocation>true</rasd:AutomaticAllocation>
        <rasd:Caption>Ethernet adapter on NAT</rasd:Caption>
        <rasd:Connection>NAT</rasd:Connection>
        <rasd:ElementName>Ethernet adapter on NAT</rasd:ElementName>
        <rasd:InstanceID>5</rasd:InstanceID>
        <rasd:ResourceSubType>E1000</rasd:ResourceSubType>
        <rasd:ResourceType>10</rasd:ResourceType>
      </Item>
    </VirtualHardwareSection>
    <vbox:Machine ovf:required="false" version="1.19-linux" OSType="Ubuntu_64" name="htp-os-${VERSION}-amd64">
      <Hardware>
        <CPU count="4"/>
        <Memory RAMSize="8192"/>
        <Firmware type="EFI"/>
      </Hardware>
    </vbox:Machine>
  </VirtualSystem>
</Envelope>
EOF
}

prepare_vm_tree() {
    local target_dir="$1"
    mkdir -p "${target_dir}/vm" "${target_dir}/manifests" "${target_dir}/rootfs/etc/htp-os"
    cp -a "${REPO_ROOT}/manifests/." "${target_dir}/manifests/"

    python3 - "${FLAVORS_FILE}" "${PRIMARY_FLAVOR}" "${VERSION}" "${FORMAT}" "${DISK_SIZE_GB}" "${target_dir}" <<'PY'
import pathlib, sys, yaml
flavors_path, primary_flavor, version, fmt, disk_gb, target_dir = sys.argv[1:7]
doc = yaml.safe_load(open(flavors_path, "r", encoding="utf-8"))
cfg = doc["flavors"][primary_flavor]
boxes = ",".join(cfg.get("prebaked_toolboxes", []) or [])
wordlists = ",".join(cfg.get("prebaked_wordlists", []) or [])
lines = [
    "# Hack the Planet OS VM Appliance Flavor Descriptor",
    f"HTP_VERSION={version}",
    "HTP_BASE_OS=pop-os-24.04",
    "HTP_CODENAME=noble",
    f"HTP_FLAVOR={cfg['tier']}",
    f"HTP_FLAVOR_ID={primary_flavor}",
    f"HTP_ARCH={cfg['arch']}",
    f"HTP_FORMAT={fmt}",
    f"HTP_BOOTLOADER={cfg['bootloader']}",
    f"HTP_DISK_SIZE_GB={disk_gb}",
    f"HTP_TOOL_PROFILE={cfg.get('tool_profile', 'large')}",
    "HTP_PQC_MANDATORY=true",
    "HTP_ALLOW_DOWNGRADE=false",
    f'HTP_PREBAKED_WORDLISTS="{wordlists}"',
    f'HTP_PREBAKED_TOOLBOXES="{boxes}"',
    f'HTP_PREBAKED_AI_TIER="{cfg.get("prebaked_ai_tier") or "cpu-lite"}"',
]
env_text = "\n".join(lines) + "\n"
t = pathlib.Path(target_dir)
(t / "htp-flavor.env").write_text(env_text, encoding="utf-8")
(t / "rootfs" / "etc" / "htp-os" / "htp-flavor.env").write_text(env_text, encoding="utf-8")
PY

    render_ovf "${target_dir}/vm/htp-os-${VERSION}.ovf" "htp-os-${VERSION}-disk001.vmdk" "0"
    echo "Staged VM appliance workspace: ${target_dir}"
    echo "  - htp-flavor.env (${PRIMARY_FLAVOR}, format=${FORMAT})"
    echo "  - vm/htp-os-${VERSION}.ovf (OVF 1.0, Ubuntu_64, EFI)"
}

OUT_DIR="${REPO_ROOT}/build/out"
QCOW2_OUT="${OUT_DIR}/htp-os-${VERSION}-qemu-qcow2-amd64.qcow2"
OVA_OUT="${OUT_DIR}/htp-os-${VERSION}-vbox-ova-amd64.ova"

echo "=== Hack the Planet OS VM Image Builder v${VERSION} ==="
echo "Format  : ${FORMAT} (arch=${ARCH}, disk=${DISK_SIZE_GB} GiB, UEFI systemd-boot)"
if [[ "${FORMAT}" == "qcow2" || "${FORMAT}" == "both" ]]; then
    echo "QCOW2   : ${QCOW2_OUT}"
fi
if [[ "${FORMAT}" == "ova" || "${FORMAT}" == "both" ]]; then
    echo "OVA     : ${OVA_OUT}"
fi

if [[ -n "${PREPARE_TREE_DIR}" ]]; then
    prepare_vm_tree "${PREPARE_TREE_DIR}"
fi

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Allocate ${DISK_SIZE_GB} GiB GPT raw disk (512 MiB FAT32 ESP + ext4 HTP_ROOT)"
    echo "[DRY-RUN] Step 2: Assemble Ubuntu 24.04 / Pop!_OS desktop rootfs + VM guest utilities via assemble-rootfs.sh"
    echo "[DRY-RUN] Step 3: Write UUID /etc/fstab & install UEFI systemd-boot (BOOTX64.EFI) to ESP"
    if [[ "${FORMAT}" == "qcow2" || "${FORMAT}" == "both" ]]; then
        echo "[DRY-RUN] Step 4: qemu-img convert -f raw -O qcow2 -c -> ${QCOW2_OUT} + SHA256"
    fi
    if [[ "${FORMAT}" == "ova" || "${FORMAT}" == "both" ]]; then
        echo "[DRY-RUN] Step 5: qemu-img convert -O vmdk (streamOptimized) + OVF 1.0 + .mf -> ${OVA_OUT} + SHA256"
    fi
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: --execute requires root privileges for loop-mounted VM disk assembly." >&2
    exit 1
fi

for cmd in qemu-img parted losetup mkfs.vfat mkfs.ext4 blkid tar; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Error: required tool '${cmd}' is not installed for VM image assembly." >&2
        exit 1
    fi
done

mkdir -p "${OUT_DIR}"
WORK_DIR="${PREPARE_TREE_DIR:-${OUT_DIR}/vm-work-${FORMAT}-${ARCH}}"
if [[ -z "${PREPARE_TREE_DIR}" ]]; then
    prepare_vm_tree "${WORK_DIR}"
fi

RAW_IMG="${WORK_DIR}/htp-vm-raw.img"
MNT_DIR="${WORK_DIR}/mnt"
LOOP_DEV=""

cleanup_vm() {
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
trap cleanup_vm EXIT

rm -f "${RAW_IMG}"
truncate -s "${DISK_SIZE_GB}G" "${RAW_IMG}"
parted -s "${RAW_IMG}" \
    mklabel gpt \
    mkpart ESP fat32 1MiB 513MiB \
    set 1 esp on \
    mkpart root ext4 513MiB 100%

LOOP_DEV="$(losetup -fP --show "${RAW_IMG}")"
partprobe "${LOOP_DEV}" >/dev/null 2>&1 || true
sleep 1

ESP_PART="${LOOP_DEV}p1"
ROOT_PART="${LOOP_DEV}p2"

mkfs.vfat -F 32 -n HTP_ESP "${ESP_PART}" >/dev/null
mkfs.ext4 -F -L HTP_ROOT "${ROOT_PART}" >/dev/null

mkdir -p "${MNT_DIR}"
mount "${ROOT_PART}" "${MNT_DIR}"
mkdir -p "${MNT_DIR}/boot/efi"
mount "${ESP_PART}" "${MNT_DIR}/boot/efi"

VM_GUEST_MODE="qemu"
if [[ "${FORMAT}" == "ova" ]]; then
    VM_GUEST_MODE="vbox"
fi

"${REPO_ROOT}/build/scripts/assemble-rootfs.sh" \
    --rootfs "${MNT_DIR}" \
    --arch amd64 \
    --flavor "${PRIMARY_FLAVOR}" \
    --version "${VERSION}" \
    --staged-tree "${WORK_DIR}" \
    --desktop \
    --vm-guest "${VM_GUEST_MODE}" \
    --execute

ROOT_UUID="$(blkid -s UUID -o value "${ROOT_PART}")"
ESP_UUID="$(blkid -s UUID -o value "${ESP_PART}")"

cat <<EOF > "${MNT_DIR}/etc/fstab"
UUID=${ROOT_UUID} / ext4 errors=remount-ro 0 1
UUID=${ESP_UUID} /boot/efi vfat umask=0077 0 1
EOF

VMLINUZ="$(ls -1t "${MNT_DIR}"/boot/vmlinuz* | head -n 1)"
INITRD="$(ls -1t "${MNT_DIR}"/boot/initrd.img* | head -n 1)"
EFI_SRC="${MNT_DIR}/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
if [[ ! -f "${EFI_SRC}" ]]; then
    echo "Error: missing systemd-boot EFI binary at ${EFI_SRC}" >&2
    exit 1
fi

mkdir -p "${MNT_DIR}/boot/efi/EFI/BOOT" "${MNT_DIR}/boot/efi/loader/entries" "${MNT_DIR}/boot/efi/htp-os"
cp "${EFI_SRC}" "${MNT_DIR}/boot/efi/EFI/BOOT/BOOTX64.EFI"
cp -L "${VMLINUZ}" "${MNT_DIR}/boot/efi/htp-os/vmlinuz"
cp -L "${INITRD}" "${MNT_DIR}/boot/efi/htp-os/initrd.img"

cat <<'EOF' > "${MNT_DIR}/boot/efi/loader/loader.conf"
default htp-os.conf
timeout 3
editor no
EOF
cat <<EOF > "${MNT_DIR}/boot/efi/loader/entries/htp-os.conf"
title   Hack the Planet OS v${VERSION}
linux   /htp-os/vmlinuz
initrd  /htp-os/initrd.img
options root=UUID=${ROOT_UUID} rw console=ttyS0,115200 console=tty0 quiet
EOF

sync
umount "${MNT_DIR}/boot/efi"
umount "${MNT_DIR}"
losetup -d "${LOOP_DEV}"
LOOP_DEV=""
trap - EXIT

if [[ "${FORMAT}" == "qcow2" || "${FORMAT}" == "both" ]]; then
    echo "[build-vm-images] Converting raw GPT disk -> ${QCOW2_OUT}..."
    qemu-img convert -f raw -O qcow2 -c "${RAW_IMG}" "${QCOW2_OUT}"
    (cd "${OUT_DIR}" && sha256sum "$(basename "${QCOW2_OUT}")" > "$(basename "${QCOW2_OUT}").sha256")
    echo "Built QCOW2: ${QCOW2_OUT}"
fi

if [[ "${FORMAT}" == "ova" || "${FORMAT}" == "both" ]]; then
    VMDK_NAME="htp-os-${VERSION}-disk001.vmdk"
    OVF_NAME="htp-os-${VERSION}.ovf"
    MF_NAME="htp-os-${VERSION}.mf"
    OVA_STAGE="${WORK_DIR}/ova-stage"
    mkdir -p "${OVA_STAGE}"

    echo "[build-vm-images] Converting raw GPT disk -> streamOptimized VMDK..."
    qemu-img convert -f raw -O vmdk -o subformat=streamOptimized "${RAW_IMG}" "${OVA_STAGE}/${VMDK_NAME}"
    VMDK_BYTES="$(stat -c '%s' "${OVA_STAGE}/${VMDK_NAME}")"
    render_ovf "${OVA_STAGE}/${OVF_NAME}" "${VMDK_NAME}" "${VMDK_BYTES}"

    (
        cd "${OVA_STAGE}"
        {
            printf 'SHA256(%s)= %s\n' "${OVF_NAME}" "$(sha256sum "${OVF_NAME}" | awk '{print $1}')"
            printf 'SHA256(%s)= %s\n' "${VMDK_NAME}" "$(sha256sum "${VMDK_NAME}" | awk '{print $1}')"
        } > "${MF_NAME}"
        tar --format=ustar -cf "${OVA_OUT}" "${OVF_NAME}" "${MF_NAME}" "${VMDK_NAME}"
    )
    (cd "${OUT_DIR}" && sha256sum "$(basename "${OVA_OUT}")" > "$(basename "${OVA_OUT}").sha256")
    echo "Built OVA: ${OVA_OUT}"
fi

rm -f "${RAW_IMG}"
