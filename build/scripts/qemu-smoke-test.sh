#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# UEFI OVMF/AAVMF QEMU/KVM Boot Smoke Test Runner for amd64 and arm64 ISOs & QCOW2 images.
# Defaults to --dry-run to validate configuration without booting a VM.

set -euo pipefail

VERSION="0.0.1-alpha"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ARCH="amd64"
FORMAT=""
IMAGE=""
FLAVOR=""
MEMORY_MB=4096
CPUS=2
TIMEOUT_SECS=90
DRY_RUN=true

usage() {
    cat <<EOF
Hack the Planet OS QEMU UEFI Smoke Test Runner v${VERSION}

Usage:
  qemu-smoke-test.sh [--arch <amd64|arm64>] [--format <iso|qcow2>] [--image <path>] [--flavor <id>] [--memory <MB>] [--cpus <N>] [--timeout <sec>] [--dry-run|--execute]

Options:
  --arch       Target CPU architecture (amd64 or arm64; default: amd64)
  --format     Artifact format (iso or qcow2; auto-detected from --image if omitted)
  --image      Path to ISO or QCOW2 image (default derived from arch/format under build/out/)
  --flavor     Optional flavor ID from manifests/flavors.yaml (e.g. core-amd64, qemu-qcow2-amd64)
  --memory     VM RAM in MiB (default: 4096)
  --cpus       Virtual CPU count (default: 2)
  --timeout    Boot verification timeout in seconds (default: 90)
  --dry-run    Validate parameters and print QEMU UEFI command without booting (default)
  --execute    Boot image under QEMU with OVMF/AAVMF and check UEFI + systemd-boot serial output
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="${2:?missing arch}"
            shift 2
            ;;
        --format)
            FORMAT="${2:?missing format}"
            shift 2
            ;;
        --image)
            IMAGE="${2:?missing image path}"
            shift 2
            ;;
        --flavor)
            FLAVOR="${2:?missing flavor}"
            shift 2
            ;;
        --memory)
            MEMORY_MB="${2:?missing memory value}"
            shift 2
            ;;
        --cpus)
            CPUS="${2:?missing cpu count}"
            shift 2
            ;;
        --timeout)
            TIMEOUT_SECS="${2:?missing timeout}"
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

case "${ARCH}" in
    amd64|arm64) ;;
    *)
        echo "Invalid --arch '${ARCH}' (expected amd64 or arm64)" >&2
        exit 2
        ;;
esac

if [[ -z "${FORMAT}" ]]; then
    if [[ "${IMAGE}" == *.qcow2 ]]; then
        FORMAT="qcow2"
    elif [[ "${FLAVOR}" == *qcow2* ]]; then
        FORMAT="qcow2"
    else
        FORMAT="iso"
    fi
fi

case "${FORMAT}" in
    iso|qcow2) ;;
    *)
        echo "Invalid --format '${FORMAT}' (expected iso or qcow2)" >&2
        exit 2
        ;;
esac

if [[ -z "${IMAGE}" ]]; then
    if [[ "${FORMAT}" == "qcow2" ]]; then
        if [[ "${ARCH}" == "amd64" ]]; then
            IMAGE="${REPO_ROOT}/build/out/htp-os-${VERSION}-qemu-qcow2-amd64.qcow2"
        else
            IMAGE="${REPO_ROOT}/build/out/htp-os-${VERSION}-qemu-qcow2-arm64.qcow2"
        fi
    else
        IMAGE="${REPO_ROOT}/build/out/htp-os-${VERSION}-core-${ARCH}.iso"
    fi
fi

detect_ovmf_amd64() {
    local code_candidates=(
        "/usr/share/OVMF/OVMF_CODE_4M.fd"
        "/usr/share/OVMF/OVMF_CODE.fd"
        "/usr/share/edk2/ovmf/OVMF_CODE.fd"
    )
    local vars_candidates=(
        "/usr/share/OVMF/OVMF_VARS_4M.fd"
        "/usr/share/OVMF/OVMF_VARS.fd"
        "/usr/share/edk2/ovmf/OVMF_VARS.fd"
    )
    OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
    OVMF_VARS="/usr/share/OVMF/OVMF_VARS_4M.fd"
    for p in "${code_candidates[@]}"; do
        if [[ -f "$p" ]]; then
            OVMF_CODE="$p"
            break
        fi
    done
    for p in "${vars_candidates[@]}"; do
        if [[ -f "$p" ]]; then
            OVMF_VARS="$p"
            break
        fi
    done
}

detect_aavmf_arm64() {
    local code_candidates=(
        "/usr/share/AAVMF/AAVMF_CODE.fd"
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"
        "/usr/share/edk2/aarch64/QEMU_EFI.fd"
    )
    local vars_candidates=(
        "/usr/share/AAVMF/AAVMF_VARS.fd"
        "/usr/share/qemu-efi-aarch64/QEMU_VARS.fd"
    )
    OVMF_CODE="/usr/share/AAVMF/AAVMF_CODE.fd"
    OVMF_VARS="/usr/share/AAVMF/AAVMF_VARS.fd"
    for p in "${code_candidates[@]}"; do
        if [[ -f "$p" ]]; then
            OVMF_CODE="$p"
            break
        fi
    done
    for p in "${vars_candidates[@]}"; do
        if [[ -f "$p" ]]; then
            OVMF_VARS="$p"
            break
        fi
    done
}

HOST_ARCH="$(uname -m)"
USE_KVM=false
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    if [[ ( "${ARCH}" == "amd64" && "${HOST_ARCH}" == "x86_64" ) || ( "${ARCH}" == "arm64" && "${HOST_ARCH}" == "aarch64" ) ]]; then
        USE_KVM=true
    fi
fi

if [[ "${ARCH}" == "amd64" ]]; then
    QEMU_BIN="qemu-system-x86_64"
    detect_ovmf_amd64
    if [[ "${USE_KVM}" == "true" ]]; then
        ACCEL_ARGS=("-machine" "q35,accel=kvm" "-cpu" "host")
    else
        ACCEL_ARGS=("-machine" "q35,accel=tcg" "-cpu" "max")
    fi
    if [[ "${FORMAT}" == "iso" ]]; then
        DRIVE_ARGS=("-cdrom" "${IMAGE}" "-boot" "d")
    else
        DRIVE_ARGS=("-drive" "if=virtio,format=qcow2,snapshot=on,file=${IMAGE}")
    fi
else
    QEMU_BIN="qemu-system-aarch64"
    detect_aavmf_arm64
    if [[ "${USE_KVM}" == "true" ]]; then
        ACCEL_ARGS=("-machine" "virt,accel=kvm" "-cpu" "host")
    else
        ACCEL_ARGS=("-machine" "virt,accel=tcg" "-cpu" "cortex-a72")
    fi
    if [[ "${FORMAT}" == "iso" ]]; then
        DRIVE_ARGS=(
            "-device" "virtio-scsi-pci,id=scsi0"
            "-drive" "if=none,id=cd0,file=${IMAGE},media=cdrom,readonly=on"
            "-device" "scsi-cd,bus=scsi0.0,drive=cd0"
        )
    else
        DRIVE_ARGS=(
            "-drive" "if=none,id=hd0,format=qcow2,snapshot=on,file=${IMAGE}"
            "-device" "virtio-blk-pci,drive=hd0"
        )
    fi
fi

VARS_TMP="${TMPDIR:-/tmp}/htp-ovmf-vars-${ARCH}-$$.fd"
QEMU_CMD=(
    "${QEMU_BIN}"
    "${ACCEL_ARGS[@]}"
    "-m" "${MEMORY_MB}"
    "-smp" "${CPUS}"
    "-drive" "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
    "-drive" "if=pflash,format=raw,file=${VARS_TMP}"
    "${DRIVE_ARGS[@]}"
    "-netdev" "user,id=net0"
    "-device" "virtio-net-pci,netdev=net0"
    "-nographic"
    "-serial" "mon:stdio"
)

echo "=== Hack the Planet OS QEMU UEFI Smoke Test v${VERSION} ==="
echo "Arch       : ${ARCH} (host=${HOST_ARCH}, kvm=${USE_KVM})"
echo "Format     : ${FORMAT}"
echo "Image      : ${IMAGE}"
echo "Firmware   : ${OVMF_CODE}"
echo "Bootloader : UEFI systemd-boot + kernelstub"
echo "Timeout    : ${TIMEOUT_SECS}s"
echo "Command    : ${QEMU_CMD[*]}"

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: Verify UEFI firmware (${OVMF_CODE}) and ${QEMU_BIN} availability"
    echo "[DRY-RUN] Step 2: Copy OVMF VARS to ephemeral ${VARS_TMP} and boot ${IMAGE} (${FORMAT})"
    echo "[DRY-RUN] Step 3: Monitor serial console for UEFI -> systemd-boot -> Linux kernel/systemd boot"
    exit 0
fi

if [[ ! -f "${IMAGE}" ]]; then
    echo "Error: Image not found: ${IMAGE}" >&2
    exit 1
fi

if ! command -v "${QEMU_BIN}" >/dev/null 2>&1; then
    echo "Error: ${QEMU_BIN} is not installed." >&2
    exit 1
fi

if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "Error: UEFI firmware not found at ${OVMF_CODE}." >&2
    exit 1
fi

cleanup() {
    rm -f "${VARS_TMP}"
}
trap cleanup EXIT

if [[ -f "${OVMF_VARS}" ]]; then
    cp "${OVMF_VARS}" "${VARS_TMP}"
else
    truncate -s 64M "${VARS_TMP}"
fi

LOG_FILE="${TMPDIR:-/tmp}/htp-qemu-smoke-${ARCH}-$$.log"
trap 'rm -f "${VARS_TMP}" "${LOG_FILE}"' EXIT

set +e
timeout "${TIMEOUT_SECS}" "${QEMU_CMD[@]}" > "${LOG_FILE}" 2>&1
RC=$?
set -e

if grep -Eqi "Linux version|systemd|login:|Hack the Planet|Pop_OS" "${LOG_FILE}"; then
    echo "[PASS] UEFI boot verification succeeded (log markers detected; qemu rc=${RC})."
    exit 0
fi

echo "[FAIL] Expected UEFI/systemd-boot/Linux boot markers not seen within ${TIMEOUT_SECS}s (rc=${RC})." >&2
tail -n 40 "${LOG_FILE}" >&2 || true
exit 1
