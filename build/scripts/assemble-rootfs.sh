#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Shared Ubuntu 24.04 (noble) / Pop!_OS rootfs assembler for ISO, QCOW2, OVA, RPi5, and IoT images.

set -euo pipefail

VERSION="${HTP_VERSION:-0.0.1-alpha}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ROOTFS_DIR=""
ARCH="amd64"
FLAVOR_ID=""
STAGED_TREE=""
PROFILE_MODE="desktop"
ENABLE_LIVE=false
VM_GUEST="none"
DRY_RUN=true

usage() {
    cat <<EOF
Hack the Planet OS Rootfs Assembler v${VERSION}

Usage:
  assemble-rootfs.sh --rootfs DIR --arch <amd64|arm64> --flavor FLAVOR_ID --version VER --staged-tree DIR [--desktop|--headless] [--live] [--vm-guest <none|qemu|vbox>] [--dry-run|--execute]

Options:
  --rootfs DIR         Target directory for the assembled Linux rootfs
  --arch ARCH          Target architecture (amd64 or arm64) [default: amd64]
  --flavor FLAVOR_ID   Flavor identifier from manifests/flavors.yaml
  --version VER        Product version string (default: HTP_VERSION or 0.0.1-alpha)
  --staged-tree DIR    Prepared flavor workspace containing htp-flavor.env and cosmic configs
  --desktop            Install desktop, Flatpak, Pop!_OS COSMIC (best-effort) & core security tools (default)
  --headless           Install headless IoT/edge sensor baseline without desktop packages
  --live               Include casper live-boot squashfs initramfs support
  --vm-guest MODE      VM guest agent integration (none, qemu, vbox) [default: none]
  --dry-run            Print rootfs assembly plan without running debootstrap (default)
  --execute            Execute debootstrap, APT provisioning, and htp-os chroot hooks (requires root)
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rootfs)
            ROOTFS_DIR="${2:?missing directory after --rootfs}"
            shift 2
            ;;
        --arch)
            ARCH="${2:?missing arch after --arch}"
            shift 2
            ;;
        --flavor)
            FLAVOR_ID="${2:?missing flavor after --flavor}"
            shift 2
            ;;
        --version)
            VERSION="${2:?missing version after --version}"
            shift 2
            ;;
        --staged-tree)
            STAGED_TREE="${2:?missing directory after --staged-tree}"
            shift 2
            ;;
        --desktop)
            PROFILE_MODE="desktop"
            shift
            ;;
        --headless)
            PROFILE_MODE="headless"
            shift
            ;;
        --live)
            ENABLE_LIVE=true
            shift
            ;;
        --vm-guest)
            VM_GUEST="${2:?missing mode after --vm-guest}"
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

case "${VM_GUEST}" in
    none|qemu|vbox) ;;
    *)
        echo "Invalid --vm-guest '${VM_GUEST}' (expected none, qemu, or vbox)" >&2
        exit 2
        ;;
esac

if [[ -z "${ROOTFS_DIR}" ]]; then
    echo "Error: --rootfs DIR is required." >&2
    exit 2
fi

if [[ -z "${FLAVOR_ID}" ]]; then
    echo "Error: --flavor FLAVOR_ID is required." >&2
    exit 2
fi

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi

if [[ "${ARCH}" == "amd64" ]]; then
    UBUNTU_MIRROR="http://archive.ubuntu.com/ubuntu"
else
    UBUNTU_MIRROR="http://ports.ubuntu.com/ubuntu-ports"
fi

echo "=== Hack the Planet OS Rootfs Assembler v${VERSION} ==="
echo "Rootfs     : ${ROOTFS_DIR}"
echo "Arch       : ${ARCH} (mirror: ${UBUNTU_MIRROR})"
echo "Flavor     : ${FLAVOR_ID} (mode=${PROFILE_MODE}, live=${ENABLE_LIVE}, vm_guest=${VM_GUEST})"
echo "Staged Tree: ${STAGED_TREE:-none}"

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Step 1: debootstrap --variant=minbase --arch=${ARCH} noble ${ROOTFS_DIR} ${UBUNTU_MIRROR}"
    echo "[DRY-RUN] Step 2: Configure APT sources (main restricted universe multiverse) & nosnap.pref (Pin -10)"
    echo "[DRY-RUN] Step 3: Install kernel, systemd-boot-efi, network-manager, openssh-server, podman, and Python toolchain"
    if [[ "${ENABLE_LIVE}" == "true" ]]; then
        echo "[DRY-RUN] Step 3a: Install live-boot initramfs support (casper)"
    fi
    if [[ "${PROFILE_MODE}" == "desktop" ]]; then
        echo "[DRY-RUN] Step 3b: Install flatpak, desktop security core, and register Pop!_OS 24.04 COSMIC repository (best-effort)"
    fi
    if [[ "${VM_GUEST}" != "none" ]]; then
        echo "[DRY-RUN] Step 3c: Install VM guest utilities (${VM_GUEST})"
    fi
    echo "[DRY-RUN] Step 4: Stage /opt/htp-os and install htp-os Python package + bin/* wrappers inside chroot"
    echo "[DRY-RUN] Step 5: Apply staged /etc/htp-os configs & execute live-build chroot hooks (policy, pqc, cosmic, ai-stack, system76)"
    echo "[DRY-RUN] Step 6: Configure user 'htp', hostname 'htp-os', update initramfs, and clean APT caches"
    exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: --execute requires root privileges for debootstrap rootfs assembly." >&2
    exit 1
fi

for cmd in debootstrap chroot; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "Error: required command '${cmd}' is not installed." >&2
        exit 1
    fi
done

mkdir -p "${ROOTFS_DIR}"

cleanup_mounts() {
    set +e
    for mp in dev/pts dev proc sys; do
        if mountpoint -q "${ROOTFS_DIR}/${mp}" 2>/dev/null; then
            umount -lf "${ROOTFS_DIR}/${mp}" 2>/dev/null || true
        fi
    done
    rm -f "${ROOTFS_DIR}/usr/sbin/policy-rc.d" 2>/dev/null || true
}
trap cleanup_mounts EXIT

if [[ ! -f "${ROOTFS_DIR}/etc/os-release" ]]; then
    echo "[assemble-rootfs] Running debootstrap (noble, arch=${ARCH})..."
    debootstrap --variant=minbase --arch="${ARCH}" noble "${ROOTFS_DIR}" "${UBUNTU_MIRROR}"
fi

# Prevent services from starting inside the build chroot
cat <<'EOF' > "${ROOTFS_DIR}/usr/sbin/policy-rc.d"
#!/bin/sh
exit 101
EOF
chmod 0755 "${ROOTFS_DIR}/usr/sbin/policy-rc.d"

# Configure Ubuntu 24.04 noble DEB822 sources + nosnap policy
rm -f "${ROOTFS_DIR}/etc/apt/sources.list"
mkdir -p "${ROOTFS_DIR}/etc/apt/sources.list.d" "${ROOTFS_DIR}/etc/apt/preferences.d" "${ROOTFS_DIR}/etc/apt/apt.conf.d"
cat <<EOF > "${ROOTFS_DIR}/etc/apt/apt.conf.d/00-htp-nocache"
APT::Keep-Downloaded-Packages "false";
Binary::apt::APT::Keep-Downloaded-Packages "false";
EOF
cat <<EOF > "${ROOTFS_DIR}/etc/apt/sources.list.d/ubuntu.sources"
Types: deb
URIs: ${UBUNTU_MIRROR}
Suites: noble noble-updates noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF

cat <<'EOF' > "${ROOTFS_DIR}/etc/apt/preferences.d/nosnap.pref"
# Hack the Planet OS policy: strictly APT + Flatpak, zero Snap
Package: snapd
Pin: release a=*
Pin-Priority: -10
EOF

if [[ -r /etc/resolv.conf ]]; then
    rm -f "${ROOTFS_DIR}/etc/resolv.conf"
    cp /etc/resolv.conf "${ROOTFS_DIR}/etc/resolv.conf"
fi

echo "htp-os" > "${ROOTFS_DIR}/etc/hostname"
cat <<'EOF' > "${ROOTFS_DIR}/etc/hosts"
127.0.0.1 localhost
127.0.1.1 htp-os
::1 localhost ip6-localhost ip6-loopback
EOF

mount --bind /dev "${ROOTFS_DIR}/dev"
mount --bind /dev/pts "${ROOTFS_DIR}/dev/pts"
mount -t proc proc "${ROOTFS_DIR}/proc"
mount -t sysfs sysfs "${ROOTFS_DIR}/sys"

chroot "${ROOTFS_DIR}" apt-get update -qq

BASE_PKGS=(
    linux-image-generic
    initramfs-tools
    zstd
    systemd
    systemd-sysv
    systemd-boot-efi
    udev
    dbus
    sudo
    locales
    network-manager
    openssh-server
    nftables
    ca-certificates
    curl
    gnupg
    python3
    python3-pip
    python3-setuptools
    python3-wheel
    python3-yaml
    python3-click
    python3-rich
    python3-jsonschema
    git
    jq
    zsh
    tmux
    ripgrep
    fd-find
    fzf
    nmap
    tcpdump
    tshark
    socat
    whois
    dnsutils
    wireguard-tools
    cryptsetup
    podman
    squashfs-tools
)

echo "[assemble-rootfs] Installing base bootable kernel & security packages..."
DEBIAN_FRONTEND=noninteractive chroot "${ROOTFS_DIR}" \
    apt-get install -y --no-install-recommends "${BASE_PKGS[@]}"

if [[ "${ENABLE_LIVE}" == "true" ]]; then
    echo "[assemble-rootfs] Installing live-boot casper initramfs support..."
    DEBIAN_FRONTEND=noninteractive chroot "${ROOTFS_DIR}" \
        apt-get install -y --no-install-recommends casper
fi

if [[ "${PROFILE_MODE}" == "desktop" ]]; then
    DESKTOP_PKGS=(
        flatpak
        masscan
        sqlmap
        john
        hydra
        aircrack-ng
        binwalk
        yara
        openssl
    )
    echo "[assemble-rootfs] Installing desktop core security packages..."
    DEBIAN_FRONTEND=noninteractive chroot "${ROOTFS_DIR}" \
        apt-get install -y --no-install-recommends "${DESKTOP_PKGS[@]}"

    # Register Pop!_OS 24.04 COSMIC release archive best-effort (never fail if mirror unreachable)
    chroot "${ROOTFS_DIR}" bash -c '
        set -e
        curl -fsSL https://apt.pop-os.org/release/key.asc 2>/dev/null | gpg --dearmor -o /usr/share/keyrings/pop-archive-keyring.gpg 2>/dev/null || exit 0
        cat <<POP > /etc/apt/sources.list.d/pop-os-release.sources
Types: deb
URIs: http://apt.pop-os.org/release
Suites: noble
Components: main
Signed-By: /usr/share/keyrings/pop-archive-keyring.gpg
POP
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends cosmic-session cosmic-term || true
    ' || true
fi

if [[ "${VM_GUEST}" == "qemu" ]]; then
    echo "[assemble-rootfs] Installing qemu-guest-agent..."
    DEBIAN_FRONTEND=noninteractive chroot "${ROOTFS_DIR}" \
        apt-get install -y --no-install-recommends qemu-guest-agent
elif [[ "${VM_GUEST}" == "vbox" ]]; then
    echo "[assemble-rootfs] Installing virtualbox-guest-utils..."
    DEBIAN_FRONTEND=noninteractive chroot "${ROOTFS_DIR}" \
        apt-get install -y --no-install-recommends virtualbox-guest-utils || true
fi

# Generate en_US.UTF-8 locale
chroot "${ROOTFS_DIR}" bash -c 'locale-gen en_US.UTF-8 >/dev/null 2>&1 || true'

# Stage first-party htp-os source + assets into chroot and install package
echo "[assemble-rootfs] Installing first-party htp-os Python package & scripts..."
mkdir -p "${ROOTFS_DIR}/opt/htp-os" "${ROOTFS_DIR}/usr/share/htp-os" "${ROOTFS_DIR}/etc/htp-os"
cp -a "${REPO_ROOT}/pyproject.toml" "${ROOTFS_DIR}/opt/htp-os/"
cp -a "${REPO_ROOT}/src" "${ROOTFS_DIR}/opt/htp-os/"
cp -a "${REPO_ROOT}/bin" "${ROOTFS_DIR}/opt/htp-os/"
cp -a "${REPO_ROOT}/manifests" "${ROOTFS_DIR}/opt/htp-os/"
cp -a "${REPO_ROOT}/schemas" "${ROOTFS_DIR}/opt/htp-os/"
cp -a "${REPO_ROOT}/cosmic" "${ROOTFS_DIR}/opt/htp-os/"
if [[ -f "${REPO_ROOT}/README.md" ]]; then
    cp -a "${REPO_ROOT}/README.md" "${ROOTFS_DIR}/opt/htp-os/"
fi

cp -a "${REPO_ROOT}/manifests" "${ROOTFS_DIR}/usr/share/htp-os/"
cp -a "${REPO_ROOT}/schemas" "${ROOTFS_DIR}/usr/share/htp-os/"
cp -a "${REPO_ROOT}/cosmic/pqc" "${ROOTFS_DIR}/usr/share/htp-os/"
cp -a "${REPO_ROOT}/cosmic/theme" "${ROOTFS_DIR}/usr/share/htp-os/"
cp -a "${REPO_ROOT}/cosmic/greeter" "${ROOTFS_DIR}/usr/share/htp-os/"
cp -a "${REPO_ROOT}/cosmic/system76" "${ROOTFS_DIR}/usr/share/htp-os/"
mkdir -p "${ROOTFS_DIR}/usr/share/plymouth/themes"
cp -a "${REPO_ROOT}/cosmic/plymouth/htp-os" "${ROOTFS_DIR}/usr/share/plymouth/themes/"

chroot "${ROOTFS_DIR}" python3 -m pip install --break-system-packages --no-build-isolation --no-deps /opt/htp-os

if [[ -n "${STAGED_TREE}" && -d "${STAGED_TREE}" ]]; then
    if [[ -d "${STAGED_TREE}/config/includes.chroot" ]]; then
        cp -a "${STAGED_TREE}/config/includes.chroot/." "${ROOTFS_DIR}/"
    fi
    if [[ -d "${STAGED_TREE}/rootfs" && "$(realpath "${STAGED_TREE}/rootfs")" != "$(realpath "${ROOTFS_DIR}")" ]]; then
        cp -a "${STAGED_TREE}/rootfs/." "${ROOTFS_DIR}/"
    fi
    if [[ -f "${STAGED_TREE}/htp-flavor.env" ]]; then
        cp -a "${STAGED_TREE}/htp-flavor.env" "${ROOTFS_DIR}/etc/htp-os/htp-flavor.env"
    fi
fi

# Execute first-party chroot hooks
HOOKS_DIR="${REPO_ROOT}/build/iso/live-build-config/hooks/normal"
for hook_name in \
    0100-htp-policy.hook.chroot \
    0120-htp-pqc-crypto.hook.chroot \
    0200-htp-cosmic.hook.chroot \
    0300-htp-ai-stack.hook.chroot; do
    if [[ -f "${HOOKS_DIR}/${hook_name}" ]]; then
        cp -a "${HOOKS_DIR}/${hook_name}" "${ROOTFS_DIR}/tmp/${hook_name}"
        chmod +x "${ROOTFS_DIR}/tmp/${hook_name}"
        HTP_CHROOT_ROOT="" chroot "${ROOTFS_DIR}" "/tmp/${hook_name}"
        rm -f "${ROOTFS_DIR}/tmp/${hook_name}"
    fi
done

if [[ "${FLAVOR_ID}" == system76-* && -f "${HOOKS_DIR}/0150-htp-system76.hook.chroot" ]]; then
    cp -a "${HOOKS_DIR}/0150-htp-system76.hook.chroot" "${ROOTFS_DIR}/tmp/0150-htp-system76.hook.chroot"
    chmod +x "${ROOTFS_DIR}/tmp/0150-htp-system76.hook.chroot"
    HTP_CHROOT_ROOT="" chroot "${ROOTFS_DIR}" /tmp/0150-htp-system76.hook.chroot
    rm -f "${ROOTFS_DIR}/tmp/0150-htp-system76.hook.chroot"
fi

# Create default operator account
chroot "${ROOTFS_DIR}" bash -c '
    if ! id htp >/dev/null 2>&1; then
        useradd -m -s /usr/bin/zsh -G sudo htp || useradd -m -s /bin/bash -G sudo htp
    fi
    echo "htp:htp" | chpasswd
    mkdir -p /etc/sudoers.d
    echo "htp ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/htp
    chmod 0440 /etc/sudoers.d/htp
'

if [[ -f "${REPO_ROOT}/cosmic/shell/htp.zsh" ]]; then
    mkdir -p "${ROOTFS_DIR}/etc/skel/.config/htp" "${ROOTFS_DIR}/home/htp/.config/htp"
    cp -a "${REPO_ROOT}/cosmic/shell/htp.zsh" "${ROOTFS_DIR}/etc/skel/.config/htp/htp.zsh"
    cp -a "${REPO_ROOT}/cosmic/shell/htp.zsh" "${ROOTFS_DIR}/home/htp/.config/htp/htp.zsh"
fi

if [[ -d "${ROOTFS_DIR}/etc/skel/.config/cosmic" ]]; then
    mkdir -p "${ROOTFS_DIR}/home/htp/.config/cosmic"
    cp -a "${ROOTFS_DIR}/etc/skel/.config/cosmic/." "${ROOTFS_DIR}/home/htp/.config/cosmic/"
    chroot "${ROOTFS_DIR}" chown -R htp:htp /home/htp/.config
fi

# Refresh initramfs cleanly and purge transient caches
chroot "${ROOTFS_DIR}" update-initramfs -u -k all || true
chroot "${ROOTFS_DIR}" apt-get clean
rm -rf "${ROOTFS_DIR}/var/lib/apt/lists/"* "${ROOTFS_DIR}/tmp/"*

cleanup_mounts
trap - EXIT

echo "[assemble-rootfs] Completed rootfs assembly at ${ROOTFS_DIR}"
