#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Offline COSMIC Rust Applets & Visual Assets .deb Packager
# Defaults to --dry-run; never installs packages onto the host system.

set -euo pipefail

# Default stays the source pin. HTP_VERSION or --version stamps a release tag.
VERSION="${HTP_VERSION:-0.0.1-alpha}"
PKG_NAME="htp-cosmic-applets"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COSMIC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APPLETS_DIR="${COSMIC_DIR}/applets"
MANIFEST_PATH="${APPLETS_DIR}/Cargo.toml"

detect_arch() {
    if command -v dpkg >/dev/null 2>&1; then
        dpkg --print-architecture
        return 0
    fi
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) uname -m ;;
    esac
}

DRY_RUN=true
WITH_LIBCOSMIC=false
OUT_DIR="${SCRIPT_DIR}/out"
ARCH="$(detect_arch)"
LIBCOSMIC_MANIFEST="${APPLETS_DIR}/libcosmic-native/Cargo.toml"

usage() {
    cat <<EOF
Hack the Planet OS COSMIC .deb Packager v${VERSION}

Usage:
  build-debs.sh [--out-dir DIR] [--arch <amd64|arm64>] [--version VER] [--with-libcosmic] [--dry-run|--execute]

Options:
  --out-dir DIR     Directory to write the built .deb package (default: ${SCRIPT_DIR}/out)
  --arch ARCH       Target Debian architecture (default: detected '${ARCH}')
  --version VER     Package version (default: HTP_VERSION, else 0.0.1-alpha). A single leading v is stripped.
  --with-libcosmic  Also build & bundle native libcosmic Wayland applet GUI binaries (requires online Pop!_OS build env)
  --dry-run         Print packaging plan and staged layout without building (default)
  --execute         Compile release binaries offline and build .deb via dpkg-deb (never installs)
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            OUT_DIR="${2:?missing directory after --out-dir}"
            shift 2
            ;;
        --arch)
            ARCH="${2:?missing architecture after --arch}"
            shift 2
            ;;
        --version)
            VERSION="${2:?missing version after --version}"
            shift 2
            ;;
        --with-libcosmic)
            WITH_LIBCOSMIC=true
            shift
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
        echo "Unsupported --arch '${ARCH}' (expected amd64 or arm64)" >&2
        exit 2
        ;;
esac

if [[ "${VERSION}" == v[0-9]* ]]; then
    VERSION="${VERSION#v}"
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]; then
    echo "Invalid version '${VERSION}' (expected MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    exit 2
fi

DEB_FILENAME="${PKG_NAME}_${VERSION}_${ARCH}.deb"
DEB_PATH="${OUT_DIR}/${DEB_FILENAME}"

echo "=== Hack the Planet OS .deb Packager v${VERSION} ==="
echo "Package : ${PKG_NAME}"
echo "Version : ${VERSION}"
echo "Arch    : ${ARCH}"
echo "Output  : ${DEB_PATH}"
echo "Mode    : $([[ "${DRY_RUN}" == "true" ]] && echo "dry-run" || echo "execute")"

if [[ "${DRY_RUN}" == "true" ]]; then
    cat <<EOF
[DRY-RUN] Would run:
  1. cargo build --release --offline --manifest-path "${MANIFEST_PATH}"
  2. Stage Debian package root:
     - /usr/bin/cosmic-applet-htp-net
     - /usr/bin/cosmic-applet-htp-status
$(if [[ "${WITH_LIBCOSMIC}" == "true" ]]; then echo "     - /usr/bin/cosmic-applet-htp-net-gui"; echo "     - /usr/bin/cosmic-applet-htp-status-gui"; fi)
     - /usr/libexec/htp-os/htp-anon.sh
     - /usr/share/applications/com.htpos.CosmicAppletNet.desktop
     - /usr/share/applications/com.htpos.CosmicAppletStatus.desktop
     - /usr/share/htp-os/theme/htp-dark.ron
     - /usr/share/htp-os/theme/htp-wallpaper.webp
     - /usr/share/htp-os/greeter/htp-greeter.ron
     - /usr/share/htp-os/greeter/htp-greeter-bg.webp
     - /usr/share/plymouth/themes/htp-os/htp-os.plymouth
     - /usr/share/plymouth/themes/htp-os/htp-os.script
     - /usr/share/plymouth/themes/htp-os/htp-owl-crest.png
  3. dpkg-deb --build <staging_dir> "${DEB_PATH}"
EOF
    exit 0
fi

if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo is required for --execute mode." >&2
    exit 1
fi
if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: dpkg-deb is required for --execute mode." >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/htp-deb-staging.XXXXXX")"
chmod 0755 "${STAGING_DIR}"
trap 'rm -rf "${STAGING_DIR}"' EXIT

echo "[1/3] Compiling release binaries offline..."
cargo build --release --offline --manifest-path "${MANIFEST_PATH}"

RELEASE_DIR="${APPLETS_DIR}/target/release"
for bin in cosmic-applet-htp-net cosmic-applet-htp-status; do
    if [[ ! -x "${RELEASE_DIR}/${bin}" ]]; then
        echo "Error: expected compiled binary missing: ${RELEASE_DIR}/${bin}" >&2
        exit 1
    fi
done

echo "[2/3] Staging package payload..."
install -d "${STAGING_DIR}/DEBIAN"
install -d "${STAGING_DIR}/usr/bin"
install -d "${STAGING_DIR}/usr/libexec/htp-os"
install -d "${STAGING_DIR}/usr/share/applications"
install -d "${STAGING_DIR}/usr/share/htp-os/theme"
install -d "${STAGING_DIR}/usr/share/htp-os/greeter"
install -d "${STAGING_DIR}/usr/share/plymouth/themes/htp-os"

install -m 0755 "${RELEASE_DIR}/cosmic-applet-htp-net" "${STAGING_DIR}/usr/bin/cosmic-applet-htp-net"
install -m 0755 "${RELEASE_DIR}/cosmic-applet-htp-status" "${STAGING_DIR}/usr/bin/cosmic-applet-htp-status"
if [[ "${WITH_LIBCOSMIC}" == "true" ]]; then
    echo "[1b/3] Compiling native libcosmic GUI applets..."
    cargo build --release --manifest-path "${LIBCOSMIC_MANIFEST}"
    LIBCOSMIC_RELEASE_DIR="${APPLETS_DIR}/libcosmic-native/target/release"
    for gui_bin in cosmic-applet-htp-net-gui cosmic-applet-htp-status-gui; do
        if [[ -x "${LIBCOSMIC_RELEASE_DIR}/${gui_bin}" ]]; then
            install -m 0755 "${LIBCOSMIC_RELEASE_DIR}/${gui_bin}" "${STAGING_DIR}/usr/bin/${gui_bin}"
        fi
    done
fi
install -m 0755 "${COSMIC_DIR}/opsec/htp-anon.sh" "${STAGING_DIR}/usr/libexec/htp-os/htp-anon.sh"

install -m 0644 "${APPLETS_DIR}/desktop/com.htpos.CosmicAppletNet.desktop" "${STAGING_DIR}/usr/share/applications/com.htpos.CosmicAppletNet.desktop"
install -m 0644 "${APPLETS_DIR}/desktop/com.htpos.CosmicAppletStatus.desktop" "${STAGING_DIR}/usr/share/applications/com.htpos.CosmicAppletStatus.desktop"

install -m 0644 "${COSMIC_DIR}/theme/htp-dark.ron" "${STAGING_DIR}/usr/share/htp-os/theme/htp-dark.ron"
install -m 0644 "${COSMIC_DIR}/theme/htp-wallpaper.webp" "${STAGING_DIR}/usr/share/htp-os/theme/htp-wallpaper.webp"
install -m 0644 "${COSMIC_DIR}/greeter/htp-greeter.ron" "${STAGING_DIR}/usr/share/htp-os/greeter/htp-greeter.ron"
install -m 0644 "${COSMIC_DIR}/greeter/htp-greeter-bg.webp" "${STAGING_DIR}/usr/share/htp-os/greeter/htp-greeter-bg.webp"
install -m 0644 "${COSMIC_DIR}/plymouth/htp-os/htp-os.plymouth" "${STAGING_DIR}/usr/share/plymouth/themes/htp-os/htp-os.plymouth"
install -m 0644 "${COSMIC_DIR}/plymouth/htp-os/htp-os.script" "${STAGING_DIR}/usr/share/plymouth/themes/htp-os/htp-os.script"
install -m 0644 "${COSMIC_DIR}/plymouth/htp-os/htp-owl-crest.png" "${STAGING_DIR}/usr/share/plymouth/themes/htp-os/htp-owl-crest.png"

INSTALLED_SIZE_KB="$(du -sk "${STAGING_DIR}/usr" | awk '{print $1}')"

cat > "${STAGING_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE_KB}
Maintainer: Hack the Planet OS Team <ops@htp-os.local>
Description: Hack the Planet OS COSMIC panel applets and cyber-dark visual assets
 Provides cosmic-applet-htp-net, cosmic-applet-htp-status, htp-anon.sh,
 desktop entries, COSMIC greeter theme, and Plymouth boot splash assets.
EOF

echo "[3/3] Building .deb package..."
if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
    dpkg-deb --root-owner-group --build "${STAGING_DIR}" "${DEB_PATH}"
else
    dpkg-deb --build "${STAGING_DIR}" "${DEB_PATH}"
fi

echo "Built package: ${DEB_PATH}"
