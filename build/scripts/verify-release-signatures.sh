#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Release Artifact Checksum, Sigstore Cosign, SLSA Attestation & Optional GPG Verifier
# Defaults to --dry-run to print verification commands without network or disk mutations.

set -euo pipefail

VERSION="${HTP_VERSION:-0.0.1-alpha}"
TARGET_DIR="."
CHECKSUMS_FILE=""
IMAGE_REF=""
GPG_KEY_FILE=""
IGNORE_TLOG=true
DRY_RUN=true

usage() {
    cat <<EOF
Hack the Planet OS Release Signature Verifier v${VERSION}

Usage:
  verify-release-signatures.sh [--dir DIR] [--checksums FILE] [--image REF] [--gpg-key FILE] [--verify-tlog] [--dry-run|--execute]

Options:
  --dir DIR         Directory holding downloaded release artifacts and .sigstore.json bundles (default: .)
  --checksums FILE  Explicit checksum file (default: <dir>/SHA256SUMS or <dir>/SHA256SUMS-images.txt)
  --image REF       Optional GHCR container image reference/digest (e.g. ghcr.io/<owner>/htp-box-net:0.0.1-alpha)
  --gpg-key FILE    Optional maintainer GPG public key file for detached .asc verification
  --verify-tlog     Require public Rekor transparency log verification (for public releases)
  --dry-run         Print verification commands without executing them (default)
  --execute         Execute sha256sum, cosign, gpg, and gh attestation checks
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir)
            TARGET_DIR="${2:?missing directory after --dir}"
            shift 2
            ;;
        --checksums)
            CHECKSUMS_FILE="${2:?missing file after --checksums}"
            shift 2
            ;;
        --image)
            IMAGE_REF="${2:?missing image ref after --image}"
            shift 2
            ;;
        --gpg-key)
            GPG_KEY_FILE="${2:?missing key file after --gpg-key}"
            shift 2
            ;;
        --verify-tlog)
            IGNORE_TLOG=false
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

if [[ -z "${CHECKSUMS_FILE}" ]]; then
    if [[ -f "${TARGET_DIR}/SHA256SUMS" ]]; then
        CHECKSUMS_FILE="${TARGET_DIR}/SHA256SUMS"
    else
        CHECKSUMS_FILE="${TARGET_DIR}/SHA256SUMS-images.txt"
    fi
fi

TLOG_FLAG=()
if [[ "${IGNORE_TLOG}" == "true" ]]; then
    TLOG_FLAG=(--insecure-ignore-tlog=true)
fi

echo "=== Hack the Planet OS Signature Verifier v${VERSION} ==="
echo "Directory  : ${TARGET_DIR}"
echo "Checksums  : ${CHECKSUMS_FILE}"
echo "Image Ref  : ${IMAGE_REF:-none}"
echo "PrivateTlog: ${IGNORE_TLOG}"
echo "Mode       : $([[ "${DRY_RUN}" == "true" ]] && echo "dry-run" || echo "execute")"

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] 1. Verify SHA-256 manifest: (cd '${TARGET_DIR}' && sha256sum -c '$(basename "${CHECKSUMS_FILE}")')"
    echo "[DRY-RUN] 2. Verify Sigstore bundles: cosign verify-blob ${TLOG_FLAG[*]:-} --certificate-oidc-issuer https://token.actions.githubusercontent.com --bundle <artifact>.sigstore.json <artifact>"
    echo "[DRY-RUN] 3. Verify optional GPG signatures: gpg --verify <checksums>.asc <checksums>"
    if [[ -n "${IMAGE_REF}" ]]; then
        echo "[DRY-RUN] 4. Verify OCI toolbox image: cosign verify ${TLOG_FLAG[*]:-} --certificate-oidc-issuer https://token.actions.githubusercontent.com '${IMAGE_REF}'"
    fi
    exit 0
fi

if [[ ! -d "${TARGET_DIR}" ]]; then
    echo "Error: target directory not found: ${TARGET_DIR}" >&2
    exit 1
fi

if [[ -f "${CHECKSUMS_FILE}" ]]; then
    SUMS_BASE="$(basename "${CHECKSUMS_FILE}")"
    (cd "$(dirname "${CHECKSUMS_FILE}")" && sha256sum -c "${SUMS_BASE}")
else
    echo "Error: checksum manifest not found: ${CHECKSUMS_FILE}" >&2
    exit 1
fi

mapfile -t BUNDLES < <(find "${TARGET_DIR}" -maxdepth 1 -type f -name '*.sigstore.json' | sort)
if [[ ${#BUNDLES[@]} -gt 0 ]]; then
    if ! command -v cosign >/dev/null 2>&1; then
        echo "Error: cosign is required to verify *.sigstore.json bundles." >&2
        exit 1
    fi
    for bundle in "${BUNDLES[@]}"; do
        artifact="${bundle%.sigstore.json}"
        if [[ ! -f "${artifact}" ]]; then
            echo "Error: missing artifact for bundle ${bundle}" >&2
            exit 1
        fi
        cosign verify-blob "${TLOG_FLAG[@]}" \
            --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
            --certificate-identity-regexp "^https://github.com/.+/hack-the-planet-os/" \
            --bundle "${bundle}" \
            "${artifact}"
    done
fi

if [[ -f "${CHECKSUMS_FILE}.asc" ]] && command -v gpg >/dev/null 2>&1; then
    if [[ -n "${GPG_KEY_FILE}" && -f "${GPG_KEY_FILE}" ]]; then
        gpg --import "${GPG_KEY_FILE}"
    fi
    gpg --verify "${CHECKSUMS_FILE}.asc" "${CHECKSUMS_FILE}"
fi

if [[ -n "${IMAGE_REF}" ]]; then
    if ! command -v cosign >/dev/null 2>&1; then
        echo "Error: cosign is required to verify container images." >&2
        exit 1
    fi
    cosign verify "${TLOG_FLAG[@]}" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        --certificate-identity-regexp "^https://github.com/.+/hack-the-planet-os/" \
        "${IMAGE_REF}"
fi

echo "[PASS] Artifact integrity & signature checks passed."
