#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# Packages release images for GitHub Releases (<2 GiB direct or split .partXX chunks + reassemble script)
# and records optional external CDN / Cloudflare R2 download metadata.

set -euo pipefail

INPUT_FILE=""
OUT_DIR=""
MAX_CHUNK_MB=1900
R2_PUBLIC_URL=""
GITHUB_OUTPUT_MODE=false

usage() {
    cat <<EOF
Hack the Planet OS Release Asset Packager

Usage:
  package-release-asset.sh --file PATH --out-dir DIR [--max-chunk-mb N] [--r2-public-url URL] [--github-output]

Options:
  --file PATH           Input image file (.iso, .qcow2, .ova, .img.xz, etc.)
  --out-dir DIR         Output directory for packaged release files and checksums
  --max-chunk-mb N      Maximum chunk size in MiB before splitting [default: 1900]
  --r2-public-url URL   Optional public base URL if intact file is also mirrored to Cloudflare R2
  --github-output       Append mode/basename/r2_url to \$GITHUB_OUTPUT when set
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --file)
            INPUT_FILE="${2:?missing file path after --file}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:?missing directory after --out-dir}"
            shift 2
            ;;
        --max-chunk-mb)
            MAX_CHUNK_MB="${2:?missing size after --max-chunk-mb}"
            shift 2
            ;;
        --r2-public-url)
            if [[ $# -lt 2 ]]; then
                echo "Error: missing argument after --r2-public-url" >&2
                exit 2
            fi
            R2_PUBLIC_URL="$2"
            shift 2
            ;;
        --github-output)
            GITHUB_OUTPUT_MODE=true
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

if [[ -z "${INPUT_FILE}" || ! -f "${INPUT_FILE}" ]]; then
    echo "Error: --file must point to an existing file (got: '${INPUT_FILE}')" >&2
    exit 2
fi

if [[ -z "${OUT_DIR}" ]]; then
    echo "Error: --out-dir is required." >&2
    exit 2
fi

if [[ ! "${MAX_CHUNK_MB}" =~ ^[0-9]+$ ]] || [[ "${MAX_CHUNK_MB}" -lt 1 ]]; then
    echo "Invalid --max-chunk-mb '${MAX_CHUNK_MB}' (expected positive integer)" >&2
    exit 2
fi

mkdir -p "${OUT_DIR}"
ABS_IN="$(cd "$(dirname "${INPUT_FILE}")" && pwd)/$(basename "${INPUT_FILE}")"
ABS_OUT="$(cd "${OUT_DIR}" && pwd)"
BASENAME="$(basename "${ABS_IN}")"
FILE_BYTES="$(wc -c < "${ABS_IN}" | tr -d '[:space:]')"
LIMIT_BYTES="$((MAX_CHUNK_MB * 1024 * 1024))"

# Always emit intact SHA256 checksum
(cd "$(dirname "${ABS_IN}")" && sha256sum "${BASENAME}" > "${ABS_OUT}/${BASENAME}.sha256")

if [[ "${FILE_BYTES}" -le "${LIMIT_BYTES}" ]]; then
    MODE="direct"
    if [[ "${ABS_IN}" != "${ABS_OUT}/${BASENAME}" ]]; then
        cp -f "${ABS_IN}" "${ABS_OUT}/${BASENAME}"
    fi
else
    MODE="split"
    rm -f "${ABS_OUT}/${BASENAME}.part"*
    split -b "${MAX_CHUNK_MB}m" -d -a 2 "${ABS_IN}" "${ABS_OUT}/${BASENAME}.part"
    (
        cd "${ABS_OUT}"
        sha256sum "${BASENAME}.part"[0-9][0-9]* > "${BASENAME}.parts.sha256"
    )
    REASSEMBLE="${ABS_OUT}/reassemble-${BASENAME}.sh"
    cat <<EOF > "${REASSEMBLE}"
#!/usr/bin/env bash
set -euo pipefail
sha256sum -c "${BASENAME}.parts.sha256"
cat "${BASENAME}.part"[0-9][0-9]* > "${BASENAME}"
sha256sum -c "${BASENAME}.sha256"
echo "Reassembled and verified: ${BASENAME}"
EOF
    chmod 0755 "${REASSEMBLE}"
fi

echo "MODE=${MODE}"
echo "BASENAME=${BASENAME}"
echo "BYTES=${FILE_BYTES}"

if [[ -n "${R2_PUBLIC_URL}" ]]; then
    R2_FULL_URL="${R2_PUBLIC_URL%/}/${BASENAME}"
    echo "R2_URL=${R2_FULL_URL}"
    printf '%s\n' "${R2_FULL_URL}" > "${ABS_OUT}/${BASENAME}.r2-url.txt"
fi

if [[ "${GITHUB_OUTPUT_MODE}" == "true" && -n "${GITHUB_OUTPUT:-}" ]]; then
    {
        echo "mode=${MODE}"
        echo "basename=${BASENAME}"
        echo "bytes=${FILE_BYTES}"
        if [[ -n "${R2_PUBLIC_URL}" ]]; then
            echo "r2_url=${R2_PUBLIC_URL%/}/${BASENAME}"
        fi
    } >> "${GITHUB_OUTPUT}"
fi
