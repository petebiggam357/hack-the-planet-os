#!/usr/bin/env bash
# Resolve the htp-os product version for release and image workflows.
#
# Precedence:
#   1. A version tag ref (refs/tags/v*) — the tag name with one leading "v" removed.
#   2. An explicit version input (leading "v" removed when the remainder is a version).
#   3. [project].version in pyproject.toml.
#
# A tag ref always wins, including on workflow_dispatch of that tag, so the
# published release version cannot drift from the tag. Prints:
#   version=...
#   prerelease=true|false
#   source=tag|input|pyproject
# With --github-output, the same lines are appended to $GITHUB_OUTPUT when set.
# alpha / beta / rc versions are reported as prereleases.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

REF="${GITHUB_REF:-}"
INPUT=""
EVENT_NAME="${GITHUB_EVENT_NAME:-}"
PYPROJECT="${REPO_ROOT}/pyproject.toml"
GITHUB_OUTPUT_MODE=false

usage() {
    cat <<EOF
Usage: resolve-release-version.sh [--ref REF] [--input VERSION] [--event-name NAME] [--pyproject PATH] [--github-output]

Resolve the product version. See the script header for precedence.
EOF
}

trim() {
    local value="$1"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "${value}"
}

version_ok() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$ ]]
}

normalize_version() {
    local raw
    raw="$(trim "$1")"
    local candidate="${raw}"
    if [[ "${candidate}" == v* ]]; then
        candidate="${candidate#v}"
    fi
    if version_ok "${candidate}"; then
        printf '%s' "${candidate}"
        return 0
    fi
    echo "Invalid version '${raw}' (expected v?MAJOR.MINOR.PATCH with an optional prerelease suffix)" >&2
    return 1
}

is_prerelease() {
    # Identifiers alpha, beta, and rc (optionally followed by .N or digits).
    [[ "$1" =~ (^|[.-])(alpha|beta|rc)([0-9.]|$) ]]
}

read_pyproject_version() {
    python3 - "${PYPROJECT}" <<'PY'
import sys
import tomllib
from pathlib import Path

path = Path(sys.argv[1])
if not path.is_file():
    sys.exit(f"pyproject.toml not found: {path}")
data = tomllib.loads(path.read_text(encoding="utf-8"))
version = str((data.get("project") or {}).get("version") or "").strip()
if not version:
    sys.exit(f"project.version missing in {path}")
print(version)
PY
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref)
            REF="${2:?missing ref after --ref}"
            shift 2
            ;;
        --input)
            INPUT="${2-}"
            shift 2
            ;;
        --event-name)
            EVENT_NAME="${2-}"
            shift 2
            ;;
        --pyproject)
            PYPROJECT="${2:?missing path after --pyproject}"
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

INPUT="$(trim "${INPUT}")"
SOURCE=""
VERSION=""

if [[ "${REF}" == refs/tags/v* ]]; then
    tag="${REF#refs/tags/}"
    VERSION="$(normalize_version "${tag}")"
    SOURCE="tag"
    if [[ -n "${INPUT}" ]]; then
        input_version=""
        if input_version="$(normalize_version "${INPUT}" 2>/dev/null)"; then
            :
        fi
        if [[ "${input_version}" != "${VERSION}" ]]; then
            echo "Ignoring version input '${INPUT}'; tag ${tag} sets the version to ${VERSION}." >&2
        fi
    fi
elif [[ -n "${INPUT}" ]]; then
    VERSION="$(normalize_version "${INPUT}")"
    SOURCE="input"
else
    VERSION="$(normalize_version "$(read_pyproject_version)")"
    SOURCE="pyproject"
fi

PRERELEASE="false"
if is_prerelease "${VERSION}"; then
    PRERELEASE="true"
fi

emit() {
    printf '%s=%s\n' "$1" "$2"
    if [[ "${GITHUB_OUTPUT_MODE}" == "true" && -n "${GITHUB_OUTPUT:-}" ]]; then
        printf '%s=%s\n' "$1" "$2" >> "${GITHUB_OUTPUT}"
    fi
}

emit version "${VERSION}"
emit prerelease "${PRERELEASE}"
emit source "${SOURCE}"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        echo "### Resolved version"
        echo ""
        echo "- Version: \`${VERSION}\`"
        echo "- Source: ${SOURCE}"
        echo "- Prerelease: ${PRERELEASE}"
        if [[ -n "${EVENT_NAME}" ]]; then
            echo "- Event: ${EVENT_NAME}"
        fi
    } >> "${GITHUB_STEP_SUMMARY}"
fi
