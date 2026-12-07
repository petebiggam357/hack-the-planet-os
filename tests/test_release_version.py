"""Version resolution for tag-driven releases and packaging overrides."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
RESOLVER = REPO_ROOT / "build" / "scripts" / "resolve-release-version.sh"
DEB_SCRIPT = REPO_ROOT / "cosmic" / "packaging" / "build-debs.sh"
ISO_SCRIPT = REPO_ROOT / "build" / "iso" / "build-iso.sh"
RPI5_SCRIPT = REPO_ROOT / "build" / "arm64" / "build-rpi5.sh"
JETSON_SCRIPT = REPO_ROOT / "build" / "arm64" / "setup-jetson.sh"
IOT_SCRIPT = REPO_ROOT / "build" / "iot" / "build-iot.sh"
SBOM_SCRIPT = REPO_ROOT / "build" / "scripts" / "generate-sbom.py"


def _env(**overrides: str) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("HTP_VERSION", None)
    env.pop("GITHUB_OUTPUT", None)
    env.pop("GITHUB_REF", None)
    env.pop("GITHUB_EVENT_NAME", None)
    env.update(overrides)
    return env


def _parse_kv(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value
    return values


def _resolve(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(RESOLVER), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=env if env is not None else _env(),
        check=False,
    )


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('\\"', '"')
        values[key.strip()] = val
    return values


def test_resolver_script_is_executable() -> None:
    assert os.access(RESOLVER, os.X_OK)


@pytest.mark.parametrize(
    ("ref", "expected", "prerelease"),
    [
        ("refs/tags/v0.0.2-alpha", "0.0.2-alpha", "true"),
        ("refs/tags/v1.2.3-beta.1", "1.2.3-beta.1", "true"),
        ("refs/tags/v1.2.3-rc.2", "1.2.3-rc.2", "true"),
        ("refs/tags/v1.2.3-rc1", "1.2.3-rc1", "true"),
        ("refs/tags/v1.2.3", "1.2.3", "false"),
    ],
)
def test_resolver_tag_ref(ref: str, expected: str, prerelease: str) -> None:
    proc = _resolve("--ref", ref, "--event-name", "push")
    assert proc.returncode == 0, proc.stderr
    parsed = _parse_kv(proc.stdout)
    assert parsed["version"] == expected
    assert parsed["prerelease"] == prerelease
    assert parsed["source"] == "tag"


def test_resolver_tag_ignores_conflicting_input() -> None:
    proc = _resolve("--ref", "refs/tags/v0.0.2-alpha", "--input", "9.9.9")
    assert proc.returncode == 0, proc.stderr
    parsed = _parse_kv(proc.stdout)
    assert parsed["version"] == "0.0.2-alpha"
    assert parsed["source"] == "tag"
    assert "Ignoring version input" in proc.stderr


def test_resolver_manual_input_and_pyproject_fallback(tmp_path: Path) -> None:
    manual = _resolve("--ref", "refs/heads/main", "--input", "v1.4.0", "--event-name", "workflow_dispatch")
    assert manual.returncode == 0, manual.stderr
    parsed = _parse_kv(manual.stdout)
    assert parsed == {"version": "1.4.0", "prerelease": "false", "source": "input"}

    fallback = _resolve("--ref", "refs/heads/main", "--input", "  ")
    assert fallback.returncode == 0, fallback.stderr
    parsed = _parse_kv(fallback.stdout)
    assert parsed["version"] == "0.0.1-alpha"
    assert parsed["prerelease"] == "true"
    assert parsed["source"] == "pyproject"

    output_file = tmp_path / "github-output.txt"
    recorded = _resolve(
        "--ref",
        "refs/heads/main",
        "--input", "0.0.3-beta",
        "--github-output",
        env=_env(GITHUB_OUTPUT=str(output_file)),
    )
    assert recorded.returncode == 0, recorded.stderr
    assert _parse_kv(output_file.read_text(encoding="utf-8")) == _parse_kv(recorded.stdout)
    assert _parse_kv(recorded.stdout)["version"] == "0.0.3-beta"
    assert _parse_kv(recorded.stdout)["prerelease"] == "true"


def test_resolver_rejects_non_semver_tag() -> None:
    proc = _resolve("--ref", "refs/tags/vnot-a-version")
    assert proc.returncode != 0
    assert "Invalid version" in proc.stderr


def test_build_debs_version_override_and_default() -> None:
    default = subprocess.run(
        ["bash", str(DEB_SCRIPT), "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert "Version : 0.0.1-alpha" in default.stdout
    assert "htp-cosmic-applets_0.0.1-alpha_" in default.stdout

    flagged = subprocess.run(
        ["bash", str(DEB_SCRIPT), "--version", "v0.0.2-alpha", "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(HTP_VERSION="9.9.9"),
        check=True,
    )
    assert "Version : 0.0.2-alpha" in flagged.stdout
    assert "htp-cosmic-applets_0.0.2-alpha_" in flagged.stdout

    invalid = subprocess.run(
        ["bash", str(DEB_SCRIPT), "--version", "not-a-version", "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert invalid.returncode == 2
    assert "Invalid version" in invalid.stderr


def test_build_iso_version_override(tmp_path: Path) -> None:
    tree_dir = tmp_path / "live-build-core-amd64"
    proc = subprocess.run(
        [
            "bash",
            str(ISO_SCRIPT),
            "--flavor",
            "core",
            "--arch",
            "amd64",
            "--version",
            "0.0.2-beta",
            "--prepare-tree",
            str(tree_dir),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert "[DRY-RUN]" in proc.stdout
    env_map = _parse_env_file(tree_dir / "htp-flavor.env")
    assert env_map["HTP_VERSION"] == "0.0.2-beta"
    assert env_map["HTP_ISO_NAME"] == "htp-os-0.0.2-beta-core-amd64.iso"


def test_image_staging_scripts_honor_version(tmp_path: Path) -> None:
    rpi_dir = tmp_path / "rpi5"
    subprocess.run(
        ["bash", str(RPI5_SCRIPT), "--prepare-tree", str(rpi_dir), "--version", "0.0.4-rc.1"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert _parse_env_file(rpi_dir / "htp-flavor.env")["HTP_VERSION"] == "0.0.4-rc.1"

    jetson_dir = tmp_path / "jetson"
    subprocess.run(
        ["bash", str(JETSON_SCRIPT), "--target-root", str(jetson_dir), "--version", "0.0.4-rc.1"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert _parse_env_file(jetson_dir / "etc" / "htp-os" / "ollama-jetson.env")["HTP_VERSION"] == "0.0.4-rc.1"

    iot_dir = tmp_path / "iot"
    subprocess.run(
        ["bash", str(IOT_SCRIPT), "--arch", "amd64", "--prepare-tree", str(iot_dir), "--version", "0.0.4-rc.1"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert _parse_env_file(iot_dir / "htp-flavor.env")["HTP_VERSION"] == "0.0.4-rc.1"


def test_generate_sbom_version_override_matches_default_and_can_diverge(tmp_path: Path) -> None:
    default_path = tmp_path / "default.cdx.json"
    same_path = tmp_path / "same.cdx.json"
    tagged_path = tmp_path / "tagged.cdx.json"
    base_cmd = [sys.executable, str(SBOM_SCRIPT)]

    default = subprocess.run(
        [*base_cmd, "--output", str(default_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert default.returncode == 0
    same = subprocess.run(
        [*base_cmd, "--version", "v0.0.1-alpha", "--output", str(same_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert same.returncode == 0
    assert default_path.read_bytes() == same_path.read_bytes()

    tagged = subprocess.run(
        [*base_cmd, "--version", "0.0.2-alpha", "--output", str(tagged_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
    )
    assert tagged.returncode == 0
    sbom = json.loads(tagged_path.read_text(encoding="utf-8"))
    assert sbom["metadata"]["component"]["version"] == "0.0.2-alpha"
    assert sbom["dependencies"][0]["ref"] == "pkg:generic/htp-os@0.0.2-alpha"
    by_name = {item["name"]: item for item in sbom["components"]}
    assert by_name["htp-box-net"]["version"] == "0.0.2-alpha"
    assert by_name["cosmic-applet-htp-net"]["version"] == "0.0.1-alpha"

    invalid = subprocess.run(
        [*base_cmd, "--version", "nope", "--output", str(tmp_path / "bad.cdx.json")],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert invalid.returncode == 2
    assert "Invalid version" in invalid.stderr
