"""Tests for `iot-nano` manifests, super-small flavors, `htp-box-iot`, `build-iot.sh`, SBOM, and showcase UI."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from htp.manifests import find_repo_root, load_manifest, validate_all_manifests


REPO_ROOT = find_repo_root()
IOT_SCRIPT = REPO_ROOT / "build" / "iot" / "build-iot.sh"
SBOM_SCRIPT = REPO_ROOT / "build" / "scripts" / "generate-sbom.py"
BUILD_IMAGES_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "build-images.yml"
SITE_HTML = REPO_ROOT / "site" / "index.html"
SITE_APP_JS = REPO_ROOT / "site" / "app.js"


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


def test_iot_nano_manifest_and_sub_1gb_flavors() -> None:
    assert validate_all_manifests(REPO_ROOT) == []

    iot = load_manifest("iot-nano.yaml", REPO_ROOT)
    assert iot["version"] == "0.0.1-alpha"
    assert iot["desktop_environment"] == "none (headless)"
    assert iot["size_budget_mb"] == 850
    assert iot["size_budget_mb"] < 1000
    assert set(iot["arches"]) >= {"amd64", "arm64"}

    groups = iot["groups"]
    assert groups["hardware_bus"]["tools"] == [
        "minicom",
        "picocom",
        "openocd",
        "flashrom",
        "i2c-tools",
        "spi-tools",
        "sigrok-cli",
        "esptool",
    ]
    assert groups["iot_protocols"]["tools"] == [
        "mosquitto-clients",
        "bluez",
        "nmap",
        "tcpdump",
        "socat",
        "tshark",
        "can-utils",
    ]
    assert groups["firmware_triage"]["tools"] == [
        "binwalk",
        "squashfs-tools",
        "mtd-utils",
        "u-boot-tools",
    ]
    assert groups["iot_blue_sensor"]["tools"] == [
        "nftables",
        "wireguard-tools",
        "yara",
        "auditd",
    ]

    flavors = load_manifest("flavors.yaml", REPO_ROOT)["flavors"]
    iot_arm64 = flavors["iot-arm64"]
    iot_amd64 = flavors["iot-amd64"]

    assert iot_arm64["tier"] == "iot-nano"
    assert iot_arm64["arch"] == "arm64"
    assert iot_arm64["format"] == "img.xz"
    assert iot_arm64["bootloader"] == "rpi-uboot"
    assert iot_arm64["size_budget_gb"] < 1.0
    assert iot_arm64["size_budget_gb"] == 0.85
    assert iot_arm64["prebaked_toolboxes"] == ["htp-box-iot"]
    assert iot_arm64["prebaked_ai_tier"] == "edge-nano"

    assert iot_amd64["tier"] == "iot-nano"
    assert iot_amd64["arch"] == "amd64"
    assert iot_amd64["format"] == "iso"
    assert iot_amd64["bootloader"] == "systemd-boot"
    assert iot_amd64["size_budget_gb"] < 1.0
    assert iot_amd64["size_budget_gb"] == 0.90
    assert iot_amd64["prebaked_toolboxes"] == ["htp-box-iot"]
    assert iot_amd64["prebaked_ai_tier"] == "edge-nano"

    for full_id in ("full-amd64", "full-amd64-nvidia", "full-arm64"):
        assert "htp-box-iot" in flavors[full_id]["prebaked_toolboxes"]


def test_edge_nano_ai_tier_and_htp_box_iot_container() -> None:
    ai_native = load_manifest("ai-native.yaml", REPO_ROOT)
    edge_nano = ai_native["hardware_tiers"]["edge-nano"]
    assert set(edge_nano["arches"]) >= {"amd64", "arm64"}
    assert edge_nano["default_model"] == "qwen2.5:0.5b-instruct-q4_K_M"
    assert edge_nano["mcp_over_ssh"] is True

    toolboxes = load_manifest("toolboxes.yaml", REPO_ROOT)["toolboxes"]
    iot_box = toolboxes["htp-box-iot"]
    assert set(iot_box["platforms"]) == {"linux/amd64", "linux/arm64"}

    cf_path = REPO_ROOT / iot_box["containerfile"]
    assert cf_path.is_file()
    cf_text = cf_path.read_text(encoding="utf-8")
    assert "FROM debian:bookworm-slim" in cf_text
    for pkg in (
        "binwalk",
        "squashfs-tools",
        "i2c-tools",
        "can-utils",
        "mosquitto-clients",
        "tcpdump",
        "yara",
        "openocd",
        "picocom",
        "socat",
        "jq",
        "esptool",
        "pyserial",
    ):
        assert pkg in cf_text


@pytest.mark.parametrize("arch", ["arm64", "amd64"])
def test_build_iot_dry_run_and_prepare_tree(tmp_path: Path, arch: str) -> None:
    assert IOT_SCRIPT.is_file()
    assert os.access(IOT_SCRIPT, os.X_OK), "build/iot/build-iot.sh must be executable"
    subprocess.run(["bash", "-n", str(IOT_SCRIPT)], check=True)

    dry = subprocess.run(
        ["bash", str(IOT_SCRIPT), "--arch", arch, "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"iot-{arch}" in dry.stdout
    assert "htp-box-iot" in dry.stdout
    assert "edge-nano" in dry.stdout
    assert "[DRY-RUN]" in dry.stdout

    tree_dir = tmp_path / f"iot-{arch}"
    prep = subprocess.run(
        ["bash", str(IOT_SCRIPT), "--arch", arch, "--prepare-tree", str(tree_dir)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"Staged headless IoT workspace (iot-{arch})" in prep.stdout
    assert "[DRY-RUN]" in prep.stdout

    required_files = [
        tree_dir / "htp-flavor.env",
        tree_dir / "manifests" / "iot-nano.yaml",
        tree_dir / "boot" / "cmdline-headless.txt",
        tree_dir / "etc" / "systemd" / "system" / "htp-iot-sensor.service",
        tree_dir / "etc" / "nftables.d" / "htp-iot-drop.nft",
        tree_dir / "toolboxes" / "htp-box-iot.yaml",
        tree_dir / "etc" / "htp-os" / "toolboxes" / "htp-box-iot.yaml",
    ]
    for path in required_files:
        assert path.is_file(), f"Missing staged IoT file: {path}"

    env_map = _parse_env_file(tree_dir / "htp-flavor.env")
    assert env_map["HTP_VERSION"] == "0.0.1-alpha"
    assert env_map["HTP_FLAVOR"] == "iot-nano"
    assert env_map["HTP_FLAVOR_ID"] == f"iot-{arch}"
    assert env_map["HTP_ARCH"] == arch
    assert float(env_map["HTP_SIZE_BUDGET_GB"]) < 1.0
    assert env_map["HTP_PREBAKED_TOOLBOXES"] == "htp-box-iot"
    assert env_map["HTP_PREBAKED_AI_TIER"] == "edge-nano"

    cmdline = (tree_dir / "boot" / "cmdline-headless.txt").read_text(encoding="utf-8")
    assert "multi-user.target" in cmdline
    assert "console=" in cmdline

    unit = (tree_dir / "etc" / "systemd" / "system" / "htp-iot-sensor.service").read_text(encoding="utf-8")
    assert "NoNewPrivileges=true" in unit
    assert "ProtectSystem=strict" in unit

    nft = (tree_dir / "etc" / "nftables.d" / "htp-iot-drop.nft").read_text(encoding="utf-8")
    assert "table inet htp_iot_drop" in nft
    assert "policy drop;" in nft

    box_desc = yaml.safe_load((tree_dir / "toolboxes" / "htp-box-iot.yaml").read_text(encoding="utf-8"))
    assert box_desc["name"] == "htp-box-iot"
    assert box_desc["version"] == "0.0.1-alpha"
    assert box_desc["flavor"] == f"iot-{arch}"


def test_build_iot_non_root_execute_guard() -> None:
    if os.geteuid() != 0:
        proc = subprocess.run(
            ["bash", str(IOT_SCRIPT), "--arch", "arm64", "--execute"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert "requires root privileges" in proc.stderr


def test_sbom_and_build_images_workflow_include_iot_nano(tmp_path: Path) -> None:
    sbom_path = tmp_path / "iot-sbom.cdx.json"
    subprocess.run(
        [sys.executable, str(SBOM_SCRIPT), "--output", str(sbom_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    names = {c["name"] for c in sbom["components"]}
    assert {
        "htp-box-iot",
        "iot-arm64",
        "iot-amd64",
        "qwen2.5:0.5b-instruct-q4_K_M",
        "openocd",
        "esptool",
        "mosquitto-clients",
        "binwalk",
    }.issubset(names)

    workflow_raw = BUILD_IMAGES_WORKFLOW.read_text(encoding="utf-8")
    workflow = yaml.safe_load(workflow_raw)
    assert "iot-nano-staging" in workflow["jobs"]
    iot_runs = "\n".join(str(step.get("run", "")) for step in workflow["jobs"]["iot-nano-staging"]["steps"])
    assert "./build/iot/build-iot.sh" in iot_runs
    assert "--prepare-tree" in iot_runs


def test_site_iot_nano_flavor_and_htp_iot_tab() -> None:
    html = SITE_HTML.read_text(encoding="utf-8")
    js = SITE_APP_JS.read_text(encoding="utf-8")

    assert 'data-cli="htp-iot"' in html
    assert ">htp-iot</button>" in html
    assert '"htp-iot":' in js
    assert "iot-arm64" in js
    assert "iot-nano" in js
    assert "htp-box-iot" in js
    assert "edge-nano" in js
    assert "< 900 MB Headless IoT" in js
