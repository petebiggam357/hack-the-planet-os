"""Tests for public image-build workflows, ARM64 staging trees, and COSMIC GUI feature gate."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
ISO_SCRIPT = REPO_ROOT / "build" / "iso" / "build-iso.sh"
RPI5_SCRIPT = REPO_ROOT / "build" / "arm64" / "build-rpi5.sh"
JETSON_SCRIPT = REPO_ROOT / "build" / "arm64" / "setup-jetson.sh"
BUILD_IMAGES_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "build-images.yml"
APPLETS_MANIFEST = REPO_ROOT / "cosmic" / "applets" / "Cargo.toml"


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


def test_build_iso_execute_pipeline_structure_and_non_root_guard() -> None:
    text = ISO_SCRIPT.read_text(encoding="utf-8")
    assert "--prepare-tree" in text
    assert "lb config" in text
    assert "lb build" in text
    assert "live-build-${FLAVOR_ID}" in text

    if os.geteuid() != 0:
        proc = subprocess.run(
            ["bash", str(ISO_SCRIPT), "--execute"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert "requires root privileges" in proc.stderr


def test_build_rpi5_prepare_tree(tmp_path: Path) -> None:
    tree_dir = tmp_path / "rpi5-arm64"
    proc = subprocess.run(
        ["bash", str(RPI5_SCRIPT), "--prepare-tree", str(tree_dir)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"Staged Raspberry Pi 5 arm64 workspace: {tree_dir}" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout

    expected_files = [
        tree_dir / "boot" / "firmware" / "config.txt",
        tree_dir / "boot" / "firmware" / "cmdline.txt",
        tree_dir / "boot" / "uboot" / "extlinux" / "extlinux.conf",
        tree_dir / "manifests" / "flavors.yaml",
        tree_dir / "manifests" / "toolboxes.yaml",
        tree_dir / "rootfs" / "usr" / "share" / "htp-os" / "manifests" / "flavors.yaml",
        tree_dir / "htp-flavor.env",
        tree_dir / "rootfs" / "etc" / "htp-os" / "htp-flavor.env",
        tree_dir / "toolboxes" / "htp-box-net.yaml",
        tree_dir / "toolboxes" / "htp-box-web.yaml",
        tree_dir / "rootfs" / "etc" / "htp-os" / "toolboxes" / "htp-box-net.yaml",
        tree_dir / "rootfs" / "etc" / "htp-os" / "toolboxes" / "htp-box-web.yaml",
    ]
    for path in expected_files:
        assert path.is_file(), f"Missing staged RPi5 file: {path}"

    uboot_cfg = (tree_dir / "boot" / "uboot" / "extlinux" / "extlinux.conf").read_text(encoding="utf-8")
    assert "rpi-uboot" in uboot_cfg
    assert "0.0.1-alpha" in uboot_cfg

    env_map = _parse_env_file(tree_dir / "htp-flavor.env")
    assert env_map["HTP_VERSION"] == "0.0.1-alpha"
    assert env_map["HTP_FLAVOR_ID"] == "rpi5-arm64"
    assert env_map["HTP_ARCH"] == "arm64"
    assert env_map["HTP_BOOTLOADER"] == "rpi-uboot"
    assert env_map["HTP_PREBAKED_TOOLBOXES"] == "htp-box-net,htp-box-web,htp-box-blue,htp-box-wireless"
    assert env_map["HTP_PREBAKED_AI_TIER"] == "cpu-lite"

    net_desc = yaml.safe_load((tree_dir / "toolboxes" / "htp-box-net.yaml").read_text(encoding="utf-8"))
    web_desc = yaml.safe_load((tree_dir / "toolboxes" / "htp-box-web.yaml").read_text(encoding="utf-8"))
    assert net_desc["name"] == "htp-box-net"
    assert net_desc["version"] == "0.0.1-alpha"
    assert "linux/arm64" in net_desc["platforms"]
    assert web_desc["name"] == "htp-box-web"
    assert "linux/arm64" in web_desc["platforms"]


def test_setup_jetson_target_root(tmp_path: Path) -> None:
    target_dir = tmp_path / "jetson-arm64"
    proc = subprocess.run(
        ["bash", str(JETSON_SCRIPT), "--target-root", str(target_dir)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"Staged Jetson arm64 overlay target root: {target_dir}" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout

    ollama_unit = target_dir / "etc" / "systemd" / "system" / "htp-ollama-jetson.service"
    init_unit = target_dir / "etc" / "systemd" / "system" / "htp-jetson-ai-init.service"
    ollama_env = target_dir / "etc" / "htp-os" / "ollama-jetson.env"
    flavor_env = target_dir / "etc" / "htp-os" / "htp-flavor.env"
    ai_descriptor = target_dir / "etc" / "htp-os" / "toolboxes" / "htp-box-ai.yaml"

    for path in (ollama_unit, init_unit, ollama_env, flavor_env, ai_descriptor):
        assert path.is_file(), f"Missing staged Jetson file: {path}"

    unit_text = ollama_unit.read_text(encoding="utf-8")
    assert "JetPack CUDA Ollama" in unit_text
    assert "/etc/htp-os/ollama-jetson.env" in unit_text
    assert "ollama serve" in unit_text

    env_map = _parse_env_file(ollama_env)
    assert env_map["HTP_VERSION"] == "0.0.1-alpha"
    assert env_map["HTP_FLAVOR_ID"] == "jetson-arm64"
    assert env_map["HTP_AI_TIER"] == "jetson-cuda"
    assert env_map["JETPACK_CUDA"] == "true"

    ai_cfg = yaml.safe_load(ai_descriptor.read_text(encoding="utf-8"))
    assert ai_cfg["version"] == "0.0.1-alpha"
    assert ai_cfg["flavor"] == "jetson-arm64"
    assert ai_cfg["bootloader"] == "jetson-uefi"
    assert ai_cfg["ai_tier"] == "jetson-cuda"
    assert ai_cfg["jetpack_cuda"] is True
    assert ai_cfg["toolbox"]["name"] == "htp-box-ai"
    assert ai_cfg["toolbox"]["gpu_passthrough"] is True


def test_build_images_workflow_yaml_validity() -> None:
    assert BUILD_IMAGES_WORKFLOW.is_file(), "Missing .github/workflows/build-images.yml"
    raw = BUILD_IMAGES_WORKFLOW.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)

    triggers = parsed.get("on") or parsed.get(True)
    assert isinstance(triggers, dict)
    assert "workflow_dispatch" in triggers
    assert "push" not in triggers
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert {"build_oci_toolboxes", "validate_iso_and_packer", "verify_arm64_staging", "version"}.issubset(
        set(inputs.keys())
    )

    jobs = parsed.get("jobs", {})
    assert {"oci-toolboxes", "iso-and-packer", "arm64-staging"}.issubset(set(jobs.keys()))

    oci_job = jobs["oci-toolboxes"]
    assert oci_job["strategy"]["matrix"]["toolbox"] == [
        "htp-box-net",
        "htp-box-web",
        "htp-box-ad",
        "htp-box-re",
        "htp-box-ai",
        "htp-box-chain",
    ]
    oci_uses = "\n".join(str(step.get("uses", "")) for step in oci_job["steps"])
    assert "docker/setup-qemu-action" in oci_uses
    assert "docker/setup-buildx-action" in oci_uses
    assert "docker/build-push-action" in oci_uses
    assert "linux/amd64,linux/arm64" in raw

    iso_runs = "\n".join(str(step.get("run", "")) for step in jobs["iso-and-packer"]["steps"])
    assert "packer validate" in iso_runs
    assert "build/ova/htp-vbox.pkr.hcl" in iso_runs
    assert "./build/iso/build-iso.sh" in iso_runs
    assert "--prepare-tree" in iso_runs

    arm64_runs = "\n".join(str(step.get("run", "")) for step in jobs["arm64-staging"]["steps"])
    assert "./build/arm64/build-rpi5.sh --prepare-tree" in arm64_runs
    assert "./build/arm64/setup-jetson.sh --target-root" in arm64_runs

    assert "0.0.1-alpha" not in raw
    assert "resolve-release-version.sh" in raw
    assert "needs.resolve-version.outputs.version" in raw
    assert "contents: write" not in raw
    assert "--public" not in raw
    assert "gh release create" not in raw


def test_cargo_applets_with_cosmic_gui_feature() -> None:
    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        pytest.skip("cargo not installed")

    proc = subprocess.run(
        [
            cargo_bin,
            "test",
            "--manifest-path",
            str(APPLETS_MANIFEST),
            "--features",
            "cosmic-gui",
            "--offline",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    combined = proc.stdout + proc.stderr
    assert "test result: ok." in combined
    assert "cosmic_gui::tests" in combined
