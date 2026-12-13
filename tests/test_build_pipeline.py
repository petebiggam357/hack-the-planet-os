"""Tests for Phase 4 build pipeline, SBOM generator, QEMU smoke runner, CI workflow, and live-build config."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
ISO_SCRIPT = REPO_ROOT / "build" / "iso" / "build-iso.sh"
RPI5_SCRIPT = REPO_ROOT / "build" / "arm64" / "build-rpi5.sh"
JETSON_SCRIPT = REPO_ROOT / "build" / "arm64" / "setup-jetson.sh"
QEMU_SCRIPT = REPO_ROOT / "build" / "scripts" / "qemu-smoke-test.sh"
SBOM_SCRIPT = REPO_ROOT / "build" / "scripts" / "generate-sbom.py"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
LIVE_BUILD_DIR = REPO_ROOT / "build" / "iso" / "live-build-config"


def test_generate_sbom_cyclonedx_and_determinism(tmp_path: Path) -> None:
    assert os.access(SBOM_SCRIPT, os.X_OK), "generate-sbom.py must be executable"

    out1 = tmp_path / "sbom-1.cdx.json"
    out2 = tmp_path / "sbom-2.cdx.json"
    sums_file = tmp_path / "SHA256SUMS"
    dummy_iso = tmp_path / "htp-os-0.0.1-alpha-core-amd64.iso"
    dummy_iso.write_bytes(b"htp-os-test-iso-image")

    res1 = subprocess.run(
        [
            sys.executable,
            str(SBOM_SCRIPT),
            "--output",
            str(out1),
            "--sha256sums",
            str(sums_file),
            "--artifacts-dir",
            str(tmp_path),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "CycloneDX 1.5 SBOM" in res1.stdout

    res2 = subprocess.run(
        [sys.executable, str(SBOM_SCRIPT), "--output", str(out2)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert res2.returncode == 0
    assert out1.read_bytes() == out2.read_bytes(), "SBOM output must be deterministic"

    sbom = json.loads(out1.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert sbom["metadata"]["component"]["name"] == "htp-os"
    assert sbom["metadata"]["component"]["version"] == "0.0.1-alpha"
    assert len(sbom["dependencies"]) == 1
    assert sbom["dependencies"][0]["ref"] == "pkg:generic/htp-os@0.0.1-alpha"

    bom_refs = {c["bom-ref"] for c in sbom["components"]}
    assert len(bom_refs) == len(sbom["components"]), "bom-ref values must be unique"

    names = {c["name"] for c in sbom["components"]}
    # From pyproject.toml
    assert {"pyyaml", "click", "rich", "jsonschema"}.issubset(names)
    # From cosmic/applets/Cargo.toml
    assert {"cosmic-applet-htp-net", "cosmic-applet-htp-status"}.issubset(names)
    # From manifests/*.yaml
    assert {
        "nmap",
        "garak",
        "htp-box-net",
        "htp-box-blue",
        "htp-box-chain",
        "htp-chain",
        "slither-analyzer",
        "xrpl-py",
        "suricata",
        "prompt-guardrails",
        "core-amd64",
        "ollama",
        "system76-driver",
        "system76-dkms",
        "system76-power",
        "system76-scheduler",
        "system76-driver-nvidia",
        "system76-amd64",
        "system76-amd64-nvidia",
        "system76-arm64",
        "cryptsetup",
        "rosenpass",
        "liboqs-dev",
    }.issubset(names)

    meta_props = {p["name"]: p["value"] for p in sbom["metadata"]["properties"]}
    assert meta_props["htp:pqc_mandatory"] == "true"
    assert meta_props["htp:allow_downgrade"] == "false"
    assert "htp:manifest_sha256:manifests/pqc-crypto.yaml" in meta_props
    assert "htp:manifest_sha256:manifests/tool-catalog.yaml" in meta_props
    assert {"htp-box-osint", "htp-box-exploit", "htp-box-cloud", "htp-box-ext"}.issubset(names)

    sums_lines = sums_file.read_text(encoding="utf-8").strip().splitlines()
    sums_map = {line.split("  ", 1)[1]: line.split("  ", 1)[0] for line in sums_lines}
    assert sums_map[out1.name] == hashlib.sha256(out1.read_bytes()).hexdigest()
    assert sums_map[dummy_iso.name] == hashlib.sha256(dummy_iso.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("flavor", "arch"),
    [
        ("core", "amd64"),
        ("core", "amd64-nvidia"),
        ("core", "arm64"),
        ("full", "amd64"),
        ("full", "amd64-nvidia"),
        ("full", "arm64"),
    ],
)
def test_build_iso_all_six_dry_run_combos(flavor: str, arch: str) -> None:
    proc = subprocess.run(
        ["bash", str(ISO_SCRIPT), "--flavor", flavor, "--arch", arch, "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    expected_iso = f"htp-os-0.0.1-alpha-{flavor}-{arch}.iso"
    assert expected_iso in proc.stdout
    assert "systemd-boot" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout


@pytest.mark.parametrize(
    "arch",
    ["amd64", "amd64-nvidia", "arm64"],
)
def test_build_iso_system76_dry_run(arch: str) -> None:
    proc = subprocess.run(
        ["bash", str(ISO_SCRIPT), "--flavor", "system76", "--arch", arch, "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    expected_iso = f"htp-os-0.0.1-alpha-system76-{arch}.iso"
    assert expected_iso in proc.stdout
    assert "systemd-boot" in proc.stdout
    assert "System76" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout


def test_build_rpi5_and_setup_jetson_dry_run() -> None:
    rpi5 = subprocess.run(
        ["bash", str(RPI5_SCRIPT), "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "htp-os-0.0.1-alpha-rpi5-arm64.img.xz" in rpi5.stdout
    assert "rpi-uboot" in rpi5.stdout

    jetson = subprocess.run(
        ["bash", str(JETSON_SCRIPT), "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "jetson-arm64" in jetson.stdout
    assert "jetson-cuda" in jetson.stdout


@pytest.mark.parametrize(
    ("arch", "fmt", "expected_bin", "expected_fw"),
    [
        ("amd64", "iso", "qemu-system-x86_64", "OVMF"),
        ("amd64", "qcow2", "qemu-system-x86_64", "OVMF"),
        ("arm64", "iso", "qemu-system-aarch64", "AAVMF"),
        ("arm64", "qcow2", "qemu-system-aarch64", "QEMU_EFI"),
    ],
)
def test_qemu_smoke_runner_dry_run(arch: str, fmt: str, expected_bin: str, expected_fw: str) -> None:
    assert os.access(QEMU_SCRIPT, os.X_OK), "qemu-smoke-test.sh must be executable"
    proc = subprocess.run(
        ["bash", str(QEMU_SCRIPT), "--arch", arch, "--format", fmt, "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert expected_bin in proc.stdout
    assert (expected_fw in proc.stdout) or ("AAVMF" in proc.stdout)
    assert "systemd-boot" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout


def test_ci_workflow_yaml_and_commands() -> None:
    assert CI_WORKFLOW.is_file()
    raw = CI_WORKFLOW.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)

    triggers = parsed.get("on") or parsed.get(True)
    assert isinstance(triggers, dict)
    assert "main" in triggers["push"]["branches"]
    assert "main" in triggers["pull_request"]["branches"]

    jobs = parsed.get("jobs", {})
    assert jobs, "ci.yml must define at least one job"
    all_runs = "\n".join(
        str(step.get("run", ""))
        for job in jobs.values()
        for step in job.get("steps", [])
    )
    assert "PYTHONPATH=src pytest -v" in all_runs
    assert "cargo test --manifest-path cosmic/applets/Cargo.toml" in all_runs
    assert "./bin/htp-setup validate" in all_runs
    assert "bash -n" in all_runs


def test_live_build_config_policies_and_hooks() -> None:
    hooks = [
        LIVE_BUILD_DIR / "hooks" / "normal" / "0100-htp-policy.hook.chroot",
        LIVE_BUILD_DIR / "hooks" / "normal" / "0120-htp-pqc-crypto.hook.chroot",
        LIVE_BUILD_DIR / "hooks" / "normal" / "0150-htp-system76.hook.chroot",
        LIVE_BUILD_DIR / "hooks" / "normal" / "0200-htp-cosmic.hook.chroot",
        LIVE_BUILD_DIR / "hooks" / "normal" / "0300-htp-ai-stack.hook.chroot",
    ]
    for hook in hooks:
        assert hook.is_file(), f"Missing hook: {hook}"
        assert os.access(hook, os.X_OK), f"Hook not executable: {hook}"
        subprocess.run(["bash", "-n", str(hook)], check=True)

    policy_text = hooks[0].read_text(encoding="utf-8")
    assert "Pin-Priority: -10" in policy_text
    assert "Package: snapd" in policy_text
    assert "flatpak remote-add" in policy_text
    assert "systemd-boot" in policy_text
    assert "kernelstub" in policy_text

    pkg_list = LIVE_BUILD_DIR / "package-lists" / "htp-core.list.chroot"
    assert pkg_list.is_file()
    packages = [
        line.strip()
        for line in pkg_list.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "systemd-boot" in packages
    assert "kernelstub" in packages
    assert "flatpak" in packages
    assert "podman" in packages
    assert "snapd" not in packages
    assert not any(p.startswith("grub") for p in packages)

    loader_conf = LIVE_BUILD_DIR / "bootloaders" / "systemd-boot" / "loader.conf"
    assert loader_conf.is_file()
    loader_text = loader_conf.read_text(encoding="utf-8")
    assert "default " in loader_text
    assert "timeout " in loader_text
    assert "editor no" in loader_text
