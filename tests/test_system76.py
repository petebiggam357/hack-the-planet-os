"""Tests for System76 hardware drivers, /etc configs, live-build hook, and DMI auto-detection."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from htp.manifests import (
    EXPECTED_MANIFESTS,
    HardwareProfile,
    detect_hardware,
    find_repo_root,
    load_manifest,
    validate_all_manifests,
)


def _write_synthetic_host(
    tmp_path: Path,
    *,
    sys_vendor: str | None = None,
    board_vendor: str | None = None,
    product_name: str | None = None,
    product_version: str | None = None,
    mem_kb: int = 32768000,
) -> tuple[Path, Path, Path, Path]:
    os_rel = tmp_path / "os-release"
    os_rel.write_text('ID=pop\nPRETTY_NAME="Pop!_OS 24.04 LTS"\n', encoding="utf-8")

    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal:       {mem_kb} kB\n", encoding="utf-8")

    tegra = tmp_path / "nv_tegra_release"  # intentionally absent unless created

    dmi_dir = tmp_path / "dmi_id"
    dmi_dir.mkdir(parents=True, exist_ok=True)
    if sys_vendor is not None:
        (dmi_dir / "sys_vendor").write_text(sys_vendor + "\n", encoding="utf-8")
    if board_vendor is not None:
        (dmi_dir / "board_vendor").write_text(board_vendor + "\n", encoding="utf-8")
    if product_name is not None:
        (dmi_dir / "product_name").write_text(product_name + "\n", encoding="utf-8")
    if product_version is not None:
        (dmi_dir / "product_version").write_text(product_version + "\n", encoding="utf-8")

    return os_rel, meminfo, tegra, dmi_dir


def test_system76_manifest_structure_and_validation(tmp_path: Path) -> None:
    root = find_repo_root()
    assert "system76.yaml" in EXPECTED_MANIFESTS
    assert validate_all_manifests(root) == []

    data = load_manifest("system76.yaml", root)
    assert data["version"] == "0.0.1-alpha"
    assert data["vendor"] == "System76"
    assert set(data["arches"]) >= {"amd64", "arm64"}

    groups = data["groups"]
    assert groups["core_drivers"]["packages"] == [
        "system76-driver",
        "system76-dkms",
        "system76-acpi-dkms",
        "system76-io-dkms",
        "system76-power",
        "system76-scheduler",
        "system76-firmware-cli",
        "firmware-manager",
    ]
    assert groups["nvidia_graphics"]["packages"] == [
        "system76-driver-nvidia",
        "system76-oled",
    ]
    assert groups["thelio_arm64"]["packages"] == [
        "system76-io-dkms",
        "system76-power",
        "system76-scheduler",
    ]

    etc_configs = data["etc_configs"]
    assert len(etc_configs) == 5
    for src_rel, target_etc in etc_configs.items():
        assert (root / src_rel).is_file(), f"Missing template {src_rel}"
        assert target_etc.startswith("/etc/")

    profiles = data["device_profiles"]
    expected_devices = {
        "lemur-pro",
        "darter-pro",
        "oryx-pro",
        "adder-ws",
        "serval-ws",
        "pangolin",
        "thelio",
        "thelio-astra",
    }
    assert expected_devices.issubset(set(profiles.keys()))
    assert profiles["serval-ws"]["arch"] == "amd64"
    assert profiles["serval-ws"]["dmi_prefixes"] == ["serw"]
    assert profiles["serval-ws"]["recommended_flavor"] == "system76-amd64-nvidia"
    assert profiles["lemur-pro"]["recommended_flavor"] == "system76-amd64"
    assert profiles["thelio-astra"]["arch"] == "arm64"
    assert profiles["thelio-astra"]["recommended_flavor"] == "system76-arm64"
    assert profiles["oryx-pro"]["oled"] is True

    # Verify validate_all_manifests catches missing etc_configs source paths
    fake_root = tmp_path / "repo"
    shutil.copytree(root / "manifests", fake_root / "manifests")
    shutil.copytree(root / "schemas", fake_root / "schemas")
    shutil.copytree(root / "containers", fake_root / "containers")
    shutil.copytree(root / "cosmic", fake_root / "cosmic")
    broken_path = fake_root / "cosmic" / "system76" / "scheduler" / "htp-os.ron"
    broken_path.unlink()
    errors = validate_all_manifests(fake_root)
    assert any("system76.yaml: missing etc_configs template" in err for err in errors)


def test_system76_etc_templates_contents() -> None:
    root = find_repo_root()
    s76_dir = root / "cosmic" / "system76"

    modules_text = (s76_dir / "modules-load.d" / "system76.conf").read_text(encoding="utf-8")
    for mod in ("system76_acpi", "system76_io", "system76"):
        assert mod in modules_text.splitlines()

    modprobe_text = (s76_dir / "modprobe.d" / "system76-htp.conf").read_text(encoding="utf-8")
    assert "options nvidia-drm modeset=1" in modprobe_text
    assert "system76_acpi" in modprobe_text

    udev_text = (s76_dir / "udev" / "60-system76-htp.rules").read_text(encoding="utf-8")
    assert 'ATTRS{idVendor}=="3384"' in udev_text
    assert 'SUBSYSTEM=="backlight"' in udev_text
    assert 'GROUP="video"' in udev_text
    assert 'GROUP="render"' in udev_text

    ron_text = (s76_dir / "scheduler" / "htp-os.ron").read_text(encoding="utf-8")
    for proc_name in ("cosmic-comp", "ollama", "llama-server", "hashcat", "tshark", "htp-mcp"):
        assert f'"{proc_name}"' in ron_text

    profiles_doc = yaml.safe_load((s76_dir / "system76-profiles.yaml").read_text(encoding="utf-8"))
    flavors_doc = load_manifest("flavors.yaml", root)["flavors"]
    profiles = profiles_doc["profiles"]
    expected_prefixes = {
        "oryp*",
        "lemp*",
        "darp*",
        "gaze*",
        "addw*",
        "serw*",
        "bonw*",
        "pang*",
        "thelio*",
        "thelio-astra*",
    }
    assert expected_prefixes.issubset(set(profiles.keys()))
    for prefix, cfg in profiles.items():
        assert cfg["power_mode"] in {"hybrid", "compute", "integrated"}, f"{prefix} invalid power_mode"
        assert cfg["recommended_flavor"] in flavors_doc, f"{prefix} unknown flavor {cfg['recommended_flavor']}"
    assert profiles["serw*"]["recommended_flavor"] == "system76-amd64-nvidia"
    assert profiles["serw*"]["ai_tier_hint"] == "gpu-mid"
    assert profiles["lemp*"]["recommended_flavor"] == "system76-amd64"
    assert profiles["thelio-astra*"]["recommended_flavor"] == "system76-arm64"


def test_system76_live_build_hook_and_staged_install(tmp_path: Path) -> None:
    root = find_repo_root()
    hook = root / "build" / "iso" / "live-build-config" / "hooks" / "normal" / "0150-htp-system76.hook.chroot"
    assert hook.is_file()
    assert os.access(hook, os.X_OK), "0150-htp-system76.hook.chroot must be executable"

    subprocess.run(["bash", "-n", str(hook)], check=True)

    hook_text = hook.read_text(encoding="utf-8")
    assert "systemd-boot" in hook_text
    assert "kernelstub" in hook_text
    assert "system76-power" in hook_text
    assert "com.system76.Scheduler" in hook_text
    assert "grub" not in hook_text.lower()

    # Test execution against an isolated HTP_CHROOT_ROOT (both with repo templates and fallback)
    for use_src in (True, False):
        stage = tmp_path / ("with-src" if use_src else "fallback")
        env = os.environ.copy()
        env["HTP_CHROOT_ROOT"] = str(stage)
        env["HTP_SYSTEM76_SRC"] = str(root / "cosmic" / "system76") if use_src else str(tmp_path / "nonexistent")
        proc = subprocess.run(["bash", str(hook)], env=env, capture_output=True, text=True, check=True)
        assert "[htp-system76]" in proc.stdout

        expected_targets = [
            "etc/modules-load.d/system76.conf",
            "etc/modprobe.d/system76-htp.conf",
            "etc/udev/rules.d/60-system76-htp.rules",
            "etc/system76-scheduler/assignments/htp-os.ron",
            "etc/htp-os/system76-profiles.yaml",
        ]
        for rel in expected_targets:
            installed = stage / rel
            assert installed.is_file(), f"Missing installed chroot file: {rel}"
            assert installed.read_text(encoding="utf-8").strip()


def test_detect_hardware_oryx_pro_amd64_nvidia(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    os_rel, meminfo, tegra, dmi_dir = _write_synthetic_host(
        tmp_path,
        sys_vendor="System76",
        product_name="Oryx Pro",
        product_version="oryp12",
        mem_kb=65536000,
    )
    monkeypatch.setattr("htp.manifests.normalize_arch", lambda machine=None: "amd64")

    def fake_run_quiet(cmd: list[str]) -> str:
        if cmd[0] == "lspci":
            return "01:00.0 VGA compatible controller [0300]: NVIDIA Corporation AD106M [GeForce RTX 4070 Max-Q] [10de:2820]"
        if cmd[0] == "nvidia-smi":
            return "8192"
        return ""

    monkeypatch.setattr("htp.manifests._run_quiet", fake_run_quiet)

    hw = detect_hardware(os_release_path=os_rel, meminfo_path=meminfo, tegra_path=tegra, dmi_dir=dmi_dir)
    assert hw.is_system76 is True
    assert "oryp12" in hw.system76_model
    assert "Oryx Pro" in hw.system76_model
    assert hw.arch == "amd64"
    assert hw.gpu_vendor == "nvidia"
    assert hw.vram_gb == 8.0
    assert hw.ai_tier == "gpu-mid"
    assert hw.recommended_flavor == "system76-amd64-nvidia"


def test_detect_hardware_serval_ws_serw12_amd64_nvidia(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    os_rel, meminfo, tegra, dmi_dir = _write_synthetic_host(
        tmp_path,
        sys_vendor="System76",
        board_vendor="System76",
        product_name="Serval WS",
        product_version="serw12",
        mem_kb=65740800,
    )
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text(
        "processor\t: 0\n"
        "vendor_id\t: AuthenticAMD\n"
        "model name\t: AMD Ryzen 9 3900 12-Core Processor\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("htp.manifests.normalize_arch", lambda machine=None: "amd64")

    def fake_run_quiet(cmd: list[str]) -> str:
        if cmd[0] == "lspci":
            return (
                "01:00.0 VGA compatible controller [0300]: NVIDIA Corporation "
                "TU106M [GeForce RTX 2070 Mobile / Max-Q Refresh] [10de:1f14] (rev a1)"
            )
        if cmd[0] == "nvidia-smi":
            return "8192"
        return ""

    monkeypatch.setattr("htp.manifests._run_quiet", fake_run_quiet)

    hw = detect_hardware(
        os_release_path=os_rel,
        meminfo_path=meminfo,
        tegra_path=tegra,
        dmi_dir=dmi_dir,
        cpuinfo_path=cpuinfo,
    )
    assert hw.is_system76 is True
    assert hw.system76_model == "Serval WS (serw12)"
    assert hw.arch == "amd64"
    assert hw.cpu_model == "AMD Ryzen 9 3900 12-Core Processor"
    assert hw.gpu_vendor == "nvidia"
    assert hw.vram_gb == 8.0
    assert hw.ai_tier == "gpu-mid"
    assert hw.recommended_flavor == "system76-amd64-nvidia"

    s76_manifest = load_manifest("system76.yaml", find_repo_root())
    serval_profile = s76_manifest["device_profiles"]["serval-ws"]
    assert serval_profile["arch"] == "amd64"
    assert serval_profile["dmi_prefixes"] == ["serw"]
    assert serval_profile["recommended_flavor"] == "system76-amd64-nvidia"

    # Also verify htp-setup detect-hw renders CPU and Recommended Flavor rows
    from click.testing import CliRunner
    from htp.setup import cli as setup_cli

    monkeypatch.setattr("htp.setup.detect_hardware", lambda: hw)
    res = CliRunner().invoke(setup_cli, ["detect-hw"])
    assert res.exit_code == 0, res.output
    assert "amd64 (x86_64)" in res.output
    assert "AMD Ryzen 9 3900 12-Core Processor" in res.output
    assert "Yes (Serval WS (serw12))" in res.output
    assert "system76-amd64-nvidia" in res.output


def test_detect_hardware_lemur_pro_amd64(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    os_rel, meminfo, tegra, dmi_dir = _write_synthetic_host(
        tmp_path,
        sys_vendor="System76",
        product_name="Lemur Pro",
        product_version="lemp13",
        mem_kb=40960000,
    )
    monkeypatch.setattr("htp.manifests.normalize_arch", lambda machine=None: "amd64")
    monkeypatch.setattr("htp.manifests._run_quiet", lambda cmd: "00:02.0 VGA compatible controller [0300]: Intel Corporation Meteor Lake-P [8086:7d55]" if cmd[0] == "lspci" else "")

    hw = detect_hardware(os_release_path=os_rel, meminfo_path=meminfo, tegra_path=tegra, dmi_dir=dmi_dir)
    assert hw.is_system76 is True
    assert "lemp13" in hw.system76_model
    assert "Lemur Pro" in hw.system76_model
    assert hw.arch == "amd64"
    assert hw.gpu_vendor == "none"
    assert hw.ai_tier == "cpu-lite"
    assert hw.recommended_flavor == "system76-amd64"


def test_detect_hardware_thelio_astra_arm64(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    os_rel, meminfo, tegra, dmi_dir = _write_synthetic_host(
        tmp_path,
        sys_vendor="System76",
        board_vendor="System76",
        product_name="Thelio Astra",
        product_version="thelio-astra-a1",
        mem_kb=131072000,
    )
    monkeypatch.setattr("htp.manifests.normalize_arch", lambda machine=None: "arm64")
    monkeypatch.setattr("htp.manifests._run_quiet", lambda cmd: "")

    hw = detect_hardware(os_release_path=os_rel, meminfo_path=meminfo, tegra_path=tegra, dmi_dir=dmi_dir)
    assert hw.is_system76 is True
    assert "thelio-astra-a1" in hw.system76_model
    assert hw.arch == "arm64"
    assert hw.is_jetson is False
    assert hw.recommended_flavor == "system76-arm64"


def test_detect_hardware_non_system76_and_backward_compatibility(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    os_rel, meminfo, tegra, dmi_dir = _write_synthetic_host(
        tmp_path,
        sys_vendor="Dell Inc.",
        product_name="XPS 15 9530",
        product_version="1.0",
    )
    monkeypatch.setattr("htp.manifests._run_quiet", lambda cmd: "")

    hw = detect_hardware(os_release_path=os_rel, meminfo_path=meminfo, tegra_path=tegra, dmi_dir=dmi_dir)
    assert hw.is_system76 is False
    assert hw.system76_model == ""

    missing_dmi = tmp_path / "does-not-exist"
    hw_missing = detect_hardware(os_release_path=os_rel, meminfo_path=meminfo, tegra_path=tegra, dmi_dir=missing_dmi)
    assert hw_missing.is_system76 is False
    assert hw_missing.system76_model == ""

    # Existing 10-argument HardwareProfile construction remains backward compatible
    legacy_hw = HardwareProfile(
        os_id="pop",
        os_name="Pop!_OS 24.04 LTS",
        arch="amd64",
        ram_gb=32.0,
        gpu_vendor="none",
        gpu_name="CPU-only / Integrated",
        vram_gb=0.0,
        ai_tier="cpu-lite",
        is_pop_os=True,
        is_jetson=False,
    )
    assert legacy_hw.is_system76 is False
    assert legacy_hw.system76_model == ""
    assert legacy_hw.cpu_model == ""
    assert legacy_hw.recommended_flavor == ""
