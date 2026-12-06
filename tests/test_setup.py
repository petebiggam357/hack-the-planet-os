"""Tests for `htp-setup` validation, hardware detection, and provisioning planner."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from htp.manifests import detect_hardware
from htp.setup import build_provisioning_plan, cli


def test_setup_validate_and_detect_hw() -> None:
    runner = CliRunner()
    res_val = runner.invoke(cli, ["validate"])
    assert res_val.exit_code == 0, res_val.output
    assert "VALID" in res_val.output

    res_hw = runner.invoke(cli, ["detect-hw"])
    assert res_hw.exit_code == 0, res_hw.output
    assert "Recommended AI Tier" in res_hw.output


def test_setup_plan_and_dry_run_flavors() -> None:
    runner = CliRunner()
    for flavor, arch, tier in [
        ("core", "amd64", "gpu-mid"),
        ("full", "amd64-nvidia", "gpu-pro"),
        ("core", "arm64", "cpu-lite"),
        ("full", "arm64", "jetson-cuda"),
    ]:
        plan = build_provisioning_plan(flavor=flavor, arch=arch, ai_tier=tier)
        assert plan["flavor_id"] == f"{flavor}-{arch}"
        assert len(plan["steps"]) == 6
        assert "garak (garak)" in plan["redteam_tools"]

        res = runner.invoke(cli, ["apply", "--flavor", flavor, "--arch", arch, "--ai-tier", tier, "--dry-run"])
        assert res.exit_code == 0, res.output
        assert "[DRY-RUN]" in res.output


def test_detect_hardware_synthetic_files(tmp_path: Path) -> None:
    os_rel = tmp_path / "os-release"
    os_rel.write_text('ID=pop\nPRETTY_NAME="Pop!_OS 24.04 LTS"\n', encoding="utf-8")
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:       32768000 kB\n", encoding="utf-8")
    tegra = tmp_path / "nv_tegra_release"
    tegra.write_text("# R36 (release)\n", encoding="utf-8")

    hw = detect_hardware(os_release_path=os_rel, meminfo_path=meminfo, tegra_path=tegra)
    assert hw.is_pop_os is True
    assert hw.is_jetson is True
    assert hw.ram_gb > 30.0
