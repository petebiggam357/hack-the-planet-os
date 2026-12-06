"""Tests for `htp-setup` validation, hardware detection, and staged provisioning."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from click.testing import CliRunner
import yaml

from htp import __version__
from htp.manifests import detect_hardware
from htp.setup import build_provisioning_plan, cli


def test_setup_validate_and_detect_hw() -> None:
    runner = CliRunner()
    res_val = runner.invoke(cli, ["validate"])
    assert res_val.exit_code == 0, res_val.output
    assert "VALID" in res_val.output

    res_hw = runner.invoke(cli, ["detect-hw"])
    assert res_hw.exit_code == 0, res_hw.output
    assert "System76 Hardware" in res_hw.output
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
        assert len(plan["steps"]) == 7
        assert plan["pqc_mandatory"] is True
        assert plan["allow_downgrade"] is False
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


def test_setup_apply_execute_target_root(tmp_path: Path) -> None:
    runner = CliRunner()
    target = tmp_path / "staged-root"

    res = runner.invoke(
        cli,
        [
            "apply",
            "--flavor",
            "full",
            "--arch",
            "amd64-nvidia",
            "--ai-tier",
            "gpu-pro",
            "--execute",
            "--target-root",
            str(target),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "[STAGED]" in res.output
    assert "full-amd64-nvidia" in res.output

    expected_files = [
        "etc/htp-os/flavor.yaml",
        "etc/htp-os/htp-provision.sh",
        "etc/nftables.d/htp-ai-airgap.nft",
        "usr/lib/systemd/user/htp-ollama.service",
        "usr/lib/systemd/user/htp-llama-server.service",
        "etc/skel/.config/cosmic/htp-dark.ron",
        "etc/skel/.config/starship.toml",
        "etc/skel/.config/htp/htp.zsh",
        "schemas/scope.schema.json",
    ]
    for rel in expected_files:
        path = target / rel
        assert path.is_file(), f"Missing staged file: {rel}"
        assert path.read_text(encoding="utf-8").strip(), f"Empty staged file: {rel}"

    flavor_data = yaml.safe_load((target / "etc/htp-os/flavor.yaml").read_text(encoding="utf-8"))
    assert flavor_data["version"] == __version__
    assert flavor_data["flavor_id"] == "full-amd64-nvidia"
    assert flavor_data["ai_tier"] == "gpu-pro"
    assert flavor_data["air_gap_default"] is True
    assert "htp-box-ai" in flavor_data["toolboxes"]

    provision_sh = target / "etc/htp-os/htp-provision.sh"
    assert os.access(provision_sh, os.X_OK), "htp-provision.sh must be executable"
    subprocess.run(["bash", "-n", str(provision_sh)], check=True)
    dry_proc = subprocess.run(["bash", str(provision_sh)], capture_output=True, text=True, check=True)
    assert "[DRY-RUN]" in dry_proc.stdout

    nft_text = (target / "etc/nftables.d/htp-ai-airgap.nft").read_text(encoding="utf-8")
    assert "table inet htp_ai_airgap" in nft_text

    ollama_unit = (target / "usr/lib/systemd/user/htp-ollama.service").read_text(encoding="utf-8")
    llama_unit = (target / "usr/lib/systemd/user/htp-llama-server.service").read_text(encoding="utf-8")
    assert "127.0.0.1:11434" in ollama_unit
    assert "OLLAMA_NO_CLOUD=1" in ollama_unit
    assert "127.0.0.1" in llama_unit
    assert "--n-gpu-layers 99" in llama_unit

    assert "Hack the Planet Dark" in (target / "etc/skel/.config/cosmic/htp-dark.ron").read_text(encoding="utf-8")
    assert "htp_engagement" in (target / "etc/skel/.config/starship.toml").read_text(encoding="utf-8")
    assert "htp-toolbox" in (target / "etc/skel/.config/htp/htp.zsh").read_text(encoding="utf-8")

    schema = json.loads((target / "schemas/scope.schema.json").read_text(encoding="utf-8"))
    assert "$schema" in schema


def test_setup_apply_dry_run_does_not_write_target_root(tmp_path: Path) -> None:
    runner = CliRunner()
    target = tmp_path / "should-remain-empty"

    res_default = runner.invoke(cli, ["apply", "--target-root", str(target)])
    assert res_default.exit_code == 0, res_default.output
    assert "[DRY-RUN]" in res_default.output
    assert not target.exists()


def test_setup_apply_refuses_bare_execute_and_slash_target_root() -> None:
    runner = CliRunner()

    res_bare = runner.invoke(cli, ["apply", "--execute"])
    assert res_bare.exit_code != 0
    assert "--target-root" in res_bare.output

    res_force = runner.invoke(cli, ["apply", "--execute", "--force"])
    assert res_force.exit_code != 0
    assert "--target-root" in res_force.output

    res_slash = runner.invoke(cli, ["apply", "--execute", "--target-root", "/"])
    assert res_slash.exit_code != 0
    assert "Refusing" in res_slash.output


def test_setup_iot_flavor_and_edge_nano_tier(tmp_path: Path) -> None:
    runner = CliRunner()

    for arch in ("arm64", "amd64"):
        plan = build_provisioning_plan(flavor="iot", arch=arch, ai_tier="edge-nano")
        assert plan["flavor_id"] == f"iot-{arch}"
        assert plan["desktop_environment"] == "none (headless)"
        assert plan["size_budget_gb"] < 1.0
        assert plan["toolboxes"] == ["htp-box-iot"]
        assert plan["redteam_tools"] == []
        assert "binwalk" in plan["apt_packages"]
        assert "openocd" in plan["apt_packages"]
        assert "nftables" in plan["apt_packages"]

        res_dry = runner.invoke(
            cli,
            ["apply", "--flavor", "iot", "--arch", arch, "--ai-tier", "edge-nano", "--dry-run"],
        )
        assert res_dry.exit_code == 0, res_dry.output
        assert "[DRY-RUN]" in res_dry.output
        assert f"iot-{arch}" in res_dry.output
        assert "edge-nano" in res_dry.output

    target = tmp_path / "iot-stage"
    res_exec = runner.invoke(
        cli,
        [
            "apply",
            "--flavor",
            "iot",
            "--arch",
            "arm64",
            "--ai-tier",
            "edge-nano",
            "--execute",
            "--target-root",
            str(target),
        ],
    )
    assert res_exec.exit_code == 0, res_exec.output
    assert "[STAGED]" in res_exec.output
    assert "iot-arm64" in res_exec.output

    flavor_data = yaml.safe_load((target / "etc/htp-os/flavor.yaml").read_text(encoding="utf-8"))
    assert flavor_data["flavor_id"] == "iot-arm64"
    assert flavor_data["ai_tier"] == "edge-nano"
    assert flavor_data["desktop_environment"] == "none (headless)"
    assert flavor_data["toolboxes"] == ["htp-box-iot"]
    assert (target / "etc/systemd/system/htp-iot-sensor.service").is_file()
    assert (target / "etc/nftables.d/htp-iot-drop.nft").is_file()
    assert not (target / "etc/skel/.config/cosmic/htp-dark.ron").exists()


def test_setup_system76_flavor_and_with_system76_flag(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()

    res_plan = runner.invoke(cli, ["plan", "--flavor", "system76", "--arch", "amd64-nvidia"])
    assert res_plan.exit_code == 0, res_plan.output
    assert "system76-amd64-nvidia" in res_plan.output
    assert "System76" in res_plan.output

    s76_target = tmp_path / "s76-nvidia-stage"
    res_s76 = runner.invoke(
        cli,
        [
            "apply",
            "--flavor",
            "system76",
            "--arch",
            "amd64-nvidia",
            "--execute",
            "--target-root",
            str(s76_target),
        ],
    )
    assert res_s76.exit_code == 0, res_s76.output
    assert "[STAGED]" in res_s76.output
    assert "system76-amd64-nvidia" in res_s76.output

    s76_etc_files = [
        "etc/modules-load.d/system76.conf",
        "etc/modprobe.d/system76-htp.conf",
        "etc/udev/rules.d/60-system76-htp.rules",
        "etc/system76-scheduler/assignments/htp-os.ron",
        "etc/htp-os/system76-profiles.yaml",
    ]
    for rel in s76_etc_files:
        path = s76_target / rel
        assert path.is_file(), f"Missing staged System76 file: {rel}"
        assert path.read_text(encoding="utf-8").strip(), f"Empty staged System76 file: {rel}"

    s76_flavor = yaml.safe_load((s76_target / "etc/htp-os/flavor.yaml").read_text(encoding="utf-8"))
    assert s76_flavor["flavor_id"] == "system76-amd64-nvidia"
    assert s76_flavor["system76_drivers"] is True
    assert "system76-driver" in s76_flavor["apt_packages"]
    assert "system76-driver-nvidia" in s76_flavor["apt_packages"]
    assert "system76-scheduler" in s76_flavor["apt_packages"]

    core_s76_target = tmp_path / "core-with-s76-stage"
    res_core_s76 = runner.invoke(
        cli,
        [
            "apply",
            "--flavor",
            "core",
            "--arch",
            "amd64",
            "--with-system76",
            "--execute",
            "--target-root",
            str(core_s76_target),
        ],
    )
    assert res_core_s76.exit_code == 0, res_core_s76.output
    assert "[STAGED]" in res_core_s76.output
    for rel in s76_etc_files:
        assert (core_s76_target / rel).is_file(), f"Missing --with-system76 staged file: {rel}"

    core_s76_flavor = yaml.safe_load((core_s76_target / "etc/htp-os/flavor.yaml").read_text(encoding="utf-8"))
    assert core_s76_flavor["flavor_id"] == "core-amd64"
    assert core_s76_flavor["system76_drivers"] is True
    assert "system76-driver" in core_s76_flavor["apt_packages"]
    assert "system76-driver-nvidia" not in core_s76_flavor["apt_packages"]

    # Verify auto-detection when hw.is_system76 is True and opt-out with --no-with-system76
    from htp.manifests import HardwareProfile

    monkeypatch.setattr(
        "htp.setup.detect_hardware",
        lambda: HardwareProfile(
            os_id="pop",
            os_name="Pop!_OS 24.04 LTS",
            arch="amd64",
            ram_gb=32.0,
            gpu_vendor="nvidia",
            gpu_name="NVIDIA RTX 4070",
            vram_gb=8.0,
            ai_tier="gpu-mid",
            is_pop_os=True,
            is_jetson=False,
            is_system76=True,
            system76_model="Oryx Pro (oryp12)",
        ),
    )
    auto_target = tmp_path / "auto-s76-stage"
    res_auto = runner.invoke(
        cli,
        ["apply", "--flavor", "core", "--arch", "amd64", "--execute", "--target-root", str(auto_target)],
    )
    assert res_auto.exit_code == 0, res_auto.output
    assert (auto_target / "etc/htp-os/system76-profiles.yaml").is_file()

    opt_out_target = tmp_path / "no-s76-stage"
    res_opt_out = runner.invoke(
        cli,
        [
            "apply",
            "--flavor",
            "core",
            "--arch",
            "amd64",
            "--no-with-system76",
            "--execute",
            "--target-root",
            str(opt_out_target),
        ],
    )
    assert res_opt_out.exit_code == 0, res_opt_out.output
    assert not (opt_out_target / "etc/htp-os/system76-profiles.yaml").exists()


def test_setup_mandatory_pqc_staging_and_no_downgrade_flag(tmp_path: Path) -> None:
    from htp.pqc import audit_pqc_posture

    runner = CliRunner()

    # Verify CLI exposes zero PQC opt-out or downgrade flags
    for subcmd in ("apply", "plan"):
        res_help = runner.invoke(cli, [subcmd, "--help"])
        assert res_help.exit_code == 0
        help_lower = res_help.output.lower()
        for forbidden_flag in ("--no-pqc", "--skip-pqc", "--allow-downgrade", "--unencrypted"):
            assert forbidden_flag not in help_lower

    # Both standard (core/full) and headless IoT flavors MUST stage full PQC /etc posture
    for flavor, arch, tier in [("core", "amd64", "cpu-lite"), ("iot", "arm64", "edge-nano")]:
        target = tmp_path / f"pqc-stage-{flavor}"
        res = runner.invoke(
            cli,
            [
                "apply",
                "--flavor",
                flavor,
                "--arch",
                arch,
                "--ai-tier",
                tier,
                "--execute",
                "--target-root",
                str(target),
            ],
        )
        assert res.exit_code == 0, res.output

        pqc_files = [
            "etc/htp-os/pqc-policy.yaml",
            "etc/htp-os/luks-pqc.conf",
            "etc/htp-os/installer-encryption.env",
            "etc/ssh/sshd_config.d/00-htp-pqc.conf",
            "etc/ssh/ssh_config.d/00-htp-pqc.conf",
            "etc/ssl/htp-pqc-openssl.cnf",
        ]
        for rel in pqc_files:
            assert (target / rel).is_file(), f"Missing mandatory PQC file '{rel}' for flavor={flavor}"

        flavor_data = yaml.safe_load((target / "etc/htp-os/flavor.yaml").read_text(encoding="utf-8"))
        assert flavor_data["pqc_mandatory"] is True
        assert flavor_data["allow_downgrade"] is False

        audit_res = audit_pqc_posture(root=target)
        assert audit_res["compliant"] is True, audit_res["findings"]
        assert audit_res["finding_count"] == 0
