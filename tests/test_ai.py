"""Unit and CLI tests for `htp-ai` local inference & air-gap runtime manager."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from htp.ai import cli, render_air_gap_rules, render_systemd_units
from htp.manifests import find_repo_root


def test_ai_cli_status_and_apply_dry_run() -> None:
    runner = CliRunner()

    res_status = runner.invoke(cli, ["status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    status = json.loads(res_status.output)
    assert status["version"] == "0.0.1-alpha"
    assert status["ai_tier"] in {"cpu-lite", "gpu-mid", "gpu-pro", "jetson-cuda"}
    assert status["policy"]["air_gap_default"] is True
    assert status["endpoints"]["ollama"]["bind"] == "127.0.0.1:11434"
    assert status["endpoints"]["llama_cpp"]["bind"] == "127.0.0.1:11435"

    res_apply = runner.invoke(cli, ["apply", "--tier", "gpu-mid", "--dry-run", "--json"])
    assert res_apply.exit_code == 0, res_apply.output
    plan = json.loads(res_apply.output)
    assert plan["dry_run"] is True
    assert plan["host_mutated"] is False
    assert plan["tier"] == "gpu-mid"
    assert len(plan["unit_targets"]) == 2

    res_exec = runner.invoke(cli, ["apply", "--tier", "cpu-lite", "--execute"])
    assert res_exec.exit_code != 0
    assert "disabled" in res_exec.output.lower()


def test_render_units_vram_tiers_and_repo_unit_files(tmp_path: Path) -> None:
    cpu = render_systemd_units(tier="cpu-lite", air_gap=True)
    gpu_pro = render_systemd_units(tier="gpu-pro", air_gap=True)
    no_gap = render_systemd_units(tier="gpu-mid", air_gap=False)

    assert "--n-gpu-layers 0" in cpu["units"]["systemd/user/htp-llama-server.service"]
    assert "--ctx-size 8192" in cpu["units"]["systemd/user/htp-llama-server.service"]
    assert "OLLAMA_NO_CLOUD=1" in cpu["units"]["systemd/user/htp-ollama.service"]
    assert "IPAddressDeny=any" in cpu["units"]["systemd/user/htp-ollama.service"]

    assert "--n-gpu-layers 99" in gpu_pro["units"]["systemd/user/htp-llama-server.service"]
    assert "--ctx-size 32768" in gpu_pro["units"]["systemd/user/htp-llama-server.service"]
    assert "OLLAMA_FLASH_ATTENTION=1" in gpu_pro["units"]["systemd/user/htp-ollama.service"]

    assert "OLLAMA_NO_CLOUD=1" not in no_gap["units"]["systemd/user/htp-ollama.service"]
    assert "IPAddressDeny=any" not in no_gap["units"]["systemd/user/htp-ollama.service"]

    root = find_repo_root()
    ollama_repo = root / "systemd" / "user" / "htp-ollama.service"
    llama_repo = root / "systemd" / "user" / "htp-llama-server.service"
    assert ollama_repo.is_file()
    assert llama_repo.is_file()
    assert ollama_repo.read_text(encoding="utf-8") == cpu["units"]["systemd/user/htp-ollama.service"]
    assert llama_repo.read_text(encoding="utf-8") == cpu["units"]["systemd/user/htp-llama-server.service"]

    runner = CliRunner()
    res_write = runner.invoke(
        cli,
        ["render-units", "--tier", "jetson-cuda", "--output-dir", str(tmp_path), "--json"],
    )
    assert res_write.exit_code == 0, res_write.output
    assert (tmp_path / "htp-ollama.service").is_file()
    assert (tmp_path / "htp-llama-server.service").is_file()


def test_air_gap_rules_modes() -> None:
    air_gap = render_air_gap_rules(mode="air-gap", allow_rfc1918=False)
    assert "table inet htp_ai_airgap" in air_gap["ruleset"]
    assert "HTP-AI-AIRGAP-DROP" in air_gap["ruleset"]

    rfc = render_air_gap_rules(mode="air-gap", allow_rfc1918=True)
    assert "192.168.0.0/16" in rfc["ruleset"]

    gateway = render_air_gap_rules(mode="byo-gateway")
    assert "tcp dport 443" in gateway["ruleset"]


def test_bin_htp_ai_executable() -> None:
    root = find_repo_root()
    bin_path = root / "bin" / "htp-ai"
    assert bin_path.is_file()
    proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "0.0.1-alpha" in proc.stdout
