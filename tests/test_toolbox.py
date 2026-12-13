"""Tests for `htp-toolbox` multi-arch OCI toolbox manager."""

from __future__ import annotations

import json
import stat
import subprocess
from pathlib import Path

from click.testing import CliRunner

from htp.toolbox import cli


def test_toolbox_list_and_status() -> None:
    runner = CliRunner()

    res_list = runner.invoke(cli, ["list", "--json"])
    assert res_list.exit_code == 0, res_list.output
    data = json.loads(res_list.output)
    names = {item["name"] for item in data["toolboxes"]}
    assert {
        "htp-box-net",
        "htp-box-web",
        "htp-box-ad",
        "htp-box-re",
        "htp-box-ai",
        "htp-box-blue",
        "htp-box-iot",
        "htp-box-chain",
        "htp-box-osint",
        "htp-box-vuln",
        "htp-box-exploit",
        "htp-box-crack",
        "htp-box-wireless",
        "htp-box-cloud",
        "htp-box-ext",
    } == names

    res_status = runner.invoke(cli, ["status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    st = json.loads(res_status.output)
    assert set(st["runtimes"].keys()) == {"podman", "docker", "distrobox"}
    assert all(box["containerfile_present"] is True for box in st["toolboxes"])


def test_toolbox_build_dry_run() -> None:
    runner = CliRunner()

    res_single = runner.invoke(cli, ["build", "htp-box-net", "--arch", "arm64", "--dry-run", "--json"])
    assert res_single.exit_code == 0, res_single.output
    single = json.loads(res_single.output)
    assert single["dry_run"] is True
    assert single["platform"] == "linux/arm64"
    assert len(single["builds"]) == 1
    assert "linux/arm64" in single["builds"][0]["command"]

    res_all = runner.invoke(cli, ["build", "all", "--arch", "amd64", "--dry-run"])
    assert res_all.exit_code == 0, res_all.output
    assert "[DRY-RUN]" in res_all.output
    assert "htp-box-ai" in res_all.output


def test_toolbox_export_shims_dry_run_and_execute(tmp_path: Path) -> None:
    runner = CliRunner()

    # Dry-run should not write any files
    dry = runner.invoke(cli, ["export-shims", "htp-box-net", "--bin-dir", str(tmp_path), "--dry-run", "--json"])
    assert dry.exit_code == 0, dry.output
    dry_data = json.loads(dry.output)
    assert dry_data["dry_run"] is True
    assert dry_data["count"] == 5
    assert list(tmp_path.iterdir()) == []

    # Execute should write 5 executable bash shims passing `bash -n`
    exe = runner.invoke(cli, ["export-shims", "htp-box-net", "--bin-dir", str(tmp_path), "--execute", "--json"])
    assert exe.exit_code == 0, exe.output
    exe_data = json.loads(exe.output)
    assert exe_data["dry_run"] is False
    assert exe_data["count"] == 5

    for binary in ("nmap", "masscan", "socat", "responder", "tcpdump"):
        shim = tmp_path / binary
        assert shim.is_file()
        mode = shim.stat().st_mode
        assert bool(mode & stat.S_IXUSR)
        content = shim.read_text(encoding="utf-8")
        assert "podman run" in content
        assert "distrobox-enter" in content
        assert "--network host" in content
        chk = subprocess.run(["bash", "-n", str(shim)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, chk.stderr


def test_toolbox_run_dry_run_and_unknown_box() -> None:
    runner = CliRunner()

    res_run = runner.invoke(cli, ["run", "htp-box-net", "--dry-run", "--json", "--", "nmap", "-sV", "10.10.10.1"])
    assert res_run.exit_code == 0, res_run.output
    payload = json.loads(res_run.output)
    assert payload["dry_run"] is True
    assert "--network" in payload["argv"]
    assert payload["argv"][-3:] == ["nmap", "-sV", "10.10.10.1"]

    res_bad = runner.invoke(cli, ["run", "htp-box-missing", "--dry-run", "--", "id"])
    assert res_bad.exit_code != 0
    assert "Unknown toolbox" in res_bad.output
