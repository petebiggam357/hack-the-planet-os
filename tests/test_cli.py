"""Tests for `htp` unified umbrella operator CLI."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from htp import __version__
from htp.cli import cli
from htp.eng import create_engagement
from htp.manifests import find_repo_root


def test_htp_version_and_doctor(tmp_path: Path) -> None:
    runner = CliRunner()

    res_ver = runner.invoke(cli, ["version"])
    assert res_ver.exit_code == 0, res_ver.output
    assert __version__ in res_ver.output
    assert "Hack the Planet OS" in res_ver.output

    # Doctor with clean engagements root (no active engagement)
    res_doc = runner.invoke(cli, ["doctor", "--root", str(tmp_path), "--json"])
    assert res_doc.exit_code == 0, res_doc.output
    diag = json.loads(res_doc.output)
    assert diag["healthy"] is True
    assert diag["manifests"]["valid"] is True
    assert diag["engagement"]["active"] is None

    # Create active engagement and re-run doctor (Rich table + JSON)
    eng_dir = create_engagement(tmp_path, "doctor-lab", "lab", ["10.10.10.0/24"])
    res_doc_table = runner.invoke(cli, ["doctor", "--root", str(tmp_path)])
    assert res_doc_table.exit_code == 0, res_doc_table.output
    assert "doctor-lab" in res_doc_table.output
    assert "PASS" in res_doc_table.output

    # Tamper audit log -> doctor must fail with exit code 1
    audit_path = eng_dir / "audit.jsonl"
    obj = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
    obj["decision"] = "DENY"
    audit_path.write_text(json.dumps(obj) + "\n", encoding="utf-8")

    res_bad = runner.invoke(cli, ["doctor", "--root", str(tmp_path)])
    assert res_bad.exit_code == 1


def test_htp_subcommand_dispatch(tmp_path: Path) -> None:
    runner = CliRunner()

    assert runner.invoke(cli, ["setup", "validate"]).exit_code == 0
    assert runner.invoke(cli, ["eng", "--root", str(tmp_path), "list"]).exit_code == 0
    assert runner.invoke(cli, ["kb", "--db", str(tmp_path / "kb.db"), "init"]).exit_code == 0
    assert runner.invoke(cli, ["lab", "list"]).exit_code == 0
    assert runner.invoke(cli, ["ai", "status"]).exit_code == 0
    assert runner.invoke(cli, ["audit", "--help"]).exit_code == 0
    assert runner.invoke(cli, ["blue", "--help"]).exit_code == 0
    assert runner.invoke(cli, ["blue", "ai-guard", "benign operator note", "--json"]).exit_code == 0
    assert runner.invoke(cli, ["chain", "--help"]).exit_code == 0
    assert runner.invoke(cli, ["chain", "classify", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "--json"]).exit_code == 0
    assert runner.invoke(cli, ["iot", "--help"]).exit_code == 0
    assert runner.invoke(cli, ["iot", "bus-check", "--dev-root", str(tmp_path), "--json"]).exit_code == 0
    assert runner.invoke(cli, ["iot", "sensor-config", "--mode", "purple-edge", "--json"]).exit_code == 0
    assert runner.invoke(cli, ["report", "--root", str(tmp_path), "--help"]).exit_code == 0
    assert runner.invoke(cli, ["pqc", "--help"]).exit_code == 0
    assert runner.invoke(cli, ["pqc", "policy", "--json"]).exit_code == 0
    assert runner.invoke(cli, ["toolbox", "list"]).exit_code == 0
    assert runner.invoke(cli, ["mcp", "--help"]).exit_code == 0


def test_bin_htp_wrappers_executable() -> None:
    repo_root = find_repo_root()
    for binary in ("htp", "htp-banner", "htp-blue", "htp-chain", "htp-iot", "htp-pkg", "htp-pqc", "htp-report", "htp-toolbox"):
        res = subprocess.run([str(repo_root / "bin" / binary), "--version"], capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stderr
        assert __version__ in res.stdout


def test_htp_banner_plain_and_full() -> None:
    from htp.banner import art_lines, art_width

    runner = CliRunner()
    res = runner.invoke(cli, ["banner", "--plain", "--width", "80"])
    assert res.exit_code == 0, res.output
    assert "H A C K   T H E   P L A N E T   O S" in res.output
    assert all(len(line) <= 80 for line in res.output.splitlines())

    res_wide = runner.invoke(cli, ["banner", "--plain", "--width", "120"])
    assert res_wide.exit_code == 0, res_wide.output
    assert "█" in res_wide.output

    res_full = runner.invoke(cli, ["banner", "--plain", "--full"])
    assert res_full.exit_code == 0, res_full.output
    full_lines = res_full.output.splitlines()
    assert art_width() > 200
    for raw in art_lines():
        assert raw in full_lines
    assert __version__ in res_full.output


def test_htp_no_subcommand_shows_help_without_banner_when_piped() -> None:
    res = CliRunner().invoke(cli, [])
    assert res.exit_code == 0, res.output
    assert "Commands:" in res.output
    assert "banner" in res.output
