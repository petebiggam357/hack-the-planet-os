"""End-to-end CLI tests for `htp-eng`."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from htp.eng import cli


def test_htp_eng_lifecycle(tmp_path: Path) -> None:
    runner = CliRunner()
    root_args = ["--root", str(tmp_path)]

    # Create first engagement
    res = runner.invoke(
        cli,
        [*root_args, "new", "acme-lab", "--mode", "lab", "--include", "10.10.10.0/24", "--exclude", "10.10.10.1"],
    )
    assert res.exit_code == 0, res.output
    eng_dir = tmp_path / "acme-lab"
    for sub in ("loot", "scans", "notes", "evidence", "reports"):
        assert (eng_dir / sub).is_dir()
    assert (eng_dir / "scope.yaml").is_file()
    assert (eng_dir / "audit.jsonl").is_file()

    # Create second engagement in client mode
    res2 = runner.invoke(
        cli,
        [*root_args, "new", "client-alpha", "--mode", "client", "--include", "*.alpha.example", "--no-air-gap"],
    )
    assert res2.exit_code == 0, res2.output

    # List engagements
    res_list = runner.invoke(cli, [*root_args, "list"])
    assert res_list.exit_code == 0
    assert "acme-lab" in res_list.output
    assert "client-alpha" in res_list.output

    # Switch active back to acme-lab
    res_use = runner.invoke(cli, [*root_args, "use", "acme-lab"])
    assert res_use.exit_code == 0

    # Status check
    res_status = runner.invoke(cli, [*root_args, "status"])
    assert res_status.exit_code == 0
    assert "acme-lab" in res_status.output
    assert "VALID" in res_status.output

    # Check in-scope and excluded targets
    ok = runner.invoke(cli, [*root_args, "check-scope", "10.10.10.42", "--active"])
    assert ok.exit_code == 0
    assert "ALLOW" in ok.output

    denied = runner.invoke(cli, [*root_args, "check-scope", "10.10.10.1", "--active"])
    assert denied.exit_code == 2
    assert "DENY" in denied.output

    # Verify audit chain
    ver = runner.invoke(cli, [*root_args, "verify-audit"])
    assert ver.exit_code == 0
    assert "VALID" in ver.output
