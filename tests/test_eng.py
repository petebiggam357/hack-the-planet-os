"""End-to-end CLI tests for `htp-eng`."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from click.testing import CliRunner

from htp.eng import cli
from htp.scope import load_scope, parse_iso8601_utc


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


def test_htp_eng_ttl_hours_and_expiry_status(tmp_path: Path) -> None:
    runner = CliRunner()
    root_args = ["--root", str(tmp_path)]

    # Create active engagement with --ttl-hours 24
    res_ttl = runner.invoke(
        cli,
        [*root_args, "new", "ttl-eng", "--mode", "lab", "--include", "10.10.10.0/24", "--ttl-hours", "24"],
    )
    assert res_ttl.exit_code == 0, res_ttl.output

    cfg, _ = load_scope(tmp_path / "ttl-eng" / "scope.yaml")
    created_dt = parse_iso8601_utc(cfg["created_at"])
    expires_dt = parse_iso8601_utc(cfg["expires_at"])
    delta = expires_dt - created_dt
    assert timedelta(hours=23, minutes=59) <= delta <= timedelta(hours=24, minutes=1)

    status_active = runner.invoke(cli, [*root_args, "status"])
    assert status_active.exit_code == 0
    assert "Expires At" in status_active.output
    assert "ACTIVE" in status_active.output

    # Create expired engagement with --expires-at in the past
    res_exp = runner.invoke(
        cli,
        [
            *root_args,
            "new",
            "expired-eng",
            "--mode",
            "lab",
            "--include",
            "10.10.10.0/24",
            "--expires-at",
            "2020-01-01T00:00:00Z",
        ],
    )
    assert res_exp.exit_code == 0, res_exp.output

    status_exp = runner.invoke(cli, [*root_args, "status"])
    assert status_exp.exit_code == 0
    assert "Expires At" in status_exp.output
    assert "EXPIRED" in status_exp.output

    chk_exp = runner.invoke(cli, [*root_args, "check-scope", "10.10.10.42", "--active"])
    assert chk_exp.exit_code == 2
    assert "DENY" in chk_exp.output
    assert "expired" in chk_exp.output.lower()

    # Specifying both --expires-at and --ttl-hours fails cleanly
    both = runner.invoke(
        cli,
        [
            *root_args,
            "new",
            "bad-eng",
            "--include",
            "10.10.10.0/24",
            "--ttl-hours",
            "12",
            "--expires-at",
            "2027-01-01T00:00:00Z",
        ],
    )
    assert both.exit_code != 0
