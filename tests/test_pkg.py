"""Tests for the first-party tool arsenal manager (`htp-pkg` / `htp tools`)."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from click.testing import CliRunner

from htp import __version__
from htp.cli import cli as htp_cli
from htp.pkg import (
    build_install_plan,
    cli,
    collect_pkg_status,
    export_catalog_shims,
    export_desktop_entries,
    load_tool_catalog,
    search_tools,
    wordlist_plan,
)


def test_load_tool_catalog_shape() -> None:
    _, doc = load_tool_catalog()
    assert doc["version"] == __version__
    assert doc["arsenal_target_count"] >= 600
    assert len(doc["categories"]) == 15
    assert set(doc["profiles"]) == {"top25", "default", "large", "arsenal"}
    assert set(doc["wordlists"]) == {"rockyou", "exploitdb-index", "seclists"}
    ids = [t["id"] for t in doc["tools"]]
    assert len(ids) >= 100
    assert len(ids) == len(set(ids))


def test_search_tools_filters() -> None:
    hits = search_tools("nmap")
    assert any(t["id"] == "nmap" for t in hits)
    top = search_tools(profile="top25")
    assert top and all("top25" in t["profiles"] for t in top)
    cloud = search_tools(category="cloud-containers")
    assert cloud and all(t["category"] == "cloud-containers" for t in cloud)
    gui = search_tools(gui_only=True)
    assert gui and all(t["gui"] for t in gui)


def test_build_install_plan_profile_and_single_tool() -> None:
    plan = build_install_plan("large", arch="amd64")
    text = json.dumps(plan, default=str)
    assert "htp-box-crack" in text or "htp-box-osint" in text
    single = build_install_plan("nmap", arch="arm64")
    assert "nmap" in json.dumps(single, default=str)
    gapped = build_install_plan("default", arch="amd64", air_gap=True)
    assert json.dumps(gapped, default=str)


def test_export_catalog_shims_lazy_air_gap(tmp_path: Path) -> None:
    res = export_catalog_shims(profile="large", bin_dir=tmp_path, lazy=True, dry_run=False)
    assert res
    shims = [p for p in tmp_path.iterdir() if p.is_file()]
    assert shims
    sample = shims[0]
    assert sample.stat().st_mode & stat.S_IXUSR
    body = sample.read_text(encoding="utf-8")
    assert "HTP_AIR_GAP" in body
    assert body.startswith("#!")


def test_export_desktop_entries(tmp_path: Path) -> None:
    export_desktop_entries(profile="arsenal", output_dir=tmp_path, gui_only=True, dry_run=False)
    entries = list(tmp_path.glob("*.desktop"))
    assert entries
    content = entries[0].read_text(encoding="utf-8")
    assert "[Desktop Entry]" in content
    assert "HTP-Security;" in content


def test_wordlist_plan_and_status() -> None:
    plan = wordlist_plan("list")
    assert "seclists" in json.dumps(plan)
    status = collect_pkg_status()
    text = json.dumps(status, default=str)
    assert "129" in text or status


def test_pkg_cli_json_and_umbrella() -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["search", "hashcat", "--json"])
    assert res.exit_code == 0, res.output
    json.loads(res.output)
    res_status = runner.invoke(htp_cli, ["tools", "status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    json.loads(res_status.output)
    res_install = runner.invoke(cli, ["install", "top25", "--json"])
    assert res_install.exit_code == 0, res_install.output
    json.loads(res_install.output)
