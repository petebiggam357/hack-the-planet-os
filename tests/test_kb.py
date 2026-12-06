"""Unit and CLI tests for `htp-kb` offline SQLite FTS5 Security Knowledge Base."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from htp import __version__
from htp.kb import CATEGORIES, cli, get_stats, init_kb, search_kb
from htp.manifests import find_repo_root


def test_kb_init_and_all_five_domains_seeded(tmp_path: Path) -> None:
    db_path = tmp_path / "kb.sqlite"
    res = init_kb(db_path)
    assert res["version"] == __version__
    assert res["total_entries"] >= 20

    stats = get_stats(db_path)
    assert stats["fts5_enabled"] is True
    assert set(CATEGORIES.keys()).issubset(set(stats["categories"].keys()))


def test_kb_fts5_search_and_special_chars(tmp_path: Path) -> None:
    db_path = tmp_path / "kb.sqlite"

    # Auto-seeds on first search without explicit init
    hits_lin = search_kb(db_path, "SUID capabilities", category="linux-privesc")
    assert hits_lin and hits_lin[0]["slug"] == "linux-suid-capabilities"

    hits_web = search_kb(db_path, "BOLA IDOR", category="web-api")
    assert hits_web and hits_web[0]["slug"] == "web-bola-idor-testing"

    hits_mitre = search_kb(db_path, "Kerberos SPN", category="mitre-attack")
    assert hits_mitre and hits_mitre[0]["slug"] == "mitre-t1558-kerberos-tickets"

    hits_owasp = search_kb(db_path, "path traversal CORS", category="owasp-top10")
    assert hits_owasp and hits_owasp[0]["slug"] == "owasp-a01-broken-access-control"

    hits_llm = search_kb(db_path, "LLM01: prompt-injection?", category="owasp-llm-agentic")
    assert hits_llm and any(h["slug"] == "llm01-prompt-injection" for h in hits_llm)


def test_kb_cli_lifecycle_and_custom_add(tmp_path: Path) -> None:
    runner = CliRunner()
    db_path = tmp_path / "cli-kb.sqlite"
    base = ["--db", str(db_path)]

    res_init = runner.invoke(cli, [*base, "init", "--json"])
    assert res_init.exit_code == 0, res_init.output
    init_data = json.loads(res_init.output)
    assert init_data["version"] == "0.0.1-alpha"

    res_cats = runner.invoke(cli, [*base, "categories", "--json"])
    assert res_cats.exit_code == 0, res_cats.output
    cats = {item["category"] for item in json.loads(res_cats.output)}
    assert set(CATEGORIES.keys()).issubset(cats)

    res_show = runner.invoke(cli, [*base, "show", "OWASP-LLM01", "--json"])
    assert res_show.exit_code == 0, res_show.output
    shown = json.loads(res_show.output)
    assert shown["slug"] == "llm01-prompt-injection"

    res_add = runner.invoke(
        cli,
        [
            *base,
            "add",
            "--slug",
            "local-mcp-check",
            "--title",
            "Local MCP Manifest Pinning",
            "--category",
            "owasp-llm-agentic",
            "--summary",
            "Verify SHA-256 hashes of MCP tool schemas before agent startup.",
            "--content",
            "Compare tools/list SHA-256 digest against approved baseline.",
            "--mitigations",
            "Reject mismatched tool schemas.",
            "--tags",
            "mcp sha256 pinning",
            "--json",
        ],
    )
    assert res_add.exit_code == 0, res_add.output

    res_search = runner.invoke(cli, [*base, "search", "Manifest Pinning", "--json"])
    assert res_search.exit_code == 0, res_search.output
    search_hits = json.loads(res_search.output)
    assert any(h["slug"] == "local-mcp-check" for h in search_hits)

    res_missing = runner.invoke(cli, [*base, "show", "does-not-exist"])
    assert res_missing.exit_code != 0


def test_bin_htp_kb_executable() -> None:
    root = find_repo_root()
    bin_path = root / "bin" / "htp-kb"
    assert bin_path.is_file()
    proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "0.0.1-alpha" in proc.stdout
