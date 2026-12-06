"""Tests for `htp-report` automated engagement report generator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from htp import __version__
from htp.eng import create_engagement
from htp.report import cli, generate_engagement_report
from htp.scope import ScopeEnforcer

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" />
    <address addr="10.10.10.50" addrtype="ipv4" />
    <hostnames><hostname name="ai-target.lab" /></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" />
        <service name="ssh" product="OpenSSH" version="9.6p1" />
      </port>
      <port protocol="tcp" portid="11434">
        <state state="open" />
        <service name="http" product="Ollama" version="0.5" />
      </port>
    </ports>
  </host>
</nmaprun>
"""

SAMPLE_NUCLEI_JSONL = "\n".join(
    [
        json.dumps(
            {
                "template-id": "ollama-unauth-api",
                "info": {"name": "Exposed Ollama API", "severity": "high"},
                "host": "http://10.10.10.50:11434",
            }
        ),
        json.dumps(
            {
                "template-id": "ssh-openssh-info",
                "info": {"name": "OpenSSH Banner", "severity": "info"},
                "host": "10.10.10.50:22",
            }
        ),
    ]
) + "\n"


def _seed_sample_engagement(tmp_path: Path, name: str = "acme-lab") -> Path:
    eng_dir = create_engagement(tmp_path, name, "lab", ["10.10.10.0/24"], excludes=["10.10.10.1"])
    enforcer = ScopeEnforcer(eng_dir / "scope.yaml", eng_dir / "audit.jsonl")
    enforcer.evaluate("10.10.10.50", "nmap_tcp_fast", active=True)
    enforcer.evaluate("8.8.8.8", "nmap_tcp_fast", active=True)

    (eng_dir / "scans" / "nmap_initial.xml").write_text(SAMPLE_NMAP_XML, encoding="utf-8")
    (eng_dir / "scans" / "nuclei_web.jsonl").write_text(SAMPLE_NUCLEI_JSONL, encoding="utf-8")
    (eng_dir / "loot" / "tokens.txt").write_text("mock-token=abc123\n", encoding="utf-8")
    (eng_dir / "notes" / "analyst.md").write_text(
        "# Findings\nObserved unauth Ollama API and <script>alert('xss')</script> test note.\n",
        encoding="utf-8",
    )
    (eng_dir / "evidence" / "banner.txt").write_text("SSH-2.0-OpenSSH_9.6p1\n", encoding="utf-8")
    return eng_dir


def test_generate_engagement_report_md_and_html(tmp_path: Path) -> None:
    eng_dir = _seed_sample_engagement(tmp_path, "acme-lab")
    result = generate_engagement_report(eng_dir, formats=("md", "html"))

    assert result["version"] == __version__
    assert result["engagement"] == "acme-lab"
    assert result["audit"]["valid"] is True
    assert result["audit"]["entries"] == 3
    assert result["audit"]["decisions"]["ALLOW"] == 2
    assert result["audit"]["decisions"]["DENY"] == 1
    assert result["summary"]["nmap_files"] == 1
    assert result["summary"]["hosts_discovered"] == 1
    assert result["summary"]["open_ports"] == 2
    assert result["summary"]["nuclei_files"] == 1
    assert result["summary"]["nuclei_findings"] == 2
    assert result["summary"]["severity_counts"]["high"] == 1
    assert result["summary"]["loot_count"] == 1
    assert result["summary"]["notes_count"] == 1
    assert result["summary"]["evidence_count"] == 1

    md_path = Path(result["reports"]["md"])
    html_path = Path(result["reports"]["html"])
    assert md_path.is_file() and md_path.name == "acme-lab-report.md"
    assert html_path.is_file() and html_path.name == "acme-lab-report.html"

    md_text = md_path.read_text(encoding="utf-8")
    assert "Hack the Planet OS" in md_text
    assert "VALID (SHA-256 Chain Verified)" in md_text
    assert "10.10.10.50" in md_text
    assert "ollama-unauth-api" in md_text
    assert "loot/tokens.txt" in md_text
    assert "notes/analyst.md" in md_text

    html_text = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "CHAIN VERIFIED (SHA-256)" in html_text
    assert "Zero external CDNs" in html_text
    assert "<script src=" not in html_text.lower()
    assert "<link rel=" not in html_text.lower()
    # Verify HTML escaping of untrusted note content
    assert "<script>alert('xss')</script>" not in html_text
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_text


def test_generate_report_detects_tampered_audit_log(tmp_path: Path) -> None:
    eng_dir = _seed_sample_engagement(tmp_path, "tamper-test")
    audit_file = eng_dir / "audit.jsonl"
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["decision"] = "ALLOW"
    tampered["reason"] = "tampered"
    lines[0] = json.dumps(tampered)
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = generate_engagement_report(eng_dir, formats=("md",))
    assert result["audit"]["valid"] is False
    assert "tampering" in (result["audit"]["error"] or "").lower()
    md_text = Path(result["reports"]["md"]).read_text(encoding="utf-8")
    assert "INVALID" in md_text


def test_generate_report_rejects_invalid_format(tmp_path: Path) -> None:
    eng_dir = _seed_sample_engagement(tmp_path, "fmt-test")
    with pytest.raises(ValueError, match="Unsupported report format"):
        generate_engagement_report(eng_dir, formats=("pdf",))


def test_htp_report_cli_generate_and_list(tmp_path: Path) -> None:
    _seed_sample_engagement(tmp_path, "cli-eng")
    runner = CliRunner()

    res_gen = runner.invoke(cli, ["--root", str(tmp_path), "generate", "--format", "all", "--json"])
    assert res_gen.exit_code == 0, res_gen.output
    payload = json.loads(res_gen.output)
    assert set(payload["reports"].keys()) == {"md", "html"}

    res_list = runner.invoke(cli, ["--root", str(tmp_path), "list"])
    assert res_list.exit_code == 0, res_list.output
    assert "cli-eng-report.md" in res_list.output
    assert "cli-eng-report.html" in res_list.output
