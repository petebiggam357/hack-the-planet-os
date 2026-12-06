"""Automated Engagement Report Generator (`htp-report`) for Hack the Planet OS."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import click
from rich.console import Console
from rich.table import Table

from htp import __version__
from htp.eng import get_engagements_root, resolve_engagement_dir
from htp.mcp_server import parse_nmap_xml_file, parse_nuclei_jsonl_file
from htp.scope import load_scope, verify_audit_log

console = Console()

SUPPORTED_FORMATS = ("md", "html")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
TEXT_NOTE_EXTENSIONS = {".md", ".txt", ".log", ".rst", ".yaml", ".yml", ".json"}


def _safe_report_stem(name: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "-" for ch in name.strip())
    return cleaned.strip(".-") or "engagement"


def _read_audit_entries(audit_path: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    entries: list[dict[str, Any]] = []
    decisions: dict[str, int] = {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}
    if not audit_path.is_file():
        return entries, decisions

    for raw in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            entries.append(obj)
            dec = str(obj.get("decision", "")).upper()
            if dec:
                decisions[dec] = decisions.get(dec, 0) + 1
    return entries, decisions


def _collect_dir_inventory(eng_dir: Path, subdir: str, include_previews: bool = False) -> list[dict[str, Any]]:
    target_dir = eng_dir / subdir
    if not target_dir.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(p for p in target_dir.rglob("*") if p.is_file()):
        entry: dict[str, Any] = {
            "path": str(path.relative_to(eng_dir)),
            "name": path.name,
            "size_bytes": path.stat().st_size,
        }
        if include_previews and path.suffix.lower() in TEXT_NOTE_EXTENSIONS:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if len(text) > 1500:
                text = text[:1500] + "\n... [truncated]"
            entry["preview"] = text
        items.append(entry)
    return items


def collect_engagement_report_data(eng_dir: Path | str, repo_root: Path | None = None) -> dict[str, Any]:
    """Collect engagement scope, audit attestation, scan results, loot, and notes into a structured dict."""
    eng_path = Path(eng_dir).expanduser().resolve()
    if not eng_path.is_dir():
        raise FileNotFoundError(f"Engagement directory not found: {eng_path}")

    cfg, scope_sha = load_scope(eng_path / "scope.yaml", repo_root=repo_root)
    audit_path = eng_path / "audit.jsonl"
    audit_valid, audit_count, audit_err = verify_audit_log(audit_path)
    audit_entries, decision_counts = _read_audit_entries(audit_path)

    scans_dir = eng_path / "scans"
    nmap_scans: list[dict[str, Any]] = []
    nuclei_scans: list[dict[str, Any]] = []
    scan_errors: list[str] = []

    total_hosts = 0
    total_open_ports = 0
    all_nuclei_findings: list[dict[str, Any]] = []
    severity_counts: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}

    if scans_dir.is_dir():
        for xml_file in sorted(scans_dir.glob("*.xml")):
            try:
                parsed = parse_nmap_xml_file(xml_file)
            except Exception as exc:
                scan_errors.append(f"{xml_file.name}: {exc}")
                continue
            hosts = parsed.get("hosts", [])
            open_ports = sum(
                1 for host in hosts for port in host.get("ports", []) if port.get("state") == "open"
            )
            total_hosts += len(hosts)
            total_open_ports += open_ports
            nmap_scans.append(
                {
                    "file": str(xml_file.relative_to(eng_path)),
                    "host_count": parsed.get("host_count", len(hosts)),
                    "open_ports": open_ports,
                    "hosts": hosts,
                }
            )

        for jsonl_file in sorted(scans_dir.glob("*.jsonl")):
            try:
                parsed = parse_nuclei_jsonl_file(jsonl_file)
            except Exception as exc:
                scan_errors.append(f"{jsonl_file.name}: {exc}")
                continue
            findings = parsed.get("findings", [])
            for sev, cnt in parsed.get("severity_counts", {}).items():
                key = sev if sev in severity_counts else "unknown"
                severity_counts[key] += int(cnt)
            for item in findings:
                all_nuclei_findings.append({**item, "source_file": str(jsonl_file.relative_to(eng_path))})
            nuclei_scans.append(
                {
                    "file": str(jsonl_file.relative_to(eng_path)),
                    "total_findings": parsed.get("total_findings", len(findings)),
                    "severity_counts": parsed.get("severity_counts", {}),
                }
            )

    loot_items = _collect_dir_inventory(eng_path, "loot", include_previews=False)
    note_items = _collect_dir_inventory(eng_path, "notes", include_previews=True)
    evidence_items = _collect_dir_inventory(eng_path, "evidence", include_previews=False)

    return {
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engagement": cfg.get("engagement") or eng_path.name,
        "workspace": str(eng_path),
        "mode": cfg.get("mode", "unknown"),
        "operator": cfg.get("operator", "operator"),
        "created_at": cfg.get("created_at", ""),
        "notes_header": cfg.get("notes", ""),
        "scope_sha256": scope_sha,
        "scope": cfg.get("scope", {"include": [], "exclude": []}),
        "ai_policy": cfg.get("ai_policy", {}),
        "limits": cfg.get("limits", {}),
        "audit": {
            "valid": audit_valid,
            "entries": audit_count,
            "error": audit_err,
            "decisions": decision_counts,
            "records": audit_entries,
        },
        "nmap_scans": nmap_scans,
        "nuclei_scans": nuclei_scans,
        "nuclei_findings": all_nuclei_findings,
        "scan_errors": scan_errors,
        "loot": loot_items,
        "notes": note_items,
        "evidence": evidence_items,
        "summary": {
            "nmap_files": len(nmap_scans),
            "hosts_discovered": total_hosts,
            "open_ports": total_open_ports,
            "nuclei_files": len(nuclei_scans),
            "nuclei_findings": len(all_nuclei_findings),
            "severity_counts": severity_counts,
            "loot_count": len(loot_items),
            "notes_count": len(note_items),
            "evidence_count": len(evidence_items),
        },
    }


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def render_markdown_report(data: dict[str, Any]) -> str:
    """Render structured engagement data into a Markdown report."""
    audit = data["audit"]
    summary = data["summary"]
    scope = data["scope"]
    ai_policy = data["ai_policy"]
    audit_badge = "VALID (SHA-256 Chain Verified)" if audit["valid"] else f"INVALID ({audit['error']})"

    lines: list[str] = [
        f"# Hack the Planet OS — Engagement Security Report: `{data['engagement']}`",
        "",
        f"> **Platform:** Hack the Planet OS (`v{data['version']}`)  ",
        f"> **Generated:** `{data['generated_at']}`  ",
        f"> **Audit Chain Attestation:** **{audit_badge}** ({audit['entries']} entries)",
        "",
        "## 1. Engagement Metadata & Scope",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Engagement | `{_md_escape(data['engagement'])}` |",
        f"| Mode | `{_md_escape(data['mode'])}` |",
        f"| Operator | `{_md_escape(data['operator'])}` |",
        f"| Scope SHA-256 | `{data['scope_sha256']}` |",
        f"| Air-Gap AI Policy | `{ai_policy.get('air_gap', True)}` (cloud fallback: `{ai_policy.get('allow_cloud_fallback', False)}`) |",
        f"| Max Rate (pps) | `{data['limits'].get('max_rate_pps', '-')}` |",
        f"| Include Targets | {', '.join(f'`{t}`' for t in scope.get('include', [])) or '(none)'} |",
        f"| Exclude Targets | {', '.join(f'`{t}`' for t in scope.get('exclude', [])) or '(none)'} |",
        "",
    ]

    if data.get("notes_header"):
        lines.extend([f"**Engagement Scope Notes:** {data['notes_header']}", ""])

    lines.extend(
        [
            "## 2. Executive Summary",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Nmap XML Scans | {summary['nmap_files']} |",
            f"| Hosts Discovered | {summary['hosts_discovered']} |",
            f"| Open Ports Observed | {summary['open_ports']} |",
            f"| Nuclei JSONL Scans | {summary['nuclei_files']} |",
            f"| Total Nuclei Findings | {summary['nuclei_findings']} |",
            f"| Loot Artifacts | {summary['loot_count']} |",
            f"| Analyst Notes | {summary['notes_count']} |",
            f"| Evidence Files | {summary['evidence_count']} |",
            "",
            "### Nuclei Severity Breakdown",
            "",
            "| Critical | High | Medium | Low | Info | Unknown |",
            "| ---: | ---: | ---: | ---: | ---: | ---: |",
            "| "
            + " | ".join(str(summary["severity_counts"].get(s, 0)) for s in SEVERITY_ORDER)
            + " |",
            "",
            "## 3. Cryptographic Audit Log Attestation",
            "",
            f"- **Chain Status:** {'VALID' if audit['valid'] else 'INVALID'}",
            f"- **Verified Entries:** {audit['entries']}",
            f"- **Decisions:** ALLOW={audit['decisions'].get('ALLOW', 0)}, "
            f"DENY={audit['decisions'].get('DENY', 0)}, "
            f"REQUIRE_APPROVAL={audit['decisions'].get('REQUIRE_APPROVAL', 0)}",
            "",
        ]
    )

    if audit["records"]:
        lines.extend(
            [
                "| Seq | Timestamp | Action | Target | Decision | Hash Prefix |",
                "| ---: | --- | --- | --- | --- | --- |",
            ]
        )
        for rec in audit["records"][-50:]:
            lines.append(
                f"| {rec.get('seq', '-')} | `{_md_escape(rec.get('timestamp', ''))}` | "
                f"`{_md_escape(rec.get('action', ''))}` | `{_md_escape(rec.get('target', ''))}` | "
                f"**{_md_escape(rec.get('decision', ''))}** | `{str(rec.get('hash', ''))[:12]}` |"
            )
        lines.append("")

    lines.extend(["## 4. Network & Service Discovery (`scans/*.xml`)", ""])
    if not data["nmap_scans"]:
        lines.append("_No Nmap XML scan files found in `scans/`._\n")
    else:
        lines.extend(
            [
                "| Scan File | Address | Hostnames | Port | Protocol | State | Service | Product / Version |",
                "| --- | --- | --- | ---: | --- | --- | --- | --- |",
            ]
        )
        for scan in data["nmap_scans"]:
            for host in scan["hosts"]:
                addrs = ", ".join(a.get("addr", "") for a in host.get("addresses", []) if a.get("addr")) or "-"
                hnames = ", ".join(host.get("hostnames", [])) or "-"
                ports = host.get("ports", [])
                if not ports:
                    lines.append(
                        f"| `{_md_escape(scan['file'])}` | `{_md_escape(addrs)}` | `{_md_escape(hnames)}` | - | - | `{_md_escape(host.get('status', 'unknown'))}` | - | - |"
                    )
                for port in ports:
                    pv = " ".join(x for x in (port.get("product", ""), port.get("version", "")) if x).strip() or "-"
                    lines.append(
                        f"| `{_md_escape(scan['file'])}` | `{_md_escape(addrs)}` | `{_md_escape(hnames)}` | "
                        f"{port.get('port', 0)} | `{_md_escape(port.get('protocol', 'tcp'))}` | "
                        f"`{_md_escape(port.get('state', 'unknown'))}` | `{_md_escape(port.get('service', '') or '-')}` | `{_md_escape(pv)}` |"
                    )
        lines.append("")

    lines.extend(["## 5. Vulnerability Findings (`scans/*.jsonl`)", ""])
    if not data["nuclei_findings"]:
        lines.append("_No Nuclei JSONL findings found in `scans/`._\n")
    else:
        lines.extend(
            [
                "| Severity | Template ID | Name | Host / Matched At | Source |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for finding in data["nuclei_findings"]:
            target = finding.get("matched_at") or finding.get("host") or "-"
            lines.append(
                f"| **{finding.get('severity', 'unknown').upper()}** | `{_md_escape(finding.get('template_id', ''))}` | "
                f"{_md_escape(finding.get('name', ''))} | `{_md_escape(target)}` | `{_md_escape(finding.get('source_file', ''))}` |"
            )
        lines.append("")

    if data["scan_errors"]:
        lines.extend(["### Scan Parse Warnings", ""])
        for err in data["scan_errors"]:
            lines.append(f"- `{err}`")
        lines.append("")

    lines.extend(["## 6. Loot & Notes Inventory", ""])
    lines.append("### Loot (`loot/`)")
    lines.append("")
    if not data["loot"]:
        lines.append("_No loot files recorded._\n")
    else:
        lines.extend(["| Path | Size (bytes) |", "| --- | ---: |"])
        for item in data["loot"]:
            lines.append(f"| `{_md_escape(item['path'])}` | {item['size_bytes']} |")
        lines.append("")

    lines.append("### Analyst Notes (`notes/`)")
    lines.append("")
    if not data["notes"]:
        lines.append("_No analyst notes recorded._\n")
    else:
        for item in data["notes"]:
            lines.append(f"- `{item['path']}` ({item['size_bytes']} bytes)")
            if item.get("preview"):
                lines.extend(["", "```text", item["preview"], "```", ""])

    if data["evidence"]:
        lines.extend(["### Evidence (`evidence/`)", ""])
        lines.extend(["| Path | Size (bytes) |", "| --- | ---: |"])
        for item in data["evidence"]:
            lines.append(f"| `{_md_escape(item['path'])}` | {item['size_bytes']} |")
        lines.append("")

    lines.extend(["---", f"*Generated by Hack the Planet OS (`htp-report v{data['version']}`)*", ""])
    return "\n".join(lines)


def render_html_report(data: dict[str, Any]) -> str:
    """Render structured engagement data into a self-contained dark-mode HTML report (zero external CDNs)."""
    esc = html.escape
    audit = data["audit"]
    summary = data["summary"]
    scope = data["scope"]
    ai_policy = data["ai_policy"]

    status_class = "badge-ok" if audit["valid"] else "badge-crit"
    status_text = "CHAIN VERIFIED (SHA-256)" if audit["valid"] else f"TAMPER / INVALID: {audit['error']}"

    include_pills = " ".join(f"<span class='pill'>{esc(t)}</span>" for t in scope.get("include", [])) or "<span class='muted'>none</span>"
    exclude_pills = " ".join(f"<span class='pill pill-warn'>{esc(t)}</span>" for t in scope.get("exclude", [])) or "<span class='muted'>none</span>"

    nmap_rows: list[str] = []
    for scan in data["nmap_scans"]:
        for host in scan["hosts"]:
            addrs = ", ".join(a.get("addr", "") for a in host.get("addresses", []) if a.get("addr")) or "-"
            hnames = ", ".join(host.get("hostnames", [])) or "-"
            ports = host.get("ports", []) or [{}]
            for port in ports:
                pv = " ".join(x for x in (port.get("product", ""), port.get("version", "")) if x).strip() or "-"
                nmap_rows.append(
                    "<tr>"
                    f"<td><code>{esc(scan['file'])}</code></td>"
                    f"<td><code>{esc(addrs)}</code></td>"
                    f"<td>{esc(hnames)}</td>"
                    f"<td>{esc(str(port.get('port', '-')))}/{esc(str(port.get('protocol', '-')))}</td>"
                    f"<td><span class='badge badge-info'>{esc(str(port.get('state', host.get('status', 'unknown'))))}</span></td>"
                    f"<td>{esc(str(port.get('service', '') or '-'))}</td>"
                    f"<td>{esc(pv)}</td>"
                    "</tr>"
                )
    nmap_body = "\n".join(nmap_rows) if nmap_rows else "<tr><td colspan='7' class='muted'>No Nmap XML scan results found.</td></tr>"

    nuclei_rows: list[str] = []
    for f in data["nuclei_findings"]:
        sev = str(f.get("severity", "unknown")).lower()
        sev_cls = {
            "critical": "badge-crit",
            "high": "badge-high",
            "medium": "badge-med",
            "low": "badge-low",
            "info": "badge-info",
        }.get(sev, "badge-info")
        target = f.get("matched_at") or f.get("host") or "-"
        nuclei_rows.append(
            "<tr>"
            f"<td><span class='badge {sev_cls}'>{esc(sev.upper())}</span></td>"
            f"<td><code>{esc(str(f.get('template_id', '')))}</code></td>"
            f"<td>{esc(str(f.get('name', '')))}</td>"
            f"<td><code>{esc(str(target))}</code></td>"
            f"<td><code>{esc(str(f.get('source_file', '')))}</code></td>"
            "</tr>"
        )
    nuclei_body = "\n".join(nuclei_rows) if nuclei_rows else "<tr><td colspan='5' class='muted'>No Nuclei JSONL findings found.</td></tr>"

    audit_rows: list[str] = []
    for rec in audit["records"][-50:]:
        dec = str(rec.get("decision", "")).upper()
        dec_cls = "badge-ok" if dec == "ALLOW" else ("badge-crit" if dec == "DENY" else "badge-med")
        audit_rows.append(
            "<tr>"
            f"<td>{esc(str(rec.get('seq', '-')))}</td>"
            f"<td><code>{esc(str(rec.get('timestamp', '')))}</code></td>"
            f"<td><code>{esc(str(rec.get('action', '')))}</code></td>"
            f"<td><code>{esc(str(rec.get('target', '')))}</code></td>"
            f"<td><span class='badge {dec_cls}'>{esc(dec)}</span></td>"
            f"<td><code>{esc(str(rec.get('hash', ''))[:16])}</code></td>"
            "</tr>"
        )
    audit_body = "\n".join(audit_rows) if audit_rows else "<tr><td colspan='6' class='muted'>No audit log entries found.</td></tr>"

    loot_rows = "\n".join(
        f"<tr><td><code>{esc(item['path'])}</code></td><td>{item['size_bytes']}</td></tr>"
        for item in data["loot"]
    ) or "<tr><td colspan='2' class='muted'>No loot files recorded.</td></tr>"

    notes_blocks = []
    for item in data["notes"]:
        preview_html = f"<pre>{esc(item['preview'])}</pre>" if item.get("preview") else ""
        notes_blocks.append(
            f"<div class='note-card'><div class='note-title'><code>{esc(item['path'])}</code> "
            f"<span class='muted'>({item['size_bytes']} bytes)</span></div>{preview_html}</div>"
        )
    notes_html = "\n".join(notes_blocks) if notes_blocks else "<p class='muted'>No analyst notes recorded.</p>"

    sev_pills = " ".join(
        f"<span class='pill'>{esc(sev.upper())}: <strong>{summary['severity_counts'].get(sev, 0)}</strong></span>"
        for sev in SEVERITY_ORDER
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Hack the Planet OS — {esc(str(data['engagement']))} Report</title>
  <style>
    :root {{
      --bg: #080d16;
      --surface: #0f172a;
      --surface-alt: #131c31;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --cyan: #22d3ee;
      --emerald: #10b981;
      --amber: #f59e0b;
      --orange: #f97316;
      --red: #ef4444;
      --blue: #3b82f6;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top right, #112240 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.55;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; }}
    header {{
      background: linear-gradient(135deg, #0f172a 0%, #111c33 100%);
      border: 1px solid var(--border);
      border-left: 4px solid var(--cyan);
      border-radius: 12px;
      padding: 1.5rem 1.75rem;
      margin-bottom: 1.5rem;
    }}
    .brand {{ color: var(--cyan); font-size: 0.85rem; letter-spacing: 0.08em; text-transform: uppercase; font-weight: 700; }}
    h1 {{ margin: 0.3rem 0 0.6rem; font-size: 1.75rem; }}
    h2 {{ margin: 0 0 1rem; font-size: 1.15rem; color: var(--cyan); border-bottom: 1px solid var(--border); padding-bottom: 0.45rem; }}
    .meta-row {{ display: flex; flex-wrap: wrap; gap: 0.75rem 1.5rem; font-size: 0.9rem; color: var(--muted); }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.15rem;
    }}
    .kpi-label {{ font-size: 0.78rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.05em; }}
    .kpi-val {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.2rem; color: #f8fafc; }}
    section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.25rem 1.5rem;
      margin-bottom: 1.25rem;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ text-align: left; padding: 0.55rem 0.65rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; background: var(--surface-alt); }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84em; color: #cbd5e1; }}
    pre {{
      background: #060a12;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.85rem;
      overflow-x: auto;
      font-size: 0.83rem;
      color: #cbd5e1;
    }}
    .pill {{
      display: inline-block;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 0.15rem 0.65rem;
      font-size: 0.8rem;
      margin: 0.15rem 0.25rem 0.15rem 0;
    }}
    .pill-warn {{ border-color: rgba(245, 158, 11, 0.45); color: #fcd34d; }}
    .badge {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-ok {{ background: rgba(16, 185, 129, 0.18); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }}
    .badge-crit {{ background: rgba(239, 68, 68, 0.18); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }}
    .badge-high {{ background: rgba(249, 115, 22, 0.18); color: #fb923c; border: 1px solid rgba(249, 115, 22, 0.4); }}
    .badge-med {{ background: rgba(245, 158, 11, 0.18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }}
    .badge-low {{ background: rgba(59, 130, 246, 0.18); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.4); }}
    .badge-info {{ background: rgba(34, 211, 238, 0.14); color: #67e8f9; border: 1px solid rgba(34, 211, 238, 0.35); }}
    .muted {{ color: var(--muted); }}
    .note-card {{ margin-bottom: 0.85rem; }}
    .note-title {{ margin-bottom: 0.35rem; }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 1.5rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">Hack the Planet OS • v{esc(str(data['version']))} • Security Assessment Report</div>
      <h1>Engagement: {esc(str(data['engagement']))}</h1>
      <div class="meta-row">
        <span>Mode: <strong>{esc(str(data['mode']))}</strong></span>
        <span>Operator: <strong>{esc(str(data['operator']))}</strong></span>
        <span>Generated: <code>{esc(str(data['generated_at']))}</code></span>
        <span>Scope SHA-256: <code>{esc(str(data['scope_sha256'])[:16])}...</code></span>
        <span class="badge {status_class}">{esc(status_text)}</span>
      </div>
    </header>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">Hosts Discovered</div><div class="kpi-val">{summary['hosts_discovered']}</div></div>
      <div class="kpi"><div class="kpi-label">Open Ports</div><div class="kpi-val">{summary['open_ports']}</div></div>
      <div class="kpi"><div class="kpi-label">Nuclei Findings</div><div class="kpi-val">{summary['nuclei_findings']}</div></div>
      <div class="kpi"><div class="kpi-label">Audit Entries</div><div class="kpi-val">{audit['entries']}</div></div>
      <div class="kpi"><div class="kpi-label">Loot &amp; Notes</div><div class="kpi-val">{summary['loot_count'] + summary['notes_count']}</div></div>
    </div>

    <section>
      <h2>Scope &amp; AI Policy</h2>
      <p><strong>Include:</strong> {include_pills}</p>
      <p><strong>Exclude:</strong> {exclude_pills}</p>
      <p><strong>Air-Gap AI:</strong> <code>{esc(str(ai_policy.get('air_gap', True)))}</code> &nbsp;|&nbsp;
         <strong>Cloud Fallback:</strong> <code>{esc(str(ai_policy.get('allow_cloud_fallback', False)))}</code> &nbsp;|&nbsp;
         <strong>Max Rate (pps):</strong> <code>{esc(str(data['limits'].get('max_rate_pps', '-')))}</code></p>
    </section>

    <section>
      <h2>Network &amp; Service Discovery (Nmap XML)</h2>
      <table>
        <thead><tr><th>Scan File</th><th>Address</th><th>Hostnames</th><th>Port</th><th>State</th><th>Service</th><th>Product / Version</th></tr></thead>
        <tbody>{nmap_body}</tbody>
      </table>
    </section>

    <section>
      <h2>Vulnerability Findings (Nuclei JSONL)</h2>
      <p>{sev_pills}</p>
      <table>
        <thead><tr><th>Severity</th><th>Template ID</th><th>Name</th><th>Target</th><th>Source</th></tr></thead>
        <tbody>{nuclei_body}</tbody>
      </table>
    </section>

    <section>
      <h2>Cryptographic Audit Log Attestation</h2>
      <p>
        Status: <span class="badge {status_class}">{esc(status_text)}</span> &nbsp;|&nbsp;
        ALLOW: <strong>{audit['decisions'].get('ALLOW', 0)}</strong> &nbsp;|&nbsp;
        DENY: <strong>{audit['decisions'].get('DENY', 0)}</strong> &nbsp;|&nbsp;
        REQUIRE_APPROVAL: <strong>{audit['decisions'].get('REQUIRE_APPROVAL', 0)}</strong>
      </p>
      <table>
        <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Target</th><th>Decision</th><th>Hash</th></tr></thead>
        <tbody>{audit_body}</tbody>
      </table>
    </section>

    <section>
      <h2>Loot &amp; Analyst Notes Inventory</h2>
      <table>
        <thead><tr><th>Loot File</th><th>Size (bytes)</th></tr></thead>
        <tbody>{loot_rows}</tbody>
      </table>
      <h3 style="margin-top:1.1rem;font-size:0.98rem;color:var(--text);">Analyst Notes</h3>
      {notes_html}
    </section>

    <footer>Generated offline by Hack the Planet OS (<code>htp-report v{esc(str(data['version']))}</code>) — Zero external CDNs.</footer>
  </div>
</body>
</html>
"""


def generate_engagement_report(
    eng_dir: Path | str,
    formats: Sequence[str] = ("md", "html"),
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Generate Markdown and/or dark-mode HTML reports in `<eng_dir>/reports/` and return metadata."""
    normalized_formats = tuple(dict.fromkeys(str(fmt).lower() for fmt in formats))
    if not normalized_formats:
        raise ValueError("At least one report format ('md' or 'html') must be requested.")
    invalid = [fmt for fmt in normalized_formats if fmt not in SUPPORTED_FORMATS]
    if invalid:
        raise ValueError(f"Unsupported report format(s): {', '.join(invalid)}")

    eng_path = Path(eng_dir).expanduser().resolve()
    data = collect_engagement_report_data(eng_path, repo_root=repo_root)
    reports_dir = eng_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    stem = _safe_report_stem(str(data["engagement"]))
    written: dict[str, str] = {}
    rel_written: dict[str, str] = {}

    if "md" in normalized_formats:
        md_path = reports_dir / f"{stem}-report.md"
        md_path.write_text(render_markdown_report(data), encoding="utf-8")
        written["md"] = str(md_path)
        rel_written["md"] = str(md_path.relative_to(eng_path))

    if "html" in normalized_formats:
        html_path = reports_dir / f"{stem}-report.html"
        html_path.write_text(render_html_report(data), encoding="utf-8")
        written["html"] = str(html_path)
        rel_written["html"] = str(html_path.relative_to(eng_path))

    return {
        "version": data["version"],
        "engagement": data["engagement"],
        "mode": data["mode"],
        "operator": data["operator"],
        "generated_at": data["generated_at"],
        "scope_sha256": data["scope_sha256"],
        "audit": {
            "valid": data["audit"]["valid"],
            "entries": data["audit"]["entries"],
            "error": data["audit"]["error"],
            "decisions": data["audit"]["decisions"],
        },
        "summary": data["summary"],
        "scan_errors": data["scan_errors"],
        "reports": written,
        "relative_reports": rel_written,
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--root", type=click.Path(path_type=Path), default=None, help="Override engagements root directory.")
@click.version_option(version=__version__, prog_name="htp-report")
@click.pass_context
def cli(ctx: click.Context, root: Path | None) -> None:
    """Hack the Planet OS automated engagement report generator."""
    ctx.ensure_object(dict)
    ctx.obj["root"] = get_engagements_root(root)


@cli.command("generate")
@click.option("--engagement", default=None, help="Engagement name (defaults to active engagement).")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["all", "md", "html"]),
    default="all",
    show_default=True,
    help="Output report format(s).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_generate(ctx: click.Context, engagement: str | None, fmt: str, as_json: bool) -> None:
    """Generate Markdown and/or dark-mode HTML reports for the engagement."""
    root: Path = ctx.obj["root"]
    eng_dir = resolve_engagement_dir(root, engagement)
    formats: tuple[str, ...] = ("md", "html") if fmt == "all" else (fmt,)
    result = generate_engagement_report(eng_dir, formats=formats)

    if as_json:
        click.echo(json.dumps(result, indent=2))
        return

    table = Table(title=f"Engagement Report Generated: {result['engagement']} (v{__version__})")
    table.add_column("Property", style="cyan")
    table.add_column("Value")
    audit_state = "[green]VALID[/green]" if result["audit"]["valid"] else f"[red]INVALID ({result['audit']['error']})[/red]"
    table.add_row("Mode / Operator", f"{result['mode']} / {result['operator']}")
    table.add_row("Audit Attestation", f"{audit_state} ({result['audit']['entries']} entries)")
    table.add_row(
        "Discovery & Findings",
        f"hosts={result['summary']['hosts_discovered']}, open_ports={result['summary']['open_ports']}, "
        f"nuclei={result['summary']['nuclei_findings']}",
    )
    table.add_row(
        "Artifacts",
        f"loot={result['summary']['loot_count']}, notes={result['summary']['notes_count']}, "
        f"evidence={result['summary']['evidence_count']}",
    )
    for key, path_str in result["reports"].items():
        table.add_row(f"Report ({key.upper()})", path_str)
    console.print(table)


@cli.command("list")
@click.option("--engagement", default=None, help="Engagement name (defaults to active engagement).")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_list(ctx: click.Context, engagement: str | None, as_json: bool) -> None:
    """List existing generated report files in the engagement workspace."""
    root: Path = ctx.obj["root"]
    eng_dir = resolve_engagement_dir(root, engagement)
    reports_dir = eng_dir / "reports"
    files = (
        [
            {"path": str(p.relative_to(eng_dir)), "size_bytes": p.stat().st_size}
            for p in sorted(reports_dir.iterdir())
            if p.is_file()
        ]
        if reports_dir.is_dir()
        else []
    )
    if as_json:
        click.echo(json.dumps({"engagement": eng_dir.name, "reports": files}, indent=2))
        return
    if not files:
        console.print(f"No reports generated yet in {reports_dir}.")
        return
    table = Table(title=f"Generated Reports ({eng_dir.name})")
    table.add_column("Report File", style="cyan")
    table.add_column("Size (bytes)", justify="right")
    for item in files:
        table.add_row(item["path"], str(item["size_bytes"]))
    console.print(table)


def main() -> None:
    """Console script entry point."""
    cli(obj={})


if __name__ == "__main__":
    main()
