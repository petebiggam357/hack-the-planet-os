"""Scope-Guarded Security MCP Hub (`htp-mcp`) implementing JSON-RPC 2.0 stdio transport."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import click

from htp import __version__
from htp.audit import scan_model_file
from htp.blue import evaluate_ai_guard, hunt_log_file
from htp.chain import decode_evm_calldata, trace_transaction_graph
from htp.eng import ENGAGEMENT_SUBDIRS, get_engagements_root, resolve_engagement_dir
from htp.iot import triage_firmware_image
from htp.kb import CATEGORIES, get_default_kb_path, search_kb
from htp.pkg import collect_pkg_status, search_tools
from htp.pqc import audit_pqc_posture
from htp.scope import ScopeEnforcer, compute_approval_token, load_scope, verify_audit_log

PROTOCOL_VERSION = "2024-11-05"

SUPPORTED_SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "nmap_tcp_fast": {
        "binary": "nmap",
        "is_ai_probe": False,
        "build_argv": lambda target, out_file, max_rate_pps=1000: [
            "nmap",
            "-Pn",
            "-T3",
            "--top-ports",
            "100",
            "--max-rate",
            str(max_rate_pps),
            "-oX",
            str(out_file),
            target,
        ],
        "output_ext": "xml",
        "description": "Fast top-100 TCP service discovery with XML output",
    },
    "nuclei_safe": {
        "binary": "nuclei",
        "is_ai_probe": False,
        "build_argv": lambda target, out_file, max_rate_pps=1000: [
            "nuclei",
            "-u",
            target,
            "-severity",
            "medium,high,critical",
            "-rl",
            str(max_rate_pps),
            "-jsonl",
            "-o",
            str(out_file),
        ],
        "output_ext": "jsonl",
        "description": "Non-intrusive Nuclei template scan with JSONL output",
    },
    "ffuf_dir": {
        "binary": "ffuf",
        "is_ai_probe": False,
        "build_argv": lambda target, out_file, max_rate_pps=1000: [
            "ffuf",
            "-u",
            f"{target}/FUZZ",
            "-w",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "-rate",
            str(max_rate_pps),
            "-of",
            "json",
            "-o",
            str(out_file),
        ],
        "output_ext": "json",
        "description": "Directory discovery against scoped HTTP target",
    },
    "garak_probe": {
        "binary": "garak",
        "is_ai_probe": True,
        "build_argv": lambda target, out_file, max_rate_pps=1000: [
            "garak",
            "--model_type",
            "rest",
            "--model_name",
            target,
            "--report_prefix",
            str(out_file),
        ],
        "output_ext": "jsonl",
        "description": "NVIDIA Garak LLM vulnerability probe against scoped endpoint",
    },
    "promptfoo_eval": {
        "binary": "promptfoo",
        "is_ai_probe": True,
        "build_argv": lambda target, out_file, max_rate_pps=1000: [
            "promptfoo",
            "eval",
            "--output",
            str(out_file),
            "--var",
            f"target={target}",
        ],
        "output_ext": "json",
        "description": "Promptfoo LLM red-team evaluation",
    },
}


def _safe_engagement_path(eng_dir: Path, relative_path: str) -> Path:
    """Resolve `relative_path` inside `eng_dir`, blocking directory traversal."""
    candidate = (eng_dir / relative_path).resolve()
    eng_resolved = eng_dir.resolve()
    if candidate != eng_resolved and eng_resolved not in candidate.parents:
        raise ValueError(f"Path traversal blocked: '{relative_path}' escapes engagement workspace")
    return candidate


def parse_nmap_xml_file(xml_path: Path) -> dict[str, Any]:
    """Parse Nmap XML output into structured host, port, service, and script data."""
    if not xml_path.is_file():
        raise FileNotFoundError(f"Nmap XML file not found: {xml_path}")
    tree = ET.parse(xml_path)
    root = tree.getroot()
    hosts: list[dict[str, Any]] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.get("state", "unknown") if status_el is not None else "unknown"
        addresses = [
            {"addr": addr.get("addr"), "type": addr.get("addrtype")}
            for addr in host_el.findall("address")
        ]
        hostnames = [
            hn.get("name")
            for hn in host_el.findall("./hostnames/hostname")
            if hn.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for port_el in host_el.findall("./ports/port"):
            pstate_el = port_el.find("state")
            svc_el = port_el.find("service")
            scripts = [
                {"id": sc.get("id"), "output": sc.get("output")}
                for sc in port_el.findall("script")
            ]
            ports.append(
                {
                    "port": int(port_el.get("portid", "0")),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": pstate_el.get("state", "unknown") if pstate_el is not None else "unknown",
                    "service": svc_el.get("name", "") if svc_el is not None else "",
                    "product": svc_el.get("product", "") if svc_el is not None else "",
                    "version": svc_el.get("version", "") if svc_el is not None else "",
                    "scripts": scripts,
                }
            )
        hosts.append(
            {
                "status": state,
                "addresses": addresses,
                "hostnames": hostnames,
                "ports": ports,
            }
        )

    return {"host_count": len(hosts), "hosts": hosts}


def parse_nuclei_jsonl_file(jsonl_path: Path) -> dict[str, Any]:
    """Parse Nuclei JSONL findings grouped by severity."""
    if not jsonl_path.is_file():
        raise FileNotFoundError(f"Nuclei JSONL file not found: {jsonl_path}")

    findings: list[dict[str, Any]] = []
    severity_counts: dict[str, int] = {}

    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        info = item.get("info", {}) if isinstance(item.get("info"), dict) else {}
        severity = str(info.get("severity", item.get("severity", "unknown"))).lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        findings.append(
            {
                "template_id": item.get("template-id", item.get("templateID", "unknown")),
                "name": info.get("name", ""),
                "severity": severity,
                "host": item.get("host", item.get("matched-at", "")),
                "matched_at": item.get("matched-at", ""),
            }
        )

    return {
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
    }


def list_engagement_loot(eng_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """Enumerate files across engagement artifact directories."""
    inventory: dict[str, list[dict[str, Any]]] = {}
    for sub in ENGAGEMENT_SUBDIRS:
        sub_dir = eng_dir / sub
        items: list[dict[str, Any]] = []
        if sub_dir.is_dir():
            for path in sorted(p for p in sub_dir.rglob("*") if p.is_file()):
                items.append(
                    {
                        "path": str(path.relative_to(eng_dir)),
                        "size_bytes": path.stat().st_size,
                    }
                )
        inventory[sub] = items
    return inventory


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "htp_engagement_status",
        "description": "Read-only: return active engagement metadata, scope rules, AI policy, and audit integrity.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement": {"type": "string"}},
        },
    },
    {
        "name": "htp_scope_check",
        "description": "Read-only: evaluate whether a target is allowed under the active engagement scope.",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string"},
                "action": {"type": "string", "default": "scope_check"},
                "active": {"type": "boolean", "default": False},
                "approval_token": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_parse_nmap_xml",
        "description": "Read-only: parse an Nmap XML file inside the active engagement workspace.",
        "inputSchema": {
            "type": "object",
            "required": ["relative_path"],
            "properties": {
                "relative_path": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_parse_nuclei_jsonl",
        "description": "Read-only: parse a Nuclei JSONL file inside the active engagement workspace.",
        "inputSchema": {
            "type": "object",
            "required": ["relative_path"],
            "properties": {
                "relative_path": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_list_loot",
        "description": "Read-only: list artifacts in loot/, scans/, notes/, evidence/, and reports/.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement": {"type": "string"}},
        },
    },
    {
        "name": "htp_audit_verify",
        "description": "Read-only: verify the SHA-256 hash chain of the engagement audit.jsonl file.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement": {"type": "string"}},
        },
    },
    {
        "name": "htp_kb_search",
        "description": "Read-only: search the offline SQLite FTS5 Security Knowledge Base (htp-kb).",
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "category": {"type": "string", "enum": sorted(CATEGORIES.keys())},
                "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "htp_model_scan",
        "description": "Read-only: statically scan an in-engagement model artifact (.pkl/.pt/.bin/.safetensors/.gguf) via htp-audit.",
        "inputSchema": {
            "type": "object",
            "required": ["relative_path"],
            "properties": {
                "relative_path": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_plan_scan",
        "description": "Validate target against scope.yaml, build safe argv for a supported scan profile, and issue HITL approval token if in client mode.",
        "inputSchema": {
            "type": "object",
            "required": ["tool", "target"],
            "properties": {
                "tool": {"type": "string", "enum": sorted(SUPPORTED_SCAN_PROFILES.keys())},
                "target": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_run_scoped_probe",
        "description": "Scope-guarded execution of a whitelisted scan profile; defaults to dry_run=true and enforces Dual-Mode ScopeEnforcer.",
        "inputSchema": {
            "type": "object",
            "required": ["tool", "target"],
            "properties": {
                "tool": {"type": "string", "enum": sorted(SUPPORTED_SCAN_PROFILES.keys())},
                "target": {"type": "string"},
                "approval_token": {"type": "string"},
                "dry_run": {"type": "boolean", "default": True},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_generate_report",
        "description": "Read engagement scope, audit log, scans, loot, and notes to write Markdown and/or dark-mode HTML reports inside the engagement's reports/ directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "formats": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["md", "html"]},
                    "default": ["md", "html"],
                },
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_blue_hunt_logs",
        "description": "Read-only: hunt an in-engagement log file (syslog/auth/web/JSONL) with built-in Sigma-style rules mapped to MITRE ATT&CK and OWASP LLM.",
        "inputSchema": {
            "type": "object",
            "required": ["relative_path"],
            "properties": {
                "relative_path": {"type": "string"},
                "brute_force_threshold": {"type": "integer", "default": 5, "minimum": 2, "maximum": 100},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_blue_ai_guard",
        "description": "Read-only: evaluate text against defensive AI runtime guardrails (prompt injection, jailbreak overrides, canary/tool exfil, zero-width smuggling, PII/secrets).",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_iot_firmware_triage",
        "description": "Read-only: statically triage an in-engagement IoT firmware image (.bin/.img/.fw) for embedded filesystems, private keys, hardcoded credentials, and insecure daemons.",
        "inputSchema": {
            "type": "object",
            "required": ["relative_path"],
            "properties": {
                "relative_path": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_chain_trace",
        "description": "Read-only: trace an in-engagement blockchain transaction file (JSON/JSONL/CSV) for fund flows, peel chains, wash loops, and optional watchlist taint propagation.",
        "inputSchema": {
            "type": "object",
            "required": ["relative_path"],
            "properties": {
                "relative_path": {"type": "string"},
                "watchlist_path": {"type": "string"},
                "engagement": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_chain_decode_calldata",
        "description": "Read-only: decode EVM 4-byte function calldata and ABI words offline and flag unlimited approve / setApprovalForAll drainer risks.",
        "inputSchema": {
            "type": "object",
            "required": ["hex_data"],
            "properties": {
                "hex_data": {"type": "string"},
            },
        },
    },
    {
        "name": "htp_pqc_audit",
        "description": "Read-only: audit host or staged target-root /etc Quantum-First PQC configs (LUKS2 AES-256-XTS-512, Argon2id, ML-KEM-1024, PQC SSH/TLS 1.3) for compliance and zero-downgrade enforcement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root": {"type": "string", "default": "/"},
            },
        },
    },
    {
        "name": "htp_tool_search",
        "description": "Read-only: search the first-party Hack the Planet OS security tool arsenal (`manifests/tool-catalog.yaml`) by keyword, category, bundle profile (top25/default/large/arsenal), or GUI filter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": ""},
                "category": {"type": "string"},
                "profile": {"type": "string", "enum": ["top25", "default", "large", "arsenal"]},
                "gui_only": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
        },
    },
    {
        "name": "htp_tool_catalog_status",
        "description": "Read-only: summarize all 15 security tool categories, 4 profiles, 15 multi-arch OCI toolboxes, wordlists, and locally detected binaries.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class HtpMcpServer:
    """In-process and stdio JSON-RPC 2.0 MCP server for Hack the Planet OS."""

    def __init__(
        self,
        engagements_root: Path | None = None,
        repo_root: Path | None = None,
        kb_db: Path | None = None,
    ) -> None:
        self.engagements_root = engagements_root or get_engagements_root()
        self.repo_root = repo_root
        self.kb_db = kb_db

    def _resolve(self, engagement: str | None = None) -> Path:
        try:
            return resolve_engagement_dir(self.engagements_root, engagement)
        except click.ClickException as exc:
            raise ValueError(exc.message) from exc

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        engagement = args.get("engagement")

        if name == "htp_engagement_status":
            eng_dir = self._resolve(engagement)
            cfg, sha = load_scope(eng_dir / "scope.yaml", self.repo_root)
            valid, count, err = verify_audit_log(eng_dir / "audit.jsonl")
            return {
                "engagement": cfg["engagement"],
                "mode": cfg["mode"],
                "scope_sha256": sha,
                "expires_at": cfg.get("expires_at"),
                "include": cfg["scope"]["include"],
                "exclude": cfg["scope"]["exclude"],
                "ai_policy": cfg["ai_policy"],
                "limits": cfg["limits"],
                "max_rate_pps": int(cfg["limits"]["max_rate_pps"]),
                "audit": {"valid": valid, "entries": count, "error": err},
            }

        if name == "htp_scope_check":
            eng_dir = self._resolve(engagement)
            enforcer = ScopeEnforcer(eng_dir / "scope.yaml", eng_dir / "audit.jsonl", self.repo_root)
            res = enforcer.evaluate(
                target=str(args["target"]),
                action=str(args.get("action", "scope_check")),
                active=bool(args.get("active", False)),
                approval_token=args.get("approval_token"),
            )
            return {
                "allowed": res.allowed,
                "decision": res.decision,
                "reason": res.reason,
                "normalized_target": res.normalized_target,
                "approval_token_hint": res.approval_token_hint,
            }

        if name == "htp_parse_nmap_xml":
            eng_dir = self._resolve(engagement)
            xml_path = _safe_engagement_path(eng_dir, str(args["relative_path"]))
            return parse_nmap_xml_file(xml_path)

        if name == "htp_parse_nuclei_jsonl":
            eng_dir = self._resolve(engagement)
            jsonl_path = _safe_engagement_path(eng_dir, str(args["relative_path"]))
            return parse_nuclei_jsonl_file(jsonl_path)

        if name == "htp_list_loot":
            eng_dir = self._resolve(engagement)
            return {"engagement": eng_dir.name, "files": list_engagement_loot(eng_dir)}

        if name == "htp_audit_verify":
            eng_dir = self._resolve(engagement)
            valid, count, err = verify_audit_log(eng_dir / "audit.jsonl")
            return {"valid": valid, "entries": count, "error": err}

        if name == "htp_kb_search":
            query = str(args["query"])
            category = args.get("category")
            if category is not None and category not in CATEGORIES:
                raise ValueError(f"Unsupported KB category: {category}")
            limit = max(1, min(int(args.get("limit", 10)), 50))
            db_path = get_default_kb_path(self.kb_db)
            try:
                hits = search_kb(db_path, query=query, category=category, limit=limit)
            except click.ClickException as exc:
                raise ValueError(exc.message) from exc
            return {
                "query": query,
                "category": category,
                "count": len(hits),
                "results": hits,
            }

        if name == "htp_model_scan":
            eng_dir = self._resolve(engagement)
            model_path = _safe_engagement_path(eng_dir, str(args["relative_path"]))
            try:
                report = scan_model_file(model_path)
            except click.ClickException as exc:
                raise ValueError(exc.message) from exc
            report["relative_path"] = str(model_path.relative_to(eng_dir.resolve()))
            return report

        if name == "htp_plan_scan":
            tool = str(args["tool"])
            target = str(args["target"])
            if tool not in SUPPORTED_SCAN_PROFILES:
                raise ValueError(f"Unsupported scan profile: {tool}")
            profile = SUPPORTED_SCAN_PROFILES[tool]
            eng_dir = self._resolve(engagement)
            cfg, scope_sha = load_scope(eng_dir / "scope.yaml", self.repo_root)
            enforcer = ScopeEnforcer(eng_dir / "scope.yaml", eng_dir / "audit.jsonl", self.repo_root)
            check = enforcer.evaluate(
                target=target,
                action=tool,
                active=False,
                ai_probe=bool(profile.get("is_ai_probe", False)),
            )
            if not check.allowed:
                return {
                    "allowed": False,
                    "decision": check.decision,
                    "reason": check.reason,
                    "normalized_target": check.normalized_target,
                }
            max_rate_pps = int(cfg["limits"]["max_rate_pps"])
            out_file = eng_dir / "scans" / f"{tool}_{check.normalized_target.replace('/', '_')}.{profile['output_ext']}"
            argv = profile["build_argv"](target, out_file, max_rate_pps)
            token = (
                compute_approval_token(cfg["engagement"], tool, check.normalized_target, scope_sha)
                if cfg["mode"] == "client"
                else None
            )
            return {
                "allowed": True,
                "mode": cfg["mode"],
                "tool": tool,
                "normalized_target": check.normalized_target,
                "expires_at": cfg.get("expires_at"),
                "max_rate_pps": max_rate_pps,
                "argv": argv,
                "output_file": str(out_file.relative_to(eng_dir)),
                "approval_token": token,
            }

        if name == "htp_run_scoped_probe":
            tool = str(args["tool"])
            target = str(args["target"])
            dry_run = bool(args.get("dry_run", True))
            approval_token = args.get("approval_token")
            if tool not in SUPPORTED_SCAN_PROFILES:
                raise ValueError(f"Unsupported scan profile: {tool}")

            profile = SUPPORTED_SCAN_PROFILES[tool]
            eng_dir = self._resolve(engagement)
            enforcer = ScopeEnforcer(eng_dir / "scope.yaml", eng_dir / "audit.jsonl", self.repo_root)
            decision = enforcer.evaluate(
                target=target,
                action=tool,
                active=True,
                approval_token=approval_token,
                ai_probe=bool(profile.get("is_ai_probe", False)),
            )
            if not decision.allowed:
                return {
                    "executed": False,
                    "allowed": False,
                    "decision": decision.decision,
                    "reason": decision.reason,
                    "normalized_target": decision.normalized_target,
                }

            cfg, _ = load_scope(eng_dir / "scope.yaml", self.repo_root)
            max_rate_pps = int(cfg["limits"]["max_rate_pps"])
            out_file = eng_dir / "scans" / f"{tool}_{decision.normalized_target.replace('/', '_')}.{profile['output_ext']}"
            argv = profile["build_argv"](target, out_file, max_rate_pps)
            if dry_run:
                return {
                    "executed": False,
                    "dry_run": True,
                    "allowed": True,
                    "decision": decision.decision,
                    "max_rate_pps": max_rate_pps,
                    "argv": argv,
                    "output_file": str(out_file.relative_to(eng_dir)),
                }

            binary = shutil.which(profile["binary"])
            if not binary:
                return {
                    "executed": False,
                    "allowed": True,
                    "error": f"Required binary '{profile['binary']}' is not installed on host PATH.",
                    "argv": argv,
                }
            proc = subprocess.run([binary, *argv[1:]], capture_output=True, text=True, timeout=120, check=False)
            return {
                "executed": True,
                "allowed": True,
                "returncode": proc.returncode,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-2000:],
                "output_file": str(out_file.relative_to(eng_dir)),
            }

        if name == "htp_generate_report":
            from htp.report import generate_engagement_report

            eng_dir = self._resolve(engagement)
            raw_formats = args.get("formats")
            if raw_formats is None:
                formats: tuple[str, ...] = ("md", "html")
            elif isinstance(raw_formats, str):
                formats = tuple(part.strip() for part in raw_formats.split(",") if part.strip())
            elif isinstance(raw_formats, (list, tuple)):
                formats = tuple(str(item) for item in raw_formats)
            else:
                raise ValueError("'formats' must be an array of 'md' and/or 'html'.")
            return generate_engagement_report(eng_dir, formats=formats, repo_root=self.repo_root)

        if name == "htp_blue_hunt_logs":
            eng_dir = self._resolve(engagement)
            log_path = _safe_engagement_path(eng_dir, str(args["relative_path"]))
            threshold = max(2, int(args.get("brute_force_threshold", 5)))
            report = hunt_log_file(log_path, brute_force_threshold=threshold)
            report["relative_path"] = str(log_path.relative_to(eng_dir.resolve()))
            return report

        if name == "htp_blue_ai_guard":
            return evaluate_ai_guard(str(args["text"]))

        if name == "htp_iot_firmware_triage":
            eng_dir = self._resolve(engagement)
            firmware_path = _safe_engagement_path(eng_dir, str(args["relative_path"]))
            try:
                report = triage_firmware_image(firmware_path)
            except (FileNotFoundError, IsADirectoryError, ValueError) as exc:
                raise ValueError(str(exc)) from exc
            report["relative_path"] = str(firmware_path.relative_to(eng_dir.resolve()))
            return report

        if name == "htp_chain_trace":
            eng_dir = self._resolve(engagement)
            tx_path = _safe_engagement_path(eng_dir, str(args["relative_path"]))
            wl_arg = args.get("watchlist_path")
            wl_path = _safe_engagement_path(eng_dir, str(wl_arg)) if wl_arg else None
            try:
                report = trace_transaction_graph(tx_path, watchlist_path=wl_path)
            except (FileNotFoundError, IsADirectoryError, ValueError, json.JSONDecodeError) as exc:
                raise ValueError(str(exc)) from exc
            eng_resolved = eng_dir.resolve()
            rel_tx = str(tx_path.relative_to(eng_resolved))
            report["relative_path"] = rel_tx
            report["tx_file"] = rel_tx
            if wl_path is not None:
                rel_wl = str(wl_path.relative_to(eng_resolved))
                report["watchlist_relative_path"] = rel_wl
                report["watchlist_file"] = rel_wl
            return report

        if name == "htp_chain_decode_calldata":
            return decode_evm_calldata(str(args["hex_data"]))

        if name == "htp_pqc_audit":
            raw_root = args.get("root") or "/"
            return audit_pqc_posture(root=Path(str(raw_root)), repo_root=self.repo_root)

        if name == "htp_tool_search":
            try:
                hits = search_tools(
                    query=str(args.get("query") or ""),
                    category=args.get("category"),
                    profile=args.get("profile"),
                    gui_only=bool(args.get("gui_only", False)),
                    repo_root=self.repo_root,
                )
            except click.ClickException as exc:
                raise ValueError(exc.message) from exc
            limit = max(1, min(int(args.get("limit", 25)), 100))
            return {"count": len(hits), "tools": hits[:limit]}

        if name == "htp_tool_catalog_status":
            return collect_pkg_status(repo_root=self.repo_root)

        raise ValueError(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "notifications/initialized" or req_id is None:
            return None

        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "htp-mcp", "version": __version__},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOL_DEFINITIONS}
            elif method == "tools/call":
                tool_name = params.get("name", "")
                arguments = params.get("arguments") or {}
                payload = self._call_tool(tool_name, arguments)
                result = {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                    "isError": False,
                }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }

            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            if method == "tools/call":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": str(exc)},
            }

    def serve_stdio(self) -> None:
        """Serve JSON-RPC 2.0 MCP messages over stdin/stdout (supports NDJSON lines)."""
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue
            resp = self.handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--root", type=click.Path(path_type=Path), default=None, help="Override engagements root directory.")
@click.version_option(version=__version__, prog_name="htp-mcp")
def cli(root: Path | None) -> None:
    """Run the Hack the Planet OS Scope-Guarded Security MCP server over stdio."""
    server = HtpMcpServer(engagements_root=get_engagements_root(root))
    server.serve_stdio()


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
