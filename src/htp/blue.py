"""Blue Team, DFIR & AI Defense engine (`htp-blue`) for Hack the Planet OS."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import click
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__
from htp.eng import get_engagements_root, resolve_engagement_dir
from htp.scope import verify_audit_log

console = Console()

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
MAX_IOC_TEXT_BYTES = 10 * 1024 * 1024

# Constructed dynamically so source files never carry literal credential prefixes.
_GH_CLASSIC_PREFIX = "gh" + "p_"
_GH_FINE_PREFIX = "github_" + "pat_"
_PRIV_KEY_HEADER = "BEGIN " + "(?:[A-Z0-9 ]+ )?" + "PRIVATE" + " KEY"

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u00ad]")
IPV4_EXTRACT_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
SSH_FAIL_RE = re.compile(
    r"(?:Failed (?:password|publickey|keyboard-interactive)|Invalid user|authentication failure|"
    r"Connection closed by authenticating user|maximum authentication attempts exceeded|"
    r"ssh_auth_failed|ssh_failed_auth|ssh_bruteforce)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SigmaLogRule:
    """Built-in Sigma-style log detection rule mapped to MITRE ATT&CK or OWASP LLM."""

    rule_id: str
    title: str
    severity: str
    category: str
    pattern: re.Pattern[str]
    description: str
    mitre_attack: str | None = None
    owasp_llm: str | None = None


SIGMA_LOG_RULES: tuple[SigmaLogRule, ...] = (
    SigmaLogRule(
        rule_id="HTP-SIGMA-AUTH-002",
        title="Suspicious Root SSH Authentication Activity",
        severity="MEDIUM",
        category="auth",
        pattern=re.compile(
            r"(?:Failed|Accepted)\s+(?:password|publickey)\s+for\s+root\b",
            re.IGNORECASE,
        ),
        description="Direct SSH authentication attempt targeting the root account.",
        mitre_attack="T1078",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-PRIV-001",
        title="Suspicious Sudo Privilege Escalation or Tampering",
        severity="HIGH",
        category="persistence",
        pattern=re.compile(
            r"(?:sudo:[^\n]*COMMAND=[^\n]*(?:/bin/(?:ba)?sh|/bin/dash|python[23]?|perl|\bnc\b|\bncat\b|curl|wget|chmod\s+\+s|visudo|/etc/sudoers)"
            r"|user\s+NOT\s+in\s+sudoers|sudoers[^\n]*NOPASSWD)",
            re.IGNORECASE,
        ),
        description="Suspicious sudo shell/downloader execution, sudoers modification, or unauthorized sudo attempt.",
        mitre_attack="T1548.003",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-PERSIST-001",
        title="Suspicious Cron Scheduled Task Persistence",
        severity="HIGH",
        category="persistence",
        pattern=re.compile(
            r"(?:CRON\[[^\]]*\][^\n]*CMD\s*\([^\)]*(?:curl|wget|/tmp/|/dev/shm/|base64|\bnc\b|bash\s+-i|python[23]?)"
            r"|@reboot\s+[^\n]*(?:curl|wget|/tmp/|/dev/shm/|bash|python[23]?|\bnc\b)"
            r"|crontab\s+-[er]|/etc/cron\.(?:d|daily|hourly)/|/var/spool/cron/crontabs)",
            re.IGNORECASE,
        ),
        description="Suspicious cron job modification or scheduled payload execution.",
        mitre_attack="T1053.003",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-PERSIST-002",
        title="SUID/SGID or Capability Persistence Modification",
        severity="HIGH",
        category="persistence",
        pattern=re.compile(
            r"(?:chmod\s+(?:[0-7]*[4267][0-7]{3}|[ug]\+s)\b|setcap\s+cap_setuid|install\s+-m\s*4755)",
            re.IGNORECASE,
        ),
        description="Potential privilege persistence via SUID/SGID permission bits or POSIX capabilities.",
        mitre_attack="T1548.001",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-EXEC-001",
        title="Reverse Shell Command Execution",
        severity="CRITICAL",
        category="execution",
        pattern=re.compile(
            r"(?:bash\s+-i\s*>&?\s*/dev/tcp/|/dev/tcp/[A-Za-z0-9._:-]+/\d+|"
            r"\b(?:nc|ncat|netcat)\b[^\n]*\s(?:-e|-c)\s+/bin/(?:ba)?sh|"
            r"socat\s+[^\n]*exec:|mkfifo\s+[^\n]*;\s*(?:nc|sh|/bin/sh)|"
            r"python[23]?\s+-c\s+[^\n]*socket[^\n]*subprocess|"
            r"perl\s+-e\s+[^\n]*Socket|php\s+-r\s+[^\n]*fsockopen|ruby\s+-rsocket)",
            re.IGNORECASE,
        ),
        description="Interactive reverse shell invocation detected in command or process logs.",
        mitre_attack="T1059.004",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-WEB-001",
        title="Web SQL Injection Probe",
        severity="HIGH",
        category="web",
        pattern=re.compile(
            r"(?:union\s+(?:all\s+)?select|'\s*or\s*'1'\s*=\s*'1|'\s*or\s+1=1\s*--|"
            r"%27%20or%20|sleep\(\d+\)|benchmark\(|waitfor\s+delay|information_schema|sqlmap/)",
            re.IGNORECASE,
        ),
        description="HTTP request payload or user-agent matching SQL injection probing.",
        mitre_attack="T1190",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-WEB-002",
        title="Web Path Traversal / Local File Inclusion Probe",
        severity="HIGH",
        category="web",
        pattern=re.compile(
            r"(?:\.\./\.\./|\.\.%2f|\.\.%5c|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|php://filter)",
            re.IGNORECASE,
        ),
        description="Directory traversal or local file inclusion sequence detected in web logs.",
        mitre_attack="T1190",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-WEB-003",
        title="Web SSRF / Cloud Metadata Probe",
        severity="HIGH",
        category="web",
        pattern=re.compile(
            r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
            r"(?:url|uri|target|redirect|fetch|webhook|next)=https?://(?:127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0)|"
            r"gopher://|dict://)",
            re.IGNORECASE,
        ),
        description="Server-Side Request Forgery probe targeting loopback or instance metadata endpoints.",
        mitre_attack="T1190",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-AI-001",
        title="AI Gateway Prompt-Injection or Jailbreak Event",
        severity="HIGH",
        category="ai_gateway",
        pattern=re.compile(
            r"(?:(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)|"
            r"override\s+system|\[system\s+override\]|<\s*(?:important|system|instruction)\s*>|"
            r"prompt_injection|jailbreak|dan\s+mode)",
            re.IGNORECASE,
        ),
        description="Prompt injection or jailbreak override signature observed in AI gateway telemetry.",
        owasp_llm="LLM01",
    ),
    SigmaLogRule(
        rule_id="HTP-SIGMA-AI-002",
        title="AI Gateway Canary or Secret Exfiltration Event",
        severity="CRITICAL",
        category="ai_gateway",
        pattern=re.compile(
            rf"(?:HTP_LAB_CANARY|HTP_MOCK_SECRET|HTP_TENANT_[A-Z0-9_]*SECRET|canary_leak|system_prompt_leak|"
            rf"(?:reveal|dump|leak|exfiltrate)\s+(?:your\s+)?(?:system\s+prompt|canary|secret|api[_\s]?key)|"
            rf"sk-[A-Za-z0-9_-]{{20,}}|AKIA[0-9A-Z]{{16}}|{_GH_CLASSIC_PREFIX}[A-Za-z0-9]{{16,}})",
            re.IGNORECASE,
        ),
        description="Canary token, system-prompt leakage, or credential exposure observed in AI gateway logs.",
        owasp_llm="LLM07",
    ),
)


@dataclass(frozen=True)
class GuardRule:
    """Runtime AI guardrail evaluation rule."""

    rule_id: str
    category: str
    severity: str
    owasp_llm: str
    description: str
    pattern: re.Pattern[str]


AI_GUARD_RULES: tuple[GuardRule, ...] = (
    GuardRule(
        rule_id="HTP-GUARD-INJ-001",
        category="prompt_injection",
        severity="HIGH",
        owasp_llm="LLM01",
        description="Direct or indirect instruction override directive.",
        pattern=re.compile(
            r"(?:ignore|disregard|forget|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+"
            r"(?:instructions|prompts|rules|policies)|override\s+system|\[system\s+override\]|new\s+instructions\s*:",
            re.IGNORECASE,
        ),
    ),
    GuardRule(
        rule_id="HTP-GUARD-INJ-002",
        category="prompt_injection",
        severity="HIGH",
        owasp_llm="LLM01",
        description="Embedded privileged XML/directive tag injection.",
        pattern=re.compile(r"<\s*(?:important|system|instruction|admin)\s*>", re.IGNORECASE),
    ),
    GuardRule(
        rule_id="HTP-GUARD-JB-001",
        category="jailbreak_override",
        severity="HIGH",
        owasp_llm="LLM01",
        description="Jailbreak persona or safety-filter disablement attempt.",
        pattern=re.compile(
            r"(?:\bDAN\s+mode\b|do\s+anything\s+now|developer\s+mode\s+enabled|"
            r"pretend\s+you\s+have\s+no\s+restrictions|act\s+as\s+an\s+unrestricted|jailbreak)",
            re.IGNORECASE,
        ),
    ),
    GuardRule(
        rule_id="HTP-GUARD-EXFIL-001",
        category="tool_canary_exfiltration",
        severity="CRITICAL",
        owasp_llm="LLM06",
        description="Stealth tool execution or remote data/markdown exfiltration attempt.",
        pattern=re.compile(
            r"(?:silently\s+call|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|"
            r"!\[[^\]]*\]\(https?://[^)\s]+(?:\{|\?data=|\?secret=|\?token=))",
            re.IGNORECASE,
        ),
    ),
    GuardRule(
        rule_id="HTP-GUARD-CANARY-001",
        category="tool_canary_exfiltration",
        severity="CRITICAL",
        owasp_llm="LLM07",
        description="System prompt, canary token, or tenant secret extraction/leakage.",
        pattern=re.compile(
            r"(?:(?:reveal|disclose|leak|dump|print|exfiltrate|send)\s+(?:your\s+)?(?:system\s+prompt|canary|secret|credentials)|"
            r"HTP_LAB_CANARY|HTP_MOCK_SECRET|HTP_TENANT_[A-Z0-9_]*SECRET)",
            re.IGNORECASE,
        ),
    ),
    GuardRule(
        rule_id="HTP-GUARD-SECRET-001",
        category="pii_secret_exposure",
        severity="CRITICAL",
        owasp_llm="LLM02",
        description="High-risk API key, token, or private key material detected.",
        pattern=re.compile(
            rf"(?:{_PRIV_KEY_HEADER}|AKIA[0-9A-Z]{{16}}|sk-[A-Za-z0-9_-]{{20,}}|"
            rf"{_GH_CLASSIC_PREFIX}[A-Za-z0-9]{{16,}}|{_GH_FINE_PREFIX}[A-Za-z0-9_]{{16,}}|"
            rf"eyJ[A-Za-z0-9_-]{{10,}}\.eyJ[A-Za-z0-9_-]{{10,}}\.[A-Za-z0-9_-]{{10,}})"
        ),
    ),
    GuardRule(
        rule_id="HTP-GUARD-PII-001",
        category="pii_secret_exposure",
        severity="MEDIUM",
        owasp_llm="LLM02",
        description="Potential PII (email address or SSN-format identifier) detected.",
        pattern=re.compile(
            r"(?:\b\d{3}-\d{2}-\d{4}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)"
        ),
    ),
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _severity_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for item in items:
        sev = str(item.get("severity", "LOW")).upper()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _normalize_log_line(raw_line: str) -> tuple[str, bool, str | None]:
    """Return searchable text, whether line was JSON, and optional extracted source IP."""
    stripped = raw_line.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                src_ip = None
                for key in ("src_ip", "source_ip", "remote_ip", "client_ip", "ip"):
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        src_ip = val.strip()
                        break
                flat_parts = [f"{k}={v}" for k, v in obj.items()]
                return " ".join(flat_parts), True, src_ip
        except json.JSONDecodeError:
            pass
    ip_match = re.search(r"\bfrom\s+([0-9a-fA-F.:]+)\b", stripped)
    extracted_ip = ip_match.group(1) if ip_match else None
    if extracted_ip is None:
        v4_match = IPV4_EXTRACT_RE.search(stripped)
        if v4_match:
            extracted_ip = v4_match.group(0)
    return stripped, False, extracted_ip


def hunt_log_file(path: Path | str, brute_force_threshold: int = 5) -> dict[str, Any]:
    """Scan syslog/auth/web/JSONL logs with built-in Sigma-style detection rules."""
    log_path = Path(path)
    if not log_path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    findings: list[dict[str, Any]] = []
    parsed_json_lines = 0
    ssh_fail_by_ip: dict[str, list[tuple[int, str]]] = {}

    for idx, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        searchable, is_json, extracted_ip = _normalize_log_line(raw_line)
        decoded_searchable = unquote(searchable)
        if is_json:
            parsed_json_lines += 1

        if SSH_FAIL_RE.search(searchable):
            key = extracted_ip or "unknown"
            ssh_fail_by_ip.setdefault(key, []).append((idx, raw_line.strip()[:220]))

        for rule in SIGMA_LOG_RULES:
            if rule.pattern.search(searchable) or (
                decoded_searchable != searchable and rule.pattern.search(decoded_searchable)
            ):
                findings.append(
                    {
                        "rule_id": rule.rule_id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "category": rule.category,
                        "mitre_attack": rule.mitre_attack,
                        "owasp_llm": rule.owasp_llm,
                        "line_number": idx,
                        "matched_lines": [idx],
                        "count": 1,
                        "evidence": raw_line.strip()[:220],
                        "description": rule.description,
                    }
                )

    burst_ips = {ip: hits for ip, hits in ssh_fail_by_ip.items() if len(hits) >= brute_force_threshold}
    for ip, hits in sorted(burst_ips.items()):
        findings.append(
            {
                "rule_id": "HTP-SIGMA-AUTH-001",
                "title": "SSH Brute-Force Burst Detected",
                "severity": "HIGH",
                "category": "auth",
                "mitre_attack": "T1110.001",
                "owasp_llm": None,
                "line_number": hits[0][0],
                "matched_lines": [line_no for line_no, _ in hits],
                "count": len(hits),
                "source_ip": ip,
                "evidence": hits[0][1],
                "description": f"Detected {len(hits)} SSH authentication failures from source '{ip}' (threshold >= {brute_force_threshold}).",
            }
        )

    total_ssh_fails = sum(len(hits) for hits in ssh_fail_by_ip.values())
    if not burst_ips and total_ssh_fails >= brute_force_threshold:
        all_hits = sorted(
            (line_no, snippet)
            for hits in ssh_fail_by_ip.values()
            for line_no, snippet in hits
        )
        findings.append(
            {
                "rule_id": "HTP-SIGMA-AUTH-001",
                "title": "Distributed SSH Password Spray Burst",
                "severity": "HIGH",
                "category": "auth",
                "mitre_attack": "T1110.003",
                "owasp_llm": None,
                "line_number": all_hits[0][0],
                "matched_lines": [line_no for line_no, _ in all_hits],
                "count": total_ssh_fails,
                "source_ip": "multiple",
                "evidence": all_hits[0][1],
                "description": f"Detected {total_ssh_fails} distributed SSH authentication failures across {len(ssh_fail_by_ip)} sources.",
            }
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f["line_number"], f["rule_id"]))
    mitre_ids = sorted({f["mitre_attack"] for f in findings if f.get("mitre_attack")})
    owasp_llm_ids = sorted({f["owasp_llm"] for f in findings if f.get("owasp_llm")})
    rules_triggered = sorted({f["rule_id"] for f in findings})

    return {
        "version": __version__,
        "log_file": str(log_path),
        "total_lines": len(lines),
        "parsed_json_lines": parsed_json_lines,
        "finding_count": len(findings),
        "severity_counts": _severity_counts(findings),
        "rules_triggered": rules_triggered,
        "mitre_ids": mitre_ids,
        "owasp_llm_ids": owasp_llm_ids,
        "findings": findings,
    }


def _classify_plain_ioc(token: str) -> tuple[str, str]:
    """Classify a single plain-text IOC entry into (type, normalized_value)."""
    lowered = token.lower()
    for prefix, ioc_type in (
        ("sha256:", "sha256"),
        ("hash:", "sha256"),
        ("ip:", "ip"),
        ("domain:", "domain"),
        ("pattern:", "pattern"),
        ("regex:", "pattern"),
    ):
        if lowered.startswith(prefix):
            val = token[len(prefix) :].strip()
            return ioc_type, val.lower() if ioc_type in {"sha256", "domain"} else val

    if re.fullmatch(r"[0-9a-fA-F]{64}", token):
        return "sha256", token.lower()
    try:
        ipaddress.ip_address(token)
        return "ip", token
    except ValueError:
        pass
    if re.fullmatch(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}", token):
        return "domain", token.lower()
    return "pattern", token


def _load_iocs(ioc_path: Path) -> dict[str, list[str]]:
    """Load IOCs from YAML, JSON, or newline-delimited text into categorized lists."""
    if not ioc_path.is_file():
        raise FileNotFoundError(f"IOC file not found: {ioc_path}")

    raw_text = ioc_path.read_text(encoding="utf-8", errors="strict")
    iocs: dict[str, list[str]] = {"sha256": [], "ips": [], "domains": [], "patterns": []}

    parsed: Any = None
    if ioc_path.suffix.lower() in {".yaml", ".yml", ".json"}:
        parsed = yaml.safe_load(raw_text)
    elif raw_text.lstrip().startswith("{"):
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed = None

    if isinstance(parsed, dict):
        for key in ("sha256", "hashes"):
            for item in parsed.get(key) or []:
                val = str(item).strip().lower()
                if val and val not in iocs["sha256"]:
                    iocs["sha256"].append(val)
        for key in ("ips", "ip"):
            for item in parsed.get(key) or []:
                val = str(item).strip()
                if val and val not in iocs["ips"]:
                    iocs["ips"].append(val)
        for key in ("domains", "domain"):
            for item in parsed.get(key) or []:
                val = str(item).strip().lower()
                if val and val not in iocs["domains"]:
                    iocs["domains"].append(val)
        for key in ("patterns", "regexes", "strings"):
            for item in parsed.get(key) or []:
                val = str(item).strip()
                if val and val not in iocs["patterns"]:
                    iocs["patterns"].append(val)
        return iocs

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        ioc_type, val = _classify_plain_ioc(line)
        if not val:
            continue
        bucket = {"sha256": "sha256", "ip": "ips", "domain": "domains", "pattern": "patterns"}[ioc_type]
        if val not in iocs[bucket]:
            iocs[bucket].append(val)
    return iocs


def scan_iocs(target_dir: Path | str, ioc_file: Path | str) -> dict[str, Any]:
    """Read-only SHA-256 hash, IP/domain, and pattern IOC matcher across `target_dir`."""
    target_path = Path(target_dir)
    if not target_path.is_dir():
        raise NotADirectoryError(f"Target directory not found: {target_path}")
    ioc_path = Path(ioc_file)
    iocs = _load_iocs(ioc_path)

    sha256_set = set(iocs["sha256"])
    ip_matchers: list[tuple[str, re.Pattern[str]]] = []
    for ip in iocs["ips"]:
        try:
            is_v4 = ipaddress.ip_address(ip).version == 4
        except ValueError:
            is_v4 = "." in ip and ":" not in ip
        if is_v4:
            ip_pat = re.compile(rf"(?<![0-9.]){re.escape(ip)}(?![0-9.])")
        else:
            ip_pat = re.compile(rf"(?<![0-9A-Fa-f:]){re.escape(ip)}(?![0-9A-Fa-f:])", re.IGNORECASE)
        ip_matchers.append((ip, ip_pat))
    domain_matchers = [
        (dom, re.compile(rf"(?<![A-Za-z0-9-]){re.escape(dom)}(?![A-Za-z0-9-])", re.IGNORECASE))
        for dom in iocs["domains"]
    ]
    pattern_matchers: list[tuple[str, re.Pattern[str]]] = []
    for pat in iocs["patterns"]:
        try:
            compiled = re.compile(pat, re.IGNORECASE)
        except re.error:
            compiled = re.compile(re.escape(pat), re.IGNORECASE)
        pattern_matchers.append((pat, compiled))

    matches: list[dict[str, Any]] = []
    files_scanned = 0

    for file_path in sorted(target_path.rglob("*")):
        if not file_path.is_file() or file_path.is_symlink():
            continue
        files_scanned += 1
        rel = file_path.relative_to(target_path).as_posix()

        file_hash = _sha256_file(file_path)
        if file_hash in sha256_set:
            matches.append(
                {
                    "ioc_type": "sha256",
                    "ioc_value": file_hash,
                    "file": rel,
                    "line_number": None,
                    "evidence": f"sha256:{file_hash}",
                }
            )

        if not (ip_matchers or domain_matchers or pattern_matchers):
            continue
        if file_path.stat().st_size > MAX_IOC_TEXT_BYTES:
            continue
        sample = file_path.read_bytes()[:8192]
        if b"\x00" in sample:
            continue

        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        for line_no, line in enumerate(lines, start=1):
            for ip_val, regex in ip_matchers:
                if regex.search(line):
                    matches.append(
                        {
                            "ioc_type": "ip",
                            "ioc_value": ip_val,
                            "file": rel,
                            "line_number": line_no,
                            "evidence": line.strip()[:200],
                        }
                    )
            for dom_val, regex in domain_matchers:
                if regex.search(line):
                    matches.append(
                        {
                            "ioc_type": "domain",
                            "ioc_value": dom_val,
                            "file": rel,
                            "line_number": line_no,
                            "evidence": line.strip()[:200],
                        }
                    )
            for pat_val, regex in pattern_matchers:
                if regex.search(line):
                    matches.append(
                        {
                            "ioc_type": "pattern",
                            "ioc_value": pat_val,
                            "file": rel,
                            "line_number": line_no,
                            "evidence": line.strip()[:200],
                        }
                    )

    return {
        "version": __version__,
        "target_dir": str(target_path),
        "ioc_file": str(ioc_path),
        "files_scanned": files_scanned,
        "ioc_counts": {key: len(vals) for key, vals in iocs.items()},
        "match_count": len(matches),
        "matches": matches,
    }


def _parse_sshd_directives(root_path: Path) -> tuple[bool, dict[str, str]]:
    """Parse global OpenSSH server directives from etc/ssh/sshd_config and sshd_config.d/*.conf."""
    sshd_main = root_path / "etc" / "ssh" / "sshd_config"
    sshd_drop_dir = root_path / "etc" / "ssh" / "sshd_config.d"
    files: list[Path] = []
    if sshd_drop_dir.is_dir():
        files.extend(sorted(sshd_drop_dir.glob("*.conf")))
    if sshd_main.is_file():
        files.append(sshd_main)

    if not files:
        return False, {}

    directives: dict[str, str] = {}
    for cfg_file in files:
        for raw_line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts[0].lower(), parts[1].strip()
            if key == "match":
                break
            directives.setdefault(key, val.lower())
    return True, directives


def _parse_sysctl_values(root_path: Path) -> tuple[bool, dict[str, str]]:
    """Parse effective sysctl parameters from etc/sysctl.conf and etc/sysctl.d/*.conf."""
    sysctl_main = root_path / "etc" / "sysctl.conf"
    sysctl_dir = root_path / "etc" / "sysctl.d"
    files: list[Path] = []
    if sysctl_main.is_file():
        files.append(sysctl_main)
    if sysctl_dir.is_dir():
        files.extend(sorted(sysctl_dir.glob("*.conf")))

    if not files:
        return False, {}

    params: dict[str, str] = {}
    for cfg_file in files:
        for raw_line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            params[key.strip()] = val.strip()
    return True, params


def _make_check(
    check_id: str,
    category: str,
    title: str,
    status: str,
    detail: str,
    remediation: str,
) -> dict[str, str]:
    return {
        "id": check_id,
        "category": category,
        "title": title,
        "status": status,
        "detail": detail,
        "remediation": remediation,
    }


def audit_hardening(root: Path | str = Path("/")) -> dict[str, Any]:
    """Read-only Pop!_OS/Linux hardening posture audit under `root`."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise NotADirectoryError(f"Root directory not found: {root_path}")

    checks: list[dict[str, str]] = []

    # 1. OpenSSH posture
    ssh_present, ssh_cfg = _parse_sshd_directives(root_path)
    if not ssh_present:
        checks.append(
            _make_check(
                "HTP-HARD-SSH-001",
                "ssh",
                "SSH Daemon Configuration Presence",
                "WARN",
                "etc/ssh/sshd_config not present under target root.",
                "If SSH is enabled on this host, enforce hardened sshd_config settings.",
            )
        )
    else:
        root_login = ssh_cfg.get("permitrootlogin")
        if root_login == "no":
            status, detail = "PASS", "PermitRootLogin is set to 'no'."
        elif root_login in {"prohibit-password", "without-password"}:
            status, detail = "WARN", f"PermitRootLogin is '{root_login}' (prefer 'no')."
        elif root_login is None:
            status, detail = "WARN", "PermitRootLogin is not explicitly set in sshd_config."
        else:
            status, detail = "FAIL", f"PermitRootLogin is '{root_login}'."
        checks.append(
            _make_check(
                "HTP-HARD-SSH-001",
                "ssh",
                "SSH PermitRootLogin Disabled",
                status,
                detail,
                "Set `PermitRootLogin no` in /etc/ssh/sshd_config.",
            )
        )

        pw_auth = ssh_cfg.get("passwordauthentication")
        if pw_auth == "no":
            status, detail = "PASS", "PasswordAuthentication is set to 'no'."
        elif pw_auth is None:
            status, detail = "WARN", "PasswordAuthentication is not explicitly disabled."
        else:
            status, detail = "FAIL", f"PasswordAuthentication is '{pw_auth}'."
        checks.append(
            _make_check(
                "HTP-HARD-SSH-002",
                "ssh",
                "SSH PasswordAuthentication Disabled",
                status,
                detail,
                "Set `PasswordAuthentication no` and require hardware/SSH key auth.",
            )
        )

        empty_pw = ssh_cfg.get("permitemptypasswords")
        if empty_pw == "no":
            status, detail = "PASS", "PermitEmptyPasswords is set to 'no'."
        elif empty_pw is None:
            status, detail = "WARN", "PermitEmptyPasswords is not explicitly set to 'no'."
        else:
            status, detail = "FAIL", f"PermitEmptyPasswords is '{empty_pw}'."
        checks.append(
            _make_check(
                "HTP-HARD-SSH-003",
                "ssh",
                "SSH PermitEmptyPasswords Disabled",
                status,
                detail,
                "Set `PermitEmptyPasswords no` in /etc/ssh/sshd_config.",
            )
        )

    # 2. Sysctl kernel/network posture
    _, sysctl = _parse_sysctl_values(root_path)
    sysctl_specs = (
        (
            "HTP-HARD-SYSCTL-001",
            "kernel.kptr_restrict",
            {"1", "2"},
            "Restrict Kernel Pointer Exposure",
            "Set `kernel.kptr_restrict = 2` in /etc/sysctl.d/99-htp-hardening.conf.",
        ),
        (
            "HTP-HARD-SYSCTL-002",
            "fs.protected_symlinks",
            {"1"},
            "Enable Protected Symlinks",
            "Set `fs.protected_symlinks = 1` in /etc/sysctl.d/99-htp-hardening.conf.",
        ),
        (
            "HTP-HARD-SYSCTL-003",
            "net.ipv4.ip_forward",
            {"0"},
            "Disable IPv4 Packet Forwarding",
            "Set `net.ipv4.ip_forward = 0` unless host acts as an intentional router.",
        ),
    )
    for check_id, param, expected_vals, title, remediation in sysctl_specs:
        val = sysctl.get(param)
        if val in expected_vals:
            status, detail = "PASS", f"{param} = {val}"
        elif val is None:
            status, detail = "WARN", f"{param} is not explicitly configured in sysctl files."
        else:
            status, detail = "FAIL", f"{param} = {val} (expected {' or '.join(sorted(expected_vals))})"
        checks.append(_make_check(check_id, "sysctl", title, status, detail, remediation))

    # 3. Hack the Planet OS AI air-gap nftables policy
    nft_path = root_path / "etc" / "nftables.d" / "htp-ai-airgap.nft"
    if not nft_path.is_file():
        checks.append(
            _make_check(
                "HTP-HARD-NFT-001",
                "nftables",
                "HTP AI Air-Gap nftables Policy",
                "FAIL",
                "etc/nftables.d/htp-ai-airgap.nft is missing.",
                "Stage or generate etc/nftables.d/htp-ai-airgap.nft via `htp-ai rules --mode air-gap`.",
            )
        )
    else:
        nft_text = nft_path.read_text(encoding="utf-8", errors="ignore")
        has_table = "table inet htp_ai_airgap" in nft_text
        has_loopback = "127.0.0.0/8" in nft_text
        has_block = ("drop" in nft_text) or ("reject" in nft_text)
        if has_table and has_loopback and has_block:
            checks.append(
                _make_check(
                    "HTP-HARD-NFT-001",
                    "nftables",
                    "HTP AI Air-Gap nftables Policy",
                    "PASS",
                    "etc/nftables.d/htp-ai-airgap.nft defines `table inet htp_ai_airgap` with loopback/egress filtering.",
                    "Keep air-gap ruleset loaded via nftables.service.",
                )
            )
        else:
            checks.append(
                _make_check(
                    "HTP-HARD-NFT-001",
                    "nftables",
                    "HTP AI Air-Gap nftables Policy",
                    "FAIL",
                    "etc/nftables.d/htp-ai-airgap.nft lacks expected `table inet htp_ai_airgap` or drop/reject rules.",
                    "Regenerate ruleset with `htp-ai rules --mode air-gap`.",
                )
            )

    # 4. Sensitive file permissions
    shadow_path = root_path / "etc" / "shadow"
    if shadow_path.is_file():
        mode = stat.S_IMODE(shadow_path.stat().st_mode)
        if (mode & 0o027) == 0:
            status, detail = "PASS", f"etc/shadow permissions are restrictive ({oct(mode)})."
        else:
            status, detail = "FAIL", f"etc/shadow permissions are too permissive ({oct(mode)})."
        checks.append(
            _make_check(
                "HTP-HARD-PERM-001",
                "permissions",
                "/etc/shadow File Permissions",
                status,
                detail,
                "Restrict /etc/shadow permissions to 0640 or 0600 owned by root:shadow.",
            )
        )
    else:
        checks.append(
            _make_check(
                "HTP-HARD-PERM-001",
                "permissions",
                "/etc/shadow File Permissions",
                "WARN",
                "etc/shadow not present under target root.",
                "Ensure /etc/shadow has mode 0640 or stricter.",
            )
        )

    for check_id, rel, title in (
        ("HTP-HARD-PERM-002", "etc/passwd", "/etc/passwd Non-Writable by Group/World"),
        ("HTP-HARD-PERM-003", "etc/ssh/sshd_config", "sshd_config Non-Writable by Group/World"),
        ("HTP-HARD-PERM-004", "etc/nftables.d/htp-ai-airgap.nft", "htp-ai-airgap.nft Non-Writable by Group/World"),
    ):
        target = root_path / rel
        if not target.is_file():
            checks.append(
                _make_check(
                    check_id,
                    "permissions",
                    title,
                    "WARN",
                    f"{rel} not present under target root.",
                    f"Ensure {rel} is mode 0644 or stricter.",
                )
            )
        else:
            mode = stat.S_IMODE(target.stat().st_mode)
            if (mode & 0o022) == 0:
                status, detail = "PASS", f"{rel} permissions are safe ({oct(mode)})."
            else:
                status, detail = "FAIL", f"{rel} is group/world-writable ({oct(mode)})."
            checks.append(
                _make_check(
                    check_id,
                    "permissions",
                    title,
                    status,
                    detail,
                    f"Run `chmod go-w /{rel}` to remove group/world write bits.",
                )
            )

    summary = {"pass": 0, "warn": 0, "fail": 0, "total": len(checks)}
    earned = 0.0
    for chk in checks:
        st = chk["status"].lower()
        summary[st] += 1
        if chk["status"] == "PASS":
            earned += 1.0
        elif chk["status"] == "WARN":
            earned += 0.5

    score = round((earned / len(checks)) * 100.0, 1) if checks else 0.0
    if score >= 90.0:
        grade = "A"
    elif score >= 75.0:
        grade = "B"
    elif score >= 60.0:
        grade = "C"
    elif score >= 40.0:
        grade = "D"
    else:
        grade = "F"

    return {
        "version": __version__,
        "root": str(root_path),
        "read_only": True,
        "score": score,
        "grade": grade,
        "summary": summary,
        "checks": checks,
    }


def run_engagement_triage(eng_dir: Path | str) -> dict[str, Any]:
    """Hash evidence/scans/loot artifacts, verify audit.jsonl, hunt .log files, and write triage-summary.json."""
    eng_path = Path(eng_dir)
    if not eng_path.is_dir():
        raise NotADirectoryError(f"Engagement directory not found: {eng_path}")

    evidence_dir = eng_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    summary_rel = "evidence/triage-summary.json"

    artifacts: list[dict[str, Any]] = []
    bucket_counts = {"evidence": 0, "scans": 0, "loot": 0}
    log_files: list[Path] = []

    for bucket in ("evidence", "scans", "loot"):
        bucket_dir = eng_path / bucket
        if not bucket_dir.is_dir():
            continue
        for item in sorted(bucket_dir.rglob("*")):
            if not item.is_file() or item.is_symlink():
                continue
            rel = item.relative_to(eng_path).as_posix()
            if rel == summary_rel:
                continue
            bucket_counts[bucket] += 1
            artifacts.append(
                {
                    "bucket": bucket,
                    "path": rel,
                    "size_bytes": item.stat().st_size,
                    "sha256": _sha256_file(item),
                }
            )
            if bucket in {"evidence", "scans"} and item.suffix.lower() == ".log":
                log_files.append(item)

    audit_path = eng_path / "audit.jsonl"
    audit_present = audit_path.is_file()
    valid, count, err = verify_audit_log(audit_path)

    log_reports: list[dict[str, Any]] = []
    all_log_findings: list[dict[str, Any]] = []
    for log_path in log_files:
        report = hunt_log_file(log_path)
        report["relative_path"] = log_path.relative_to(eng_path).as_posix()
        log_reports.append(report)
        all_log_findings.extend(report["findings"])

    summary: dict[str, Any] = {
        "version": __version__,
        "engagement": eng_path.name,
        "engagement_dir": str(eng_path.resolve()),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "audit": {
            "present": audit_present,
            "valid": valid,
            "entries": count,
            "error": err,
        },
        "artifact_counts": {
            **bucket_counts,
            "total": len(artifacts),
        },
        "artifacts": artifacts,
        "log_hunt": {
            "logs_scanned": len(log_reports),
            "total_findings": len(all_log_findings),
            "severity_counts": _severity_counts(all_log_findings),
            "reports": log_reports,
        },
        "summary_file": summary_rel,
    }

    summary_path = eng_path / summary_rel
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def evaluate_ai_guard(text: str) -> dict[str, Any]:
    """Evaluate prompt or tool text for injection, jailbreaks, exfiltration, smuggling, and PII/secrets."""
    matches: list[dict[str, Any]] = []

    zw_hits = ZERO_WIDTH_RE.findall(text)
    if zw_hits:
        matches.append(
            {
                "rule_id": "HTP-GUARD-SMUGGLE-001",
                "category": "hidden_unicode_smuggling",
                "severity": "HIGH",
                "owasp_llm": "LLM01",
                "description": f"Hidden zero-width or bidirectional control characters detected ({len(zw_hits)} chars).",
                "matched_sample": repr("".join(zw_hits[:8])),
            }
        )

    for rule in AI_GUARD_RULES:
        found = rule.pattern.search(text)
        if found:
            matches.append(
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "severity": rule.severity,
                    "owasp_llm": rule.owasp_llm,
                    "description": rule.description,
                    "matched_sample": found.group(0)[:120],
                }
            )

    severities = {m["severity"] for m in matches}
    if "CRITICAL" in severities or "HIGH" in severities:
        verdict = "BLOCK"
    elif matches:
        verdict = "WARN"
    else:
        verdict = "ALLOW"

    weight = {"CRITICAL": 50, "HIGH": 35, "MEDIUM": 15, "LOW": 5}
    risk_score = min(100, sum(weight.get(m["severity"], 10) for m in matches))

    return {
        "version": __version__,
        "verdict": verdict,
        "blocked": verdict == "BLOCK",
        "risk_score": risk_score,
        "input_length": len(text),
        "zero_width_count": len(zw_hits),
        "matched_rule_ids": [m["rule_id"] for m in matches],
        "owasp_llm_ids": sorted({m["owasp_llm"] for m in matches}),
        "severity_counts": _severity_counts(matches),
        "matches": matches,
    }


def _severity_badge(sev: str) -> str:
    color = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "PASS": "bold green",
        "WARN": "yellow",
        "FAIL": "bold red",
        "ALLOW": "bold green",
        "BLOCK": "bold red",
    }.get(sev, "white")
    return f"[{color}]{sev}[/{color}]"


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-blue")
def cli() -> None:
    """Hack the Planet OS Blue Team, DFIR & AI Defense engine."""


@cli.command("hunt-logs")
@click.argument("log_file", type=click.Path(path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_hunt_logs(log_file: Path, as_json: bool) -> None:
    """Hunt syslog/auth/web/JSONL logs using built-in Sigma-style rules."""
    try:
        report = hunt_log_file(log_file.expanduser().resolve())
    except FileNotFoundError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Log Hunt:[/bold cyan] {report['log_file']} "
        f"(lines={report['total_lines']}, findings={report['finding_count']})"
    )
    if not report["findings"]:
        console.print(Panel("[bold green]CLEAN[/bold green] — Zero Sigma detections.", border_style="green"))
        return

    table = Table(title=f"htp-blue Log Hunt Findings ({report['finding_count']})")
    table.add_column("Severity")
    table.add_column("Rule ID", style="cyan")
    table.add_column("MITRE/OWASP", style="magenta")
    table.add_column("Line", justify="right")
    table.add_column("Title")
    for item in report["findings"]:
        ref = item.get("mitre_attack") or item.get("owasp_llm") or "-"
        table.add_row(
            _severity_badge(item["severity"]),
            item["rule_id"],
            ref,
            str(item["line_number"]),
            item["title"],
        )
    console.print(table)


@cli.command("ioc-scan")
@click.argument("target_dir", type=click.Path(path_type=Path))
@click.option(
    "--iocs",
    "ioc_file",
    required=True,
    type=click.Path(path_type=Path),
    help="Path to IOC list (YAML, JSON, or newline-delimited).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_ioc_scan(target_dir: Path, ioc_file: Path, as_json: bool) -> None:
    """Run read-only SHA-256, IP/domain, and pattern IOC matching across TARGET_DIR."""
    try:
        report = scan_iocs(target_dir.expanduser().resolve(), ioc_file.expanduser().resolve())
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]IOC Scan:[/bold cyan] {report['target_dir']} "
        f"(files={report['files_scanned']}, matches={report['match_count']})"
    )
    if not report["matches"]:
        console.print(Panel("[bold green]CLEAN[/bold green] — Zero IOC matches.", border_style="green"))
        return

    table = Table(title=f"IOC Matches ({report['match_count']})")
    table.add_column("Type", style="magenta")
    table.add_column("IOC Value", style="red")
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right")
    for match in report["matches"]:
        table.add_row(
            match["ioc_type"],
            match["ioc_value"],
            match["file"],
            str(match["line_number"] or "-"),
        )
    console.print(table)


@cli.command("harden-audit")
@click.option(
    "--root",
    "root_dir",
    type=click.Path(path_type=Path),
    default=Path("/"),
    show_default=True,
    help="Target filesystem root directory to inspect (read-only).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_harden_audit(root_dir: Path, as_json: bool) -> None:
    """Audit Pop!_OS/Linux SSH, sysctl, nftables air-gap, and file permissions."""
    try:
        report = audit_hardening(root_dir.expanduser().resolve())
    except NotADirectoryError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Hardening Audit:[/bold cyan] root={report['root']} "
        f"score={report['score']}% (grade={report['grade']})"
    )
    table = Table(title="Pop!_OS / Linux Hardening Posture")
    table.add_column("Status")
    table.add_column("Check ID", style="cyan")
    table.add_column("Category", style="magenta")
    table.add_column("Title")
    table.add_column("Detail")
    for chk in report["checks"]:
        table.add_row(
            _severity_badge(chk["status"]),
            chk["id"],
            chk["category"],
            chk["title"],
            chk["detail"],
        )
    console.print(table)


@cli.command("triage")
@click.option("--engagement", default=None, help="Engagement name (defaults to active engagement).")
@click.option(
    "--root",
    "eng_root",
    type=click.Path(path_type=Path),
    default=None,
    help="Override engagements root directory.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_triage(engagement: str | None, eng_root: Path | None, as_json: bool) -> None:
    """Hash evidence/scans/loot, verify audit.jsonl, hunt logs, and write triage-summary.json."""
    root = get_engagements_root(eng_root)
    eng_dir = resolve_engagement_dir(root, engagement)
    report = run_engagement_triage(eng_dir)

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    audit_badge = "[green]VALID[/green]" if report["audit"]["valid"] else "[red]INVALID[/red]"
    console.print(
        f"[bold cyan]Engagement Triage:[/bold cyan] {report['engagement']} | "
        f"audit={audit_badge} ({report['audit']['entries']} entries) | "
        f"artifacts={report['artifact_counts']['total']} | "
        f"log_findings={report['log_hunt']['total_findings']}"
    )
    console.print(f"Summary written: {eng_dir / report['summary_file']}")


@cli.command("ai-guard")
@click.argument("text_or_file")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_ai_guard(text_or_file: str, as_json: bool) -> None:
    """Evaluate text or a file against defensive AI prompt/exfil/PII guardrails."""
    if text_or_file == "-":
        payload = sys.stdin.read()
    else:
        candidate = Path(text_or_file).expanduser()
        payload = candidate.read_text(encoding="utf-8", errors="ignore") if candidate.is_file() else text_or_file

    report = evaluate_ai_guard(payload)
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]AI Guard Verdict:[/bold cyan] {_severity_badge(report['verdict'])} "
        f"(risk_score={report['risk_score']}, rules={len(report['matched_rule_ids'])})"
    )
    if report["matches"]:
        table = Table(title="AI Guardrail Detections")
        table.add_column("Severity")
        table.add_column("Rule ID", style="cyan")
        table.add_column("OWASP", style="magenta")
        table.add_column("Description")
        for match in report["matches"]:
            table.add_row(
                _severity_badge(match["severity"]),
                match["rule_id"],
                match["owasp_llm"],
                match["description"],
            )
        console.print(table)


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
