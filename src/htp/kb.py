"""Offline SQLite FTS5 Security Knowledge Base (`htp-kb`) for Hack the Planet OS."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__

console = Console()

CATEGORIES: dict[str, str] = {
    "linux-privesc": "Linux Privilege Escalation & Host Hardening",
    "web-api": "Web & API Security Assessment",
    "mitre-attack": "MITRE ATT&CK Techniques & Detections",
    "owasp-top10": "OWASP Top 10 Application Security",
    "owasp-llm-agentic": "OWASP LLM & Agentic AI Security",
    "blue-dfir": "Blue Team Digital Forensics & Incident Response",
    "blue-detection": "Threat Hunting, Sigma & Detection Engineering",
    "blue-hardening": "Host, Kernel, Container & Supply-Chain Hardening",
    "ai-defense": "AI Guardrails, RAG Defense & MCP Egress Security",
    "iot-hardware": "IoT Firmware Triage, Hardware Buses & Edge Sensor Hardening",
    "blockchain-forensics": "Blockchain Forensics, Smart-Contract Auditing & Wallet DFIR",
    "pqc-crypto": "Mandatory Quantum-First Post-Quantum Cryptography (PQC)",
}


@dataclass(frozen=True)
class KBEntry:
    """Structured security knowledge-base playbook entry."""

    slug: str
    title: str
    category: str
    tags: str
    reference: str
    summary: str
    content: str
    mitigations: str


SEED_PLAYBOOKS: tuple[KBEntry, ...] = (
    # --- Linux PrivEsc ---
    KBEntry(
        slug="linux-suid-capabilities",
        title="SUID/SGID Binaries & Linux Capabilities Audit",
        category="linux-privesc",
        tags="linux privesc suid sgid capabilities getcap audit",
        reference="HTP-KB-LIN-001",
        summary="Enumerate elevated SUID/SGID binaries and POSIX file capabilities during authorized host assessments.",
        content=(
            "1. Locate SUID and SGID binaries:\n"
            "   find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f 2>/dev/null\n"
            "2. Inspect POSIX file capabilities:\n"
            "   getcap -r / 2>/dev/null\n"
            "3. Review high-risk capabilities such as cap_setuid, cap_setgid, cap_dac_read_search, "
            "and cap_sys_admin on interpreters (python3, perl, node) or archiving tools.\n"
            "4. Cross-check unexpected SUID binaries against packaged checksums with `dpkg -V`."
        ),
        mitigations=(
            "Strip unnecessary SUID/SGID bits (`chmod u-s,g-s`), replace broad capabilities with "
            "least-privilege systemd DynamicUser/AmbientCapabilities units, and mount non-root "
            "filesystems with `nosuid`."
        ),
    ),
    KBEntry(
        slug="linux-sudo-ldpreload",
        title="Sudoers Policy & Dynamic Linker Environment Audit",
        category="linux-privesc",
        tags="linux privesc sudo sudoers ld_preload env_keep nopasswd",
        reference="HTP-KB-LIN-002",
        summary="Validate sudoers entries for unsafe wildcard arguments, NOPASSWD rules, and linker environment preservation.",
        content=(
            "1. Inspect effective sudo privileges in authorized scope:\n"
            "   sudo -l\n"
            "2. Check `/etc/sudoers` and `/etc/sudoers.d/*` for `env_keep+=LD_PRELOAD`, "
            "`env_keep+=LD_LIBRARY_PATH`, `SETENV`, or unquoted wildcard globs.\n"
            "3. Verify that permitted scripts use full canonical paths and are owned by root without "
            "group or world write permissions."
        ),
        mitigations=(
            "Enforce `Defaults env_reset` and `Defaults secure_path`, prohibit `LD_*` in `env_keep`, "
            "pin explicit command arguments (or `NOEXEC`), and avoid granting sudo to interactive editors or shells."
        ),
    ),
    KBEntry(
        slug="linux-systemd-writable-paths",
        title="Systemd Service Units & Writable Path Checks",
        category="linux-privesc",
        tags="linux privesc systemd service unit path writable",
        reference="HTP-KB-LIN-003",
        summary="Audit systemd unit files, drop-ins, and ExecStart targets for unintended write permissions.",
        content=(
            "1. List loaded and enabled service units:\n"
            "   systemctl list-unit-files --state=enabled\n"
            "2. Inspect unit paths and ExecStart binaries for writable permissions:\n"
            "   find /etc/systemd/system /lib/systemd/system -writable 2>/dev/null\n"
            "3. Check systemd user services and environment generators under `~/.config/systemd/user/`."
        ),
        mitigations=(
            "Ensure all system unit files and referenced binaries are `0644`/`0755` owned by `root:root`, "
            "enable `ProtectSystem=strict`, `NoNewPrivileges=yes`, and `PrivateTmp=yes`."
        ),
    ),
    KBEntry(
        slug="linux-cron-wildcard-audit",
        title="Scheduled Cron Jobs & Wildcard Argument Safety",
        category="linux-privesc",
        tags="linux privesc cron systemd-timer wildcard tar",
        reference="HTP-KB-LIN-004",
        summary="Review cron schedules, timers, and shell scripts for relative PATHs and unsafe wildcard expansion.",
        content=(
            "1. Enumerate system crontabs and systemd timers:\n"
            "   ls -la /etc/cron* /var/spool/cron/crontabs && systemctl list-timers --all\n"
            "2. Check for scripts invoked without absolute paths or running `tar`/`rsync`/`chown` "
            "with unguarded `*` globs in user-writable directories.\n"
            "3. Confirm `/etc/crontab` sets an explicit hardened `PATH`."
        ),
        mitigations=(
            "Use `--` end-of-options markers before globs, avoid running root cron jobs in world-writable "
            "directories, and migrate legacy cron scripts to sandboxed systemd timers."
        ),
    ),
    # --- Web / API Security ---
    KBEntry(
        slug="web-bola-idor-testing",
        title="Broken Object Level Authorization (BOLA / IDOR) Assessment",
        category="web-api",
        tags="web api bola idor authorization access-control rest",
        reference="HTP-KB-WEB-001",
        summary="Verify per-object ownership enforcement across REST, GraphQL, and multi-tenant API endpoints.",
        content=(
            "1. Capture baseline authenticated requests for user A and user B in authorized lab/client scope.\n"
            "2. Substitute object identifiers (integer IDs, UUIDs, slugs) in path, query, and JSON body fields.\n"
            "3. Test HTTP method variance (GET, PUT, PATCH, DELETE) and bulk export endpoints.\n"
            "4. Verify nested resource routes such as `/orgs/{org}/projects/{id}` validate both parent and child ownership."
        ),
        mitigations=(
            "Enforce server-side object ownership checks bound to the authenticated session principal on every "
            "endpoint, use non-sequential opaque IDs where appropriate, and write automated cross-tenant authorization tests."
        ),
    ),
    KBEntry(
        slug="web-jwt-validation-audit",
        title="JWT Signature, Algorithm & Claim Validation",
        category="web-api",
        tags="web api jwt auth token signature alg-none jwks",
        reference="HTP-KB-WEB-002",
        summary="Audit JSON Web Token verification for algorithm confusion, missing signature checks, and key-header abuse.",
        content=(
            "1. Decode JWT header and payload claims (`alg`, `kid`, `jku`, `exp`, `aud`, `iss`).\n"
            "2. Verify the server rejects `alg: none`, unexpected symmetric/asymmetric algorithm switches "
            "(RS256 vs HS256), and untrusted `jku`/`x5u` remote key URLs.\n"
            "3. Confirm `kid` parameters are strictly allowlisted and never concatenated into filesystem paths or SQL."
        ),
        mitigations=(
            "Pin an explicit allowed signing algorithm server-side independent of the token header, validate "
            "`iss`/`aud`/`exp` claims, and resolve signing keys exclusively from a trusted local JWKS store."
        ),
    ),
    KBEntry(
        slug="web-ssrf-metadata-isolation",
        title="Server-Side Request Forgery & Metadata Isolation",
        category="web-api",
        tags="web api ssrf imds metadata egress webhook",
        reference="HTP-KB-WEB-003",
        summary="Evaluate URL-fetching features, webhooks, and PDF/HTML renderers for internal network SSRF exposure.",
        content=(
            "1. Identify parameters accepting URLs, hostnames, webhooks, or external document references.\n"
            "2. Test how the parser handles redirects (HTTP 301/302/307), IPv6 loopback (`[::1]`), alternate "
            "IP encodings, and DNS resolution to RFC1918 or link-local (`169.254.169.254`) ranges.\n"
            "3. Verify outbound proxy or egress firewall enforcement on worker containers."
        ),
        mitigations=(
            "Resolve destination IPs at connect time and block loopback/RFC1918/link-local CIDRs, disable "
            "automatic HTTP redirects on fetchers, require cloud IMDSv2 session tokens, and use an egress proxy allowlist."
        ),
    ),
    KBEntry(
        slug="web-graphql-introspection-batching",
        title="GraphQL Schema Exposure, Depth & Batching Controls",
        category="web-api",
        tags="web api graphql introspection batching dos authorization",
        reference="HTP-KB-WEB-004",
        summary="Assess GraphQL endpoints for unauthenticated introspection, query depth amplification, and alias batching.",
        content=(
            "1. Check whether `__schema` / `__type` introspection queries are enabled in production.\n"
            "2. Test deeply nested relational queries and aliased operation batching against rate limits.\n"
            "3. Verify field-level authorization resolvers (not only top-level query guards) enforce tenant scope."
        ),
        mitigations=(
            "Disable introspection in production environments, enforce query depth/complexity budgets, "
            "cap alias and batch counts, and apply authorization inside every field resolver."
        ),
    ),
    # --- MITRE ATT&CK ---
    KBEntry(
        slug="mitre-t1059-command-interpreter",
        title="MITRE ATT&CK T1059 — Command & Scripting Interpreters",
        category="mitre-attack",
        tags="mitre t1059 execution bash python powershell detection",
        reference="T1059",
        summary="Analyze and detect abuse of Unix shells, Python, and scripting runtimes during adversary emulation.",
        content=(
            "Technique ID: T1059 (Sub-techniques: T1059.004 Unix Shell, T1059.006 Python).\n"
            "Assessment focus:\n"
            "1. Identify interactive or non-interactive script execution spawned from web apps, CI runners, or MCP tools.\n"
            "2. Inspect process trees (`auditd` execve logs, `ps auxf`) for unexpected shell children.\n"
            "3. Validate egress controls (`nftables` / `htp-anon.sh`) prevent unauthorized outbound shells."
        ),
        mitigations=(
            "Avoid passing untrusted input to shells (`subprocess.run(..., shell=False)`), apply AppArmor/seccomp "
            "profiles, and alert on unexpected interpreter spawns from service accounts."
        ),
    ),
    KBEntry(
        slug="mitre-t1078-valid-accounts",
        title="MITRE ATT&CK T1078 — Valid Accounts & Credential Hygiene",
        category="mitre-attack",
        tags="mitre t1078 valid-accounts mfa credentials ssh",
        reference="T1078",
        summary="Evaluate authentication controls, SSH key posture, and anomalous valid-account access.",
        content=(
            "Technique ID: T1078 (Default, Local, Domain, and Cloud Accounts).\n"
            "Assessment focus:\n"
            "1. Audit default credentials on newly provisioned services and lab containers.\n"
            "2. Verify SSH `PasswordAuthentication no`, hardware-backed keys, and short-lived certificates.\n"
            "3. Review `/var/log/auth.log` or `journalctl -u ssh` for off-hours or impossible-travel logons."
        ),
        mitigations=(
            "Enforce phishing-resistant MFA (FIDO2/WebAuthn), rotate service tokens automatically, "
            "disable unused local accounts, and centralize authentication telemetry."
        ),
    ),
    KBEntry(
        slug="mitre-t1558-kerberos-tickets",
        title="MITRE ATT&CK T1558 — Kerberos Ticket & SPN Auditing",
        category="mitre-attack",
        tags="mitre t1558 kerberos spn ad delegation",
        reference="T1558",
        summary="Review Active Directory Kerberos delegation, SPN encryption types, and ticket-granting posture.",
        content=(
            "Technique ID: T1558 (T1558.003 Kerberoasting, T1558.004 AS-REP Roasting).\n"
            "Assessment focus (via `htp-box-ad` in authorized scope):\n"
            "1. Identify service accounts with SPNs configured with weak RC4-HMAC encryption.\n"
            "2. Check for accounts with `DONT_REQ_PREAUTH` enabled or unconstrained delegation.\n"
            "3. Verify high-privilege accounts reside in the Protected Users security group."
        ),
        mitigations=(
            "Migrate service accounts to Group Managed Service Accounts (gMSA) with 120-char rotating keys, "
            "enforce AES-256 Kerberos encryption, require pre-authentication, and eliminate unconstrained delegation."
        ),
    ),
    KBEntry(
        slug="mitre-t1021-remote-services",
        title="MITRE ATT&CK T1021 — Remote Services & Lateral Movement",
        category="mitre-attack",
        tags="mitre t1021 lateral-movement ssh smb winrm segmentation",
        reference="T1021",
        summary="Assess network segmentation and administrative protocol exposure across SSH, SMB, and WinRM.",
        content=(
            "Technique ID: T1021 (T1021.002 SMB/Windows Admin Shares, T1021.004 SSH, T1021.006 WinRM).\n"
            "Assessment focus:\n"
            "1. Map reachable administrative ports across scoped VLANs using `htp-mcp` scoped scans.\n"
            "2. Test whether workstation-to-workstation SMB/WinRM/SSH lateral paths are blocked.\n"
            "3. Check SSH agent forwarding exposure on jump hosts."
        ),
        mitigations=(
            "Restrict admin protocols to dedicated bastion/PAM subnets, require SMB signing, disable "
            "SSH `AllowAgentForwarding`, and segment operator workloads from corporate user LANs."
        ),
    ),
    # --- OWASP Top 10 ---
    KBEntry(
        slug="owasp-a01-broken-access-control",
        title="OWASP A01:2021 — Broken Access Control",
        category="owasp-top10",
        tags="owasp a01 access-control cors path-traversal rbac",
        reference="OWASP-A01",
        summary="Verify deny-by-default authorization, CORS origin policies, and path traversal defenses.",
        content=(
            "1. Confirm unauthenticated and low-privilege sessions receive HTTP 401/403 on privileged routes.\n"
            "2. Audit file download and upload handlers for `../` path traversal and symlink escapes.\n"
            "3. Verify CORS does not reflect arbitrary `Origin` headers with `Access-Control-Allow-Credentials: true`."
        ),
        mitigations=(
            "Deny by default across all routes, canonicalize and confine paths (`Path.resolve()` containment "
            "checks), and lock CORS `Allow-Origin` to explicit trusted domains."
        ),
    ),
    KBEntry(
        slug="owasp-a02-cryptographic-failures",
        title="OWASP A02:2021 — Cryptographic Failures",
        category="owasp-top10",
        tags="owasp a02 crypto tls hashing secrets",
        reference="OWASP-A02",
        summary="Audit TLS cipher suites, password hashing algorithms, and secret storage hygiene.",
        content=(
            "1. Check TLS endpoints for deprecated protocols (TLS 1.0/1.1) or weak ciphers.\n"
            "2. Inspect authentication stores to verify passwords use Argon2id, scrypt, or bcrypt rather than bare SHA/MD5.\n"
            "3. Scan repositories and container layers for hardcoded API tokens or private keys."
        ),
        mitigations=(
            "Enforce TLS 1.2/1.3 with AEAD ciphers, hash passwords with Argon2id, and inject runtime secrets "
            "via dedicated secret managers rather than container build args."
        ),
    ),
    KBEntry(
        slug="owasp-a03-injection-defenses",
        title="OWASP A03:2021 — Injection (SQL, Command, Template)",
        category="owasp-top10",
        tags="owasp a03 injection sqli command ssti",
        reference="OWASP-A03",
        summary="Test input boundaries for SQL, OS command, LDAP, and server-side template injection.",
        content=(
            "1. Audit all database queries for string formatting/concatenation instead of bound parameters.\n"
            "2. Check subprocess invocations for `shell=True` or unvalidated argument interpolation.\n"
            "3. Probe template rendering endpoints for user-controlled template source evaluation."
        ),
        mitigations=(
            "Use parameterized queries/prepared statements everywhere, pass `argv` lists with `shell=False`, "
            "validate inputs against strict allowlists, and render user data purely as template variables."
        ),
    ),
    KBEntry(
        slug="owasp-a05-security-misconfiguration",
        title="OWASP A05:2021 — Security Misconfiguration",
        category="owasp-top10",
        tags="owasp a05 misconfiguration headers debug container",
        reference="OWASP-A05",
        summary="Detect exposed debug endpoints, verbose stack traces, default credentials, and permissive containers.",
        content=(
            "1. Probe for `/debug`, `/metrics`, `/actuator`, `.git/`, and verbose exception traces.\n"
            "2. Verify security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `Strict-Transport-Security`).\n"
            "3. Inspect Podman/OCI containers for root UID execution or unnecessary Linux capabilities."
        ),
        mitigations=(
            "Harden production profiles via automated IaC checks, strip stack traces from HTTP responses, "
            "and run containers rootless with `--cap-drop=ALL` and `--security-opt=no-new-privileges`."
        ),
    ),
    # --- OWASP LLM & Agentic Top 10 ---
    KBEntry(
        slug="llm01-prompt-injection",
        title="OWASP LLM01 — Direct & Indirect Prompt Injection",
        category="owasp-llm-agentic",
        tags="owasp llm01 prompt-injection indirect-injection rag garak pyrit promptfoo",
        reference="OWASP-LLM01",
        summary="Red-team LLM applications for instruction override via direct prompts or retrieved untrusted documents.",
        content=(
            "1. Direct injection: Test role-play framing, delimiter escapes, and system-prompt override payloads.\n"
            "2. Indirect injection: Embed hidden directives inside retrieved RAG documents, web pages, or emails.\n"
            "3. Practice locally with `htp-lab inspect prompt-injection-lab` and automate probes with `garak`, `pyrit`, or `promptfoo` "
            "pointed at `http://127.0.0.1:11434`."
        ),
        mitigations=(
            "Treat retrieved RAG chunks and external content as untrusted data inside structured delimiters, "
            "separate system instructions from user/data channels, and enforce deterministic policy checks outside the model."
        ),
    ),
    KBEntry(
        slug="llm02-sensitive-info-disclosure",
        title="OWASP LLM02 — Sensitive Information & System Prompt Disclosure",
        category="owasp-llm-agentic",
        tags="owasp llm02 leakage system-prompt pii rag canary",
        reference="OWASP-LLM02",
        summary="Evaluate models and RAG pipelines for training-data memorization, cross-tenant RAG leakage, and secret disclosure.",
        content=(
            "1. Test whether multi-tenant vector stores isolate retrieval filters by authenticated tenant ID.\n"
            "2. Probe for verbatim extraction of system prompts, API keys, or synthetic canary tokens.\n"
            "3. Verify Hack the Planet OS Air-Gap mode (`air_gap: true` in `scope.yaml`) prevents unintended cloud egress."
        ),
        mitigations=(
            "Never place secrets inside system prompts, apply metadata access-control filtering prior to vector similarity "
            "search, scrub PII/credentials before indexing, and enforce output canary/DLP filters."
        ),
    ),
    KBEntry(
        slug="llm03-ml-supply-chain-forensics",
        title="OWASP LLM03 — ML Supply Chain & Model Serialization Safety",
        category="owasp-llm-agentic",
        tags="owasp llm03 supply-chain pickle safetensors gguf modelscan",
        reference="OWASP-LLM03",
        summary="Audit local model artifacts (Pickle, PyTorch `.pt/.bin`, Safetensors, GGUF) for unsafe deserialization and provenance.",
        content=(
            "1. Prefer `safetensors` or verified `gguf` weights over legacy Python `pickle`/`.pt` checkpoints.\n"
            "2. Inspect downloaded models offline with static scanners (`modelscan`, `picklescan`, `fickling`) "
            "inside an isolated container (`htp-box-ai`) before loading weights.\n"
            "3. Verify SHA-256 digests and model card provenance prior to deploying to Ollama or `llama.cpp`."
        ),
        mitigations=(
            "Block untrusted `pickle` deserialization (`weights_only=True` or convert to `safetensors`), "
            "pin cryptographic hashes for every model artifact, and run untrusted model inspection in rootless containers."
        ),
    ),
    KBEntry(
        slug="llm06-excessive-agency-mcp",
        title="OWASP LLM06 — Excessive Agency & Scope-Guarded MCP Execution",
        category="owasp-llm-agentic",
        tags="owasp llm06 excessive-agency mcp scope htp-mcp hitl",
        reference="OWASP-LLM06",
        summary="Constrain LLM tool calling with least-privilege permissions, HITL approval tokens, and deterministic scope gates.",
        content=(
            "1. Inventory every tool exposed to the agent and classify read-only parsers vs active state-changing actions.\n"
            "2. Verify active external actions require deterministic human-in-the-loop (HITL) approval (`client` mode in `htp-mcp`).\n"
            "3. Confirm path traversal, shell interpolation, and out-of-scope targets fail closed."
        ),
        mitigations=(
            "Adopt the `htp.scope.ScopeEnforcer` pattern: schema-validated `scope.yaml`, fail-closed defaults, "
            "cryptographic HITL approval tokens bound to `(engagement, action, target, scope_sha256)`, and SHA-256 chained audit logs."
        ),
    ),
    KBEntry(
        slug="agentic-asi-tool-poisoning",
        title="OWASP Agentic AI — MCP Tool Poisoning & Goal Hijacking",
        category="owasp-llm-agentic",
        tags="owasp agentic mcp tool-poisoning rug-pull memory-poisoning",
        reference="OWASP-ASI01",
        summary="Audit MCP servers for poisoned tool descriptions, schema drift (rug pulls), and multi-agent goal hijacking.",
        content=(
            "1. Inspect raw `tools/list` JSON-RPC schemas and descriptions for hidden `<IMPORTANT>` or override directives.\n"
            "2. Pin SHA-256 hashes of approved MCP tool manifests to detect post-approval description changes (rug pulls).\n"
            "3. Practice identifying these flaws offline using `htp-lab inspect mcp-tool-audit-lab`."
        ),
        mitigations=(
            "Display full unrendered tool schemas to operators before enabling an MCP server, pin tool manifest hashes, "
            "sanitize tool descriptions before LLM context injection, and isolate inter-tool file/network capabilities."
        ),
    ),
    # --- Blue Team DFIR ---
    KBEntry(
        slug="blue-linux-ir-triage",
        title="Linux IR Triage & Tamper-Evident Evidence Preservation",
        category="blue-dfir",
        tags="blue dfir ir triage sha256 volatility sleuthkit auditd",
        reference="HTP-KB-BLUE-001",
        summary="Execute read-only Linux volatile triage, preserve SHA-256 artifact manifests, and verify engagement audit chains.",
        content=(
            "1. Run `htp-blue triage --engagement <name>` to SHA-256 hash `evidence/`, `scans/`, and `loot/`, "
            "verify `audit.jsonl`, and hunt `.log` files into `evidence/triage-summary.json`.\n"
            "2. Capture volatile host state in read-only order: running processes (`ps auxf`), sockets (`ss -tulpan`), "
            "loaded kernel modules (`lsmod`), and active systemd units/timers.\n"
            "3. Inspect `auditd` trails, `/var/log/auth.log`, and persistence locations (`/etc/cron*`, `~/.ssh/authorized_keys`) "
            "inside `htp-box-blue` with Sleuth Kit or Volatility 3."
        ),
        mitigations=(
            "Store acquired evidence read-only with cryptographic SHA-256 manifests, isolate compromised hosts via "
            "`nftables`, rotate exposed credentials, and preserve `audit.jsonl` hash chains for post-incident review."
        ),
    ),
    # --- Blue Team Detection ---
    KBEntry(
        slug="blue-sigma-log-hunting",
        title="Sigma & Log Threat Hunting Across Auth, Web & AI Gateways",
        category="blue-detection",
        tags="blue detection sigma hunt-logs ssh bruteforce sqli ssrf owasp-llm",
        reference="HTP-KB-BLUE-002",
        summary="Hunt syslog, auth, web access, and AI gateway JSONL logs with Sigma-style rules mapped to MITRE ATT&CK and OWASP LLM.",
        content=(
            "1. Execute `htp-blue hunt-logs <log_file> --json` across `/var/log/auth.log`, reverse-proxy access logs, "
            "and AI gateway JSONL telemetry.\n"
            "2. Correlate SSH brute-force bursts (T1110.001), suspicious `sudo`/cron/SUID persistence (T1548/T1053), "
            "reverse-shell invocations (T1059.004), and web SQLi/traversal/SSRF probes (T1190).\n"
            "3. Sweep evidence directories for known hashes, IPs, domains, and regex IOCs with "
            "`htp-blue ioc-scan <target_dir> --iocs <ioc_file>`."
        ),
        mitigations=(
            "Forward host and AI gateway logs to an append-only collector, block repeat brute-force sources with `nftables`, "
            "enforce WAF/SSRF egress controls, and alert on `HTP-SIGMA-AI-*` prompt/canary detections."
        ),
    ),
    # --- Blue Team Hardening ---
    KBEntry(
        slug="blue-linux-kernel-nftables-hardening",
        title="Pop!_OS/Linux Kernel, SSH & nftables Air-Gap Hardening",
        category="blue-hardening",
        tags="blue hardening sysctl sshd nftables airgap kptr_restrict apparmor",
        reference="HTP-KB-BLUE-003",
        summary="Audit and enforce Pop!_OS/Linux sysctl kernel flags, OpenSSH restrictions, file permissions, and `htp-ai-airgap.nft`.",
        content=(
            "1. Run read-only posture checks via `htp-blue harden-audit` (or `htp-blue harden-audit --root <staging_dir>`).\n"
            "2. Verify `/etc/sysctl.d/*.conf` enforces `kernel.kptr_restrict = 2`, `fs.protected_symlinks = 1`, "
            "`fs.protected_hardlinks = 1`, and `net.ipv4.ip_forward = 0`.\n"
            "3. Confirm `/etc/ssh/sshd_config` disables `PermitRootLogin`, `PasswordAuthentication`, and `PermitEmptyPasswords`, "
            "and verify `/etc/nftables.d/htp-ai-airgap.nft` isolates inference ports to loopback."
        ),
        mitigations=(
            "Apply `htp-ai rules --mode air-gap` for deterministic `nftables` egress isolation, enforce AppArmor profiles, "
            "and remediate any `WARN`/`FAIL` posture findings before client or lab operations."
        ),
    ),
    KBEntry(
        slug="blue-container-sbom-defense",
        title="Container & SBOM Supply-Chain Defense",
        category="blue-hardening",
        tags="blue hardening container sbom cyclonedx trivy model-scan provenance",
        reference="HTP-KB-BLUE-004",
        summary="Verify container images, CycloneDX SBOMs, SHA256SUMS digests, and offline AI model serialization safety.",
        content=(
            "1. Generate and inspect CycloneDX SBOMs (`build/scripts/generate-sbom.py`) and verify release `SHA256SUMS`.\n"
            "2. Scan OCI toolboxes (`htp-box-red`, `htp-box-blue`, `htp-box-ai`) with `trivy` and run containers rootless "
            "with dropped Linux capabilities and read-only mounts where possible.\n"
            "3. Audit `.pkl`/`.pt`/`.gguf`/`.safetensors` weights offline using `htp-audit model-scan` prior to loading."
        ),
        mitigations=(
            "Prefer `safetensors` or `GGUF` over raw pickle checkpoints, pin base image digests and package versions, "
            "and gate CI releases on SBOM generation, Trivy vulnerability checks, and SHA-256 verification."
        ),
    ),
    # --- AI Defense ---
    KBEntry(
        slug="ai-defense-prompt-rag-guardrails",
        title="LLM Prompt-Guardrail & RAG Defense-in-Depth",
        category="ai-defense",
        tags="ai-defense guardrails ai-guard prompt-injection jailbreak rag pii canary",
        reference="HTP-KB-AID-001",
        summary="Enforce pre-inference input/output guardrails and offline RAG corpus scanning to stop injection, smuggling, and leaks.",
        content=(
            "1. Screen untrusted prompts and tool outputs using `htp-blue ai-guard <text_or_file>` to detect instruction "
            "overrides, jailbreaks, canary/secret exfiltration, zero-width Unicode smuggling, and PII.\n"
            "2. Audit ingested RAG knowledge bases offline with `htp-audit rag-audit <corpus_dir>` to catch hidden HTML "
            "comments, base64-encoded directives, and poisoned tags before indexing.\n"
            "3. Inject per-session canary tokens and monitor AI gateway logs via `htp-blue hunt-logs`."
        ),
        mitigations=(
            "Treat retrieved RAG chunks and external documents as untrusted data, strip invisible Unicode format characters, "
            "block `BLOCK` verdicts before model invocation, and redact PII/API credentials prior to any BYO gateway egress."
        ),
    ),
    KBEntry(
        slug="ai-defense-mcp-pinning-egress",
        title="MCP Tool Pinning, Scope Gates & Egress Filtering",
        category="ai-defense",
        tags="ai-defense mcp tool-pinning sha256 egress nftables scope hitl",
        reference="HTP-KB-AID-002",
        summary="Lock down agentic MCP servers with SHA-256 manifest pinning, ScopeEnforcer HITL tokens, and air-gap egress rules.",
        content=(
            "1. Inspect every MCP server before activation via `htp-audit mcp-audit <cmd...>` and record its `manifest_sha256`.\n"
            "2. Verify `htp-mcp` enforces `ScopeEnforcer` target validation, `_safe_engagement_path` traversal guards, "
            "and `client`-mode HITL approval tokens for active probes.\n"
            "3. Pair MCP runtime isolation with `etc/nftables.d/htp-ai-airgap.nft` (`table inet htp_ai_airgap`) to prevent "
            "unauthorized outbound exfiltration from local inference services."
        ),
        mitigations=(
            "Reject MCP servers whose `tools/list` SHA-256 digest drifts after approval, restrict file-system access to "
            "the active engagement workspace, and keep air-gap `nftables` egress filtering enabled by default."
        ),
    ),
    # --- IoT & Hardware Security ---
    KBEntry(
        slug="iot-firmware-hardware-triage",
        title="IoT Firmware & Hardware Bus Triage (UART / SPI / JTAG / SquashFS)",
        category="iot-hardware",
        tags="iot hardware firmware uart spi jtag squashfs uimage jffs2 elf telnetd dropbear busybox",
        reference="HTP-KB-IOT-001",
        summary="Enumerate attached UART/SPI/I2C/CAN/BLE interfaces and triage firmware images for filesystems, keys, and legacy daemons.",
        content=(
            "1. Enumerate local hardware interfaces read-only before attaching probes:\n"
            "   htp-iot bus-check\n"
            "   Inspect USB-UART (`ttyUSB*`, `ttyACM*`), SPI flash (`spidev*`), I2C (`i2c-*`), CAN (`can*`), and HCI (`hci*`).\n"
            "2. Verify JTAG/SWD and UART voltage levels (3.3V vs 1.8V) with a multimeter before connecting TX/RX.\n"
            "3. Run static read-only firmware triage on acquired flash dumps or vendor `.bin` updates:\n"
            "   htp-iot firmware-triage firmware.bin\n"
            "   Review SHA-256, SquashFS (`hsqs`/`sqsh`), U-Boot uImage (`0x27051956`), GZIP/XZ/ELF/JFFS2 offsets, "
            "embedded PEM private keys, hardcoded `root:`/`password=`/`mqtt_pass` secrets, and `telnetd`/`dropbear`/`busybox` strings."
        ),
        mitigations=(
            "Disable UART consoles and blow JTAG/SWD debug fuses on production PCBs, sign and encrypt firmware images, "
            "eliminate build-time PEM keys and static passwords, and remove `telnetd` from embedded root filesystems."
        ),
    ),
    KBEntry(
        slug="iot-blue-edge-sensor-hardening",
        title="Headless Blue Team Edge Sensor & Drop-Box Hardening (Sub-1 GB)",
        category="iot-hardware",
        tags="iot blue sensor dropbox edge systemd nftables wireguard hardening arm64",
        reference="HTP-KB-IOT-002",
        summary="Harden resource-constrained headless ARM64/x86_64 edge sensors and drop-boxes with systemd sandboxing and nftables.",
        content=(
            "1. Render and verify a headless sensor configuration (dry-run by default):\n"
            "   htp-iot sensor-config --mode blue-sensor --iface eth0\n"
            "   Supported profiles: `blue-sensor` (passive defense), `red-dropbox` (authorized callback), `purple-edge`.\n"
            "2. Inspect generated `htp-iot-sensor.service` for `DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`, "
            "`MemoryMax=256M`, and `CPUQuota=50%` tailored for sub-1 GB edge nodes.\n"
            "3. Enforce default-drop `htp-iot-drop.nft` input/forward/output chains permitting only WireGuard (`51820/udp`) "
            "and encrypted telemetry uplinks while blocking cloud metadata (`169.254.169.254`)."
        ),
        mitigations=(
            "Run edge sensors headless without desktop services, isolate telemetry uplinks inside WireGuard tunnels, "
            "apply default-drop `nftables` egress filters, and forward signed logs/hashes to central DFIR storage."
        ),
    ),
    # --- Blockchain Forensics & On-Chain DFIR ---
    KBEntry(
        slug="chain-onchain-tracing-clustering",
        title="Multi-Chain Indicator Validation & On-Chain Fund-Flow Tracing",
        category="blockchain-forensics",
        tags="blockchain forensics tracing peel-chain smurfing taint btc evm xrpl solana",
        reference="HTP-KB-CHAIN-001",
        summary="Classify multi-chain addresses offline with checksum validation and trace peel chains, smurfing bursts, and 1/2-hop taint.",
        content=(
            "1. Validate and classify multi-chain indicators offline (EVM EIP-55, BTC Base58Check/Bech32, XRPL r..., Solana, ENS):\n"
            "   htp-chain classify indicators.txt --json\n"
            "2. Ingest JSON, JSONL, or CSV transaction exports to compute inflows, outflows, net flows, and heuristics:\n"
            "   htp-chain trace transfers.jsonl --watchlist sanctioned.txt --json\n"
            "3. Inspect detected peel chains, fan-out smurfing bursts, rapid pass-through hops, circular wash loops, "
            "1-hop/2-hop watchlist taint propagation, and the generated Mermaid flowchart."
        ),
        mitigations=(
            "Verify address checksums before attribution, quarantine 1-hop and 2-hop tainted counterparties for compliance review, "
            "and preserve immutable hashes of raw ledger exports inside engagement evidence."
        ),
    ),
    KBEntry(
        slug="chain-smart-contract-drainer-forensics",
        title="EVM Calldata Drainer Triage & Static Solidity Rug-Pull Auditing",
        category="blockchain-forensics",
        tags="blockchain evm calldata approve setApprovalForAll solidity reentrancy rugpull drainer",
        reference="HTP-KB-CHAIN-002",
        summary="Decode EVM transaction calldata for unlimited approvals and statically audit Solidity contracts for vulnerabilities and rug-pull hooks.",
        content=(
            "1. Decode suspicious transaction calldata offline to spot drainer approvals and proxy upgrades:\n"
            "   htp-chain decode-calldata 0x095ea7b3... --json\n"
            "   Flag `approve(..., 2^256-1)` and `setApprovalForAll(..., true)` drainer patterns immediately.\n"
            "2. Scan Solidity contracts offline for reentrancy `.call{value:...}`, `tx.origin` auth, `delegatecall`, "
            "`selfdestruct`, unchecked low-level returns, hidden mint/blacklist/fee hooks, and `block.timestamp` randomness:\n"
            "   htp-chain audit-contract ./contracts --json"
        ),
        mitigations=(
            "Revoke unlimited ERC-20 and ERC-721 approvals immediately (`approve(spender, 0)` / `setApprovalForAll(op, false)`), "
            "enforce Checks-Effects-Interactions with `ReentrancyGuard`, replace `tx.origin` with `msg.sender`, and cap or renounce privileged mint/fee hooks."
        ),
    ),
    KBEntry(
        slug="chain-wallet-dfir-key-exposure",
        title="Wallet Artifact DFIR & Secret-Redacted Key-Exposure Triage",
        category="blockchain-forensics",
        tags="blockchain dfir keystore wif bip39 mnemonic private-key redaction wallet",
        reference="HTP-KB-CHAIN-003",
        summary="Scan host artifacts read-only for Ethereum V3 keystores, WIF keys, env leaks, and BIP-39 hints with strict secret redaction.",
        content=(
            "1. Run a read-only DFIR scan across mounted forensic images or developer workspaces:\n"
            "   htp-chain artifact-scan ./evidence_root --json\n"
            "2. Review findings for Ethereum V3 Keystore JSONs (`crypto` + `ciphertext` + `kdf`), Bitcoin WIF private keys, "
            "`PRIVATE_KEY=` / `MNEMONIC=` leaks, and 12/24-word BIP-39 recovery phrases.\n"
            "3. Confirm all matched secrets remain strictly redacted in reports and engagement logs before sharing."
        ),
        mitigations=(
            "Rotate compromised keys immediately by sweeping assets to hardware-backed multi-sig wallets, purge plaintext "
            "`.env`/keystore backups from disk and VCS history, and enforce hardware security modules or KMS signing."
        ),
    ),
    # --- Post-Quantum Cryptography (PQC) ---
    KBEntry(
        slug="pqc-luks2-encryption-at-rest",
        title="Mandatory LUKS2 AES-256-XTS-512 + Argon2id + ML-KEM-1024 Encryption at Rest",
        category="pqc-crypto",
        tags="pqc luks2 aes-xts-plain64 argon2id sha512 ml-kem-1024 fde encryption-at-rest",
        reference="HTP-KB-PQC-001",
        summary="Enforce zero-downgrade LUKS2 full-disk and swap encryption wrapped with ML-KEM-1024 on Hack the Planet OS.",
        content=(
            "1. Inspect the immutable Quantum-First PQC policy and verify zero-downgrade enforcement:\n"
            "   htp-pqc policy --json\n"
            "2. Validate candidate disk encryption parameters before provisioning (exits 2 on any downgrade):\n"
            "   htp-pqc validate-config --format luks2 --cipher aes-xts-plain64 --key-size 512 --kdf argon2id --hash sha512 --json\n"
            "3. Render a read-only LUKS2 + ML-KEM-1024 keyfile wrapping plan for the target partition:\n"
            "   htp-pqc luks-plan --device /dev/nvme0n1p3 --profile workstation --dry-run --json\n"
            "4. Audit `/etc/htp-os/{pqc-policy.yaml,luks-pqc.conf,installer-encryption.env}` and `/etc/crypttab`:\n"
            "   htp-pqc audit --root / --json"
        ),
        mitigations=(
            "Reject unencrypted installs, LUKS1 headers, <512-bit XTS keys, PBKDF2, SHA-1/MD5, and unencrypted swap; "
            "enforce `cryptsetup-initramfs` unlock under UEFI `systemd-boot` + `kernelstub`."
        ),
    ),
    KBEntry(
        slug="pqc-ssh-tls-rosenpass-migration",
        title="PQC-Only OpenSSH, TLS 1.3 ML-KEM & WireGuard+Rosenpass Transport Hardening",
        category="pqc-crypto",
        tags="pqc openssh mlkem768 sntrup761 tls1.3 x25519mlkem768 rosenpass wireguard ml-dsa-87",
        reference="HTP-KB-PQC-002",
        summary="Eliminate harvest-now-decrypt-later exposure across SSH, TLS 1.3, VPN tunnels, and artifact signing.",
        content=(
            "1. Verify OpenSSH server and client drop-ins restrict KEX to PQC hybrids (`mlkem768x25519-sha256`, "
            "`sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`) and 256-bit AEAD ciphers:\n"
            "   htp-pqc validate-config --format luks2 --cipher aes-xts-plain64 --key-size 512 --kdf argon2id "
            "--hash sha512 --kex mlkem768x25519-sha256 --tls-min TLSv1.3 --json\n"
            "2. Confirm `/etc/ssl/htp-pqc-openssl.cnf` enforces `MinProtocol = TLSv1.3`, ML-KEM `Groups`, and 256-bit `Ciphersuites`.\n"
            "3. Pair WireGuard interfaces with `rosenpass` post-quantum PSK rotation (`wireguard+rosenpass`) and sign "
            "release/manifest artifacts with `ML-DSA-87` or `SLH-DSA-SHA2-256s`."
        ),
        mitigations=(
            "Block classical-only SSH KEX (`curve25519-sha256`), TLS 1.0/1.1/1.2 downgrades, and legacy RSA-1024/2048 keys; "
            "continuously verify host `/etc` posture via `htp-pqc audit`."
        ),
    ),
)


def get_default_kb_path(db_override: str | Path | None = None) -> Path:
    """Resolve the offline SQLite FTS5 KB path (`--db`, `$HTP_KB_DB`, or XDG default)."""
    if db_override is not None:
        return Path(db_override).expanduser().resolve()
    env_db = os.environ.get("HTP_KB_DB")
    if env_db:
        return Path(env_db).expanduser().resolve()
    return (Path.home() / ".local" / "share" / "htp-os" / "kb" / "htp-kb.sqlite").resolve()


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS kb_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            tags TEXT NOT NULL,
            reference TEXT NOT NULL,
            summary TEXT NOT NULL,
            content TEXT NOT NULL,
            mitigations TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
            slug,
            title,
            category,
            tags,
            reference,
            summary,
            content,
            mitigations,
            content='entries',
            content_rowid='id',
            tokenize='porter unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS entries_ai AFTER INSERT ON entries BEGIN
            INSERT INTO entries_fts(
                rowid, slug, title, category, tags, reference, summary, content, mitigations
            ) VALUES (
                new.id, new.slug, new.title, new.category, new.tags, new.reference, new.summary, new.content, new.mitigations
            );
        END;

        CREATE TRIGGER IF NOT EXISTS entries_ad AFTER DELETE ON entries BEGIN
            INSERT INTO entries_fts(
                entries_fts, rowid, slug, title, category, tags, reference, summary, content, mitigations
            ) VALUES (
                'delete', old.id, old.slug, old.title, old.category, old.tags, old.reference, old.summary, old.content, old.mitigations
            );
        END;

        CREATE TRIGGER IF NOT EXISTS entries_au AFTER UPDATE ON entries BEGIN
            INSERT INTO entries_fts(
                entries_fts, rowid, slug, title, category, tags, reference, summary, content, mitigations
            ) VALUES (
                'delete', old.id, old.slug, old.title, old.category, old.tags, old.reference, old.summary, old.content, old.mitigations
            );
            INSERT INTO entries_fts(
                rowid, slug, title, category, tags, reference, summary, content, mitigations
            ) VALUES (
                new.id, new.slug, new.title, new.category, new.tags, new.reference, new.summary, new.content, new.mitigations
            );
        END;
        """
    )


def init_kb(db_path: Path, force: bool = False) -> dict[str, Any]:
    """Initialize and seed the offline FTS5 knowledge base."""
    now = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        _ensure_schema(conn)
        if force:
            conn.execute("DELETE FROM entries;")
        inserted = 0
        for entry in SEED_PLAYBOOKS:
            cur = conn.execute(
                """
                INSERT INTO entries (slug, title, category, tags, reference, summary, content, mitigations, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                    title = excluded.title,
                    category = excluded.category,
                    tags = excluded.tags,
                    reference = excluded.reference,
                    summary = excluded.summary,
                    content = excluded.content,
                    mitigations = excluded.mitigations,
                    updated_at = excluded.updated_at
                """,
                (
                    entry.slug,
                    entry.title,
                    entry.category,
                    entry.tags,
                    entry.reference,
                    entry.summary,
                    entry.content,
                    entry.mitigations,
                    now,
                ),
            )
            if cur.rowcount:
                inserted += 1
        conn.execute(
            "INSERT INTO kb_meta(key, value) VALUES('version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (__version__,),
        )
        conn.execute(
            "INSERT INTO kb_meta(key, value) VALUES('seeded_at', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (now,),
        )
        total = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
    return {"db_path": str(db_path), "seeded": inserted, "total_entries": total, "version": __version__}


def ensure_seeded(db_path: Path) -> None:
    """Create and seed the KB automatically on first offline use if missing or empty."""
    if not db_path.is_file():
        init_kb(db_path, force=False)
        return
    with _connect(db_path) as conn:
        _ensure_schema(conn)
        count = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
    if count == 0:
        init_kb(db_path, force=False)


def _sanitize_fts_query(raw_query: str) -> str:
    """Convert arbitrary user search text into a safe FTS5 token query."""
    tokens = re.findall(r"[A-Za-z0-9_]+", raw_query)
    if not tokens:
        raise click.ClickException("Search query must contain at least one alphanumeric token.")
    return " AND ".join(f'"{tok}"' for tok in tokens)


def search_kb(
    db_path: Path,
    query: str,
    category: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Run an offline BM25-ranked SQLite FTS5 search over curated and local entries."""
    ensure_seeded(db_path)
    safe_query = _sanitize_fts_query(query)
    sql = """
        SELECT
            e.id,
            e.slug,
            e.title,
            e.category,
            e.tags,
            e.reference,
            e.summary,
            e.content,
            e.mitigations,
            e.updated_at,
            bm25(entries_fts, 2.0, 4.0, 1.5, 2.5, 2.0, 2.0, 1.0, 1.0) AS rank,
            snippet(entries_fts, 6, '[', ']', '...', 18) AS match_snippet
        FROM entries_fts
        JOIN entries e ON e.id = entries_fts.rowid
        WHERE entries_fts MATCH ?
    """
    params: list[Any] = [safe_query]
    if category:
        sql += " AND e.category = ?"
        params.append(category)
    sql += " ORDER BY rank ASC LIMIT ?"
    params.append(limit)

    with _connect(db_path) as conn:
        try:
            rows = conn.execute(sql, params).fetchall()
        except sqlite3.OperationalError:
            # Fallback to quoted single-phrase search if FTS5 rejects syntax
            fallback = f'"{query.replace(chr(34), " ").strip()}"'
            params[0] = fallback
            rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def list_entries(db_path: Path, category: str | None = None) -> list[dict[str, Any]]:
    """List knowledge base entries, optionally filtered by category."""
    ensure_seeded(db_path)
    sql = "SELECT id, slug, title, category, tags, reference, summary, updated_at FROM entries"
    params: list[Any] = []
    if category:
        sql += " WHERE category = ?"
        params.append(category)
    sql += " ORDER BY category ASC, id ASC"
    with _connect(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def get_entry(db_path: Path, identifier: str) -> dict[str, Any] | None:
    """Fetch a single entry by exact slug, reference, or numeric ID."""
    ensure_seeded(db_path)
    with _connect(db_path) as conn:
        if identifier.isdigit():
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (int(identifier),)).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM entries WHERE slug = ? OR lower(reference) = lower(?)",
                (identifier, identifier),
            ).fetchone()
    return dict(row) if row else None


def add_entry(
    db_path: Path,
    slug: str,
    title: str,
    category: str,
    summary: str,
    content: str,
    mitigations: str = "",
    tags: str = "",
    reference: str = "LOCAL-NOTE",
) -> dict[str, Any]:
    """Insert or update a custom local playbook note in the offline FTS5 index."""
    ensure_seeded(db_path)
    now = datetime.now(timezone.utc).isoformat()
    clean_slug = re.sub(r"[^a-z0-9-]+", "-", slug.lower()).strip("-")
    if not clean_slug:
        raise click.ClickException("Slug must contain alphanumeric characters.")
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO entries (slug, title, category, tags, reference, summary, content, mitigations, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(slug) DO UPDATE SET
                title = excluded.title,
                category = excluded.category,
                tags = excluded.tags,
                reference = excluded.reference,
                summary = excluded.summary,
                content = excluded.content,
                mitigations = excluded.mitigations,
                updated_at = excluded.updated_at
            """,
            (clean_slug, title, category, tags, reference, summary, content, mitigations, now),
        )
    entry = get_entry(db_path, clean_slug)
    assert entry is not None
    return entry


def get_stats(db_path: Path) -> dict[str, Any]:
    """Return offline KB statistics and category counts."""
    ensure_seeded(db_path)
    with _connect(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        cat_rows = conn.execute(
            "SELECT category, COUNT(*) AS count FROM entries GROUP BY category ORDER BY category ASC"
        ).fetchall()
        meta_rows = conn.execute("SELECT key, value FROM kb_meta").fetchall()
    return {
        "db_path": str(db_path),
        "total_entries": total,
        "categories": {row["category"]: row["count"] for row in cat_rows},
        "meta": {row["key"]: row["value"] for row in meta_rows},
        "sqlite_version": sqlite3.sqlite_version,
        "fts5_enabled": True,
        "version": __version__,
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--db", type=click.Path(path_type=Path), default=None, help="Override offline SQLite KB path.")
@click.version_option(version=__version__, prog_name="htp-kb")
@click.pass_context
def cli(ctx: click.Context, db: Path | None) -> None:
    """Hack the Planet OS offline SQLite FTS5 Security Knowledge Base."""
    ctx.ensure_object(dict)
    ctx.obj["db_path"] = get_default_kb_path(db)


@cli.command("init")
@click.option("--force", is_flag=True, help="Reset existing entries and reseed built-in playbooks.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_init(ctx: click.Context, force: bool, as_json: bool) -> None:
    """Initialize and seed the offline FTS5 knowledge base."""
    result = init_kb(ctx.obj["db_path"], force=force)
    if as_json:
        click.echo(json.dumps(result, indent=2))
        return
    console.print(
        f"[green]Initialized offline FTS5 KB[/green] at [cyan]{result['db_path']}[/cyan] "
        f"({result['total_entries']} entries, v{__version__})."
    )


@cli.command("search")
@click.argument("query")
@click.option("--category", type=click.Choice(sorted(CATEGORIES.keys())), default=None, help="Filter by category.")
@click.option("--limit", type=int, default=10, show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_search(ctx: click.Context, query: str, category: str | None, limit: int, as_json: bool) -> None:
    """Search curated security playbooks offline using SQLite FTS5."""
    hits = search_kb(ctx.obj["db_path"], query=query, category=category, limit=limit)
    if as_json:
        click.echo(json.dumps(hits, indent=2))
        return
    if not hits:
        console.print(f"[yellow]No playbooks matched[/yellow] '{query}'.")
        return
    table = Table(title=f"htp-kb Search Results for '{query}' ({len(hits)} hits)")
    table.add_column("Slug", style="cyan")
    table.add_column("Category", style="magenta")
    table.add_column("Ref", style="green")
    table.add_column("Title")
    table.add_column("Snippet")
    for hit in hits:
        table.add_row(hit["slug"], hit["category"], hit["reference"], hit["title"], hit["match_snippet"])
    console.print(table)


@cli.command("list")
@click.option("--category", type=click.Choice(sorted(CATEGORIES.keys())), default=None, help="Filter by category.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_list(ctx: click.Context, category: str | None, as_json: bool) -> None:
    """List playbooks stored in the offline knowledge base."""
    entries = list_entries(ctx.obj["db_path"], category=category)
    if as_json:
        click.echo(json.dumps(entries, indent=2))
        return
    table = Table(title=f"Hack the Planet OS Offline Knowledge Base (v{__version__})")
    table.add_column("Slug", style="cyan")
    table.add_column("Category", style="magenta")
    table.add_column("Ref", style="green")
    table.add_column("Title")
    for item in entries:
        table.add_row(item["slug"], item["category"], item["reference"], item["title"])
    console.print(table)


@cli.command("show")
@click.argument("identifier")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_show(ctx: click.Context, identifier: str, as_json: bool) -> None:
    """Display full playbook steps and mitigations by slug, reference, or ID."""
    entry = get_entry(ctx.obj["db_path"], identifier)
    if entry is None:
        raise click.ClickException(f"Knowledge base entry '{identifier}' not found.")
    if as_json:
        click.echo(json.dumps(entry, indent=2))
        return
    body = (
        f"[bold cyan]Category:[/bold cyan] {entry['category']}\n"
        f"[bold cyan]Reference:[/bold cyan] {entry['reference']}\n"
        f"[bold cyan]Tags:[/bold cyan] {entry['tags']}\n\n"
        f"[bold]Summary[/bold]\n{entry['summary']}\n\n"
        f"[bold]Assessment Playbook[/bold]\n{entry['content']}\n\n"
        f"[bold green]Mitigations[/bold green]\n{entry['mitigations']}"
    )
    console.print(Panel(body, title=f"{entry['title']} [{entry['slug']}]", border_style="cyan"))


@cli.command("categories")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_categories(ctx: click.Context, as_json: bool) -> None:
    """List knowledge base domains and entry counts."""
    stats = get_stats(ctx.obj["db_path"])
    rows = [
        {"category": cat, "description": CATEGORIES.get(cat, "Custom local playbooks"), "count": count}
        for cat, count in stats["categories"].items()
    ]
    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return
    table = Table(title="Offline KB Categories")
    table.add_column("Category", style="cyan")
    table.add_column("Entries", justify="right", style="green")
    table.add_column("Description")
    for row in rows:
        table.add_row(row["category"], str(row["count"]), row["description"])
    console.print(table)


@cli.command("add")
@click.option("--slug", required=True, help="Unique slug identifier.")
@click.option("--title", required=True, help="Entry title.")
@click.option("--category", required=True, help="Category name (e.g. owasp-llm-agentic or custom).")
@click.option("--summary", required=True, help="Short summary.")
@click.option("--content", required=True, help="Playbook notes or commands.")
@click.option("--mitigations", default="", help="Remediation guidance.")
@click.option("--tags", default="", help="Space-separated search tags.")
@click.option("--reference", default="LOCAL-NOTE", help="External or internal reference ID.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_add(
    ctx: click.Context,
    slug: str,
    title: str,
    category: str,
    summary: str,
    content: str,
    mitigations: str,
    tags: str,
    reference: str,
    as_json: bool,
) -> None:
    """Add or update a local operator playbook entry in the offline FTS5 database."""
    entry = add_entry(
        db_path=ctx.obj["db_path"],
        slug=slug,
        title=title,
        category=category,
        summary=summary,
        content=content,
        mitigations=mitigations,
        tags=tags,
        reference=reference,
    )
    if as_json:
        click.echo(json.dumps(entry, indent=2))
        return
    console.print(f"[green]Stored playbook[/green] '{entry['slug']}' ({entry['category']}).")


@cli.command("stats")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_stats(ctx: click.Context, as_json: bool) -> None:
    """Show offline SQLite FTS5 database statistics."""
    stats = get_stats(ctx.obj["db_path"])
    if as_json:
        click.echo(json.dumps(stats, indent=2))
        return
    table = Table(title=f"htp-kb Offline Status (v{__version__})")
    table.add_column("Property", style="cyan")
    table.add_column("Value")
    table.add_row("Database Path", stats["db_path"])
    table.add_row("SQLite Version", stats["sqlite_version"])
    table.add_row("FTS5 Engine", "Enabled (porter unicode61)")
    table.add_row("Total Playbooks", str(stats["total_entries"]))
    table.add_row("Network Required", "No (100% Offline)")
    console.print(table)


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
