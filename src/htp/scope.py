"""Dual-Mode Engagement Scope Enforcer and tamper-evident SHA-256 audit logger."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import jsonschema
import yaml

from htp.manifests import find_repo_root

GENESIS_HASH = "GENESIS"
LAB_SAFE_DOMAIN_SUFFIXES = (".local", ".lan", ".htb", ".thm", ".internal", ".lab")


@dataclass(frozen=True)
class ScopeDecision:
    """Result of evaluating an action/target against `scope.yaml`."""

    allowed: bool
    decision: str  # "ALLOW" | "DENY" | "REQUIRE_APPROVAL"
    reason: str
    normalized_target: str
    approval_token_hint: str | None = None


def load_scope_schema(repo_root: Path | None = None) -> dict[str, Any]:
    """Load the engagement scope JSON schema."""
    root = repo_root or find_repo_root()
    schema_path = root / "schemas" / "scope.schema.json"
    return json.loads(schema_path.read_text(encoding="utf-8"))


def load_scope(scope_path: Path, repo_root: Path | None = None) -> tuple[dict[str, Any], str]:
    """Load and validate `scope.yaml`. Returns `(config_dict, scope_sha256)`."""
    if not scope_path.is_file():
        raise FileNotFoundError(f"Scope file missing: {scope_path}")
    raw_bytes = scope_path.read_bytes()
    scope_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    data = yaml.safe_load(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("scope.yaml must parse to a mapping")
    schema = load_scope_schema(repo_root)
    jsonschema.validate(instance=data, schema=schema)
    return data, scope_sha256


def normalize_target(raw_target: str) -> str:
    """Normalize an IP, CIDR, hostname, or URL into a canonical lowercase target host/CIDR."""
    text = raw_target.strip()
    if not text:
        raise ValueError("Target must not be empty")

    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname
        if not host:
            raise ValueError(f"Could not extract hostname from URL: {raw_target}")
        return host.lower().rstrip(".")

    # Handle bare IPv6 in brackets or host:port
    if text.startswith("[") and "]" in text:
        inner = text[1 : text.index("]")]
        return inner.lower()

    # Check if valid IP or CIDR directly
    try:
        net = ipaddress.ip_network(text, strict=False)
        if "/" in text:
            return str(net)
        return str(net.network_address)
    except ValueError:
        pass

    # Strip optional :port on hostname:port (without scheme)
    if ":" in text and text.count(":") == 1:
        host_part, port_part = text.split(":", 1)
        if port_part.isdigit():
            text = host_part

    # Strip trailing path if someone passed host/path without scheme (not CIDR)
    if "/" in text:
        text = text.split("/", 1)[0]

    return text.lower().rstrip(".")


def _parse_network(expr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(expr, strict=False)
    except ValueError:
        return None


def _matches_rule(target: str, rule: str) -> bool:
    """Check whether normalized `target` matches a normalized `rule` (IP, CIDR, domain, or wildcard)."""
    norm_rule = normalize_target(rule)
    target_net = _parse_network(target)
    rule_net = _parse_network(norm_rule)

    if target_net is not None and rule_net is not None:
        return target_net.version == rule_net.version and target_net.subnet_of(rule_net)

    if target_net is not None or rule_net is not None:
        return False

    if norm_rule.startswith("*."):
        suffix = norm_rule[1:]  # ".example.com"
        return target.endswith(suffix) and len(target) > len(suffix)

    return target == norm_rule


def is_loopback_target(target: str) -> bool:
    """Return True ONLY for loopback IPs/CIDRs (127.0.0.0/8, ::1) or localhost/*.localhost."""
    norm = normalize_target(target)
    net = _parse_network(norm)
    if net is not None:
        return net.is_loopback
    return norm == "localhost" or norm.endswith(".localhost")


def parse_iso8601_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp (supporting trailing 'Z') into a UTC-aware datetime."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    text = value.strip()
    if not text:
        raise ValueError("Timestamp must not be empty")
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_lab_safe_target(target: str) -> bool:
    """Return True ONLY for loopback, RFC1918 private, link-local IPs/CIDRs, or local lab hostnames."""
    norm = normalize_target(target)
    net = _parse_network(norm)
    if net is not None:
        if net.version == 4:
            # Exclude 0.0.0.0/8 or multicast/global; require private, loopback, or link-local
            # Also exclude CGNAT / non-RFC1918 global ranges explicitly
            return (
                net.is_loopback
                or net.is_link_local
                or (
                    net.is_private
                    and any(
                        net.subnet_of(rfc)
                        for rfc in (
                            ipaddress.IPv4Network("10.0.0.0/8"),
                            ipaddress.IPv4Network("172.16.0.0/12"),
                            ipaddress.IPv4Network("192.168.0.0/16"),
                        )
                    )
                )
            )
        return net.is_loopback or net.is_link_local or net.is_private

    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    return any(norm.endswith(suffix) for suffix in LAB_SAFE_DOMAIN_SUFFIXES)


def compute_approval_token(engagement: str, action: str, normalized_target: str, scope_sha256: str) -> str:
    """Compute a deterministic HITL approval token bound to engagement, action, target, and scope digest."""
    payload = f"{engagement}|{action}|{normalized_target}|{scope_sha256}".encode("utf-8")
    return "htp-approve-" + hashlib.sha256(payload).hexdigest()[:16]


def _compute_record_hash(record_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(record_without_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_log(audit_log_path: Path) -> tuple[bool, int, str | None]:
    """Verify the full SHA-256 hash chain of `audit.jsonl` from GENESIS."""
    if not audit_log_path.is_file():
        return (False, 0, f"Audit log missing: {audit_log_path}")

    lines = audit_log_path.read_text(encoding="utf-8").splitlines()
    expected_prev = GENESIS_HASH
    count = 0

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return (False, count, f"Line {idx}: invalid JSON ({exc})")

        if not isinstance(record, dict):
            return (False, count, f"Line {idx}: entry is not a JSON object")

        if record.get("seq") != count + 1:
            return (False, count, f"Line {idx}: expected seq {count + 1}, got {record.get('seq')}")

        if record.get("prev_hash") != expected_prev:
            return (False, count, f"Line {idx}: prev_hash mismatch")

        recorded_hash = record.get("hash")
        body = {k: v for k, v in record.items() if k != "hash"}
        recomputed = _compute_record_hash(body)
        if recorded_hash != recomputed:
            return (False, count, f"Line {idx}: hash tampering detected")

        expected_prev = recorded_hash
        count += 1

    return (True, count, None)


class ScopeEnforcer:
    """Enforces Dual-Mode (`client` vs `lab`) engagement rules and records a tamper-evident audit chain."""

    def __init__(self, scope_path: Path, audit_log_path: Path, repo_root: Path | None = None) -> None:
        self.scope_path = scope_path
        self.audit_log_path = audit_log_path
        self.repo_root = repo_root

    def _append_audit(
        self,
        engagement: str,
        mode: str,
        action: str,
        target: str,
        decision: str,
        reason: str,
    ) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        prev_hash = GENESIS_HASH
        seq = 1
        if self.audit_log_path.is_file():
            existing_lines = [ln for ln in self.audit_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if existing_lines:
                last = json.loads(existing_lines[-1])
                prev_hash = last["hash"]
                seq = int(last["seq"]) + 1

        body: dict[str, Any] = {
            "seq": seq,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "engagement": engagement,
            "mode": mode,
            "action": action,
            "target": target,
            "decision": decision,
            "reason": reason,
            "prev_hash": prev_hash,
        }
        body["hash"] = _compute_record_hash(body)
        with self.audit_log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")

    def evaluate(
        self,
        target: str,
        action: str,
        active: bool = False,
        approval_token: str | None = None,
        ai_probe: bool = False,
        now: datetime | None = None,
    ) -> ScopeDecision:
        """Evaluate whether `action` against `target` is allowed, logging the decision."""
        try:
            config, scope_sha256 = load_scope(self.scope_path, self.repo_root)
        except Exception as exc:
            decision = ScopeDecision(
                allowed=False,
                decision="DENY",
                reason=f"Fail-closed: invalid or missing scope ({exc})",
                normalized_target=target,
            )
            self._append_audit("unknown", "invalid", action, target, decision.decision, decision.reason)
            return decision

        engagement = config["engagement"]
        mode = config["mode"]
        ai_policy = config["ai_policy"]

        if ai_policy.get("air_gap") is True and ai_policy.get("allow_cloud_fallback") is True:
            decision = ScopeDecision(
                allowed=False,
                decision="DENY",
                reason="Fail-closed: contradictory ai_policy (air_gap=true and allow_cloud_fallback=true)",
                normalized_target=target,
            )
            self._append_audit(engagement, mode, action, target, decision.decision, decision.reason)
            return decision

        expires_dt: datetime | None = None
        expires_raw = config.get("expires_at")
        if expires_raw is not None:
            try:
                expires_dt = parse_iso8601_utc(str(expires_raw))
            except ValueError as exc:
                decision = ScopeDecision(
                    allowed=False,
                    decision="DENY",
                    reason=f"Fail-closed: unparseable expires_at '{expires_raw}' ({exc})",
                    normalized_target=target,
                )
                self._append_audit(engagement, mode, action, target, decision.decision, decision.reason)
                return decision

        try:
            norm_target = normalize_target(target)
        except ValueError as exc:
            decision = ScopeDecision(
                allowed=False,
                decision="DENY",
                reason=f"Invalid target '{target}': {exc}",
                normalized_target=target,
            )
            self._append_audit(engagement, mode, action, target, decision.decision, decision.reason)
            return decision

        if expires_dt is not None and active:
            if now is None:
                current_now = datetime.now(timezone.utc)
            elif now.tzinfo is None:
                current_now = now.replace(tzinfo=timezone.utc)
            else:
                current_now = now.astimezone(timezone.utc)
            if current_now >= expires_dt:
                decision = ScopeDecision(
                    allowed=False,
                    decision="DENY",
                    reason=f"Engagement expired at {expires_dt.isoformat()}",
                    normalized_target=norm_target,
                )
                self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
                return decision

        excludes = config["scope"]["exclude"]
        includes = config["scope"]["include"]

        for ex in excludes:
            if _matches_rule(norm_target, ex):
                decision = ScopeDecision(
                    allowed=False,
                    decision="DENY",
                    reason=f"Target '{norm_target}' matched exclude rule '{ex}'",
                    normalized_target=norm_target,
                )
                self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
                return decision

        if not any(_matches_rule(norm_target, inc) for inc in includes):
            decision = ScopeDecision(
                allowed=False,
                decision="DENY",
                reason=f"Target '{norm_target}' is outside scope.include",
                normalized_target=norm_target,
            )
            self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
            return decision

        if ai_probe and ai_policy.get("air_gap") is True and not is_loopback_target(norm_target):
            decision = ScopeDecision(
                allowed=False,
                decision="DENY",
                reason=(
                    f"Air-gap lock active: AI probe cannot target non-loopback endpoint '{norm_target}'. "
                    "Use a loopback endpoint (127.0.0.0/8, ::1, localhost) or disable air_gap with explicit authorization."
                ),
                normalized_target=norm_target,
            )
            self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
            return decision

        if mode == "lab" and active and not is_lab_safe_target(norm_target):
            decision = ScopeDecision(
                allowed=False,
                decision="DENY",
                reason=(
                    f"Lab mode blocks active probing against non-RFC1918/non-local target '{norm_target}'. "
                    "Switch to 'client' mode with explicit HITL approval for authorized external targets."
                ),
                normalized_target=norm_target,
            )
            self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
            return decision

        if mode == "client" and active:
            expected_token = compute_approval_token(engagement, action, norm_target, scope_sha256)
            if approval_token != expected_token:
                decision = ScopeDecision(
                    allowed=False,
                    decision="REQUIRE_APPROVAL",
                    reason=(
                        f"Client mode requires explicit HITL approval_token for active '{action}' on '{norm_target}'"
                    ),
                    normalized_target=norm_target,
                    approval_token_hint=expected_token,
                )
                self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
                return decision

        decision = ScopeDecision(
            allowed=True,
            decision="ALLOW",
            reason=f"Allowed under '{mode}' mode for engagement '{engagement}'",
            normalized_target=norm_target,
        )
        self._append_audit(engagement, mode, action, norm_target, decision.decision, decision.reason)
        return decision
