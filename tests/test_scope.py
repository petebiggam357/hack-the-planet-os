"""Tests for Dual-Mode ScopeEnforcer, target normalization, and tamper-evident audit chain."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from htp import __version__
from htp.scope import (
    ScopeEnforcer,
    compute_approval_token,
    is_lab_safe_target,
    load_scope,
    normalize_target,
    verify_audit_log,
)


def _write_scope(path: Path, mode: str, include: list[str], exclude: list[str] | None = None) -> None:
    data = {
        "engagement": "test-eng",
        "version": __version__,
        "mode": mode,
        "created_at": "2026-12-06T12:00:00+00:00",
        "operator": "tester",
        "notes": "unit test",
        "scope": {
            "include": include,
            "exclude": exclude or [],
        },
        "ai_policy": {
            "air_gap": True,
            "allow_cloud_fallback": False,
        },
        "limits": {
            "max_rate_pps": 500,
        },
    }
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def test_normalize_target_variants() -> None:
    assert normalize_target("10.10.10.5") == "10.10.10.5"
    assert normalize_target("10.10.0.0/24") == "10.10.0.0/24"
    assert normalize_target("https://Admin@App.Target.COM:8443/api/v1") == "app.target.com"
    assert normalize_target("api.target.com:8080") == "api.target.com"
    assert normalize_target("API.TARGET.COM.") == "api.target.com"


def test_lab_safe_target_classification() -> None:
    assert is_lab_safe_target("127.0.0.1") is True
    assert is_lab_safe_target("10.10.11.25") is True
    assert is_lab_safe_target("172.16.5.0/24") is True
    assert is_lab_safe_target("192.168.1.50") is True
    assert is_lab_safe_target("localhost") is True
    assert is_lab_safe_target("box.htb") is True
    assert is_lab_safe_target("rag.lab") is True
    assert is_lab_safe_target("8.8.8.8") is False
    assert is_lab_safe_target("1.1.1.0/24") is False
    assert is_lab_safe_target("example.com") is False


def test_fail_closed_when_scope_missing(tmp_path: Path) -> None:
    enforcer = ScopeEnforcer(tmp_path / "missing.yaml", tmp_path / "audit.jsonl")
    res = enforcer.evaluate("10.10.10.1", "nmap_tcp_fast", active=True)
    assert res.allowed is False
    assert res.decision == "DENY"


def test_exclude_overrides_include(tmp_path: Path) -> None:
    scope_path = tmp_path / "scope.yaml"
    audit_path = tmp_path / "audit.jsonl"
    _write_scope(scope_path, "lab", include=["10.10.0.0/16", "*.corp.lab"], exclude=["10.10.99.0/24", "dc01.corp.lab"])

    enforcer = ScopeEnforcer(scope_path, audit_path)
    assert enforcer.evaluate("10.10.1.5", "scan", active=True).allowed is True
    assert enforcer.evaluate("10.10.99.5", "scan", active=True).allowed is False
    assert enforcer.evaluate("app.corp.lab", "scan", active=True).allowed is True
    assert enforcer.evaluate("dc01.corp.lab", "scan", active=True).allowed is False


def test_lab_mode_blocks_public_active_probes(tmp_path: Path) -> None:
    scope_path = tmp_path / "scope.yaml"
    audit_path = tmp_path / "audit.jsonl"
    _write_scope(scope_path, "lab", include=["93.184.216.34", "example.com", "10.10.10.0/24"])

    enforcer = ScopeEnforcer(scope_path, audit_path)
    # Passive check is allowed because it's listed, active probe against public target is hard-blocked in lab mode
    assert enforcer.evaluate("example.com", "scope_check", active=False).allowed is True
    res_pub = enforcer.evaluate("example.com", "nmap_tcp_fast", active=True)
    assert res_pub.allowed is False
    assert res_pub.decision == "DENY"
    res_ip = enforcer.evaluate("93.184.216.34", "nmap_tcp_fast", active=True)
    assert res_ip.allowed is False
    assert enforcer.evaluate("10.10.10.5", "nmap_tcp_fast", active=True).allowed is True


def test_client_mode_requires_valid_hitl_approval_token(tmp_path: Path) -> None:
    scope_path = tmp_path / "scope.yaml"
    audit_path = tmp_path / "audit.jsonl"
    _write_scope(scope_path, "client", include=["https://app.acme.example", "203.0.113.0/24"])
    cfg, sha = load_scope(scope_path)

    enforcer = ScopeEnforcer(scope_path, audit_path)
    passive = enforcer.evaluate("https://app.acme.example/login", "nmap_tcp_fast", active=False)
    assert passive.allowed is True

    need_tok = enforcer.evaluate("https://app.acme.example/login", "nmap_tcp_fast", active=True)
    assert need_tok.allowed is False
    assert need_tok.decision == "REQUIRE_APPROVAL"
    assert need_tok.approval_token_hint is not None

    expected = compute_approval_token(cfg["engagement"], "nmap_tcp_fast", "app.acme.example", sha)
    assert need_tok.approval_token_hint == expected

    bad_tok = enforcer.evaluate("app.acme.example", "nmap_tcp_fast", active=True, approval_token="htp-approve-wrong")
    assert bad_tok.allowed is False
    assert bad_tok.decision == "REQUIRE_APPROVAL"

    ok_tok = enforcer.evaluate("app.acme.example", "nmap_tcp_fast", active=True, approval_token=expected)
    assert ok_tok.allowed is True
    assert ok_tok.decision == "ALLOW"


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    scope_path = tmp_path / "scope.yaml"
    audit_path = tmp_path / "audit.jsonl"
    _write_scope(scope_path, "lab", include=["192.168.50.0/24"])

    enforcer = ScopeEnforcer(scope_path, audit_path)
    enforcer.evaluate("192.168.50.10", "scan1", active=True)
    enforcer.evaluate("192.168.50.11", "scan2", active=True)
    enforcer.evaluate("8.8.8.8", "scan3", active=True)

    valid, count, err = verify_audit_log(audit_path)
    assert valid is True
    assert count == 3
    assert err is None

    # Tamper with line 2 decision
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    rec2 = json.loads(lines[1])
    rec2["decision"] = "TAMPERED"
    lines[1] = json.dumps(rec2)
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    valid2, _, err2 = verify_audit_log(audit_path)
    assert valid2 is False
    assert err2 is not None and "tampering" in err2.lower()
