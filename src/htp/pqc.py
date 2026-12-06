"""Mandatory Quantum-First Post-Quantum Cryptography (PQC) engine (`htp-pqc`) for Hack the Planet OS."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import click
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__
from htp.manifests import find_repo_root, load_manifest

console = Console()

_DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9_./-]+$")
_ALLOWED_SSH_MACS = ("hmac-sha2-512-etm@openssh.com",)

_PROFILE_TUNING: dict[str, dict[str, int]] = {
    "workstation": {
        "pbkdf_memory_kb": 1048576,
        "pbkdf_parallel": 4,
        "iter_time_ms": 4000,
    },
    "iot-nano": {
        "pbkdf_memory_kb": 262144,
        "pbkdf_parallel": 2,
        "iter_time_ms": 2000,
    },
}


def get_pqc_policy(repo_root: Path | None = None) -> dict[str, Any]:
    """Load the immutable Quantum-First PQC policy manifest (`manifests/pqc-crypto.yaml`)."""
    root = repo_root or find_repo_root()
    data = load_manifest("pqc-crypto.yaml", root)
    if data.get("allow_downgrade") is not False:
        raise ValueError("manifests/pqc-crypto.yaml must enforce allow_downgrade: false")
    ear = data.get("encryption_at_rest") or {}
    if ear.get("required") is not True or ear.get("allow_unencrypted_install") is not False:
        raise ValueError("manifests/pqc-crypto.yaml must require encryption and disallow unencrypted installs")
    return {
        "version": data.get("version", __version__),
        "policy_name": "htp-os-quantum-first-pqc",
        "allow_downgrade": False,
        "arches": list(data.get("arches", [])),
        "encryption_at_rest": dict(ear),
        "transport_and_signing": dict(data.get("transport_and_signing", {})),
        "forbidden_legacy_algorithms": list(data.get("forbidden_legacy_algorithms", [])),
        "groups": dict(data.get("groups", {})),
        "etc_configs": dict(data.get("etc_configs", {})),
    }


def _policy_sets(policy: dict[str, Any]) -> dict[str, Any]:
    ear = policy["encryption_at_rest"]
    ts = policy["transport_and_signing"]
    return {
        "luks_format": str(ear["luks_format"]).strip().lower(),
        "allowed_ciphers": {str(c).strip().lower() for c in ear["allowed_ciphers"]},
        "min_xts_key_bits": int(ear["min_xts_key_bits"]),
        "hash": str(ear["hash"]).strip().lower(),
        "kdf": str(ear["kdf"]).strip().lower(),
        "kem_wrapping": str(ear["kem_wrapping"]).strip(),
        "ssh_kex": {str(k).strip() for k in ts["ssh_kex"]},
        "ssh_ciphers": {str(c).strip() for c in ts["ssh_ciphers"]},
        "tls_min_protocol": str(ts["tls_min_protocol"]).strip(),
        "tls_groups": {str(g).strip() for g in ts["tls_groups"]},
        "tls_ciphersuites": {str(s).strip() for s in ts["tls_ciphersuites"]},
        "forbidden": {str(f).strip().lower() for f in policy["forbidden_legacy_algorithms"]},
    }


def validate_crypto_config(
    format: str = "luks2",
    cipher: str = "aes-xts-plain64",
    key_size: int = 512,
    kdf: str = "argon2id",
    hash: str = "sha512",
    kex: str | None = None,
    tls_min: str | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Validate cryptographic settings against the Quantum-First zero-downgrade PQC policy."""
    policy = get_pqc_policy(repo_root)
    rules = _policy_sets(policy)
    violations: list[str] = []

    fmt_norm = str(format or "").strip().lower()
    cipher_norm = str(cipher or "").strip().lower()
    kdf_norm = str(kdf or "").strip().lower()
    hash_norm = str(hash or "").strip().lower()

    if fmt_norm != rules["luks_format"]:
        violations.append(
            f"DOWNGRADE_BLOCKED: format '{format}' rejected; mandatory LUKS format is '{rules['luks_format']}'."
        )

    if cipher_norm not in rules["allowed_ciphers"] or any(
        bad in cipher_norm for bad in ("aes-128", "3des", "rc4", "des", "cbc", "ecb", "null", "none", "unencrypted")
    ):
        allowed_str = ", ".join(sorted(rules["allowed_ciphers"]))
        violations.append(
            f"DOWNGRADE_BLOCKED: cipher '{cipher}' rejected; allowed 256-bit XTS ciphers: {allowed_str}."
        )

    try:
        bits = int(key_size)
    except (TypeError, ValueError):
        bits = 0
    if bits < rules["min_xts_key_bits"]:
        violations.append(
            f"DOWNGRADE_BLOCKED: key-size {key_size} bits rejected; minimum XTS key size is {rules['min_xts_key_bits']} bits."
        )

    if kdf_norm != rules["kdf"]:
        violations.append(
            f"DOWNGRADE_BLOCKED: KDF '{kdf}' rejected; mandatory KDF is '{rules['kdf']}'."
        )

    if hash_norm != rules["hash"]:
        violations.append(
            f"DOWNGRADE_BLOCKED: hash '{hash}' rejected; mandatory hash is '{rules['hash']}'."
        )

    kex_list: list[str] = []
    if kex is not None:
        kex_list = [tok.strip() for tok in str(kex).split(",") if tok.strip()]
        if not kex_list:
            violations.append("DOWNGRADE_BLOCKED: empty SSH KEX list rejected; PQC hybrid KEX is mandatory.")
        for alg in kex_list:
            if alg not in rules["ssh_kex"]:
                violations.append(
                    f"DOWNGRADE_BLOCKED: SSH KEX '{alg}' rejected; only PQC/hybrid KEX allowed: {', '.join(sorted(rules['ssh_kex']))}."
                )

    tls_norm: str | None = None
    if tls_min is not None:
        tls_raw = str(tls_min).strip()
        tls_norm = tls_raw
        if tls_raw.lower() != rules["tls_min_protocol"].lower():
            violations.append(
                f"DOWNGRADE_BLOCKED: TLS min protocol '{tls_min}' rejected; mandatory minimum is '{rules['tls_min_protocol']}'."
            )

    return {
        "version": __version__,
        "compliant": len(violations) == 0,
        "status": "COMPLIANT" if not violations else "DOWNGRADE_BLOCKED",
        "allow_downgrade": False,
        "violations": violations,
        "checked": {
            "format": fmt_norm,
            "cipher": cipher_norm,
            "key_size": bits,
            "kdf": kdf_norm,
            "hash": hash_norm,
            "kex": kex_list,
            "tls_min": tls_norm,
        },
    }


def render_luks2_pqc_plan(
    device: str,
    profile: str = "workstation",
    dry_run: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Render a strictly read-only LUKS2 + Argon2id + ML-KEM-1024 provisioning plan for `device`."""
    _ = dry_run  # Strictly read-only planner; host block devices are never mutated.
    clean_dev = str(device or "").strip()
    if not _DEVICE_RE.match(clean_dev) or ".." in clean_dev:
        raise click.ClickException(
            f"Invalid target block device '{device}'. Expected canonical /dev/... path without '..'."
        )
    if profile not in _PROFILE_TUNING:
        raise click.ClickException(
            f"Unsupported profile '{profile}'. Expected one of: {', '.join(sorted(_PROFILE_TUNING))}."
        )

    policy = get_pqc_policy(repo_root)
    ear = policy["encryption_at_rest"]
    tuning = _PROFILE_TUNING[profile]

    luks_type = str(ear["luks_format"])
    cipher = str(ear["allowed_ciphers"][0])
    key_bits = int(ear["min_xts_key_bits"])
    hash_alg = str(ear["hash"])
    kdf_alg = str(ear["kdf"])
    kem_alg = str(ear["kem_wrapping"])

    cryptsetup_cmd = (
        f"cryptsetup luksFormat --type {luks_type} --cipher {cipher} "
        f"--key-size {key_bits} --hash {hash_alg} --pbkdf {kdf_alg} "
        f"--pbkdf-memory {tuning['pbkdf_memory_kb']} --pbkdf-parallel {tuning['pbkdf_parallel']} "
        f"--iter-time {tuning['iter_time_ms']} --use-random {clean_dev}"
    )

    steps = [
        {
            "step": 1,
            "name": "Generate ephemeral high-entropy volume keyfile in tmpfs",
            "command": "install -d -m 0700 /run/htp-pqc && head -c 64 /dev/urandom > /run/htp-pqc/root.key && chmod 0400 /run/htp-pqc/root.key",
        },
        {
            "step": 2,
            "name": "Format block device with mandatory LUKS2 AES-256-XTS-512 + Argon2id + SHA-512",
            "command": f"{cryptsetup_cmd} --key-file /run/htp-pqc/root.key",
        },
        {
            "step": 3,
            "name": f"Wrap LUKS2 volume keyfile with {kem_alg} post-quantum KEM encapsulation",
            "command": (
                "openssl pkeyutl -encap -pubin -inkey /etc/htp-os/keys/operator-mlkem1024.pub "
                "-out /etc/htp-os/keys/root.kem.ct -secret /run/htp-pqc/kem.shared && "
                "openssl kdf -keylen 32 -kdfopt digest:SHA512 -kdfopt key:$(xxd -p -c 64 /run/htp-pqc/kem.shared) "
                "-kdfopt info:htp-os-luks2-mlkem1024 HKDF > /run/htp-pqc/wrap.key && "
                "openssl enc -aes-256-gcm -K $(cat /run/htp-pqc/wrap.key) -iv $(openssl rand -hex 12) "
                "-in /run/htp-pqc/root.key -out /etc/htp-os/keys/root.key.enc && "
                "shred -u /run/htp-pqc/root.key /run/htp-pqc/kem.shared /run/htp-pqc/wrap.key"
            ),
        },
        {
            "step": 4,
            "name": "Bind encrypted swap and UEFI systemd-boot + kernelstub initramfs unlock",
            "command": (
                f"echo 'cryptroot UUID=<LUKS_UUID> none luks,discard' >> /etc/crypttab && "
                f"echo 'cryptswap /dev/nvme0n1p4 /dev/urandom swap,cipher={cipher},size={key_bits},hash={hash_alg}' >> /etc/crypttab && "
                "update-initramfs -u -k all && kernelstub"
            ),
        },
    ]

    return {
        "version": __version__,
        "read_only": True,
        "dry_run": True,
        "executed": False,
        "allow_downgrade": False,
        "device": clean_dev,
        "profile": profile,
        "luks_format": luks_type,
        "cipher": cipher,
        "key_size": key_bits,
        "hash": hash_alg,
        "kdf": kdf_alg,
        "kem_wrapping": kem_alg,
        "encrypted_swap_required": bool(ear["encrypted_swap_required"]),
        "bootloader": "systemd-boot+kernelstub",
        "tuning": tuning,
        "cryptsetup_command": cryptsetup_cmd,
        "steps": steps,
    }


def _parse_kv_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def _parse_ssh_directives(path: Path) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key = parts[0].strip().lower()
        vals = [item.strip() for item in parts[1].split(",") if item.strip()]
        directives[key] = vals
    return directives


def _parse_openssl_cnf(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("[") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip().lower()] = val.strip()
    return values


def _audit_ssh_file(rel: str, path: Path, rules: dict[str, Any], required: bool) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        if required:
            msg = f"MISSING_CONFIG: {rel}"
            return {"file": rel, "status": "missing", "compliant": False, "details": msg}, [msg]
        return {"file": rel, "status": "not_present", "compliant": True, "details": "Optional client config absent."}, []

    directives = _parse_ssh_directives(path)
    file_findings: list[str] = []

    kex_vals = directives.get("kexalgorithms", [])
    if not kex_vals:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} missing PQC KexAlgorithms directive.")
    else:
        for alg in kex_vals:
            if alg not in rules["ssh_kex"]:
                file_findings.append(f"DOWNGRADE_DETECTED: {rel} permits non-PQC KexAlgorithms entry '{alg}'.")

    cipher_vals = directives.get("ciphers", [])
    if not cipher_vals:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} missing 256-bit PQC Ciphers directive.")
    else:
        for cip in cipher_vals:
            if cip not in rules["ssh_ciphers"]:
                file_findings.append(f"DOWNGRADE_DETECTED: {rel} permits weak or disallowed cipher '{cip}'.")

    mac_vals = directives.get("macs", [])
    if not mac_vals:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} missing strong MACs directive.")
    else:
        for mac in mac_vals:
            if mac not in _ALLOWED_SSH_MACS:
                file_findings.append(f"DOWNGRADE_DETECTED: {rel} permits weak MAC '{mac}'.")

    ok = len(file_findings) == 0
    return {
        "file": rel,
        "status": "compliant" if ok else "non_compliant",
        "compliant": ok,
        "details": "PQC-only SSH KEX, 256-bit AEAD ciphers, and SHA-512 ETM MAC enforced." if ok else "; ".join(file_findings),
    }, file_findings


def _audit_kv_file(
    rel: str,
    path: Path,
    expected_exact: dict[str, str],
    cipher_key: str,
    key_size_key: str,
    rules: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        msg = f"MISSING_CONFIG: {rel}"
        return {"file": rel, "status": "missing", "compliant": False, "details": msg}, [msg]

    kv = _parse_kv_env(path)
    file_findings: list[str] = []
    for k, expected in expected_exact.items():
        actual = kv.get(k)
        if actual != expected:
            file_findings.append(f"DOWNGRADE_DETECTED: {rel} has {k}='{actual}' (expected '{expected}').")

    cipher_val = kv.get(cipher_key, "").lower()
    if cipher_val not in rules["allowed_ciphers"]:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} has {cipher_key}='{kv.get(cipher_key)}' (disallowed cipher).")

    try:
        bits = int(kv.get(key_size_key, "0"))
    except ValueError:
        bits = 0
    if bits < rules["min_xts_key_bits"]:
        file_findings.append(
            f"DOWNGRADE_DETECTED: {rel} has {key_size_key}='{kv.get(key_size_key)}' (< {rules['min_xts_key_bits']} bits)."
        )

    ok = len(file_findings) == 0
    return {
        "file": rel,
        "status": "compliant" if ok else "non_compliant",
        "compliant": ok,
        "details": "All mandatory LUKS2 + Argon2id + ML-KEM-1024 variables enforced." if ok else "; ".join(file_findings),
    }, file_findings


def _audit_policy_yaml(rel: str, path: Path, rules: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        msg = f"MISSING_CONFIG: {rel}"
        return {"file": rel, "status": "missing", "compliant": False, "details": msg}, [msg]

    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        msg = f"INVALID_CONFIG: {rel} YAML parse error: {exc}"
        return {"file": rel, "status": "non_compliant", "compliant": False, "details": msg}, [msg]

    if not isinstance(doc, dict):
        msg = f"INVALID_CONFIG: {rel} must be a YAML mapping."
        return {"file": rel, "status": "non_compliant", "compliant": False, "details": msg}, [msg]

    file_findings: list[str] = []
    if doc.get("allow_downgrade") is not False:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} allow_downgrade is not false.")
    ear = doc.get("encryption_at_rest") or {}
    if ear.get("required") is not True:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} encryption_at_rest.required is not true.")
    if ear.get("allow_unencrypted_install") is not False:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} allow_unencrypted_install is not false.")
    if str(ear.get("luks_format", "")).lower() != rules["luks_format"]:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} luks_format '{ear.get('luks_format')}' != '{rules['luks_format']}'.")
    if int(ear.get("min_xts_key_bits") or 0) < rules["min_xts_key_bits"]:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} min_xts_key_bits < {rules['min_xts_key_bits']}.")
    if str(ear.get("kdf", "")).lower() != rules["kdf"]:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} kdf '{ear.get('kdf')}' != '{rules['kdf']}'.")
    if str(ear.get("hash", "")).lower() != rules["hash"]:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} hash '{ear.get('hash')}' != '{rules['hash']}'.")
    if str(ear.get("kem_wrapping", "")) != rules["kem_wrapping"]:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} kem_wrapping '{ear.get('kem_wrapping')}' != '{rules['kem_wrapping']}'.")
    ts = doc.get("transport_and_signing") or {}
    if str(ts.get("tls_min_protocol", "")).lower() != rules["tls_min_protocol"].lower():
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} tls_min_protocol != '{rules['tls_min_protocol']}'.")

    ok = len(file_findings) == 0
    return {
        "file": rel,
        "status": "compliant" if ok else "non_compliant",
        "compliant": ok,
        "details": "Immutable PQC policy verified." if ok else "; ".join(file_findings),
    }, file_findings


def _audit_openssl_cnf(rel: str, path: Path, rules: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        msg = f"MISSING_CONFIG: {rel}"
        return {"file": rel, "status": "missing", "compliant": False, "details": msg}, [msg]

    kv = _parse_openssl_cnf(path)
    file_findings: list[str] = []

    min_proto = kv.get("minprotocol", "")
    if min_proto.lower() != rules["tls_min_protocol"].lower():
        file_findings.append(
            f"DOWNGRADE_DETECTED: {rel} MinProtocol='{min_proto}' (expected '{rules['tls_min_protocol']}')."
        )

    groups_raw = kv.get("groups", "")
    groups = [g.strip() for g in groups_raw.split(":") if g.strip()]
    if not groups:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} missing PQC ML-KEM Groups.")
    else:
        for grp in groups:
            if grp not in rules["tls_groups"]:
                file_findings.append(f"DOWNGRADE_DETECTED: {rel} permits non-PQC TLS Group '{grp}'.")

    suites_raw = kv.get("ciphersuites", "")
    suites = [s.strip() for s in suites_raw.split(":") if s.strip()]
    if not suites:
        file_findings.append(f"DOWNGRADE_DETECTED: {rel} missing 256-bit TLS 1.3 Ciphersuites.")
    else:
        for suite in suites:
            if suite not in rules["tls_ciphersuites"]:
                file_findings.append(f"DOWNGRADE_DETECTED: {rel} permits weak TLS Ciphersuite '{suite}'.")

    ok = len(file_findings) == 0
    return {
        "file": rel,
        "status": "compliant" if ok else "non_compliant",
        "compliant": ok,
        "details": "TLS 1.3 + ML-KEM Groups + 256-bit Ciphersuites enforced." if ok else "; ".join(file_findings),
    }, file_findings


def _audit_crypttab(rel: str, path: Path, rules: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    if not path.is_file():
        return {
            "file": rel,
            "status": "not_present",
            "compliant": True,
            "details": "etc/crypttab not present in staged root (generated at install time).",
        }, []

    file_findings: list[str] = []
    entries_checked = 0
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        entries_checked += 1
        parts = line.split()
        if len(parts) < 4:
            file_findings.append(f"DOWNGRADE_DETECTED: {rel}:{lineno} malformed crypttab entry missing options.")
            continue
        opts_raw = parts[3].lower()
        opts = [opt.strip() for opt in opts_raw.split(",") if opt.strip()]

        for weak in ("luks1", "aes-128", "3des", "rc4", "pbkdf2", "sha1", "md5", "unencrypted"):
            if weak in opts_raw:
                file_findings.append(f"DOWNGRADE_DETECTED: {rel}:{lineno} contains forbidden legacy setting '{weak}'.")

        size_match = re.search(r"size=(\d+)", opts_raw)
        if size_match and int(size_match.group(1)) < rules["min_xts_key_bits"]:
            file_findings.append(
                f"DOWNGRADE_DETECTED: {rel}:{lineno} key size={size_match.group(1)} < {rules['min_xts_key_bits']}."
            )

        has_luks = "luks" in opts or "luks2" in opts
        is_encrypted_swap = (
            "swap" in opts
            and any(f"cipher={c}" in opts_raw for c in rules["allowed_ciphers"])
            and bool(size_match and int(size_match.group(1)) >= rules["min_xts_key_bits"])
        )
        if not (has_luks or is_encrypted_swap):
            file_findings.append(
                f"DOWNGRADE_DETECTED: {rel}:{lineno} entry '{parts[0]}' does not enforce LUKS2 or 512-bit XTS encrypted swap."
            )

    ok = len(file_findings) == 0
    return {
        "file": rel,
        "status": "compliant" if ok else "non_compliant",
        "compliant": ok,
        "details": f"Inspected {entries_checked} crypttab entries; zero downgrades." if ok else "; ".join(file_findings),
    }, file_findings


def audit_pqc_posture(root: Path = Path("/"), repo_root: Path | None = None) -> dict[str, Any]:
    """Inspect a host or staged root's `/etc` PQC configuration for missing configs or downgrades."""
    target_root = Path(root).expanduser().resolve()
    policy = get_pqc_policy(repo_root)
    rules = _policy_sets(policy)

    checks: list[dict[str, Any]] = []
    findings: list[str] = []

    check_results = [
        _audit_policy_yaml("etc/htp-os/pqc-policy.yaml", target_root / "etc/htp-os/pqc-policy.yaml", rules),
        _audit_kv_file(
            "etc/htp-os/luks-pqc.conf",
            target_root / "etc/htp-os/luks-pqc.conf",
            {
                "ALLOW_DOWNGRADE": "0",
                "REQUIRE_ENCRYPTION": "1",
                "ALLOW_UNENCRYPTED_INSTALL": "0",
                "LUKS_FORMAT": "luks2",
                "LUKS_HASH": "sha512",
                "LUKS_KDF": "argon2id",
                "PQC_KEM_WRAPPING": "ML-KEM-1024",
            },
            "LUKS_CIPHER",
            "LUKS_KEY_SIZE",
            rules,
        ),
        _audit_kv_file(
            "etc/htp-os/installer-encryption.env",
            target_root / "etc/htp-os/installer-encryption.env",
            {
                "HTP_REQUIRE_ENCRYPTION": "1",
                "HTP_ALLOW_UNENCRYPTED": "0",
                "HTP_ALLOW_DOWNGRADE": "0",
                "HTP_LUKS_TYPE": "luks2",
                "HTP_LUKS_HASH": "sha512",
                "HTP_LUKS_PBKDF": "argon2id",
                "HTP_PQC_KEM": "ML-KEM-1024",
            },
            "HTP_LUKS_CIPHER",
            "HTP_LUKS_KEY_SIZE",
            rules,
        ),
        _audit_ssh_file(
            "etc/ssh/sshd_config.d/00-htp-pqc.conf",
            target_root / "etc/ssh/sshd_config.d/00-htp-pqc.conf",
            rules,
            required=True,
        ),
        _audit_ssh_file(
            "etc/ssh/ssh_config.d/00-htp-pqc.conf",
            target_root / "etc/ssh/ssh_config.d/00-htp-pqc.conf",
            rules,
            required=False,
        ),
        _audit_openssl_cnf("etc/ssl/htp-pqc-openssl.cnf", target_root / "etc/ssl/htp-pqc-openssl.cnf", rules),
        _audit_crypttab("etc/crypttab", target_root / "etc/crypttab", rules),
    ]

    for chk, errs in check_results:
        checks.append(chk)
        findings.extend(errs)

    compliant = len(findings) == 0
    return {
        "version": __version__,
        "root": str(target_root),
        "compliant": compliant,
        "status": "COMPLIANT" if compliant else "NON_COMPLIANT",
        "allow_downgrade": False,
        "checks": checks,
        "findings": findings,
        "finding_count": len(findings),
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-pqc")
def cli() -> None:
    """Hack the Planet OS Mandatory Quantum-First Post-Quantum Cryptography engine."""


@cli.command("policy")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_policy(as_json: bool) -> None:
    """Display the immutable Quantum-First PQC policy (zero downgrade)."""
    policy = get_pqc_policy()
    if as_json:
        click.echo(json.dumps(policy, indent=2))
        return

    ear = policy["encryption_at_rest"]
    ts = policy["transport_and_signing"]
    table = Table(title=f"Hack the Planet OS Quantum-First PQC Policy (v{__version__})")
    table.add_column("Domain", style="cyan")
    table.add_column("Enforced Requirement")
    table.add_row("Allow Downgrade", "false (IMMUTABLE)")
    table.add_row("Encryption at Rest", f"Mandatory {ear['luks_format'].upper()} ({', '.join(ear['allowed_ciphers'])}, {ear['min_xts_key_bits']}-bit XTS)")
    table.add_row("KDF & Hash", f"{ear['kdf']} + {ear['hash']}")
    table.add_row("PQC Key Wrapping", str(ear["kem_wrapping"]))
    table.add_row("SSH KEX (PQC-only)", ", ".join(ts["ssh_kex"]))
    table.add_row("TLS Minimum & Groups", f"{ts['tls_min_protocol']} ({', '.join(ts['tls_groups'])})")
    table.add_row("VPN & Signing", f"{ts['vpn_pq_psk']} | {', '.join(ts['signing'])}")
    console.print(table)


@cli.command("validate-config")
@click.option("--format", "fmt", required=True, help="Disk encryption format (must be luks2).")
@click.option("--cipher", required=True, help="Block cipher (e.g. aes-xts-plain64).")
@click.option("--key-size", type=int, required=True, help="XTS key size in bits (minimum 512).")
@click.option("--kdf", required=True, help="Key derivation function (must be argon2id).")
@click.option("--hash", "hash_alg", required=True, help="Digest algorithm (must be sha512).")
@click.option("--kex", default=None, help="Optional SSH KEX algorithm(s) to validate.")
@click.option("--tls-min", default=None, help="Optional minimum TLS protocol version (must be TLSv1.3).")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_validate_config(
    fmt: str,
    cipher: str,
    key_size: int,
    kdf: str,
    hash_alg: str,
    kex: str | None,
    tls_min: str | None,
    as_json: bool,
) -> None:
    """Validate cryptographic parameters against zero-downgrade PQC policy (exit 2 if blocked)."""
    result = validate_crypto_config(
        format=fmt,
        cipher=cipher,
        key_size=key_size,
        kdf=kdf,
        hash=hash_alg,
        kex=kex,
        tls_min=tls_min,
    )
    if as_json:
        click.echo(json.dumps(result, indent=2))
    else:
        if result["compliant"]:
            console.print(Panel("[bold green]COMPLIANT[/bold green] — All parameters satisfy Mandatory Quantum-First PQC policy.", title="htp-pqc validate-config", border_style="green"))
        else:
            body = "\n".join(f"- {v}" for v in result["violations"])
            console.print(Panel(f"[bold red]DOWNGRADE_BLOCKED[/bold red]\n{body}", title="htp-pqc validate-config", border_style="red"))

    if not result["compliant"]:
        sys.exit(2)


@cli.command("luks-plan")
@click.option("--device", required=True, help="Target block device path (e.g. /dev/nvme0n1p3).")
@click.option("--profile", type=click.Choice(["workstation", "iot-nano"]), default="workstation", show_default=True)
@click.option("--dry-run", is_flag=True, default=True, help="Read-only plan preview (never modifies host disks).")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_luks_plan(device: str, profile: str, dry_run: bool, as_json: bool) -> None:
    """Render a read-only LUKS2 AES-256-XTS-512 + Argon2id + ML-KEM-1024 provisioning plan."""
    plan = render_luks2_pqc_plan(device=device, profile=profile, dry_run=dry_run)
    if as_json:
        click.echo(json.dumps(plan, indent=2))
        return

    console.print(
        Panel(
            f"[bold cyan]Device:[/bold cyan] {plan['device']} ({plan['profile']})\n"
            f"[bold cyan]Mode:[/bold cyan] Read-Only Plan (executed=false, allow_downgrade=false)\n"
            f"[bold cyan]Command:[/bold cyan] {plan['cryptsetup_command']}",
            title=f"LUKS2 + {plan['kem_wrapping']} Plan",
            border_style="cyan",
        )
    )
    for step in plan["steps"]:
        console.print(f"  {step['step']}. [bold]{step['name']}[/bold]\n     [dim]{step['command']}[/dim]")


@cli.command("audit")
@click.option("--root", type=click.Path(file_okay=False, path_type=Path), default=Path("/"), show_default=True, help="Root filesystem or staged target directory to audit.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_audit(root: Path, as_json: bool) -> None:
    """Audit host or staged `/etc` PQC configurations for compliance and downgrades."""
    result = audit_pqc_posture(root=root)
    if as_json:
        click.echo(json.dumps(result, indent=2))
    else:
        table = Table(title=f"htp-pqc Posture Audit: {result['root']} [{result['status']}]")
        table.add_column("File", style="cyan")
        table.add_column("Status")
        table.add_column("Details")
        for chk in result["checks"]:
            style = "green" if chk["compliant"] else "red"
            table.add_row(chk["file"], f"[{style}]{chk['status']}[/{style}]", chk["details"])
        console.print(table)

    if not result["compliant"]:
        sys.exit(1)


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
