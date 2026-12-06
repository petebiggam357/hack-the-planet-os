"""Tests for Mandatory Quantum-First Post-Quantum Cryptography (`htp-pqc`), templates, hook, and KB."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from click.testing import CliRunner
import pytest
import yaml

from htp import __version__
from htp.kb import CATEGORIES, get_entry, init_kb, search_kb
from htp.manifests import find_repo_root, load_manifest
from htp.pqc import (
    audit_pqc_posture,
    cli,
    get_pqc_policy,
    render_luks2_pqc_plan,
    validate_crypto_config,
)


def _install_compliant_tree(target_root: Path, repo_root: Path) -> None:
    manifest = load_manifest("pqc-crypto.yaml", repo_root)
    for src_rel, dst_abs in manifest["etc_configs"].items():
        dst = target_root / dst_abs.lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo_root / src_rel, dst)


def test_pqc_manifest_and_templates_present() -> None:
    root = find_repo_root()
    data = load_manifest("pqc-crypto.yaml", root)

    assert data["version"] == __version__
    assert data["allow_downgrade"] is False
    assert set(data["arches"]) == {"amd64", "arm64"}

    ear = data["encryption_at_rest"]
    assert ear["required"] is True
    assert ear["allow_unencrypted_install"] is False
    assert ear["luks_format"] == "luks2"
    assert ear["allowed_ciphers"] == ["aes-xts-plain64", "serpent-xts-plain64"]
    assert ear["min_xts_key_bits"] == 512
    assert ear["hash"] == "sha512"
    assert ear["kdf"] == "argon2id"
    assert ear["kem_wrapping"] == "ML-KEM-1024"
    assert ear["encrypted_swap_required"] is True

    ts = data["transport_and_signing"]
    assert ts["tls_min_protocol"] == "TLSv1.3"
    assert ts["vpn_pq_psk"] == "wireguard+rosenpass"
    assert "mlkem768x25519-sha256" in ts["ssh_kex"]
    assert "ML-DSA-87" in ts["signing"]
    assert "SLH-DSA-SHA2-256s" in ts["signing"]

    assert len(data["etc_configs"]) == 6
    for src_rel, dst_abs in data["etc_configs"].items():
        assert (root / src_rel).is_file(), f"Missing PQC template: {src_rel}"
        assert dst_abs.startswith("/etc/")

    policy = get_pqc_policy(root)
    assert policy["allow_downgrade"] is False
    assert policy["groups"]["pqc_core"] == [
        "cryptsetup",
        "cryptsetup-initramfs",
        "argon2",
        "openssl",
        "openssh-client",
        "openssh-server",
        "wireguard-tools",
        "rosenpass",
        "liboqs-dev",
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"format": "luks2", "cipher": "aes-xts-plain64", "key_size": 512, "kdf": "argon2id", "hash": "sha512"},
        {
            "format": "luks2",
            "cipher": "serpent-xts-plain64",
            "key_size": 512,
            "kdf": "argon2id",
            "hash": "sha512",
            "kex": "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
            "tls_min": "TLSv1.3",
        },
    ],
)
def test_validate_crypto_config_accepts_pqc(kwargs: dict) -> None:
    res = validate_crypto_config(**kwargs)
    assert res["compliant"] is True
    assert res["status"] == "COMPLIANT"
    assert res["allow_downgrade"] is False
    assert res["violations"] == []


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"format": "unencrypted", "cipher": "aes-xts-plain64", "key_size": 512, "kdf": "argon2id", "hash": "sha512"},
        {"format": "luks1", "cipher": "aes-xts-plain64", "key_size": 512, "kdf": "argon2id", "hash": "sha512"},
        {"format": "luks2", "cipher": "aes-xts-plain64", "key_size": 256, "kdf": "argon2id", "hash": "sha512"},
        {"format": "luks2", "cipher": "aes-128-xts", "key_size": 512, "kdf": "argon2id", "hash": "sha512"},
        {"format": "luks2", "cipher": "3des", "key_size": 512, "kdf": "argon2id", "hash": "sha512"},
        {"format": "luks2", "cipher": "aes-xts-plain64", "key_size": 512, "kdf": "pbkdf2", "hash": "sha512"},
        {"format": "luks2", "cipher": "aes-xts-plain64", "key_size": 512, "kdf": "argon2id", "hash": "sha1"},
        {"format": "luks2", "cipher": "aes-xts-plain64", "key_size": 512, "kdf": "argon2id", "hash": "md5"},
        {
            "format": "luks2",
            "cipher": "aes-xts-plain64",
            "key_size": 512,
            "kdf": "argon2id",
            "hash": "sha512",
            "kex": "curve25519-sha256",
        },
        {
            "format": "luks2",
            "cipher": "aes-xts-plain64",
            "key_size": 512,
            "kdf": "argon2id",
            "hash": "sha512",
            "tls_min": "TLSv1.2",
        },
    ],
)
def test_validate_crypto_config_blocks_downgrades(bad_kwargs: dict) -> None:
    res = validate_crypto_config(**bad_kwargs)
    assert res["compliant"] is False
    assert res["status"] == "DOWNGRADE_BLOCKED"
    assert res["violations"]

    runner = CliRunner()
    args = [
        "validate-config",
        "--format",
        bad_kwargs["format"],
        "--cipher",
        bad_kwargs["cipher"],
        "--key-size",
        str(bad_kwargs["key_size"]),
        "--kdf",
        bad_kwargs["kdf"],
        "--hash",
        bad_kwargs["hash"],
        "--json",
    ]
    if "kex" in bad_kwargs:
        args.extend(["--kex", bad_kwargs["kex"]])
    if "tls_min" in bad_kwargs:
        args.extend(["--tls-min", bad_kwargs["tls_min"]])

    cli_res = runner.invoke(cli, args)
    assert cli_res.exit_code == 2
    payload = json.loads(cli_res.output)
    assert payload["status"] == "DOWNGRADE_BLOCKED"


def test_luks_plan_is_read_only_and_enforces_mlkem1024() -> None:
    plan_ws = render_luks2_pqc_plan("/dev/nvme0n1p3", profile="workstation", dry_run=True)
    assert plan_ws["read_only"] is True
    assert plan_ws["dry_run"] is True
    assert plan_ws["executed"] is False
    assert plan_ws["allow_downgrade"] is False
    assert plan_ws["kem_wrapping"] == "ML-KEM-1024"
    cmd = plan_ws["cryptsetup_command"]
    assert "cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha512 --pbkdf argon2id" in cmd
    assert "/dev/nvme0n1p3" in cmd
    assert any("ML-KEM-1024" in step["name"] for step in plan_ws["steps"])

    plan_iot = render_luks2_pqc_plan("/dev/mmcblk0p2", profile="iot-nano", dry_run=True)
    assert plan_iot["tuning"]["pbkdf_memory_kb"] < plan_ws["tuning"]["pbkdf_memory_kb"]

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["luks-plan", "--device", "/dev/nvme0n1p3", "--profile", "workstation", "--dry-run", "--json"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    data = json.loads(cli_res.output)
    assert data["executed"] is False
    assert data["kem_wrapping"] == "ML-KEM-1024"

    bad_dev = runner.invoke(cli, ["luks-plan", "--device", "/tmp/not-a-dev", "--json"])
    assert bad_dev.exit_code != 0


def test_audit_pqc_posture_compliant_and_downgrade_detection(tmp_path: Path) -> None:
    repo_root = find_repo_root()
    compliant_root = tmp_path / "compliant"
    _install_compliant_tree(compliant_root, repo_root)

    # Also test compliant crypttab
    crypttab = compliant_root / "etc" / "crypttab"
    crypttab.write_text(
        "cryptroot UUID=11111111-2222-3333-4444-555555555555 none luks,discard\n"
        "cryptswap /dev/nvme0n1p4 /dev/urandom swap,cipher=aes-xts-plain64,size=512,hash=sha512\n",
        encoding="utf-8",
    )

    ok_report = audit_pqc_posture(compliant_root)
    assert ok_report["compliant"] is True
    assert ok_report["status"] == "COMPLIANT"
    assert ok_report["findings"] == []

    runner = CliRunner()
    cli_ok = runner.invoke(cli, ["audit", "--root", str(compliant_root), "--json"])
    assert cli_ok.exit_code == 0, cli_ok.output
    assert json.loads(cli_ok.output)["compliant"] is True

    # Missing config fails audit
    empty_root = tmp_path / "empty"
    empty_root.mkdir()
    missing_report = audit_pqc_posture(empty_root)
    assert missing_report["compliant"] is False
    assert any("MISSING_CONFIG" in f for f in missing_report["findings"])

    # Downgrade in OpenSSL, SSHD, installer env, luks conf, and crypttab
    downgraded_root = tmp_path / "downgraded"
    _install_compliant_tree(downgraded_root, repo_root)
    (downgraded_root / "etc" / "ssl" / "htp-pqc-openssl.cnf").write_text(
        "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519\nCiphersuites = TLS_AES_128_GCM_SHA256\n",
        encoding="utf-8",
    )
    (downgraded_root / "etc" / "ssh" / "sshd_config.d" / "00-htp-pqc.conf").write_text(
        "KexAlgorithms curve25519-sha256\nCiphers aes128-ctr\nMACs hmac-sha1\n",
        encoding="utf-8",
    )
    (downgraded_root / "etc" / "htp-os" / "luks-pqc.conf").write_text(
        "ALLOW_DOWNGRADE=1\nREQUIRE_ENCRYPTION=1\nALLOW_UNENCRYPTED_INSTALL=1\n"
        "LUKS_FORMAT=luks1\nLUKS_CIPHER=aes-128-xts\nLUKS_KEY_SIZE=256\nLUKS_HASH=sha1\nLUKS_KDF=pbkdf2\n"
        "PQC_KEM_WRAPPING=none\n",
        encoding="utf-8",
    )
    (downgraded_root / "etc" / "crypttab").write_text(
        "cryptroot UUID=1111 none luks1,size=256\n",
        encoding="utf-8",
    )

    bad_report = audit_pqc_posture(downgraded_root)
    assert bad_report["compliant"] is False
    assert bad_report["status"] == "NON_COMPLIANT"
    assert bad_report["finding_count"] >= 8

    cli_bad = runner.invoke(cli, ["audit", "--root", str(downgraded_root), "--json"])
    assert cli_bad.exit_code != 0
    assert json.loads(cli_bad.output)["compliant"] is False


def test_pqc_chroot_hook_offline_via_htp_chroot_root(tmp_path: Path) -> None:
    repo_root = find_repo_root()
    hook_path = repo_root / "build" / "iso" / "live-build-config" / "hooks" / "normal" / "0120-htp-pqc-crypto.hook.chroot"
    assert hook_path.is_file()
    assert os.access(hook_path, os.X_OK)

    hook_text = hook_path.read_text(encoding="utf-8")
    assert "grub" not in hook_text.lower()
    assert "systemd-boot" in hook_text
    assert "kernelstub" in hook_text

    # 1. Run with templates staged via HTP_PQC_SRC
    chroot_a = tmp_path / "chroot_src"
    chroot_a.mkdir()
    env_a = os.environ.copy()
    env_a["HTP_CHROOT_ROOT"] = str(chroot_a)
    env_a["HTP_PQC_SRC"] = str(repo_root / "cosmic" / "pqc")
    proc_a = subprocess.run([str(hook_path)], env=env_a, capture_output=True, text=True, check=False)
    assert proc_a.returncode == 0, proc_a.stderr

    report_a = audit_pqc_posture(chroot_a)
    assert report_a["compliant"] is True, report_a["findings"]
    assert (chroot_a / "etc" / "ssh" / "ssh_config.d" / "00-htp-pqc.conf").is_file()

    # 2. Run with fallback templates (missing HTP_PQC_SRC)
    chroot_b = tmp_path / "chroot_fallback"
    chroot_b.mkdir()
    env_b = os.environ.copy()
    env_b["HTP_CHROOT_ROOT"] = str(chroot_b)
    env_b["HTP_PQC_SRC"] = str(tmp_path / "nonexistent-pqc-src")
    proc_b = subprocess.run([str(hook_path)], env=env_b, capture_output=True, text=True, check=False)
    assert proc_b.returncode == 0, proc_b.stderr

    report_b = audit_pqc_posture(chroot_b)
    assert report_b["compliant"] is True, report_b["findings"]


def test_pqc_kb_playbooks_seeded(tmp_path: Path) -> None:
    assert "pqc-crypto" in CATEGORIES
    db_path = tmp_path / "pqc-kb.sqlite"
    init_kb(db_path)

    e1 = get_entry(db_path, "pqc-luks2-encryption-at-rest")
    e2 = get_entry(db_path, "pqc-ssh-tls-rosenpass-migration")
    assert e1 is not None and e1["category"] == "pqc-crypto"
    assert e2 is not None and e2["category"] == "pqc-crypto"

    hits = search_kb(db_path, "ML-KEM-1024 LUKS2", category="pqc-crypto")
    assert any(h["slug"] == "pqc-luks2-encryption-at-rest" for h in hits)
    hits_net = search_kb(db_path, "Rosenpass mlkem768x25519", category="pqc-crypto")
    assert any(h["slug"] == "pqc-ssh-tls-rosenpass-migration" for h in hits_net)


def test_bin_htp_pqc_executable() -> None:
    repo_root = find_repo_root()
    bin_path = repo_root / "bin" / "htp-pqc"
    assert bin_path.is_file()
    assert os.access(bin_path, os.X_OK)

    ver = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=False)
    assert ver.returncode == 0, ver.stderr
    assert __version__ in ver.stdout

    pol = subprocess.run([str(bin_path), "policy", "--json"], capture_output=True, text=True, check=False)
    assert pol.returncode == 0, pol.stderr
    pol_data = json.loads(pol.stdout)
    assert pol_data["allow_downgrade"] is False

    blk = subprocess.run(
        [
            str(bin_path),
            "validate-config",
            "--format",
            "luks1",
            "--cipher",
            "aes-128-xts",
            "--key-size",
            "256",
            "--kdf",
            "pbkdf2",
            "--hash",
            "sha1",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert blk.returncode == 2
    assert json.loads(blk.stdout)["status"] == "DOWNGRADE_BLOCKED"
