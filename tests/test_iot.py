"""Comprehensive unit and CLI tests for `htp-iot` IoT & Hardware Security engine."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from htp import __version__
from htp.iot import (
    cli,
    inspect_hardware_buses,
    render_iot_sensor_config,
    triage_firmware_image,
)
from htp.kb import CATEGORIES, get_entry, init_kb, search_kb
from htp.manifests import find_repo_root


def _synthetic_pem_block() -> bytes:
    """Construct a synthetic PEM private key marker dynamically for static triage tests."""
    header = b"-----" + b"BEGIN " + b"RSA " + b"PRIVATE" + b" KEY" + b"-----"
    footer = b"-----" + b"END " + b"RSA " + b"PRIVATE" + b" KEY" + b"-----"
    return header + b"\nMIIBOgIBAAJBALeFakeTestKeyMaterial0000\n" + footer


def test_firmware_triage_detects_magics_keys_creds_and_daemons(tmp_path: Path) -> None:
    fw_path = tmp_path / "router-fw.bin"
    payload = b"".join(
        [
            b"\x27\x05\x19\x56" + b"\x00" * 60,  # U-Boot uImage
            b"\x1f\x8b\x08\x00" + b"\xaa" * 16,  # GZIP
            b"\xfd7zXZ\x00" + b"\xbb" * 16,  # XZ
            b"\x7fELF\x02\x01\x01\x00",  # ELF
            b"hsqs" + b"\x00" * 32,  # SquashFS LE
            b"sqsh" + b"\x00" * 16,  # SquashFS BE
            b"\x85\x19\x03\x20",  # JFFS2 LE
            b"\n",
            _synthetic_pem_block(),
            b"\nroot:$6$saltsalt$hashedpassword:19000:0:99999:7:::\n",
            b"admin_pass=SuperSecret123\n",
            b"mqtt_pass=EdgeBrokerPass99\n",
            b"/usr/sbin/telnetd -l /bin/sh\n",
            b"/usr/sbin/dropbear -R\n",
            b"/bin/busybox\n",
        ]
    )
    fw_path.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    report = triage_firmware_image(fw_path)
    assert report["version"] == __version__
    assert report["read_only"] is True
    assert report["sha256"] == expected_sha
    assert report["size_bytes"] == len(payload)
    assert report["risk_level"] == "CRITICAL"

    sig_ids = {s["sig_id"] for s in report["signatures"]}
    assert {
        "SQUASHFS-LE",
        "SQUASHFS-BE",
        "UBOOT-UIMAGE",
        "GZIP",
        "XZ",
        "ELF",
        "JFFS2-LE",
    }.issubset(sig_ids)

    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert {
        "HTP-IOT-KEY-001",
        "HTP-IOT-CRED-001",
        "HTP-IOT-CRED-002",
        "HTP-IOT-CRED-003",
        "HTP-IOT-DAEMON-001",
        "HTP-IOT-DAEMON-002",
        "HTP-IOT-DAEMON-003",
    }.issubset(rule_ids)

    assert report["severity_summary"]["CRITICAL"] >= 1
    assert report["severity_summary"]["HIGH"] >= 4
    assert report["severity_summary"]["MEDIUM"] >= 1
    assert report["severity_summary"]["LOW"] >= 1

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["firmware-triage", str(fw_path), "--json"])
    assert cli_res.exit_code == 0, cli_res.output
    cli_data = json.loads(cli_res.output)
    assert cli_data["sha256"] == expected_sha
    assert cli_data["finding_count"] == report["finding_count"]


def test_firmware_triage_clean_binary_and_missing(tmp_path: Path) -> None:
    clean_bin = tmp_path / "clean-firmware.bin"
    clean_bytes = b"Hack the Planet OS verified clean telemetry payload.\n" + (b"\x00" * 128)
    clean_bin.write_bytes(clean_bytes)

    report = triage_firmware_image(clean_bin)
    assert report["size_bytes"] == len(clean_bytes)
    assert report["signature_count"] == 0
    assert report["finding_count"] == 0
    assert report["risk_level"] == "CLEAN"
    assert report["severity_summary"] == {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    with pytest.raises(FileNotFoundError):
        triage_firmware_image(tmp_path / "does-not-exist.bin")

    runner = CliRunner()
    missing_res = runner.invoke(cli, ["firmware-triage", str(tmp_path / "does-not-exist.bin")])
    assert missing_res.exit_code != 0


def test_bus_check_enumerates_attached_interfaces_only(tmp_path: Path) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    for name in (
        "ttyUSB0",
        "ttyUSB1",
        "ttyACM0",
        "spidev0.0",
        "i2c-1",
        "can0",
        "hci0",
        "null",
        "sda",
        "tty0",
    ):
        (dev_root / name).write_text("", encoding="utf-8")

    report = inspect_hardware_buses(dev_root)
    assert report["version"] == __version__
    assert report["read_only"] is True
    assert report["total_devices"] == 7
    assert report["counts"] == {
        "ttyUSB": 2,
        "ttyACM": 1,
        "spidev": 1,
        "i2c": 1,
        "can": 1,
        "hci": 1,
    }
    names = [d["name"] for d in report["devices"]]
    assert "ttyUSB0" in names
    assert "spidev0.0" in names
    assert "can0" in names
    assert "sda" not in names
    assert "null" not in names

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["bus-check", "--dev-root", str(dev_root), "--json"])
    assert cli_res.exit_code == 0, cli_res.output
    cli_data = json.loads(cli_res.output)
    assert cli_data["total_devices"] == 7

    empty_dev = tmp_path / "empty-dev"
    empty_dev.mkdir()
    empty_res = inspect_hardware_buses(empty_dev)
    assert empty_res["total_devices"] == 0

    with pytest.raises(NotADirectoryError):
        inspect_hardware_buses(tmp_path / "missing-dev")


@pytest.mark.parametrize("mode", ["red-dropbox", "blue-sensor", "purple-edge"])
def test_sensor_config_dry_run_and_execute(tmp_path: Path, mode: str) -> None:
    dry_out = tmp_path / f"dry-{mode}"
    dry_report = render_iot_sensor_config(
        mode=mode,
        iface="eth0",
        output_dir=dry_out,
        execute=False,
    )
    assert dry_report["version"] == __version__
    assert dry_report["dry_run"] is True
    assert dry_report["executed"] is False
    assert dry_report["written_files"] == []
    assert not dry_out.exists()
    assert f"Mode: {mode}" in dry_report["service_unit"]
    assert "ProtectSystem=strict" in dry_report["service_unit"]
    assert "NoNewPrivileges=yes" in dry_report["service_unit"]
    assert "table inet htp_iot_drop" in dry_report["nftables_policy"]
    assert 'iifname "eth0"' in dry_report["nftables_policy"]

    exec_out = tmp_path / f"exec-{mode}"
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "sensor-config",
            "--mode",
            mode,
            "--iface",
            "wlan0",
            "--output",
            str(exec_out),
            "--execute",
            "--json",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    exec_data = json.loads(cli_res.output)
    assert exec_data["dry_run"] is False
    assert exec_data["executed"] is True
    assert len(exec_data["written_files"]) == 2

    svc_file = exec_out / "htp-iot-sensor.service"
    nft_file = exec_out / "htp-iot-drop.nft"
    assert svc_file.is_file()
    assert nft_file.is_file()
    assert "HTP_IOT_IFACE=wlan0" in svc_file.read_text(encoding="utf-8")
    assert 'iifname "wlan0"' in nft_file.read_text(encoding="utf-8")


def test_sensor_config_validation_guards() -> None:
    runner = CliRunner()
    no_out = runner.invoke(cli, ["sensor-config", "--mode", "blue-sensor", "--execute"])
    assert no_out.exit_code != 0

    bad_iface = runner.invoke(cli, ["sensor-config", "--mode", "blue-sensor", "--iface", "eth0;rm"])
    assert bad_iface.exit_code != 0


def test_iot_kb_playbooks_seeded_and_searchable(tmp_path: Path) -> None:
    assert "iot-hardware" in CATEGORIES
    db_path = tmp_path / "iot-kb.sqlite"
    init_res = init_kb(db_path)
    assert init_res["total_entries"] >= 26

    triage_entry = get_entry(db_path, "iot-firmware-hardware-triage")
    sensor_entry = get_entry(db_path, "iot-blue-edge-sensor-hardening")
    assert triage_entry is not None
    assert sensor_entry is not None
    assert triage_entry["category"] == "iot-hardware"
    assert sensor_entry["category"] == "iot-hardware"

    hits = search_kb(db_path, "UART SquashFS firmware", category="iot-hardware")
    assert any(h["slug"] == "iot-firmware-hardware-triage" for h in hits)


def test_bin_htp_iot_executable() -> None:
    root = find_repo_root()
    bin_path = root / "bin" / "htp-iot"
    assert bin_path.is_file()

    ver_proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=False)
    assert ver_proc.returncode == 0, ver_proc.stderr
    assert "0.0.1-alpha" in ver_proc.stdout

    help_proc = subprocess.run([str(bin_path), "--help"], capture_output=True, text=True, check=False)
    assert help_proc.returncode == 0, help_proc.stderr
    for subcmd in ("firmware-triage", "bus-check", "sensor-config"):
        assert subcmd in help_proc.stdout
