"""IoT & Hardware Security engine (`htp-iot`) for Hack the Planet OS."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__

console = Console()

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SENSOR_MODES = ("red-dropbox", "blue-sensor", "purple-edge")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")

# Constructed dynamically so source files never carry literal private key headers.
_PEM_PRIV_RE = re.compile(
    rb"-----" + rb"BEGIN " + rb"(?:[A-Z0-9 ]+ )?" + rb"PRIVATE" + rb" KEY" + rb"-----"
)


@dataclass(frozen=True)
class FirmwareMagic:
    """Known embedded firmware filesystem, bootloader, or executable magic signature."""

    sig_id: str
    name: str
    sig_type: str
    pattern: bytes
    description: str


FIRMWARE_MAGICS: tuple[FirmwareMagic, ...] = (
    FirmwareMagic(
        sig_id="SQUASHFS-LE",
        name="SquashFS (little-endian)",
        sig_type="squashfs",
        pattern=b"hsqs",
        description="Embedded SquashFS little-endian root filesystem signature ('hsqs').",
    ),
    FirmwareMagic(
        sig_id="SQUASHFS-BE",
        name="SquashFS (big-endian)",
        sig_type="squashfs",
        pattern=b"sqsh",
        description="Embedded SquashFS big-endian root filesystem signature ('sqsh').",
    ),
    FirmwareMagic(
        sig_id="UBOOT-UIMAGE",
        name="U-Boot legacy uImage",
        sig_type="uboot-uimage",
        pattern=b"\x27\x05\x19\x56",
        description="U-Boot legacy uImage header magic (0x27051956).",
    ),
    FirmwareMagic(
        sig_id="GZIP",
        name="GZIP compressed stream",
        sig_type="gzip",
        pattern=b"\x1f\x8b\x08",
        description="GZIP deflate stream header (0x1f8b08).",
    ),
    FirmwareMagic(
        sig_id="XZ",
        name="XZ compressed stream",
        sig_type="xz",
        pattern=b"\xfd7zXZ\x00",
        description="XZ compressed stream header (0xfd377a585a00).",
    ),
    FirmwareMagic(
        sig_id="ELF",
        name="ELF executable/shared object",
        sig_type="elf",
        pattern=b"\x7fELF",
        description="ELF binary header (0x7f454c46).",
    ),
    FirmwareMagic(
        sig_id="JFFS2-LE",
        name="JFFS2 filesystem node (LE)",
        sig_type="jffs2",
        pattern=b"\x85\x19",
        description="JFFS2 little-endian flash node magic (0x1985).",
    ),
    FirmwareMagic(
        sig_id="JFFS2-BE",
        name="JFFS2 filesystem node (BE)",
        sig_type="jffs2",
        pattern=b"\x19\x85",
        description="JFFS2 big-endian flash node magic (0x1985).",
    ),
)


@dataclass(frozen=True)
class FirmwareFindingRule:
    """Static binary pattern rule for embedded keys, credentials, and insecure daemons."""

    rule_id: str
    title: str
    severity: str
    category: str
    pattern: re.Pattern[bytes]
    description: str
    remediation: str


FIRMWARE_FINDING_RULES: tuple[FirmwareFindingRule, ...] = (
    FirmwareFindingRule(
        rule_id="HTP-IOT-KEY-001",
        title="Embedded PEM Private Key",
        severity="CRITICAL",
        category="embedded-private-key",
        pattern=_PEM_PRIV_RE,
        description="Unencrypted or embedded PEM private key block detected inside firmware image.",
        remediation="Remove hardcoded private keys from firmware images and provision per-device keys at manufacturing.",
    ),
    FirmwareFindingRule(
        rule_id="HTP-IOT-CRED-001",
        title="Hardcoded root Account Credential / Hash",
        severity="HIGH",
        category="hardcoded-credential",
        pattern=re.compile(
            rb"root:(?:\$[0-9A-Za-z]+\$[^\s:\x00]+|(?!(?:x|\*|!|!!)(?::|\x00|$))[^\s:\x00]+)"
        ),
        description="Embedded `/etc/passwd` or `/etc/shadow` root credential or password hash detected.",
        remediation="Strip static root password hashes from firmware builds and disable direct root password login.",
    ),
    FirmwareFindingRule(
        rule_id="HTP-IOT-CRED-002",
        title="Hardcoded password= Assignment",
        severity="HIGH",
        category="hardcoded-credential",
        pattern=re.compile(
            rb"(?<![A-Za-z0-9_])(?:password|passwd|admin_pass|wifi_pass)\s*[:=]\s*['\"]?[^\s'\"\x00;]{1,64}",
            re.IGNORECASE,
        ),
        description="Plaintext `password=` configuration or script credential detected in firmware.",
        remediation="Externalize secrets into hardware-backed keystore or per-device provisioning storage.",
    ),
    FirmwareFindingRule(
        rule_id="HTP-IOT-CRED-003",
        title="Hardcoded mqtt_pass Credential",
        severity="HIGH",
        category="hardcoded-credential",
        pattern=re.compile(
            rb"(?<![A-Za-z0-9_])mqtt_pass(?:word)?(?:\s*[:=]\s*['\"]?[^\s'\"\x00;]{1,64})?",
            re.IGNORECASE,
        ),
        description="MQTT broker password setting (`mqtt_pass`) detected in firmware image.",
        remediation="Use mTLS client certificates or device-unique tokens instead of static MQTT passwords.",
    ),
    FirmwareFindingRule(
        rule_id="HTP-IOT-DAEMON-001",
        title="Legacy Cleartext telnetd Daemon Reference",
        severity="HIGH",
        category="insecure-daemon",
        pattern=re.compile(rb"(?<![A-Za-z0-9])telnetd(?![A-Za-z0-9])", re.IGNORECASE),
        description="Legacy `telnetd` cleartext remote-shell daemon string detected.",
        remediation="Remove `telnetd` from rootfs images and disable cleartext remote management services.",
    ),
    FirmwareFindingRule(
        rule_id="HTP-IOT-DAEMON-002",
        title="Embedded dropbear SSH Daemon Reference",
        severity="MEDIUM",
        category="legacy-daemon",
        pattern=re.compile(rb"(?<![A-Za-z0-9])dropbear(?![A-Za-z0-9])", re.IGNORECASE),
        description="Embedded `dropbear` SSH daemon string detected; audit version, host keys, and authorized_keys.",
        remediation="Keep Dropbear patched, prohibit shared build-time host keys, and require key-based auth only.",
    ),
    FirmwareFindingRule(
        rule_id="HTP-IOT-DAEMON-003",
        title="Embedded busybox Multi-Call Binary Reference",
        severity="LOW",
        category="legacy-daemon",
        pattern=re.compile(rb"(?<![A-Za-z0-9])busybox(?![A-Za-z0-9])", re.IGNORECASE),
        description="Embedded `busybox` multi-call userland string detected; review enabled applets and version.",
        remediation="Minimize compiled BusyBox applets to production requirements and verify against known CVEs.",
    ),
)

BUS_SPECS: tuple[tuple[str, str, str], ...] = (
    ("ttyUSB", "ttyUSB*", "USB-to-UART Serial Adapter (FTDI/CP2102/CH340)"),
    ("ttyACM", "ttyACM*", "USB CDC-ACM Serial / Debug Probe (RP2040/J-Link/Bus Pirate)"),
    ("spidev", "spidev*", "Linux Userspace SPI Flash / Bus Interface"),
    ("i2c", "i2c-*", "Linux I2C Bus Adapter"),
    ("can", "can*", "SocketCAN Automotive / Industrial Bus Interface"),
    ("hci", "hci*", "Bluetooth HCI Radio Controller"),
)


def _severity_badge(level: str) -> str:
    colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "CLEAN": "green",
    }
    color = colors.get(level.upper(), "white")
    return f"[{color}]{level}[/{color}]"


def _find_all_offsets(data: bytes, needle: bytes, max_offsets: int = 16) -> tuple[int, list[int]]:
    """Return total occurrence count and up to `max_offsets` byte offsets for `needle`."""
    count = 0
    offsets: list[int] = []
    start = 0
    step = max(len(needle), 1)
    while True:
        idx = data.find(needle, start)
        if idx == -1:
            break
        count += 1
        if len(offsets) < max_offsets:
            offsets.append(idx)
        start = idx + step
    return count, offsets


def _safe_preview(raw_match: bytes, category: str) -> str:
    """Render a safe, redacted ASCII preview of a matched byte sequence."""
    text = raw_match.decode("ascii", errors="replace")
    if category == "hardcoded-credential":
        if ":" in text:
            head, _ = text.split(":", 1)
            return f"{head}:***"
        if "=" in text:
            head, _ = text.split("=", 1)
            return f"{head}=***"
    return text[:80]


def triage_firmware_image(path: str | Path) -> dict[str, Any]:
    """Run read-only static firmware triage on a binary or flash image."""
    image_path = Path(path).expanduser().resolve()
    if not image_path.exists():
        raise FileNotFoundError(f"Firmware image not found: {image_path}")
    if not image_path.is_file():
        raise IsADirectoryError(f"Firmware target is not a regular file: {image_path}")

    data = image_path.read_bytes()
    sha256_hex = hashlib.sha256(data).hexdigest()
    size_bytes = len(data)

    signatures: list[dict[str, Any]] = []
    for magic in FIRMWARE_MAGICS:
        count, offsets = _find_all_offsets(data, magic.pattern)
        if count > 0:
            signatures.append(
                {
                    "sig_id": magic.sig_id,
                    "name": magic.name,
                    "type": magic.sig_type,
                    "magic_hex": magic.pattern.hex(),
                    "offset": offsets[0],
                    "offsets": offsets,
                    "count": count,
                    "description": magic.description,
                }
            )
    signatures.sort(key=lambda item: item["offset"])

    findings: list[dict[str, Any]] = []
    for rule in FIRMWARE_FINDING_RULES:
        matches = list(rule.pattern.finditer(data))
        if not matches:
            continue
        offsets = [m.start() for m in matches[:16]]
        findings.append(
            {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "severity": rule.severity,
                "category": rule.category,
                "count": len(matches),
                "offset": offsets[0],
                "offsets": offsets,
                "preview": _safe_preview(matches[0].group(0), rule.category),
                "description": rule.description,
                "remediation": rule.remediation,
            }
        )

    sev_rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    findings.sort(key=lambda item: (sev_rank.get(item["severity"], 99), item["offset"]))

    severity_summary = {sev: 0 for sev in SEVERITY_ORDER}
    for item in findings:
        sev = item["severity"]
        if sev in severity_summary:
            severity_summary[sev] += 1

    risk_level = "CLEAN"
    for sev in SEVERITY_ORDER:
        if severity_summary[sev] > 0:
            risk_level = sev
            break

    return {
        "version": __version__,
        "read_only": True,
        "file": str(image_path),
        "filename": image_path.name,
        "sha256": sha256_hex,
        "size_bytes": size_bytes,
        "signature_count": len(signatures),
        "signatures": signatures,
        "finding_count": len(findings),
        "findings": findings,
        "severity_summary": severity_summary,
        "risk_level": risk_level,
    }


def _classify_node_kind(st_mode: int) -> str:
    if stat.S_ISCHR(st_mode):
        return "char"
    if stat.S_ISBLK(st_mode):
        return "block"
    if stat.S_ISLNK(st_mode):
        return "symlink"
    if stat.S_ISREG(st_mode):
        return "file"
    if stat.S_ISDIR(st_mode):
        return "dir"
    return "other"


def inspect_hardware_buses(dev_root: str | Path = Path("/dev")) -> dict[str, Any]:
    """Read-only enumerator of attached hardware/IoT bus interfaces under `dev_root`."""
    root = Path(dev_root).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Device root directory not found: {root}")

    buses: dict[str, list[dict[str, Any]]] = {key: [] for key, _, _ in BUS_SPECS}
    devices: list[dict[str, Any]] = []

    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except PermissionError as exc:
        raise PermissionError(f"Unable to list device root {root}: {exc}") from exc

    for entry in entries:
        name = entry.name
        matched_spec: tuple[str, str, str] | None = None
        for spec in BUS_SPECS:
            if fnmatch.fnmatchcase(name, spec[1]):
                matched_spec = spec
                break
        if matched_spec is None:
            continue

        bus_key, _, description = matched_spec
        try:
            st = entry.lstat()
            kind = _classify_node_kind(st.st_mode)
            mode_octal = oct(stat.S_IMODE(st.st_mode))
        except OSError:
            kind = "unknown"
            mode_octal = "0o000"

        record = {
            "name": name,
            "path": str(entry),
            "bus": bus_key,
            "description": description,
            "node_type": kind,
            "mode": mode_octal,
            "readable": os.access(entry, os.R_OK),
            "writable": os.access(entry, os.W_OK),
        }
        buses[bus_key].append(record)
        devices.append(record)

    counts = {bus_key: len(items) for bus_key, items in buses.items()}
    return {
        "version": __version__,
        "read_only": True,
        "dev_root": str(root),
        "total_devices": len(devices),
        "counts": counts,
        "buses": buses,
        "devices": devices,
    }


def _build_sensor_service_unit(mode: str, iface: str) -> str:
    mode_exec = {
        "red-dropbox": f"/usr/bin/htp-iot bus-check --json",
        "blue-sensor": f"/usr/bin/htp-blue harden-audit --json",
        "purple-edge": f"/usr/bin/htp-iot bus-check --json",
    }[mode]

    cap_line = (
        "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\n"
        "AmbientCapabilities=CAP_NET_RAW"
        if mode in {"blue-sensor", "purple-edge"}
        else "CapabilityBoundingSet=\nAmbientCapabilities="
    )

    return (
        f"# Hack the Planet OS Headless IoT Edge Sensor Unit (v{__version__})\n"
        f"# Mode: {mode} | Interface: {iface}\n"
        "[Unit]\n"
        f"Description=Hack the Planet OS Headless IoT Edge Sensor ({mode})\n"
        "Documentation=https://github.com/petebiggam357/hack-the-planet-os\n"
        "After=network-online.target nftables.service\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "DynamicUser=yes\n"
        "SupplementaryGroups=dialout plugdev\n"
        f"Environment=HTP_IOT_MODE={mode}\n"
        f"Environment=HTP_IOT_IFACE={iface}\n"
        f"ExecStart={mode_exec}\n"
        "Restart=on-failure\n"
        "RestartSec=5s\n"
        "NoNewPrivileges=yes\n"
        "ProtectSystem=strict\n"
        "ProtectHome=yes\n"
        "PrivateTmp=yes\n"
        "ProtectKernelTunables=yes\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        "LockPersonality=yes\n"
        "RestrictNamespaces=yes\n"
        "RestrictRealtime=yes\n"
        "RestrictSUIDSGID=yes\n"
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_PACKET\n"
        f"{cap_line}\n"
        "MemoryMax=256M\n"
        "CPUQuota=50%\n"
        "StateDirectory=htp-iot\n"
        "LogsDirectory=htp-iot\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _build_sensor_nft_policy(mode: str, iface: str) -> str:
    if mode == "blue-sensor":
        inbound_rules = (
            f'    # Passive Blue Team sensor: accept WireGuard management tunnel only on {iface}\n'
            f'    iifname "{iface}" udp dport 51820 accept\n'
            f'    iifname "{iface}" drop\n'
        )
        egress_rules = (
            f'    # Restrict outbound egress to encrypted telemetry uplink & NTP/DNS on {iface}\n'
            f'    oifname "{iface}" udp dport {{ 53, 123, 51820 }} accept\n'
            f'    oifname "{iface}" tcp dport 443 accept\n'
            f'    oifname "{iface}" drop\n'
        )
    elif mode == "red-dropbox":
        inbound_rules = (
            f'    # Red Team authorized drop-box: WireGuard callback & rate-limited SSH on {iface}\n'
            f'    iifname "{iface}" udp dport 51820 accept\n'
            f'    iifname "{iface}" tcp dport 22 ct state new limit rate 4/minute accept\n'
            f'    iifname "{iface}" drop\n'
        )
        egress_rules = (
            f'    # Block cloud metadata SSRF range even from drop-box uplink\n'
            f'    ip daddr 169.254.169.254 drop\n'
            f'    oifname "{iface}" udp dport {{ 53, 123, 51820 }} accept\n'
            f'    oifname "{iface}" tcp dport {{ 22, 443 }} accept\n'
            f'    oifname "{iface}" drop\n'
        )
    else:  # purple-edge
        inbound_rules = (
            f'    # Purple Team edge appliance: WireGuard tunnel & rate-limited SSH on {iface}\n'
            f'    iifname "{iface}" udp dport 51820 accept\n'
            f'    iifname "{iface}" tcp dport 22 ct state new limit rate 4/minute accept\n'
            f'    iifname "{iface}" drop\n'
        )
        egress_rules = (
            f'    # Purple Team edge telemetry & scoped verification egress\n'
            f'    ip daddr 169.254.169.254 drop\n'
            f'    oifname "{iface}" udp dport {{ 53, 123, 51820 }} accept\n'
            f'    oifname "{iface}" tcp dport 443 accept\n'
            f'    oifname "{iface}" drop\n'
        )

    return (
        f"#!/usr/sbin/nft -f\n"
        f"# Hack the Planet OS Headless IoT Edge nftables Policy (v{__version__})\n"
        f"# Mode: {mode} | Interface: {iface}\n"
        "\n"
        "table inet htp_iot_drop {\n"
        "  chain input {\n"
        "    type filter hook input priority filter; policy drop;\n"
        '    iifname "lo" accept\n'
        "    ct state established,related accept\n"
        "    ct state invalid drop\n"
        f"{inbound_rules}"
        "  }\n"
        "\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy drop;\n"
        "  }\n"
        "\n"
        "  chain output {\n"
        "    type filter hook output priority filter; policy drop;\n"
        '    oifname "lo" accept\n'
        "    ct state established,related accept\n"
        f"{egress_rules}"
        "  }\n"
        "}\n"
    )


def render_iot_sensor_config(
    mode: str = "blue-sensor",
    iface: str = "eth0",
    output_dir: str | Path | None = None,
    execute: bool = False,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    """Generate hardened headless systemd unit and nftables policy for IoT edge nodes."""
    if dry_run is not None:
        execute = not dry_run

    if mode not in SENSOR_MODES:
        raise ValueError(f"Unsupported sensor mode '{mode}'. Choose from: {', '.join(SENSOR_MODES)}")
    if not _IFACE_RE.fullmatch(iface):
        raise ValueError(f"Invalid network interface name '{iface}'.")

    service_text = _build_sensor_service_unit(mode, iface)
    nft_text = _build_sensor_nft_policy(mode, iface)

    written_files: list[str] = []
    resolved_output: str | None = None
    if output_dir is not None:
        resolved_output = str(Path(output_dir).expanduser().resolve())

    if execute:
        if output_dir is None:
            raise ValueError("--output <dir> is required when --execute is specified.")
        out_path = Path(output_dir).expanduser().resolve()
        out_path.mkdir(parents=True, exist_ok=True)
        service_file = out_path / "htp-iot-sensor.service"
        nft_file = out_path / "htp-iot-drop.nft"
        service_file.write_text(service_text, encoding="utf-8")
        nft_file.write_text(nft_text, encoding="utf-8")
        written_files = [str(service_file), str(nft_file)]

    return {
        "version": __version__,
        "mode": mode,
        "iface": iface,
        "dry_run": not execute,
        "executed": execute,
        "output_dir": resolved_output,
        "written_files": written_files,
        "files": {
            "htp-iot-sensor.service": service_text,
            "htp-iot-drop.nft": nft_text,
        },
        "service_unit": service_text,
        "nftables_policy": nft_text,
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-iot")
def cli() -> None:
    """Hack the Planet OS IoT & Hardware Security engine."""


@cli.command("firmware-triage")
@click.argument("firmware_file", type=click.Path(path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_firmware_triage(firmware_file: Path, as_json: bool) -> None:
    """Read-only static firmware triage for magic signatures, keys, creds, and daemons."""
    try:
        report = triage_firmware_image(firmware_file)
    except (FileNotFoundError, IsADirectoryError) as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Firmware Triage:[/bold cyan] {report['filename']} "
        f"({report['size_bytes']} bytes, sha256={report['sha256'][:16]}..., "
        f"risk={_severity_badge(report['risk_level'])})"
    )

    if report["signatures"]:
        sig_table = Table(title=f"Embedded Magic Signatures ({report['signature_count']})")
        sig_table.add_column("ID", style="cyan")
        sig_table.add_column("Type", style="magenta")
        sig_table.add_column("Offset", justify="right")
        sig_table.add_column("Count", justify="right")
        sig_table.add_column("Name")
        for sig in report["signatures"]:
            sig_table.add_row(
                sig["sig_id"],
                sig["type"],
                f"0x{sig['offset']:x}",
                str(sig["count"]),
                sig["name"],
            )
        console.print(sig_table)
    else:
        console.print("[dim]No embedded filesystem/bootloader magic signatures matched.[/dim]")

    if not report["findings"]:
        console.print(Panel("[bold green]CLEAN[/bold green] — Zero key/credential/daemon findings.", border_style="green"))
        return

    finding_table = Table(title=f"Static Security Findings ({report['finding_count']})")
    finding_table.add_column("Severity")
    finding_table.add_column("Rule ID", style="cyan")
    finding_table.add_column("Offset", justify="right")
    finding_table.add_column("Title")
    finding_table.add_column("Preview")
    for item in report["findings"]:
        finding_table.add_row(
            _severity_badge(item["severity"]),
            item["rule_id"],
            f"0x{item['offset']:x}",
            item["title"],
            item["preview"],
        )
    console.print(finding_table)


@cli.command("bus-check")
@click.option(
    "--dev-root",
    type=click.Path(path_type=Path),
    default=Path("/dev"),
    show_default=True,
    help="Device directory root to inspect (read-only).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_bus_check(dev_root: Path, as_json: bool) -> None:
    """Read-only enumeration of attached UART, SPI, I2C, CAN, and HCI interfaces."""
    try:
        report = inspect_hardware_buses(dev_root)
    except (NotADirectoryError, PermissionError) as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Hardware Bus Check:[/bold cyan] dev_root={report['dev_root']} "
        f"(total={report['total_devices']})"
    )
    if not report["devices"]:
        console.print("[yellow]No attached UART/SPI/I2C/CAN/HCI interfaces detected.[/yellow]")
        return

    table = Table(title=f"Attached Hardware & IoT Buses ({report['total_devices']})")
    table.add_column("Bus", style="magenta")
    table.add_column("Device", style="cyan")
    table.add_column("Type")
    table.add_column("Mode")
    table.add_column("Description")
    for dev in report["devices"]:
        table.add_row(dev["bus"], dev["name"], dev["node_type"], dev["mode"], dev["description"])
    console.print(table)


@cli.command("sensor-config")
@click.option(
    "--mode",
    type=click.Choice(list(SENSOR_MODES)),
    default="blue-sensor",
    show_default=True,
    help="Headless IoT edge operating profile.",
)
@click.option("--iface", default="eth0", show_default=True, help="Primary network interface name.")
@click.option(
    "--output",
    "output_dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Target directory to write generated configs when --execute is set.",
)
@click.option(
    "--dry-run/--execute",
    default=True,
    show_default=True,
    help="Preview configs without writing (default) or write into --output.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_sensor_config(
    mode: str,
    iface: str,
    output_dir: Path | None,
    dry_run: bool,
    as_json: bool,
) -> None:
    """Generate hardened headless systemd unit and nftables policy for IoT edge sensors."""
    try:
        report = render_iot_sensor_config(
            mode=mode,
            iface=iface,
            output_dir=output_dir,
            execute=not dry_run,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    status_label = "[green]EXECUTED[/green]" if report["executed"] else "[yellow]DRY-RUN[/yellow]"
    console.print(
        f"[bold cyan]IoT Sensor Config:[/bold cyan] mode={report['mode']} iface={report['iface']} "
        f"({status_label})"
    )
    if report["written_files"]:
        for path in report["written_files"]:
            console.print(f"[green]Wrote:[/green] {path}")
    else:
        console.print(Panel(report["service_unit"], title="htp-iot-sensor.service", border_style="cyan"))
        console.print(Panel(report["nftables_policy"], title="htp-iot-drop.nft", border_style="magenta"))


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
