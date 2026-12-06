"""Local Inference & Air-Gap Runtime Manager (`htp-ai`) for Hack the Planet OS."""

from __future__ import annotations

import json
import os
import shutil
import socket
from dataclasses import asdict
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from htp import __version__
from htp.manifests import detect_hardware, find_repo_root, load_manifest

console = Console()

TIER_CHOICES = ["auto", "edge-nano", "cpu-lite", "gpu-mid", "gpu-pro", "jetson-cuda"]

TIER_TUNING: dict[str, dict[str, Any]] = {
    "edge-nano": {
        "n_gpu_layers": 0,
        "threads": 2,
        "num_parallel": 1,
        "max_loaded_models": 1,
        "flash_attention": False,
        "kv_cache_type": "q8_0",
    },
    "cpu-lite": {
        "n_gpu_layers": 0,
        "threads": 4,
        "num_parallel": 1,
        "max_loaded_models": 1,
        "flash_attention": False,
        "kv_cache_type": "q8_0",
    },
    "gpu-mid": {
        "n_gpu_layers": 33,
        "threads": 8,
        "num_parallel": 2,
        "max_loaded_models": 2,
        "flash_attention": True,
        "kv_cache_type": "q8_0",
    },
    "gpu-pro": {
        "n_gpu_layers": 99,
        "threads": 16,
        "num_parallel": 4,
        "max_loaded_models": 3,
        "flash_attention": True,
        "kv_cache_type": "f16",
    },
    "jetson-cuda": {
        "n_gpu_layers": 33,
        "threads": 6,
        "num_parallel": 1,
        "max_loaded_models": 1,
        "flash_attention": True,
        "kv_cache_type": "q8_0",
    },
}


def _probe_loopback_port(host: str, port: int, timeout: float = 0.2) -> bool:
    """Safely check if a loopback TCP port is accepting connections."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_host_port(bind_host: str, default_port: int) -> tuple[str, int]:
    if ":" in bind_host:
        host, port_str = bind_host.rsplit(":", 1)
        if port_str.isdigit():
            return host, int(port_str)
    return bind_host, default_port


def _resolve_tier(tier: str, ai_native: dict[str, Any]) -> str:
    if tier == "auto":
        resolved = detect_hardware().ai_tier
    else:
        resolved = tier
    tiers = ai_native.get("hardware_tiers", {})
    if resolved not in tiers:
        known = ", ".join(sorted(tiers))
        raise click.ClickException(f"Unknown AI tier '{resolved}'. Available tiers: {known}")
    return resolved


def get_runtime_status(
    repo_root: Path | None = None,
    probe_ports: bool = False,
) -> dict[str, Any]:
    """Collect hardware profile, manifest AI tier policy, and local runtime readiness."""
    root = repo_root or find_repo_root()
    ai_native = load_manifest("ai-native.yaml", root)
    hw = detect_hardware()

    tier_cfg = dict(ai_native["hardware_tiers"][hw.ai_tier])
    tuning = TIER_TUNING.get(hw.ai_tier, TIER_TUNING["cpu-lite"])

    ollama_cfg = ai_native["runtimes"]["ollama"]
    llama_cfg = ai_native["runtimes"]["llama_cpp"]
    ollama_host, ollama_port = _parse_host_port(ollama_cfg["bind_host"], 11434)
    llama_host, llama_port = _parse_host_port(llama_cfg["bind_host"], 11435)

    binaries = {
        "ollama": shutil.which("ollama") is not None,
        "llama-server": shutil.which(llama_cfg["binary"]) is not None,
        "systemctl": shutil.which("systemctl") is not None,
        "nft": shutil.which("nft") is not None,
    }
    endpoints = {
        "ollama": {
            "bind": ollama_cfg["bind_host"],
            "listening": _probe_loopback_port(ollama_host, ollama_port) if probe_ports else None,
        },
        "llama_cpp": {
            "bind": llama_cfg["bind_host"],
            "listening": _probe_loopback_port(llama_host, llama_port) if probe_ports else None,
        },
    }

    return {
        "version": __version__,
        "hardware": asdict(hw),
        "ai_tier": hw.ai_tier,
        "tier_config": {**tier_cfg, **tuning},
        "policy": ai_native["policy"],
        "byo_cloud_gateway": ai_native["byo_cloud_gateway"],
        "binaries": binaries,
        "endpoints": endpoints,
    }


def _model_to_gguf_slug(model_name: str) -> str:
    return model_name.replace(":", "-").replace("/", "_") + ".gguf"


def render_systemd_units(
    tier: str = "auto",
    air_gap: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Render VRAM-tiered Ollama and llama.cpp systemd user units."""
    root = repo_root or find_repo_root()
    ai_native = load_manifest("ai-native.yaml", root)
    resolved_tier = _resolve_tier(tier, ai_native)
    tier_cfg = ai_native["hardware_tiers"][resolved_tier]
    tuning = TIER_TUNING[resolved_tier]

    ollama_bind = ai_native["runtimes"]["ollama"]["bind_host"]
    llama_bind = ai_native["runtimes"]["llama_cpp"]["bind_host"]
    llama_host, llama_port = _parse_host_port(llama_bind, 11435)

    default_model = tier_cfg["default_model"]
    max_context = int(tier_cfg["max_context"])
    gguf_file = _model_to_gguf_slug(default_model)

    air_gap_env = (
        'Environment="OLLAMA_NO_CLOUD=1"\n'
        'Environment="HTTP_PROXY="\n'
        'Environment="HTTPS_PROXY="\n'
        'Environment="ALL_PROXY="\n'
        if air_gap
        else ""
    )
    air_gap_net = (
        "IPAddressAllow=localhost\n"
        "IPAddressDeny=any\n"
        if air_gap
        else "IPAddressAllow=localhost\n"
    )
    flash_line = 'Environment="OLLAMA_FLASH_ATTENTION=1"\n' if tuning["flash_attention"] else ""
    flash_flag = " --flash-attn" if tuning["flash_attention"] else ""

    ollama_unit = (
        f"# Hack the Planet OS (htp-os) v{__version__}\n"
        f"# VRAM-Tiered Ollama Systemd User Unit (tier={resolved_tier}, air_gap={str(air_gap).lower()})\n"
        "[Unit]\n"
        f"Description=Hack the Planet OS Local Ollama Inference ({resolved_tier})\n"
        "Documentation=https://github.com/petebiggam357/hack-the-planet-os\n"
        "After=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f'Environment="OLLAMA_HOST={ollama_bind}"\n'
        f'Environment="OLLAMA_NUM_PARALLEL={tuning["num_parallel"]}"\n'
        f'Environment="OLLAMA_MAX_LOADED_MODELS={tuning["max_loaded_models"]}"\n'
        f'Environment="OLLAMA_CONTEXT_LENGTH={max_context}"\n'
        f'Environment="OLLAMA_KV_CACHE_TYPE={tuning["kv_cache_type"]}"\n'
        f"{flash_line}"
        f"{air_gap_env}"
        "ExecStart=/usr/bin/env ollama serve\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "ProtectSystem=strict\n"
        "ProtectHome=read-only\n"
        "ReadWritePaths=%h/.ollama\n"
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n"
        f"{air_gap_net}"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )

    llama_unit = (
        f"# Hack the Planet OS (htp-os) v{__version__}\n"
        f"# VRAM-Tiered llama.cpp Systemd User Unit (tier={resolved_tier}, air_gap={str(air_gap).lower()})\n"
        "[Unit]\n"
        f"Description=Hack the Planet OS Local llama.cpp Server ({resolved_tier})\n"
        "Documentation=https://github.com/petebiggam357/hack-the-planet-os\n"
        "After=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f'Environment="HTP_AI_TIER={resolved_tier}"\n'
        f'Environment="HTP_AI_AIR_GAP={str(air_gap).lower()}"\n'
        "ExecStart=/usr/bin/env llama-server "
        f"--host {llama_host} --port {llama_port} "
        f"--ctx-size {max_context} "
        f"--n-gpu-layers {tuning['n_gpu_layers']} "
        f"--threads {tuning['threads']} "
        f"--parallel {tuning['num_parallel']}"
        f"{flash_flag} "
        f"-m %h/.local/share/htp/models/{gguf_file}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "ProtectSystem=strict\n"
        "ProtectHome=read-only\n"
        "ReadWritePaths=%h/.local/share/htp\n"
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n"
        f"{air_gap_net}"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )

    return {
        "version": __version__,
        "tier": resolved_tier,
        "air_gap": air_gap,
        "default_model": default_model,
        "embedding_model": tier_cfg.get("embedding_model"),
        "max_context": max_context,
        "tuning": tuning,
        "units": {
            "systemd/user/htp-ollama.service": ollama_unit,
            "systemd/user/htp-llama-server.service": llama_unit,
        },
    }


def render_air_gap_rules(
    mode: str = "air-gap",
    allow_rfc1918: bool = False,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Generate deterministic nftables rules enforcing AI runtime egress isolation."""
    if mode not in {"air-gap", "byo-gateway"}:
        raise click.ClickException(f"Unsupported AI network mode '{mode}'. Choose 'air-gap' or 'byo-gateway'.")

    root = repo_root or find_repo_root()
    ai_native = load_manifest("ai-native.yaml", root)
    _, ollama_port = _parse_host_port(ai_native["runtimes"]["ollama"]["bind_host"], 11434)
    _, llama_port = _parse_host_port(ai_native["runtimes"]["llama_cpp"]["bind_host"], 11435)

    rfc1918_block = ""
    if allow_rfc1918:
        rfc1918_block = (
            "        # Optional local lab RFC1918 subnet access\n"
            "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport { 11434, 11435 } accept\n"
        )

    if mode == "air-gap":
        egress_policy = (
            "        # Strictly block non-loopback AI telemetry, model downloads, and external egress\n"
            "        meta cgroup != 0 ip daddr != 127.0.0.0/8 counter log prefix \"HTP-AI-AIRGAP-DROP: \" drop\n"
            f"        tcp dport != {{ {ollama_port}, {llama_port} }} ip daddr != 127.0.0.0/8 counter drop\n"
            "        ip daddr != 127.0.0.0/8 counter log prefix \"HTP-AI-AIRGAP-EGRESS: \" reject with icmp type admin-prohibited\n"
            "        ip6 daddr != ::1/128 counter log prefix \"HTP-AI-AIRGAP-EGRESS6: \" reject with icmpv6 type admin-prohibited\n"
        )
    else:
        egress_policy = (
            "        # BYO Cloud Gateway mode: permit TLS 443 only (secret redaction enforced by htp-eng)\n"
            "        tcp dport 443 ct state new,established accept\n"
            "        ip daddr != 127.0.0.0/8 counter log prefix \"HTP-AI-GATEWAY-DROP: \" reject with icmp type admin-prohibited\n"
        )

    ruleset = (
        f"#!/usr/sbin/nft -f\n"
        f"# Hack the Planet OS (htp-os) v{__version__} — Local AI Air-Gap nftables Policy\n"
        f"# Mode: {mode} | Loopback inference ports: {ollama_port}, {llama_port}\n"
        "\n"
        "table inet htp_ai_airgap {\n"
        "    chain htp_ai_input {\n"
        "        type filter hook input priority 0; policy accept;\n"
        "        iifname \"lo\" accept\n"
        f"        tcp dport {{ {ollama_port}, {llama_port} }} ip saddr != 127.0.0.0/8 counter log prefix \"HTP-AI-EXT-BLOCK: \" drop\n"
        f"        tcp dport {{ {ollama_port}, {llama_port} }} ip6 saddr != ::1/128 counter log prefix \"HTP-AI-EXT-BLOCK6: \" drop\n"
        "    }\n"
        "\n"
        "    chain htp_ai_output {\n"
        "        type filter hook output priority 0; policy accept;\n"
        "        oifname \"lo\" accept\n"
        "        ct state established,related accept\n"
        "        ip daddr 127.0.0.0/8 accept\n"
        "        ip6 daddr ::1/128 accept\n"
        f"{rfc1918_block}"
        f"{egress_policy}"
        "    }\n"
        "}\n"
    )

    return {
        "version": __version__,
        "mode": mode,
        "allow_rfc1918": allow_rfc1918,
        "table": "inet htp_ai_airgap",
        "ports": [ollama_port, llama_port],
        "ruleset": ruleset,
    }


def build_apply_plan(
    tier: str = "auto",
    air_gap: bool = True,
    target_dir: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Build a non-mutating installation plan for systemd user units and nftables rules."""
    rendered = render_systemd_units(tier=tier, air_gap=air_gap, repo_root=repo_root)
    nft = render_air_gap_rules(mode="air-gap" if air_gap else "byo-gateway", repo_root=repo_root)

    unit_dir = (target_dir or Path("~/.config/systemd/user")).expanduser()
    nft_path = Path("/etc/nftables.d/htp-ai-airgap.nft")

    unit_targets = [
        str(unit_dir / Path(rel_path).name)
        for rel_path in rendered["units"]
    ]
    commands = [
        f"mkdir -p {unit_dir}",
        *[f"install -m 0644 <rendered:{Path(p).name}> {unit_dir / Path(p).name}" for p in rendered["units"]],
        "systemctl --user daemon-reload",
        "systemctl --user enable --now htp-ollama.service",
        f"nft -c -f {nft_path} && nft -f {nft_path}",
    ]

    return {
        "version": __version__,
        "dry_run": True,
        "host_mutated": False,
        "tier": rendered["tier"],
        "air_gap": air_gap,
        "default_model": rendered["default_model"],
        "unit_targets": unit_targets,
        "nftables_target": str(nft_path),
        "commands": commands,
        "units": rendered["units"],
        "nftables_ruleset": nft["ruleset"],
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-ai")
def cli() -> None:
    """Hack the Planet OS local AI inference & air-gap runtime manager."""


@cli.command("status")
@click.option("--probe/--no-probe", default=False, show_default=True, help="Probe loopback inference ports.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_status(probe: bool, as_json: bool) -> None:
    """Display detected hardware, VRAM AI tier, and local inference runtime readiness."""
    status = get_runtime_status(probe_ports=probe)
    if as_json:
        click.echo(json.dumps(status, indent=2))
        return

    hw = status["hardware"]
    tc = status["tier_config"]
    table = Table(title=f"Hack the Planet OS Local AI Runtime Status (v{__version__})")
    table.add_column("Property", style="cyan")
    table.add_column("Value")
    table.add_row("Architecture / GPU", f"{hw['arch']} | {hw['gpu_name']} (VRAM={hw['vram_gb']} GB)")
    table.add_row("Recommended AI Tier", f"[bold green]{status['ai_tier']}[/bold green]")
    table.add_row("Default / Embed Models", f"{tc['default_model']} | {tc['embedding_model']}")
    table.add_row(
        "VRAM Tuning",
        f"ctx={tc['max_context']} ngl={tc['n_gpu_layers']} parallel={tc['num_parallel']} flash_attn={tc['flash_attention']}",
    )
    table.add_row("Air-Gap Default", str(status["policy"]["air_gap_default"]))
    table.add_row("Ollama Endpoint", f"{status['endpoints']['ollama']['bind']} (bin={status['binaries']['ollama']})")
    table.add_row("llama.cpp Endpoint", f"{status['endpoints']['llama_cpp']['bind']} (bin={status['binaries']['llama-server']})")
    console.print(table)


@cli.command("render-units")
@click.option("--tier", type=click.Choice(TIER_CHOICES), default="auto", show_default=True)
@click.option("--air-gap/--no-air-gap", default=True, show_default=True, help="Enforce loopback-only network isolation.")
@click.option(
    "--output-dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Optional directory to write htp-ollama.service and htp-llama-server.service.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_render_units(tier: str, air_gap: bool, output_dir: Path | None, as_json: bool) -> None:
    """Generate VRAM-tiered Ollama & llama.cpp systemd user units."""
    rendered = render_systemd_units(tier=tier, air_gap=air_gap)
    written: list[str] = []
    if output_dir is not None:
        out = output_dir.expanduser().resolve()
        out.mkdir(parents=True, exist_ok=True)
        for rel_path, content in rendered["units"].items():
            dest = out / Path(rel_path).name
            dest.write_text(content, encoding="utf-8")
            written.append(str(dest))

    if as_json:
        click.echo(json.dumps({**rendered, "written_files": written}, indent=2))
        return

    console.print(
        f"[bold cyan]Rendered systemd user units[/bold cyan] for tier=[green]{rendered['tier']}[/green] "
        f"(air_gap={rendered['air_gap']}, model={rendered['default_model']})"
    )
    for rel_path, content in rendered["units"].items():
        console.print(Panel(Syntax(content, "ini", theme="monokai"), title=rel_path, border_style="cyan"))
    if written:
        console.print(f"[green]Wrote unit files:[/green] {', '.join(written)}")


@cli.command("air-gap-rules")
@click.option("--mode", type=click.Choice(["air-gap", "byo-gateway"]), default="air-gap", show_default=True)
@click.option("--allow-rfc1918", is_flag=True, help="Permit local RFC1918 Ollama/llama.cpp peers.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_air_gap_rules(mode: str, allow_rfc1918: bool, as_json: bool) -> None:
    """Render nftables egress-isolation rules for local AI inference."""
    rules = render_air_gap_rules(mode=mode, allow_rfc1918=allow_rfc1918)
    if as_json:
        click.echo(json.dumps(rules, indent=2))
        return
    console.print(Panel(Syntax(rules["ruleset"], "bash", theme="monokai"), title=f"nftables ({rules['table']})", border_style="green"))


@cli.command("apply")
@click.option("--tier", type=click.Choice(TIER_CHOICES), default="auto", show_default=True)
@click.option("--air-gap/--no-air-gap", default=True, show_default=True)
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview units and nftables changes without mutating host.")
@click.option("--target-dir", type=click.Path(path_type=Path), default=None, help="Target systemd user unit directory.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_apply(tier: str, air_gap: bool, dry_run: bool, target_dir: Path | None, as_json: bool) -> None:
    """Preview applying AI systemd user units and air-gap nftables rules (defaults to --dry-run)."""
    plan = build_apply_plan(tier=tier, air_gap=air_gap, target_dir=target_dir)
    if not dry_run:
        raise click.ClickException(
            "Live systemd/nftables host mutation is disabled in v0.0.1-alpha; "
            "run with --dry-run or use `render-units --output-dir` to export units safely."
        )
    if as_json:
        click.echo(json.dumps(plan, indent=2))
        return

    console.print(
        f"[bold yellow][DRY-RUN][/bold yellow] AI runtime apply plan for tier=[cyan]{plan['tier']}[/cyan] "
        f"(air_gap={plan['air_gap']}, no host changes made):"
    )
    for idx, step in enumerate(plan["commands"], start=1):
        console.print(f"  {idx}. {step}")


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
