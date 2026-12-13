"""Unified umbrella operator CLI (`htp`) for Hack the Planet OS."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from htp import __version__
from htp.ai import cli as ai_cli
from htp.audit import cli as audit_cli
from htp.banner import cli as banner_cli
from htp.banner import print_banner
from htp.blue import cli as blue_cli
from htp.chain import cli as chain_cli
from htp.eng import cli as eng_cli
from htp.eng import get_active_engagement_name, get_engagements_root
from htp.iot import cli as iot_cli
from htp.kb import cli as kb_cli
from htp.lab import cli as lab_cli
from htp.manifests import detect_hardware, find_repo_root, validate_all_manifests
from htp.mcp_server import cli as mcp_cli
from htp.pkg import cli as pkg_cli
from htp.pkg import collect_pkg_status
from htp.pqc import cli as pqc_cli
from htp.report import cli as report_cli
from htp.scope import load_scope, verify_audit_log
from htp.setup import cli as setup_cli
from htp.toolbox import cli as toolbox_cli

console = Console()

DOCTOR_TOOLCHAIN_BINARIES = (
    "python3",
    "git",
    "podman",
    "docker",
    "distrobox",
    "ollama",
    "llama-server",
    "nmap",
    "nuclei",
    "uv",
    "cargo",
    "rustc",
    "xorriso",
    "lb",
)


def collect_doctor_report(
    repo_root: Path | None = None,
    engagements_root: Path | None = None,
) -> dict[str, Any]:
    """Collect manifest health, hardware profile, toolchain availability, and active engagement status."""
    root = repo_root or find_repo_root()
    manifest_errors = validate_all_manifests(root)
    hw = detect_hardware()

    toolchain: dict[str, str | None] = {
        binary: shutil.which(binary) for binary in DOCTOR_TOOLCHAIN_BINARIES
    }
    installed_count = sum(1 for path in toolchain.values() if path is not None)

    eng_root = get_engagements_root(engagements_root)
    active_name = get_active_engagement_name(eng_root)
    engagement_status: dict[str, Any] = {
        "root": str(eng_root),
        "active": active_name,
        "status": "none",
        "healthy": True,
    }
    if active_name:
        eng_dir = (eng_root / active_name).resolve()
        if not eng_dir.is_dir():
            engagement_status.update(
                {
                    "status": "missing",
                    "healthy": False,
                    "error": f"Active engagement directory missing: {eng_dir}",
                }
            )
        else:
            try:
                cfg, scope_sha = load_scope(eng_dir / "scope.yaml", repo_root=root)
                valid, entries, err = verify_audit_log(eng_dir / "audit.jsonl")
                engagement_status.update(
                    {
                        "status": "valid" if valid else "invalid-audit",
                        "healthy": bool(valid),
                        "mode": cfg.get("mode"),
                        "scope_sha256": scope_sha,
                        "audit_valid": valid,
                        "audit_entries": entries,
                        "audit_error": err,
                    }
                )
            except Exception as exc:
                engagement_status.update(
                    {
                        "status": "invalid-scope",
                        "healthy": False,
                        "error": str(exc),
                    }
                )

    overall_ok = (len(manifest_errors) == 0) and bool(engagement_status["healthy"])
    return {
        "version": __version__,
        "brand": "Hack the Planet OS",
        "repo_root": str(root),
        "healthy": overall_ok,
        "manifests": {
            "valid": len(manifest_errors) == 0,
            "error_count": len(manifest_errors),
            "errors": manifest_errors,
        },
        "hardware": {
            "os_id": hw.os_id,
            "os_name": hw.os_name,
            "arch": hw.arch,
            "ram_gb": hw.ram_gb,
            "gpu_vendor": hw.gpu_vendor,
            "gpu_name": hw.gpu_name,
            "vram_gb": hw.vram_gb,
            "ai_tier": hw.ai_tier,
            "is_pop_os": hw.is_pop_os,
            "is_jetson": hw.is_jetson,
            "is_system76": hw.is_system76,
            "system76_model": hw.system76_model,
            "cpu_model": hw.cpu_model,
            "recommended_flavor": hw.recommended_flavor,
        },
        "toolchain": {
            "installed": installed_count,
            "total": len(DOCTOR_TOOLCHAIN_BINARIES),
            "binaries": toolchain,
        },
        "tool_catalog": collect_pkg_status(repo_root=root),
        "engagement": engagement_status,
    }


@click.group(
    context_settings={"help_option_names": ["-h", "--help"]},
    invoke_without_command=True,
)
@click.version_option(version=__version__, prog_name="htp")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """Hack the Planet OS unified operator CLI (`htp`)."""
    if ctx.invoked_subcommand is None:
        if sys.stdout.isatty():
            print_banner()
        click.echo(ctx.get_help())


@cli.command("version")
def cmd_version() -> None:
    """Display Hack the Planet OS version and platform identifier."""
    console.print(f"Hack the Planet OS (htp-os) v{__version__}")


@cli.command("doctor")
@click.option("--root", type=click.Path(path_type=Path), default=None, help="Override engagements root directory.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_doctor(root: Path | None, as_json: bool) -> None:
    """Run manifest validation, hardware detection, toolchain check, and active engagement status."""
    diag = collect_doctor_report(engagements_root=root)
    if as_json:
        click.echo(json.dumps(diag, indent=2))
        if not diag["healthy"]:
            sys.exit(1)
        return

    table = Table(title=f"Hack the Planet OS Doctor Summary (v{__version__})")
    table.add_column("Check", style="cyan")
    table.add_column("Status")
    table.add_column("Details")

    m_ok = diag["manifests"]["valid"]
    table.add_row(
        "Manifests & Schemas",
        "[green]PASS[/green]" if m_ok else "[red]FAIL[/red]",
        "All manifests, schemas, and Containerfiles valid"
        if m_ok
        else "; ".join(diag["manifests"]["errors"]),
    )

    hw = diag["hardware"]
    table.add_row(
        "Hardware & AI Tier",
        "[green]DETECTED[/green]",
        f"{hw['os_name']} | arch={hw['arch']} | RAM={hw['ram_gb']} GB | GPU={hw['gpu_name']} | tier={hw['ai_tier']}",
    )

    tc = diag["toolchain"]
    present = [name for name, path in tc["binaries"].items() if path is not None]
    missing = [name for name, path in tc["binaries"].items() if path is None]
    table.add_row(
        "Operator Toolchain",
        f"[cyan]{tc['installed']}/{tc['total']} PRESENT[/cyan]",
        f"Present: {', '.join(present) or 'none'} | Missing: {', '.join(missing) or 'none'}",
    )

    cat = diag.get("tool_catalog", {})
    if cat:
        table.add_row(
            "Tool Arsenal Catalog",
            f"[green]{cat.get('catalog_tool_count', 0)} CURATED[/green]",
            f"{cat.get('category_count', 15)} categories | {cat.get('toolbox_count', 15)} toolboxes | {cat.get('arsenal_target_count', 600)}+ target parity",
        )

    eng = diag["engagement"]
    if eng["active"] is None:
        eng_badge = "[yellow]NONE[/yellow]"
        eng_detail = f"No active engagement under {eng['root']}"
    elif eng["healthy"]:
        eng_badge = "[green]VALID[/green]"
        eng_detail = f"{eng['active']} (mode={eng.get('mode')}, audit_entries={eng.get('audit_entries')})"
    else:
        eng_badge = "[red]ERROR[/red]"
        eng_detail = f"{eng['active']}: {eng.get('audit_error') or eng.get('error')}"
    table.add_row("Active Engagement", eng_badge, eng_detail)

    console.print(table)
    if not diag["healthy"]:
        sys.exit(1)


cli.add_command(setup_cli, name="setup")
cli.add_command(eng_cli, name="eng")
cli.add_command(mcp_cli, name="mcp")
cli.add_command(kb_cli, name="kb")
cli.add_command(lab_cli, name="lab")
cli.add_command(ai_cli, name="ai")
cli.add_command(audit_cli, name="audit")
cli.add_command(blue_cli, name="blue")
cli.add_command(chain_cli, name="chain")
cli.add_command(iot_cli, name="iot")
cli.add_command(report_cli, name="report")
cli.add_command(pqc_cli, name="pqc")
cli.add_command(toolbox_cli, name="toolbox")
cli.add_command(pkg_cli, name="tools")
cli.add_command(pkg_cli, name="pkg")
cli.add_command(banner_cli, name="banner")


def main() -> None:
    """Console script entry point."""
    cli(obj={})


if __name__ == "__main__":
    main()
