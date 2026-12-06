"""Declarative Pop!_OS 24.04 COSMIC Transformer & Hardware Provisioning CLI (`htp-setup`)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from htp import __version__
from htp.manifests import (
    HardwareProfile,
    detect_hardware,
    find_repo_root,
    load_manifest,
    validate_all_manifests,
)

console = Console()


def build_provisioning_plan(
    flavor: str,
    arch: str,
    ai_tier: str,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Compile an ordered, deterministic provisioning plan from `manifests/*.yaml`."""
    root = repo_root or find_repo_root()
    core = load_manifest("core-native.yaml", root)
    ai_native = load_manifest("ai-native.yaml", root)
    ai_redteam = load_manifest("ai-redteam.yaml", root)
    toolboxes_doc = load_manifest("toolboxes.yaml", root)
    cosmic_ux = load_manifest("cosmic-ux.yaml", root)
    flavors_doc = load_manifest("flavors.yaml", root)

    base_arch = "arm64" if arch == "arm64" else "amd64"
    flavor_key = f"{flavor}-{arch}"
    if flavor_key not in flavors_doc["flavors"]:
        raise click.ClickException(f"Unsupported flavor/arch combination: {flavor_key}")
    flavor_cfg = flavors_doc["flavors"][flavor_key]

    apt_packages: list[str] = []
    go_packages: list[str] = []
    rust_packages: list[str] = []
    uv_tools: list[str] = []

    for group_cfg in core["groups"].values():
        if base_arch in group_cfg.get("arches", []):
            apt_packages.extend(group_cfg.get("apt", []))
            go_packages.extend(group_cfg.get("go", []))
            rust_packages.extend(group_cfg.get("rust", []))
            uv_tools.extend(group_cfg.get("uv", []))

    redteam_tools = [
        f"{name} ({cfg['package']})"
        for name, cfg in ai_redteam["frameworks"].items()
        if base_arch in cfg.get("arches", [])
    ]

    tier_cfg = ai_native["hardware_tiers"].get(ai_tier)
    if tier_cfg is None:
        raise click.ClickException(f"Unknown AI tier: {ai_tier}")

    selected_boxes = list(flavor_cfg.get("prebaked_toolboxes", []))
    if flavor == "core":
        # Core pulls on demand rather than pre-baking into ISO, but lists all compatible boxes
        available_boxes = [
            name
            for name, box in toolboxes_doc["toolboxes"].items()
            if f"linux/{base_arch}" in box.get("platforms", [])
        ]
    else:
        available_boxes = selected_boxes

    steps: list[dict[str, Any]] = [
        {
            "phase": "1. Pop!_OS 24.04 Base Policy",
            "detail": (
                f"Verify {core['base_os']} ({core['codename']}), "
                f"APT+Flatpak (snap={core['packaging_policy']['snap']}), "
                f"UEFI {core['packaging_policy']['bootloader_uefi']}"
            ),
        },
        {
            "phase": "2. Native Security Core",
            "detail": f"{len(apt_packages)} APT pkgs, {len(go_packages)} Go tools, {len(rust_packages)} Rust crates, {len(uv_tools)} uv tools",
        },
        {
            "phase": "3. First-Party Multi-Arch Toolboxes",
            "detail": f"{flavor} mode ({base_arch}): {', '.join(available_boxes)}",
        },
        {
            "phase": "4. Local-First AI Runtime",
            "detail": f"Tier '{ai_tier}' -> Ollama ({tier_cfg['default_model']}) + Air-Gap default={ai_native['policy']['air_gap_default']}",
        },
        {
            "phase": "5. AI Red-Team Suite (uv)",
            "detail": ", ".join(redteam_tools),
        },
        {
            "phase": "6. COSMIC Cyber UX & OpSec",
            "detail": (
                f"Theme {cosmic_ux['theme_file']}, {len(cosmic_ux['workspaces'])} workspaces, "
                f"{len(cosmic_ux['applets'])} Rust applets, {cosmic_ux['opsec']['helper_script']}"
            ),
        },
    ]

    return {
        "version": __version__,
        "flavor_id": flavor_key,
        "arch": base_arch,
        "ai_tier": ai_tier,
        "default_model": tier_cfg["default_model"],
        "apt_packages": apt_packages,
        "go_packages": go_packages,
        "rust_packages": rust_packages,
        "uv_tools": uv_tools,
        "redteam_tools": redteam_tools,
        "toolboxes": available_boxes,
        "steps": steps,
    }


def _resolve_arch_and_tier(arch: str, ai_tier: str, hw: HardwareProfile) -> tuple[str, str]:
    resolved_arch = hw.arch if arch == "auto" else arch
    resolved_tier = hw.ai_tier if ai_tier == "auto" else ai_tier
    return resolved_arch, resolved_tier


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-setup")
def cli() -> None:
    """Hack the Planet OS Pop!_OS 24.04 COSMIC transformer & validator."""


@cli.command("validate")
def cmd_validate() -> None:
    """Validate all YAML manifests, JSON schemas, and Containerfile references."""
    root = find_repo_root()
    errors = validate_all_manifests(root)
    if errors:
        for err in errors:
            console.print(f"[red]ERROR:[/red] {err}")
        sys.exit(1)
    console.print(f"[green]All htp-os v{__version__} manifests, schemas, and Containerfiles are VALID.[/green]")


@cli.command("detect-hw")
def cmd_detect_hw() -> None:
    """Detect host OS, architecture, memory, GPU, and recommended local AI tier."""
    hw = detect_hardware()
    table = Table(title=f"Hack the Planet OS Hardware Profile (v{__version__})")
    table.add_column("Property", style="cyan")
    table.add_column("Detected Value")
    table.add_row("OS", f"{hw.os_name} (id={hw.os_id}, pop_os={hw.is_pop_os})")
    table.add_row("Architecture", hw.arch)
    table.add_row("System RAM", f"{hw.ram_gb} GB")
    table.add_row("GPU", f"{hw.gpu_name} (vendor={hw.gpu_vendor}, vram={hw.vram_gb} GB)")
    table.add_row("Recommended AI Tier", hw.ai_tier)
    console.print(table)


@cli.command("plan")
@click.option("--flavor", type=click.Choice(["core", "full"]), default="core", show_default=True)
@click.option("--arch", type=click.Choice(["auto", "amd64", "amd64-nvidia", "arm64"]), default="auto", show_default=True)
@click.option("--ai-tier", type=click.Choice(["auto", "cpu-lite", "gpu-mid", "gpu-pro", "jetson-cuda"]), default="auto", show_default=True)
def cmd_plan(flavor: str, arch: str, ai_tier: str) -> None:
    """Render the ordered provisioning plan for a flavor, arch, and AI tier."""
    hw = detect_hardware()
    resolved_arch, resolved_tier = _resolve_arch_and_tier(arch, ai_tier, hw)
    plan = build_provisioning_plan(flavor=flavor, arch=resolved_arch, ai_tier=resolved_tier)

    table = Table(title=f"Provisioning Plan: {plan['flavor_id']} (AI tier: {plan['ai_tier']})")
    table.add_column("Phase", style="cyan")
    table.add_column("Action Summary")
    for step in plan["steps"]:
        table.add_row(step["phase"], step["detail"])
    console.print(table)


@cli.command("apply")
@click.option("--flavor", type=click.Choice(["core", "full"]), default="core", show_default=True)
@click.option("--arch", type=click.Choice(["auto", "amd64", "amd64-nvidia", "arm64"]), default="auto", show_default=True)
@click.option("--ai-tier", type=click.Choice(["auto", "cpu-lite", "gpu-mid", "gpu-pro", "jetson-cuda"]), default="auto", show_default=True)
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview changes without modifying the host.")
@click.option("--force", is_flag=True, help="Allow --execute on non-Pop!_OS hosts (use with caution).")
def cmd_apply(flavor: str, arch: str, ai_tier: str, dry_run: bool, force: bool) -> None:
    """Transform a Pop!_OS 24.04 system into Hack the Planet OS (defaults to --dry-run)."""
    root = find_repo_root()
    errors = validate_all_manifests(root)
    if errors:
        raise click.ClickException("Manifest validation failed:\n" + "\n".join(errors))

    hw = detect_hardware()
    resolved_arch, resolved_tier = _resolve_arch_and_tier(arch, ai_tier, hw)
    plan = build_provisioning_plan(flavor=flavor, arch=resolved_arch, ai_tier=resolved_tier, repo_root=root)

    if dry_run:
        console.print(f"[bold yellow][DRY-RUN][/bold yellow] Validated plan for {plan['flavor_id']} (AI tier: {plan['ai_tier']}). No host changes made.")
        for step in plan["steps"]:
            console.print(f"  - {step['phase']}: {step['detail']}")
        return

    if not hw.is_pop_os and not force:
        raise click.ClickException(
            f"Refusing --execute on non-Pop!_OS host (detected id='{hw.os_id}'). Pass --force to override."
        )

    raise click.ClickException(
        "Live host package mutation is disabled in v0.0.1-alpha MVP; use --dry-run or build/iso/build-iso.sh."
    )


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
