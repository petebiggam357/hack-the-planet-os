"""Declarative Pop!_OS 24.04 COSMIC Transformer & Hardware Provisioning CLI (`htp-setup`)."""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path
from typing import Any

import click
import yaml
from rich.console import Console
from rich.table import Table

from htp import __version__
from htp.ai import render_air_gap_rules, render_systemd_units
from htp.iot import render_iot_sensor_config
from htp.manifests import (
    HardwareProfile,
    detect_hardware,
    find_repo_root,
    load_manifest,
    recommend_flavor,
    validate_all_manifests,
)

console = Console()


def _resolve_system76_packages(
    system76_doc: dict[str, Any],
    base_arch: str,
    include_nvidia: bool,
) -> list[str]:
    """Collect System76 driver, firmware, power, and scheduler packages for the target arch."""
    packages: list[str] = []
    for group_name, group_cfg in system76_doc.get("groups", {}).items():
        if base_arch not in group_cfg.get("arches", []):
            continue
        if group_name == "nvidia_graphics" and not include_nvidia:
            continue
        for pkg in group_cfg.get("packages", []):
            if pkg not in packages:
                packages.append(pkg)
    return packages


def build_provisioning_plan(
    flavor: str,
    arch: str,
    ai_tier: str,
    repo_root: Path | None = None,
    with_system76: bool = False,
) -> dict[str, Any]:
    """Compile an ordered, deterministic provisioning plan from `manifests/*.yaml`."""
    root = repo_root or find_repo_root()
    core = load_manifest("core-native.yaml", root)
    ai_native = load_manifest("ai-native.yaml", root)
    ai_redteam = load_manifest("ai-redteam.yaml", root)
    toolboxes_doc = load_manifest("toolboxes.yaml", root)
    cosmic_ux = load_manifest("cosmic-ux.yaml", root)
    flavors_doc = load_manifest("flavors.yaml", root)
    pqc_doc = load_manifest("pqc-crypto.yaml", root)

    pqc_ear = pqc_doc.get("encryption_at_rest") or {}
    if pqc_doc.get("allow_downgrade") is not False or pqc_ear.get("required") is not True or pqc_ear.get("allow_unencrypted_install") is not False:
        raise click.ClickException("pqc-crypto.yaml must enforce mandatory PQC encryption with allow_downgrade: false")

    base_arch = "arm64" if arch == "arm64" else "amd64"
    flavor_key = f"{flavor}-{arch}"
    if flavor_key not in flavors_doc["flavors"]:
        raise click.ClickException(f"Unsupported flavor/arch combination: {flavor_key}")
    flavor_cfg = flavors_doc["flavors"][flavor_key]
    include_system76 = with_system76 or (flavor == "system76")
    include_nvidia = (arch == "amd64-nvidia") or bool(flavor_cfg.get("nvidia_driver", False))

    apt_packages: list[str] = []
    go_packages: list[str] = []
    rust_packages: list[str] = []
    uv_tools: list[str] = []
    redteam_tools: list[str] = []
    system76_packages: list[str] = []
    system76_etc_configs: dict[str, str] = {}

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

    if flavor == "iot":
        iot_nano = load_manifest("iot-nano.yaml", root)
        for group_cfg in iot_nano["groups"].values():
            if base_arch in group_cfg.get("arches", []):
                apt_packages.extend(group_cfg.get("tools", []))
        desktop_env = str(iot_nano.get("desktop_environment", "none (headless)"))
        budget_gb = flavor_cfg.get("size_budget_gb", 0.85)
        steps: list[dict[str, Any]] = [
            {
                "phase": "1. Headless IoT Nano Profile",
                "detail": (
                    f"{flavor_key}: desktop={desktop_env}, budget={budget_gb} GB, "
                    f"format={flavor_cfg['format']}, bootloader={flavor_cfg['bootloader']}"
                ),
            },
            {
                "phase": "2. IoT & Hardware Bus Core",
                "detail": f"{len(apt_packages)} headless IoT/bus/firmware/sensor tools from iot-nano.yaml",
            },
            {
                "phase": "3. Multi-Arch IoT Toolbox",
                "detail": f"{flavor} mode ({base_arch}): {', '.join(available_boxes)}",
            },
            {
                "phase": "4. Edge-Nano AI Runtime",
                "detail": (
                    f"Tier '{ai_tier}' -> {tier_cfg['default_model']} "
                    f"(mcp_over_ssh={bool(tier_cfg.get('mcp_over_ssh', False))}, "
                    f"air_gap={ai_native['policy']['air_gap_default']})"
                ),
            },
            {
                "phase": "5. Zero-Bloat Edge Posture",
                "detail": "Headless footprint (<900 MB): host red-team LLM venvs omitted (use htp-mcp over SSH)",
            },
            {
                "phase": "6. Headless Sensor & Egress Policy",
                "detail": "Stage htp-iot-sensor.service + nftables htp-iot-drop.nft (no COSMIC desktop)",
            },
        ]
    else:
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
        desktop_env = "COSMIC"
        steps = [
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

    if include_system76:
        system76_doc = load_manifest("system76.yaml", root)
        system76_packages = _resolve_system76_packages(
            system76_doc,
            base_arch=base_arch,
            include_nvidia=include_nvidia,
        )
        for pkg in system76_packages:
            if pkg not in apt_packages:
                apt_packages.append(pkg)
        system76_etc_configs = dict(system76_doc.get("etc_configs", {}))

    pqc_packages = [
        str(pkg) for pkg in (pqc_doc.get("groups") or {}).get("pqc_core", [])
    ]
    for pkg in pqc_packages:
        if pkg not in apt_packages:
            apt_packages.append(pkg)
    pqc_etc_configs = dict(pqc_doc.get("etc_configs", {}))
    pqc_ts = pqc_doc.get("transport_and_signing") or {}
    steps.append(
        {
            "phase": "7. Mandatory Quantum-First PQC Encryption (No Downgrade)",
            "detail": (
                f"LUKS2 {pqc_ear['allowed_ciphers'][0]} {pqc_ear['min_xts_key_bits']}-bit + "
                f"{pqc_ear['kdf']} + {pqc_ear['kem_wrapping']} | "
                f"TLS>={pqc_ts.get('tls_min_protocol', 'TLSv1.3')} + PQC SSH + "
                f"{pqc_ts.get('vpn_pq_psk', 'wireguard+rosenpass')} ({len(pqc_etc_configs)} /etc configs, allow_downgrade=false)"
            ),
        }
    )

    if include_system76:
        steps.append(
            {
                "phase": "8. System76 Hardware & COSMIC Tuning",
                "detail": (
                    f"{len(system76_packages)} System76 DKMS/power/scheduler packages + "
                    f"{len(system76_etc_configs)} /etc configs (modules-load, modprobe, udev, scheduler, profiles)"
                ),
            }
        )

    return {
        "version": __version__,
        "flavor_id": flavor_key,
        "arch": base_arch,
        "ai_tier": ai_tier,
        "desktop_environment": desktop_env,
        "size_budget_gb": flavor_cfg.get("size_budget_gb"),
        "default_model": tier_cfg["default_model"],
        "pqc_mandatory": True,
        "allow_downgrade": False,
        "pqc_packages": pqc_packages,
        "pqc_etc_configs": pqc_etc_configs,
        "system76_drivers": include_system76,
        "system76_packages": system76_packages,
        "system76_etc_configs": system76_etc_configs,
        "apt_packages": apt_packages,
        "go_packages": go_packages,
        "rust_packages": rust_packages,
        "uv_tools": uv_tools,
        "redteam_tools": redteam_tools,
        "toolboxes": available_boxes,
        "steps": steps,
    }


def _resolve_arch_and_tier(
    arch: str,
    ai_tier: str,
    hw: HardwareProfile,
    flavor: str = "core",
) -> tuple[str, str]:
    if arch == "auto":
        if hw.arch == "amd64" and hw.gpu_vendor == "nvidia" and flavor in {"core", "full", "system76"}:
            resolved_arch = "amd64-nvidia"
        else:
            resolved_arch = hw.arch
    else:
        resolved_arch = arch
    if ai_tier == "auto":
        resolved_tier = "edge-nano" if flavor == "iot" else hw.ai_tier
    else:
        resolved_tier = ai_tier
    return resolved_arch, resolved_tier


def _resolve_system76_enabled(
    flavor: str,
    with_system76: bool | None,
    hw: HardwareProfile,
) -> bool:
    if flavor == "system76":
        return True
    if with_system76 is not None:
        return with_system76
    return hw.is_system76 and flavor != "iot"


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
    """Detect host OS, architecture, CPU, memory, GPU, and recommended flavor/AI tier."""
    hw = detect_hardware()
    arch_display = (
        "amd64 (x86_64)"
        if hw.arch == "amd64"
        else ("arm64 (aarch64)" if hw.arch == "arm64" else hw.arch)
    )
    flavor_display = hw.recommended_flavor or recommend_flavor(
        arch=hw.arch,
        gpu_vendor=hw.gpu_vendor,
        is_system76=hw.is_system76,
        is_jetson=hw.is_jetson,
    )
    table = Table(title=f"Hack the Planet OS Hardware Profile (v{__version__})")
    table.add_column("Property", style="cyan")
    table.add_column("Detected Value")
    table.add_row("OS", f"{hw.os_name} (id={hw.os_id}, pop_os={hw.is_pop_os})")
    table.add_row("Architecture", arch_display)
    table.add_row("CPU", hw.cpu_model or "Unknown")
    table.add_row("System RAM", f"{hw.ram_gb} GB")
    table.add_row("GPU", f"{hw.gpu_name} (vendor={hw.gpu_vendor}, vram={hw.vram_gb} GB)")
    table.add_row(
        "System76 Hardware",
        f"Yes ({hw.system76_model or 'System76'})" if hw.is_system76 else "No",
    )
    table.add_row("Recommended Flavor", flavor_display)
    table.add_row("Recommended AI Tier", hw.ai_tier)
    console.print(table)


@cli.command("plan")
@click.option("--flavor", type=click.Choice(["core", "full", "iot", "system76"]), default="core", show_default=True)
@click.option("--arch", type=click.Choice(["auto", "amd64", "amd64-nvidia", "arm64"]), default="auto", show_default=True)
@click.option("--ai-tier", type=click.Choice(["auto", "edge-nano", "cpu-lite", "gpu-mid", "gpu-pro", "jetson-cuda"]), default="auto", show_default=True)
@click.option(
    "--with-system76/--no-with-system76",
    default=None,
    help="Include System76 drivers and /etc hardware configs (auto-enabled for --flavor system76 or System76 DMI).",
)
def cmd_plan(flavor: str, arch: str, ai_tier: str, with_system76: bool | None) -> None:
    """Render the ordered provisioning plan for a flavor, arch, and AI tier."""
    hw = detect_hardware()
    resolved_arch, resolved_tier = _resolve_arch_and_tier(arch, ai_tier, hw, flavor=flavor)
    system76_active = _resolve_system76_enabled(flavor=flavor, with_system76=with_system76, hw=hw)
    plan = build_provisioning_plan(
        flavor=flavor,
        arch=resolved_arch,
        ai_tier=resolved_tier,
        with_system76=system76_active,
    )

    table = Table(title=f"Provisioning Plan: {plan['flavor_id']} (AI tier: {plan['ai_tier']})")
    table.add_column("Phase", style="cyan")
    table.add_column("Action Summary")
    for step in plan["steps"]:
        table.add_row(step["phase"], step["detail"])
    console.print(table)


def _render_provision_script(plan: dict[str, Any]) -> str:
    """Render an offline-safe, executable provisioning script for chroot or target-root use."""
    apt_list = " ".join(shlex.quote(pkg) for pkg in plan["apt_packages"])
    go_cmds = "\n".join(
        f"    go install {shlex.quote(pkg)}" for pkg in plan["go_packages"]
    ) or "    :"
    rust_cmds = "\n".join(
        f"    cargo install --locked {shlex.quote(crate)}" for crate in plan["rust_packages"]
    ) or "    :"
    uv_cmds = "\n".join(
        f"    uv tool install {shlex.quote(tool)}" for tool in plan["uv_tools"]
    ) or "    :"
    box_list = ", ".join(plan["toolboxes"]) or "none"

    return (
        "#!/usr/bin/env bash\n"
        f"# Hack the Planet OS (htp-os) v{__version__} — Staged Chroot Provisioning Script\n"
        f"# Flavor: {plan['flavor_id']} | Arch: {plan['arch']} | AI Tier: {plan['ai_tier']}\n"
        "set -euo pipefail\n\n"
        "DRY_RUN=true\n"
        'if [[ "${1:-}" == "--execute" ]]; then\n'
        "    DRY_RUN=false\n"
        "fi\n\n"
        'echo "=== Hack the Planet OS Provisioner v'
        + __version__
        + f' ({plan["flavor_id"]} / {plan["ai_tier"]}) ==="\n'
        f'echo "Default model : {plan["default_model"]}"\n'
        f'echo "Toolboxes     : {box_list}"\n\n'
        'if [[ "${DRY_RUN}" == "true" ]]; then\n'
        f'    echo "[DRY-RUN] Would install {len(plan["apt_packages"])} APT packages, '
        f'{len(plan["go_packages"])} Go tools, {len(plan["rust_packages"])} Rust crates, '
        f'{len(plan["uv_tools"])} uv tools."\n'
        "    exit 0\n"
        "fi\n\n"
        "provision_apt() {\n"
        f"    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {apt_list}\n"
        "}\n\n"
        "provision_go() {\n"
        f"{go_cmds}\n"
        "}\n\n"
        "provision_rust() {\n"
        f"{rust_cmds}\n"
        "}\n\n"
        "provision_uv() {\n"
        f"{uv_cmds}\n"
        "}\n\n"
        "provision_apt\n"
        "provision_go\n"
        "provision_rust\n"
        "provision_uv\n"
    )


def stage_target_root(
    target_root: Path,
    flavor: str,
    arch: str,
    ai_tier: str,
    repo_root: Path | None = None,
    with_system76: bool = False,
) -> dict[str, Any]:
    """Stage Hack the Planet OS configuration, units, firewall, and dotfiles into `target_root`."""
    root = repo_root or find_repo_root()
    resolved_target = target_root.expanduser().resolve()
    if resolved_target == Path("/"):
        raise click.ClickException("Refusing to stage directly into '/' (specify a dedicated chroot or staging directory).")

    errors = validate_all_manifests(root)
    if errors:
        raise click.ClickException("Manifest validation failed:\n" + "\n".join(errors))

    include_system76 = with_system76 or (flavor == "system76")
    plan = build_provisioning_plan(
        flavor=flavor,
        arch=arch,
        ai_tier=ai_tier,
        repo_root=root,
        with_system76=include_system76,
    )
    units_result = render_systemd_units(tier=ai_tier, air_gap=True, repo_root=root)
    nft_result = render_air_gap_rules(mode="air-gap", repo_root=root)

    if flavor == "iot":
        asset_sources = {
            "etc/skel/.config/htp/htp.zsh": root / "cosmic" / "shell" / "htp.zsh",
            "schemas/scope.schema.json": root / "schemas" / "scope.schema.json",
        }
    else:
        asset_sources = {
            "etc/skel/.config/cosmic/htp-dark.ron": root / "cosmic" / "theme" / "htp-dark.ron",
            "etc/skel/.config/starship.toml": root / "cosmic" / "shell" / "starship.toml",
            "etc/skel/.config/htp/htp.zsh": root / "cosmic" / "shell" / "htp.zsh",
            "schemas/scope.schema.json": root / "schemas" / "scope.schema.json",
        }
    pqc_doc = load_manifest("pqc-crypto.yaml", root)
    pqc_ear = pqc_doc.get("encryption_at_rest") or {}
    if pqc_doc.get("allow_downgrade") is not False or pqc_ear.get("required") is not True or pqc_ear.get("allow_unencrypted_install") is not False:
        raise click.ClickException("pqc-crypto.yaml must enforce mandatory PQC encryption with allow_downgrade: false")
    for src_rel, target_path in (pqc_doc.get("etc_configs") or {}).items():
        dest_rel = str(target_path).lstrip("/")
        asset_sources[dest_rel] = root / src_rel

    if include_system76:
        system76_doc = load_manifest("system76.yaml", root)
        for src_rel, target_path in system76_doc.get("etc_configs", {}).items():
            dest_rel = str(target_path).lstrip("/")
            asset_sources[dest_rel] = root / src_rel
    for rel, src_path in asset_sources.items():
        if not src_path.is_file():
            raise click.ClickException(f"Missing required staging asset for '{rel}': {src_path}")

    flavor_doc = {
        "version": __version__,
        "base_os": "Pop!_OS 24.04 LTS",
        "codename": "noble",
        "flavor": flavor,
        "flavor_id": plan["flavor_id"],
        "arch": plan["arch"],
        "ai_tier": plan["ai_tier"],
        "desktop_environment": plan["desktop_environment"],
        "size_budget_gb": plan["size_budget_gb"],
        "default_model": plan["default_model"],
        "pqc_mandatory": True,
        "allow_downgrade": False,
        "encryption_at_rest": dict(pqc_ear),
        "pqc_packages": plan["pqc_packages"],
        "system76_drivers": include_system76,
        "system76_packages": plan["system76_packages"],
        "air_gap_default": True,
        "apt_packages": plan["apt_packages"],
        "go_packages": plan["go_packages"],
        "rust_packages": plan["rust_packages"],
        "uv_tools": plan["uv_tools"],
        "redteam_tools": plan["redteam_tools"],
        "toolboxes": plan["toolboxes"],
        "steps": plan["steps"],
    }

    staged_files: dict[str, tuple[str, int]] = {
        "etc/htp-os/flavor.yaml": (yaml.safe_dump(flavor_doc, sort_keys=False), 0o644),
        "etc/htp-os/htp-provision.sh": (_render_provision_script(plan), 0o755),
        "etc/nftables.d/htp-ai-airgap.nft": (nft_result["ruleset"], 0o644),
        "usr/lib/systemd/user/htp-ollama.service": (
            units_result["units"]["systemd/user/htp-ollama.service"],
            0o644,
        ),
        "usr/lib/systemd/user/htp-llama-server.service": (
            units_result["units"]["systemd/user/htp-llama-server.service"],
            0o644,
        ),
    }
    if flavor == "iot":
        iot_sensor = render_iot_sensor_config(mode="purple-edge", iface="eth0", execute=False)
        staged_files["etc/systemd/system/htp-iot-sensor.service"] = (iot_sensor["service_unit"], 0o644)
        staged_files["etc/nftables.d/htp-iot-drop.nft"] = (iot_sensor["nftables_policy"], 0o644)
    for rel, src_path in asset_sources.items():
        staged_files[rel] = (src_path.read_text(encoding="utf-8"), 0o644)

    written_paths: list[str] = []
    for rel_path, (content, mode) in staged_files.items():
        dest = resolved_target / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        os.chmod(dest, mode)
        written_paths.append(rel_path)

    return {
        "version": __version__,
        "target_root": str(resolved_target),
        "flavor_id": plan["flavor_id"],
        "arch": plan["arch"],
        "ai_tier": plan["ai_tier"],
        "pqc_mandatory": True,
        "allow_downgrade": False,
        "system76_drivers": include_system76,
        "files": sorted(written_paths),
    }


@cli.command("apply")
@click.option("--flavor", type=click.Choice(["core", "full", "iot", "system76"]), default="core", show_default=True)
@click.option("--arch", type=click.Choice(["auto", "amd64", "amd64-nvidia", "arm64"]), default="auto", show_default=True)
@click.option("--ai-tier", type=click.Choice(["auto", "edge-nano", "cpu-lite", "gpu-mid", "gpu-pro", "jetson-cuda"]), default="auto", show_default=True)
@click.option(
    "--with-system76/--no-with-system76",
    default=None,
    help="Include System76 drivers and /etc hardware configs (auto-enabled for --flavor system76 or System76 DMI).",
)
@click.option(
    "--target-root",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Stage non-destructive config, systemd units, nftables rules, and dotfiles into DIR.",
)
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview changes without modifying the host.")
@click.option("--force", is_flag=True, help="Legacy flag; bare host --execute without --target-root remains disabled.")
def cmd_apply(
    flavor: str,
    arch: str,
    ai_tier: str,
    with_system76: bool | None,
    target_root: Path | None,
    dry_run: bool,
    force: bool,
) -> None:
    """Transform a Pop!_OS 24.04 system or staged root into Hack the Planet OS (defaults to --dry-run)."""
    root = find_repo_root()
    errors = validate_all_manifests(root)
    if errors:
        raise click.ClickException("Manifest validation failed:\n" + "\n".join(errors))

    hw = detect_hardware()
    resolved_arch, resolved_tier = _resolve_arch_and_tier(arch, ai_tier, hw, flavor=flavor)
    system76_active = _resolve_system76_enabled(flavor=flavor, with_system76=with_system76, hw=hw)
    plan = build_provisioning_plan(
        flavor=flavor,
        arch=resolved_arch,
        ai_tier=resolved_tier,
        repo_root=root,
        with_system76=system76_active,
    )

    if dry_run:
        target_note = f" (would stage into {target_root})" if target_root is not None else ""
        s76_note = ", system76=enabled" if system76_active else ""
        console.print(
            f"[bold yellow][DRY-RUN][/bold yellow] Validated plan for {plan['flavor_id']} "
            f"(AI tier: {plan['ai_tier']}{s76_note}){target_note}. No host changes made."
        )
        for step in plan["steps"]:
            console.print(f"  - {step['phase']}: {step['detail']}")
        return

    if target_root is None:
        _ = force  # preserved for CLI compatibility; bare host mutation is intentionally disabled
        raise click.ClickException(
            "Refusing bare host --execute without --target-root to protect the running OS. "
            "Pass --target-root <dir> for non-destructive staged provisioning, use --dry-run, "
            "or run build/iso/build-iso.sh."
        )

    staged = stage_target_root(
        target_root=target_root,
        flavor=flavor,
        arch=resolved_arch,
        ai_tier=resolved_tier,
        repo_root=root,
        with_system76=system76_active,
    )
    console.print(
        f"[bold green][STAGED][/bold green] Provisioned {staged['flavor_id']} (AI tier: {staged['ai_tier']}) "
        f"into {staged['target_root']} ({len(staged['files'])} files written)."
    )
    for rel in staged["files"]:
        console.print(f"  + {rel}")


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
