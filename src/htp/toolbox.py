"""First-Party Multi-Arch OCI Toolbox Manager (`htp-toolbox`) for Hack the Planet OS."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from htp import __version__
from htp.manifests import find_repo_root, load_manifest, normalize_arch

console = Console()

SUPPORTED_ARCHES = ("amd64", "arm64")


def load_toolboxes_manifest(repo_root: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Load `manifests/toolboxes.yaml` and return `(repo_root, parsed_manifest)`."""
    root = repo_root or find_repo_root()
    doc = load_manifest("toolboxes.yaml", root)
    return root, doc


def detect_container_runtimes() -> dict[str, dict[str, Any]]:
    """Probe availability and version strings for podman, docker, and distrobox."""
    runtimes: dict[str, dict[str, Any]] = {}
    for tool in ("podman", "docker", "distrobox"):
        exe = shutil.which(tool)
        version_str = None
        if exe:
            try:
                proc = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=3, check=False)
                if proc.returncode == 0:
                    version_str = (proc.stdout or proc.stderr).strip().splitlines()[0]
            except (OSError, subprocess.SubprocessError):
                version_str = None
        runtimes[tool] = {
            "installed": exe is not None,
            "path": exe,
            "version": version_str,
        }
    return runtimes


def _resolve_target_boxes(toolboxes: dict[str, Any], box_arg: str) -> list[str]:
    if box_arg == "all":
        return list(toolboxes.keys())
    if box_arg not in toolboxes:
        available = ", ".join(toolboxes.keys())
        raise click.ClickException(f"Unknown toolbox '{box_arg}'. Available: {available}")
    return [box_arg]


def _resolve_arch(arch: str | None) -> str:
    if arch is None:
        detected = normalize_arch()
        return detected if detected in SUPPORTED_ARCHES else "amd64"
    if arch not in SUPPORTED_ARCHES:
        raise click.ClickException(f"Unsupported architecture '{arch}'. Choose from: {', '.join(SUPPORTED_ARCHES)}")
    return arch


def _preferred_oci_runtime(runtimes: dict[str, dict[str, Any]] | None = None) -> str:
    rt = runtimes or detect_container_runtimes()
    if rt["podman"]["installed"]:
        return "podman"
    if rt["docker"]["installed"]:
        return "docker"
    return "podman"


def build_toolbox_plan(
    box: str,
    arch: str | None = None,
    repo_root: Path | None = None,
    runtime: str | None = None,
) -> dict[str, Any]:
    """Construct deterministic OCI build commands for one or all first-party toolboxes."""
    root, doc = load_toolboxes_manifest(repo_root)
    toolboxes = doc.get("toolboxes", {})
    names = _resolve_target_boxes(toolboxes, box)
    resolved_arch = _resolve_arch(arch)
    platform = f"linux/{resolved_arch}"

    runtimes = detect_container_runtimes()
    chosen_runtime = runtime or _preferred_oci_runtime(runtimes)

    builds: list[dict[str, Any]] = []
    for name in names:
        cfg = toolboxes[name]
        platforms = cfg.get("platforms", [])
        if platform not in platforms:
            raise click.ClickException(f"Toolbox '{name}' does not support platform '{platform}' (has {platforms}).")
        cf_rel = cfg.get("containerfile", "")
        cf_path = (root / cf_rel).resolve()
        if not cf_path.is_file():
            raise click.ClickException(f"Missing Containerfile for '{name}': {cf_path}")

        image = cfg["image"]
        context_dir = cf_path.parent
        if chosen_runtime == "docker":
            argv = [
                "docker",
                "buildx",
                "build",
                "--platform",
                platform,
                "-t",
                image,
                "-f",
                str(cf_path),
                str(context_dir),
            ]
        else:
            argv = [
                "podman",
                "build",
                "--platform",
                platform,
                "-t",
                image,
                "-f",
                str(cf_path),
                str(context_dir),
            ]
        builds.append(
            {
                "box": name,
                "image": image,
                "platform": platform,
                "containerfile": str(cf_path),
                "context_dir": str(context_dir),
                "argv": argv,
                "command": shlex.join(argv),
            }
        )

    return {
        "version": __version__,
        "arch": resolved_arch,
        "platform": platform,
        "runtime": chosen_runtime,
        "builds": builds,
    }


def render_shim_script(box_name: str, box_cfg: dict[str, Any], binary: str) -> str:
    """Render an executable host bash shim wrapping distrobox-enter / podman run for a toolbox binary."""
    image = box_cfg["image"]
    net_flag = "--network host " if box_cfg.get("host_network") else ""
    gpu_flag = "--device nvidia.com/gpu=all " if box_cfg.get("gpu_passthrough") else ""
    quoted_image = shlex.quote(image)
    quoted_bin = shlex.quote(binary)
    quoted_box = shlex.quote(box_name)

    return f"""#!/usr/bin/env bash
set -euo pipefail
# Hack the Planet OS (v{__version__}) host shim for '{binary}' -> {box_name}

HTP_BOX_NAME={quoted_box}
HTP_BOX_IMAGE={quoted_image}
HTP_BIN={quoted_bin}

if command -v distrobox-enter >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then
  if podman container exists "${{HTP_BOX_NAME}}" >/dev/null 2>&1; then
    exec distrobox-enter "${{HTP_BOX_NAME}}" -- "${{HTP_BIN}}" "$@"
  fi
fi

TTY_FLAGS=()
if [ -t 0 ] && [ -t 1 ]; then
  TTY_FLAGS+=("-t")
fi

if command -v podman >/dev/null 2>&1; then
  exec podman run --rm -i "${{TTY_FLAGS[@]}}" {net_flag}{gpu_flag}-v "${{PWD}}:/workspace" -w /workspace "${{HTP_BOX_IMAGE}}" "${{HTP_BIN}}" "$@"
elif command -v docker >/dev/null 2>&1; then
  exec docker run --rm -i "${{TTY_FLAGS[@]}}" {net_flag}-v "${{PWD}}:/workspace" -w /workspace "${{HTP_BOX_IMAGE}}" "${{HTP_BIN}}" "$@"
else
  echo "htp-toolbox error: neither podman nor docker is installed on PATH." >&2
  exit 127
fi
"""


def export_toolbox_shims(
    box: str,
    bin_dir: Path | None = None,
    dry_run: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Generate (or preview in dry-run) host shim scripts for exported binaries of a toolbox."""
    _, doc = load_toolboxes_manifest(repo_root)
    toolboxes = doc.get("toolboxes", {})
    names = _resolve_target_boxes(toolboxes, box)

    target_dir = (
        bin_dir.expanduser().resolve()
        if bin_dir is not None
        else Path(os.environ.get("HTP_SHIM_DIR") or (Path.home() / ".local" / "bin")).expanduser().resolve()
    )

    shims: list[dict[str, Any]] = []
    if not dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)

    for name in names:
        cfg = toolboxes[name]
        for binary in cfg.get("exported_binaries", []):
            shim_path = target_dir / binary
            content = render_shim_script(name, cfg, binary)
            if not dry_run:
                shim_path.write_text(content, encoding="utf-8")
                shim_path.chmod(0o755)
            shims.append(
                {
                    "box": name,
                    "binary": binary,
                    "image": cfg["image"],
                    "path": str(shim_path),
                    "written": not dry_run,
                    "script": content,
                }
            )

    return {
        "version": __version__,
        "box": box,
        "bin_dir": str(target_dir),
        "dry_run": dry_run,
        "count": len(shims),
        "shims": shims,
    }


def build_run_argv(
    box: str,
    command: list[str],
    arch: str | None = None,
    workdir: Path | None = None,
    repo_root: Path | None = None,
    runtime: str | None = None,
) -> dict[str, Any]:
    """Construct the container execution argv for `htp-toolbox run`."""
    if not command:
        raise click.ClickException("No command provided to run inside the toolbox.")
    _, doc = load_toolboxes_manifest(repo_root)
    toolboxes = doc.get("toolboxes", {})
    if box not in toolboxes:
        available = ", ".join(toolboxes.keys())
        raise click.ClickException(f"Unknown toolbox '{box}'. Available: {available}")

    cfg = toolboxes[box]
    runtimes = detect_container_runtimes()
    chosen_runtime = runtime or _preferred_oci_runtime(runtimes)
    mount_dir = (workdir or Path.cwd()).resolve()

    argv: list[str] = [chosen_runtime, "run", "--rm", "-i"]
    if arch is not None:
        resolved_arch = _resolve_arch(arch)
        platform = f"linux/{resolved_arch}"
        if platform not in cfg.get("platforms", []):
            raise click.ClickException(f"Toolbox '{box}' does not support platform '{platform}'.")
        argv.extend(["--platform", platform])
    if cfg.get("host_network"):
        argv.extend(["--network", "host"])
    if cfg.get("gpu_passthrough") and chosen_runtime == "podman":
        argv.extend(["--device", "nvidia.com/gpu=all"])
    argv.extend(["-v", f"{mount_dir}:/workspace", "-w", "/workspace", cfg["image"], *command])

    return {
        "version": __version__,
        "box": box,
        "image": cfg["image"],
        "runtime": chosen_runtime,
        "workdir": str(mount_dir),
        "argv": argv,
        "command": shlex.join(argv),
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-toolbox")
def cli() -> None:
    """Hack the Planet OS first-party multi-arch OCI toolbox manager."""


@cli.command("list")
@click.option("--arch", type=click.Choice(["all", "amd64", "arm64"]), default="all", show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_list(arch: str, as_json: bool) -> None:
    """List first-party OCI toolboxes defined in `manifests/toolboxes.yaml`."""
    _, doc = load_toolboxes_manifest()
    toolboxes = doc.get("toolboxes", {})
    items: list[dict[str, Any]] = []
    for name, cfg in toolboxes.items():
        platforms = cfg.get("platforms", [])
        if arch != "all" and f"linux/{arch}" not in platforms:
            continue
        items.append({"name": name, **cfg})

    if as_json:
        click.echo(json.dumps({"version": __version__, "runtime": doc.get("runtime"), "toolboxes": items}, indent=2))
        return

    table = Table(title=f"Hack the Planet OS Toolboxes (v{__version__})")
    table.add_column("Toolbox", style="cyan")
    table.add_column("Platforms")
    table.add_column("Net / GPU")
    table.add_column("Exported Binaries")
    table.add_column("Image")
    for item in items:
        flags = f"host_net={item.get('host_network', False)}, gpu={item.get('gpu_passthrough', False)}"
        bins = ", ".join(item.get("exported_binaries", []))
        plats = ", ".join(item.get("platforms", []))
        table.add_row(item["name"], plats, flags, bins, item["image"])
    console.print(table)


@cli.command("status")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_status(as_json: bool) -> None:
    """Check host OCI runtimes (`podman`, `docker`, `distrobox`) and toolbox readiness."""
    root, doc = load_toolboxes_manifest()
    runtimes = detect_container_runtimes()
    toolboxes = doc.get("toolboxes", {})
    box_status: list[dict[str, Any]] = []
    for name, cfg in toolboxes.items():
        cf_exists = (root / cfg.get("containerfile", "")).is_file()
        box_status.append(
            {
                "name": name,
                "image": cfg["image"],
                "containerfile": cfg["containerfile"],
                "containerfile_present": cf_exists,
                "platforms": cfg.get("platforms", []),
                "exported_binaries": cfg.get("exported_binaries", []),
            }
        )

    payload = {
        "version": __version__,
        "policy_runtime": doc.get("runtime"),
        "registry_prefix": doc.get("registry_prefix"),
        "runtimes": runtimes,
        "toolboxes": box_status,
    }
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return

    rt_table = Table(title=f"Container Runtime Availability (v{__version__})")
    rt_table.add_column("Runtime", style="cyan")
    rt_table.add_column("Status")
    rt_table.add_column("Path / Version")
    for rt_name, info in runtimes.items():
        badge = "[green]INSTALLED[/green]" if info["installed"] else "[yellow]MISSING[/yellow]"
        detail = f"{info['path'] or '-'} ({info['version'] or 'n/a'})"
        rt_table.add_row(rt_name, badge, detail)
    console.print(rt_table)

    box_table = Table(title="First-Party Toolbox Manifest Readiness")
    box_table.add_column("Toolbox", style="cyan")
    box_table.add_column("Containerfile")
    box_table.add_column("Platforms")
    box_table.add_column("Shims")
    for item in box_status:
        cf_state = "[green]OK[/green]" if item["containerfile_present"] else "[red]MISSING[/red]"
        box_table.add_row(
            item["name"],
            f"{cf_state} ({item['containerfile']})",
            ", ".join(item["platforms"]),
            str(len(item["exported_binaries"])),
        )
    console.print(box_table)


@cli.command("build")
@click.argument("box")
@click.option("--arch", type=click.Choice(["amd64", "arm64"]), default=None, help="Target OCI architecture.")
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview build command(s) without running.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_build(box: str, arch: str | None, dry_run: bool, as_json: bool) -> None:
    """Build one or `all` first-party OCI toolboxes from `containers/`."""
    plan = build_toolbox_plan(box=box, arch=arch)
    if dry_run:
        if as_json:
            click.echo(json.dumps({**plan, "dry_run": True, "executed": False}, indent=2))
            return
        console.print(
            f"[bold yellow][DRY-RUN][/bold yellow] Toolbox build plan "
            f"(platform={plan['platform']}, runtime={plan['runtime']}):"
        )
        for item in plan["builds"]:
            console.print(f"  - [cyan]{item['box']}[/cyan]: {item['command']}")
        return

    runtimes = detect_container_runtimes()
    if not runtimes["podman"]["installed"] and not runtimes["docker"]["installed"]:
        raise click.ClickException("Cannot execute build: neither `podman` nor `docker` is installed on PATH.")

    results: list[dict[str, Any]] = []
    for item in plan["builds"]:
        proc = subprocess.run(item["argv"], capture_output=True, text=True, check=False)
        results.append({"box": item["box"], "returncode": proc.returncode, "command": item["command"]})
        if proc.returncode != 0:
            raise click.ClickException(
                f"Build failed for {item['box']} (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
            )

    if as_json:
        click.echo(json.dumps({**plan, "dry_run": False, "executed": True, "results": results}, indent=2))
        return
    for res in results:
        console.print(f"[green]Built toolbox:[/green] {res['box']}")


@cli.command("export-shims")
@click.argument("box")
@click.option("--bin-dir", type=click.Path(path_type=Path), default=None, help="Target directory for host shim scripts.")
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview shim scripts without writing files.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_export_shims(box: str, bin_dir: Path | None, dry_run: bool, as_json: bool) -> None:
    """Generate executable host shim scripts for exported binaries of BOX (or `all`)."""
    res = export_toolbox_shims(box=box, bin_dir=bin_dir, dry_run=dry_run)
    if as_json:
        payload = {
            "version": res["version"],
            "box": res["box"],
            "bin_dir": res["bin_dir"],
            "dry_run": res["dry_run"],
            "count": res["count"],
            "shims": [{k: v for k, v in s.items() if k != "script"} for s in res["shims"]],
        }
        click.echo(json.dumps(payload, indent=2))
        return

    prefix = "[bold yellow][DRY-RUN][/bold yellow]" if dry_run else "[bold green][EXPORTED][/bold green]"
    console.print(f"{prefix} {res['count']} shim(s) target={res['bin_dir']}")
    for s in res["shims"]:
        console.print(f"  - [cyan]{s['binary']}[/cyan] ({s['box']}) -> {s['path']}")


@cli.command("run", context_settings={"ignore_unknown_options": True})
@click.argument("box")
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview container run command without executing.")
@click.option("--arch", type=click.Choice(["amd64", "arm64"]), default=None, help="Override OCI platform arch.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.argument("command", nargs=-1, required=True)
def cmd_run(box: str, dry_run: bool, arch: str | None, as_json: bool, command: tuple[str, ...]) -> None:
    """Run COMMAND inside first-party OCI toolbox BOX (use `--` before command flags)."""
    plan = build_run_argv(box=box, command=list(command), arch=arch)
    if dry_run:
        if as_json:
            click.echo(json.dumps({**plan, "dry_run": True, "executed": False}, indent=2))
            return
        console.print(f"[bold yellow][DRY-RUN][/bold yellow] {plan['command']}")
        return

    runtimes = detect_container_runtimes()
    if not runtimes["podman"]["installed"] and not runtimes["docker"]["installed"]:
        raise click.ClickException("Cannot execute toolbox: neither `podman` nor `docker` is installed on PATH.")

    proc = subprocess.run(plan["argv"], check=False)
    if as_json:
        click.echo(json.dumps({**plan, "dry_run": False, "executed": True, "returncode": proc.returncode}, indent=2))
    if proc.returncode != 0:
        sys.exit(proc.returncode)


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
