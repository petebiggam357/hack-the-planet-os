"""First-Party Security Tool Arsenal Manager (`htp-pkg` / `htp tools`) for Hack the Planet OS."""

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
from htp.toolbox import detect_container_runtimes

console = Console()

SUPPORTED_ARCHES = ("amd64", "arm64")


def load_tool_catalog(repo_root: Path | None = None) -> tuple[Path, dict[str, Any]]:
    """Load `manifests/tool-catalog.yaml` and return `(repo_root, catalog_dict)`."""
    root = repo_root or find_repo_root()
    doc = load_manifest("tool-catalog.yaml", root)
    return root, doc


def _resolve_arch(arch: str | None) -> str:
    if arch is None:
        detected = normalize_arch()
        return detected if detected in SUPPORTED_ARCHES else "amd64"
    if arch not in SUPPORTED_ARCHES:
        raise click.ClickException(f"Unsupported architecture '{arch}'. Choose from: {', '.join(SUPPORTED_ARCHES)}")
    return arch


def search_tools(
    query: str = "",
    category: str | None = None,
    profile: str | None = None,
    gui_only: bool = False,
    repo_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Filter catalog tools by keyword, category, profile, and GUI availability."""
    _, doc = load_tool_catalog(repo_root)
    categories = doc.get("categories", {})
    profiles = doc.get("profiles", {})

    if category and category not in categories:
        raise click.ClickException(f"Unknown category '{category}'. Choose from: {', '.join(categories.keys())}")
    if profile and profile not in profiles:
        raise click.ClickException(f"Unknown profile '{profile}'. Choose from: {', '.join(profiles.keys())}")

    q = query.strip().lower()
    hits: list[dict[str, Any]] = []
    for tool in doc.get("tools", []):
        if category and tool.get("category") != category:
            continue
        if profile and profile not in (tool.get("profiles") or []):
            continue
        if gui_only and not tool.get("gui"):
            continue
        if q:
            haystack = " ".join(
                [
                    str(tool.get("id", "")),
                    str(tool.get("name", "")),
                    str(tool.get("category", "")),
                    str(tool.get("description", "")),
                    " ".join(str(b) for b in (tool.get("binaries") or [])),
                ]
            ).lower()
            if q not in haystack:
                continue
        hits.append(tool)
    return hits


def resolve_target(
    target: str,
    arch: str | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Resolve a profile, category ID, or single tool ID into concrete catalog entries."""
    root, doc = load_tool_catalog(repo_root)
    resolved_arch = _resolve_arch(arch)
    categories = doc.get("categories", {})
    profiles = doc.get("profiles", {})
    tools_by_id = {str(t["id"]): t for t in doc.get("tools", [])}

    kind = ""
    matched: list[dict[str, Any]] = []
    if target in profiles:
        kind = "profile"
        matched = [t for t in doc.get("tools", []) if target in (t.get("profiles") or [])]
    elif target in categories:
        kind = "category"
        matched = [t for t in doc.get("tools", []) if t.get("category") == target]
    elif target in tools_by_id:
        kind = "tool"
        matched = [tools_by_id[target]]
    else:
        raise click.ClickException(
            f"Unknown target '{target}'. Provide a profile ({', '.join(profiles.keys())}), category ID, or tool ID."
        )

    arch_tools = [t for t in matched if resolved_arch in (t.get("arches") or SUPPORTED_ARCHES)]
    return {
        "repo_root": root,
        "doc": doc,
        "target": target,
        "kind": kind,
        "arch": resolved_arch,
        "tools": arch_tools,
    }


def build_install_plan(
    target: str,
    arch: str | None = None,
    air_gap: bool = False,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Build a non-destructive installation & container-staging plan for a profile, category, or tool."""
    resolved = resolve_target(target, arch=arch, repo_root=repo_root)
    root: Path = resolved["repo_root"]
    doc: dict[str, Any] = resolved["doc"]
    tools: list[dict[str, Any]] = resolved["tools"]
    resolved_arch: str = resolved["arch"]
    kind: str = resolved["kind"]

    toolboxes_doc = load_manifest("toolboxes.yaml", root)
    toolboxes_map = toolboxes_doc.get("toolboxes", {})

    apt_pkgs: list[str] = []
    go_bins: list[str] = []
    cargo_crates: list[str] = []
    uv_pkgs: list[str] = []
    flatpak_apps: list[str] = []
    boxes_needed: list[str] = []
    ext_tools: list[str] = []
    blocked_airgap_tools: list[str] = []

    for tool in tools:
        tid = str(tool["id"])
        delivery = str(tool["delivery"])
        box = tool.get("box")
        if air_gap and not bool(tool.get("air_gap_ready", True)):
            blocked_airgap_tools.append(tid)
        if delivery == "apt-noble":
            apt_pkgs.append(tid)
        elif delivery == "go":
            go_bins.append(tid)
        elif delivery == "cargo":
            cargo_crates.append(tid)
        elif delivery == "uv":
            uv_pkgs.append(tid)
        elif delivery == "flatpak":
            flatpak_apps.append(tid)
        elif delivery == "ext-sandbox":
            ext_tools.append(tid)
        if box and box not in boxes_needed and box in toolboxes_map:
            boxes_needed.append(str(box))

    wordlists_doc = doc.get("wordlists", {})
    prebaked_wordlists = (
        [wl_name for wl_name, wl in wordlists_doc.items() if target in (wl.get("prebaked_in_profiles") or [])]
        if kind == "profile"
        else []
    )

    commands: list[str] = []
    if apt_pkgs and not air_gap:
        commands.append(f"sudo apt-get update && sudo apt-get install -y --no-install-recommends {' '.join(sorted(set(apt_pkgs)))}")
    if uv_pkgs and not air_gap:
        commands.append(f"uv tool install {' '.join(sorted(set(uv_pkgs)))}")
    if flatpak_apps and not air_gap:
        commands.append(f"flatpak install -y flathub {' '.join(sorted(set(flatpak_apps)))}")
    for box_name in boxes_needed:
        commands.append(f"htp-toolbox build {box_name} --arch {resolved_arch}")
    if kind == "profile":
        commands.append(f"htp-pkg export-shims --profile {target} --lazy --execute")
    else:
        commands.append("htp-pkg export-shims --profile arsenal --lazy --execute")

    notes: list[str] = [
        "Pop!_OS 24.04 (noble) host APT remains 100% pure; non-Ubuntu tools run rootless in Podman/Distrobox.",
    ]
    if air_gap:
        notes.append(
            "Air-gap mode active: online fetches (go/cargo/uv/flatpak/remote OSINT) require prior `htp-pkg prefetch --profile <name>`."
        )

    return {
        "version": __version__,
        "target": target,
        "kind": kind,
        "arch": resolved_arch,
        "air_gap": air_gap,
        "tool_count": len(tools),
        "tools": [t["id"] for t in tools],
        "delivery_breakdown": {
            "apt_noble": sorted(set(apt_pkgs)),
            "go": sorted(set(go_bins)),
            "cargo": sorted(set(cargo_crates)),
            "uv": sorted(set(uv_pkgs)),
            "flatpak": sorted(set(flatpak_apps)),
            "ext_sandbox": sorted(set(ext_tools)),
        },
        "toolboxes_required": boxes_needed,
        "prebaked_wordlists": prebaked_wordlists,
        "air_gap_deferred_tools": blocked_airgap_tools,
        "commands": commands,
        "notes": notes,
    }


def render_lazy_shim(tool: dict[str, Any], box_cfg: dict[str, Any], binary: str, profile_hint: str = "arsenal") -> str:
    """Render an air-gap-aware lazy shim script for a containerized or sandboxed tool."""
    box_name = str(tool.get("box") or "htp-box-ext")
    image = str(box_cfg.get("image", f"localhost/htp/{box_name}:{__version__}"))
    net_flag = "--network host " if box_cfg.get("host_network") else ""
    gpu_flag = "--device nvidia.com/gpu=all " if box_cfg.get("gpu_passthrough") else ""

    return f"""#!/usr/bin/env bash
set -euo pipefail
# Hack the Planet OS (v{__version__}) lazy arsenal shim for '{binary}' ({tool['id']} -> {box_name})

HTP_BOX_NAME={shlex.quote(box_name)}
HTP_BOX_IMAGE={shlex.quote(image)}
HTP_BIN={shlex.quote(binary)}
HTP_PROFILE_HINT={shlex.quote(profile_hint)}

# Allow direct host binary pass-through if natively installed outside the shim directory
SELF_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
for candidate in /usr/bin/"${{HTP_BIN}}" /usr/local/bin/"${{HTP_BIN}}" "${{HOME}}/.local/bin/native/${{HTP_BIN}}"; do
  if [ -x "$candidate" ] && [ "$(dirname "$candidate")" != "$SELF_DIR" ]; then
    exec "$candidate" "$@"
  fi
done

AIR_GAP="${{HTP_AIR_GAP:-0}}"
if [ -f /etc/htp-os/airgap.enabled ]; then
  AIR_GAP="1"
fi

TTY_FLAGS=()
if [ -t 0 ] && [ -t 1 ]; then
  TTY_FLAGS+=("-t")
fi

if command -v distrobox-enter >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then
  if podman container exists "${{HTP_BOX_NAME}}" >/dev/null 2>&1; then
    exec distrobox-enter "${{HTP_BOX_NAME}}" -- "${{HTP_BIN}}" "$@"
  fi
fi

if command -v podman >/dev/null 2>&1; then
  if ! podman image exists "${{HTP_BOX_IMAGE}}" >/dev/null 2>&1; then
    if [ "${{AIR_GAP}}" = "1" ]; then
      echo "htp-pkg error: '${{HTP_BIN}}' requires cached '${{HTP_BOX_IMAGE}}' while Air-Gap Mode is active. Run 'htp-pkg prefetch --profile ${{HTP_PROFILE_HINT}}' while online." >&2
      exit 126
    fi
    echo "htp-pkg: caching '${{HTP_BOX_IMAGE}}' on first run..." >&2
    podman pull "${{HTP_BOX_IMAGE}}" >/dev/null
  fi
  exec podman run --rm -i "${{TTY_FLAGS[@]}}" {net_flag}{gpu_flag}-v "${{PWD}}:/workspace" -w /workspace "${{HTP_BOX_IMAGE}}" "${{HTP_BIN}}" "$@"
elif command -v docker >/dev/null 2>&1; then
  if ! docker image inspect "${{HTP_BOX_IMAGE}}" >/dev/null 2>&1; then
    if [ "${{AIR_GAP}}" = "1" ]; then
      echo "htp-pkg error: '${{HTP_BIN}}' requires cached '${{HTP_BOX_IMAGE}}' while Air-Gap Mode is active. Run 'htp-pkg prefetch --profile ${{HTP_PROFILE_HINT}}' while online." >&2
      exit 126
    fi
    docker pull "${{HTP_BOX_IMAGE}}" >/dev/null
  fi
  exec docker run --rm -i "${{TTY_FLAGS[@]}}" {net_flag}-v "${{PWD}}:/workspace" -w /workspace "${{HTP_BOX_IMAGE}}" "${{HTP_BIN}}" "$@"
else
  echo "htp-pkg error: install podman/distrobox or prefetch '${{HTP_BIN}}' via 'htp-pkg install {tool['id']} --execute'." >&2
  exit 127
fi
"""


def export_catalog_shims(
    profile: str = "arsenal",
    bin_dir: Path | None = None,
    lazy: bool = True,
    dry_run: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Generate (or preview) host shims for containerized/extended catalog tools in `profile`."""
    resolved = resolve_target(profile, repo_root=repo_root)
    if resolved["kind"] != "profile":
        raise click.ClickException(f"Expected a bundle profile name, got '{profile}'")
    root: Path = resolved["repo_root"]
    toolboxes = load_manifest("toolboxes.yaml", root).get("toolboxes", {})

    target_dir = (
        bin_dir.expanduser().resolve()
        if bin_dir is not None
        else Path(os.environ.get("HTP_SHIM_DIR") or (Path.home() / ".local" / "bin")).expanduser().resolve()
    )
    if not dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)

    shims: list[dict[str, Any]] = []
    seen_bins: set[str] = set()
    for tool in resolved["tools"]:
        box_name = tool.get("box")
        if not box_name or box_name not in toolboxes:
            continue
        box_cfg = toolboxes[box_name]
        for binary in tool.get("binaries") or []:
            bname = str(binary)
            if bname in seen_bins:
                continue
            seen_bins.add(bname)
            shim_path = target_dir / bname
            script = render_lazy_shim(tool, box_cfg, bname, profile_hint=profile)
            if not dry_run:
                shim_path.write_text(script, encoding="utf-8")
                shim_path.chmod(0o755)
            shims.append(
                {
                    "tool": tool["id"],
                    "binary": bname,
                    "box": box_name,
                    "lazy": lazy,
                    "path": str(shim_path),
                    "written": not dry_run,
                    "script": script,
                }
            )

    return {
        "version": __version__,
        "profile": profile,
        "lazy": lazy,
        "bin_dir": str(target_dir),
        "dry_run": dry_run,
        "count": len(shims),
        "shims": shims,
    }


def export_desktop_entries(
    profile: str = "arsenal",
    output_dir: Path | None = None,
    gui_only: bool = False,
    dry_run: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Generate (or preview) XDG `.desktop` launcher entries categorized for COSMIC App Library."""
    resolved = resolve_target(profile, repo_root=repo_root)
    if resolved["kind"] != "profile":
        raise click.ClickException(f"Expected a bundle profile name, got '{profile}'")

    target_dir = (
        output_dir.expanduser().resolve()
        if output_dir is not None
        else (Path.home() / ".local" / "share" / "applications" / "htp-os").resolve()
    )
    if not dry_run:
        target_dir.mkdir(parents=True, exist_ok=True)

    entries: list[dict[str, Any]] = []
    for tool in resolved["tools"]:
        if gui_only and not bool(tool.get("gui")):
            continue
        tid = str(tool["id"])
        primary_bin = str((tool.get("binaries") or [tid])[0])
        is_gui = bool(tool.get("gui"))
        cat_slug = str(tool.get("category", "security")).replace("-", " ").title().replace(" ", "")
        exec_line = primary_bin if is_gui else f"cosmic-term -- {primary_bin}"
        desktop_text = "\n".join(
            [
                "[Desktop Entry]",
                "Version=1.0",
                "Type=Application",
                f"Name={tool['name']} (HTP)",
                f"Comment={tool['description']}",
                f"Exec={exec_line}",
                f"Terminal={'false' if is_gui else 'true'}",
                f"Categories=HTP-Security;{cat_slug};",
                f"Keywords=htp-os;{tool['category']};{tid};",
                "",
            ]
        )
        file_path = target_dir / f"htp-{tid}.desktop"
        if not dry_run:
            file_path.write_text(desktop_text, encoding="utf-8")
        entries.append(
            {
                "id": tid,
                "name": tool["name"],
                "category": tool["category"],
                "gui": is_gui,
                "path": str(file_path),
                "written": not dry_run,
                "content": desktop_text,
            }
        )

    return {
        "version": __version__,
        "profile": profile,
        "gui_only": gui_only,
        "output_dir": str(target_dir),
        "dry_run": dry_run,
        "count": len(entries),
        "entries": entries,
    }


def wordlist_plan(
    action: str = "list",
    name: str = "all",
    dry_run: bool = True,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """List or build fetch/verification plans for wordlists and ExploitDB archive index."""
    _, doc = load_tool_catalog(repo_root)
    wordlists = doc.get("wordlists", {})
    if name != "all" and name not in wordlists:
        raise click.ClickException(f"Unknown wordlist '{name}'. Choose from: all, {', '.join(wordlists.keys())}")

    selected_names = list(wordlists.keys()) if name == "all" else [name]
    items: list[dict[str, Any]] = []
    for wl_id in selected_names:
        cfg = wordlists[wl_id]
        install_path = Path(str(cfg["install_path"]))
        present = install_path.exists()
        cmd = (
            f"git clone --depth 1 {shlex.quote(cfg['source_url'])} {shlex.quote(str(install_path))}"
            if cfg["sha256_mode"] == "git-commit-verify"
            else f"curl -fsSL {shlex.quote(cfg['source_url'])} -o {shlex.quote(str(install_path))} && sha256sum {shlex.quote(str(install_path))}"
        )
        items.append(
            {
                "id": wl_id,
                "description": cfg["description"],
                "size_mb": cfg["size_mb"],
                "prebaked_in_profiles": cfg["prebaked_in_profiles"],
                "install_path": str(install_path),
                "source_url": cfg["source_url"],
                "sha256_mode": cfg["sha256_mode"],
                "installed": present,
                "fetch_command": cmd,
            }
        )

    return {
        "version": __version__,
        "action": action,
        "target": name,
        "dry_run": dry_run,
        "count": len(items),
        "wordlists": items,
    }


def collect_pkg_status(repo_root: Path | None = None) -> dict[str, Any]:
    """Collect host + container coverage statistics for the HTP first-party tool catalog."""
    root, doc = load_tool_catalog(repo_root)
    tools = doc.get("tools", [])
    categories = doc.get("categories", {})
    profiles = doc.get("profiles", {})
    toolboxes = load_manifest("toolboxes.yaml", root).get("toolboxes", {})
    runtimes = detect_container_runtimes()

    installed_native = 0
    gui_count = 0
    airgap_ready_count = 0
    by_category: dict[str, int] = {cat: 0 for cat in categories}
    by_profile: dict[str, int] = {prof: 0 for prof in profiles}

    for tool in tools:
        cat = tool.get("category", "")
        if cat in by_category:
            by_category[cat] += 1
        for prof in tool.get("profiles") or []:
            if prof in by_profile:
                by_profile[prof] += 1
        if tool.get("gui"):
            gui_count += 1
        if tool.get("air_gap_ready"):
            airgap_ready_count += 1
        if any(shutil.which(str(b)) is not None for b in (tool.get("binaries") or [])):
            installed_native += 1

    return {
        "version": __version__,
        "catalog_tool_count": len(tools),
        "arsenal_target_count": int(doc.get("arsenal_target_count", 600)),
        "category_count": len(categories),
        "toolbox_count": len(toolboxes),
        "gui_tool_count": gui_count,
        "air_gap_ready_count": airgap_ready_count,
        "host_detected_count": installed_native,
        "by_category": by_category,
        "by_profile": by_profile,
        "runtimes": {k: v["installed"] for k, v in runtimes.items()},
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-pkg")
def cli() -> None:
    """First-party security tool arsenal manager for Hack the Planet OS."""


@cli.command("categories")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_categories(as_json: bool) -> None:
    """List all 15 security tool categories."""
    _, doc = load_tool_catalog()
    cats = doc.get("categories", {})
    counts: dict[str, int] = {k: 0 for k in cats}
    for t in doc.get("tools", []):
        if t.get("category") in counts:
            counts[t["category"]] += 1
    payload = [
        {"id": cid, "count": counts[cid], **cfg}
        for cid, cfg in cats.items()
    ]
    if as_json:
        click.echo(json.dumps({"version": __version__, "categories": payload}, indent=2))
        return
    table = Table(title=f"Hack the Planet OS Security Categories ({len(payload)})")
    table.add_column("ID", style="gold1")
    table.add_column("Name")
    table.add_column("Default Toolbox", style="green")
    table.add_column("Cataloged", justify="right")
    for row in payload:
        table.add_row(row["id"], row["name"], str(row.get("default_box") or "native"), str(row["count"]))
    console.print(table)


@cli.command("profiles")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_profiles(as_json: bool) -> None:
    """List tool bundle profiles (top25, default, large, arsenal)."""
    _, doc = load_tool_catalog()
    profiles = doc.get("profiles", {})
    counts: dict[str, int] = {k: 0 for k in profiles}
    for t in doc.get("tools", []):
        for p in t.get("profiles") or []:
            if p in counts:
                counts[p] += 1
    payload = [{"id": pid, "catalog_entries": counts[pid], **cfg} for pid, cfg in profiles.items()]
    if as_json:
        click.echo(json.dumps({"version": __version__, "profiles": payload}, indent=2))
        return
    table = Table(title="Hack the Planet OS Tool Bundle Profiles")
    table.add_column("Profile", style="gold1")
    table.add_column("Target Scope")
    table.add_column("Budget", justify="right")
    table.add_column("Lazy Shims")
    table.add_column("Description")
    for row in payload:
        table.add_row(
            row["id"],
            f"~{row['target_tool_count']} tools",
            f"~{row['size_budget_gb']} GB",
            "yes" if row["lazy_shims"] else "no",
            row["description"],
        )
    console.print(table)


def _render_tool_table(tools: list[dict[str, Any]], title: str) -> None:
    table = Table(title=f"{title} ({len(tools)})")
    table.add_column("ID", style="gold1")
    table.add_column("Name")
    table.add_column("Category", style="cyan")
    table.add_column("Delivery / Box", style="green")
    table.add_column("GUI")
    table.add_column("Profiles")
    for t in tools:
        delivery_str = t["delivery"] if not t.get("box") else f"{t['delivery']} ({t['box']})"
        table.add_row(
            t["id"],
            t["name"],
            t["category"],
            delivery_str,
            "yes" if t.get("gui") else "no",
            ",".join(t.get("profiles") or []),
        )
    console.print(table)


@cli.command("search")
@click.argument("query", default="")
@click.option("--category", default=None, help="Filter by category ID.")
@click.option("--profile", default=None, help="Filter by profile (top25, default, large, arsenal).")
@click.option("--gui-only", is_flag=True, help="Show only GUI tools.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_search(query: str, category: str | None, profile: str | None, gui_only: bool, as_json: bool) -> None:
    """Search the first-party tool catalog."""
    hits = search_tools(query=query, category=category, profile=profile, gui_only=gui_only)
    if as_json:
        click.echo(json.dumps({"version": __version__, "query": query, "count": len(hits), "tools": hits}, indent=2))
        return
    _render_tool_table(hits, "HTP Tool Search Results")


@cli.command("list")
@click.option("--category", default=None, help="Filter by category ID.")
@click.option("--profile", default=None, help="Filter by profile.")
@click.option("--gui-only", is_flag=True, help="Show only GUI tools.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_list(category: str | None, profile: str | None, gui_only: bool, as_json: bool) -> None:
    """List catalog tools with optional category/profile filtering."""
    hits = search_tools(query="", category=category, profile=profile, gui_only=gui_only)
    if as_json:
        click.echo(json.dumps({"version": __version__, "count": len(hits), "tools": hits}, indent=2))
        return
    _render_tool_table(hits, "Hack the Planet OS Tool Arsenal")


@cli.command("info")
@click.argument("tool_id")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_info(tool_id: str, as_json: bool) -> None:
    """Inspect detailed metadata for a single tool."""
    _, doc = load_tool_catalog()
    match = next((t for t in doc.get("tools", []) if t["id"] == tool_id), None)
    if match is None:
        raise click.ClickException(f"Unknown tool ID: '{tool_id}'")
    installed = [b for b in (match.get("binaries") or []) if shutil.which(str(b))]
    payload = {**match, "installed_binaries": installed}
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    table = Table(title=f"Tool Details: {match['name']} ({match['id']})")
    table.add_column("Field", style="gold1")
    table.add_column("Value")
    for k in ("id", "name", "category", "delivery", "box", "binaries", "gui", "arches", "air_gap_ready", "profiles", "description"):
        table.add_row(k, str(match.get(k)))
    table.add_row("installed_binaries", ", ".join(installed) or "none (use lazy shim or htp-pkg install)")
    console.print(table)


@cli.command("install")
@click.argument("target")
@click.option("--arch", type=click.Choice(SUPPORTED_ARCHES), default=None, help="Target architecture.")
@click.option("--air-gap", is_flag=True, help="Enforce strict offline / air-gap staging rules.")
@click.option("--dry-run/--execute", default=True, help="Preview install plan (default) or execute.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_install(target: str, arch: str | None, air_gap: bool, dry_run: bool, as_json: bool) -> None:
    """Plan or install a profile (top25/default/large/arsenal), category, or single tool."""
    plan = build_install_plan(target=target, arch=arch, air_gap=air_gap)
    if not dry_run:
        plan["dry_run"] = False
        shim_out = export_catalog_shims(
            profile=target if plan["kind"] == "profile" else "arsenal",
            lazy=True,
            dry_run=False,
        )
        plan["shims_exported"] = shim_out["count"]
    else:
        plan["dry_run"] = True

    if as_json:
        click.echo(json.dumps(plan, indent=2))
        return
    console.print(
        f"[bold]{'[DRY-RUN]' if dry_run else '[EXECUTED]'}[/bold] {plan['kind']}={plan['target']} arch={plan['arch']} tools={plan['tool_count']} boxes={len(plan['toolboxes_required'])}"
    )
    for cmd in plan["commands"]:
        console.print(f"  $ {cmd}")


@cli.command("prefetch")
@click.option("--profile", default="large", help="Profile to pre-cache for air-gap use.")
@click.option("--arch", type=click.Choice(SUPPORTED_ARCHES), default=None, help="Target architecture.")
@click.option("--dry-run/--execute", default=True, help="Preview prefetch plan (default) or execute.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_prefetch(profile: str, arch: str | None, dry_run: bool, as_json: bool) -> None:
    """Pre-cache OCI toolboxes and wordlists before switching into Air-Gap Mode."""
    plan = build_install_plan(target=profile, arch=arch, air_gap=False)
    boxes = plan["toolboxes_required"]
    wls = plan["prebaked_wordlists"]
    cmds = [f"htp-toolbox build {b} --arch {plan['arch']}" for b in boxes] + [
        f"htp-pkg wordlists fetch {wl} --execute" for wl in wls
    ]
    payload = {
        "version": __version__,
        "profile": profile,
        "arch": plan["arch"],
        "dry_run": dry_run,
        "toolboxes": boxes,
        "wordlists": wls,
        "commands": cmds,
    }
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    console.print(f"[DRY-RUN] Prefetch plan for '{profile}' ({len(boxes)} toolboxes, {len(wls)} wordlists)")
    for cmd in cmds:
        console.print(f"  $ {cmd}")


@cli.command("export-shims")
@click.option("--profile", default="arsenal", help="Profile whose containerized tools get host shims.")
@click.option("--lazy/--eager", default=True, help="Create air-gap-aware lazy on-demand shims (default).")
@click.option("--bin-dir", type=click.Path(path_type=Path), default=None, help="Target shim bin directory.")
@click.option("--dry-run/--execute", default=True, help="Preview shims (default) or write executables.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_export_shims(profile: str, lazy: bool, bin_dir: Path | None, dry_run: bool, as_json: bool) -> None:
    """Export host wrapper shims linking catalog binaries to rootless OCI toolboxes."""
    res = export_catalog_shims(profile=profile, bin_dir=bin_dir, lazy=lazy, dry_run=dry_run)
    if as_json:
        slim = {k: v for k, v in res.items() if k != "shims"}
        slim["shims"] = [{k: val for k, val in s.items() if k != "script"} for s in res["shims"]]
        click.echo(json.dumps(slim, indent=2))
        return
    console.print(f"{'[DRY-RUN]' if dry_run else '[WROTE]'} {res['count']} lazy shims -> {res['bin_dir']}")


@cli.command("export-desktop")
@click.option("--profile", default="arsenal", help="Profile to expose in COSMIC Cyber App Library.")
@click.option("--gui-only", is_flag=True, help="Only export native GUI applications.")
@click.option("--output-dir", type=click.Path(path_type=Path), default=None, help="Target .desktop directory.")
@click.option("--dry-run/--execute", default=True, help="Preview entries (default) or write .desktop files.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_export_desktop(profile: str, gui_only: bool, output_dir: Path | None, dry_run: bool, as_json: bool) -> None:
    """Export categorized XDG `.desktop` files for Pop!_OS COSMIC App Library."""
    res = export_desktop_entries(profile=profile, output_dir=output_dir, gui_only=gui_only, dry_run=dry_run)
    if as_json:
        slim = {k: v for k, v in res.items() if k != "entries"}
        slim["entries"] = [{k: val for k, val in e.items() if k != "content"} for e in res["entries"]]
        click.echo(json.dumps(slim, indent=2))
        return
    console.print(f"{'[DRY-RUN]' if dry_run else '[WROTE]'} {res['count']} .desktop entries -> {res['output_dir']}")


@cli.command("wordlists")
@click.argument("action", type=click.Choice(["list", "fetch"]), default="list")
@click.argument("name", default="all")
@click.option("--dry-run/--execute", default=True, help="Preview (default) or verify fetch command.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_wordlists(action: str, name: str, dry_run: bool, as_json: bool) -> None:
    """List or fetch wordlists (rockyou, exploitdb-index, seclists)."""
    res = wordlist_plan(action=action, name=name, dry_run=dry_run)
    if as_json:
        click.echo(json.dumps(res, indent=2))
        return
    table = Table(title="Hack the Planet OS Wordlists & Advisories")
    table.add_column("ID", style="gold1")
    table.add_column("Size MB", justify="right")
    table.add_column("Pre-baked In")
    table.add_column("Path")
    for row in res["wordlists"]:
        table.add_row(
            row["id"],
            str(row["size_mb"]),
            ", ".join(row["prebaked_in_profiles"]) or "on-demand",
            row["install_path"],
        )
    console.print(table)


@cli.command("status")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_status(as_json: bool) -> None:
    """Show catalog coverage, host binary detection, and container runtime readiness."""
    st = collect_pkg_status()
    if as_json:
        click.echo(json.dumps(st, indent=2))
        return
    table = Table(title=f"Hack the Planet OS Tool Arsenal Status (v{__version__})")
    table.add_column("Metric", style="gold1")
    table.add_column("Value")
    table.add_row("Catalog Entries / Arsenal Target", f"{st['catalog_tool_count']} curated / {st['arsenal_target_count']}+ total arsenal")
    table.add_row("Security Categories", str(st["category_count"]))
    table.add_row("Multi-Arch OCI Toolboxes", str(st["toolbox_count"]))
    table.add_row("Host Binaries Detected", f"{st['host_detected_count']} / {st['catalog_tool_count']}")
    table.add_row("GUI Apps / Air-Gap Ready", f"{st['gui_tool_count']} GUI / {st['air_gap_ready_count']} air-gap ready")
    table.add_row("Profiles", ", ".join(f"{k}={v}" for k, v in st["by_profile"].items()))
    console.print(table)


def main() -> None:
    """Entry point for `htp-pkg`."""
    cli(obj={})


if __name__ == "__main__":
    main()
