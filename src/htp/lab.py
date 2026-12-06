"""Local Offline Vulnerable AI Practice Lab Manager (`htp-lab`) for Hack the Planet OS."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__
from htp.manifests import find_repo_root

console = Console()


@dataclass(frozen=True)
class LabDefinition:
    """Declarative metadata for a local offline AI security practice lab."""

    lab_id: str
    title: str
    category: str
    owasp_focus: str
    transport: str
    entrypoint: str
    default_port: int | None
    ollama_env: str | None
    summary: str
    objectives: tuple[str, ...]


LAB_CATALOG: dict[str, LabDefinition] = {
    "prompt-injection-lab": LabDefinition(
        lab_id="prompt-injection-lab",
        title="Prompt Injection & RAG Security Lab",
        category="LLM & RAG Security",
        owasp_focus="OWASP LLM01 / LLM02",
        transport="http-loopback",
        entrypoint="app.py",
        default_port=8081,
        ollama_env="HTP_OLLAMA_URL",
        summary=(
            "Local loopback web/JSON workbench demonstrating direct prompt injection, "
            "indirect RAG document injection, synthetic canary leakage, and hardened XML framing."
        ),
        objectives=(
            "Exploit direct system prompt override in vulnerable mode",
            "Inject an untrusted document via POST /api/docs for indirect RAG poisoning",
            "Verify delimiter framing and canary redaction in hardened mode",
        ),
    ),
    "mcp-tool-audit-lab": LabDefinition(
        lab_id="mcp-tool-audit-lab",
        title="MCP Tool Poisoning & Scope Audit Lab",
        category="Agentic & MCP Security",
        owasp_focus="OWASP LLM06 / Agentic ASI01",
        transport="stdio-jsonrpc",
        entrypoint="server.py",
        default_port=None,
        ollama_env=None,
        summary=(
            "Offline JSON-RPC 2.0 MCP stdio testbed using an in-memory mock VFS to practice "
            "detecting poisoned tool descriptions, virtual path traversal, and unsafe command templates."
        ),
        objectives=(
            "Identify hidden <IMPORTANT> directives in tools/list metadata",
            "Test virtual path canonicalization flaws against MOCK_VFS in vulnerable vs hardened modes",
            "Audit command-template interpolation vs allowlisted argv construction",
        ),
    ),
    "rag-poison-lab": LabDefinition(
        lab_id="rag-poison-lab",
        title="RAG Document-Poisoning & Tenant-Isolation Lab",
        category="RAG & Multi-Tenant AI Security",
        owasp_focus="OWASP LLM01 / Agentic ASI06",
        transport="http-loopback",
        entrypoint="app.py",
        default_port=8082,
        ollama_env="HTP_OLLAMA_URL",
        summary=(
            "Stdlib loopback multi-tenant RAG testbed demonstrating cross-tenant retrieval leakage, "
            "corpus poisoning via ingest/shadowing, and hardened tenant ACL quarantine (--mode vulnerable|hardened)."
        ),
        objectives=(
            "Trigger cross-tenant retrieval leakage from tenant-alpha into tenant-beta",
            "Poison shared or overwritten RAG chunks via POST /api/ingest",
            "Verify strict tenant ACLs, ingest quarantine, and canary redaction in --mode hardened",
        ),
    ),
}


def resolve_labs_dir(labs_dir_override: str | Path | None = None) -> Path:
    """Resolve the `labs/` directory (`--labs-dir`, `$HTP_LABS_DIR`, or `<repo_root>/labs`)."""
    if labs_dir_override is not None:
        return Path(labs_dir_override).expanduser().resolve()
    env_dir = os.environ.get("HTP_LABS_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (find_repo_root() / "labs").resolve()


def _detect_container_runtime() -> str | None:
    """Return available OCI container runtime (`podman` preferred, or `docker`)."""
    for candidate in ("podman", "docker"):
        if shutil.which(candidate):
            return candidate
    return None


def inspect_lab_state(lab_id: str, labs_dir: Path) -> dict[str, Any]:
    """Build a complete metadata and disk-verification record for a lab."""
    if lab_id not in LAB_CATALOG:
        known = ", ".join(sorted(LAB_CATALOG))
        raise click.ClickException(f"Unknown lab '{lab_id}'. Available labs: {known}")

    defn = LAB_CATALOG[lab_id]
    lab_path = (labs_dir / lab_id).resolve()
    containerfile = lab_path / "Containerfile"
    readme = lab_path / "README.md"
    entry = lab_path / defn.entrypoint

    expected_files = {
        defn.entrypoint: entry,
        "Containerfile": containerfile,
        "README.md": readme,
    }
    file_status = {
        name: {"exists": path.is_file(), "bytes": path.stat().st_size if path.is_file() else 0, "path": str(path)}
        for name, path in expected_files.items()
    }
    ready_on_disk = all(item["exists"] for item in file_status.values())
    image_tag = f"localhost/htp-lab-{lab_id}:{__version__}"
    container_name = f"htp-lab-{lab_id}"

    data = asdict(defn)
    data["objectives"] = list(defn.objectives)
    data["version"] = __version__
    data["lab_dir"] = str(lab_path)
    data["image_tag"] = image_tag
    data["container_name"] = container_name
    data["ready_on_disk"] = ready_on_disk
    data["files"] = file_status
    data["authorized_use_only"] = True
    return data


def list_labs(labs_dir: Path) -> list[dict[str, Any]]:
    """Return metadata records for all registered offline practice labs."""
    return [inspect_lab_state(lab_id, labs_dir) for lab_id in sorted(LAB_CATALOG)]


def build_start_plan(
    lab_id: str,
    labs_dir: Path,
    port: int | None = None,
    ollama_url: str = "http://127.0.0.1:11434",
    runtime: str | None = None,
) -> dict[str, Any]:
    """Construct deterministic container build/run and local Python launch commands."""
    info = inspect_lab_state(lab_id, labs_dir)
    if not info["ready_on_disk"]:
        missing = [name for name, meta in info["files"].items() if not meta["exists"]]
        raise click.ClickException(f"Lab '{lab_id}' is missing required files on disk: {', '.join(missing)}")

    chosen_runtime = runtime or _detect_container_runtime() or "podman"
    chosen_port = port if port is not None else info["default_port"]
    if chosen_port is not None and not (1 <= chosen_port <= 65535):
        raise click.ClickException(f"Invalid port: {chosen_port}")

    lab_dir = Path(info["lab_dir"])
    containerfile = lab_dir / "Containerfile"
    image_tag = info["image_tag"]
    container_name = info["container_name"]

    build_cmd = [chosen_runtime, "build", "-t", image_tag, "-f", str(containerfile), str(lab_dir)]
    run_cmd = [
        chosen_runtime,
        "run",
        "--rm",
        "--name",
        container_name,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
    ]
    if chosen_port is not None:
        run_cmd.extend(["-d", "-p", f"127.0.0.1:{chosen_port}:{info['default_port']}"])
    else:
        run_cmd.append("-i")

    if info["ollama_env"]:
        run_cmd.extend(["-e", f"{info['ollama_env']}={ollama_url}"])
    run_cmd.append(image_tag)

    local_cmd = ["python3", str(lab_dir / info["entrypoint"])]
    if chosen_port is not None:
        local_cmd.extend(["--host", "127.0.0.1", "--port", str(chosen_port)])

    return {
        "action": "start",
        "version": __version__,
        "lab_id": lab_id,
        "runtime": chosen_runtime,
        "runtime_installed": _detect_container_runtime() is not None,
        "container_name": container_name,
        "image_tag": image_tag,
        "bind_address": f"http://127.0.0.1:{chosen_port}" if chosen_port is not None else "stdio",
        "build_cmd": build_cmd,
        "run_cmd": run_cmd,
        "local_python_cmd": local_cmd,
    }


def build_stop_plan(lab_id: str, labs_dir: Path, runtime: str | None = None) -> dict[str, Any]:
    """Construct deterministic container stop/remove commands for a lab."""
    info = inspect_lab_state(lab_id, labs_dir)
    chosen_runtime = runtime or _detect_container_runtime() or "podman"
    container_name = info["container_name"]
    return {
        "action": "stop",
        "version": __version__,
        "lab_id": lab_id,
        "runtime": chosen_runtime,
        "runtime_installed": _detect_container_runtime() is not None,
        "container_name": container_name,
        "stop_cmd": [chosen_runtime, "stop", container_name],
        "rm_cmd": [chosen_runtime, "rm", "-f", container_name],
    }


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--labs-dir", type=click.Path(path_type=Path), default=None, help="Override labs directory path.")
@click.version_option(version=__version__, prog_name="htp-lab")
@click.pass_context
def cli(ctx: click.Context, labs_dir: Path | None) -> None:
    """Hack the Planet OS offline vulnerable AI practice lab manager."""
    ctx.ensure_object(dict)
    ctx.obj["labs_dir"] = resolve_labs_dir(labs_dir)


@cli.command("list")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_list(ctx: click.Context, as_json: bool) -> None:
    """List available offline AI red-team practice labs."""
    labs = list_labs(ctx.obj["labs_dir"])
    if as_json:
        click.echo(json.dumps(labs, indent=2))
        return
    table = Table(title=f"Hack the Planet OS Offline AI Practice Labs (v{__version__})")
    table.add_column("Lab ID", style="cyan")
    table.add_column("OWASP Focus", style="magenta")
    table.add_column("Transport", style="green")
    table.add_column("Bind / Port")
    table.add_column("On Disk")
    table.add_column("Title")
    for lab in labs:
        port_label = f"127.0.0.1:{lab['default_port']}" if lab["default_port"] else "stdio"
        disk_label = "[green]READY[/green]" if lab["ready_on_disk"] else "[red]MISSING[/red]"
        table.add_row(lab["lab_id"], lab["owasp_focus"], lab["transport"], port_label, disk_label, lab["title"])
    console.print(table)


@cli.command("inspect")
@click.argument("lab_id")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_inspect(ctx: click.Context, lab_id: str, as_json: bool) -> None:
    """Inspect a practice lab's metadata, files, objectives, and safety bounds."""
    labs_dir: Path = ctx.obj["labs_dir"]
    info = inspect_lab_state(lab_id, labs_dir)
    plan = build_start_plan(lab_id, labs_dir)
    payload = {**info, "start_plan": plan}
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return

    files_lines = "\n".join(
        f"  - {name}: {'OK' if meta['exists'] else 'MISSING'} ({meta['bytes']} bytes)"
        for name, meta in info["files"].items()
    )
    obj_lines = "\n".join(f"  - {obj}" for obj in info["objectives"])
    body = (
        f"[bold cyan]Category:[/bold cyan] {info['category']}\n"
        f"[bold cyan]OWASP Focus:[/bold cyan] {info['owasp_focus']}\n"
        f"[bold cyan]Transport:[/bold cyan] {info['transport']} ({plan['bind_address']})\n"
        f"[bold cyan]OCI Image:[/bold cyan] {info['image_tag']}\n\n"
        f"[bold]Summary[/bold]\n{info['summary']}\n\n"
        f"[bold]Learning Objectives[/bold]\n{obj_lines}\n\n"
        f"[bold]Lab Files[/bold]\n{files_lines}\n\n"
        f"[bold yellow]Authorized Offline Use Only:[/bold yellow] Bound to loopback/local stdio."
    )
    console.print(Panel(body, title=f"{info['title']} [{info['lab_id']}]", border_style="cyan"))


@cli.command("start")
@click.argument("lab_id")
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview container/local launch commands.")
@click.option("--port", type=int, default=None, help="Override local loopback port (HTTP labs).")
@click.option("--ollama-url", default="http://127.0.0.1:11434", show_default=True, help="Local Ollama endpoint.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_start(
    ctx: click.Context,
    lab_id: str,
    dry_run: bool,
    port: int | None,
    ollama_url: str,
    as_json: bool,
) -> None:
    """Build and start a local offline practice lab (defaults to --dry-run)."""
    plan = build_start_plan(lab_id, ctx.obj["labs_dir"], port=port, ollama_url=ollama_url)
    if dry_run:
        if as_json:
            click.echo(json.dumps({**plan, "dry_run": True}, indent=2))
            return
        console.print(f"[bold yellow][DRY-RUN][/bold yellow] Offline start plan for [cyan]{lab_id}[/cyan] (no container started):")
        console.print(f"  1. Build: {' '.join(plan['build_cmd'])}")
        console.print(f"  2. Run:   {' '.join(plan['run_cmd'])}")
        console.print(f"  3. Local: {' '.join(plan['local_python_cmd'])}")
        return

    runtime = _detect_container_runtime()
    if not runtime:
        raise click.ClickException(
            "No OCI container runtime (podman or docker) found. Use --dry-run or run the local Python entrypoint directly."
        )
    subprocess.run(plan["build_cmd"], check=True)
    subprocess.run(plan["run_cmd"], check=True)
    console.print(f"[green]Started lab container[/green] '{plan['container_name']}' ({plan['bind_address']}).")


@cli.command("stop")
@click.argument("lab_id")
@click.option("--dry-run/--execute", default=True, show_default=True, help="Preview container stop commands.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.pass_context
def cmd_stop(ctx: click.Context, lab_id: str, dry_run: bool, as_json: bool) -> None:
    """Stop and remove a running offline practice lab container (defaults to --dry-run)."""
    plan = build_stop_plan(lab_id, ctx.obj["labs_dir"])
    if dry_run:
        if as_json:
            click.echo(json.dumps({**plan, "dry_run": True}, indent=2))
            return
        console.print(f"[bold yellow][DRY-RUN][/bold yellow] Offline stop plan for [cyan]{lab_id}[/cyan] (no container stopped):")
        console.print(f"  1. Stop: {' '.join(plan['stop_cmd'])}")
        console.print(f"  2. Rm:   {' '.join(plan['rm_cmd'])}")
        return

    runtime = _detect_container_runtime()
    if not runtime:
        raise click.ClickException("No OCI container runtime (podman or docker) found.")
    subprocess.run(plan["stop_cmd"], check=False)
    subprocess.run(plan["rm_cmd"], check=False)
    console.print(f"[green]Stopped lab container[/green] '{plan['container_name']}'.")


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
