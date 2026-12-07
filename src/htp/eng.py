"""Engagement workspace management CLI (`htp-eng`) for Hack the Planet OS."""

from __future__ import annotations

import getpass
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import click
import yaml
from rich.console import Console
from rich.table import Table

from htp import __version__
from htp.scope import ScopeEnforcer, load_scope, parse_iso8601_utc, verify_audit_log

ENGAGEMENT_SUBDIRS = ("loot", "scans", "notes", "evidence", "reports")
console = Console()


def get_engagements_root(root_override: str | Path | None = None) -> Path:
    """Resolve the root directory for engagements (`--root`, `$HTP_ENGAGEMENTS_DIR`, or XDG default)."""
    if root_override is not None:
        return Path(root_override).expanduser().resolve()
    env_dir = os.environ.get("HTP_ENGAGEMENTS_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".local" / "share" / "htp-os" / "engagements").resolve()


def get_active_engagement_name(root: Path) -> str | None:
    """Return the active engagement name recorded in `<root>/.active`, or None."""
    active_file = root / ".active"
    if not active_file.is_file():
        return None
    name = active_file.read_text(encoding="utf-8").strip()
    return name or None


def set_active_engagement_name(root: Path, name: str) -> None:
    """Persist the active engagement name to `<root>/.active`."""
    root.mkdir(parents=True, exist_ok=True)
    (root / ".active").write_text(name + "\n", encoding="utf-8")


def resolve_engagement_dir(root: Path, name: str | None = None) -> Path:
    """Resolve the path of the named or active engagement directory."""
    target_name = name or get_active_engagement_name(root)
    if not target_name:
        raise click.ClickException("No active engagement set. Run `htp-eng new` or `htp-eng use <name>`.")
    eng_dir = (root / target_name).resolve()
    if eng_dir.parent != root or not eng_dir.is_dir():
        raise click.ClickException(f"Engagement '{target_name}' does not exist under {root}")
    return eng_dir


def create_engagement(
    root: Path,
    name: str,
    mode: str,
    includes: list[str],
    excludes: list[str] | None = None,
    operator: str | None = None,
    air_gap: bool = True,
    notes: str = "",
    max_rate_pps: int = 1000,
    expires_at: str | None = None,
) -> Path:
    """Scaffold a new engagement workspace, validate `scope.yaml`, initialize `audit.jsonl`, and activate it."""
    if not includes:
        raise click.ClickException("At least one --include target is required.")
    normalized_expires_at: str | None = None
    if expires_at is not None:
        try:
            normalized_expires_at = parse_iso8601_utc(expires_at).isoformat()
        except ValueError as exc:
            raise click.ClickException(f"Invalid --expires-at timestamp '{expires_at}': {exc}") from exc

    eng_dir = (root / name).resolve()
    if eng_dir.parent != root:
        raise click.ClickException(f"Invalid engagement name: {name}")
    if eng_dir.exists():
        raise click.ClickException(f"Engagement '{name}' already exists at {eng_dir}")

    eng_dir.mkdir(parents=True, exist_ok=False)
    for sub in ENGAGEMENT_SUBDIRS:
        (eng_dir / sub).mkdir(parents=True, exist_ok=True)

    scope_data: dict[str, Any] = {
        "engagement": name,
        "version": __version__,
        "mode": mode,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "operator": operator or getpass.getuser() or "operator",
        "notes": notes,
        "scope": {
            "include": list(includes),
            "exclude": list(excludes or []),
        },
        "ai_policy": {
            "air_gap": air_gap,
            "allow_cloud_fallback": not air_gap,
        },
        "limits": {
            "max_rate_pps": max_rate_pps,
        },
    }
    if normalized_expires_at is not None:
        scope_data["expires_at"] = normalized_expires_at
    scope_path = eng_dir / "scope.yaml"
    scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")

    # Validate written scope against schema and record initial GENESIS audit entry
    enforcer = ScopeEnforcer(scope_path=scope_path, audit_log_path=eng_dir / "audit.jsonl")
    enforcer.evaluate(target=includes[0], action="engagement_init", active=False)

    set_active_engagement_name(root, name)
    return eng_dir


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--root", type=click.Path(path_type=Path), default=None, help="Override engagements root directory.")
@click.version_option(version=__version__, prog_name="htp-eng")
@click.pass_context
def cli(ctx: click.Context, root: Path | None) -> None:
    """Hack the Planet OS engagement workspace & scope manager."""
    ctx.ensure_object(dict)
    ctx.obj["root"] = get_engagements_root(root)


@cli.command("new")
@click.argument("name")
@click.option("--mode", type=click.Choice(["client", "lab"]), default="lab", show_default=True)
@click.option("--include", "includes", multiple=True, required=True, help="In-scope IP, CIDR, domain, or wildcard.")
@click.option("--exclude", "excludes", multiple=True, help="Excluded IP, CIDR, or domain.")
@click.option("--operator", default=None, help="Operator identifier.")
@click.option("--air-gap/--no-air-gap", default=True, show_default=True, help="Lock AI policy to offline local-only.")
@click.option("--notes", default="", help="Optional engagement notes.")
@click.option("--max-rate-pps", type=int, default=1000, show_default=True)
@click.option("--expires-at", default=None, help="Optional ISO-8601 UTC expiry timestamp (e.g. 2026-12-31T23:59:59Z).")
@click.option("--ttl-hours", type=int, default=None, help="Optional engagement lifetime in hours from creation.")
@click.pass_context
def cmd_new(
    ctx: click.Context,
    name: str,
    mode: str,
    includes: tuple[str, ...],
    excludes: tuple[str, ...],
    operator: str | None,
    air_gap: bool,
    notes: str,
    max_rate_pps: int,
    expires_at: str | None,
    ttl_hours: int | None,
) -> None:
    """Create and activate a new scoped engagement workspace."""
    if expires_at is not None and ttl_hours is not None:
        raise click.ClickException("Specify either --expires-at or --ttl-hours, not both.")
    resolved_expires_at = expires_at
    if ttl_hours is not None:
        if ttl_hours < 0:
            raise click.ClickException("--ttl-hours must be non-negative.")
        resolved_expires_at = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()

    root: Path = ctx.obj["root"]
    eng_dir = create_engagement(
        root=root,
        name=name,
        mode=mode,
        includes=list(includes),
        excludes=list(excludes),
        operator=operator,
        air_gap=air_gap,
        notes=notes,
        max_rate_pps=max_rate_pps,
        expires_at=resolved_expires_at,
    )
    console.print(f"[bold cyan]Created & activated engagement:[/bold cyan] {name} ({mode})")
    console.print(f"Workspace: {eng_dir}")


@cli.command("list")
@click.pass_context
def cmd_list(ctx: click.Context) -> None:
    """List all engagement workspaces."""
    root: Path = ctx.obj["root"]
    active = get_active_engagement_name(root)
    if not root.is_dir():
        console.print("No engagements directory found yet.")
        return

    table = Table(title=f"HTP Engagements ({root})")
    table.add_column("Active", justify="center")
    table.add_column("Name")
    table.add_column("Mode")
    table.add_column("Includes")
    table.add_column("Air-Gap")

    entries = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
    if not entries:
        console.print("No engagements created yet.")
        return

    for entry in entries:
        marker = "*" if entry.name == active else ""
        try:
            cfg, _ = load_scope(entry / "scope.yaml")
            table.add_row(
                marker,
                entry.name,
                cfg["mode"],
                str(len(cfg["scope"]["include"])),
                "yes" if cfg["ai_policy"]["air_gap"] else "no",
            )
        except Exception:
            table.add_row(marker, entry.name, "invalid-scope", "-", "-")
    console.print(table)


@cli.command("use")
@click.argument("name")
@click.pass_context
def cmd_use(ctx: click.Context, name: str) -> None:
    """Switch the active engagement."""
    root: Path = ctx.obj["root"]
    eng_dir = resolve_engagement_dir(root, name)
    set_active_engagement_name(root, eng_dir.name)
    console.print(f"[bold green]Active engagement switched to:[/bold green] {eng_dir.name}")


@cli.command("status")
@click.option("--engagement", default=None, help="Inspect a specific engagement instead of active.")
@click.pass_context
def cmd_status(ctx: click.Context, engagement: str | None) -> None:
    """Show active engagement scope, AI policy, and audit log integrity."""
    root: Path = ctx.obj["root"]
    eng_dir = resolve_engagement_dir(root, engagement)
    cfg, sha = load_scope(eng_dir / "scope.yaml")
    valid, count, err = verify_audit_log(eng_dir / "audit.jsonl")

    console.print(f"[bold cyan]Engagement:[/bold cyan] {cfg['engagement']}  (mode={cfg['mode']})")
    console.print(f"Path      : {eng_dir}")
    console.print(f"Scope SHA : {sha[:16]}...")
    console.print(f"Include   : {', '.join(cfg['scope']['include'])}")
    console.print(f"Exclude   : {', '.join(cfg['scope']['exclude']) or '(none)'}")
    console.print(f"Air-Gap   : {cfg['ai_policy']['air_gap']}")
    console.print(f"Max Rate  : {cfg['limits']['max_rate_pps']} pps")
    expires_raw = cfg.get("expires_at")
    if expires_raw is None:
        console.print("Expires At: (none)")
    else:
        try:
            exp_dt = parse_iso8601_utc(str(expires_raw))
            if datetime.now(timezone.utc) >= exp_dt:
                console.print(f"Expires At: {expires_raw} [red](EXPIRED)[/red]")
            else:
                console.print(f"Expires At: {expires_raw} [green](ACTIVE)[/green]")
        except ValueError:
            console.print(f"Expires At: {expires_raw} [red](INVALID - FAIL CLOSED)[/red]")
    if valid:
        console.print(f"Audit Log : [green]VALID[/green] ({count} entries)")
    else:
        console.print(f"Audit Log : [red]INVALID[/red] ({err})")


@cli.command("check-scope")
@click.argument("target")
@click.option("--action", default="manual_check", show_default=True)
@click.option("--active", is_flag=True, help="Evaluate as an active probe (triggers HITL / lab checks).")
@click.option("--approval-token", default=None, help="HITL approval token for client mode active checks.")
@click.option("--engagement", default=None)
@click.pass_context
def cmd_check_scope(
    ctx: click.Context,
    target: str,
    action: str,
    active: bool,
    approval_token: str | None,
    engagement: str | None,
) -> None:
    """Evaluate TARGET against the active engagement's scope.yaml."""
    root: Path = ctx.obj["root"]
    eng_dir = resolve_engagement_dir(root, engagement)
    enforcer = ScopeEnforcer(scope_path=eng_dir / "scope.yaml", audit_log_path=eng_dir / "audit.jsonl")
    result = enforcer.evaluate(target=target, action=action, active=active, approval_token=approval_token)

    color = "green" if result.allowed else "red"
    console.print(f"[{color}]{result.decision}[/{color}]: {result.reason}")
    if result.approval_token_hint:
        console.print(f"Approval token: {result.approval_token_hint}")
    if not result.allowed:
        sys.exit(2)


@cli.command("verify-audit")
@click.option("--engagement", default=None)
@click.pass_context
def cmd_verify_audit(ctx: click.Context, engagement: str | None) -> None:
    """Verify the SHA-256 hash chain of the engagement audit log."""
    root: Path = ctx.obj["root"]
    eng_dir = resolve_engagement_dir(root, engagement)
    valid, count, err = verify_audit_log(eng_dir / "audit.jsonl")
    if valid:
        console.print(f"[green]Audit log VALID:[/green] {count} hash-chained entries verified.")
    else:
        console.print(f"[red]Audit log FAILED:[/red] {err}")
        sys.exit(2)


def main() -> None:
    """Console script entry point."""
    cli(obj={})


if __name__ == "__main__":
    main()
