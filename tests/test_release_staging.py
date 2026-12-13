"""Tests for Wave 3 release staging, release-artifacts workflow, and site CLI sync."""

from __future__ import annotations

import html as html_lib
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
ISO_SCRIPT = REPO_ROOT / "build" / "iso" / "build-iso.sh"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release-artifacts.yml"
SITE_HTML = REPO_ROOT / "site" / "index.html"
SITE_CSS = REPO_ROOT / "site" / "styles.css"
SITE_APP_JS = REPO_ROOT / "site" / "app.js"


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('\\"', '"')
        values[key.strip()] = val
    return values


@pytest.mark.parametrize(
    ("flavor", "arch", "expected_boxes", "expected_ai_tier"),
    [
        ("core", "amd64", "", "on-demand"),
        (
            "full",
            "arm64",
            "htp-box-net,htp-box-web,htp-box-ad,htp-box-re,htp-box-ai,htp-box-blue,htp-box-iot,htp-box-chain,htp-box-osint,htp-box-vuln,htp-box-exploit,htp-box-crack,htp-box-wireless,htp-box-cloud",
            "cpu-lite",
        ),
    ],
)
def test_build_iso_prepare_tree(
    tmp_path: Path,
    flavor: str,
    arch: str,
    expected_boxes: str,
    expected_ai_tier: str,
) -> None:
    tree_dir = tmp_path / f"live-build-{flavor}-{arch}"
    proc = subprocess.run(
        [
            "bash",
            str(ISO_SCRIPT),
            "--flavor",
            flavor,
            "--arch",
            arch,
            "--prepare-tree",
            str(tree_dir),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"Staged Pop!_OS 24.04 live-build workspace: {tree_dir}" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout

    expected_files = [
        tree_dir / "config" / "bootloaders" / "systemd-boot" / "loader.conf",
        tree_dir / "config" / "package-lists" / "htp-core.list.chroot",
        tree_dir / "config" / "hooks" / "normal" / "0100-htp-policy.hook.chroot",
        tree_dir / "config" / "hooks" / "normal" / "0120-htp-pqc-crypto.hook.chroot",
        tree_dir / "config" / "hooks" / "normal" / "0200-htp-cosmic.hook.chroot",
        tree_dir / "config" / "hooks" / "normal" / "0300-htp-ai-stack.hook.chroot",
        tree_dir / "manifests" / "flavors.yaml",
        tree_dir / "manifests" / "pqc-crypto.yaml",
        tree_dir / "schemas" / "scope.schema.json",
        tree_dir / "cosmic" / "theme" / "htp-dark.ron",
        tree_dir / "cosmic" / "plymouth" / "htp-os" / "htp-os.plymouth",
        tree_dir / "cosmic" / "plymouth" / "htp-os" / "htp-os.script",
        tree_dir / "cosmic" / "greeter" / "htp-greeter.ron",
        tree_dir / "cosmic" / "pqc" / "pqc-policy.yaml",
        tree_dir / "cosmic" / "pqc" / "luks-pqc.conf",
        tree_dir / "cosmic" / "pqc" / "installer-encryption.env",
        tree_dir / "cosmic" / "pqc" / "00-htp-pqc-sshd.conf",
        tree_dir / "cosmic" / "pqc" / "00-htp-pqc-ssh.conf",
        tree_dir / "cosmic" / "pqc" / "htp-pqc-openssl.cnf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "manifests" / "flavors.yaml",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "manifests" / "pqc-crypto.yaml",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "schemas" / "scope.schema.json",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "theme" / "htp-dark.ron",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "greeter" / "htp-greeter.ron",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "pqc" / "pqc-policy.yaml",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "pqc" / "luks-pqc.conf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "pqc" / "installer-encryption.env",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "pqc" / "00-htp-pqc-sshd.conf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "pqc" / "00-htp-pqc-ssh.conf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "pqc" / "htp-pqc-openssl.cnf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "plymouth" / "themes" / "htp-os" / "htp-os.plymouth",
        tree_dir / "config" / "includes.chroot" / "etc" / "htp-os" / "htp-flavor.env",
        tree_dir / "htp-flavor.env",
    ]
    for path in expected_files:
        assert path.is_file(), f"Missing staged file: {path}"

    for hook_name in (
        "0100-htp-policy.hook.chroot",
        "0120-htp-pqc-crypto.hook.chroot",
        "0200-htp-cosmic.hook.chroot",
        "0300-htp-ai-stack.hook.chroot",
    ):
        hook = tree_dir / "config" / "hooks" / "normal" / hook_name
        assert os.access(hook, os.X_OK), f"Staged hook must be executable: {hook}"

    env_map = _parse_env_file(tree_dir / "htp-flavor.env")
    assert env_map["HTP_VERSION"] == "0.0.1-alpha"
    assert env_map["HTP_BASE_OS"] == "pop-os-24.04"
    assert env_map["HTP_CODENAME"] == "noble"
    assert env_map["HTP_FLAVOR"] == flavor
    assert env_map["HTP_FLAVOR_ID"] == f"{flavor}-{arch}"
    assert env_map["HTP_ARCH"] == arch
    assert env_map["HTP_BOOTLOADER"] == "systemd-boot"
    assert env_map["HTP_PQC_MANDATORY"] == "true"
    assert env_map["HTP_ALLOW_DOWNGRADE"] == "false"
    assert env_map["HTP_PREBAKED_TOOLBOXES"] == expected_boxes
    assert env_map["HTP_PREBAKED_AI_TIER"] == expected_ai_tier
    assert env_map["HTP_TOOL_PROFILE"] == ("default" if flavor == "core" else "large")
    assert env_map["HTP_ISO_NAME"] == f"htp-os-0.0.1-alpha-{flavor}-{arch}.iso"


@pytest.mark.parametrize(
    ("arch", "expected_base_arch", "expected_nvidia"),
    [
        ("amd64-nvidia", "amd64", "true"),
        ("arm64", "arm64", "false"),
    ],
)
def test_build_iso_system76_prepare_tree(
    tmp_path: Path,
    arch: str,
    expected_base_arch: str,
    expected_nvidia: str,
) -> None:
    tree_dir = tmp_path / f"live-build-system76-{arch}"
    proc = subprocess.run(
        [
            "bash",
            str(ISO_SCRIPT),
            "--flavor",
            "system76",
            "--arch",
            arch,
            "--prepare-tree",
            str(tree_dir),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"Staged Pop!_OS 24.04 live-build workspace: {tree_dir}" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout

    expected_system76_files = [
        tree_dir / "htp-flavor.env",
        tree_dir / "config" / "includes.chroot" / "etc" / "htp-os" / "htp-flavor.env",
        tree_dir / "config" / "hooks" / "normal" / "0150-htp-system76.hook.chroot",
        tree_dir / "manifests" / "system76.yaml",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "manifests" / "system76.yaml",
        tree_dir / "cosmic" / "system76" / "modules-load.d" / "system76.conf",
        tree_dir / "cosmic" / "system76" / "modprobe.d" / "system76-htp.conf",
        tree_dir / "cosmic" / "system76" / "udev" / "60-system76-htp.rules",
        tree_dir / "cosmic" / "system76" / "scheduler" / "htp-os.ron",
        tree_dir / "cosmic" / "system76" / "system76-profiles.yaml",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "system76" / "modules-load.d" / "system76.conf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "system76" / "modprobe.d" / "system76-htp.conf",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "system76" / "udev" / "60-system76-htp.rules",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "system76" / "scheduler" / "htp-os.ron",
        tree_dir / "config" / "includes.chroot" / "usr" / "share" / "htp-os" / "system76" / "system76-profiles.yaml",
    ]
    for path in expected_system76_files:
        assert path.is_file(), f"Missing System76 staged file: {path}"

    s76_hook = tree_dir / "config" / "hooks" / "normal" / "0150-htp-system76.hook.chroot"
    assert os.access(s76_hook, os.X_OK), f"Staged hook must be executable: {s76_hook}"

    env_map = _parse_env_file(tree_dir / "htp-flavor.env")
    assert env_map["HTP_VERSION"] == "0.0.1-alpha"
    assert env_map["HTP_FLAVOR"] == "system76"
    assert env_map["HTP_FLAVOR_ID"] == f"system76-{arch}"
    assert env_map["HTP_ARCH"] == expected_base_arch
    assert env_map["HTP_TARGET_ARCH"] == arch
    assert env_map["HTP_TIER"] == "system76"
    assert env_map["HTP_BOOTLOADER"] == "systemd-boot"
    assert env_map["HTP_NVIDIA_DRIVER"] == expected_nvidia
    assert env_map["HTP_SYSTEM76_DRIVERS"] == "true"
    assert env_map["HTP_PQC_MANDATORY"] == "true"
    assert env_map["HTP_ALLOW_DOWNGRADE"] == "false"
    assert env_map["HTP_PREBAKED_TOOLBOXES"] == (
        "htp-box-net,htp-box-web,htp-box-ad,htp-box-re,htp-box-ai,htp-box-blue,htp-box-iot,htp-box-chain,htp-box-osint,htp-box-vuln,htp-box-exploit,htp-box-crack,htp-box-wireless,htp-box-cloud"
    )
    assert env_map["HTP_PREBAKED_AI_TIER"] == "gpu-mid"
    assert env_map["HTP_TOOL_PROFILE"] == "large"
    assert env_map["HTP_ISO_NAME"] == f"htp-os-0.0.1-alpha-system76-{arch}.iso"


def test_build_iso_default_dry_run_preserved() -> None:
    proc = subprocess.run(
        ["bash", str(ISO_SCRIPT)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "htp-os-0.0.1-alpha-core-amd64.iso" in proc.stdout
    assert "[DRY-RUN]" in proc.stdout


def test_release_artifacts_workflow_yaml() -> None:
    assert RELEASE_WORKFLOW.is_file(), "Missing .github/workflows/release-artifacts.yml"
    raw = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)

    triggers = parsed.get("on") or parsed.get(True)
    assert isinstance(triggers, dict)
    assert "workflow_dispatch" in triggers
    dispatch_inputs = triggers["workflow_dispatch"]["inputs"]
    assert {"flavor", "arch", "version"}.issubset(dispatch_inputs)
    assert "push" in triggers
    assert "v*" in (triggers["push"].get("tags") or [])

    # Build stays read-only. Only the publish job may write release contents.
    assert parsed.get("permissions", {}).get("contents") == "read"
    jobs = parsed.get("jobs", {})
    assert {"release-staging", "publish-release"}.issubset(jobs)
    assert jobs["release-staging"].get("permissions", {}).get("contents") == "read"
    publish_perms = jobs["publish-release"].get("permissions", {})
    assert publish_perms.get("contents") == "write"
    assert publish_perms.get("actions") == "read"
    write_jobs = [
        name
        for name, job in jobs.items()
        if (job.get("permissions") or {}).get("contents") == "write"
    ]
    assert write_jobs == ["publish-release"]
    assert "refs/tags/v" in str(jobs["publish-release"].get("if"))
    assert "needs.release-staging.result == 'success'" in str(jobs["publish-release"].get("if"))

    steps = [step for job in jobs.values() for step in job.get("steps", [])]
    all_runs = "\n".join(str(step.get("run", "")) for step in steps)
    all_uses = "\n".join(str(step.get("uses", "")) for step in steps)

    assert "0.0.1-alpha" not in raw
    assert "resolve-release-version.sh" in all_runs
    assert "./bin/htp-setup validate" in all_runs
    assert "PYTHONPATH=src pytest -v" in all_runs
    assert "cargo test --manifest-path cosmic/applets/Cargo.toml" in all_runs
    assert "./cosmic/packaging/build-debs.sh --out-dir build/out --execute" in all_runs
    assert "--version" in all_runs
    assert "build/scripts/generate-sbom.py" in all_runs
    assert "SHA256SUMS" in all_runs
    assert "build/iso/build-iso.sh" in all_runs
    assert "--prepare-tree" in all_runs
    assert "actions/upload-artifact" in all_uses
    assert "actions/download-artifact" in all_uses
    assert "gh release create" in all_runs
    assert 'REPO="${GITHUB_REPOSITORY}"' in all_runs
    assert 'gh release view "${TAG}" --repo "${REPO}"' in all_runs
    assert 'gh release edit "${TAG}" --repo "${REPO}"' in all_runs
    assert 'gh release upload "${TAG}" --repo "${REPO}"' in all_runs
    assert 'gh release create "${TAG}" --repo "${REPO}"' in all_runs
    assert "GH_REPO:" in raw
    assert "--verify-tag" in all_runs
    assert "--prerelease" in all_runs
    assert "--public" not in raw
    assert "gh repo edit" not in raw


def test_site_cli_showcase_and_zero_cdn() -> None:
    html = SITE_HTML.read_text(encoding="utf-8")
    js = SITE_APP_JS.read_text(encoding="utf-8")

    assert "v0.0.1-alpha" in html
    assert 'const VERSION = "0.0.1-alpha"' in js

    # Ensure zero external CDNs or external asset URLs (allow loopback 127.0.0.1, RFC 2606 .example, and first-party repo CTA links)
    external_asset_refs = re.findall(
        r"""<(?:script|link|img|source|iframe)[^>]+?(?:src|href)\s*=\s*["']\s*(?:https?:)?//[^"']+""",
        html,
        re.IGNORECASE,
    )
    assert external_asset_refs == [], f"External CDN/asset refs not permitted in site/index.html: {external_asset_refs}"

    allowed_repo_prefix = "https://github.com/petebiggam357/hack-the-planet-os"
    for filename, content in (("site/index.html", html), ("site/app.js", js)):
        urls = re.findall(r"https?://[^\s\"'<>`]+", content)
        external = [
            u
            for u in urls
            if not u.startswith(("http://127.0.0.1", "https://127.0.0.1"))
            and not u.rstrip("/").endswith(".example")
            and not (filename == "site/index.html" and (u == allowed_repo_prefix or u.startswith(allowed_repo_prefix + "/")))
        ]
        assert external == [], f"External URLs/CDNs not permitted in {filename}: {external}"

    assert allowed_repo_prefix in html
    assert f"{allowed_repo_prefix}/blob/main/docs/INSTALLATION.md" in html
    assert f"{allowed_repo_prefix}/blob/main/SECURITY.md" in html

    expected_tabs = [
        ("htp-doctor", "htp doctor"),
        ("htp-setup", "htp-setup"),
        ("htp-pqc", "htp-pqc"),
        ("htp-eng", "htp-eng"),
        ("htp-mcp", "htp-mcp"),
        ("htp-blue", "htp-blue"),
        ("htp-chain", "htp-chain"),
        ("htp-iot", "htp-iot"),
        ("htp-kb", "htp-kb"),
        ("htp-lab", "htp-lab"),
        ("htp-ai", "htp-ai"),
        ("htp-audit", "htp-audit"),
        ("htp-report", "htp-report"),
        ("htp-toolbox", "htp-toolbox"),
    ]
    for data_cli, label in expected_tabs:
        assert f'data-cli="{data_cli}"' in html, f"Missing CLI tab attribute {data_cli} in site/index.html"
        assert f">{label}</button>" in html, f"Missing CLI tab label {label} in site/index.html"
        assert f'"{data_cli}":' in js, f"Missing CLI_TABS key {data_cli} in site/app.js"

    assert "system76-amd64-nvidia" in js
    assert "system76-arm64" in js
    assert "Thelio Astra" in js
    assert "System76 DKMS" in html
    assert "Mandatory Quantum-First PQC Encryption (No Downgrade)" in html
    assert "ML-KEM-1024" in js
    assert "Blockchain Forensics &amp; Smart-Contract Auditing (BTC • EVM • XRPL • Solana)" in html
    assert "htp-box-chain" in js

    node_bin = shutil.which("node")
    if node_bin:
        subprocess.run([node_bin, "--check", str(SITE_APP_JS)], check=True)


def test_site_cli_tables_and_layout_guardrails() -> None:
    css = SITE_CSS.read_text(encoding="utf-8")
    js = SITE_APP_JS.read_text(encoding="utf-8")

    # 1. Verify CSS grid/flex shrink guardrails and terminal layout rules
    for selector in (
        ".hero-grid > *",
        ".flavor-layout > *",
        ".scope-grid > *",
        ".cli-showcase-grid > *",
        ".redteam-grid > *",
        ".policy-row > *",
        ".gallery-grid > *",
        ".cli-info-card",
        ".terminal-window",
        ".cli-subcommands li",
        ".cli-subcommands code",
        ".cmd-box code",
        ".quick-cmd code",
    ):
        assert selector in css, f"Missing CSS selector {selector} in site/styles.css"
    assert "min-width: 0;" in css
    assert "grid-template-columns: minmax(0, 0.78fr) minmax(0, 1.22fr);" in css
    assert "overflow-x: auto;" in css
    assert "scrollbar-width: thin;" in css

    # 2. Parse every CLI_TABS terminalHtml block and verify box-drawing tables + line widths
    tabs_block_match = re.search(r"const CLI_TABS = \{(.*?)\n  \};", js, re.S)
    assert tabs_block_match is not None, "Could not locate CLI_TABS in site/app.js"
    tabs = re.findall(r'"(htp-[^"]+)":\s*\{(.*?)\n    \},', tabs_block_match.group(1), re.S)
    assert len(tabs) == 15, f"Expected 15 CLI_TABS entries, found {len(tabs)}"

    box_prefixes = ("┏", "┃", "┡", "│", "└", "┌", "├")
    col_markers = set("┏┓┗┛┃│┳┻┬┴┡┩╇┼├┤┌┐└┘")

    def _assert_table_aligned(tab_name: str, rows: list[str]) -> None:
        widths = {len(r) for r in rows}
        assert len(widths) == 1, (
            f"{tab_name} table row widths mismatch {sorted(widths)}: {rows}"
        )
        marker_cols = {
            tuple(i for i, ch in enumerate(r) if ch in col_markers)
            for r in rows
        }
        assert len(marker_cols) == 1, (
            f"{tab_name} table column borders misaligned ({marker_cols}): {rows}"
        )

    for tab_name, tab_body in tabs:
        term_match = re.search(r"terminalHtml:\s*`(.*?)`", tab_body, re.S)
        assert term_match is not None, f"Missing terminalHtml for {tab_name}"
        lines = term_match.group(1).splitlines()

        table_rows: list[str] = []
        for idx, raw_line in enumerate(lines, start=1):
            plain = html_lib.unescape(re.sub(r"<[^>]+>", "", raw_line))
            assert len(plain) <= 82, (
                f"{tab_name} line {idx} exceeds 82 chars ({len(plain)}): {plain!r}"
            )
            if plain.startswith(box_prefixes):
                table_rows.append(plain)
            elif table_rows:
                _assert_table_aligned(tab_name, table_rows)
                table_rows = []
        if table_rows:
            _assert_table_aligned(tab_name, table_rows)

    # 3. Verify synced repository counts inside CLI_TABS
    assert "12 YAML manifests + scope.schema.json valid" in js
    assert "Exposed Tools (19)" in js
    assert "htp_tool_search" in js and "htp_tool_catalog_status" in js
    assert "TOOL_CATALOG" in js and "qemu-qcow2-amd64" in js
    assert "34 curated playbooks across 12 categories" in js
    assert "htp-box-iot, htp-box-chain" in js


def test_release_signing_and_visual_wiring() -> None:
    plymouth_script = (REPO_ROOT / "cosmic" / "plymouth" / "htp-os" / "htp-os.script").read_text(encoding="utf-8")
    greeter_ron = (REPO_ROOT / "cosmic" / "greeter" / "htp-greeter.ron").read_text(encoding="utf-8")
    cosmic_hook = (
        REPO_ROOT / "build" / "iso" / "live-build-config" / "hooks" / "normal" / "0200-htp-cosmic.hook.chroot"
    ).read_text(encoding="utf-8")
    assert "htp-owl-crest.png" in plymouth_script
    assert "htp-greeter-bg.webp" in greeter_ron
    assert "htp-wallpaper.webp" in cosmic_hook

    release_yml = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    assert "sigstore/cosign-installer@v3" in release_yml
    assert "actions/attest-build-provenance@v2" in release_yml
    assert "id-token: write" in release_yml
    assert "attestations: write" in release_yml
    assert "--tlog-upload=false" in release_yml

    libcosmic_cargo = REPO_ROOT / "cosmic" / "applets" / "libcosmic-native" / "Cargo.toml"
    net_gui = REPO_ROOT / "cosmic" / "applets" / "libcosmic-native" / "src" / "bin" / "cosmic-applet-htp-net-gui.rs"
    status_gui = REPO_ROOT / "cosmic" / "applets" / "libcosmic-native" / "src" / "bin" / "cosmic-applet-htp-status-gui.rs"
    assert libcosmic_cargo.is_file() and 'version = "0.0.1-alpha"' in libcosmic_cargo.read_text(encoding="utf-8")
    assert net_gui.is_file() and "cosmic::applet::run" in net_gui.read_text(encoding="utf-8")
    assert status_gui.is_file() and "cosmic::applet::run" in status_gui.read_text(encoding="utf-8")
