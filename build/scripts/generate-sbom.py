#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 JSON SBOM & SHA256SUMS generator for Hack the Planet OS."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tomllib
from typing import Any
import uuid
import yaml

VERSION = "0.0.1-alpha"
CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.5.schema.json"
_PRODUCT_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.+~-][0-9A-Za-z.+~-]*)?$")
SBOM_NAMESPACE = uuid.UUID("7f3f9f92-2a1d-4d62-9b8d-6855c4a12900")
DEFAULT_EPOCH = 1767225600  # 2026-01-01T00:00:00Z for reproducible builds


def normalize_product_version(raw: str) -> str:
    """Accept MAJOR.MINOR.PATCH with an optional suffix. Strip one leading v."""
    text = raw.strip()
    candidate = text[1:] if text.startswith("v") and len(text) > 1 and text[1].isdigit() else text
    if not _PRODUCT_VERSION_RE.fullmatch(candidate):
        raise ValueError(
            f"Invalid version {raw!r} (expected v?MAJOR.MINOR.PATCH with an optional prerelease suffix)"
        )
    return candidate


def find_repo_root(explicit_root: str | None = None) -> Path:
    """Resolve repository root from CLI override or script location."""
    if explicit_root:
        return Path(explicit_root).resolve()
    return Path(__file__).resolve().parents[2]


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _deterministic_timestamp() -> str:
    """Return SOURCE_DATE_EPOCH or fixed release epoch as ISO-8601 UTC."""
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    try:
        epoch = int(raw) if raw is not None else DEFAULT_EPOCH
    except ValueError:
        epoch = DEFAULT_EPOCH
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_python_dep(spec: str) -> tuple[str, str]:
    """Split a PEP 508 dependency string into (normalized_name, version_constraint)."""
    match = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$", spec.strip())
    if not match:
        return spec.strip().lower(), ""
    name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
    constraint = match.group(2).strip()
    return name, constraint


def _parse_go_dep(module_spec: str) -> tuple[str, str]:
    """Split a Go module@version spec into (module_path, version)."""
    if "@" in module_spec:
        mod, ver = module_spec.rsplit("@", 1)
        return mod, ver
    return module_spec, "latest"


def _add_component(
    registry: dict[str, dict[str, Any]],
    *,
    bom_ref: str,
    comp_type: str,
    name: str,
    version: str,
    group: str,
    purl: str | None = None,
    description: str | None = None,
    licenses: list[dict[str, Any]] | None = None,
    properties: list[dict[str, str]] | None = None,
) -> None:
    """Register a CycloneDX component deterministically, merging properties on collision."""
    props = list(properties or [])
    if bom_ref in registry:
        existing = registry[bom_ref]
        seen_props = {(p["name"], p["value"]) for p in existing.get("properties", [])}
        for prop in props:
            key = (prop["name"], prop["value"])
            if key not in seen_props:
                existing.setdefault("properties", []).append(prop)
                seen_props.add(key)
        existing["properties"].sort(key=lambda p: (p["name"], p["value"]))
        return

    entry: dict[str, Any] = {
        "bom-ref": bom_ref,
        "type": comp_type,
        "group": group,
        "name": name,
        "version": version,
    }
    if purl:
        entry["purl"] = purl
    if description:
        entry["description"] = description
    if licenses:
        entry["licenses"] = licenses
    if props:
        entry["properties"] = sorted(props, key=lambda p: (p["name"], p["value"]))
    registry[bom_ref] = entry


def _collect_pyproject(repo_root: Path, registry: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Read pyproject.toml metadata and Python package dependencies."""
    pyproject_path = repo_root / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project", {})

    for dep in project.get("dependencies", []):
        pkg_name, constraint = _parse_python_dep(str(dep))
        ver = constraint.lstrip("=<>!~ ") or "unspecified"
        purl = f"pkg:pypi/{pkg_name}"
        _add_component(
            registry,
            bom_ref=f"pypi:{pkg_name}",
            comp_type="library",
            name=pkg_name,
            version=ver,
            group="python",
            purl=purl,
            properties=[
                {"name": "htp:source", "value": "pyproject.toml"},
                {"name": "htp:version_spec", "value": str(dep)},
            ],
        )

    return {
        "name": project.get("name", "htp-os"),
        "version": project.get("version", VERSION),
        "description": project.get(
            "description",
            "Hack the Planet OS: Pop!_OS 24.04 COSMIC + AI-Native & AI Red-Team Security Operating System",
        ),
        "license": project.get("license", {}).get("text", "MIT"),
        "sha256": _sha256_file(pyproject_path),
    }


def _collect_cargo(repo_root: Path, registry: dict[str, dict[str, Any]]) -> list[str]:
    """Read cosmic/applets/Cargo.toml workspace and member crates."""
    workspace_path = repo_root / "cosmic" / "applets" / "Cargo.toml"
    if not workspace_path.exists():
        return []
    ws_data = tomllib.loads(workspace_path.read_text(encoding="utf-8"))
    ws_pkg = ws_data.get("workspace", {}).get("package", {})
    ws_version = str(ws_pkg.get("version", VERSION))
    ws_license = str(ws_pkg.get("license", "MIT"))
    members = ws_data.get("workspace", {}).get("members", [])

    collected: list[str] = []
    for member in members:
        crate_toml = repo_root / "cosmic" / "applets" / member / "Cargo.toml"
        if not crate_toml.exists():
            continue
        crate_data = tomllib.loads(crate_toml.read_text(encoding="utf-8"))
        pkg = crate_data.get("package", {})
        name = str(pkg.get("name", member))
        ver = ws_version if isinstance(pkg.get("version"), dict) else str(pkg.get("version", ws_version))
        lic = ws_license if isinstance(pkg.get("license"), dict) else str(pkg.get("license", ws_license))
        desc = str(pkg.get("description", ""))
        bom_ref = f"cargo:{name}@{ver}"
        _add_component(
            registry,
            bom_ref=bom_ref,
            comp_type="application",
            name=name,
            version=ver,
            group="cosmic-rust",
            purl=f"pkg:cargo/{name}@{ver}",
            description=desc or None,
            licenses=[{"license": {"id": lic}}],
            properties=[
                {"name": "htp:source", "value": f"cosmic/applets/{member}/Cargo.toml"},
                {"name": "htp:ecosystem", "value": "cargo"},
            ],
        )
        collected.append(name)
    return collected


def _collect_manifests(repo_root: Path, registry: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Read all manifests/*.yaml files and register declared components."""
    manifests_dir = repo_root / "manifests"
    manifest_hashes: dict[str, str] = {}
    flavor_ids: list[str] = []

    for yaml_path in sorted(manifests_dir.glob("*.yaml")):
        rel_path = yaml_path.relative_to(repo_root).as_posix()
        manifest_hashes[rel_path] = _sha256_file(yaml_path)
        data = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or {}
        stem = yaml_path.stem

        if stem == "core-native":
            codename = str(data.get("codename", "noble"))
            for grp_name, grp in sorted((data.get("groups") or {}).items()):
                for pkg in grp.get("apt") or []:
                    _add_component(
                        registry,
                        bom_ref=f"deb:{pkg}",
                        comp_type="application",
                        name=str(pkg),
                        version=codename,
                        group=f"core-native:{grp_name}",
                        purl=f"pkg:deb/ubuntu/{pkg}?distro={codename}",
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": "apt"},
                        ],
                    )
                for go_spec in grp.get("go") or []:
                    mod, ver = _parse_go_dep(str(go_spec))
                    pkg_short = mod.rstrip("/").split("/")[-1]
                    _add_component(
                        registry,
                        bom_ref=f"golang:{mod}",
                        comp_type="application",
                        name=pkg_short,
                        version=ver,
                        group=f"core-native:{grp_name}",
                        purl=f"pkg:golang/{mod}@{ver}",
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": "go"},
                            {"name": "htp:go_module", "value": mod},
                        ],
                    )
                for crate in grp.get("rust") or []:
                    _add_component(
                        registry,
                        bom_ref=f"cargo:{crate}",
                        comp_type="application",
                        name=str(crate),
                        version="latest",
                        group=f"core-native:{grp_name}",
                        purl=f"pkg:cargo/{crate}",
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": "cargo"},
                        ],
                    )
                for py_pkg in grp.get("uv") or []:
                    pkg_name, _ = _parse_python_dep(str(py_pkg))
                    _add_component(
                        registry,
                        bom_ref=f"pypi:{pkg_name}",
                        comp_type="application",
                        name=pkg_name,
                        version="latest",
                        group=f"core-native:{grp_name}",
                        purl=f"pkg:pypi/{pkg_name}",
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": "uv"},
                        ],
                    )

        elif stem == "ai-redteam":
            for fw_key, fw in sorted((data.get("frameworks") or {}).items()):
                pkg = str(fw.get("package", fw_key))
                runtime = str(fw.get("runtime", "uv"))
                eco = "npm" if "node" in runtime else "uv"
                purl = f"pkg:npm/{pkg}" if eco == "npm" else f"pkg:pypi/{pkg}"
                _add_component(
                    registry,
                    bom_ref=f"ai-redteam:{fw_key}",
                    comp_type="application",
                    name=pkg,
                    version="latest",
                    group="ai-redteam",
                    purl=purl,
                    description=str(fw.get("description", "")) or None,
                    properties=[
                        {"name": "htp:source", "value": rel_path},
                        {"name": "htp:ecosystem", "value": eco},
                    ],
                )

        elif stem == "blue-team":
            for grp_name, grp in sorted((data.get("groups") or {}).items()):
                for tool in grp.get("tools") or []:
                    tool_name = str(tool)
                    eco = "first-party" if grp_name == "ai_defense" else "apt"
                    purl = (
                        f"pkg:generic/{tool_name}@{VERSION}"
                        if eco == "first-party"
                        else f"pkg:deb/ubuntu/{tool_name}?distro=noble"
                    )
                    _add_component(
                        registry,
                        bom_ref=f"blue-team:{tool_name}",
                        comp_type="application",
                        name=tool_name,
                        version=VERSION if eco == "first-party" else "noble",
                        group=f"blue-team:{grp_name}",
                        purl=purl,
                        description=str(grp.get("description", "")) or None,
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": eco},
                        ],
                    )

        elif stem == "blockchain-forensics":
            for grp_name, grp in sorted((data.get("groups") or {}).items()):
                for tool in grp.get("tools") or []:
                    tool_name = str(tool)
                    if tool_name in {"htp-chain", "htp-report"}:
                        eco = "first-party"
                        ver = VERSION
                        purl = f"pkg:generic/{tool_name}@{VERSION}"
                    elif tool_name in {"sqlite3", "jq", "graphviz"}:
                        eco = "apt"
                        ver = "noble"
                        purl = f"pkg:deb/ubuntu/{tool_name}?distro=noble"
                    elif tool_name == "foundry-cast":
                        eco = "generic"
                        ver = "latest"
                        purl = f"pkg:generic/{tool_name}"
                    else:
                        eco = "pypi"
                        ver = "latest"
                        purl = f"pkg:pypi/{tool_name}"
                    _add_component(
                        registry,
                        bom_ref=f"blockchain-forensics:{tool_name}",
                        comp_type="application",
                        name=tool_name,
                        version=ver,
                        group=f"blockchain-forensics:{grp_name}",
                        purl=purl,
                        description=str(grp.get("description", "")) or None,
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": eco},
                            {"name": "htp:group", "value": grp_name},
                        ],
                    )

        elif stem == "iot-nano":
            for grp_name, grp in sorted((data.get("groups") or {}).items()):
                for tool in grp.get("tools") or []:
                    tool_name = str(tool)
                    eco = "pypi" if tool_name == "esptool" else "apt"
                    purl = (
                        f"pkg:pypi/{tool_name}"
                        if eco == "pypi"
                        else f"pkg:deb/ubuntu/{tool_name}?distro=noble"
                    )
                    _add_component(
                        registry,
                        bom_ref=f"iot-nano:{tool_name}",
                        comp_type="application",
                        name=tool_name,
                        version="latest" if eco == "pypi" else "noble",
                        group=f"iot-nano:{grp_name}",
                        purl=purl,
                        description=str(grp.get("description", "")) or None,
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": eco},
                        ],
                    )

        elif stem == "system76":
            for grp_name, grp in sorted((data.get("groups") or {}).items()):
                arches = ",".join(str(a) for a in (grp.get("arches") or []))
                for pkg in (grp.get("packages") or grp.get("tools") or []):
                    pkg_name = str(pkg)
                    props = [
                        {"name": "htp:source", "value": rel_path},
                        {"name": "htp:ecosystem", "value": "apt"},
                        {"name": "htp:group", "value": grp_name},
                    ]
                    if arches:
                        props.append({"name": "htp:arches", "value": arches})
                    _add_component(
                        registry,
                        bom_ref=f"system76:{pkg_name}",
                        comp_type="application",
                        name=pkg_name,
                        version="noble",
                        group=f"system76:{grp_name}",
                        purl=f"pkg:deb/ubuntu/{pkg_name}?distro=noble",
                        description=str(grp.get("description", "")) or None,
                        properties=props,
                    )

        elif stem == "pqc-crypto":
            ear = data.get("encryption_at_rest") or {}
            ts = data.get("transport_and_signing") or {}
            for grp_name, pkgs in sorted((data.get("groups") or {}).items()):
                for pkg in pkgs or []:
                    pkg_name = str(pkg)
                    _add_component(
                        registry,
                        bom_ref=f"pqc-crypto:{pkg_name}",
                        comp_type="application",
                        name=pkg_name,
                        version="noble",
                        group=f"pqc-crypto:{grp_name}",
                        purl=f"pkg:deb/ubuntu/{pkg_name}?distro=noble",
                        description="Mandatory Quantum-First PQC cryptography stack component",
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:ecosystem", "value": "apt"},
                            {"name": "htp:pqc_mandatory", "value": "true"},
                            {"name": "htp:allow_downgrade", "value": str(data.get("allow_downgrade", False)).lower()},
                            {"name": "htp:pqc_kem", "value": str(ear.get("kem_wrapping", "ML-KEM-1024"))},
                            {"name": "htp:tls_min_protocol", "value": str(ts.get("tls_min_protocol", "TLSv1.3"))},
                        ],
                    )

        elif stem == "ai-native":
            for rt_key, rt in sorted((data.get("runtimes") or {}).items()):
                _add_component(
                    registry,
                    bom_ref=f"ai-runtime:{rt_key}",
                    comp_type="application",
                    name=rt_key,
                    version="local-first",
                    group="ai-native:runtime",
                    purl=f"pkg:generic/{rt_key}",
                    properties=[
                        {"name": "htp:source", "value": rel_path},
                        {"name": "htp:bind_host", "value": str(rt.get("bind_host", ""))},
                    ],
                )
            seen_models: set[str] = set()
            for tier_key, tier in sorted((data.get("hardware_tiers") or {}).items()):
                for field in ("default_model", "reasoning_model", "embedding_model"):
                    model_id = tier.get(field)
                    if not model_id or model_id in seen_models:
                        continue
                    seen_models.add(model_id)
                    _add_component(
                        registry,
                        bom_ref=f"ml-model:{model_id}",
                        comp_type="machine-learning-model",
                        name=str(model_id),
                        version="q4",
                        group="ai-native:models",
                        purl=f"pkg:generic/{model_id.replace(':', '@')}",
                        properties=[
                            {"name": "htp:source", "value": rel_path},
                            {"name": "htp:tier_hint", "value": tier_key},
                        ],
                    )

        elif stem == "toolboxes":
            for box_name, box in sorted((data.get("toolboxes") or {}).items()):
                image = str(box.get("image", f"localhost/htp/{box_name}:{VERSION}"))
                _add_component(
                    registry,
                    bom_ref=f"oci:{box_name}@{VERSION}",
                    comp_type="container",
                    name=box_name,
                    version=VERSION,
                    group="toolboxes",
                    purl=f"pkg:oci/{box_name}@{VERSION}",
                    description=str(box.get("description", "")) or None,
                    properties=[
                        {"name": "htp:source", "value": rel_path},
                        {"name": "htp:containerfile", "value": str(box.get("containerfile", ""))},
                        {"name": "htp:image", "value": image},
                    ],
                )

        elif stem == "cosmic-ux":
            opsec = data.get("opsec") or {}
            for pkg in sorted(set((opsec.get("vpn_backends") or []) + (opsec.get("sandboxing") or []))):
                _add_component(
                    registry,
                    bom_ref=f"cosmic-opsec:{pkg}",
                    comp_type="application",
                    name=str(pkg),
                    version="noble",
                    group="cosmic-ux:opsec",
                    purl=f"pkg:deb/ubuntu/{pkg}?distro=noble",
                    properties=[
                        {"name": "htp:source", "value": rel_path},
                    ],
                )

        elif stem == "flavors":
            for flv_id, flv in sorted((data.get("flavors") or {}).items()):
                flavor_ids.append(flv_id)
                _add_component(
                    registry,
                    bom_ref=f"flavor:{flv_id}@{VERSION}",
                    comp_type="platform",
                    name=flv_id,
                    version=VERSION,
                    group="flavors",
                    purl=f"pkg:generic/htp-os-{flv_id}@{VERSION}",
                    description=str(flv.get("description", "")) or None,
                    properties=[
                        {"name": "htp:source", "value": rel_path},
                        {"name": "htp:arch", "value": str(flv.get("arch", ""))},
                        {"name": "htp:bootloader", "value": str(flv.get("bootloader", ""))},
                        {"name": "htp:format", "value": str(flv.get("format", ""))},
                    ],
                )

        elif stem == "tool-catalog":
            for tool in sorted((data.get("tools") or []), key=lambda item: str(item.get("id", ""))):
                tid = str(tool.get("id", ""))
                delivery = str(tool.get("delivery", "toolbox"))
                _add_component(
                    registry,
                    bom_ref=f"tool-catalog:{tid}",
                    comp_type="application",
                    name=tid,
                    version=VERSION if delivery == "first-party" else "latest",
                    group=f"tool-catalog:{tool.get('category', 'general')}",
                    purl=f"pkg:generic/{tid}",
                    description=str(tool.get("description", "")) or None,
                    properties=[
                        {"name": "htp:source", "value": rel_path},
                        {"name": "htp:ecosystem", "value": delivery},
                        {"name": "htp:box", "value": str(tool.get("box") or "native")},
                        {"name": "htp:profiles", "value": ",".join(tool.get("profiles") or [])},
                    ],
                )

    return {
        "manifest_hashes": manifest_hashes,
        "flavor_ids": sorted(flavor_ids),
    }


def generate_sbom(repo_root: Path, version_override: str | None = None) -> dict[str, Any]:
    """Build a deterministic CycloneDX 1.5 JSON SBOM dictionary.

    ``version_override`` stamps the product version onto the root component and
    first-party manifest entries. Crate versions stay as declared in Cargo.toml.
    When omitted, the root version comes from pyproject.toml.
    """
    global VERSION
    previous_version = VERSION
    if version_override:
        VERSION = version_override
    try:
        return _generate_sbom_unlocked(repo_root, version_override)
    finally:
        VERSION = previous_version


def _generate_sbom_unlocked(repo_root: Path, version_override: str | None = None) -> dict[str, Any]:
    """Build the SBOM. Caller owns the module-level VERSION override."""
    registry: dict[str, dict[str, Any]] = {}

    project_info = _collect_pyproject(repo_root, registry)
    if version_override:
        project_info["version"] = version_override
    cargo_crates = _collect_cargo(repo_root, registry)
    manifest_info = _collect_manifests(repo_root, registry)

    root_version = str(project_info["version"])
    root_ref = f"pkg:generic/{project_info['name']}@{root_version}"
    serial_uuid = uuid.uuid5(SBOM_NAMESPACE, f"{project_info['name']}@{root_version}")

    components = sorted(
        registry.values(),
        key=lambda item: (item["type"], item["group"], item["name"], item["bom-ref"]),
    )

    dependencies = [
        {
            "ref": root_ref,
            "dependsOn": [comp["bom-ref"] for comp in components],
        }
    ]

    meta_props = [
        {"name": "htp:allow_downgrade", "value": "false"},
        {"name": "htp:base_os", "value": "pop-os-24.04-noble"},
        {"name": "htp:bootloader_uefi", "value": "systemd-boot+kernelstub"},
        {"name": "htp:cargo_crates", "value": ",".join(sorted(cargo_crates))},
        {"name": "htp:flavors", "value": ",".join(manifest_info["flavor_ids"])},
        {"name": "htp:pqc_mandatory", "value": "true"},
        {"name": "htp:pyproject_sha256", "value": project_info["sha256"]},
    ]
    for rel_path, digest in sorted(manifest_info["manifest_hashes"].items()):
        meta_props.append({"name": f"htp:manifest_sha256:{rel_path}", "value": digest})

    return {
        "$schema": CYCLONEDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": _deterministic_timestamp(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "htp-generate-sbom",
                        "version": root_version,
                    }
                ]
            },
            "component": {
                "type": "operating-system",
                "bom-ref": root_ref,
                "name": project_info["name"],
                "version": root_version,
                "description": project_info["description"],
                "licenses": [{"license": {"id": project_info["license"]}}],
            },
            "properties": sorted(meta_props, key=lambda p: p["name"]),
        },
        "components": components,
        "dependencies": dependencies,
    }


def write_sha256sums(
    sums_path: Path,
    sbom_path: Path,
    artifacts_dir: Path | None = None,
) -> list[tuple[str, str]]:
    """Write standard sha256sum-compatible checksums for the SBOM and optional build artifacts."""
    targets: list[Path] = [sbom_path]
    if artifacts_dir and artifacts_dir.is_dir():
        for entry in sorted(artifacts_dir.iterdir()):
            if entry.is_file() and entry.resolve() != sbom_path.resolve() and entry.resolve() != sums_path.resolve():
                if entry.suffix in {".iso", ".ova", ".qcow2", ".xz", ".deb", ".json"}:
                    targets.append(entry)

    sums_dir = sums_path.resolve().parent
    lines: list[str] = []
    records: list[tuple[str, str]] = []
    for target in sorted(set(targets), key=lambda p: p.name):
        digest = _sha256_file(target)
        try:
            label = target.resolve().relative_to(sums_dir).as_posix()
        except ValueError:
            label = target.name
        lines.append(f"{digest}  {label}")
        records.append((digest, label))

    sums_path.parent.mkdir(parents=True, exist_ok=True)
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="generate-sbom.py",
        description="Emit deterministic CycloneDX 1.5 JSON SBOM and optional SHA256SUMS for Hack the Planet OS.",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to Hack the Planet OS repository root (defaults to auto-detected root).",
    )
    parser.add_argument(
        "--output",
        "-o",
        required=True,
        help="Output path for the CycloneDX 1.5 JSON SBOM file.",
    )
    parser.add_argument(
        "--sha256sums",
        default=None,
        help="Optional output path for SHA256SUMS covering the generated SBOM and build artifacts.",
    )
    parser.add_argument(
        "--artifacts-dir",
        default=None,
        help="Optional directory of built artifacts (.iso/.ova/.qcow2/.img.xz/.deb) to include in SHA256SUMS.",
    )
    parser.add_argument(
        "--version",
        default=None,
        help=(
            "Product version stamped into the SBOM (a single leading v is stripped). "
            "Defaults to the HTP_VERSION environment variable, then pyproject.toml."
        ),
    )
    args = parser.parse_args(argv)

    chosen = (args.version or os.environ.get("HTP_VERSION") or "").strip()
    version_override: str | None = None
    if chosen:
        try:
            version_override = normalize_product_version(chosen)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2

    repo_root = find_repo_root(args.repo_root)
    sbom = generate_sbom(repo_root, version_override=version_override)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(
        f"Generated CycloneDX {sbom['specVersion']} SBOM ({len(sbom['components'])} components) -> {out_path}"
    )

    if args.sha256sums:
        sums_path = Path(args.sha256sums)
        art_dir = Path(args.artifacts_dir) if args.artifacts_dir else None
        records = write_sha256sums(sums_path, out_path, art_dir)
        print(f"Wrote {len(records)} SHA-256 checksum(s) -> {sums_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
