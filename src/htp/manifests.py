"""Manifest loading, validation, and hardware tier detection for Hack the Planet OS."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from htp import __version__

EXPECTED_MANIFESTS: dict[str, list[str]] = {
    "core-native.yaml": ["version", "base_os", "codename", "arches", "packaging_policy", "groups"],
    "ai-native.yaml": ["version", "policy", "runtimes", "hardware_tiers", "byo_cloud_gateway", "mcp_hub"],
    "ai-redteam.yaml": ["version", "isolation", "arches", "authorized_use_only", "frameworks"],
    "blue-team.yaml": ["version", "arches", "groups"],
    "iot-nano.yaml": ["version", "desktop_environment", "size_budget_mb", "arches", "groups"],
    "toolboxes.yaml": ["version", "registry_prefix", "runtime", "toolboxes"],
    "cosmic-ux.yaml": ["version", "desktop_environment", "config_dir", "theme_file", "workspaces", "applets", "opsec"],
    "flavors.yaml": ["version", "flavors"],
}


@dataclass(frozen=True)
class HardwareProfile:
    """Detected host hardware and recommended local AI inference tier."""

    os_id: str
    os_name: str
    arch: str
    ram_gb: float
    gpu_vendor: str
    gpu_name: str
    vram_gb: float
    ai_tier: str
    is_pop_os: bool
    is_jetson: bool


def find_repo_root(start: Path | None = None) -> Path:
    """Locate the repository root containing `manifests/` and `schemas/`."""
    env_root = os.environ.get("HTP_REPO_ROOT")
    if env_root:
        candidate = Path(env_root).expanduser().resolve()
        if (candidate / "manifests").is_dir() and (candidate / "schemas").is_dir():
            return candidate

    probe = (start or Path(__file__).resolve()).resolve()
    for parent in [probe, *probe.parents]:
        if (parent / "manifests").is_dir() and (parent / "schemas").is_dir():
            return parent

    cwd = Path.cwd().resolve()
    for parent in [cwd, *cwd.parents]:
        if (parent / "manifests").is_dir() and (parent / "schemas").is_dir():
            return parent

    raise FileNotFoundError("Could not locate htp-os repository root (missing manifests/ and schemas/)")


def load_manifest(name: str, repo_root: Path | None = None) -> dict[str, Any]:
    """Load a YAML manifest by filename (e.g. `flavors.yaml` or `flavors`)."""
    root = repo_root or find_repo_root()
    filename = name if name.endswith(".yaml") else f"{name}.yaml"
    path = root / "manifests" / filename
    if not path.is_file():
        raise FileNotFoundError(f"Manifest not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Manifest {filename} must parse to a YAML mapping")
    return data


def validate_all_manifests(repo_root: Path | None = None) -> list[str]:
    """Validate all YAML manifests, JSON schemas, and Containerfile references.

    Returns a list of validation errors; an empty list indicates full pass.
    """
    root = repo_root or find_repo_root()
    errors: list[str] = []

    schema_path = root / "schemas" / "scope.schema.json"
    if not schema_path.is_file():
        errors.append(f"Missing scope JSON schema: {schema_path}")
    else:
        try:
            schema_data = json.loads(schema_path.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator.check_schema(schema_data)
            const_ver = schema_data.get("properties", {}).get("version", {}).get("const")
            if const_ver != __version__:
                errors.append(f"scope.schema.json version const '{const_ver}' != '{__version__}'")
        except (json.JSONDecodeError, jsonschema.SchemaError) as exc:
            errors.append(f"Invalid scope.schema.json: {exc}")

    loaded: dict[str, dict[str, Any]] = {}
    for filename, required_keys in EXPECTED_MANIFESTS.items():
        try:
            data = load_manifest(filename, root)
        except (FileNotFoundError, ValueError, yaml.YAMLError) as exc:
            errors.append(f"{filename}: {exc}")
            continue
        loaded[filename] = data
        for key in required_keys:
            if key not in data:
                errors.append(f"{filename}: missing required top-level key '{key}'")
        if data.get("version") != __version__:
            errors.append(f"{filename}: version '{data.get('version')}' != '{__version__}'")

    # Cross-check core-native packaging policy (Pop!_OS 24.04 APT + Flatpak, no Snap)
    core = loaded.get("core-native.yaml")
    if core:
        policy = core.get("packaging_policy", {})
        if policy.get("snap") is not False:
            errors.append("core-native.yaml: packaging_policy.snap must be false")
        if "systemd-boot" not in str(policy.get("bootloader_uefi", "")):
            errors.append("core-native.yaml: bootloader_uefi must reference systemd-boot")

    # Cross-check toolboxes & Containerfiles
    toolboxes_doc = loaded.get("toolboxes.yaml")
    toolbox_names: set[str] = set()
    if toolboxes_doc:
        toolboxes = toolboxes_doc.get("toolboxes", {})
        if not isinstance(toolboxes, dict) or not toolboxes:
            errors.append("toolboxes.yaml: toolboxes must be a non-empty mapping")
        else:
            for name, cfg in toolboxes.items():
                toolbox_names.add(name)
                platforms = cfg.get("platforms", [])
                if "linux/amd64" not in platforms or "linux/arm64" not in platforms:
                    errors.append(f"toolboxes.yaml:{name}: must declare both linux/amd64 and linux/arm64")
                cf_rel = cfg.get("containerfile", "")
                if not cf_rel or not (root / cf_rel).is_file():
                    errors.append(f"toolboxes.yaml:{name}: missing Containerfile '{cf_rel}'")

    # Cross-check flavors against toolboxes & AI tiers
    flavors_doc = loaded.get("flavors.yaml")
    ai_doc = loaded.get("ai-native.yaml")
    ai_tiers = set(ai_doc.get("hardware_tiers", {}).keys()) if ai_doc else set()
    if flavors_doc:
        flavors = flavors_doc.get("flavors", {})
        if not isinstance(flavors, dict) or not flavors:
            errors.append("flavors.yaml: flavors must be a non-empty mapping")
        else:
            for fid, cfg in flavors.items():
                if cfg.get("arch") not in {"amd64", "arm64"}:
                    errors.append(f"flavors.yaml:{fid}: unsupported arch '{cfg.get('arch')}'")
                for box in cfg.get("prebaked_toolboxes", []):
                    if toolbox_names and box not in toolbox_names:
                        errors.append(f"flavors.yaml:{fid}: unknown toolbox '{box}'")
                tier = cfg.get("prebaked_ai_tier")
                if tier is not None and ai_tiers and tier not in ai_tiers:
                    errors.append(f"flavors.yaml:{fid}: unknown ai tier '{tier}'")

    # Cross-check blue-team manifest groups
    blue_doc = loaded.get("blue-team.yaml")
    if blue_doc:
        blue_arches = set(blue_doc.get("arches", []))
        if not {"amd64", "arm64"}.issubset(blue_arches):
            errors.append("blue-team.yaml: arches must include both amd64 and arm64")
        blue_groups = blue_doc.get("groups", {})
        if not isinstance(blue_groups, dict):
            errors.append("blue-team.yaml: groups must be a mapping")
        else:
            for req_group in ("detection_hunting", "dfir_triage", "hardening_posture", "ai_defense"):
                grp = blue_groups.get(req_group)
                if not isinstance(grp, dict) or not grp.get("tools"):
                    errors.append(f"blue-team.yaml: group '{req_group}' must define a non-empty tools list")

    # Cross-check iot-nano headless profile & groups
    iot_doc = loaded.get("iot-nano.yaml")
    if iot_doc:
        iot_arches = set(iot_doc.get("arches", []))
        if not {"amd64", "arm64"}.issubset(iot_arches):
            errors.append("iot-nano.yaml: arches must include both amd64 and arm64")
        budget_mb = iot_doc.get("size_budget_mb")
        if not isinstance(budget_mb, (int, float)) or budget_mb <= 0 or budget_mb >= 1024:
            errors.append("iot-nano.yaml: size_budget_mb must be positive and < 1024 MB")
        iot_groups = iot_doc.get("groups", {})
        if not isinstance(iot_groups, dict):
            errors.append("iot-nano.yaml: groups must be a mapping")
        else:
            for req_group in ("hardware_bus", "iot_protocols", "firmware_triage", "iot_blue_sensor"):
                grp = iot_groups.get(req_group)
                if not isinstance(grp, dict) or not grp.get("tools"):
                    errors.append(f"iot-nano.yaml: group '{req_group}' must define a non-empty tools list")

    # Cross-check COSMIC theme & applet workspaces
    cosmic_doc = loaded.get("cosmic-ux.yaml")
    if cosmic_doc:
        theme_rel = cosmic_doc.get("theme_file", "")
        if not theme_rel or not (root / theme_rel).is_file():
            errors.append(f"cosmic-ux.yaml: missing theme_file '{theme_rel}'")
        helper_rel = cosmic_doc.get("opsec", {}).get("helper_script", "")
        if not helper_rel or not (root / helper_rel).is_file():
            errors.append(f"cosmic-ux.yaml: missing opsec.helper_script '{helper_rel}'")
        for applet in cosmic_doc.get("applets", []):
            apath = applet.get("path", "")
            if not apath or not (root / apath / "Cargo.toml").is_file():
                errors.append(f"cosmic-ux.yaml: missing applet Cargo.toml in '{apath}'")

    return errors


def _read_os_release(path: Path = Path("/etc/os-release")) -> tuple[str, str]:
    if not path.is_file():
        return ("unknown", platform.system())
    os_id = "unknown"
    pretty = platform.system()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("ID="):
            os_id = line.split("=", 1)[1].strip().strip('"').lower()
        elif line.startswith("PRETTY_NAME="):
            pretty = line.split("=", 1)[1].strip().strip('"')
    return (os_id, pretty)


def _read_ram_gb(path: Path = Path("/proc/meminfo")) -> float:
    if not path.is_file():
        return 0.0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                kb = int(parts[1])
                return round(kb / (1024.0 * 1024.0), 1)
    return 0.0


def normalize_arch(machine: str | None = None) -> str:
    """Normalize `platform.machine()` to Debian/Pop!_OS arch (`amd64` or `arm64`)."""
    raw = (machine or platform.machine()).lower()
    if raw in {"x86_64", "amd64"}:
        return "amd64"
    if raw in {"aarch64", "arm64"}:
        return "arm64"
    return raw


def _run_quiet(cmd: list[str]) -> str:
    exe = shutil.which(cmd[0])
    if not exe:
        return ""
    try:
        proc = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=3, check=False)
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _estimate_nvidia_vram_gb(gpu_name: str) -> float:
    """Fallback VRAM estimate from GPU model name when nvidia-smi is unavailable in sandbox."""
    out = _run_quiet(["nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits"])
    if out:
        first = out.splitlines()[0].strip()
        if first.isdigit():
            return round(int(first) / 1024.0, 1)
    lower = gpu_name.lower()
    for pattern, vram in [
        (r"4090|3090|a6000|a100|5090", 24.0),
        (r"4080|3080 ti|4070 ti", 12.0),
        (r"2070|2080|3070|4060|4070|3060", 8.0),
    ]:
        if re.search(pattern, lower):
            return vram
    return 8.0 if gpu_name else 0.0


def recommend_ai_tier(arch: str, gpu_vendor: str, vram_gb: float, is_jetson: bool = False) -> str:
    """Select the optimal local AI tier (`cpu-lite`, `gpu-mid`, `gpu-pro`, `jetson-cuda`)."""
    if is_jetson and arch == "arm64":
        return "jetson-cuda"
    if gpu_vendor in {"nvidia", "amd"} and vram_gb >= 24.0:
        return "gpu-pro"
    if gpu_vendor in {"nvidia", "amd"} and vram_gb >= 6.0:
        return "gpu-mid"
    return "cpu-lite"


def detect_hardware(
    os_release_path: Path = Path("/etc/os-release"),
    meminfo_path: Path = Path("/proc/meminfo"),
    tegra_path: Path = Path("/etc/nv_tegra_release"),
) -> HardwareProfile:
    """Detect OS, architecture, memory, GPU vendor/VRAM, and recommended local AI tier."""
    os_id, os_name = _read_os_release(os_release_path)
    arch = normalize_arch()
    ram_gb = _read_ram_gb(meminfo_path)
    is_jetson = tegra_path.is_file()

    gpu_vendor = "none"
    gpu_name = "CPU-only / Integrated"
    vram_gb = 0.0

    lspci_out = _run_quiet(["lspci", "-nn"])
    for line in lspci_out.splitlines():
        if re.search(r"VGA compatible controller|3D controller|Display controller", line, re.IGNORECASE):
            if "nvidia" in line.lower():
                gpu_vendor = "nvidia"
                gpu_name = line.split(":", 2)[-1].strip()
                vram_gb = _estimate_nvidia_vram_gb(gpu_name)
                break
            if re.search(r"amd|ati|radeon", line, re.IGNORECASE) and gpu_vendor == "none":
                gpu_vendor = "amd"
                gpu_name = line.split(":", 2)[-1].strip()
                vram_gb = 8.0

    if is_jetson and gpu_vendor == "none":
        gpu_vendor = "nvidia"
        gpu_name = "NVIDIA Jetson Integrated CUDA"
        vram_gb = max(8.0, round(ram_gb * 0.6, 1)) if ram_gb > 0 else 8.0

    tier = recommend_ai_tier(arch=arch, gpu_vendor=gpu_vendor, vram_gb=vram_gb, is_jetson=is_jetson)
    return HardwareProfile(
        os_id=os_id,
        os_name=os_name,
        arch=arch,
        ram_gb=ram_gb,
        gpu_vendor=gpu_vendor,
        gpu_name=gpu_name,
        vram_gb=vram_gb,
        ai_tier=tier,
        is_pop_os=(os_id == "pop"),
        is_jetson=is_jetson,
    )
