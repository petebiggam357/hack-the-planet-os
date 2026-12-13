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
    "blockchain-forensics.yaml": ["version", "arches", "supported_chains", "groups"],
    "iot-nano.yaml": ["version", "desktop_environment", "size_budget_mb", "arches", "groups"],
    "toolboxes.yaml": ["version", "registry_prefix", "runtime", "toolboxes"],
    "cosmic-ux.yaml": ["version", "desktop_environment", "config_dir", "theme_file", "workspaces", "applets", "opsec"],
    "system76.yaml": ["version", "vendor", "arches", "groups", "etc_configs", "device_profiles"],
    "pqc-crypto.yaml": [
        "version",
        "allow_downgrade",
        "arches",
        "encryption_at_rest",
        "transport_and_signing",
        "forbidden_legacy_algorithms",
        "groups",
        "etc_configs",
    ],
    "tool-catalog.yaml": ["version", "arsenal_target_count", "categories", "profiles", "wordlists", "tools"],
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
    is_system76: bool = False
    system76_model: str = ""
    cpu_model: str = ""
    recommended_flavor: str = ""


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

    # Cross-check blockchain-forensics manifest chains & groups
    chain_doc = loaded.get("blockchain-forensics.yaml")
    if chain_doc:
        chain_arches = set(chain_doc.get("arches", []))
        if not {"amd64", "arm64"}.issubset(chain_arches):
            errors.append("blockchain-forensics.yaml: arches must include both amd64 and arm64")
        chains = set(chain_doc.get("supported_chains", []))
        if not {"bitcoin", "ethereum-evm", "xrpl", "solana"}.issubset(chains):
            errors.append(
                "blockchain-forensics.yaml: supported_chains must include bitcoin, ethereum-evm, xrpl, solana"
            )
        chain_groups = chain_doc.get("groups", {})
        if not isinstance(chain_groups, dict):
            errors.append("blockchain-forensics.yaml: groups must be a mapping")
        else:
            for req_group in ("onchain_tracing", "evm_smart_contracts", "multi_chain_dfir", "compliance_reporting"):
                grp = chain_groups.get(req_group)
                if not isinstance(grp, dict) or not grp.get("tools"):
                    errors.append(
                        f"blockchain-forensics.yaml: group '{req_group}' must define a non-empty tools list"
                    )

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

    # Cross-check System76 hardware drivers, /etc config templates, and device profiles
    s76_doc = loaded.get("system76.yaml")
    if s76_doc:
        if s76_doc.get("vendor") != "System76":
            errors.append("system76.yaml: vendor must be 'System76'")
        s76_arches = set(s76_doc.get("arches", []))
        if not {"amd64", "arm64"}.issubset(s76_arches):
            errors.append("system76.yaml: arches must include both amd64 and arm64")
        s76_groups = s76_doc.get("groups", {})
        if not isinstance(s76_groups, dict):
            errors.append("system76.yaml: groups must be a mapping")
        else:
            for req_group in ("core_drivers", "nvidia_graphics", "thelio_arm64"):
                grp = s76_groups.get(req_group)
                if not isinstance(grp, dict) or not grp.get("packages"):
                    errors.append(f"system76.yaml: group '{req_group}' must define a non-empty packages list")
        etc_configs = s76_doc.get("etc_configs", {})
        if not isinstance(etc_configs, dict) or not etc_configs:
            errors.append("system76.yaml: etc_configs must be a non-empty mapping")
        else:
            for src_rel, target_path in etc_configs.items():
                if not src_rel or not (root / src_rel).is_file():
                    errors.append(f"system76.yaml: missing etc_configs template '{src_rel}'")
                if not str(target_path).startswith("/etc/"):
                    errors.append(f"system76.yaml: etc_configs target '{target_path}' must start with '/etc/'")
        profiles = s76_doc.get("device_profiles", {})
        if not isinstance(profiles, dict) or not profiles:
            errors.append("system76.yaml: device_profiles must be a non-empty mapping")

    # Cross-check Mandatory Quantum-First PQC manifest & /etc templates
    pqc_doc = loaded.get("pqc-crypto.yaml")
    if pqc_doc:
        if pqc_doc.get("allow_downgrade") is not False:
            errors.append("pqc-crypto.yaml: allow_downgrade must be false")
        pqc_arches = set(pqc_doc.get("arches", []))
        if not {"amd64", "arm64"}.issubset(pqc_arches):
            errors.append("pqc-crypto.yaml: arches must include both amd64 and arm64")
        ear = pqc_doc.get("encryption_at_rest")
        if not isinstance(ear, dict):
            errors.append("pqc-crypto.yaml: encryption_at_rest must be a mapping")
        else:
            if ear.get("required") is not True:
                errors.append("pqc-crypto.yaml: encryption_at_rest.required must be true")
            if ear.get("allow_unencrypted_install") is not False:
                errors.append("pqc-crypto.yaml: encryption_at_rest.allow_unencrypted_install must be false")
            min_bits = ear.get("min_xts_key_bits")
            if isinstance(min_bits, bool) or not isinstance(min_bits, int) or min_bits < 512:
                errors.append("pqc-crypto.yaml: encryption_at_rest.min_xts_key_bits must be >= 512")
        pqc_etc = pqc_doc.get("etc_configs", {})
        if not isinstance(pqc_etc, dict) or not pqc_etc:
            errors.append("pqc-crypto.yaml: etc_configs must be a non-empty mapping")
        else:
            for src_rel, target_path in pqc_etc.items():
                if not src_rel or not (root / src_rel).is_file():
                    errors.append(f"pqc-crypto.yaml: missing etc_configs template '{src_rel}'")
                if not str(target_path).startswith("/etc/"):
                    errors.append(f"pqc-crypto.yaml: etc_configs target '{target_path}' must start with '/etc/'")

    # Cross-check first-party tool catalog against schema and toolboxes.yaml
    catalog_doc = loaded.get("tool-catalog.yaml")
    catalog_schema_path = root / "schemas" / "tool-catalog.schema.json"
    if not catalog_schema_path.is_file():
        errors.append(f"Missing tool-catalog JSON schema: {catalog_schema_path}")
    elif catalog_doc:
        try:
            cat_schema = json.loads(catalog_schema_path.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator.check_schema(cat_schema)
            validator = jsonschema.Draft202012Validator(cat_schema)
            for verr in sorted(validator.iter_errors(catalog_doc), key=lambda e: list(e.path)):
                errors.append(f"tool-catalog.yaml: {verr.message}")
        except (json.JSONDecodeError, jsonschema.SchemaError) as exc:
            errors.append(f"Invalid tool-catalog.schema.json: {exc}")

        cat_ids = set((catalog_doc.get("categories") or {}).keys())
        prof_ids = set((catalog_doc.get("profiles") or {}).keys())
        seen_tool_ids: set[str] = set()
        for tool in catalog_doc.get("tools") or []:
            tid = str(tool.get("id", ""))
            if tid in seen_tool_ids:
                errors.append(f"tool-catalog.yaml: duplicate tool id '{tid}'")
            seen_tool_ids.add(tid)
            if tool.get("category") not in cat_ids:
                errors.append(f"tool-catalog.yaml:{tid}: unknown category '{tool.get('category')}'")
            for prof in tool.get("profiles") or []:
                if prof not in prof_ids:
                    errors.append(f"tool-catalog.yaml:{tid}: unknown profile '{prof}'")
            box_ref = tool.get("box")
            if box_ref and toolbox_names and box_ref not in toolbox_names:
                errors.append(f"tool-catalog.yaml:{tid}: unknown toolbox '{box_ref}'")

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


def _read_cpu_model(path: Path = Path("/proc/cpuinfo")) -> str:
    try:
        if not path.is_file():
            return ""
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip().lower() == "model name":
                return value.strip()
    except OSError:
        return ""
    return ""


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


def recommend_flavor(
    arch: str,
    gpu_vendor: str,
    is_system76: bool = False,
    is_jetson: bool = False,
) -> str:
    """Select the recommended Hack the Planet OS flavor ID for detected hardware."""
    if is_system76:
        if arch == "arm64":
            return "system76-arm64"
        if gpu_vendor == "nvidia":
            return "system76-amd64-nvidia"
        return "system76-amd64"
    if is_jetson and arch == "arm64":
        return "jetson-arm64"
    if arch == "arm64":
        return "full-arm64"
    if gpu_vendor == "nvidia":
        return "full-amd64-nvidia"
    return "full-amd64"


_DMI_PLACEHOLDERS = {
    "",
    "none",
    "not applicable",
    "not specified",
    "default string",
    "to be filled by o.e.m.",
    "system version",
    "system product name",
    "1.0",
    "0.0",
}


def _read_dmi_field(dmi_dir: Path, field: str) -> str:
    path = dmi_dir / field
    try:
        if not path.is_file():
            return ""
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def _detect_system76_dmi(dmi_dir: Path = Path("/sys/class/dmi/id")) -> tuple[bool, str]:
    """Detect System76 vendor and model identifier from Linux sysfs DMI files."""
    if not dmi_dir.is_dir():
        return (False, "")

    sys_vendor = _read_dmi_field(dmi_dir, "sys_vendor")
    board_vendor = _read_dmi_field(dmi_dir, "board_vendor")
    if "system76" not in sys_vendor.lower() and "system76" not in board_vendor.lower():
        return (False, "")

    product_name = _read_dmi_field(dmi_dir, "product_name")
    product_version = _read_dmi_field(dmi_dir, "product_version")
    board_name = _read_dmi_field(dmi_dir, "board_name")
    product_family = _read_dmi_field(dmi_dir, "product_family")

    clean_name = "" if product_name.lower() in _DMI_PLACEHOLDERS else product_name
    clean_ver = "" if product_version.lower() in _DMI_PLACEHOLDERS else product_version
    clean_board = "" if board_name.lower() in _DMI_PLACEHOLDERS else board_name
    clean_family = "" if product_family.lower() in _DMI_PLACEHOLDERS else product_family

    if clean_name and clean_ver:
        if clean_ver.lower() in clean_name.lower():
            return (True, clean_name)
        if clean_name.lower() in clean_ver.lower():
            return (True, clean_ver)
        return (True, f"{clean_name} ({clean_ver})")
    if clean_ver:
        return (True, clean_ver)
    if clean_name:
        return (True, clean_name)
    if clean_board:
        return (True, clean_board)
    if clean_family:
        return (True, clean_family)
    return (True, "System76")


def detect_hardware(
    os_release_path: Path = Path("/etc/os-release"),
    meminfo_path: Path = Path("/proc/meminfo"),
    tegra_path: Path = Path("/etc/nv_tegra_release"),
    dmi_dir: Path = Path("/sys/class/dmi/id"),
    cpuinfo_path: Path = Path("/proc/cpuinfo"),
) -> HardwareProfile:
    """Detect OS, architecture, CPU, memory, GPU vendor/VRAM, System76 DMI, flavor, and AI tier."""
    os_id, os_name = _read_os_release(os_release_path)
    arch = normalize_arch()
    ram_gb = _read_ram_gb(meminfo_path)
    cpu_model = _read_cpu_model(cpuinfo_path)
    is_jetson = tegra_path.is_file()
    is_system76, system76_model = _detect_system76_dmi(dmi_dir)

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
            if re.search(r"\b(?:amd|ati|radeon)\b", line, re.IGNORECASE) and gpu_vendor == "none":
                gpu_vendor = "amd"
                gpu_name = line.split(":", 2)[-1].strip()
                vram_gb = 8.0

    if is_jetson and gpu_vendor == "none":
        gpu_vendor = "nvidia"
        gpu_name = "NVIDIA Jetson Integrated CUDA"
        vram_gb = max(8.0, round(ram_gb * 0.6, 1)) if ram_gb > 0 else 8.0

    tier = recommend_ai_tier(arch=arch, gpu_vendor=gpu_vendor, vram_gb=vram_gb, is_jetson=is_jetson)
    flavor = recommend_flavor(
        arch=arch,
        gpu_vendor=gpu_vendor,
        is_system76=is_system76,
        is_jetson=is_jetson,
    )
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
        is_system76=is_system76,
        system76_model=system76_model,
        cpu_model=cpu_model,
        recommended_flavor=flavor,
    )
