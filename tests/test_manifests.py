"""Tests for manifest validation, flavor matrix, and first-party brand purity."""

from __future__ import annotations

from pathlib import Path

from htp import __version__
from htp.manifests import find_repo_root, load_manifest, recommend_ai_tier, validate_all_manifests


def test_version_pinned_alpha() -> None:
    assert __version__ == "0.0.1-alpha"


def test_all_manifests_validate_cleanly() -> None:
    root = find_repo_root()
    errors = validate_all_manifests(root)
    assert errors == []


def test_flavors_cover_iso_ova_and_arm64() -> None:
    root = find_repo_root()
    flavors = load_manifest("flavors.yaml", root)["flavors"]
    expected = {
        "core-amd64",
        "core-amd64-nvidia",
        "full-amd64",
        "full-amd64-nvidia",
        "core-arm64",
        "full-arm64",
        "vbox-ova-amd64",
        "qemu-qcow2-amd64",
        "rpi5-arm64",
        "jetson-arm64",
    }
    assert expected.issubset(set(flavors.keys()))
    assert flavors["rpi5-arm64"]["bootloader"] == "rpi-uboot"
    assert flavors["jetson-arm64"]["bootloader"] == "jetson-uefi"
    assert flavors["vbox-ova-amd64"]["format"] == "ova"


def test_blue_team_manifest_toolbox_and_cosmic_workspace() -> None:
    root = find_repo_root()
    blue = load_manifest("blue-team.yaml", root)
    assert blue["version"] == "0.0.1-alpha"
    assert set(blue["arches"]) >= {"amd64", "arm64"}
    groups = blue["groups"]
    assert groups["detection_hunting"]["tools"] == ["yara", "suricata", "zeek", "osquery", "sigma-cli"]
    assert groups["dfir_triage"]["tools"] == ["volatility3", "sleuthkit", "tshark", "auditd", "lynis"]
    assert groups["hardening_posture"]["tools"] == [
        "nftables",
        "apparmor-utils",
        "firejail",
        "bubblewrap",
        "aide",
        "trivy",
    ]
    assert groups["ai_defense"]["tools"] == [
        "prompt-guardrails",
        "mcp-tool-pinning",
        "model-hash-attestation",
        "airgap-egress",
    ]

    toolboxes = load_manifest("toolboxes.yaml", root)["toolboxes"]
    assert "htp-box-blue" in toolboxes
    assert (root / toolboxes["htp-box-blue"]["containerfile"]).is_file()

    flavors = load_manifest("flavors.yaml", root)["flavors"]
    for fid in ("full-amd64", "full-amd64-nvidia", "full-arm64", "vbox-ova-amd64", "qemu-qcow2-amd64", "rpi5-arm64"):
        assert "htp-box-blue" in flavors[fid]["prebaked_toolboxes"]

    cosmic = load_manifest("cosmic-ux.yaml", root)
    ws7 = [ws for ws in cosmic["workspaces"] if ws["index"] == 7]
    assert len(ws7) == 1
    assert ws7[0]["name"] == "Blue/DFIR"
    assert ws7[0]["tiling"] is True


def test_blockchain_forensics_manifest_and_toolbox() -> None:
    root = find_repo_root()
    chain = load_manifest("blockchain-forensics.yaml", root)
    assert chain["version"] == "0.0.1-alpha"
    assert set(chain["arches"]) >= {"amd64", "arm64"}
    assert chain["supported_chains"] == ["bitcoin", "ethereum-evm", "xrpl", "solana"]

    groups = chain["groups"]
    assert groups["onchain_tracing"]["tools"] == ["htp-chain", "sqlite3", "jq", "graphviz"]
    assert groups["evm_smart_contracts"]["tools"] == ["slither-analyzer", "crytic-compile", "solc-select", "foundry-cast"]
    assert groups["multi_chain_dfir"]["tools"] == ["web3", "eth-abi", "xrpl-py", "base58", "bech32"]
    assert groups["compliance_reporting"]["tools"] == ["htp-report", "graphviz"]

    toolboxes = load_manifest("toolboxes.yaml", root)["toolboxes"]
    assert len(toolboxes) == 15
    assert "htp-box-chain" in toolboxes
    chain_box = toolboxes["htp-box-chain"]
    assert set(chain_box["platforms"]) == {"linux/amd64", "linux/arm64"}
    cf_path = root / chain_box["containerfile"]
    assert cf_path.is_file()
    cf_text = cf_path.read_text(encoding="utf-8")
    assert "FROM ubuntu:24.04" in cf_text
    assert "/opt/htp-chain" in cf_text
    for pkg in ("sqlite3", "jq", "graphviz", "slither-analyzer", "web3", "eth-abi", "xrpl-py", "base58", "bech32"):
        assert pkg in cf_text

    flavors = load_manifest("flavors.yaml", root)["flavors"]
    expected_flavors = (
        "full-amd64",
        "full-amd64-nvidia",
        "full-arm64",
        "system76-amd64",
        "system76-amd64-nvidia",
        "system76-arm64",
        "vbox-ova-amd64",
        "qemu-qcow2-amd64",
    )
    for fid in expected_flavors:
        assert "htp-box-chain" in flavors[fid]["prebaked_toolboxes"]
    assert set(chain_box["included_in_flavors"]) == set(expected_flavors)


def test_ai_tier_recommendation() -> None:
    assert recommend_ai_tier("amd64", "none", 0.0) == "cpu-lite"
    assert recommend_ai_tier("amd64", "nvidia", 8.0) == "gpu-mid"
    assert recommend_ai_tier("amd64", "nvidia", 24.0) == "gpu-pro"
    assert recommend_ai_tier("arm64", "nvidia", 16.0, is_jetson=True) == "jetson-cuda"


def test_tool_catalog_manifest_integrity() -> None:
    root = find_repo_root()
    catalog = load_manifest("tool-catalog.yaml", root)
    assert catalog["version"] == "0.0.1-alpha"
    assert catalog["arsenal_target_count"] >= 600
    assert len(catalog["categories"]) == 15
    assert set(catalog["profiles"]) == {"top25", "default", "large", "arsenal"}
    assert set(catalog["wordlists"]) == {"rockyou", "exploitdb-index", "seclists"}
    assert len(catalog["tools"]) >= 100

    toolboxes = load_manifest("toolboxes.yaml", root)["toolboxes"]
    for new_box in (
        "htp-box-osint",
        "htp-box-vuln",
        "htp-box-exploit",
        "htp-box-crack",
        "htp-box-wireless",
        "htp-box-cloud",
        "htp-box-ext",
    ):
        assert new_box in toolboxes, f"Missing new toolbox {new_box}"
        cf_path = root / toolboxes[new_box]["containerfile"]
        assert cf_path.is_file(), f"Missing Containerfile for {new_box}: {cf_path}"
        assert set(toolboxes[new_box]["platforms"]) == {"linux/amd64", "linux/arm64"}


def test_first_party_brand_purity() -> None:
    """Verify zero mentions of legacy third-party security distribution names across repo text files."""
    root = find_repo_root()
    forbidden = ("k" + "ali", "par" + "rot")
    skip_dirs = {".git", "__pycache__", ".pytest_cache", "target"}

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in skip_dirs for part in path.parts):
            continue
        if path.suffix in {".png", ".jpg", ".iso", ".ova", ".qcow2", ".pyc"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore").lower()
        for word in forbidden:
            assert word not in content, f"Forbidden third-party distro reference '{word}' found in {path}"
