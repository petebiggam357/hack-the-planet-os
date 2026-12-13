"""Tests for real multi-flavor image assembly scripts, asset packager, and release-images workflow."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
ASSEMBLE_SCRIPT = REPO_ROOT / "build" / "scripts" / "assemble-rootfs.sh"
ISO_SCRIPT = REPO_ROOT / "build" / "iso" / "build-iso.sh"
VM_SCRIPT = REPO_ROOT / "build" / "vm" / "build-vm-images.sh"
PACKAGER_SCRIPT = REPO_ROOT / "build" / "scripts" / "package-release-asset.sh"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "build-release-images.yml"


def test_assemble_rootfs_dry_run_and_non_root_guard(tmp_path: Path) -> None:
    assert os.access(ASSEMBLE_SCRIPT, os.X_OK)
    subprocess.run(["bash", "-n", str(ASSEMBLE_SCRIPT)], check=True)

    dry_amd64 = subprocess.run(
        [
            "bash",
            str(ASSEMBLE_SCRIPT),
            "--rootfs",
            str(tmp_path / "rootfs-amd64"),
            "--arch",
            "amd64",
            "--flavor",
            "core-amd64",
            "--version",
            "0.0.1-alpha",
            "--staged-tree",
            str(tmp_path / "staged"),
            "--desktop",
            "--live",
            "--dry-run",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[DRY-RUN]" in dry_amd64.stdout
    assert "http://archive.ubuntu.com/ubuntu" in dry_amd64.stdout
    assert "casper" in dry_amd64.stdout

    dry_arm64 = subprocess.run(
        [
            "bash",
            str(ASSEMBLE_SCRIPT),
            "--rootfs",
            str(tmp_path / "rootfs-arm64"),
            "--arch",
            "arm64",
            "--flavor",
            "iot-arm64",
            "--version",
            "0.0.1-alpha",
            "--staged-tree",
            str(tmp_path / "staged"),
            "--headless",
            "--dry-run",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "http://ports.ubuntu.com/ubuntu-ports" in dry_arm64.stdout

    if os.geteuid() != 0:
        proc = subprocess.run(
            [
                "bash",
                str(ASSEMBLE_SCRIPT),
                "--rootfs",
                str(tmp_path / "rootfs-amd64"),
                "--arch",
                "amd64",
                "--flavor",
                "core-amd64",
                "--staged-tree",
                str(tmp_path / "staged"),
                "--execute",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert "requires root privileges" in proc.stderr


def test_vm_image_builder_prepare_tree_and_ovf(tmp_path: Path) -> None:
    assert os.access(VM_SCRIPT, os.X_OK)
    subprocess.run(["bash", "-n", str(VM_SCRIPT)], check=True)

    tree_dir = tmp_path / "vm-stage"
    proc = subprocess.run(
        [
            "bash",
            str(VM_SCRIPT),
            "--format",
            "both",
            "--version",
            "0.0.1-alpha",
            "--prepare-tree",
            str(tree_dir),
            "--dry-run",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[DRY-RUN]" in proc.stdout
    assert "qemu-img convert -f raw -O qcow2" in proc.stdout
    assert "streamOptimized" in proc.stdout

    env_text = (tree_dir / "htp-flavor.env").read_text(encoding="utf-8")
    assert "HTP_VERSION=0.0.1-alpha" in env_text
    assert "HTP_PQC_MANDATORY=true" in env_text
    assert "HTP_TOOL_PROFILE=large" in env_text

    ovf_path = tree_dir / "vm" / "htp-os-0.0.1-alpha.ovf"
    assert ovf_path.is_file()
    ovf_text = ovf_path.read_text(encoding="utf-8")
    assert "Ubuntu_64" in ovf_text
    assert 'Firmware type="EFI"' in ovf_text
    ET.fromstring(ovf_text)

    if os.geteuid() != 0:
        err = subprocess.run(
            ["bash", str(VM_SCRIPT), "--format", "qcow2", "--execute"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert err.returncode != 0
        assert "requires root privileges" in err.stderr


def test_iso_builder_backends_dry_run(tmp_path: Path) -> None:
    subprocess.run(["bash", "-n", str(ISO_SCRIPT)], check=True)
    for backend in ("debootstrap", "live-build"):
        proc = subprocess.run(
            [
                "bash",
                str(ISO_SCRIPT),
                "--flavor",
                "core",
                "--arch",
                "amd64",
                "--backend",
                backend,
                "--prepare-tree",
                str(tmp_path / f"tree-{backend}"),
                "--dry-run",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        assert f"Backend : {backend}" in proc.stdout
        assert f"via {backend}" in proc.stdout


def test_package_release_asset_direct_and_split_roundtrip(tmp_path: Path) -> None:
    assert os.access(PACKAGER_SCRIPT, os.X_OK)
    subprocess.run(["bash", "-n", str(PACKAGER_SCRIPT)], check=True)

    # 1. Direct upload mode (< limit)
    small = tmp_path / "htp-os-0.0.1-alpha-iot-arm64.img.xz"
    small.write_bytes(b"htp-small-image-payload" * 100)
    direct_out = tmp_path / "direct-out"
    res_direct = subprocess.run(
        [
            "bash",
            str(PACKAGER_SCRIPT),
            "--file",
            str(small),
            "--out-dir",
            str(direct_out),
            "--max-chunk-mb",
            "1",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "MODE=direct" in res_direct.stdout
    assert (direct_out / small.name).read_bytes() == small.read_bytes()
    assert (direct_out / f"{small.name}.sha256").is_file()

    # 2. Split + reassembly verification roundtrip (> limit)
    big_name = "htp-os-0.0.1-alpha-full-amd64.iso"
    big = tmp_path / big_name
    payload = (b"\x01HTP-TEST-SECTOR" * (1024 * 160))  # ~2.56 MiB
    big.write_bytes(payload)
    split_out = tmp_path / "split-out"
    res_split = subprocess.run(
        [
            "bash",
            str(PACKAGER_SCRIPT),
            "--file",
            str(big),
            "--out-dir",
            str(split_out),
            "--max-chunk-mb",
            "1",
            "--r2-public-url",
            "https://downloads.htp.example/releases",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "MODE=split" in res_split.stdout
    parts = sorted(split_out.glob(f"{big_name}.part*"))
    assert len(parts) >= 2
    assert (split_out / f"{big_name}.parts.sha256").is_file()
    reassemble = split_out / f"reassemble-{big_name}.sh"
    assert os.access(reassemble, os.X_OK)
    assert (split_out / f"{big_name}.r2-url.txt").read_text(encoding="utf-8").strip().endswith(big_name)

    subprocess.run(["bash", str(reassemble)], cwd=split_out, check=True)
    assert (split_out / big_name).read_bytes() == payload


def test_build_release_images_workflow_validity() -> None:
    assert WORKFLOW_PATH.is_file()
    raw = WORKFLOW_PATH.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict)

    assert parsed.get("permissions", {}).get("contents") == "read"
    assert "0.0.1-alpha" not in raw
    assert "--public" not in raw
    assert "resolve-release-version.sh" in raw

    jobs = parsed.get("jobs", {})
    assert {"resolve-version", "publish-oci-toolboxes", "build-images", "publish-release-images"} <= set(jobs)
    assert jobs["resolve-version"]["permissions"]["contents"] == "read"
    assert jobs["build-images"]["permissions"]["contents"] == "read"
    assert jobs["publish-oci-toolboxes"]["permissions"]["packages"] == "write"
    assert jobs["publish-release-images"]["permissions"]["contents"] == "write"

    expected_15_boxes = {
        "htp-box-net",
        "htp-box-web",
        "htp-box-ad",
        "htp-box-re",
        "htp-box-ai",
        "htp-box-blue",
        "htp-box-iot",
        "htp-box-chain",
        "htp-box-osint",
        "htp-box-vuln",
        "htp-box-exploit",
        "htp-box-crack",
        "htp-box-wireless",
        "htp-box-cloud",
        "htp-box-ext",
    }
    assert set(jobs["publish-oci-toolboxes"]["strategy"]["matrix"]["toolbox"]) == expected_15_boxes

    for target in (
        "core-amd64",
        "core-arm64",
        "full-amd64",
        "full-amd64-nvidia",
        "system76-amd64-nvidia",
        "system76-arm64",
        "qemu-qcow2-amd64",
        "vbox-ova-amd64",
        "rpi5-arm64",
        "iot-arm64",
        "iot-amd64",
    ):
        assert target in raw
    assert "ubuntu-24.04-arm" in raw
    assert "ubuntu-24.04" in raw
    assert "sigstore/cosign-installer@v3" in raw
    assert "actions/attest-build-provenance@v2" in raw
    assert "id-token: write" in raw
    assert "attestations: write" in raw
    assert "qemu-smoke-test.sh" in raw


def test_verify_release_signatures_script_dry_run() -> None:
    verifier = REPO_ROOT / "build" / "scripts" / "verify-release-signatures.sh"
    assert verifier.is_file()
    assert os.access(verifier, os.X_OK)
    subprocess.run(["bash", "-n", str(verifier)], check=True)

    proc = subprocess.run(
        ["bash", str(verifier), "--dir", str(REPO_ROOT), "--dry-run"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[DRY-RUN]" in proc.stdout
    assert "cosign verify-blob" in proc.stdout
