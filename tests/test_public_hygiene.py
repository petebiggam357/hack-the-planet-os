"""Tests for public open-source governance files and secret/local-path hygiene."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
SELF_REL = "tests/test_public_hygiene.py"

BINARY_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".deb",
    ".iso",
    ".ova",
    ".qcow2",
    ".img",
    ".xz",
    ".gz",
    ".tar",
    ".zip",
    ".pyc",
    ".pt",
    ".bin",
    ".gguf",
    ".safetensors",
}

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local /home/ptah path", re.compile(r"/home/ptah\b", re.IGNORECASE)),
    ("local /media/ptah path", re.compile(r"/media/ptah\b", re.IGNORECASE)),
    ("private key block", re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("GitHub classic PAT", re.compile(r"ghp_[A-Za-z0-9]{10,}|ghp_")),
    ("GitHub fine-grained PAT", re.compile(r"github_pat_[A-Za-z0-9_]{10,}")),
)


def _iter_tracked_text_files() -> list[Path]:
    """Return tracked repository text files (plus OSS governance files), excluding this test file."""
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout:
        rel_paths = [p for p in proc.stdout.decode("utf-8", errors="ignore").split("\0") if p]
        candidates = [REPO_ROOT / rel for rel in rel_paths]
        for gov_rel in (
            "SECURITY.md",
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
        ):
            gov_path = REPO_ROOT / gov_rel
            if gov_path not in candidates:
                candidates.append(gov_path)
    else:
        skip_dirs = {".git", "__pycache__", ".pytest_cache", "target", ".venv"}
        candidates = [
            p
            for p in REPO_ROOT.rglob("*")
            if p.is_file() and not any(part in skip_dirs for part in p.parts)
        ]

    text_files: list[Path] = []
    for path in candidates:
        if not path.is_file():
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel == SELF_REL:
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        raw = path.read_bytes()
        if b"\x00" in raw:
            continue
        text_files.append(path)
    return text_files


def test_required_oss_community_files_exist() -> None:
    required = [
        "LICENSE",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
    ]
    for rel in required:
        path = REPO_ROOT / rel
        assert path.is_file(), f"Missing required OSS governance file: {rel}"
        assert path.read_text(encoding="utf-8").strip(), f"OSS governance file is empty: {rel}"

    for yml_rel in (
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
    ):
        parsed = yaml.safe_load((REPO_ROOT / yml_rel).read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)
        assert parsed.get("name")
        assert isinstance(parsed.get("body"), list) and parsed["body"]


def test_no_leaked_local_paths_or_secrets_in_tracked_files() -> None:
    files = _iter_tracked_text_files()
    assert files, "Expected tracked text files in repository"

    violations: list[str] = []
    for path in files:
        rel = path.relative_to(REPO_ROOT).as_posix()
        content = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in FORBIDDEN_PATTERNS:
            if pattern.search(content):
                violations.append(f"{rel}: matched {label}")

    assert violations == [], f"Public hygiene violations detected: {violations}"


def test_readme_and_site_public_links() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for required_ref in (
        "ci.yml",
        "release-artifacts.yml",
        "https://petebiggam357.github.io/hack-the-planet-os/",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "docs/INSTALLATION.md",
        "docs/RELEASE_CHECKLIST.md",
        "docs/ARCHITECTURE.md",
        "docs/ROADMAP.md",
    ):
        assert required_ref in readme, f"README.md missing public reference: {required_ref}"

    security = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "scope.yaml" in security
    assert "SHA256SUMS" in security or "SHA-256" in security
    assert "CycloneDX" in security

    site_html = (REPO_ROOT / "site" / "index.html").read_text(encoding="utf-8")
    site_js = (REPO_ROOT / "site" / "app.js").read_text(encoding="utf-8")
    assert "ptah@" not in site_html
    assert "ptah@" not in site_js
