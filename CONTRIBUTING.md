# Contributing to Hack the Planet OS (`htp-os`)

Thank you for helping improve **Hack the Planet OS (`htp-os`)**! Before opening a pull request, please review our engineering standards, test commands, and first-party architecture rules below.

---

## 1. Local Development Setup

```bash
git clone https://github.com/petebiggam357/hack-the-planet-os.git
cd hack-the-planet-os

# Create a Python 3.11+ virtual environment and install htp-os in editable mode
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --no-build-isolation -e .
python3 -m pip install pytest
```

Optional local toolchains for full verification:
- **Rust / Cargo** (`rustc` + `cargo`) for `cosmic/applets/` (`100%` offline stdlib unit tests)
- **Node.js** (`node`) for syntax checking `site/app.js`
- **Bash** (`bash`) for syntax checking shell scripts and chroot hooks

---

## 2. Verification & Test Suite

Run all relevant checks locally before submitting a PR:

```bash
# 1. Unified CLI diagnostics & manifest/schema validation
./bin/htp doctor
./bin/htp-setup validate

# 2. Full Python test suite
PYTHONPATH=src pytest -v

# 3. COSMIC Rust applet tests (offline stdlib + cosmic-gui feature gate)
cargo test --manifest-path cosmic/applets/Cargo.toml
cargo test --manifest-path cosmic/applets/Cargo.toml --features cosmic-gui

# 4. Shell & GitHub Pages JS syntax checks
find bin build cosmic -type f \( -name '*.sh' -o -name '*.hook.chroot' \) -print0 | xargs -0 -n1 bash -n
node --check site/app.js
```

---

## 3. Core Architecture & Branding Rules

Every contribution must preserve these invariants (enforced in CI):

1. **100% First-Party Hack the Planet OS Branding (Zero Repo Pollution):**
   - Base platform is strictly **Pop!_OS 24.04 LTS (`noble`) + COSMIC Desktop** (`systemd-boot` + `kernelstub`, APT + Flatpak, zero Snap).
   - **Never** reference legacy third-party security distributions or add third-party distro APT repositories (`tests/test_manifests.py::test_first_party_brand_purity` fails the build if any appear).
2. **Fail-Closed Security & `--dry-run` Defaults:**
   - Any host-mutating or system-provisioning script/command must default to `--dry-run` and require explicit `--execute`.
   - Changes touching `src/htp/scope.py` or `src/htp/mcp_server.py` must preserve fail-closed `scope.yaml` behavior, `exclude`-before-`include` precedence, `client` HITL token validation, `lab` RFC1918 containment, and SHA-256 `audit.jsonl` chaining.
3. **Offline-Safe Tooling & Zero External CDNs:**
   - `site/` must remain 100% self-contained with zero external CDNs or remote script/stylesheet/asset loads.
   - `cosmic/applets/` default and `cosmic-gui` feature-gated builds must pass `cargo test` offline without requiring crates.io network downloads.
4. **Public Hygiene & Version Discipline:**
   - Never commit local workstation paths (`/home/<user>`, `/media/...`), credentials, private keys, or personal tokens (`tests/test_public_hygiene.py`).
   - Use portable paths (e.g., `<repo-root>`, `./hack-the-planet-os`, or `$HOME/...`) in docs and examples.
   - Keep version identifiers pinned on `0.0.1-alpha` unless a release bump is explicitly approved.
5. **Executable Permissions (`100755`):**
   - All scripts under `bin/*`, `build/**/*.sh`, `build/scripts/*.py`, `build/iso/live-build-config/hooks/normal/*.hook.chroot`, `cosmic/opsec/*.sh`, and `cosmic/packaging/*.sh` must remain executable (`chmod +x` / Git mode `100755`).
6. **Documentation Synchronization:**
   - Update [`README.md`](README.md) and relevant files under `docs/` whenever adding or changing CLI subcommands, manifests, build targets, or workflows.

---

## 4. Pull Request Checklist

- [ ] Code adheres to the **First-Party Hack the Planet OS Branding** rule (`test_first_party_brand_purity` passes).
- [ ] `PYTHONPATH=src pytest -v` passes completely (including `tests/test_public_hygiene.py`).
- [ ] `cargo test --manifest-path cosmic/applets/Cargo.toml` (and `--features cosmic-gui`) passes offline.
- [ ] `./bin/htp doctor`, `./bin/htp-setup validate`, `bash -n`, and `node --check site/app.js` pass.
- [ ] Mutating commands default safely to `--dry-run`.
- [ ] No local paths, secrets, private keys, or external CDNs introduced.
- [ ] `README.md` and `docs/` updated to match behavioral changes.

---

## 5. Community Standards

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md).
