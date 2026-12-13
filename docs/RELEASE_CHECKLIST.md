# Hack the Planet OS (`htp-os`) — Release Checklist (`v0.0.1-alpha`)

This checklist governs pre-public `v0.0.1-alpha` verification, deterministic SBOM/checksum generation, UEFI QEMU smoke testing, and criteria for any future promotion beyond `v0.0.1-alpha`.

> **Pre-Release Discipline:** While the repository remains private, all manifests, Python packages, Rust crates, `.deb` packages, SBOMs, and Git tags stay pinned strictly on **`0.0.1-alpha`** / **`v0.0.1-alpha`**. Never flip repository visibility or bump versions without explicit owner approval.

---

## 1. Pre-Public `v0.0.1-alpha` Verification Gate

Run every check below offline after the final edit:

- [ ] **Version Pinning (`0.0.1-alpha`)**: Confirm `0.0.1-alpha` matches across `pyproject.toml`, `src/htp/__init__.py`, `cosmic/applets/Cargo.toml`, `cosmic/packaging/build-debs.sh`, `build/scripts/generate-sbom.py`, and `build/iso/build-iso.sh`.
- [ ] **First-Party Brand Purity**: Confirm `tests/test_manifests.py::test_first_party_brand_purity` passes with zero legacy third-party distro references across the repo.
- [ ] **Unified Health & Manifests**:
  ```bash
  ./bin/htp doctor
  ./bin/htp-setup validate
  ```
- [ ] **Python Suite (`pytest`)**:
  ```bash
  PYTHONPATH=src pytest -v
  ```
- [ ] **COSMIC Rust Applets (`cargo test`)**:
  ```bash
  cargo test --manifest-path cosmic/applets/Cargo.toml
  ```
- [ ] **Shell & JS Syntax Checks**:
  ```bash
  find bin build cosmic -type f \( -name '*.sh' -o -name '*.hook.chroot' \) -print0 | xargs -0 -n1 bash -n
  node --check site/app.js
  ```
- [ ] **Staged Target-Root Smoke Check**:
  ```bash
  ./bin/htp-setup apply --flavor full --arch amd64-nvidia --ai-tier gpu-pro --execute --target-root /tmp/htp-stage-verify
  bash -n /tmp/htp-stage-verify/etc/htp-os/htp-provision.sh
  ```
- [ ] **Git Executable Mode Bits (`100755`)**: Ensure all scripts in `bin/*`, `build/**/*.sh`, `build/scripts/*.py`, `build/iso/live-build-config/hooks/normal/*.hook.chroot`, `cosmic/opsec/*.sh`, and `cosmic/packaging/*.sh` are tracked as `100755` (`git ls-files -s`).
- [ ] **Release Signature Verifier (`verify-release-signatures.sh`)**: Confirm `./build/scripts/verify-release-signatures.sh --dry-run` succeeds cleanly and `.sigstore.json` / optional `.asc` verification passes on release downloads.

---

## 2. SBOM, `.deb` Packaging & Checksums

- [ ] **Deterministic CycloneDX 1.5 SBOM & `SHA256SUMS`**:
  ```bash
  python3 build/scripts/generate-sbom.py \
    --output build/out/htp-os-0.0.1-alpha.cdx.json \
    --sha256sums build/out/SHA256SUMS \
    --artifacts-dir build/out
  # Release tags pass --version <tag-without-v> so the SBOM root matches the tag.
  ```
  Verify `SOURCE_DATE_EPOCH` determinism (two consecutive runs produce identical bytes) and valid `SHA256SUMS` entries via `sha256sum -c`.
- [ ] **COSMIC `.deb` Package Build**:
  ```bash
  ./cosmic/packaging/build-debs.sh --out-dir build/out --execute
  dpkg-deb --info build/out/htp-cosmic-applets_0.0.1-alpha_*.deb
  dpkg-deb --contents build/out/htp-cosmic-applets_0.0.1-alpha_*.deb
  ```
- [ ] **GitHub Actions Workflows**:
  - `.github/workflows/ci.yml` (`Hack the Planet OS CI`) completes with `conclusion: success` on `main`.
  - `.github/workflows/release-artifacts.yml` publishes a GitHub Release when a `v*` tag is pushed (see section 4). `workflow_dispatch` still builds the `.deb`, live-build `.tar.xz`, CycloneDX 1.5 SBOM, and `SHA256SUMS`.
  - `.github/workflows/build-images.yml` stays manual (`workflow_dispatch` only) and derives its version the same way.

---

## 3. QEMU UEFI Smoke Verification

Before promoting any built `.iso` or `.qcow2` artifact:

- [ ] **Dry-run command verification (`amd64` & `arm64`)**:
  ```bash
  ./build/scripts/qemu-smoke-test.sh --arch amd64 --format iso --dry-run
  ./build/scripts/qemu-smoke-test.sh --arch amd64 --format qcow2 --dry-run
  ./build/scripts/qemu-smoke-test.sh --arch arm64 --format iso --dry-run
  ./build/scripts/qemu-smoke-test.sh --arch arm64 --format qcow2 --dry-run
  ```
- [ ] **Live UEFI boot verification** (on a build host with `qemu-system-x86_64` / `qemu-system-aarch64` and `OVMF`/`AAVMF` firmware):
  ```bash
  ./build/scripts/qemu-smoke-test.sh --arch amd64 --format iso --image build/out/htp-os-0.0.1-alpha-core-amd64.iso --execute
  ```
  Confirm serial log markers (`UEFI` -> `systemd-boot` -> Linux kernel/systemd) succeed within timeout.

---

## 4. Cutting a GitHub Release

Source pins (`pyproject.toml`, manifests, `src/htp/__init__.py`, and the script defaults) stay on the approved version until a bump is explicitly approved. Publishing does not rewrite those pins. The release workflow stamps the **tag version** onto the `.deb`, the CycloneDX SBOM, `SHA256SUMS`, and the live-build archive.

From a commit that is ready to ship:

```bash
git tag v0.0.2-alpha
git push origin v0.0.2-alpha
```

That push runs `.github/workflows/release-artifacts.yml`, which:

1. Derives the version by stripping the leading `v` (`0.0.2-alpha`).
2. Runs the verification suite, then builds the COSMIC `.deb`, stages the Pop!_OS 24.04 live-build tree, and writes the CycloneDX 1.5 SBOM plus `SHA256SUMS`.
3. Publishes a GitHub Release on the existing tag and attaches those four artifacts. It does not create a new tag (`gh release create --verify-tag`).
4. Marks the release as a prerelease when the version contains `alpha`, `beta`, or `rc`.

`workflow_dispatch` still builds and uploads Actions artifacts. Leave `version` empty on a branch to use `pyproject.toml`, or set it (with or without a leading `v`) to stamp a different version without publishing. Dispatching the workflow on an existing `v*` tag rebuilds that tag's version and publishes the Release, which is how a failed publish is rerun. A version input is ignored when the ref is already a version tag.

Image and toolbox builds (`.github/workflows/build-images.yml`) stay manual. They use the same version resolution and do not run on every push.

Do not create the Release from the GitHub UI alone if the artifacts should come from this workflow. The tag push is what builds them.

## 5. Future Promotion Criteria (Beyond `v0.0.1-alpha`)

The repository remains private at `v0.0.1-alpha` until **all** items below are completed and the owner explicitly approves a version bump or public release:

1. **Full Pop!_OS 24.04 Chroot ISO Builds**: End-to-end `live-build` + `distinst` assembly and UEFI boot verification across `core-amd64`, `full-amd64`, `core-amd64-nvidia`, `full-amd64-nvidia`, `core-arm64`, and `full-arm64`.
2. **Appliance & ARM64 Hardware Sign-Off**: Packer builds for `vbox-ova-amd64` and `qemu-qcow2-amd64`, plus physical boot and runtime verification on Raspberry Pi 5 (`rpi5-arm64`) and NVIDIA Jetson (`jetson-arm64`).
3. **Native `libcosmic` Wayland GUI Applets ([`cosmic/applets/libcosmic-native/`](../cosmic/applets/libcosmic-native/Cargo.toml))**: Build in an online Pop!_OS 24.04 environment via `./cosmic/packaging/build-debs.sh --with-libcosmic --out-dir build/out --execute` alongside the offline stdlib telemetry tests.
4. **Signed Artifacts & External Review**: Verify Sigstore `*.sigstore.json` bundles, SLSA provenance attestations, and optional GPG `.asc` signatures via `./build/scripts/verify-release-signatures.sh --dir build/out --execute`, plus an independent audit of `scope.py`, `mcp_server.py`, and `htp-ai-airgap.nft`.
