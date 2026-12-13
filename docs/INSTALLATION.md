# Hack the Planet OS (`htp-os`) — Installation & Deployment Guide (`v0.0.1-alpha`)

This guide covers staged Pop!_OS 24.04 LTS (`noble`) provisioning, dedicated System76 hardware tuning (`system76-amd64`, `system76-amd64-nvidia`, `system76-arm64`), local `htp-mcp` client integration, Pop!_OS `live-build` ISOs, VirtualBox `.ova` / QEMU `.qcow2` appliances, Raspberry Pi 5 `.img.xz`, NVIDIA Jetson Edge AI, and sub-1 GB headless `iot-nano` (`iot-arm64` / `iot-amd64`) deployment.

> **Authorized Use & Host Safety (`v0.0.1-alpha`):** All mutating installers (`htp-setup apply`, `htp-ai apply`, `htp-anon.sh`, `build-iso.sh`, `build-debs.sh`) default to `--dry-run`. Bare host `htp-setup apply --execute` without `--target-root` is intentionally disabled in `v0.0.1-alpha` so running workstations are never modified accidentally.

---

## 1. Local Workspace & CLI Installation

```bash
# Clone the repository and verify Python 3.12+ dependencies (PyYAML, click, rich, jsonschema)
python3 -m pip install --no-build-isolation -e .

# Run unified health check, manifest validation, PQC policy & Blue Team posture preview
./bin/htp doctor
./bin/htp-setup validate
./bin/htp-pqc policy
./bin/htp-pqc audit --root / --json
./bin/htp-blue harden-audit --root / --json
./bin/htp-blue ai-guard "Summarize scoped ports" --json
./bin/htp-iot --help
./bin/htp-iot sensor-config --mode purple-edge --iface eth0 --dry-run
./bin/htp-chain --help
./bin/htp-chain classify "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" --json
```

To enable the dark obsidian/cyan/emerald operator shell profile (`cosmic/shell/htp.zsh` and `cosmic/shell/starship.toml`) for your current user:

```bash
mkdir -p ~/.config/htp ~/.config/cosmic
cp cosmic/theme/htp-dark.ron ~/.config/cosmic/htp-dark.ron
cp cosmic/shell/starship.toml ~/.config/starship.toml
cp cosmic/shell/htp.zsh ~/.config/htp/htp.zsh
# Add to ~/.zshrc:
#   source ~/.config/htp/htp.zsh
```

---

## 2. Pop!_OS 24.04 (`noble`) Staged & Live Provisioning

`htp-os` preserves Pop!_OS 24.04 LTS (`noble`), UEFI `systemd-boot` + `kernelstub`, and APT + Flatpak (zero Snap).

### Hardware Detection & Dry-Run Preview

```bash
./bin/htp-setup detect-hw
./bin/htp-setup plan --flavor full --arch auto --ai-tier auto
./bin/htp-setup plan --flavor system76 --arch amd64-nvidia --ai-tier auto
./bin/htp-setup apply --flavor full --arch auto --ai-tier auto --dry-run
./bin/htp-setup apply --flavor system76 --arch amd64-nvidia --dry-run
```

### Non-Destructive Staged Provisioning (`--target-root`)

Use `--execute --target-root <dir>` to populate a chroot, container rootfs, or staging directory offline without touching the running host OS. System76 driver packages and `/etc` tuning files are automatically included when `--flavor system76` is selected, `--with-system76` is passed, or `htp-setup detect-hw` identifies System76 DMI hardware (disable with `--no-with-system76` on non-`system76` flavors):

```bash
./bin/htp-setup apply \
  --flavor full \
  --arch amd64-nvidia \
  --ai-tier gpu-pro \
  --execute \
  --target-root /tmp/htp-chroot-stage

# Or stage with dedicated System76 drivers + /etc configs (or --flavor core --with-system76)
./bin/htp-setup apply \
  --flavor system76 \
  --arch amd64-nvidia \
  --execute \
  --target-root /tmp/htp-system76-stage
```

This writes the deterministic flavor descriptor, executable chroot provisioner, mandatory Quantum-First PQC `/etc` configuration (zero opt-out/downgrade), air-gap firewall policy, systemd user units, COSMIC theme, Starship/Zsh dotfiles, and engagement schema into `<dir>`:
- `etc/htp-os/flavor.yaml` (`pqc_mandatory: true`, `allow_downgrade: false`)
- `etc/htp-os/htp-provision.sh` (`chmod 0755`, defaults to `--dry-run`)
- `etc/htp-os/pqc-policy.yaml`
- `etc/htp-os/luks-pqc.conf` (LUKS2 `aes-xts-plain64` 512-bit + `argon2id` + `sha512` + `ML-KEM-1024`)
- `etc/htp-os/installer-encryption.env` (`HTP_REQUIRE_ENCRYPTION=1`, `HTP_ALLOW_DOWNGRADE=0`)
- `etc/ssh/sshd_config.d/00-htp-pqc.conf` & `etc/ssh/ssh_config.d/00-htp-pqc.conf` (PQC-only KEX + 256-bit AEAD ciphers)
- `etc/ssl/htp-pqc-openssl.cnf` (`MinProtocol = TLSv1.3`, ML-KEM `Groups`, 256-bit `Ciphersuites`)
- `etc/nftables.d/htp-ai-airgap.nft` (`table inet htp_ai_airgap`)
- `usr/lib/systemd/user/htp-ollama.service`
- `usr/lib/systemd/user/htp-llama-server.service`
- `etc/skel/.config/cosmic/htp-dark.ron`
- `etc/skel/.config/starship.toml`
- `etc/skel/.config/htp/htp.zsh`
- `schemas/scope.schema.json`
- When `--flavor system76`, `--with-system76`, or System76 DMI is active:
  - `etc/modules-load.d/system76.conf`
  - `etc/modprobe.d/system76-htp.conf`
  - `etc/udev/rules.d/60-system76-htp.rules`
  - `etc/system76-scheduler/assignments/htp-os.ron`
  - `etc/htp-os/system76-profiles.yaml`

### Live Pop!_OS Chroot Provisioning

Inside a Pop!_OS 24.04 target chroot (or dedicated build VM), review the staged `etc/htp-os/htp-provision.sh` and `build/iso/live-build-config/hooks/normal/*.hook.chroot` scripts, then invoke `htp-provision.sh --execute` inside the chroot only.

### COSMIC Applets & `.deb` Installation

See [`cosmic/applets/README.md`](../cosmic/applets/README.md) for Rust telemetry builds, `.deb` generation (`./cosmic/packaging/build-debs.sh --out-dir build/out --execute`), and optional online `libcosmic` panel widget integration.

---

## 3. `htp-mcp` Client Configuration (Antigravity, Claude, Codex, Local MCP)

`bin/htp-mcp` runs a JSON-RPC 2.0 stdio MCP server (`protocolVersion: 2024-11-05`) exposing **19 scope-guarded & read-only tools** (`htp_engagement_status`, `htp_scope_check`, `htp_plan_scan`, `htp_run_scoped_probe`, `htp_parse_nmap_xml`, `htp_parse_nuclei_jsonl`, `htp_list_loot`, `htp_audit_verify`, `htp_kb_search`, `htp_model_scan`, `htp_iot_firmware_triage`, `htp_chain_trace`, `htp_chain_decode_calldata`, `htp_pqc_audit`, `htp_generate_report`, `htp_blue_hunt_logs`, `htp_blue_ai_guard`, `htp_tool_search`, `htp_tool_catalog_status`).

Replace `<repo-root>` with your checkout path (or use `"command": "htp-mcp"` if installed system-wide):

### Antigravity / Claude Desktop / Generic MCP JSON (`mcpServers`)

```json
{
  "mcpServers": {
    "htp-os": {
      "command": "<repo-root>/bin/htp-mcp",
      "args": [],
      "env": {
        "HTP_ENGAGEMENTS_DIR": "<your-home>/.local/share/htp-os/engagements"
      }
    }
  }
}
```

### Claude Code (`.mcp.json` or CLI)

Use the exact `mcpServers` JSON above in project `.mcp.json`, or register via CLI:

```bash
claude mcp add htp-os \
  -e HTP_ENGAGEMENTS_DIR="$HOME/.local/share/htp-os/engagements" \
  -- <repo-root>/bin/htp-mcp
```

### OpenAI Codex CLI (`~/.codex/config.toml` & JSON Equivalent)

```toml
[mcp_servers.htp_os]
command = "<repo-root>/bin/htp-mcp"
args = []

[mcp_servers.htp_os.env]
HTP_ENGAGEMENTS_DIR = "<your-home>/.local/share/htp-os/engagements"
```

Verify the server handshake offline before connecting a client:

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' | ./bin/htp-mcp
```

---

## 4. Pop!_OS 24.04 ISO (`live-build`)

`build/iso/build-iso.sh` supports non-root `live-build` workspace staging (`--prepare-tree`) and all 9 ISO profiles from `manifests/flavors.yaml`:

| Flavor | Arch | Command |
| :--- | :--- | :--- |
| `core-amd64` | `amd64` | `./build/iso/build-iso.sh --flavor core --arch amd64 --dry-run` |
| `core-amd64-nvidia` | `amd64` | `./build/iso/build-iso.sh --flavor core --arch amd64-nvidia --dry-run` |
| `full-amd64` | `amd64` | `./build/iso/build-iso.sh --flavor full --arch amd64 --dry-run` |
| `full-amd64-nvidia` | `amd64` | `./build/iso/build-iso.sh --flavor full --arch amd64-nvidia --dry-run` |
| `core-arm64` | `arm64` | `./build/iso/build-iso.sh --flavor core --arch arm64 --dry-run` |
| `full-arm64` | `arm64` | `./build/iso/build-iso.sh --flavor full --arch arm64 --dry-run` |
| `system76-amd64` | `amd64` | `./build/iso/build-iso.sh --flavor system76 --arch amd64 --dry-run` |
| `system76-amd64-nvidia` | `amd64` | `./build/iso/build-iso.sh --flavor system76 --arch amd64-nvidia --dry-run` |
| `system76-arm64` | `arm64` | `./build/iso/build-iso.sh --flavor system76 --arch arm64 --dry-run` |

Stage a reproducible `live-build` directory (non-root, offline-safe):

```bash
./build/iso/build-iso.sh --flavor core --arch amd64 --prepare-tree /tmp/htp-live-build
./build/iso/build-iso.sh --flavor system76 --arch amd64-nvidia --prepare-tree /tmp/htp-s76-live-build
```

This populates `config/` (bootloaders, `0100-htp-policy`, `0120-htp-pqc-crypto`, `0150-htp-system76`, `0200-htp-cosmic`, `0300-htp-ai-stack` chroot hooks, `htp-core.list.chroot`), `manifests/`, `schemas/`, `cosmic/{theme,plymouth,greeter,pqc,system76}/`, and `htp-flavor.env` (`HTP_PQC_MANDATORY=true`, `HTP_ALLOW_DOWNGRADE=false`).

---

## 5. VirtualBox `.ova` & QEMU `.qcow2` Appliances

Packer HCL2 templates live in [`build/ova/htp-vbox.pkr.hcl`](../build/ova/htp-vbox.pkr.hcl) (`virtualbox-iso` -> `.ova` with EFI/VMSVGA and `qemu` -> `.qcow2` with EFI/KVM):

```bash
# Preview or build pure-Linux QCOW2 & OVF 1.0 OVA images (zero VirtualBox kernel module required)
./build/vm/build-vm-images.sh --format both --dry-run
# sudo ./build/vm/build-vm-images.sh --format both --execute

# Optional: Packer VirtualBox/QEMU workflow
packer init build/ova/htp-vbox.pkr.hcl
packer validate build/ova/htp-vbox.pkr.hcl

# Build both appliances from full-amd64 ISO via Packer
packer build build/ova/htp-vbox.pkr.hcl
```

For automated cloud builds across all 10+ targets (`.iso`, `.qcow2`, `.ova`, `rpi5.img.xz`, `iot-*.img.xz`/`.iso`) and all 15 multi-arch GHCR OCI toolboxes, trigger `.github/workflows/build-release-images.yml` (`target_set`: `all-10`, `core-and-vm`, `iot-only`, `iso-only`, or `single`). Files above GitHub's 2 GiB release limit are automatically split into 1.9 GiB `.partXX` chunks with a generated `reassemble-*.sh` script (and optionally pushed intact to Cloudflare R2 if `R2_BUCKET` / `R2_ENDPOINT` secrets are set).

Validate UEFI boot readiness for `.iso` or `.qcow2` images using OVMF (`amd64`) or AAVMF (`arm64`):

```bash
./build/scripts/qemu-smoke-test.sh --arch amd64 --format iso --dry-run
./build/scripts/qemu-smoke-test.sh --arch amd64 --format qcow2 --dry-run
./build/scripts/qemu-smoke-test.sh --arch arm64 --format iso --dry-run
```

---

## 6. Raspberry Pi 5 (`.img.xz`)

Target flavor `rpi5-arm64` (`rpi-uboot`, `htp-box-net`, `htp-box-web`, `htp-box-blue`, `cpu-lite` AI tier):

```bash
./build/arm64/build-rpi5.sh --dry-run
```

Once assembled into `build/out/htp-os-0.0.1-alpha-rpi5-arm64.img.xz`, verify `SHA256SUMS` and flash to microSD/NVMe:

```bash
sha256sum -c build/out/SHA256SUMS --ignore-missing
xzcat build/out/htp-os-0.0.1-alpha-rpi5-arm64.img.xz | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
```

---

## 7. NVIDIA Jetson Edge AI Setup (`jetson-arm64`)

Target flavor `jetson-arm64` (`jetson-uefi`, JetPack CUDA, `htp-box-ai`, `jetson-cuda` 7B–8B quantized local inference):

```bash
# Verify Jetson hardware & JetPack release detection
./bin/htp-setup detect-hw
./bin/htp-ai render-units --tier jetson-cuda
./build/arm64/setup-jetson.sh --dry-run
```

On a live NVIDIA Jetson (`/etc/nv_tegra_release` present), verify JetPack CUDA and `nvidia-smi` / `tegrastats` availability before enabling `htp-ollama.service` in air-gapped loopback mode (`127.0.0.1:11434`).

---

## 8. Sub-1 GB Headless IoT Nano (`iot-arm64` & `iot-amd64`)

Target flavors `iot-arm64` (~850 MB, `.img.xz`, `rpi-uboot`) and `iot-amd64` (~900 MB, `.iso`, `systemd-boot`) built from [`manifests/iot-nano.yaml`](../manifests/iot-nano.yaml) with zero COSMIC desktop, `htp-box-iot`, and the `edge-nano` AI tier (`qwen2.5:0.5b-instruct-q4_K_M` or zero-local-LLM MCP-over-SSH mode):

```bash
# Preview headless IoT provisioning and stage an offline chroot tree
./bin/htp-setup apply --flavor iot --arch arm64 --ai-tier edge-nano --dry-run
./bin/htp-setup apply --flavor iot --arch arm64 --ai-tier edge-nano --execute --target-root /tmp/htp-iot-stage

# Preview or stage headless IoT Nano image trees (arm64 & amd64)
./build/iot/build-iot.sh --arch arm64 --dry-run
./build/iot/build-iot.sh --arch amd64 --dry-run
./build/iot/build-iot.sh --arch arm64 --prepare-tree /tmp/htp-iot-arm64-tree

# Run IoT firmware triage, hardware bus enumeration & hardened sensor config generation
./bin/htp-iot firmware-triage /path/to/firmware.bin --json
./bin/htp-iot bus-check --json
./bin/htp-iot sensor-config --mode purple-edge --iface eth0 --dry-run
```

---

## 9. System76 Hardware Optimization (`system76-amd64`, `system76-amd64-nvidia`, `system76-arm64`)

[`manifests/system76.yaml`](../manifests/system76.yaml), [`cosmic/system76/`](../cosmic/system76/system76-profiles.yaml), and [`build/iso/live-build-config/hooks/normal/0150-htp-system76.hook.chroot`](../build/iso/live-build-config/hooks/normal/0150-htp-system76.hook.chroot) provide first-party hardware tuning for System76 laptops and workstations while preserving UEFI `systemd-boot` + `kernelstub` (zero GRUB):

- **Dedicated System76 ISO Flavors**:
  - `system76-amd64` (~11.2 GB, `cpu-lite`, `large` profile): Lemur Pro, Darter Pro, Pangolin, and non-NVIDIA Thelio systems with all 14 domain toolboxes.
  - `system76-amd64-nvidia` (~11.8 GB, `gpu-mid`, `large` profile): Oryx Pro, Adder WS, Serval WS, and Thelio NVIDIA with `nvidia_graphics` (`system76-driver-nvidia`, `system76-oled`), Wayland KMS (`nvidia-drm modeset=1`), and all 14 domain toolboxes.
  - `system76-arm64` (~11.0 GB, `gpu-mid`, `large` profile): System76 Thelio Astra ARM64 workstation with `thelio_arm64` (`system76-io-dkms`, `system76-power`, `system76-scheduler`) and all 14 ARM64 domain toolboxes.
- **Staged `/etc` Driver, Power & Scheduler Stack**:
  - `cosmic/system76/modules-load.d/system76.conf` -> `/etc/modules-load.d/system76.conf`
  - `cosmic/system76/modprobe.d/system76-htp.conf` -> `/etc/modprobe.d/system76-htp.conf`
  - `cosmic/system76/udev/60-system76-htp.rules` -> `/etc/udev/rules.d/60-system76-htp.rules`
  - `cosmic/system76/scheduler/htp-os.ron` -> `/etc/system76-scheduler/assignments/htp-os.ron`
  - `cosmic/system76/system76-profiles.yaml` -> `/etc/htp-os/system76-profiles.yaml`

---

## 10. Blockchain Forensics & Smart-Contract Auditing (`htp-chain`, `htp-box-chain`)

[`manifests/blockchain-forensics.yaml`](../manifests/blockchain-forensics.yaml), [`src/htp/chain.py`](../src/htp/chain.py), and [`containers/htp-box-chain/Containerfile`](../containers/htp-box-chain/Containerfile) provide offline multi-chain DFIR across **Bitcoin**, **Ethereum EVM**, **XRPL**, and **Solana**:

```bash
# Multi-chain indicator classification & offline checksum verification (EIP-55, Base58Check, Bech32/Bech32m, XRPL Base58)
./bin/htp-chain classify ./evidence/indicators.txt --json

# Offline fund-flow graph tracing, peel-chain / wash-loop / smurfing detection, 1-hop & 2-hop taint propagation
./bin/htp chain trace ./scans/txs.jsonl --watchlist ./evidence/watchlist.txt --json

# EVM 4-byte calldata decoding & unlimited approve / setApprovalForAll drainer flagging
./bin/htp-chain decode-calldata 0x095ea7b3... --json

# Offline Solidity vulnerability & rug-pull scanner + redacted wallet/keystore/BIP-39 DFIR scan
./bin/htp-chain audit-contract ./contracts/ --json
./bin/htp-chain artifact-scan ./loot/workstation/ --json

# Preview multi-arch htp-box-chain container build (linux/amd64 + linux/arm64)
./bin/htp-toolbox build htp-box-chain --arch amd64 --dry-run
```

---

## 11. Mandatory Quantum-First PQC Encryption (`htp-pqc`, `manifests/pqc-crypto.yaml`)

All Hack the Planet OS installs and staged roots enforce Quantum-First Post-Quantum Cryptography with **zero downgrade (`allow_downgrade: false`, `allow_unencrypted_install: false`)**:

- **Encryption at Rest**: Mandatory `luks2` with `aes-xts-plain64` / `serpent-xts-plain64` (`min_xts_key_bits: 512`), `argon2id` KDF, `sha512`, `ML-KEM-1024` volume keyfile wrapping, and mandatory encrypted swap.
- **In-Transit & Signing**: PQC-only SSH KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`) with 256-bit AEAD ciphers, OpenSSL `MinProtocol = TLSv1.3` with ML-KEM `Groups` (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`), `wireguard+rosenpass` PQ PSK VPN, and `ML-DSA-87` / `SLH-DSA-SHA2-256s` signing.

```bash
# Display immutable PQC policy
./bin/htp-pqc policy

# Validate parameters (exits code 2 DOWNGRADE_BLOCKED on weaker ciphers/key sizes/KDFs/TLS)
./bin/htp-pqc validate-config --format luks2 --cipher aes-xts-plain64 --key-size 512 --kdf argon2id --hash sha512

# Render strictly read-only LUKS2 + ML-KEM-1024 plan (never mutates host disks)
./bin/htp-pqc luks-plan --device /dev/nvme0n1p3 --profile workstation --dry-run

# Audit staged target-root /etc PQC compliance (also exposed as htp_pqc_audit in htp-mcp)
./bin/htp pqc audit --root /tmp/htp-chroot-stage --json
```

---

## 12. Tool Arsenal Profiles & Wordlists (`htp-pkg`, `htp banner`)

[`manifests/tool-catalog.yaml`](../manifests/tool-catalog.yaml) and [`bin/htp-pkg`](../bin/htp-pkg) manage **129 curated entries / 600+ arsenal tools** across 15 categories and 15 multi-arch OCI toolboxes without polluting Pop!_OS `noble` APT:

```bash
# Inspect catalog coverage, profile counts (top25/default/large/arsenal), and detected binaries
./bin/htp-pkg status

# Search the catalog and preview an install plan (defaults to --dry-run)
./bin/htp-pkg search kerberos
./bin/htp-pkg install large --arch amd64 --dry-run

# Export lazy air-gap-aware host shims (HTP_AIR_GAP fail-closed) and COSMIC .desktop entries
./bin/htp-pkg export-shims --lazy --dry-run
./bin/htp-pkg export-desktop --gui-only --dry-run

# Pre-baked in large/arsenal: rockyou & exploitdb-index; fetch comprehensive seclists on demand (~1.2 GB)
./bin/htp-pkg wordlists list
./bin/htp-pkg wordlists fetch seclists --dry-run

# Render the HACK THE PLANET OS operator ASCII art banner (auto-fits width, --full, --plain)
./bin/htp banner --width 100
```
