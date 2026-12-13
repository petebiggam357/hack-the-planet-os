# Hack the Planet OS (`htp-os`) — Architecture Specification

**Version:** `0.0.1-alpha`  
**Base Platform:** Pop!_OS 24.04 LTS (`noble`) + COSMIC Desktop Environment (Rust / `libcosmic`)  
**Scope:** Authorized Purple Team Security Assessment, CTF Operations, Blue Team / DFIR Incident Response, and AI Red-Teaming & AI Defense

---

## 1. Design Philosophy: Clean Foundation, Zero Repo Pollution

Traditional security distributions often sacrifice desktop polish, GPU acceleration stability, or clean package dependency graphs, while mixing incompatible third-party APT repositories into an Ubuntu/Pop!_OS host breaks `libc6`, Python, `cosmic-session`, and NVIDIA/AMD drivers.

**Hack the Planet OS (`htp-os`)** solves this with a **100% first-party, 4-Layer Hybrid Architecture** driven from a single declarative manifest tree (`manifests/*.yaml`):

```text
+-----------------------------------------------------------------------------+
| LAYER 4: Purple Team AI Security (AI Red-Teaming & AI Runtime Defense)      |
|   Red: NVIDIA Garak • Microsoft PyRIT • Promptfoo • DeepTeam • Inspect AI   |
|   Blue/Defense: htp-blue (Sigma Hunt, IOC Scan, Harden Audit, AI Guard)     |
+-----------------------------------------------------------------------------+
| LAYER 3: AI-Native OS Layer (Local-First GPU + Air-Gap + MCP Hub)           |
|   Ollama / llama.cpp • Edge-Nano -> GPU-Pro Tiers • 19-Tool htp-mcp Hub     |
+-----------------------------------------------------------------------------+
| LAYER 2: First-Party Security Core, 600+ Arsenal & 15 Multi-Arch Toolboxes  |
|   Native/IoT Core + htp-pkg + 14 Domain Boxes + htp-box-ext + htp-* CLIs    |
+-----------------------------------------------------------------------------+
| LAYER 1: Pop!_OS 24.04 LTS + COSMIC (Rust DE + System76 Kernel & GPUs)      |
|   Mandatory Quantum-First PQC (LUKS2 XTS-512+ML-KEM-1024) • Applets • OpSec |
+-----------------------------------------------------------------------------+
```

---

## 2. Layer Breakdown

### Layer 1: Pop!_OS 24.04 LTS + COSMIC Operator UX
- **Base OS**: Ubuntu 24.04 (`noble`) packages + System76 kernel, hardware enablement, and GPU drivers (NVIDIA CUDA, AMD ROCm/Mesa, Intel Vulkan).
- **Boot & Packaging**: UEFI `systemd-boot` managed via `kernelstub` (no GRUB on UEFI installs; Raspberry Pi 5 uses U-Boot/firmware boot; Jetson uses NVIDIA UEFI). Host packages use **APT + Flatpak** (no Snap).
- **COSMIC Customization (`cosmic/`)**:
  - Cyber-dark theme tokens (`cosmic/theme/htp-dark.ron`) and 7 workspace presets (`Recon`, `Web/Proxy`, `Exploit/Shell`, `AI Red-Team`, `Reverse Eng`, `Notes/Report`, and `Blue/DFIR`).
  - **2 Native `libcosmic` Rust Panel Applets**:
    - `cosmic-applet-htp-net`: VPN/WireGuard/Tor status, MAC spoof toggle, and `nftables` killswitch (`cosmic/opsec/htp-anon.sh`).
    - `cosmic-applet-htp-status`: Active engagement badge, active `scope.yaml` mode (`client` vs `lab`), local GPU VRAM telemetry, and Air-Gap toggle.
  - **Operator Terminal Stack**: `zsh` + `Starship` (displaying VPN IP, active engagement name, and Air-Gap status) + `zellij`/`tmux` + `ripgrep`, `fd`, `bat`, `eza`, `fzf`, `jq`.
  - **OpSec Defaults**: `nftables` egress killswitch helper, WireGuard/Tor routing helper, MAC randomization, and `firejail`/`bubblewrap` browser/analysis sandboxing.
- **Mandatory Quantum-First PQC Encryption Stack (`manifests/pqc-crypto.yaml`, `cosmic/pqc/`, `0120-htp-pqc-crypto.hook.chroot`, `htp-pqc`)**:
  - Enforced across every flavor (including headless `iot-nano`) with `allow_downgrade: false` and `allow_unencrypted_install: false` (zero opt-out flags in `htp-setup` or `build-iso.sh`).
  - **At Rest**: Mandatory `luks2` (`aes-xts-plain64` / `serpent-xts-plain64`, `min_xts_key_bits: 512`), `argon2id` KDF, `sha512`, `ML-KEM-1024` volume keyfile wrapping, and encrypted swap.
  - **In Transit & Signing**: PQC-only SSH KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`), OpenSSL `MinProtocol = TLSv1.3` with ML-KEM `Groups` (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`), `wireguard+rosenpass` PQ PSK, and `ML-DSA-87` / `SLH-DSA-SHA2-256s`.
  - Always stages `/etc/htp-os/{pqc-policy.yaml,luks-pqc.conf,installer-encryption.env}`, `/etc/ssh/sshd_config.d/00-htp-pqc.conf`, `/etc/ssh/ssh_config.d/00-htp-pqc.conf`, and `/etc/ssl/htp-pqc-openssl.cnf`.
- **System76 Hardware & `/etc` Optimization Stack (`manifests/system76.yaml`, `cosmic/system76/`, `0150-htp-system76.hook.chroot`)**:
  - Declarative driver groups (`core_drivers`, `nvidia_graphics`, `thelio_arm64`) and 7 device profiles (`lemur-pro`, `darter-pro`, `oryx-pro`, `adder-ws`, `pangolin`, `thelio`, `thelio-astra`).
  - Staged `/etc` configurations: `etc/modules-load.d/system76.conf` (`system76_acpi`, `system76_io`, `system76`), `etc/modprobe.d/system76-htp.conf` (`nvidia-drm modeset=1` for COSMIC Wayland), `etc/udev/rules.d/60-system76-htp.rules` (Thelio Io USB, OLED backlight, DRM render/video permissions), `etc/system76-scheduler/assignments/htp-os.ron` (priority boosts for `cosmic-comp`, `ollama`, `llama-server`, `hashcat`, `tshark`, `htp-mcp`), and `etc/htp-os/system76-profiles.yaml` (DMI prefix to `system76-power` mode mapping).
  - Automatic Linux sysfs DMI detection (`HardwareProfile.is_system76`, `system76_model`) in `src/htp/manifests.py`, exposed via `htp-setup detect-hw`, `htp-setup --flavor system76`, and `htp-setup apply --with-system76/--no-with-system76`, plus `live-build` chroot integration in `build/iso/live-build-config/hooks/normal/0150-htp-system76.hook.chroot`.

### Layer 2: First-Party Security Core, 600+ Tool Arsenal & Multi-Arch Toolboxes
Tools are split cleanly into 12 declarative YAML manifests (including native host core/defense/IoT/forensics `manifests/core-native.yaml`, `manifests/blue-team.yaml`, `manifests/iot-nano.yaml`, `manifests/blockchain-forensics.yaml`, plus `manifests/tool-catalog.yaml` validated against `schemas/tool-catalog.schema.json`) and 15 container toolboxes (`manifests/toolboxes.yaml`):
1. **First-Party 600+ Tool Arsenal (`htp-pkg` / `manifests/tool-catalog.yaml`)**: Routes every tool cleanly to Pop!_OS `noble` APT, Go, Rust, isolated `uv`, one of 14 domain OCI toolboxes, or the quarantined `htp-box-ext` sandbox across 15 categories and 4 bundle profiles (`top25`, `default`, `large`, `arsenal`), with lazy air-gap-aware host shims (`HTP_AIR_GAP`), XDG `.desktop` app exports, and wordlists (`rockyou`, `exploitdb-index`, on-demand `seclists`).
2. **Native Host Core, Blue Team, IoT Nano & Blockchain Forensics Manifests**: Hardware-direct and high-frequency binaries installed cleanly via Pop!_OS/Ubuntu APT, Go, Rust, or isolated `uv` environments (`nmap`, `masscan`, `wireshark`/`tshark`, `aircrack-ng`, `hcxdumptool`, `hashcat`, `john`, `ghidra`, `gdb`, `mitmproxy`, `ffuf`, `nuclei`, `subfinder`, `httpx`, `ligolo-ng`, `chisel`, `rtl-sdr`, `can-utils`, `podman`, `distrobox`), defensive tooling in `manifests/blue-team.yaml` (`detection_hunting`, `dfir_triage`, `hardening_posture`, `ai_defense`), the sub-1 GB headless `manifests/iot-nano.yaml` profile (`hardware_bus`, `iot_protocols`, `firmware_triage`, `iot_blue_sensor` — zero COSMIC desktop), and `manifests/blockchain-forensics.yaml` (`bitcoin`, `ethereum-evm`, `xrpl`, `solana`; `onchain_tracing`, `evm_smart_contracts`, `multi_chain_dfir`, `compliance_reporting`).
3. **15 First-Party Multi-Arch OCI Toolboxes (`containers/htp-box-*`)**:
   - **14 Domain Toolboxes (`FROM ubuntu:24.04` / `debian:bookworm-slim`, `linux/amd64` + `linux/arm64`)**:
     - `htp-box-net`: Network pivoting, packet crafting, responder/relay, tunnel helpers.
     - `htp-box-web`: Web fuzzing, API auditing, headless proxy/scanner tooling.
     - `htp-box-ad`: Active Directory enumeration, Kerberos, SMB/LDAP, BloodHound/NetExec/Impacket workflows.
     - `htp-box-re`: Binary analysis, `pwndbg`, `rizin`, `binwalk`, firmware & memory forensics.
     - `htp-box-ai`: Isolated AI red-team container mirror (Garak, PyRIT, Promptfoo, DeepTeam, Inspect AI) for air-gapped or containerized runs.
     - `htp-box-blue`: Isolated Blue Team threat hunting, DFIR triage, and host/AI defense container (`yara`, `suricata`, `tshark`, `sleuthkit`, `lynis`, `ripgrep`, `jq`, and isolated Python venv with `volatility3` and `sigma-cli`).
     - `htp-box-iot`: Ultra-lean `debian:bookworm-slim` IoT & hardware security container (`binwalk`, `squashfs-tools`, `i2c-tools`, `can-utils`, `mosquitto-clients`, `tcpdump`, `yara`, `openocd`, `picocom`, `socat`, `jq`, Python `esptool` & `pyserial`).
     - `htp-box-chain`: Multi-arch `ubuntu:24.04` Blockchain Forensics & Smart-Contract Auditing container (`sqlite3`, `jq`, `graphviz`, and isolated `/opt/htp-chain` venv with `slither-analyzer`, `web3`, `eth-abi`, `xrpl-py`, `base58`, `bech32`, `pyyaml`, `click`, `rich`).
     - `htp-box-osint`: OSINT & attack-surface reconnaissance (`amass`, `theHarvester`, `dnsx`, `recon-ng`, `spiderfoot`, `sherlock`, `maigret`, `gau`, `waybackurls`, `fierce`).
     - `htp-box-vuln`: Template & vulnerability assessment (`nuclei`, `nikto`, `wapiti`, `trivy`).
     - `htp-box-exploit`: Exploitation & payload engineering (`msfconsole`, `msfvenom`, `searchsploit`, `ligolo-proxy`, `chisel`).
     - `htp-box-crack`: Password recovery & wordlists (`hashcat`, `john`, `hydra`, `medusa`).
     - `htp-box-wireless`: Wireless, BLE, RFID & SDR (`aircrack-ng`, `wifite`, `bettercap`, `hcxdumptool`, `rtl_433`).
     - `htp-box-cloud`: Cloud, Kubernetes & secret scanning (`trivy`, `grype`, `syft`, `trufflehog`, `gitleaks`, `scoutsuite`, `prowler`).
   - **1 Quarantined Extended Sandbox (`containers/htp-box-ext/Containerfile`, `FROM debian:testing-slim`, `linux/amd64` + `linux/arm64`)**:
     - `htp-box-ext`: Isolated rolling-package sandbox invoked via `/usr/local/bin/htp-ext-run` (`hping3`, `arp-scan`, `dnsenum`, `dnsrecon`)—keeps host Pop!_OS `noble` APT 100% free of third-party security repos.
4. **Engagement Workspace Manager (`htp-eng`)**:
   - Scaffolds `~/.local/share/htp-os/engagements/<name>/{loot,scans,notes,evidence,reports}`, writes schema-validated `scope.yaml`, initializes a tamper-evident `audit.jsonl` hash chain, and tracks the active engagement.

### Layer 3: AI-Native OS Layer (`manifests/ai-native.yaml` & `htp-mcp`)
- **Local-First Auto-Tiered Inference**:
  - `edge-nano` (<=1 GB RAM / headless IoT SBCs): `qwen2.5:0.5b-instruct-q4_K_M` or zero-local-LLM MCP-over-SSH mode (`amd64` + `arm64`).
  - `cpu-lite` (<=4 GB VRAM / CPU-only): 3B–4B Q4 quantized models (`ollama` / `llama.cpp`).
  - `gpu-mid` (6–16 GB VRAM, e.g., RTX 2070 8 GB): 7B–9B Q4_K_M models with CUDA/ROCm acceleration.
  - `gpu-pro` (24 GB+ VRAM): 32B Q4_K_M models.
  - `jetson-cuda` (ARM64 NVIDIA JetPack): CUDA-accelerated edge 3B–8B quantized models.
- **Air-Gap Kill-Switch & Optional BYO Cloud Gateway**:
  - Default `air_gap: true` in engagement policy guarantees zero outbound LLM API calls.
  - Operators can explicitly opt in (`air_gap: false`, `allow_cloud_fallback: true`) per engagement to route complex synthesis to a BYO API endpoint while keeping sensitive loot redacted or local-only.
- **Scope-Guarded Security MCP Hub (`htp-mcp`)**:
  - Standards-compliant JSON-RPC 2.0 stdio MCP server exposing **19 tools**: read-only parsing & forensics (`htp_parse_nmap_xml`, `htp_parse_nuclei_jsonl`, `htp_list_loot`, `htp_engagement_status`, `htp_scope_check`, `htp_audit_verify`, `htp_kb_search`, `htp_model_scan`, `htp_iot_firmware_triage`, `htp_chain_trace`, `htp_chain_decode_calldata`, `htp_pqc_audit`, `htp_generate_report`), read-only Tool Arsenal discovery (`htp_tool_search`, `htp_tool_catalog_status`), read-only Blue Team & AI Defense (`htp_blue_hunt_logs`, `htp_blue_ai_guard`), and scope-guarded planning/execution (`htp_plan_scan`, `htp_run_scoped_probe`).

### Layer 4: Purple Team AI Security (`manifests/ai-redteam.yaml`, `manifests/blue-team.yaml`, `htp-blue`)
- **AI Red-Teaming (`manifests/ai-redteam.yaml` + `htp-box-ai`)**: Native isolated `uv` environments on the host for **NVIDIA Garak**, **Microsoft PyRIT**, **Promptfoo**, **DeepTeam**, and **Inspect AI**, pre-wired to target local `ollama` endpoints (`http://127.0.0.1:11434`) or explicitly scoped engagement endpoints.
- **Blue Team, DFIR & AI Defense (`htp-blue` / `htp blue` + `manifests/blue-team.yaml` + `htp-box-blue`)**:
  - `hunt-logs`: Sigma-style log threat hunting across syslog/auth/web/JSONL logs mapped to MITRE ATT&CK and OWASP LLM IDs (`htp_blue_hunt_logs` in `htp-mcp`).
  - `ioc-scan`: Read-only SHA-256 hash, IP, domain, and regex/pattern IOC scanner.
  - `harden-audit`: Read-only Pop!_OS/Linux posture scorer for `sshd_config`, `sysctl`, `htp-ai-airgap.nft`, and sensitive file permissions.
  - `triage`: Engagement evidence/scans/loot SHA-256 hashing, `audit.jsonl` verification, log hunting, and `evidence/triage-summary.json` generation.
  - `ai-guard`: Defensive runtime guardrail (`ALLOW`/`WARN`/`BLOCK`) evaluating prompt injection, jailbreak overrides, canary/tool exfiltration, zero-width Unicode smuggling, and PII/secret leaks (`htp_blue_ai_guard` in `htp-mcp`).

---

## 3. Dual-Track Parity & Multi-Flavor Build Matrix

A single manifest tree (`manifests/*.yaml`) powers both delivery tracks:
1. **In-Place Pop!_OS 24.04 Transformer (`htp-setup`)**: Converts any stock Pop!_OS 24.04 workstation, laptop, or Jetson system into `htp-os` non-destructively (defaults to `--dry-run`, requires `--execute`).
2. **Artifact Image Builders (`build/`)**: Generates bootable ISOs, VirtualBox `.ova` / QEMU `.qcow2` appliances, and Raspberry Pi 5 `.img.xz` images from the exact same manifests.

| Flavor ID | Target Platform | Arch | Boot / Format | Size Budget | Pre-Baked OCI Toolboxes & Models |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `core-amd64` | Desktop / Laptop | `amd64` | UEFI `systemd-boot` `.iso` | ~4.5 GB | `default` (~150 tools) + lazy shims; pulls boxes & models on demand |
| `core-amd64-nvidia` | NVIDIA GPU Laptop/Desktop | `amd64` | UEFI `systemd-boot` `.iso` | ~5.0 GB | Same as `core-amd64` + NVIDIA driver & CUDA container toolkit |
| `full-amd64` | Air-Gap Workstation / USB | `amd64` | UEFI `systemd-boot` `.iso` | ~11.0 GB | `large` (~350+ tools) across all 14 domain `htp-box-*` tarballs + `rockyou` & `exploitdb-index` + 7B/8B Q4 GGUF model |
| `full-amd64-nvidia` | Air-Gap NVIDIA Workstation | `amd64` | UEFI `systemd-boot` `.iso` | ~11.5 GB | Same as `full-amd64` + NVIDIA driver & CUDA runtime |
| `core-arm64` | Apple Silicon VMs / ARM64 UEFI | `arm64` | UEFI `systemd-boot` `.iso` | ~4.2 GB | `default` (~150 tools) + lazy shims + `uv` AI tools |
| `full-arm64` | Air-Gap ARM64 Workstation | `arm64` | UEFI `systemd-boot` `.iso` | ~10.5 GB | `large` (~350+ tools) across all 14 ARM64 `htp-box-*` tarballs + `rockyou` & `exploitdb-index` + 3B/7B Q4 GGUF model |
| `vbox-ova-amd64` | Oracle VirtualBox Appliance | `amd64` | `.ova` (VMDK + OVF) | ~12.0 GB | `large` profile (14 domain toolboxes + wordlists) + `virtualbox-guest-utils` + snapshot-ready state |
| `qemu-qcow2-amd64` | QEMU / KVM / libvirt VM | `amd64` | `.qcow2` | ~12.0 GB | `large` profile (14 domain toolboxes + wordlists) + SPICE/VirtIO guest agents |
| `rpi5-arm64` | Raspberry Pi 5 Drop-Box | `arm64` | `.img.xz` (`rpi-uboot`) | ~5.5 GB | `top25` profile + `htp-box-net`/`web`/`blue`/`wireless` + `cpu-lite` 3B model |
| `jetson-arm64` | NVIDIA Jetson Edge AI | `arm64` | `jetson-uefi` (Provisioner) | Overlay | `top25` profile + JetPack CUDA + `htp-box-ai`/`net`/`web` + `jetson-cuda` 7B/8B model |
| `iot-arm64` | Headless ARM64 IoT SBC / Sensor | `arm64` | `.img.xz` (`rpi-uboot`, headless) | ~850 MB (`0.85 GB`) | `top25` profile + `iot-nano.yaml` + `htp-box-iot` + `edge-nano` AI tier (MCP-over-SSH) |
| `iot-amd64` | Headless x86_64 IoT Probe / Sensor | `amd64` | UEFI `systemd-boot` `.iso` (headless) | ~900 MB (`0.90 GB`) | `top25` profile + `iot-nano.yaml` + `htp-box-iot` + `edge-nano` AI tier (MCP-over-SSH) |
| `system76-amd64` | System76 (Lemur / Darter / Pangolin / Thelio) | `amd64` | UEFI `systemd-boot` `.iso` | ~11.2 GB | System76 DKMS/power/scheduler + `large` profile (all 14 `htp-box-*` toolboxes + wordlists) + `cpu-lite` AI tier |
| `system76-amd64-nvidia` | System76 NVIDIA (Oryx / Adder / Serval / Thelio) | `amd64` | UEFI `systemd-boot` `.iso` | ~11.8 GB | System76 DKMS/NVIDIA KMS/power/scheduler + `large` profile (all 14 `htp-box-*` toolboxes + wordlists) + `gpu-mid` AI tier |
| `system76-arm64` | System76 Thelio Astra ARM64 Workstation | `arm64` | UEFI `systemd-boot` `.iso` | ~11.0 GB | System76 IO/power/scheduler + `large` profile (all 14 ARM64 `htp-box-*` toolboxes + wordlists) + `gpu-mid` AI tier |

---

## 4. Dual-Mode Scope Enforcer & Audit Chain

Every active security action routed through `htp-mcp` or `htp-eng check-scope` passes through `src/htp/scope.py`:
- **Schema-Validated `scope.yaml`** (`schemas/scope.schema.json`): Defines `mode` (`client` or `lab`), `scope.include`, `scope.exclude`, `ai_policy`, and `limits`.
- **Fail-Closed Default**: Missing, unreadable, or schema-invalid `scope.yaml` denies all actions.
- **Exclude Precedence**: `scope.exclude` is always evaluated before `scope.include`.
- **`client` Mode**: Requires target to match `scope.include` AND, for active execution (`active=True`), requires a deterministic HMAC/SHA-256 `approval_token` bound to `(engagement, action, normalized_target, scope_sha256)` — generated during `htp_plan_scan` and verified at `htp_run_scoped_probe`.
- **`lab` Mode**: Allows rapid autonomous probing inside `scope.include`, **while hard-blocking any active probe targeting non-RFC1918/non-local targets** (`is_lab_safe_target()` enforces loopback, RFC1918, link-local, or `.local`/`.lan`/`.htb`/`.thm`/`.internal`/`.lab` domains).
- **Tamper-Evident Audit Log (`audit.jsonl`)**: Every decision appends a SHA-256 hash-chained JSON line (`prev_hash` -> `hash`), verifiable anytime via `htp-eng verify-audit` or `htp_audit_verify`.
