# Hack the Planet OS (`htp-os`) — Architecture Specification

**Version:** `0.0.1-alpha`  
**Base Platform:** Pop!_OS 24.04 LTS (`noble`) + COSMIC Desktop Environment (Rust / `libcosmic`)  
**Scope:** Authorized Security Assessment, CTF Operations, Defensive Engineering, and AI Red-Teaming

---

## 1. Design Philosophy: Clean Foundation, Zero Repo Pollution

Traditional security distributions often sacrifice desktop polish, GPU acceleration stability, or clean package dependency graphs, while mixing incompatible third-party APT repositories into an Ubuntu/Pop!_OS host breaks `libc6`, Python, `cosmic-session`, and NVIDIA/AMD drivers.

**Hack the Planet OS (`htp-os`)** solves this with a **100% first-party, 4-Layer Hybrid Architecture** driven from a single declarative manifest tree (`manifests/*.yaml`):

```text
+-----------------------------------------------------------------------------+
| LAYER 4: AI Red-Teaming & LLM Security Suite (Authorized Testing)           |
|   NVIDIA Garak • Microsoft PyRIT • Promptfoo • DeepTeam • Inspect AI (uv)   |
+-----------------------------------------------------------------------------+
| LAYER 3: AI-Native OS Layer (Local-First GPU + Air-Gap + MCP Hub)           |
|   Ollama / llama.cpp • Auto-Tiered VRAM Profiles • Scope-Guarded htp-mcp    |
+-----------------------------------------------------------------------------+
| LAYER 2: First-Party Security Core & Multi-Arch OCI Toolboxes               |
|   Native Host Core (APT/Go/Rust/uv) + htp-box-{net,web,ad,re,ai} + htp-eng  |
+-----------------------------------------------------------------------------+
| LAYER 1: Pop!_OS 24.04 LTS + COSMIC (Rust DE + System76 Kernel & GPUs)      |
|   libcosmic Applets • Tiling Presets • systemd-boot/kernelstub • OpSec      |
+-----------------------------------------------------------------------------+
```

---

## 2. Layer Breakdown

### Layer 1: Pop!_OS 24.04 LTS + COSMIC Operator UX
- **Base OS**: Ubuntu 24.04 (`noble`) packages + System76 kernel, hardware enablement, and GPU drivers (NVIDIA CUDA, AMD ROCm/Mesa, Intel Vulkan).
- **Boot & Packaging**: UEFI `systemd-boot` managed via `kernelstub` (no GRUB on UEFI installs; Raspberry Pi 5 uses U-Boot/firmware boot; Jetson uses NVIDIA UEFI). Host packages use **APT + Flatpak** (no Snap).
- **COSMIC Customization (`cosmic/`)**:
  - Cyber-dark theme tokens (`cosmic/theme/htp-dark.ron`) and 6 auto-tiling workspace presets (`Recon`, `Web/Proxy`, `Exploit/Shell`, `AI Red-Team`, `Reverse Eng`, `Notes/Report`).
  - **2 Native `libcosmic` Rust Panel Applets**:
    - `cosmic-applet-htp-net`: VPN/WireGuard/Tor status, MAC spoof toggle, and `nftables` killswitch (`cosmic/opsec/htp-anon.sh`).
    - `cosmic-applet-htp-status`: Active engagement badge, active `scope.yaml` mode (`client` vs `lab`), local GPU VRAM telemetry, and Air-Gap toggle.
  - **Operator Terminal Stack**: `zsh` + `Starship` (displaying VPN IP, active engagement name, and Air-Gap status) + `zellij`/`tmux` + `ripgrep`, `fd`, `bat`, `eza`, `fzf`, `jq`.
  - **OpSec Defaults**: `nftables` egress killswitch helper, WireGuard/Tor routing helper, MAC randomization, and `firejail`/`bubblewrap` browser/analysis sandboxing.

### Layer 2: First-Party Security Core & Multi-Arch Toolboxes
Tools are split cleanly into two tiers defined in `manifests/core-native.yaml` and `manifests/toolboxes.yaml`:
1. **Native Host Core**: Hardware-direct and high-frequency binaries installed cleanly via Pop!_OS/Ubuntu APT, Go, Rust, or isolated `uv` environments (`nmap`, `masscan`, `wireshark`/`tshark`, `aircrack-ng`, `hcxdumptool`, `hashcat`, `john`, `ghidra`, `gdb`, `mitmproxy`, `ffuf`, `nuclei`, `subfinder`, `httpx`, `ligolo-ng`, `chisel`, `podman`, `distrobox`).
2. **First-Party Multi-Arch OCI Toolboxes (`containers/htp-box-*`)**:
   - Five clean, first-party multi-arch (`linux/amd64` + `linux/arm64`) `Containerfile`s built strictly from `ubuntu:24.04` / `debian:bookworm-slim` bases:
     - `htp-box-net`: Network pivoting, packet crafting, responder/relay, tunnel helpers.
     - `htp-box-web`: Web fuzzing, API auditing, headless proxy/scanner tooling.
     - `htp-box-ad`: Active Directory enumeration, Kerberos, SMB/LDAP, BloodHound/NetExec/Impacket workflows.
     - `htp-box-re`: Binary analysis, `pwndbg`, `rizin`, `binwalk`, firmware & memory forensics.
     - `htp-box-ai`: Isolated AI red-team container mirror (Garak, PyRIT, Promptfoo, DeepTeam, Inspect AI) for air-gapped or containerized runs.
3. **Engagement Workspace Manager (`htp-eng`)**:
   - Scaffolds `~/.local/share/htp-os/engagements/<name>/{loot,scans,notes,evidence,reports}`, writes schema-validated `scope.yaml`, initializes a tamper-evident `audit.jsonl` hash chain, and tracks the active engagement.

### Layer 3: AI-Native OS Layer (`manifests/ai-native.yaml` & `htp-mcp`)
- **Local-First Auto-Tiered Inference**:
  - `cpu-lite` (<=4 GB VRAM / CPU-only): 3B–4B Q4 quantized models (`ollama` / `llama.cpp`).
  - `gpu-mid` (6–16 GB VRAM, e.g., RTX 2070 8 GB): 7B–9B Q4_K_M models with CUDA/ROCm acceleration.
  - `gpu-pro` (24 GB+ VRAM): 32B Q4_K_M models.
  - `jetson-cuda` (ARM64 NVIDIA JetPack): CUDA-accelerated edge 3B–8B quantized models.
- **Air-Gap Kill-Switch & Optional BYO Cloud Gateway**:
  - Default `air_gap: true` in engagement policy guarantees zero outbound LLM API calls.
  - Operators can explicitly opt in (`air_gap: false`, `allow_cloud_fallback: true`) per engagement to route complex synthesis to a BYO API endpoint while keeping sensitive loot redacted or local-only.
- **Scope-Guarded Security MCP Hub (`htp-mcp`)**:
  - Standards-compliant JSON-RPC 2.0 stdio MCP server exposing read-only parsing (`htp_parse_nmap_xml`, `htp_parse_nuclei_jsonl`, `htp_list_loot`, `htp_engagement_status`, `htp_scope_check`, `htp_audit_verify`) and scope-guarded planning/execution (`htp_plan_scan`, `htp_run_scoped_probe`).

### Layer 4: AI Red-Teaming & LLM Security Suite (`manifests/ai-redteam.yaml`)
- Native isolated `uv` environments on the host (plus `htp-box-ai` multi-arch container) for:
  - **NVIDIA Garak** (LLM vulnerability scanning)
  - **Microsoft PyRIT** (multi-turn adversarial risk orchestration)
  - **Promptfoo** (prompt injection, jailbreak, and guardrail regression testing)
  - **DeepTeam** (structured red-teaming metrics and policy probing)
  - **Inspect AI** (reproducible safety & capability evaluations)
- Pre-wired to target either local `ollama` endpoints (`http://127.0.0.1:11434`) or explicitly scoped engagement endpoints.

---

## 3. Dual-Track Parity & Multi-Flavor Build Matrix

A single manifest tree (`manifests/*.yaml`) powers both delivery tracks:
1. **In-Place Pop!_OS 24.04 Transformer (`htp-setup`)**: Converts any stock Pop!_OS 24.04 workstation, laptop, or Jetson system into `htp-os` non-destructively (defaults to `--dry-run`, requires `--execute`).
2. **Artifact Image Builders (`build/`)**: Generates bootable ISOs, VirtualBox `.ova` / QEMU `.qcow2` appliances, and Raspberry Pi 5 `.img.xz` images from the exact same manifests.

| Flavor ID | Target Platform | Arch | Boot / Format | Size Budget | Pre-Baked OCI Toolboxes & Models |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `core-amd64` | Desktop / Laptop | `amd64` | UEFI `systemd-boot` `.iso` | ~4.5 GB | Native core + `uv` AI tools; pulls boxes & models on demand |
| `core-amd64-nvidia` | NVIDIA GPU Laptop/Desktop | `amd64` | UEFI `systemd-boot` `.iso` | ~5.0 GB | Same as `core-amd64` + NVIDIA driver & CUDA container toolkit |
| `full-amd64` | Air-Gap Workstation / USB | `amd64` | UEFI `systemd-boot` `.iso` | ~11.0 GB | All 5 `htp-box-*` tarballs + default 7B/8B Q4 GGUF model |
| `full-amd64-nvidia` | Air-Gap NVIDIA Workstation | `amd64` | UEFI `systemd-boot` `.iso` | ~11.5 GB | Same as `full-amd64` + NVIDIA driver & CUDA runtime |
| `core-arm64` | Apple Silicon VMs / ARM64 UEFI | `arm64` | UEFI `systemd-boot` `.iso` | ~4.2 GB | Native ARM64 core + `uv` AI tools |
| `full-arm64` | Air-Gap ARM64 Workstation | `arm64` | UEFI `systemd-boot` `.iso` | ~10.5 GB | All 5 ARM64 `htp-box-*` tarballs + 3B/7B Q4 GGUF model |
| `vbox-ova-amd64` | Oracle VirtualBox Appliance | `amd64` | `.ova` (VMDK + OVF) | ~12.0 GB | Full stack + `virtualbox-guest-utils` + snapshot-ready state |
| `qemu-qcow2-amd64` | QEMU / KVM / libvirt VM | `amd64` | `.qcow2` | ~11.5 GB | Full stack + SPICE/VirtIO guest agents |
| `rpi5-arm64` | Raspberry Pi 5 Drop-Box | `arm64` | `.img.xz` (`rpi-uboot`) | ~5.5 GB | Headless/COSMIC-lite + `htp-box-net`/`web` + `cpu-lite` 3B model |
| `jetson-arm64` | NVIDIA Jetson Edge AI | `arm64` | `jetson-uefi` (Provisioner) | Overlay | Native JetPack CUDA + `htp-box-ai` + `jetson-cuda` 7B/8B model |

---

## 4. Dual-Mode Scope Enforcer & Audit Chain

Every active security action routed through `htp-mcp` or `htp-eng check-scope` passes through `src/htp/scope.py`:
- **Schema-Validated `scope.yaml`** (`schemas/scope.schema.json`): Defines `mode` (`client` or `lab`), `scope.include`, `scope.exclude`, `ai_policy`, and `limits`.
- **Fail-Closed Default**: Missing, unreadable, or schema-invalid `scope.yaml` denies all actions.
- **Exclude Precedence**: `scope.exclude` is always evaluated before `scope.include`.
- **`client` Mode**: Requires target to match `scope.include` AND, for active execution (`active=True`), requires a deterministic HMAC/SHA-256 `approval_token` bound to `(engagement, action, normalized_target, scope_sha256)` — generated during `htp_plan_scan` and verified at `htp_run_scoped_probe`.
- **`lab` Mode**: Allows rapid autonomous probing inside `scope.include`, **while hard-blocking any active probe targeting non-RFC1918/non-local targets** (`is_lab_safe_target()` enforces loopback, RFC1918, link-local, or `.local`/`.lan`/`.htb`/`.thm`/`.internal`/`.lab` domains).
- **Tamper-Evident Audit Log (`audit.jsonl`)**: Every decision appends a SHA-256 hash-chained JSON line (`prev_hash` -> `hash`), verifiable anytime via `htp-eng verify-audit` or `htp_audit_verify`.
