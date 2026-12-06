# Hack the Planet OS (`htp-os`) — Delivery Roadmap

**Current Milestone:** `v0.0.1-alpha` (Phase 0–4 Core Architecture, AI Infrastructure, COSMIC Applets & Build/CI Tooling Implemented)

---

## Phase 0: Architecture, Schemas & Multi-Arch Manifests — COMPLETED (`v0.0.1-alpha`)
- [x] 4-Layer Architecture & Dual-Track Parity spec (`docs/ARCHITECTURE.md`)
- [x] Engagement `scope.yaml` JSON Schema (`schemas/scope.schema.json`)
- [x] Declarative YAML manifests (`core-native`, `ai-native`, `ai-redteam`, `toolboxes`, `cosmic-ux`, `flavors`)
- [x] First-party multi-arch (`amd64` + `arm64`) `Containerfile`s (`containers/htp-box-{net,web,ad,re,ai}`)
- [x] Pop!_OS 24.04 ISO, VirtualBox `.ova`, QEMU `.qcow2`, Raspberry Pi 5 `.img.xz`, and Jetson builder skeletons (`build/`)

## Phase 1: Working Core CLIs & Scope-Guarded MCP — COMPLETED (`v0.0.1-alpha`)
- [x] `htp-eng`: Engagement scaffolding, active workspace switching, scope evaluation, SHA-256 audit log verification
- [x] `htp-mcp`: Standards-compliant JSON-RPC 2.0 MCP stdio server with read-only parsers (Nmap XML, Nuclei JSONL, loot listing) + Dual-Mode Scope Enforcer (`client` HITL token gating vs `lab` RFC1918 guard)
- [x] `htp-setup`: Manifest validator, host hardware/GPU tier detector, flavor/arch provisioning planner, and safe `--dry-run` executor
- [x] COSMIC cyber theme (`cosmic/theme/htp-dark.ron`), `libcosmic` Rust applet workspaces (`cosmic/applets/`), and `nftables`/Tor/MAC OpSec helper (`cosmic/opsec/htp-anon.sh`)
- [x] Automated `pytest` suite covering manifests, scope enforcement, audit tampering detection, CLIs, and MCP stdio round-trips

## Phase 2: AI-Native & Extended AI Security Stack — COMPLETED (`v0.0.1-alpha`)
- [x] **Local Inference Provisioning (`htp-ai`)**: `src/htp/ai.py` + `bin/htp-ai` (`status`, `render-units`, `air-gap-rules`, `apply --dry-run`) generating VRAM-tiered `ollama` and `llama.cpp` `systemd` user services (`systemd/user/htp-ollama.service`, `systemd/user/htp-llama-server.service`) and `table inet htp_ai_airgap` `nftables` egress rules
- [x] **Offline Security Knowledge Base (`htp-kb` + `htp_kb_search`)**: SQLite FTS5 (`porter unicode61`) offline playbook database (`src/htp/kb.py`) seeded with 21 entries across Linux PrivEsc, Web/API, MITRE ATT&CK, OWASP Top 10, and OWASP LLM & Agentic AI, exposed over CLI and `htp-mcp` (`htp_kb_search`)
- [x] **Offline AI Security & Supply-Chain Auditor (`htp-audit` + `htp_model_scan`)**: Pure-Python static model forensics (`model-scan` for `.pkl`/`.pt`/`.bin` via `pickletools.genops`, `.safetensors` header/bounds, `.gguf` KV & SSTI checks), live stdio `mcp-audit`, and `rag-audit` corpus scanner (`src/htp/audit.py`), plus traversal-guarded `htp_model_scan` in `htp-mcp`; adversarial ML packages (`garak`, `pyrit`, `promptfoo`, `deepteam`, `inspect-ai`, `art`, `foolbox`, `textattack`) declared in `manifests/ai-redteam.yaml`
- [x] **Offline Vulnerable AI Practice Ranges (`htp-lab`)**: Three local loopback/stdio vulnerable AI labs with `--mode vulnerable|hardened` and OCI `Containerfile`s: `prompt-injection-lab` (`:8081`), `mcp-tool-audit-lab` (stdio JSON-RPC), and `rag-poison-lab` (`:8082`)

## Phase 3: Native COSMIC Rust Applets & Visual Polish — COMPLETED (`v0.0.1-alpha`)
- [x] **`cosmic-applet-htp-net`** (`cosmic/applets/cosmic-applet-htp-net/src/main.rs`): Pure-Rust stdlib Linux telemetry reader (`/sys/class/net` for `wg*`/`tun*` & MAC spoofing, `/proc/net/tcp` for Tor SOCKS, `--panel`/`--json`/`--cmd`, `htp-anon.sh` toggle command builders) with 10 Rust unit tests
- [x] **`cosmic-applet-htp-status`** (`cosmic/applets/cosmic-applet-htp-status/src/main.rs`): Pure-Rust stdlib engagement & VRAM reader (`$HTP_ENGAGEMENTS_DIR/.active` / `scope.yaml` mode & `air_gap`, `/proc/meminfo`, optional `nvidia-smi` VRAM CSV, `--panel`/`--json`) with 6 Rust unit tests and XDG `.desktop` entries (`cosmic/applets/desktop/`)
- [x] **`.deb` Packaging, Plymouth & COSMIC Greeter**: `cosmic/packaging/build-debs.sh` (`--dry-run` default; builds `htp-cosmic-applets_0.0.1-alpha_<arch>.deb` via `dpkg-deb --build`), dark obsidian/cyan Plymouth theme (`cosmic/plymouth/htp-os/`), and COSMIC Greeter config (`cosmic/greeter/htp-greeter.ron`)
- [ ] Optional GUI `libcosmic` panel widget compilation when `libcosmic` crates are vendored in an online Pop!_OS build environment

## Phase 4: Reproducible Multi-Flavor & Multi-Arch Image Releases — TOOLING COMPLETE (`v0.0.1-alpha`)
- [x] **GitHub Actions CI (`.github/workflows/ci.yml`)**: Runs `./bin/htp-setup validate`, `PYTHONPATH=src pytest -v`, `cargo test --manifest-path cosmic/applets/Cargo.toml`, `bash -n` across `build/` and `cosmic/`, and CycloneDX 1.5 SBOM + `SHA256SUMS` verification
- [x] **Pop!_OS 24.04 `live-build` Config (`build/iso/live-build-config/`)**: Chroot policy/COSMIC/AI hooks (`0100-htp-policy`, `0200-htp-cosmic`, `0300-htp-ai-stack`), `package-lists/htp-core.list.chroot`, and UEFI `systemd-boot` `loader.conf` (zero Snap)
- [x] **Deterministic SBOM & QEMU Smoke Runner**: `build/scripts/generate-sbom.py` (CycloneDX 1.5 JSON + `SHA256SUMS`) and `build/scripts/qemu-smoke-test.sh` (UEFI OVMF/AAVMF QEMU/KVM boot check for `amd64`/`arm64` `.iso` and `.qcow2`, `--dry-run` default)
- [ ] Full binary `.iso` / `.ova` / `.qcow2` / `.img.xz` image builds & physical Raspberry Pi 5 / NVIDIA Jetson hardware verification for tagged releases
