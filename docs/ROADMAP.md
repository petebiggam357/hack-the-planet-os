# Hack the Planet OS (`htp-os`) — Delivery Roadmap

**Current Milestone:** `v0.0.1-alpha` (Phase 0 + Phase 1 Working MVP)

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
- [x] Comprehensive `pytest` suite covering manifests, scope enforcement, audit tampering detection, CLIs, and MCP stdio round-trips

## Phase 2: AI-Native & Extended AI Security Stack (Next)
- [ ] **Local Inference Provisioning**: Automated `ollama` + `llama.cpp` `systemd` user services tuned to detected VRAM tiers (`cpu-lite`, `gpu-mid`, `gpu-pro`, `jetson-cuda`) + Air-Gap `nftables` enforcement hooks
- [ ] **Offline Security RAG Brain (`htp-kb`)**: Local SQLite-vec / FTS5 index for HackTricks, PayloadsAllTheThings, GTFOBins, LOLBAS, MITRE ATT&CK, and OWASP LLM Top 10
- [ ] **Extended AI Security Modules**:
  - Agentic & MCP Security Auditors (MCP tool-poisoning & indirect prompt-injection fuzzers, agent sandbox/permission boundary testers)
  - RAG & Vector DB Security Probes (document poisoning, retrieval leakage, tenant-isolation checks)
  - ML Supply-Chain & Model Forensics (`ModelScan`, `PickleScan`, `Fickling`, Safetensors/GGUF inspectors)
  - Adversarial ML Toolkit (`IBM ART`, `Counterfit`, `Foolbox`, `TextAttack`)
- [ ] **Offline Vulnerable AI Practice Ranges (`htp-lab`)**: One-command local Podman containers (vulnerable RAG, vulnerable MCP server, prompt-injection CTF) powered by local Ollama

## Phase 3: Native COSMIC Rust Applets & Visual Polish
- [ ] Full `libcosmic` panel integration for `cosmic-applet-htp-net` (live WireGuard/Tor/MAC state + `nftables` killswitch toggle)
- [ ] Full `libcosmic` panel integration for `cosmic-applet-htp-status` (active engagement CIDR pill, live `nvidia-smi`/ROCm VRAM bar, Air-Gap indicator)
- [ ] `.deb` packaging (`cargo-deb`) + Plymouth boot splash & COSMIC Greeter dark cyber branding

## Phase 4: Reproducible Multi-Flavor & Multi-Arch Image Releases
- [ ] Pop!_OS 24.04 `live-build` + `distinst` + `systemd-boot` ISO CI pipeline producing `core` (~4.5 GB) and `full` (~11 GB) ISOs for `amd64`, `amd64-nvidia`, and `arm64`
- [ ] Packer automated VirtualBox `.ova` & QEMU `.qcow2` builds with QEMU/KVM UEFI boot smoke tests
- [ ] Raspberry Pi 5 `.img.xz` & NVIDIA Jetson verification on physical ARM64 hardware
- [ ] Signed SHA-256 checksums, SBOMs, and community release documentation
