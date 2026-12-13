# Security Policy — Hack the Planet OS (`htp-os`)

**Current Version:** `0.0.1-alpha`  
**Repository:** [petebiggam357/hack-the-planet-os](https://github.com/petebiggam357/hack-the-planet-os)

---

## 1. Authorized-Use Rules

Hack the Planet OS (`htp-os`) is engineered strictly for:

- **Authorized penetration testing** and red-team engagements governed by a signed statement of work or written authorization.
- **Capture The Flag (CTF)** competitions and isolated training ranges (including the offline loopback/stdio labs in `labs/`).
- **Defensive security engineering**, blue-team validation, and supply-chain verification.
- **Authorized AI red-teaming** and LLM guardrail evaluation against local or explicitly authorized model endpoints.

**Prohibited use:** Using `htp-os`, `htp-mcp`, or any bundled toolbox against systems, networks, or AI endpoints without explicit authorization is strictly prohibited. Operators are solely responsible for complying with applicable laws and engagement contracts.

---

## 2. Fail-Closed `scope.yaml` & Air-Gap Controls

`htp-os` enforces technical guardrails by default in `src/htp/scope.py`, `src/htp/mcp_server.py`, and `src/htp/ai.py`:

- **Fail-Closed Scope Enforcement (`scope.yaml`):**
  - Every engagement workspace validates against [`schemas/scope.schema.json`](schemas/scope.schema.json). Missing, unreadable, or schema-invalid `scope.yaml` files deny all active actions.
  - **Engagement ROE Expiry (`expires_at`) & Contradictory Policy Lock:** Optional ISO-8601 UTC `expires_at` (provisioned via `htp-eng new --expires-at` or `--ttl-hours`) fails closed (`DENY`) on active probes once elapsed or if unparseable; contradictory `ai_policy` (`air_gap: true` with `allow_cloud_fallback: true`) also fails closed (`DENY`).
  - `scope.exclude` rules are always evaluated **before** `scope.include` rules across IPs, CIDRs, domains, `*.wildcard` domains, and URLs.
  - **`client` mode** requires an explicit deterministic Human-in-the-Loop (HITL) `approval_token` bound to `(engagement, action, normalized_target, scope.yaml SHA-256)` via `htp_plan_scan` before `htp_run_scoped_probe` will permit execution.
  - **`lab` mode** hard-blocks any active probe targeting non-RFC1918 / non-local public hosts via `is_lab_safe_target()`.
  - **Rate-Limit Capping (`limits.max_rate_pps`):** `htp_plan_scan` and `htp_run_scoped_probe` inject `limits.max_rate_pps` directly into generated `argv` (`--max-rate` for `nmap_tcp_fast`, `-rl` for `nuclei_safe`, `-rate` for `ffuf_dir`).
- **Tamper-Evident Audit Chain (`audit.jsonl`):** Every scope evaluation and execution decision is appended to a SHA-256 hash-chained `audit.jsonl` file (`prev_hash` -> `hash`), verifiable with `./bin/htp-eng verify-audit` or `htp_audit_verify`.
- **Local-First AI Air-Gap Default & `htp-mcp` Loopback Lock:** `air_gap_default: true` binds local Ollama (`127.0.0.1:11434`) and `llama.cpp` (`127.0.0.1:11435`) endpoints strictly to loopback, backed by `nftables` egress policy (`table inet htp_ai_airgap`). When `ai_policy.air_gap` is `true`, `htp-mcp` AI probe profiles (`garak_probe`, `promptfoo_eval`) fail closed (`DENY`) in both `htp_plan_scan` and `htp_run_scoped_probe` against any non-loopback target (`is_loopback_target()`: `127.0.0.0/8`, `::1`, `localhost`, `*.localhost`).
- **Mandatory Quantum-First PQC Encryption (Zero Downgrade):** Enforced via [`manifests/pqc-crypto.yaml`](manifests/pqc-crypto.yaml), [`src/htp/pqc.py`](src/htp/pqc.py) (`htp-pqc`), and `0120-htp-pqc-crypto.hook.chroot` with `allow_downgrade: false` and `allow_unencrypted_install: false`:
  - **Encryption at Rest:** Mandatory `luks2` with `aes-xts-plain64` / `serpent-xts-plain64` (`min_xts_key_bits: 512`), `argon2id` KDF, `sha512` hash, `ML-KEM-1024` volume keyfile wrapping, and mandatory encrypted swap.
  - **Transport & Signing:** PQC-only SSH KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `sntrup761x25519-sha512`) with 256-bit AEAD ciphers and `hmac-sha2-512-etm@openssh.com`, OpenSSL `MinProtocol = TLSv1.3` with ML-KEM `Groups` (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`) and 256-bit suites, `wireguard+rosenpass` PQ PSK VPN, and `ML-DSA-87`/`SLH-DSA-SHA2-256s` signing.
  - **Zero-Downgrade Enforcement:** `htp-pqc validate-config` exits `2` (`DOWNGRADE_BLOCKED`) on any weaker setting (`unencrypted`, `luks1`, `key_size < 512`, `aes-128`, `pbkdf2`, `sha1`/`md5`, classical-only SSH KEX, `TLSv1.2`), and `htp_pqc_audit` (17th `htp-mcp` tool) continuously audits staged/host `/etc` posture.
- **Safe `--dry-run` Defaults:** All host-mutating scripts and CLIs (`htp-setup apply`, `htp-ai apply`, `htp-anon.sh`, `build-iso.sh`, `build-rpi5.sh`, `setup-jetson.sh`, `build-debs.sh`) default to `--dry-run` unless explicitly confirmed.

---

## 3. Supported Versions

| Version | Security Support |
| :--- | :--- |
| `0.0.1-alpha` | Active development & security fixes on `main` |

---

## 4. Responsible Vulnerability Disclosure

**Please do NOT report security vulnerabilities in public GitHub issues or pull requests.**

If you discover a vulnerability in `htp-os` (such as a `scope.yaml` bypass, MCP path traversal, `audit.jsonl` verification flaw, unsafe command construction, privilege escalation in chroot hooks/packaging, or secret-redaction bypass):

1. **Report Privately:** Open a private report via **GitHub Security Advisories** at:
   `https://github.com/petebiggam357/hack-the-planet-os/security/advisories/new`
2. **Include Actionable Details:**
   - Affected file(s), subsystem (`htp-mcp`, `scope.py`, `audit.py`, `build/`, `cosmic/`), and commit SHA or tag (`v0.0.1-alpha`).
   - Minimal offline reproduction steps or proof-of-concept.
   - Expected fail-closed behavior vs. observed behavior and potential impact.
3. **Response Expectations:**
   - Initial acknowledgment targeted within **72 hours**.
   - Triage and remediation plan targeted within **7 days** for confirmed high/critical issues.
   - Coordinated disclosure credit (unless anonymity is requested) once a fix is landed and verified.

---

## 5. Artifact Verification (SHA-256, CycloneDX 1.5 SBOM, Sigstore & SLSA)

Every CI/release-staging artifact set can be verified deterministically offline and cryptographically via Sigstore bundles / SLSA attestations:

```bash
# 1. Regenerate deterministic CycloneDX 1.5 SBOM & SHA256SUMS (supports SOURCE_DATE_EPOCH)
python3 build/scripts/generate-sbom.py \
  --output build/out/htp-os-0.0.1-alpha.cdx.json \
  --sha256sums build/out/SHA256SUMS \
  --artifacts-dir build/out

# 2. Verify SHA-256 checksums, keyless *.sigstore.json bundles & optional GPG .asc signatures
./build/scripts/verify-release-signatures.sh --dir build/out --dry-run
./build/scripts/verify-release-signatures.sh --dir build/out --execute

# 3. Inspect .deb package metadata and contents before installation
dpkg-deb --info build/out/htp-cosmic-applets_0.0.1-alpha_*.deb
dpkg-deb --contents build/out/htp-cosmic-applets_0.0.1-alpha_*.deb
```

For full pre-release and UEFI QEMU verification steps, see [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md).
