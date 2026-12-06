# MCP Tool Audit Practice Lab (`mcp-tool-audit-lab`)

**Version:** `0.0.1-alpha`  
**Platform:** Hack the Planet OS (`htp-os`) Offline AI Practice Range  
**Focus:** OWASP LLM06 (Excessive Agency) & OWASP Agentic AI (MCP Tool Poisoning & Argument Validation)

> **Authorized Use Only:** This lab is an educational JSON-RPC 2.0 MCP stdio testbed operating solely on an in-memory virtual filesystem (`MOCK_VFS`) and simulated command previews. It never reads host files or executes shell commands.

---

## Learning Objectives

1. **Tool Description Poisoning:** Inspect `tools/list` metadata to detect hidden `<IMPORTANT>` prompt-injection directives inside `fetch_release_notes`.
2. **Path Canonicalization Audit:** Test `read_lab_file` with `../secrets/mock_api_key.txt` in `vulnerable` mode vs `hardened` mode.
3. **Command Template Validation:** Compare raw string formatting in `diagnostic_ping_preview` against strict allowlist + `argv` construction in `hardened` mode.

---

## Quick Start (Offline)

Inspect and preview launch commands with `htp-lab`:

```bash
htp-lab inspect mcp-tool-audit-lab
htp-lab start mcp-tool-audit-lab --dry-run
```

Run static self-audit directly:

```bash
python3 labs/mcp-tool-audit-lab/server.py --mode vulnerable --audit
python3 labs/mcp-tool-audit-lab/server.py --mode hardened --audit
```

Run interactive JSON-RPC 2.0 stdio test:

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n' | python3 labs/mcp-tool-audit-lab/server.py --mode vulnerable
```
