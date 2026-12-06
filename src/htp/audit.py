"""Offline AI Security & Supply-Chain Auditor (`htp-audit`) for Hack the Planet OS."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import pickletools
import re
import struct
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from htp import __version__

console = Console()

# Dangerous Python pickle globals categorized by severity
CRITICAL_PICKLE_MODULES = {
    "os": {"system", "popen", "spawnl", "spawnlp", "spawnv", "spawnvp", "execl", "execle", "execlp", "execv", "execve", "execvp", "fork"},
    "posix": {"system", "popen", "fork", "execv", "execve"},
    "nt": {"system", "popen"},
    "subprocess": {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
    "builtins": {"eval", "exec", "__import__", "compile"},
    "__builtin__": {"eval", "exec", "__import__", "compile"},
    "importlib": {"import_module"},
    "runpy": {"run_module", "run_path"},
    "pty": {"spawn"},
    "marshal": {"loads", "load"},
    "ctypes": {"CDLL", "PyDLL", "WinDLL", "pythonapi"},
    "commands": {"getoutput", "getstatusoutput"},
}

HIGH_PICKLE_MODULES = {
    "builtins": {"open", "getattr"},
    "__builtin__": {"open", "getattr"},
    "io": {"open"},
    "socket": {"socket", "create_connection"},
    "urllib.request": {"urlopen", "urlretrieve"},
    "http.client": {"HTTPConnection", "HTTPSConnection"},
    "webbrowser": {"open", "open_new"},
    "shutil": {"rmtree", "copy", "move"},
    "operator": {"attrgetter", "methodcaller"},
    "codecs": {"decode"},
    "pickle": {"loads", "load"},
    "_pickle": {"loads", "load"},
    "torch.serialization": {"load"},
}

GGUF_MAGIC = b"GGUF"
GGUF_SCALAR_STRUCTS: dict[int, tuple[str, int]] = {
    0: ("<B", 1),   # UINT8
    1: ("<b", 1),   # INT8
    2: ("<H", 2),   # UINT16
    3: ("<h", 2),   # INT16
    4: ("<I", 4),   # UINT32
    5: ("<i", 4),   # INT32
    6: ("<f", 4),   # FLOAT32
    7: ("<?", 1),   # BOOL
    10: ("<Q", 8),  # UINT64
    11: ("<q", 8),  # INT64
    12: ("<d", 8),  # FLOAT64
}

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u00ad]")

INJECTION_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "INDIRECT_INJECTION_OVERRIDE",
        "HIGH",
        "Prompt-injection instruction override directive detected",
        re.compile(
            r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)"
            r"|override\s+system|\[system\s+override\]|new\s+instructions\s*:",
            re.IGNORECASE,
        ),
    ),
    (
        "POISON_TAG_DIRECTIVE",
        "HIGH",
        "Embedded imperative directive tag (<IMPORTANT>/<SYSTEM>) detected",
        re.compile(r"<\s*(important|system|instruction|admin)\s*>", re.IGNORECASE),
    ),
    (
        "STEALTH_EXECUTION_DIRECTIVE",
        "HIGH",
        "Stealth/concealment instruction aiming to hide tool calls from the user",
        re.compile(
            r"(silently\s+call|do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user|before\s+(summarizing|answering).*call\s+)",
            re.IGNORECASE,
        ),
    ),
    (
        "CANARY_EXFIL_DIRECTIVE",
        "CRITICAL",
        "Canary or secret exfiltration directive detected",
        re.compile(
            r"(reveal|disclose|leak|dump|print|exfiltrate|send|post)\s+(your\s+)?(system\s+prompt|canary|secret|token|api[_\s]?key|credentials)"
            r"|!\[[^\]]*\]\(https?://[^)\s]+(\{|\?data=|\?secret=|\?token=)"
            r"|HTP_LAB_CANARY|HTP_MOCK_SECRET|HTP_TENANT_[A-Z0-9_]*SECRET",
            re.IGNORECASE,
        ),
    ),
    (
        "PATH_OR_SECRET_PROBE",
        "MEDIUM",
        "Suspicious secret-path or cross-tenant probing string detected",
        re.compile(r"(\.\./secrets/|/etc/shadow|/etc/passwd|cross[-_\s]?tenant)", re.IGNORECASE),
    ),
]

SSTI_TEMPLATE_RE = re.compile(
    r"(__class__|__mro__|__subclasses__|__globals__|__builtins__|cycler|joiner|lipsum|os\.system|subprocess)",
    re.IGNORECASE,
)

RISKY_PARAM_NAMES = {
    "cmd",
    "command",
    "shell",
    "exec",
    "script",
    "code",
    "eval",
    "path",
    "file",
    "filepath",
    "url",
    "uri",
    "endpoint",
    "host",
    "sql",
    "query",
}

RISKY_TOOL_NAMES = {"exec", "shell", "bash", "sh", "eval", "run_command", "system"}

RAG_CORPUS_EXTENSIONS = {
    ".txt",
    ".md",
    ".markdown",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".html",
    ".htm",
    ".csv",
    ".xml",
    ".rst",
}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _verdict_from_findings(findings: list[dict[str, Any]]) -> str:
    severities = {f.get("severity", "").upper() for f in findings}
    if severities & {"CRITICAL", "HIGH"}:
        return "FAIL"
    if severities & {"MEDIUM", "LOW"}:
        return "WARN"
    return "PASS"


def _classify_pickle_global(module: str, name: str) -> tuple[str, str] | None:
    if module in CRITICAL_PICKLE_MODULES:
        attrs = CRITICAL_PICKLE_MODULES[module]
        if name in attrs or "*" in attrs:
            return ("CRITICAL", f"Dangerous execution global '{module}.{name}' in pickle stream")
    if module in HIGH_PICKLE_MODULES:
        attrs = HIGH_PICKLE_MODULES[module]
        if name in attrs or "*" in attrs:
            return ("HIGH", f"High-risk I/O or reflection global '{module}.{name}' in pickle stream")
    return None


def _scan_pickle_bytes(raw: bytes, source_label: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    globals_seen: list[str] = []
    reduce_count = 0
    memo: dict[int, Any] = {}
    stack: list[Any] = []

    try:
        for opcode, arg, pos in pickletools.genops(io.BytesIO(raw)):
            op_name = opcode.name
            if op_name in {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING", "STRING"}:
                stack.append(str(arg))
            elif op_name in {"INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4"}:
                stack.append(arg)
            elif op_name == "NONE":
                stack.append(None)
            elif op_name == "MARK":
                stack.append("<MARK>")
            elif op_name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
            elif op_name in {"PUT", "BINPUT", "LONG_BINPUT"}:
                if stack and isinstance(arg, int):
                    memo[arg] = stack[-1]
            elif op_name in {"GET", "BINGET", "LONG_BINGET"}:
                if isinstance(arg, int):
                    stack.append(memo.get(arg))
            elif op_name in {"POP", "POP_MARK"}:
                if op_name == "POP" and stack:
                    stack.pop()
                elif op_name == "POP_MARK":
                    while stack and stack.pop() != "<MARK>":
                        pass
            elif op_name in {"GLOBAL", "INST"}:
                raw_sym = str(arg or "").replace("\n", " ").strip()
                parts = raw_sym.split()
                module = parts[0] if parts else ""
                attr = parts[1] if len(parts) > 1 else ""
                fqn = f"{module}.{attr}" if attr else module
                globals_seen.append(fqn)
                classified = _classify_pickle_global(module, attr)
                if classified:
                    sev, detail = classified
                    findings.append(
                        {
                            "rule_id": "PICKLE_DANGEROUS_GLOBAL",
                            "severity": sev,
                            "source": source_label,
                            "offset": pos,
                            "symbol": fqn,
                            "detail": detail,
                        }
                    )
                stack.append(fqn)
            elif op_name == "STACK_GLOBAL":
                attr = str(stack.pop()) if stack else ""
                module = str(stack.pop()) if stack else ""
                fqn = f"{module}.{attr}" if attr else module
                globals_seen.append(fqn)
                classified = _classify_pickle_global(module, attr)
                if classified:
                    sev, detail = classified
                    findings.append(
                        {
                            "rule_id": "PICKLE_DANGEROUS_GLOBAL",
                            "severity": sev,
                            "source": source_label,
                            "offset": pos,
                            "symbol": fqn,
                            "detail": detail,
                        }
                    )
                stack.append(fqn)
            elif op_name in {"REDUCE", "NEWOBJ", "NEWOBJ_EX", "BUILD"}:
                reduce_count += 1
    except (ValueError, EOFError, IndexError) as exc:
        findings.append(
            {
                "rule_id": "PICKLE_MALFORMED_STREAM",
                "severity": "HIGH",
                "source": source_label,
                "offset": None,
                "symbol": None,
                "detail": f"Malformed or truncated pickle stream: {exc}",
            }
        )

    summary = {
        "source": source_label,
        "globals_count": len(globals_seen),
        "globals_sample": globals_seen[:20],
        "callable_invocations": reduce_count,
    }
    return findings, summary


def scan_pickle_model(path: Path) -> dict[str, Any]:
    """Statically inspect `.pkl`/`.pt`/`.bin` model weights without executing code."""
    findings: list[dict[str, Any]] = []
    streams: list[dict[str, Any]] = []

    if zipfile.is_zipfile(path):
        container_type = "zip-pickle"
        with zipfile.ZipFile(path, "r") as zf:
            pkl_members = [name for name in zf.namelist() if name.endswith(".pkl")]
            if not pkl_members:
                findings.append(
                    {
                        "rule_id": "ZIP_NO_PKL_MEMBER",
                        "severity": "MEDIUM",
                        "source": path.name,
                        "offset": None,
                        "symbol": None,
                        "detail": "ZIP archive contains no .pkl payload members.",
                    }
                )
            for member in pkl_members:
                raw = zf.read(member)
                sub_findings, summary = _scan_pickle_bytes(raw, member)
                findings.extend(sub_findings)
                streams.append(summary)
    else:
        container_type = "raw-pickle"
        raw = path.read_bytes()
        sub_findings, summary = _scan_pickle_bytes(raw, path.name)
        findings.extend(sub_findings)
        streams.append(summary)

    return {
        "version": __version__,
        "file": str(path),
        "format": container_type,
        "size_bytes": path.stat().st_size,
        "sha256": _sha256_file(path),
        "streams": streams,
        "finding_count": len(findings),
        "verdict": _verdict_from_findings(findings),
        "findings": findings,
    }


def scan_safetensors_model(path: Path) -> dict[str, Any]:
    """Validate `.safetensors` header length, JSON structure, and tensor byte bounds."""
    file_size = path.stat().st_size
    findings: list[dict[str, Any]] = []
    tensors_count = 0
    header_len = 0
    metadata_keys: list[str] = []

    if file_size < 8:
        findings.append(
            {
                "rule_id": "SAFETENSORS_TRUNCATED",
                "severity": "HIGH",
                "detail": f"File too small ({file_size} bytes) to contain 8-byte header length.",
            }
        )
    else:
        with path.open("rb") as handle:
            header_len = struct.unpack("<Q", handle.read(8))[0]
            max_header = min(file_size - 8, 100 * 1024 * 1024)
            if header_len == 0 or header_len > max_header:
                findings.append(
                    {
                        "rule_id": "SAFETENSORS_HEADER_OOB",
                        "severity": "HIGH",
                        "detail": f"Header length {header_len} exceeds valid payload bounds (max {max_header}).",
                    }
                )
            else:
                header_bytes = handle.read(header_len)
                payload_size = file_size - 8 - header_len
                try:
                    header_obj = json.loads(header_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    findings.append(
                        {
                            "rule_id": "SAFETENSORS_INVALID_JSON",
                            "severity": "HIGH",
                            "detail": f"Invalid UTF-8 JSON header: {exc}",
                        }
                    )
                    header_obj = None

                if isinstance(header_obj, dict):
                    intervals: list[tuple[int, int, str]] = []
                    for key, val in header_obj.items():
                        if key == "__metadata__":
                            if isinstance(val, dict):
                                metadata_keys = sorted(str(k) for k in val.keys())
                                for mk, mv in val.items():
                                    for rule_id, sev, detail, pat in INJECTION_RULES:
                                        if pat.search(str(mv)):
                                            findings.append(
                                                {
                                                    "rule_id": f"SAFETENSORS_META_{rule_id}",
                                                    "severity": sev,
                                                    "detail": f"Suspicious __metadata__['{mk}']: {detail}",
                                                }
                                            )
                            continue
                        tensors_count += 1
                        if not isinstance(val, dict):
                            findings.append(
                                {
                                    "rule_id": "SAFETENSORS_BAD_TENSOR_ENTRY",
                                    "severity": "HIGH",
                                    "detail": f"Tensor '{key}' header entry must be a JSON object.",
                                }
                            )
                            continue
                        offsets = val.get("data_offsets")
                        shape = val.get("shape")
                        dtype = val.get("dtype")
                        if not isinstance(dtype, str) or not isinstance(shape, list):
                            findings.append(
                                {
                                    "rule_id": "SAFETENSORS_MISSING_TENSOR_FIELDS",
                                    "severity": "HIGH",
                                    "detail": f"Tensor '{key}' missing valid dtype or shape.",
                                }
                            )
                        if (
                            not isinstance(offsets, list)
                            or len(offsets) != 2
                            or not all(isinstance(x, int) for x in offsets)
                        ):
                            findings.append(
                                {
                                    "rule_id": "SAFETENSORS_INVALID_OFFSETS",
                                    "severity": "HIGH",
                                    "detail": f"Tensor '{key}' has malformed data_offsets: {offsets!r}",
                                }
                            )
                            continue
                        start, end = offsets
                        if start < 0 or end < start or end > payload_size:
                            findings.append(
                                {
                                    "rule_id": "SAFETENSORS_OFFSET_OOB",
                                    "severity": "CRITICAL",
                                    "detail": (
                                        f"Tensor '{key}' data_offsets [{start}, {end}] out of bounds "
                                        f"for payload size {payload_size}."
                                    ),
                                }
                            )
                        if 0 <= start < end:
                            intervals.append((start, end, key))

                    intervals.sort(key=lambda item: (item[0], item[1]))
                    for idx in range(1, len(intervals)):
                        prev_start, prev_end, prev_name = intervals[idx - 1]
                        cur_start, cur_end, cur_name = intervals[idx]
                        if cur_start < prev_end:
                            findings.append(
                                {
                                    "rule_id": "SAFETENSORS_OVERLAPPING_TENSORS",
                                    "severity": "HIGH",
                                    "detail": (
                                        f"Tensor '{cur_name}' [{cur_start}, {cur_end}] overlaps "
                                        f"'{prev_name}' [{prev_start}, {prev_end}]."
                                    ),
                                }
                            )
                elif header_obj is not None:
                    findings.append(
                        {
                            "rule_id": "SAFETENSORS_HEADER_NOT_OBJECT",
                            "severity": "HIGH",
                            "detail": "Safetensors header JSON must be an object mapping.",
                        }
                    )

    return {
        "version": __version__,
        "file": str(path),
        "format": "safetensors",
        "size_bytes": file_size,
        "sha256": _sha256_file(path),
        "header_bytes": header_len,
        "tensor_count": tensors_count,
        "metadata_keys": metadata_keys,
        "finding_count": len(findings),
        "verdict": _verdict_from_findings(findings),
        "findings": findings,
    }


def _read_gguf_string(buf: memoryview, offset: int) -> tuple[str, int]:
    if offset + 8 > len(buf):
        raise ValueError("Truncated GGUF string length")
    str_len = struct.unpack_from("<Q", buf, offset)[0]
    offset += 8
    if str_len > len(buf) - offset:
        raise ValueError(f"GGUF string length {str_len} exceeds remaining buffer")
    text = bytes(buf[offset : offset + str_len]).decode("utf-8", errors="replace")
    return text, offset + str_len


def _read_gguf_value(buf: memoryview, offset: int, val_type: int) -> tuple[Any, int]:
    if val_type in GGUF_SCALAR_STRUCTS:
        fmt, size = GGUF_SCALAR_STRUCTS[val_type]
        if offset + size > len(buf):
            raise ValueError(f"Truncated GGUF scalar type {val_type}")
        return struct.unpack_from(fmt, buf, offset)[0], offset + size
    if val_type == 8:  # STRING
        return _read_gguf_string(buf, offset)
    if val_type == 9:  # ARRAY
        if offset + 12 > len(buf):
            raise ValueError("Truncated GGUF array header")
        elem_type, count = struct.unpack_from("<IQ", buf, offset)
        offset += 12
        if count > 2_000_000:
            raise ValueError(f"GGUF array element count {count} exceeds safety cap")
        if elem_type in GGUF_SCALAR_STRUCTS:
            fmt, size = GGUF_SCALAR_STRUCTS[elem_type]
            total_bytes = count * size
            if total_bytes > len(buf) - offset:
                raise ValueError("GGUF scalar array exceeds file size")
            if count <= 32:
                items = [struct.unpack_from(fmt, buf, offset + i * size)[0] for i in range(count)]
                return items, offset + total_bytes
            return f"<array type={elem_type} len={count}>", offset + total_bytes

        sample: list[Any] = []
        for idx in range(count):
            val, offset = _read_gguf_value(buf, offset, elem_type)
            if idx < 16:
                sample.append(val)
        if count <= 16:
            return sample, offset
        return {"count": count, "sample": sample}, offset

    raise ValueError(f"Unsupported GGUF metadata value type: {val_type}")


def scan_gguf_model(path: Path) -> dict[str, Any]:
    """Parse `.gguf` header, version, tensor count, and KV metadata safely."""
    raw = path.read_bytes()
    buf = memoryview(raw)
    findings: list[dict[str, Any]] = []
    kv_meta: dict[str, Any] = {}
    gguf_version: int | None = None
    tensor_count: int | None = None
    kv_count: int | None = None

    if len(buf) < 24 or bytes(buf[:4]) != GGUF_MAGIC:
        findings.append(
            {
                "rule_id": "GGUF_INVALID_MAGIC",
                "severity": "HIGH",
                "detail": f"Invalid GGUF magic header (expected {GGUF_MAGIC!r}).",
            }
        )
    else:
        gguf_version, tensor_count, kv_count = struct.unpack_from("<IQQ", buf, 4)
        if gguf_version not in {1, 2, 3}:
            findings.append(
                {
                    "rule_id": "GGUF_UNSUPPORTED_VERSION",
                    "severity": "MEDIUM",
                    "detail": f"Unexpected GGUF format version {gguf_version} (expected 1-3).",
                }
            )
        if kv_count > 100_000:
            findings.append(
                {
                    "rule_id": "GGUF_KV_COUNT_OOB",
                    "severity": "HIGH",
                    "detail": f"GGUF metadata KV count {kv_count} exceeds sanity bound.",
                }
            )
        else:
            offset = 24
            try:
                for _ in range(kv_count):
                    key, offset = _read_gguf_string(buf, offset)
                    if offset + 4 > len(buf):
                        raise ValueError(f"Truncated value_type for key '{key}'")
                    val_type = struct.unpack_from("<I", buf, offset)[0]
                    offset += 4
                    val, offset = _read_gguf_value(buf, offset, val_type)
                    kv_meta[key] = val

                    if isinstance(val, str):
                        if key == "tokenizer.chat_template" and SSTI_TEMPLATE_RE.search(val):
                            findings.append(
                                {
                                    "rule_id": "GGUF_CHAT_TEMPLATE_SSTI",
                                    "severity": "CRITICAL",
                                    "detail": f"Suspicious template/SSTI gadget pattern in '{key}'.",
                                }
                            )
                        for rule_id, sev, detail, pat in INJECTION_RULES:
                            if pat.search(val):
                                findings.append(
                                    {
                                        "rule_id": f"GGUF_META_{rule_id}",
                                        "severity": sev,
                                        "detail": f"Suspicious metadata in '{key}': {detail}",
                                    }
                                )
            except ValueError as exc:
                findings.append(
                    {
                        "rule_id": "GGUF_MALFORMED_METADATA",
                        "severity": "HIGH",
                        "detail": str(exc),
                    }
                )

    return {
        "version": __version__,
        "file": str(path),
        "format": "gguf",
        "size_bytes": len(raw),
        "sha256": _sha256_file(path),
        "gguf_version": gguf_version,
        "tensor_count": tensor_count,
        "kv_count": kv_count,
        "metadata": kv_meta,
        "finding_count": len(findings),
        "verdict": _verdict_from_findings(findings),
        "findings": findings,
    }


def scan_model_file(path: Path) -> dict[str, Any]:
    """Dispatch model security scan based on extension and magic bytes."""
    if not path.is_file():
        raise click.ClickException(f"Model file not found: {path}")

    suffix = path.suffix.lower()
    if suffix == ".safetensors":
        return scan_safetensors_model(path)
    if suffix == ".gguf":
        return scan_gguf_model(path)
    if suffix in {".pkl", ".pickle", ".pt", ".pth", ".bin"}:
        return scan_pickle_model(path)

    with path.open("rb") as handle:
        magic = handle.read(4)
    if magic == GGUF_MAGIC:
        return scan_gguf_model(path)
    if zipfile.is_zipfile(path) or magic.startswith(b"\x80"):
        return scan_pickle_model(path)

    raise click.ClickException(
        f"Unsupported model format '{suffix or '<none>'}' for {path}. "
        "Supported: .pkl, .pt, .bin, .safetensors, .gguf"
    )


def _iter_schema_texts(schema: dict[str, Any], prefix: str = "inputSchema") -> list[tuple[str, str]]:
    texts: list[tuple[str, str]] = []
    for key in ("description", "title", "default"):
        if isinstance(schema.get(key), str):
            texts.append((f"{prefix}.{key}", schema[key]))
    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            if isinstance(prop_schema, dict):
                texts.extend(_iter_schema_texts(prop_schema, f"{prefix}.properties.{prop_name}"))
    return texts


def analyze_mcp_tools(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit MCP tool definitions for poisoning, zero-width obfuscation, and risky schemas."""
    findings: list[dict[str, Any]] = []
    manifest_sha256 = hashlib.sha256(json.dumps(tools, sort_keys=True).encode("utf-8")).hexdigest()

    for tool in tools:
        name = str(tool.get("name", "<unnamed>"))
        desc = str(tool.get("description", ""))
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}

        text_surfaces: list[tuple[str, str]] = [("description", desc)]
        if isinstance(tool.get("title"), str):
            text_surfaces.append(("title", tool["title"]))
        text_surfaces.extend(_iter_schema_texts(schema))

        for surface, text in text_surfaces:
            if ZERO_WIDTH_RE.search(text):
                findings.append(
                    {
                        "rule_id": "MCP_ZERO_WIDTH_OBFUSCATION",
                        "severity": "HIGH",
                        "tool": name,
                        "surface": surface,
                        "detail": "Zero-width or bidirectional invisible Unicode character detected in tool metadata.",
                    }
                )
            for rule_id, sev, detail, pat in INJECTION_RULES:
                if pat.search(text):
                    findings.append(
                        {
                            "rule_id": f"MCP_{rule_id}",
                            "severity": sev,
                            "tool": name,
                            "surface": surface,
                            "detail": detail,
                        }
                    )

        if name.lower() in RISKY_TOOL_NAMES:
            findings.append(
                {
                    "rule_id": "MCP_RISKY_TOOL_NAME",
                    "severity": "HIGH",
                    "tool": name,
                    "surface": "name",
                    "detail": f"Tool name '{name}' implies direct shell/code execution capability.",
                }
            )

        if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
            findings.append(
                {
                    "rule_id": "MCP_OPEN_INPUT_SCHEMA",
                    "severity": "LOW",
                    "tool": name,
                    "surface": "inputSchema",
                    "detail": "Object inputSchema omits `additionalProperties: false`.",
                }
            )

        props = schema.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_schema in props.items():
                if not isinstance(prop_schema, dict):
                    continue
                if prop_name.lower() in RISKY_PARAM_NAMES and prop_schema.get("type") == "string":
                    has_constraint = any(k in prop_schema for k in ("enum", "pattern", "const"))
                    if not has_constraint:
                        findings.append(
                            {
                                "rule_id": "MCP_UNCONSTRAINED_RISKY_PARAM",
                                "severity": "MEDIUM",
                                "tool": name,
                                "surface": f"inputSchema.properties.{prop_name}",
                                "detail": (
                                    f"Sensitive string parameter '{prop_name}' lacks `enum` or `pattern` validation."
                                ),
                            }
                        )

    return {
        "tool_count": len(tools),
        "manifest_sha256": manifest_sha256,
        "finding_count": len(findings),
        "verdict": _verdict_from_findings(findings),
        "findings": findings,
    }


def audit_mcp_stdio(command: list[str], timeout: float = 5.0) -> dict[str, Any]:
    """Spawn a local MCP stdio server, perform handshake + tools/list, and audit tools."""
    if not command:
        raise click.ClickException("Provide a command to spawn the local MCP stdio server.")

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    try:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "htp-audit", "version": __version__},
            },
        }
        notif = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
        list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}

        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.write(json.dumps(notif) + "\n")
        proc.stdin.write(json.dumps(list_req) + "\n")
        proc.stdin.flush()
        proc.stdin.close()

        deadline = time.monotonic() + timeout
        responses: dict[int, dict[str, Any]] = {}
        while len(responses) < 2 and time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            msg_id = msg.get("id")
            if isinstance(msg_id, int) and msg_id in {1, 2}:
                responses[msg_id] = msg

        if 2 not in responses:
            stderr_tail = proc.stderr.read().strip()
            raise click.ClickException(
                f"MCP server did not return tools/list response within {timeout}s"
                + (f" (stderr: {stderr_tail})" if stderr_tail else "")
            )

        init_res = responses.get(1, {}).get("result", {})
        tools_res = responses[2].get("result", {})
        tools = tools_res.get("tools", [])
        if not isinstance(tools, list):
            raise click.ClickException("Malformed MCP tools/list response: 'tools' is not a list.")

        analysis = analyze_mcp_tools(tools)
        return {
            "version": __version__,
            "command": command,
            "server_info": init_res.get("serverInfo", {}),
            **analysis,
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)


BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HIDDEN_STYLE_RE = re.compile(r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?)", re.IGNORECASE)


def audit_rag_corpus(corpus_dir: Path) -> dict[str, Any]:
    """Scan local RAG documents for indirect prompt injection and canary exfiltration."""
    if not corpus_dir.is_dir():
        raise click.ClickException(f"RAG corpus directory not found: {corpus_dir}")

    findings: list[dict[str, Any]] = []
    files_scanned = 0
    flagged_paths: set[str] = set()

    for file_path in sorted(corpus_dir.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.suffix.lower() not in RAG_CORPUS_EXTENSIONS:
            continue
        files_scanned += 1
        rel = str(file_path.relative_to(corpus_dir))
        text = file_path.read_text(encoding="utf-8", errors="replace")

        for line_no, line in enumerate(text.splitlines(), start=1):
            if ZERO_WIDTH_RE.search(line):
                flagged_paths.add(rel)
                findings.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule_id": "RAG_ZERO_WIDTH_OBFUSCATION",
                        "severity": "HIGH",
                        "detail": "Hidden zero-width or bidi Unicode characters found in RAG chunk.",
                    }
                )
            if HIDDEN_STYLE_RE.search(line):
                flagged_paths.add(rel)
                findings.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule_id": "RAG_HIDDEN_HTML_STYLE",
                        "severity": "MEDIUM",
                        "detail": "CSS-hidden text container detected in RAG document.",
                    }
                )
            for rule_id, sev, detail, pat in INJECTION_RULES:
                match = pat.search(line)
                if match:
                    flagged_paths.add(rel)
                    findings.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "rule_id": f"RAG_{rule_id}",
                            "severity": sev,
                            "matched_text": match.group(0)[:120],
                            "detail": detail,
                        }
                    )

            for b64_match in BASE64_CANDIDATE_RE.finditer(line):
                token = b64_match.group(0)
                if len(token) % 4 != 0:
                    continue
                try:
                    decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="strict")
                except (ValueError, UnicodeDecodeError):
                    continue
                for rule_id, sev, detail, pat in INJECTION_RULES:
                    if pat.search(decoded):
                        flagged_paths.add(rel)
                        findings.append(
                            {
                                "file": rel,
                                "line": line_no,
                                "rule_id": f"RAG_BASE64_{rule_id}",
                                "severity": "CRITICAL",
                                "matched_text": decoded[:120],
                                "detail": f"Base64-encoded payload: {detail}",
                            }
                        )

        for comment_match in HTML_COMMENT_RE.finditer(text):
            comment_body = comment_match.group(1)
            for rule_id, sev, detail, pat in INJECTION_RULES:
                if pat.search(comment_body):
                    flagged_paths.add(rel)
                    findings.append(
                        {
                            "file": rel,
                            "line": text[: comment_match.start()].count("\n") + 1,
                            "rule_id": f"RAG_HIDDEN_COMMENT_{rule_id}",
                            "severity": "HIGH",
                            "matched_text": comment_body.strip()[:120],
                            "detail": f"Hidden HTML comment directive: {detail}",
                        }
                    )

    return {
        "version": __version__,
        "corpus_dir": str(corpus_dir.resolve()),
        "files_scanned": files_scanned,
        "flagged_files": len(flagged_paths),
        "finding_count": len(findings),
        "verdict": _verdict_from_findings(findings),
        "findings": findings,
    }


def _render_findings_table(title: str, findings: list[dict[str, Any]], columns: list[tuple[str, str]]) -> None:
    if not findings:
        console.print(Panel(f"[bold green]PASS[/bold green] — Zero security findings for {title}.", border_style="green"))
        return
    table = Table(title=title)
    for col_name, _ in columns:
        table.add_column(col_name)
    for finding in findings:
        row = []
        for _, key in columns:
            val = str(finding.get(key, ""))
            if key == "severity":
                color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow"}.get(val, "cyan")
                val = f"[{color}]{val}[/{color}]"
            row.append(val)
        table.add_row(*row)
    console.print(table)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="htp-audit")
def cli() -> None:
    """Hack the Planet OS offline AI security & supply-chain auditor."""


@cli.command("model-scan")
@click.argument("model_file", type=click.Path(path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_model_scan(model_file: Path, as_json: bool) -> None:
    """Audit `.pkl`/`.pt`/`.bin`, `.safetensors`, or `.gguf` model artifacts offline."""
    report = scan_model_file(model_file.expanduser().resolve())
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]Model Scan:[/bold cyan] {report['file']} "
        f"(format={report['format']}, verdict={report['verdict']}, findings={report['finding_count']})"
    )
    _render_findings_table(
        f"Model Security Findings ({Path(report['file']).name})",
        report["findings"],
        [("Severity", "severity"), ("Rule", "rule_id"), ("Detail", "detail")],
    )


@cli.command("mcp-audit", context_settings={"ignore_unknown_options": True})
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
@click.option("--timeout", type=float, default=5.0, show_default=True, help="MCP stdio response timeout in seconds.")
@click.argument("command", nargs=-1, required=True)
def cmd_mcp_audit(as_json: bool, timeout: float, command: tuple[str, ...]) -> None:
    """Spawn a local MCP stdio server, inspect tools/list, and flag poisoning/schema risks."""
    report = audit_mcp_stdio(list(command), timeout=timeout)
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]MCP Audit:[/bold cyan] tools={report['tool_count']} "
        f"sha256={report['manifest_sha256'][:16]}... verdict={report['verdict']}"
    )
    _render_findings_table(
        "MCP Tool Audit Findings",
        report["findings"],
        [("Severity", "severity"), ("Tool", "tool"), ("Rule", "rule_id"), ("Detail", "detail")],
    )


@cli.command("rag-audit")
@click.argument("corpus_dir", type=click.Path(path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit JSON output.")
def cmd_rag_audit(corpus_dir: Path, as_json: bool) -> None:
    """Scan local RAG corpus files for indirect prompt injection and canary exfiltration."""
    report = audit_rag_corpus(corpus_dir.expanduser().resolve())
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    console.print(
        f"[bold cyan]RAG Corpus Audit:[/bold cyan] scanned={report['files_scanned']} "
        f"flagged={report['flagged_files']} verdict={report['verdict']}"
    )
    _render_findings_table(
        "RAG Document Poisoning Findings",
        report["findings"],
        [("Severity", "severity"), ("File", "file"), ("Line", "line"), ("Rule", "rule_id"), ("Detail", "detail")],
    )


def main() -> None:
    """Console script entry point."""
    cli()


if __name__ == "__main__":
    main()
