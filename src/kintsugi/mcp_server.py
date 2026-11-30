"""Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server (`kintsugi mcp`)."""

from __future__ import annotations

import ast
import errno
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO, Tuple, Union

from kintsugi import __version__
from kintsugi.compactor import ConversationCompactor
from kintsugi.compiler import SkillCompiler
from kintsugi.compressor import (
    DOMAIN_SHARD_REGISTRY,
    partition_by_domain,
    render_domain_kmi_pack,
)
from kintsugi.council import EvolutionCouncil, answer_user_multi_model_question
from kintsugi.ledger import ScarLedger
from kintsugi.models import FailureTrace, Severity
from kintsugi.scanner import KintsugiScanner

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_READ_BYTES = 10 * 1024 * 1024

_QUOTED_POSIX_PATH_RE = re.compile(r"""(['"])(?:/[^'"\n/]+)+/([^/'"\n]+)/?\1""")
_QUOTED_WIN_PATH_RE = re.compile(r"""(['"])(?:[A-Za-z]:\\|\\\\[^'"\n\\]+\\)(?:[^'"\n\\]+\\)*([^\\'"\n]+)\\?\1""")
_QUOTED_WIN_FWD_PATH_RE = re.compile(r"""(['"])[A-Za-z]:/(?:[^'"\n/]+/)*([^/'"\n]+)/?\1""")
_UNQUOTED_POSIX_PATH_RE = re.compile(r"""(?<![A-Za-z0-9._/-])(?:/[^\s:'",()\[\]<>/]+)+/([^/\s:'",()\[\]<>]+)/?""")
_UNQUOTED_WIN_PATH_RE = re.compile(r"""(?:[A-Za-z]:\\|\\\\[^\s:'",()\[\]<>\\]+\\)(?:[^\s:'",()\[\]<>\\]+\\)*([^\\\s:'",()\[\]<>]+)\\?""")
_UNQUOTED_WIN_FWD_PATH_RE = re.compile(r"""[A-Za-z]:/(?:[^\s:'",()\[\]<>/]+/)*([^/\s:'",()\[\]<>]+)/?""")


def _scrub_host_paths_for_chat(err_msg: str) -> str:
    """Defense-in-depth scrub stripping absolute POSIX/Windows path prefixes down to basenames."""
    out = _QUOTED_POSIX_PATH_RE.sub(r"\1\2\1", err_msg)
    out = _QUOTED_WIN_PATH_RE.sub(r"\1\2\1", out)
    out = _QUOTED_WIN_FWD_PATH_RE.sub(r"\1\2\1", out)
    out = _UNQUOTED_POSIX_PATH_RE.sub(r"\1", out)
    out = _UNQUOTED_WIN_PATH_RE.sub(r"\1", out)
    out = _UNQUOTED_WIN_FWD_PATH_RE.sub(r"\1", out)
    return out


def _is_macos_system_root_symlink(path: Path) -> bool:
    if sys.platform != "darwin":
        return False
    s = str(path)
    if s not in ("/var", "/tmp", "/etc"):
        return False
    try:
        return os.readlink(s) == f"private{s}"
    except OSError:
        return False


def _reject_symlink_ancestors(path: Path) -> None:
    parts = path.parent.parts
    if not parts:
        return
    cur = Path(parts[0])
    for idx, part in enumerate(parts):
        if idx > 0:
            cur = cur / part
        if str(cur) in ("", "."):
            continue
        st = os.lstat(str(cur))
        if stat.S_ISLNK(st.st_mode):
            if not _is_macos_system_root_symlink(cur):
                raise PermissionError(f"REFUSING_SYMLINK_ANCESTOR: {cur}")
        elif not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"ANCESTOR_NOT_DIR: {cur}")


def _open_regular_file_nofollow_dirfd(fp: Path) -> int:
    """Open `fp` using kernel-enforced step-by-step `dir_fd` (`O_DIRECTORY | O_NOFOLLOW`) traversal."""
    leaf = fp.name
    if not leaf or leaf in (".", "..") or str(fp).endswith(os.sep):
        raise PermissionError(f"NOT_REGULAR_FILE: {fp}")

    supports_dir_fd = os.open in getattr(os, "supports_dir_fd", set())
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if supports_dir_fd and o_dir and o_nofollow:
        is_abs = fp.is_absolute()
        parent_parts = [p for p in fp.parent.parts if p not in ("", "/", ".")]
        dir_flags = os.O_RDONLY | o_dir | o_nofollow
        cur_fd = os.open("/" if is_abs else ".", os.O_RDONLY | o_dir)
        cur_path = Path("/" if is_abs else ".")
        try:
            for idx, part in enumerate(parent_parts):
                next_path = cur_path / part
                if is_abs and idx == 0 and _is_macos_system_root_symlink(next_path):
                    priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                    os.close(cur_fd)
                    cur_fd = priv_fd
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                        raise PermissionError(f"REFUSING_SYMLINK_ANCESTOR: {next_path}") from exc
                    if exc.errno == errno.ENOTDIR:
                        try:
                            lst = os.lstat(part, dir_fd=cur_fd)
                        except OSError:
                            lst = None
                        if lst is not None and stat.S_ISLNK(lst.st_mode):
                            raise PermissionError(f"REFUSING_SYMLINK_ANCESTOR: {next_path}") from exc
                        raise PermissionError(f"ANCESTOR_NOT_DIR: {next_path}") from exc
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
                cur_path = next_path
            try:
                return os.open(leaf, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                    raise PermissionError(f"REFUSING_SYMLINK: {fp}") from exc
                if exc.errno == errno.EISDIR:
                    raise PermissionError(f"NOT_REGULAR_FILE: {fp}") from exc
                raise
        finally:
            os.close(cur_fd)

    # Non-POSIX fallback (e.g., Windows without O_DIRECTORY/dir_fd)
    _reject_symlink_ancestors(fp)
    pre_st = os.lstat(str(fp))
    if stat.S_ISLNK(pre_st.st_mode):
        raise PermissionError(f"REFUSING_SYMLINK: {fp}")
    if not stat.S_ISREG(pre_st.st_mode):
        raise PermissionError(f"NOT_REGULAR_FILE: {fp}")
    try:
        return os.open(str(fp), os.O_RDONLY | o_nofollow | o_nonblock)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise PermissionError(f"REFUSING_SYMLINK: {fp}") from exc
        raise


def _read_regular_file_bytes_secure(
    raw_path: Union[str, Path],
    max_bytes: int = MAX_MCP_READ_BYTES,
) -> Tuple[Path, bytes]:
    """Read a regular file safely without following symlinks (dir_fd TOCTOU-free) or unbounded DoS reads."""
    if not isinstance(raw_path, (str, Path)):
        raise ValueError("INVALID_FILE_PATH: expected non-empty string path")
    raw_str = str(raw_path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise ValueError("INVALID_FILE_PATH: empty path or NUL byte")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("INVALID_MAX_BYTES: max_bytes must be a positive integer")
    fp = Path(raw_str)
    fd = _open_regular_file_nofollow_dirfd(fp)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise PermissionError(f"NOT_REGULAR_FILE: {fp}")
        if fst.st_size > max_bytes:
            raise ValueError(f"SOURCE_FILE_TOO_LARGE: exceeds {max_bytes} bytes")
        buf = bytearray()
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            buf.extend(chunk)
            remaining -= len(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"SOURCE_FILE_TOO_LARGE: exceeds {max_bytes} bytes")
    finally:
        os.close(fd)
    return fp, bytes(buf)


def _parse_positive_int_arg(
    args: Dict[str, Any],
    key: str,
    default: int,
    error_code: str,
) -> int:
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise ValueError(f"{error_code}: {key} must be a positive integer")
    return raw


def _tool_definitions() -> list[Dict[str, Any]]:
    return [
        {
            "name": "kintsugi_scan_code",
            "description": "Deterministically scan a source snippet or file path against verified Kintsugi Golden Scars (AST + Regex) before writing or committing.",
            "annotations": {
                "title": "Scan Code Against Kintsugi Guardrails",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Inline source code to scan"},
                    "file_path": {
                        "type": "string",
                        "description": "Path on disk to scan (or virtual filename for language detection)",
                    },
                    "language": {
                        "type": "string",
                        "description": "Optional language override (python, typescript, javascript, shell, markdown)",
                    },
                },
            },
        },
        {
            "name": "kintsugi_list_scars",
            "description": "List verified Golden Scars (`❌ Anti-Pattern` vs `✅ Verified Fix`) filtered by language, tag, or minimum severity.",
            "annotations": {
                "title": "List Verified Golden Scars",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "language": {"type": "string"},
                    "tag": {"type": "string"},
                    "domain": {
                        "type": "string",
                        "description": "Optional domain shard filter (security, backend, database, frontend, devops, ai_mcp)",
                    },
                    "min_severity": {
                        "type": "string",
                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                    },
                },
            },
        },
        {
            "name": "kintsugi_record_failure",
            "description": (
                "Compile a runtime/test failure into a new self-verified Golden Scar and persist it into `.kintsugi/scars.json`. "
                "Supports Apache-2.0 Open-Source Multi-Model Co-Execution (`co_run=True`): runs Primary Model alongside "
                "local/BYOK co-runners (up to 5 seats) and optional user-supplied BYOK Official Provider Council seats."
            ),
            "annotations": {
                "title": "Record Failure & Evolve Golden Scar",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["error_summary", "raw_trace"],
                "properties": {
                    "error_summary": {"type": "string"},
                    "raw_trace": {"type": "string"},
                    "language": {"type": "string", "default": "python"},
                    "offending_snippet": {"type": "string"},
                    "fixed_snippet": {"type": "string"},
                    "workspace_root": {"type": "string", "default": "."},
                    "co_run": {
                        "type": "boolean",
                        "description": "Run Primary Anchor model alongside local/BYOK co-runner(s)",
                        "default": False,
                    },
                    "free_runners": {
                        "type": "integer",
                        "description": "Requested number of local/BYOK co-runners (1..5 parallel seats, Apache-2.0 unlocked)",
                    },
                    "paid_council": {
                        "type": "boolean",
                        "description": "Include user-supplied BYOK official Frontier Council seats",
                        "default": False,
                    },
                },
            },
        },
        {
            "name": "kintsugi_compile_skills",
            "description": "Compile `.kintsugi/scars.json` into `.claude/skills/*/SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and `.cursor/rules/`.",
            "annotations": {
                "title": "Compile KMI/1 Ultra-Low-Token Skills",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_root": {"type": "string", "default": "."},
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": ["skills", "claude", "agents", "cursor"],
                    },
                },
            },
        },
        {
            "name": "kintsugi_multi_model_guide",
            "description": (
                "Interactive User Onboarding & BYOK Multi-Model Configuration Guide (Apache-2.0 Open Source). "
                "Call this tool whenever the user asks how to use Multi-Model Co-Execution, how to configure "
                "official provider API keys (OpenAI, Anthropic, Google Gemini, DeepSeek, OpenRouter), "
                "or how to run 100% offline with local Ollama models."
            ),
            "annotations": {
                "title": "Multi-Model BYOK & Local Setup Guide",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "question": {
                        "type": "string",
                        "description": "Natural-language question asked by the user (e.g. 'How do I add OpenAI and Anthropic BYOK keys?')",
                        "default": "",
                    },
                    "workspace_root": {"type": "string", "default": "."},
                },
            },
        },
        {
            "name": "kintsugi_compact_context",
            "description": (
                "Zero-Loss Anti-Overflow Conversation Compactor (`@COMPACT/2`). Call this tool when a conversation "
                "approaches context overflow (`>=70%` soft / `>=85%` hard watermark) or when the user asks to compress/save "
                "conversation state. Strips 4 classes of noise (verbose build/test logs, polling loops, superseded file reads, "
                "thinking chaff) while locking 100% of `@USER_INTENTS`, `@HARD_ANCHORS` (`file:line`, commits, rules, IPs, daemons), "
                "and `@ERRORS_AND_FIXES` into `.kintsugi/context_checkpoints/latest_checkpoint.md` and `@COMPACT/1` wire."
            ),
            "annotations": {
                "title": "Zero-Loss Conversation & Excel Context Compactor",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transcript_path": {
                        "type": "string",
                        "description": "Optional path to conversation transcript (.jsonl, .json, or .md). Auto-discovered if omitted.",
                    },
                    "raw_conversation": {
                        "type": "string",
                        "description": "Optional inline conversation log or JSONL to compact directly.",
                    },
                    "workspace_root": {"type": "string", "default": "."},
                    "max_tokens": {"type": "integer", "default": 128000},
                    "inject_agents_md": {
                        "type": "boolean",
                        "description": "Inject the `<180-token` `@COMPACT/1` memory capsule into `CLAUDE.md` and `AGENTS.md`.",
                        "default": False,
                    },
                    "co_run": {
                        "type": "boolean",
                        "description": "Include Multi-Model Co-Execution verification metadata.",
                        "default": False,
                    },
                },
            },
        },
        {
            "name": "kintsugi_integrate_harness",
            "description": (
                "Universal Drop-In Third-Party Harness Integrator (`@HARNESS_BRIDGE/1` — `kintsugi integrate`). "
                "Autonomously discovers existing `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, "
                "`.windsurfrules`, `.clinerules`, and `.github/copilot-instructions.md` in a workspace, runs an 8-stage "
                "Zero-Execution Security Quarantine (`@QUARANTINE/1`), checks for rule contradictions via a Joint SAT + "
                "Difference Logic (`SAT+DL`) verifier, and mounts them into `KMI/1` ultra-low-token wire format (`93.8%–99.96%` fewer tokens)."
            ),
            "annotations": {
                "title": "Universal Drop-In Third-Party Harness Integrator",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["discover", "status", "check_conflicts", "integrate", "eject"],
                        "default": "discover",
                        "description": "Integration action to run (`discover` is read-only; `integrate` mounts into `.kintsugi/integrated/`).",
                    },
                    "workspace_root": {"type": "string", "default": "."},
                    "source_path": {
                        "type": "string",
                        "description": "Optional path to a specific `.cursorrules`, `CLAUDE.md`, or downloaded harness folder to integrate.",
                    },
                    "harness_id": {
                        "type": "string",
                        "description": "Harness ID (`HARNESS-...`) when running `action='eject'`.",
                    },
                },
            },
        },
        {
            "name": "kintsugi_verify_logic",
            "description": (
                "Run `@LOGIC/2` 5-Pillar Neuro-Symbolic Logical Reasoning & Login State-Machine Verifier "
                "(DPLL SAT/MUS solver, Stratified Datalog with negation, Exact Semiring Difference Logic, "
                "Formal Fallacy Guard, and Login/OAuth2 PKCE/JWT/Session state-machine security audit)."
            ),
            "annotations": {
                "title": "5-Pillar Symbolic Logic & Login Security Verifier",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Optional source code snippet to verify for login/auth state-machine flaws or logical contradictions.",
                    },
                    "self_test": {
                        "type": "boolean",
                        "default": True,
                        "description": "Run the 5-Pillar Neuro-Symbolic self-test suite.",
                    },
                },
            },
        },
        {
            "name": "kintsugi_cinema_produce",
            "description": (
                "OpenMontage Cinema Director's Cut Extension Package (`@OPENMONTAGE_CINEMA/1` · `kintsugi cinema`). "
                "Autonomously pulls/sandboxes `calesthio/OpenMontage`, routes video generation across Google Veo 3.1, "
                "Open-Weights Keyframe Engine (`muse`), Kling, Runway, Luma, Pika, Hailuo, Sora, and Wan, optimizes visual prompts & LUTs for "
                "user-selected `live_action` (Photorealistic Human Cinema on ARRI Alexa LF + Kodak 2383 LUT) vs `animation` "
                "(2D/3D Studio Cel LUT), runs mandatory 6-Gate Component Video QA (Script-to-Frame Discrepancy Verifier, "
                "Borderless Hygiene, Wardrobe/Collar DNA Lock, Style Fidelity, Motion Energy, and Integer-Tick Audio-First Sync), "
                "and evolves filmmaking intelligence via `@CINEMA_EVOLVE/1` (`CS-001`..`CS-012`)."
            ),
            "annotations": {
                "title": "OpenMontage Cinema Video Producer & 6-Gate QA Verifier",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_root": {"type": "string", "default": "."},
                    "style_mode": {
                        "type": "string",
                        "enum": ["live_action", "animation"],
                        "default": "live_action",
                        "description": "User-selected visual optimization mode: 'live_action' (Human Cinema) or 'animation' (2D/3D Animation).",
                    },
                    "provider": {
                        "type": "string",
                        "enum": ["veo", "muse", "kling", "runway", "luma", "pika", "hailuo", "sora", "wan"],
                        "default": "veo",
                        "description": "Target video generation provider.",
                    },
                    "auto_heal": {
                        "type": "boolean",
                        "default": True,
                        "description": "Run @CINEMA_EVOLVE/1 to auto-heal screenplay/frame/wardrobe/prop/timing discrepancies.",
                    },
                    "pull_remote_openmontage": {
                        "type": "boolean",
                        "default": False,
                        "description": "Whether to perform a live git clone of calesthio/OpenMontage if not yet cached.",
                    },
                    "manifest": {
                        "type": "object",
                        "description": "Optional screenplay/shot manifest JSON object (uses built-in Station 09 demo manifest if omitted).",
                    },
                },
            },
        },
    ]


def _nextgen_tool_definitions() -> list[Dict[str, Any]]:
    return [
        {
            "name": "kintsugi_tools_discover",
            "description": "Passively discover local allowlisted tools without executing untrusted binaries.",
            "annotations": {
                "title": "Passive Local Tool Discovery",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_root": {"type": "string"},
                    "allowlisted_paths": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        {
            "name": "kintsugi_capability_analyze",
            "description": "Analyze missing capabilities and deterministically resolve verified local tools (0 LLM calls).",
            "annotations": {
                "title": "Capability Gap & Resolver",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["required_capabilities"],
                "properties": {
                    "workspace_root": {"type": "string"},
                    "goal_id": {"type": "string"},
                    "required_capabilities": {"type": "array", "items": {"type": "string"}},
                    "registry_path": {"type": "string"},
                },
            },
        },
        {
            "name": "kintsugi_reposcout_impact",
            "description": "Compute symlink-confined incremental AST symbol lookups and changed-file to affected-test mappings.",
            "annotations": {
                "title": "RepoScout Incremental Impact Analysis",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace_root": {"type": "string"},
                    "changed_files": {"type": "array", "items": {"type": "string"}},
                    "symbol": {"type": "string"},
                },
            },
        },
        {
            "name": "kintsugi_logforge_scan",
            "description": "Scan delimiter byte offsets across text or bytes using LogForge deterministic Python/Rust NEON parity backend.",
            "annotations": {
                "title": "LogForge Delimiter Scanner",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["text"],
                "properties": {
                    "text": {"type": "string"},
                    "delim": {"type": "integer"},
                    "tier": {"type": "string", "enum": ["auto", "python", "rust_neon", "rust_scalar"]},
                    "normalize": {"type": "boolean"},
                },
            },
        },
    ]


def _v3_envelope_tool_definitions() -> list[Dict[str, Any]]:
    return [
        {
            "name": "kintsugi_read_with_context",
            "description": (
                "Read a source file alongside its Kintsugi v3.0 `ContextEnvelope` (bound `source_digest`, "
                "symbol-scoped invariant capsules, typed obligation warnings, and optional Low-Tier Model Failure Lexicon)."
            ),
            "annotations": {
                "title": "Read File With Kintsugi v3 ContextEnvelope",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["file_path"],
                "properties": {
                    "file_path": {"type": "string", "description": "Path to source file to read with JIT envelope"},
                    "low_tier": {"type": "boolean", "default": True, "description": "Include matched Low-Tier Model Failure Lexicon entries"},
                    "max_tokens": {"type": "integer", "default": 320, "description": "Strict token cap for compact context"},
                    "telemetry_store": {
                        "type": "string",
                        "description": "Optional DeliveryTelemetry/1 JSON store path forwarded to kintsugi-rs context (--telemetry-store; defaults to <ledger_dir>/delivery_telemetry.json when present)",
                    },
                },
            },
        },
        {
            "name": "kintsugi_low_tier_lexicon",
            "description": (
                "Query the 80-entry Low-Tier Model Failure Lexicon (`LT-001`..`LT-080`) JIT-matched to a target file "
                "or in full (`show_all=true`) so budget/fast models avoid common Python, TS/React, Solidity, Go, Rust & CI traps."
            ),
            "annotations": {
                "title": "Low-Tier Model Failure Lexicon (LT-001..LT-080)",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Optional target source file for JIT symbol-scoped matching"},
                    "show_all": {"type": "boolean", "default": False, "description": "Return the full 80-entry lexicon"},
                    "max_entries": {"type": "integer", "default": 4},
                },
            },
        },
        {
            "name": "kintsugi_delivery_telemetry",
            "description": (
                "Record or inspect Kintsugi v3.0 Delivery Gate Telemetry (`DeliveryTelemetry/1`: honest "
                "`issued -> included_in_input -> patch_bound` tracking & 2-Strike / Dead-Scar Auto-Freeze)."
            ),
            "annotations": {
                "title": "Kintsugi v3 Delivery Gate Telemetry",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["report", "record"], "default": "report"},
                    "store_path": {"type": "string", "description": "Optional telemetry JSON path (defaults to .kintsugi/delivery_telemetry.json)"},
                    "client": {"type": "string", "enum": ["claude_code", "antigravity", "local_cli", "cloud_sandbox"]},
                    "stage": {"type": "string", "enum": ["issued", "included_in_input", "patch_bound"]},
                    "session_id": {"type": "string"},
                    "envelope_id": {"type": "string"},
                    "source_digest": {"type": "string", "default": ""},
                    "patch_digest": {"type": "string", "default": ""},
                    "capsule_ids": {"type": "array", "items": {"type": "string"}},
                    "pitfall_ids": {"type": "array", "items": {"type": "string"}},
                    "estimated_tokens": {"type": "integer", "default": 0},
                    "passed": {"type": "boolean"},
                },
            },
        },
    ]


def _workflow_builder_tool_definitions() -> list[Dict[str, Any]]:
    """Zero-CLI Conversational Workflow Builder tools for non-technical users across any industry."""
    return [
        {
            "name": "kintsugi_workflow_intake_guide",
            "description": (
                "Zero-CLI Conversational Onboarding Guide for ANY industry (accounting, audit, HR, sales, "
                "operations, legal, general). Call whenever a user asks how to create a new workflow. "
                "Returns a plain-language checklist requesting: workflow name, sample Input files, past "
                "completed Output or blank Template, special rules/exceptions, and privacy preferences. "
                "NEVER ask end-users to run terminal commands."
            ),
            "annotations": {
                "title": "Zero-CLI Workflow Onboarding Guide (Any Industry)",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "industry": {
                        "type": "string",
                        "enum": ["general", "accounting", "audit", "hr", "sales", "operations", "legal"],
                        "default": "general",
                    },
                    "language": {"type": "string", "enum": ["vi", "en"], "default": "vi"},
                },
            },
        },
        {
            "name": "kintsugi_workflow_intake_check",
            "description": (
                "FAIL-CLOSED Missing-Data Intake & Auto-Discovery Gate. Call whenever a user drops a folder "
                "or files to build a custom workflow. Inspects all files offline and STOPS immediately "
                "(`agent_must_stop_and_ask=true`) if ANY required material is missing or ambiguous "
                "(missing inputs, missing output/template, unextracted images/PDFs, blank template needing "
                "rules, multiple ambiguous outputs, missing join key, unexplained dropped rows/columns, or "
                "backtest < 100%). NEVER guesses or auto-processes incomplete data. When complete, returns "
                "`READY_FOR_USER_CONFIRMATION` + plain-language `human_summary_report` to show the user."
            ),
            "annotations": {
                "title": "Fail-Closed Workflow Intake Check & Reverse-Engineering",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "description": "Workflow slug (e.g. vat-thang, payroll-monthly, sales-reconcile)"},
                    "folder": {"type": "string", "description": "Folder containing user-dropped files"},
                    "files": {"type": "array", "items": {"type": "string"}, "description": "Optional list of individual file paths"},
                    "output_file": {"type": "string", "description": "Optional explicit historical output or template path"},
                    "primary_input_file": {"type": "string", "description": "Optional explicit primary input path"},
                    "title": {"type": "string", "default": ""},
                    "domain": {"type": "string", "default": "general"},
                    "scale_money": {"type": "boolean", "default": False},
                    "locale_number_format": {"type": "string", "enum": ["auto", "vn_eu", "us"], "default": "auto", "description": "Explicit decimal/thousands format (`vn_eu` for 1.234,56; `us` for 1,234.56; or `auto`)"},
                    "ignore_media_files": {"type": "boolean", "default": False, "description": "Set true ONLY after user confirms images/PDFs are reference-only and safe to skip"},
                    "extract_media_local": {"type": "boolean", "default": False, "description": "Set true to run 100% offline local PDF text / OS Vision OCR extraction into 0600 staging for human review"},
                    "ignore_aux_files": {"type": "boolean", "default": False, "description": "Set true ONLY after user confirms auxiliary .docx/.txt files can be skipped"},
                    "language": {"type": "string", "enum": ["vi", "en"], "default": "vi"},
                    "workflows_root": {"type": "string", "default": "workflows"},
                },
            },
        },
        {
            "name": "kintsugi_workflow_customize",
            "description": (
                "Apply user-requested customizations (natural-language edits translated to rule/template/privacy "
                "changes) to a draft workflow blueprint and immediately re-run historical backtest."
            ),
            "annotations": {
                "title": "Customize Draft Workflow Blueprint",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {"type": "string"},
                    "patch": {"type": "object", "description": "Deep-merged blueprint patch (e.g. privacy_policy, template_contract)"},
                    "add_filter_rule": {"type": "object"},
                    "add_mapping_rule": {"type": "object"},
                    "add_business_scar": {"type": "object"},
                    "remove_rule_ids": {"type": "array", "items": {"type": "string"}},
                    "resolve_questions": {"type": "boolean", "default": False},
                    "workflows_root": {"type": "string", "default": "workflows"},
                },
            },
        },
        {
            "name": "kintsugi_workflow_confirm",
            "description": (
                "Fail-Closed 3-Tier Confirmation & Packaging Gate with Verify-Only Public-Key Human-Approval Lock & "
                "Schema-Allowlisted DLP ZIP. Requires a single-use `challenge_id` + `approval_token` signed "
                "strictly outside MCP by the human owner's private key (LLM self-approval and MCP signing are forbidden!). "
                "`staging_replay` locks rules for blind Holdout testing; `production` requires a passed owner-sealed "
                "Holdout receipt (`HLD-*`) matching BOTH exact `blueprint_sha256` AND live `effective_rules_sha256`; "
                "`unverified_template_only` is strictly for blank templates."
            ),
            "annotations": {
                "title": "Confirm & Package Workflow (Verify-Only Public-Key Owner Approval)",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["name", "approved", "expected_blueprint_sha256", "approved_by", "challenge_id", "approval_token"],
                "properties": {
                    "name": {"type": "string"},
                    "approved": {"type": "boolean", "description": "MUST be true only after explicit human owner confirmation"},
                    "expected_blueprint_sha256": {"type": "string", "description": "REQUIRED SHA-256 digest of the exact draft blueprint reviewed"},
                    "export_mode": {
                        "type": "string",
                        "enum": ["staging_replay", "production", "unverified_template_only"],
                        "default": "staging_replay",
                        "description": "'staging_replay' for blind Holdout prep; 'production' ONLY after Holdout passed; 'unverified_template_only' strictly for blank templates",
                    },
                    "approved_by": {"type": "string", "description": "Authenticated human owner/reviewer identity (never AI/bot)"},
                    "challenge_id": {"type": "string", "description": "Single-use SQLite approval challenge ID bound to this digest & mode"},
                    "approval_token": {"type": "string", "description": "Asymmetric Ed25519 human approval signature minted outside MCP by the owner's private key"},
                    "package": {"type": "boolean", "default": True},
                    "out_zip": {"type": "string"},
                    "workflows_root": {"type": "string", "default": "workflows"},
                },
            },
        },
        {
            "name": "kintsugi_workflow_run",
            "description": (
                "Execute a confirmed workflow offline (`run_mode='preview'` or owner-signed `'finalize'`) on "
                "new period files (`period='2026-11'`, `'2026-Q4'`, etc.) with strict missing/empty/wrong-period "
                "secondary-source guards, 0600 Privacy Vault, exact Decimal rules, live Excel =SUM(), atomic "
                "crash-safe publication bundle, and optional blind Holdout verification (REQUIRES owner-signed "
                "`holdout_oracle_envelope`; unsealed `holdout_expected_file` is rejected fail-closed!). "
                "Chat outputs are automatically redacted."
            ),
            "annotations": {
                "title": "Run Workflow Preview, Finalize Period Close, or Verify Owner-Sealed Blind Holdout",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": False,
                "openWorldHint": False,
            },
            "inputSchema": {
                "type": "object",
                "required": ["name", "inputs", "out_dir"],
                "properties": {
                    "name": {"type": "string"},
                    "inputs": {"type": "object", "description": "Map of logical role (primary_input, secondary_input_1) -> file_path"},
                    "out_dir": {"type": "string"},
                    "period": {"type": "string", "description": "Dynamic target period (e.g. '2026-11', '2026-Q4', '2026', '2026-11-01..2026-11-30')"},
                    "locale_number_format": {"type": "string", "enum": ["auto", "vn_eu", "us"]},
                    "run_mode": {"type": "string", "enum": ["preview", "finalize"], "default": "preview"},
                    "expected_run_digest": {"type": "string", "description": "Required when run_mode='finalize'"},
                    "challenge_id": {"type": "string", "description": "Required when run_mode='finalize'"},
                    "approval_token": {"type": "string", "description": "Owner-signed asymmetric Ed25519 approval token required when run_mode='finalize'"},
                    "approved_by": {"type": "string", "description": "Human approver required when run_mode='finalize'"},
                    "scale_money": {"type": "boolean"},
                    "ai_classifications_file": {"type": "string"},
                    "strict_truth_gate": {"type": "boolean", "default": False},
                    "holdout_expected_file": {"type": "string", "description": "Independent Gold Output file for blind Holdout (REQUIRES `holdout_oracle_envelope`)"},
                    "holdout_oracle_envelope": {
                        "oneOf": [{"type": "object"}, {"type": "string"}],
                        "description": "Owner-signed holdout oracle envelope (JSON object or file path) REQUIRED for blind cross-period Holdout verification",
                    },
                    "workflows_root": {"type": "string", "default": "workflows"},
                },
            },
        },
    ]


class KintsugiMCPServer:
    """Line-delimited JSON-RPC 2.0 MCP server over stdio."""

    def __init__(
        self,
        ledger_path: Path | str = ".kintsugi/scars.json",
        *,
        profile: str = "default",
        attestation_authority: Optional[Any] = None,
        authority_key_file: Optional[Union[str, Path]] = None,
        workspace_root: Optional[Union[str, Path]] = None,
        workflows_root: Optional[Union[str, Path]] = None,
        owner_public_key_path: Optional[Union[str, Path]] = None,
        owner_public_key_hex: Optional[str] = None,
    ) -> None:
        self._ledger_path = ledger_path
        self.profile = str(profile or "default").lower()
        self._ledger: Optional[ScarLedger] = None
        if self.profile != "workflow":
            ledger = ScarLedger(ledger_path, ensure_builtin_crs=True)
            if not ledger.all():
                ledger.bootstrap_starter_pack()
            self._ledger = ledger
        self._session_hit_telemetry: Dict[str, int] = {}
        self._attestation_authority: Optional[Any] = None
        self._authority_key_file: Optional[Path] = None
        wf_root_arg = str(workflows_root).strip() if workflows_root is not None else ""
        env_wf_root = os.environ.get("KINTSUGI_WORKFLOWS_ROOT", "").strip()
        self._workflows_root: Optional[Path] = (
            Path(wf_root_arg).resolve()
            if wf_root_arg
            else (Path(env_wf_root).resolve() if env_wf_root else None)
        )
        pub_path_arg = str(owner_public_key_path).strip() if owner_public_key_path is not None else ""
        env_pub_path = os.environ.get("KINTSUGI_OWNER_PUBLIC_KEY_FILE", "").strip()
        env_pub_hex = os.environ.get("KINTSUGI_OWNER_PUBLIC_KEY_HEX", "").strip()
        self._owner_public_key_path: Optional[Path] = (
            Path(pub_path_arg).resolve()
            if pub_path_arg
            else (Path(env_pub_path).resolve() if env_pub_path else None)
        )
        self._owner_public_key_hex: Optional[str] = (
            str(owner_public_key_hex or "").strip() or env_pub_hex or None
        )

        if attestation_authority is not None and authority_key_file is not None:
            raise ValueError(
                "CONFLICTING_ATTESTATION_AUTHORITY: pass either attestation_authority or authority_key_file, not both."
            )
        if attestation_authority is not None:
            from kintsugi.capability.tool_registry import AttestationAuthority

            if not isinstance(attestation_authority, AttestationAuthority):
                raise ValueError(
                    "INVALID_ATTESTATION_AUTHORITY: expected AttestationAuthority instance."
                )
            self._attestation_authority = attestation_authority
        elif authority_key_file is not None:
            from kintsugi.capability.tool_registry import AttestationAuthority

            ws_root: Optional[Path] = None
            if workspace_root is not None:
                if isinstance(workspace_root, Path):
                    ws_root = workspace_root.resolve()
                elif isinstance(workspace_root, str) and workspace_root.strip():
                    ws_root = Path(workspace_root).resolve()
                else:
                    raise ValueError("INVALID_WORKSPACE_ROOT: expected non-empty str or Path.")
            self._attestation_authority = AttestationAuthority.from_key_file(
                authority_key_file,
                workspace_root=ws_root,
            )
            self._authority_key_file = Path(authority_key_file).resolve()

    @property
    def ledger(self) -> ScarLedger:
        if self._ledger is None:
            ledger = ScarLedger(self._ledger_path, ensure_builtin_crs=True)
            if not ledger.all():
                ledger.bootstrap_starter_pack()
            self._ledger = ledger
        return self._ledger

    @ledger.setter
    def ledger(self, value: ScarLedger) -> None:
        self._ledger = value

    def active_tools(self) -> list[Dict[str, Any]]:
        if self.profile == "workflow":
            return list(_workflow_builder_tool_definitions())
        tools = list(_tool_definitions())
        if self.profile in {"nextgen", "coding", "build3", "cognitive", "v3", "full"}:
            from kintsugi.mcp_nextgen import (
                nextgen_build2_tool_definitions,
                nextgen_build3_tool_definitions,
            )

            tools.extend(_nextgen_tool_definitions())
            tools.extend(nextgen_build2_tool_definitions())
            if self.profile in {"build3", "cognitive", "v3", "full"}:
                tools.extend(nextgen_build3_tool_definitions())
            if self.profile in {"v3", "full"}:
                tools.extend(_v3_envelope_tool_definitions())
        if self.profile == "full":
            tools.extend(_workflow_builder_tool_definitions())
        return tools

    def _allowed_prompt_names(self) -> set[str]:
        if self.profile == "workflow":
            return {"kintsugi-create-workflow"}
        names = {"kintsugi-audit-code", "kintsugi-evolve-scar", "kintsugi-integrate-harness"}
        if self.profile == "full":
            names.add("kintsugi-create-workflow")
        return names

    def handle_request(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}

        # Notifications do not receive JSON-RPC responses
        if msg_id is None:
            return None

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {},
                            "resources": {},
                            "prompts": {},
                        },
                        "serverInfo": {
                            "name": "kintsugi-harness",
                            "version": __version__,
                        },
                    },
                }

            if method == "ping":
                return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"tools": self.active_tools()},
                }

            if method == "resources/list":
                if self.profile == "workflow":
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"resources": []},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "resources": [
                            {
                                "uri": "kintsugi://ledger/scars",
                                "name": "Verified Kintsugi Golden Scars Ledger",
                                "description": "All verified AST + regex Golden Scars (❌ Anti-Pattern vs ✅ Verified Fix).",
                                "mimeType": "application/json",
                            },
                            {
                                "uri": "kintsugi://posture/summary",
                                "name": "Kintsugi Posture & Token Savings Summary",
                                "description": "Current ledger posture, version, and KMI/1 token compression metrics.",
                                "mimeType": "application/json",
                            },
                        ]
                    },
                }

            if method == "resources/read":
                uri = str(params.get("uri") or "kintsugi://posture/summary")
                if self.profile == "workflow":
                    raise PermissionError(
                        f"RESOURCE_NOT_ENABLED_IN_PROFILE: '{uri}' is disabled in MCP profile='{self.profile}'"
                    )
                if uri == "kintsugi://ledger/scars":
                    payload = {"count": len(self.ledger.all()), "scars": [s.to_dict() for s in self.ledger.all()]}
                else:
                    payload = {
                        "version": __version__,
                        "license": "Apache-2.0",
                        "scars_count": len(self.ledger.all()),
                        "kmi_token_savings_pct": 94.0,
                        "starter_kmi_token_savings_pct": 93.8,
                        "domain_kmi_token_savings_pct": 99.95,
                        "rust_pretool_latency_us": 16.2,
                        "domain_shards": {
                            k: v["doc_path"] for k, v in DOMAIN_SHARD_REGISTRY.items()
                        },
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": json.dumps(payload, indent=2, ensure_ascii=False),
                            }
                        ]
                    },
                }

            if method == "resources/templates/list":
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"resourceTemplates": []},
                }

            if method == "prompts/list":
                workflow_prompt = {
                    "name": "kintsugi-create-workflow",
                    "description": "Zero-CLI conversational workflow builder for ANY industry (asks for inputs/output/template, stops fail-closed on missing data, confirms before packaging).",
                    "arguments": [
                        {
                            "name": "industry",
                            "description": "Industry or domain (general, accounting, audit, hr, sales, operations, legal)",
                            "required": False,
                        },
                        {
                            "name": "language",
                            "description": "Preferred user language (vi or en)",
                            "required": False,
                        },
                    ],
                }
                if self.profile == "workflow":
                    prompts = [workflow_prompt]
                else:
                    prompts = [
                        {
                            "name": "kintsugi-audit-code",
                            "description": "Audit a code file or snippet against Kintsugi Golden Scars and @LOGIC/2 state-machine invariants.",
                            "arguments": [
                                {
                                    "name": "file_path",
                                    "description": "Path to the file to audit",
                                    "required": True,
                                }
                            ],
                        },
                        {
                            "name": "kintsugi-evolve-scar",
                            "description": "Evolve a runtime failure or bug traceback into a self-verified Golden Scar and domain-routed KMI/1 shard.",
                            "arguments": [
                                {
                                    "name": "error_summary",
                                    "description": "Concise summary of the runtime failure or security bug",
                                    "required": True,
                                },
                                {
                                    "name": "raw_trace",
                                    "description": "Stack trace or offending code snippet",
                                    "required": False,
                                },
                            ],
                        },
                    ]
                    if self.profile == "full":
                        prompts.append(workflow_prompt)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"prompts": prompts},
                }

            if method == "prompts/get":
                raw_pname = params.get("name")
                default_pname = "kintsugi-create-workflow" if self.profile == "workflow" else "kintsugi-audit-code"
                pname = str(raw_pname) if raw_pname is not None else default_pname
                if pname not in self._allowed_prompt_names():
                    raise PermissionError(
                        f"PROMPT_NOT_ENABLED_IN_PROFILE: '{pname}' is disabled in MCP profile='{self.profile}'"
                    )
                pargs = params.get("arguments") or {}
                if pname == "kintsugi-create-workflow":
                    ind = str(pargs.get("industry") or "general")
                    lang = str(pargs.get("language") or "vi")
                    prompt_text = (
                        f"Call `kintsugi_workflow_intake_guide` with `industry='{ind}'` and `language='{lang}'`. "
                        "NEVER ask the user to type terminal commands. Ask in plain language for sample Input files, "
                        "a past Output or blank Template, and any special rules/privacy needs. Once they drop files, "
                        "call `kintsugi_workflow_intake_check` and STOP immediately if `agent_must_stop_and_ask` is true."
                    )
                elif pname == "kintsugi-evolve-scar":
                    err_sum = str(pargs.get("error_summary") or "Runtime failure")
                    trace_txt = str(pargs.get("raw_trace") or "")
                    prompt_text = (
                        f"Call `kintsugi_record_failure` with `error_summary='{err_sum}'` and `raw_trace='{trace_txt}'` "
                        "to synthesize a self-verified Golden Scar (`scan(bad) >= 1` and `scan(good) == 0`), "
                        "then call `kintsugi_compile_skills` to update the KMI/1 wire index."
                    )
                elif pname == "kintsugi-integrate-harness":
                    ws = str(pargs.get("workspace_root") or ".")
                    prompt_text = (
                        f"Call `kintsugi_integrate_harness` with `action='discover'` and `workspace_root='{ws}'` "
                        "to inspect existing `.cursorrules`, `CLAUDE.md`, and `AGENTS.md` files, verify SAT+DL "
                        "rule consistency, and report the token compression ratio."
                    )
                else:
                    fp = str(pargs.get("file_path") or "src/")
                    prompt_text = (
                        f"Call `kintsugi_scan_code` on `{fp}` and `kintsugi_verify_logic` to check for "
                        "security anti-patterns and state-machine contradictions."
                    )
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "description": f"Kintsugi workflow prompt: {pname}",
                        "messages": [
                            {
                                "role": "user",
                                "content": {"type": "text", "text": prompt_text},
                            }
                        ],
                    },
                }

            if method == "tools/call":
                tool_name = params.get("name")
                args = params.get("arguments") or {}
                output = self._dispatch_tool(str(tool_name), args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(output, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": False,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except Exception as exc:  # noqa: BLE001 - JSON-RPC boundary returns structured MCP tool error
            err_msg = str(exc)
            req_tool_name = (
                str(params.get("name") or "")
                if isinstance(params, dict) and method == "tools/call"
                else ""
            )
            if self.profile == "workflow" or req_tool_name.startswith("kintsugi_workflow_"):
                err_msg = _scrub_host_paths_for_chat(err_msg)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {err_msg}"}],
                    "isError": True,
                },
            }

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_tools = {t["name"] for t in self.active_tools()}
        if name not in allowed_tools:
            raise PermissionError(
                f"TOOL_NOT_ENABLED_IN_PROFILE: '{name}' is disabled in MCP profile='{self.profile}'"
            )
        if name == "kintsugi_scan_code":
            scanner = KintsugiScanner(self.ledger.all())
            code = args.get("code")
            fpath = str(args.get("file_path") or "<snippet.py>")
            lang = args.get("language")
            if code is not None:
                findings = scanner.scan_text(str(code), file_path=fpath, language=lang)
                for f in findings:
                    self._session_hit_telemetry[f.scar_id] = self._session_hit_telemetry.get(f.scar_id, 0) + 1
                return {
                    "passed": len(findings) == 0,
                    "findings_count": len(findings),
                    "findings": [f.to_dict() for f in findings],
                }
            report = scanner.scan_path(fpath)
            for f in report.findings:
                self._session_hit_telemetry[f.scar_id] = self._session_hit_telemetry.get(f.scar_id, 0) + 1
            return report.to_dict()

        if name == "kintsugi_list_scars":
            sev = Severity(args["min_severity"].upper()) if args.get("min_severity") else None
            scars = self.ledger.list_scars(
                language=args.get("language"),
                tag=args.get("tag"),
                min_severity=sev,
            )
            domain_arg = args.get("domain")
            if domain_arg:
                partitioned = partition_by_domain(scars)
                from kintsugi.compressor import normalize_domain_key

                dom_key = normalize_domain_key(str(domain_arg))
                dom_scars = partitioned.get(dom_key, [])
                return {
                    "domain": dom_key,
                    "doc_path": DOMAIN_SHARD_REGISTRY[dom_key]["doc_path"],
                    "count": len(dom_scars),
                    "domain_kmi_pack": render_domain_kmi_pack(scars, domain=dom_key),
                    "scars": [s.to_dict() for s in dom_scars],
                }
            return {"count": len(scars), "scars": [s.to_dict() for s in scars]}

        if name == "kintsugi_record_failure":
            ws_root = str(args.get("workspace_root") or ".")
            trace = FailureTrace(
                source="mcp",
                error_summary=str(args["error_summary"]),
                raw_trace=str(args["raw_trace"]),
                language=str(args.get("language") or "python"),
                offending_snippet=str(args.get("offending_snippet") or ""),
                fixed_snippet=str(args.get("fixed_snippet") or ""),
            )
            council = EvolutionCouncil(workspace_root=ws_root)
            if args.get("co_run") or args.get("free_runners") is not None or args.get("paid_council"):
                scar, co_rep = council.evolve_with_co_runners(
                    trace,
                    scar_id=self.ledger.next_id(),
                    num_free_runners=args.get("free_runners"),
                    include_paid_council=bool(args.get("paid_council", False)),
                )
                is_new, stored = self.ledger.upsert(scar)
                self.ledger.save()
                return {
                    "is_new": is_new,
                    "verification": co_rep["kmi_corun_wire"],
                    "scar": stored.to_dict(),
                    "co_execution_report": co_rep,
                }
            scar, check_msg = council.evolve(trace, scar_id=self.ledger.next_id())
            is_new, stored = self.ledger.upsert(scar)
            self.ledger.save()
            return {
                "is_new": is_new,
                "verification": check_msg,
                "scar": stored.to_dict(),
            }

        if name == "kintsugi_compile_skills":
            root = str(args.get("workspace_root") or ".")
            targets = args.get("targets") or ["skills", "claude", "agents", "cursor"]
            compiler = SkillCompiler(self.ledger.all())
            written = compiler.compile_all(root, targets=targets)
            return {"compiled_files": [str(p) for p in written]}

        if name == "kintsugi_multi_model_guide":
            root = str(args.get("workspace_root") or ".")
            question = str(args.get("question") or "")
            return answer_user_multi_model_question(question=question, workspace_root=root)

        if name == "kintsugi_compact_context":
            root = str(args.get("workspace_root") or ".")
            max_tok = int(args.get("max_tokens") or 128000)
            compactor = ConversationCompactor(root, max_context_tokens=max_tok)
            raw_conv = args.get("raw_conversation")
            if raw_conv is not None and str(raw_conv).strip():
                return compactor.compact_text(
                    str(raw_conv),
                    source_label="<mcp_inline>",
                    persist=True,
                    inject_agents_md=bool(args.get("inject_agents_md", False)),
                    co_run=bool(args.get("co_run", False)),
                )
            return compactor.compact_from_source(
                explicit_path=args.get("transcript_path"),
                persist=True,
                inject_agents_md=bool(args.get("inject_agents_md", False)),
                co_run=bool(args.get("co_run", False)),
            )

        if name == "kintsugi_integrate_harness":
            from kintsugi.integrator import UniversalHarnessIntegrator

            root = Path(str(args.get("workspace_root") or ".")).resolve()
            action = str(args.get("action") or "discover").lower()
            integrator = UniversalHarnessIntegrator(root)
            if action == "discover":
                return integrator.discover_harnesses(root)
            if action == "status":
                return integrator.list_integrated_harnesses()
            if action == "check_conflicts":
                src = args.get("source_path") or root
                return integrator.ingest_and_analyze(Path(str(src)))
            if action == "eject":
                hid = str(args.get("harness_id") or "")
                return integrator.eject_harness(hid)
            src = args.get("source_path") or root
            return integrator.mount_harness(Path(str(src)))

        if name == "kintsugi_verify_logic":
            from kintsugi.logic import LoginAuthLogicVerifier, run_logical_reasoning_benchmark

            code_snippet = str(args.get("code") or "").strip()
            has_explicit_self_test = "self_test" in args
            run_self_test = bool(args.get("self_test", True)) if (has_explicit_self_test or not code_snippet) else False
            result: Dict[str, Any] = {}
            if run_self_test:
                result["self_test"] = run_logical_reasoning_benchmark()
            if code_snippet:
                code_sha256 = hashlib.sha256(code_snippet.encode("utf-8")).hexdigest()[:16]
                scanner = KintsugiScanner(self.ledger.all(), allow_inline_ignores=False)
                scan_findings = scanner.scan_text(code_snippet, file_path="<verify_logic_snippet.py>")
                auth_issues: List[Dict[str, Any]] = []

                # AST + static auth/state-machine inspection of caller-supplied code (`KH-MCP-002`)
                try:
                    tree = ast.parse(code_snippet)
                except SyntaxError:
                    tree = None

                sensitive_id_re = re.compile(r"(?:otp|token|secret|signature|sig|mac|digest|api_key|apikey|password|passwd|pin)", re.I)
                if tree is not None:
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                            names_in_cmp: List[str] = []
                            for side in [node.left] + list(node.comparators):
                                if isinstance(side, ast.Name):
                                    names_in_cmp.append(side.id)
                                elif isinstance(side, ast.Attribute):
                                    names_in_cmp.append(side.attr)
                            if any(sensitive_id_re.search(nm) for nm in names_in_cmp):
                                auth_issues.append(
                                    {
                                        "rule": "AUTH-TIMING-001",
                                        "severity": "HIGH",
                                        "line": getattr(node, "lineno", 1),
                                        "detail": f"Non-constant-time `==`/`!=` comparison on sensitive secret/OTP identifier ({', '.join(names_in_cmp)}); use `hmac.compare_digest`.",
                                    }
                                )
                        elif isinstance(node, ast.Assign):
                            for tgt in node.targets:
                                if isinstance(tgt, ast.Name) and tgt.id.lower() in {"allow_unchecked", "skip_auth", "bypass_auth", "disable_verify"}:
                                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                                        auth_issues.append(
                                            {
                                                "rule": "AUTH-BYPASS-002",
                                                "severity": "CRITICAL",
                                                "line": getattr(node, "lineno", 1),
                                                "detail": f"Auth verification bypass flag `{tgt.id} = True` detected.",
                                            }
                                        )

                findings_dicts = [f.to_dict() for f in scan_findings]
                passed = len(findings_dicts) == 0 and len(auth_issues) == 0
                result["code_analysis"] = {
                    "analyzed": True,
                    "code_sha256": code_sha256,
                    "passed": passed,
                    "verdict": "PASS" if passed else "FAIL",
                    "findings_count": len(findings_dicts) + len(auth_issues),
                    "scanner_findings": findings_dicts,
                    "auth_state_machine_issues": auth_issues,
                }
                result["login_audit"] = {
                    "ok": True,
                    "code_sha256": code_sha256,
                    "passed": passed,
                    "verdict": result["code_analysis"]["verdict"],
                    "findings_count": result["code_analysis"]["findings_count"],
                    "scanner_findings": findings_dicts,
                    "auth_state_machine_issues": auth_issues,
                    "reference_suite": LoginAuthLogicVerifier().verify_login_security_suite(),
                }
            return result

        if name == "kintsugi_cinema_produce":
            from kintsugi.cinema import (
                CinemaEvolutionEngine,
                ComponentVideoQAVerifier,
                OpenMontagePackageManager,
                build_demo_flawed_openmontage_manifest,
            )

            root = Path(str(args.get("workspace_root") or ".")).resolve()
            style_mode = str(args.get("style_mode") or "live_action")
            provider = str(args.get("provider") or "veo")
            pull_remote = bool(args.get("pull_remote_openmontage", False))
            manifest_obj = args.get("manifest") or build_demo_flawed_openmontage_manifest()

            pkg_meta = OpenMontagePackageManager(root).ensure_openmontage_installed(
                auto_pull_remote=pull_remote
            )
            evo = CinemaEvolutionEngine(root)
            if bool(args.get("auto_heal", True)):
                healed, evo_rep = evo.auto_heal_and_evolve_manifest(
                    manifest_obj,
                    style_mode=style_mode,
                    provider=provider,
                )
                qa_rep = ComponentVideoQAVerifier().verify_production_manifest_and_clips(
                    healed,
                    style_mode=style_mode,
                )
                return {
                    "ok": qa_rep["ok"],
                    "openmontage_package": pkg_meta,
                    "evolution_report": evo_rep,
                    "qa_report": qa_rep,
                }
            qa_rep = ComponentVideoQAVerifier().verify_production_manifest_and_clips(
                manifest_obj,
                style_mode=style_mode,
            )
            return {
                "ok": qa_rep["ok"],
                "openmontage_package": pkg_meta,
                "qa_report": qa_rep,
            }

        if self.profile in {"workflow", "full"} and name.startswith("kintsugi_workflow_"):
            from kintsugi.workflow_base.discovery import (
                confirm_and_package_blueprint,
                customize_blueprint,
            )
            from kintsugi.workflow_base.intake import (
                assess_workflow_intake,
                workflow_onboarding_guide,
            )
            from kintsugi.workflow_base.store import run_workflow, verify_holdout_period

            if self._workflows_root is not None:
                raw_req_root = args.get("workflows_root")
                if raw_req_root is not None and str(raw_req_root).strip():
                    req_root = Path(str(raw_req_root)).resolve()
                    if req_root != self._workflows_root:
                        raise PermissionError(
                            "MCP_CALLER_CANNOT_OVERRIDE_WORKFLOWS_ROOT: workflows_root is pinned at MCP server startup."
                        )
                wf_root = self._workflows_root
            else:
                wf_root = Path(str(args.get("workflows_root") or "workflows")).resolve()

            env_pub_path_live = os.environ.get("KINTSUGI_OWNER_PUBLIC_KEY_FILE", "").strip()
            env_pub_hex_live = os.environ.get("KINTSUGI_OWNER_PUBLIC_KEY_HEX", "").strip()
            eff_pub_path = self._owner_public_key_path or (
                Path(env_pub_path_live).resolve() if env_pub_path_live else None
            )
            eff_pub_hex = self._owner_public_key_hex or (env_pub_hex_live or None)
            has_pinned_pubkey = (eff_pub_path is not None) or bool(eff_pub_hex)

            def _require_mcp_trust_anchor() -> None:
                if not has_pinned_pubkey and self._workflows_root is None:
                    raise PermissionError(
                        "MCP_TRUST_ANCHOR_REQUIRED: default MCP server refuses caller-supplied workflows_root "
                        "as an Ed25519 verification trust anchor; pin --owner-public-key / "
                        "KINTSUGI_OWNER_PUBLIC_KEY_FILE and/or --workflows-root / KINTSUGI_WORKFLOWS_ROOT at MCP startup."
                    )
            if name == "kintsugi_workflow_intake_guide":
                return workflow_onboarding_guide(
                    industry=str(args.get("industry") or "general"),
                    language=str(args.get("language") or "vi"),
                )
            if name == "kintsugi_workflow_intake_check":
                raw_files = args.get("files")
                if raw_files is not None and not isinstance(raw_files, list):
                    raise ValueError("INVALID_FILES_LIST: expected list of file path strings")
                return assess_workflow_intake(
                    wf_root,
                    str(args["name"]),
                    folder=Path(str(args["folder"])) if args.get("folder") else None,
                    files=[Path(str(f)) for f in raw_files] if raw_files else None,
                    title=str(args.get("title") or ""),
                    domain=str(args.get("domain") or "general"),
                    output_file=Path(str(args["output_file"])) if args.get("output_file") else None,
                    primary_input_file=Path(str(args["primary_input_file"])) if args.get("primary_input_file") else None,
                    scale_money=bool(args.get("scale_money", False)),
                    locale_number_format=str(args.get("locale_number_format") or "auto"),
                    ignore_media_files=bool(args.get("ignore_media_files", False)),
                    extract_media_local=bool(args.get("extract_media_local", False)),
                    ignore_aux_files=bool(args.get("ignore_aux_files", False)),
                    language=str(args.get("language") or "vi"),
                    sanitize_for_chat=True,
                )
            if name == "kintsugi_workflow_customize":
                return customize_blueprint(
                    wf_root,
                    str(args["name"]),
                    patch=args.get("patch"),
                    add_filter_rule=args.get("add_filter_rule"),
                    add_mapping_rule=args.get("add_mapping_rule"),
                    add_business_scar=args.get("add_business_scar"),
                    remove_rule_ids=args.get("remove_rule_ids"),
                    resolve_questions=bool(args.get("resolve_questions", False)),
                )
            if name == "kintsugi_workflow_confirm":
                for forbidden_k in ("owner_public_key_path", "owner_public_key_hex", "owner_key_path"):
                    if args.get(forbidden_k) not in (None, ""):
                        raise PermissionError(
                            "MCP_CALLER_CANNOT_OVERRIDE_OWNER_PUBLIC_KEY: owner verification key must be pinned "
                            "at MCP server startup, KINTSUGI_OWNER_PUBLIC_KEY_FILE, or startup-pinned workflows_root."
                        )
                _require_mcp_trust_anchor()
                return confirm_and_package_blueprint(
                    wf_root,
                    str(args["name"]),
                    approved=bool(args.get("approved", False)),
                    expected_blueprint_sha256=str(args.get("expected_blueprint_sha256") or ""),
                    export_mode=str(args.get("export_mode") or "staging_replay"),
                    approved_by=str(args.get("approved_by") or ""),
                    challenge_id=str(args.get("challenge_id") or ""),
                    approval_token=str(args.get("approval_token") or ""),
                    owner_public_key_path=eff_pub_path,
                    owner_public_key_hex=eff_pub_hex,
                    package=bool(args.get("package", True)),
                    out_zip=Path(str(args["out_zip"])) if args.get("out_zip") else None,
                    sanitize_for_chat=True,
                )
            if name == "kintsugi_workflow_run":
                for forbidden_k in ("owner_public_key_path", "owner_public_key_hex", "owner_key_path"):
                    if args.get(forbidden_k) not in (None, ""):
                        raise PermissionError(
                            "MCP_CALLER_CANNOT_OVERRIDE_OWNER_PUBLIC_KEY: owner verification key must be pinned "
                            "at MCP server startup, KINTSUGI_OWNER_PUBLIC_KEY_FILE, or startup-pinned workflows_root."
                        )
                inp_raw = args.get("inputs") or {}
                if not isinstance(inp_raw, dict) or not inp_raw:
                    raise ValueError("INVALID_INPUTS: expected non-empty map of source_name -> file_path")
                inp_paths = {str(k): Path(str(v)) for k, v in inp_raw.items()}
                pub_path = eff_pub_path
                pub_hex = eff_pub_hex
                raw_oracle = args.get("holdout_oracle_envelope")
                if args.get("holdout_expected_file") or raw_oracle is not None:
                    _require_mcp_trust_anchor()
                    if raw_oracle is None or (isinstance(raw_oracle, str) and not raw_oracle.strip()):
                        raise PermissionError(
                            "HOLDOUT_ORACLE_SEAL_REQUIRED: owner-signed `holdout_oracle_envelope` is mandatory "
                            "for blind Holdout verification; unsealed `holdout_expected_file` is rejected fail-closed."
                        )
                    if not args.get("holdout_expected_file"):
                        raise ValueError(
                            "HOLDOUT_EXPECTED_FILE_REQUIRED: provide `holdout_expected_file` alongside `holdout_oracle_envelope`."
                        )
                    period_val = str(args.get("period") or "").strip()
                    if not period_val:
                        raise ValueError(
                            "HOLDOUT_PERIOD_REQUIRED: provide `period` (e.g. '2026-11') when running holdout verification"
                        )
                    oracle_arg: Any = raw_oracle
                    if isinstance(raw_oracle, str) and not raw_oracle.strip().startswith("{"):
                        oracle_arg = Path(raw_oracle)
                    return verify_holdout_period(
                        wf_root,
                        str(args["name"]),
                        inputs=inp_paths,
                        expected_file=Path(str(args["holdout_expected_file"])),
                        out_dir=Path(str(args["out_dir"])),
                        period=period_val,
                        locale_number_format=args.get("locale_number_format"),
                        holdout_oracle_envelope=oracle_arg,
                        owner_public_key_path=pub_path,
                        owner_public_key_hex=pub_hex,
                        expected_rejected_keys=args.get("expected_rejected_keys"),
                        expected_rejection_reasons=args.get("expected_rejection_reasons"),
                        expected_matched_secondary_pairs=args.get("expected_matched_secondary_pairs"),
                        sanitize_for_chat=True,
                    )
                req_run_mode = str(args.get("run_mode") or "preview").strip().lower()
                if req_run_mode == "finalize":
                    _require_mcp_trust_anchor()
                return run_workflow(
                    wf_root,
                    str(args["name"]),
                    inputs=inp_paths,
                    out_dir=Path(str(args["out_dir"])),
                    period=args.get("period"),
                    locale_number_format=args.get("locale_number_format"),
                    scale_money=args.get("scale_money") if "scale_money" in args else None,
                    ai_classifications_file=(
                        Path(str(args["ai_classifications_file"])) if args.get("ai_classifications_file") else None
                    ),
                    strict_truth_gate=bool(args.get("strict_truth_gate", False)),
                    run_mode=str(args.get("run_mode") or "preview"),
                    expected_run_digest=str(args.get("expected_run_digest") or ""),
                    challenge_id=str(args.get("challenge_id") or ""),
                    approval_token=str(args.get("approval_token") or ""),
                    approved_by=str(args.get("approved_by") or ""),
                    owner_public_key_path=pub_path,
                    owner_public_key_hex=pub_hex,
                    sanitize_for_chat=True,
                )

        if self.profile in {"v3", "full"} and name == "kintsugi_delivery_telemetry":
            from kintsugi.evolution.delivery_telemetry import (
                build_telemetry_report as _tel_rep,
                record_telemetry_event as _rec_tel,
            )

            raw_store = args.get("store_path")
            store_p = Path(str(raw_store)) if raw_store else (self.ledger.path.parent / "delivery_telemetry.json")
            raw_action = args.get("action", "report")
            action = "report" if raw_action is None else str(raw_action).strip().lower()
            if action not in {"record", "report"}:
                raise ValueError(f"Unsupported telemetry action: {action!r}")
            if action == "record":
                raw_caps = args.get("capsule_ids")
                if raw_caps is not None and not isinstance(raw_caps, list):
                    raise ValueError("INVALID_CAPSULE_IDS: expected list of strings")
                raw_pits = args.get("pitfall_ids")
                if raw_pits is not None and not isinstance(raw_pits, list):
                    raise ValueError("INVALID_PITFALL_IDS: expected list of strings")
                est_tokens = 0 if args.get("estimated_tokens") is None else args["estimated_tokens"]
                return _rec_tel(
                    store_path=store_p,
                    client=str(args.get("client") or ""),
                    stage=str(args.get("stage") or ""),
                    session_id=str(args.get("session_id") or ""),
                    envelope_id=str(args.get("envelope_id") or ""),
                    source_digest=str(args.get("source_digest") or ""),
                    patch_digest=str(args.get("patch_digest") or ""),
                    capsule_ids=raw_caps if raw_caps is not None else [],
                    pitfall_ids=raw_pits if raw_pits is not None else [],
                    estimated_tokens=est_tokens,
                    passed=args.get("passed") if "passed" in args else None,
                )
            return _tel_rep(store_p)

        if self.profile in {"v3", "full"} and name in {"kintsugi_read_with_context", "kintsugi_low_tier_lexicon"}:
            import shutil as _shutil
            import subprocess as _sp

            env_bin = os.environ.get("KINTSUGI_RS_BIN", "").strip()
            bin_name = "kintsugi-rs.exe" if os.name == "nt" else "kintsugi-rs"
            which_bin = _shutil.which("kintsugi-rs")
            home_dir = Path.home()
            kbin_candidates = [
                *( [Path(env_bin)] if env_bin else [] ),
                Path(__file__).resolve().parents[2] / "target" / "release" / bin_name,
                Path(__file__).resolve().parents[2] / "target" / "debug" / bin_name,
                Path.cwd() / ".kintsugi" / "bin" / bin_name,
                *( [Path(which_bin)] if which_bin else [] ),
                home_dir / ".cargo" / "bin" / bin_name,
                home_dir / ".local" / "bin" / bin_name,
                Path("/opt/homebrew/bin") / bin_name,
                Path("/usr/local/bin") / bin_name,
            ]
            kbin = next((p for p in kbin_candidates if p.is_file()), None)
            if kbin is None:
                raise FileNotFoundError(
                    "kintsugi-rs binary not found for v3 ContextEnvelope tool. "
                    "Install via `cargo install kintsugi-harness`, download a prebuilt binary from GitHub Releases, "
                    "or set KINTSUGI_RS_BIN."
                )

            if name == "kintsugi_read_with_context":
                if "file_path" not in args or args["file_path"] is None:
                    raise ValueError("INVALID_FILE_PATH: file_path is required")
                max_tokens = _parse_positive_int_arg(
                    args, "max_tokens", 320, "INVALID_MAX_TOKENS"
                )
                raw_file_path = args["file_path"]
                fp, raw_bytes_before = _read_regular_file_bytes_secure(
                    raw_file_path, max_bytes=MAX_MCP_READ_BYTES
                )
                cmd = [
                    str(kbin),
                    "context",
                    str(fp),
                    "--format",
                    "json",
                    "--max-tokens",
                    str(max_tokens),
                ]
                if bool(args.get("low_tier", True)):
                    cmd.append("--low-tier")
                raw_telemetry_store = args.get("telemetry_store")
                trimmed_store = ""
                if raw_telemetry_store is not None:
                    if not isinstance(raw_telemetry_store, (str, Path)):
                        raise ValueError("INVALID_TELEMETRY_STORE: expected string path")
                    trimmed_store = str(raw_telemetry_store).strip()
                if trimmed_store:
                    cmd.extend(["--telemetry-store", trimmed_store])
                else:
                    default_telemetry_store = self.ledger.path.parent / "delivery_telemetry.json"
                    if os.path.lexists(str(default_telemetry_store)):
                        cmd.extend(["--telemetry-store", str(default_telemetry_store)])
                env_obj: Optional[Dict[str, Any]] = None
                for _attempt in range(2):
                    if _attempt > 0:
                        fp, raw_bytes_before = _read_regular_file_bytes_secure(
                            raw_file_path, max_bytes=MAX_MCP_READ_BYTES
                        )
                    digest_before = hashlib.sha256(raw_bytes_before).hexdigest()[:16]
                    proc = _sp.run(cmd, capture_output=True, text=True, shell=False, timeout=15)
                    if proc.returncode != 0:
                        raise RuntimeError(f"kintsugi-rs context failed: {proc.stderr or proc.stdout}")
                    cand_env = json.loads(proc.stdout.strip())
                    if cand_env.get("source_digest") == digest_before:
                        env_obj = cand_env
                        break
                if env_obj is None:
                    raise RuntimeError("SNAPSHOT_DIGEST_MISMATCH: file changed during read")
                env_obj["receipt_stage"] = "included_in_input"
                return {
                    "ok": True,
                    "file_path": str(fp),
                    "content": raw_bytes_before.decode("utf-8"),
                    "envelope": env_obj,
                }

            cmd = [str(kbin), "lexicon", "--format", "json"]
            if bool(args.get("show_all", False)) or not args.get("file_path"):
                cmd.append("--all")
            else:
                max_entries = _parse_positive_int_arg(
                    args, "max_entries", 4, "INVALID_MAX_ENTRIES"
                )
                fp, _ = _read_regular_file_bytes_secure(
                    args["file_path"], max_bytes=MAX_MCP_READ_BYTES
                )
                cmd.extend([str(fp), "--max-entries", str(max_entries)])
            proc = _sp.run(cmd, capture_output=True, text=True, shell=False, timeout=15)
            if proc.returncode != 0:
                raise RuntimeError(f"kintsugi-rs lexicon failed: {proc.stderr or proc.stdout}")
            return json.loads(proc.stdout.strip())

        if self.profile in {"nextgen", "coding", "build3", "cognitive", "v3", "full"}:
            if name == "kintsugi_tools_discover":
                from kintsugi.capability import SecurityContext, ToolRegistry

                ws = Path(str(args.get("workspace_root") or ".")).resolve()
                sec_ctx = SecurityContext(workspace_root=str(ws), network_allowed=False)
                reg = ToolRegistry()
                discovered = reg.discover_local(sec_ctx, allowlisted_paths=args.get("allowlisted_paths"))
                return {"ok": True, "discovered_count": len(discovered), "tools": [t.to_dict() for t in discovered]}

            if name == "kintsugi_capability_analyze":
                from kintsugi.capability import CapabilityGapDetector, SecurityContext, ToolRegistry, ToolResolver

                ws = Path(str(args.get("workspace_root") or ".")).resolve()
                sec_ctx = SecurityContext(workspace_root=str(ws), network_allowed=False)
                reg = ToolRegistry()
                reg_path_raw = args.get("registry_path")
                if reg_path_raw:
                    rp = Path(str(reg_path_raw))
                    rp = rp if rp.is_absolute() else (ws / rp)
                    if rp.exists():
                        reg.load(rp)
                goal = {
                    "goal_id": str(args.get("goal_id") or "mcp-goal-001"),
                    "required_capabilities": list(args.get("required_capabilities") or []),
                }
                gap = CapabilityGapDetector().analyze(goal, reg, sec_ctx)
                res = ToolResolver().resolve(gap, reg, sec_ctx)
                return {"ok": res.executable, "capability_gap": gap.to_dict(), "resolution": res.to_dict()}

            if name == "kintsugi_reposcout_impact":
                from kintsugi.tools import RepoScout

                ws = Path(str(args.get("workspace_root") or ".")).resolve()
                scout = RepoScout(ws)
                idx = scout.build()
                out: Dict[str, Any] = {"ok": True, "file_count": len(idx.get("files", {})), "index_digest": idx.get("index_digest")}
                if args.get("changed_files"):
                    out["impact"] = scout.map_changed_files_to_tests(args["changed_files"])
                if args.get("symbol"):
                    out["symbols"] = scout.find_symbol(str(args["symbol"]))
                return out

            if name == "kintsugi_logforge_scan":
                from kintsugi.tools import LogForge

                tier_map = {"python": "python_oracle", "rust_neon": "rust_simd"}
                raw_tier = str(args.get("tier") or "auto")
                res = LogForge().scan_delimiters(
                    str(args.get("text") or "").encode("utf-8"),
                    delim=int(args.get("delim", 10)),
                    tier=tier_map.get(raw_tier, raw_tier),
                    normalize=bool(args.get("normalize", False)),
                )
                return {"ok": True, "result": res.to_dict()}

            from kintsugi.mcp_nextgen import (
                NEXTGEN_BUILD2_TOOL_NAMES,
                NEXTGEN_BUILD3_TOOL_NAMES,
                dispatch_nextgen_build2_mcp_tool,
                dispatch_nextgen_build3_mcp_tool,
            )

            if name in NEXTGEN_BUILD2_TOOL_NAMES:
                return dispatch_nextgen_build2_mcp_tool(name, args)
            if self.profile in {"build3", "cognitive", "v3", "full"} and name in NEXTGEN_BUILD3_TOOL_NAMES:
                if self._authority_key_file is not None and args.get("workspace_root") is not None:
                    ws_req = Path(str(args.get("workspace_root") or ".")).resolve()
                    if self._authority_key_file.is_relative_to(ws_req):
                        raise PermissionError(
                            f"ATTESTATION_KEY_FILE_INSIDE_WORKSPACE: '{self._authority_key_file}' must be outside workspace '{ws_req}'."
                        )
                return dispatch_nextgen_build3_mcp_tool(
                    name,
                    args,
                    authority=self._attestation_authority,
                )

        raise ValueError(f"Unknown MCP tool: {name}")

    def serve_stdio(
        self,
        stdin: TextIO = sys.stdin,
        stdout: TextIO = sys.stdout,
    ) -> None:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                stdout.write(json.dumps(err_resp) + "\n")
                stdout.flush()
                continue
            resp = self.handle_request(msg)
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()


if __name__ == "__main__":
    import argparse as _argparse

    _p = _argparse.ArgumentParser(description="Kintsugi stdio MCP server")
    _p.add_argument("--ledger", default=".kintsugi/scars.json")
    _p.add_argument("--profile", default="default")
    _p.add_argument("--workflows-root", default=None)
    _p.add_argument("--owner-public-key", default=None)
    _p.add_argument("--owner-public-key-hex", default=None)
    _ns = _p.parse_args()
    KintsugiMCPServer(
        _ns.ledger,
        profile=_ns.profile,
        workflows_root=_ns.workflows_root,
        owner_public_key_path=_ns.owner_public_key,
        owner_public_key_hex=_ns.owner_public_key_hex,
    ).serve_stdio()
