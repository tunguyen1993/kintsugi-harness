"""Zero-token diagnostic compression (`ZeroTokenDiag/1`), multi-language `CodeFocus/1` & CLI `--brief`."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from kintsugi.compressor import estimate_tokens
from kintsugi.flow.guards import read_confined_regular_bytes
from kintsugi.outbound_dlp import scrub_sensitive_text
from kintsugi.runtime.review_sanitizer import defang_control_tokens

ZERO_TOKEN_DIAG_SCHEMA = "ZeroTokenDiag/1"
CODE_FOCUS_SCHEMA = "CodeFocus/1"

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_NOISE_RE = re.compile(r"(?:^\s*$|^downloading\b|^progress\b|^done in \d|^yarn run\b|^npm notice\b|^\s*at\s+.*node_modules/)", re.IGNORECASE)
_SIGNAL_RE = re.compile(r"(?:\berror\b|\bfailed\b|\bfailure\b|\bexception\b|\bassert(?:ion)?\b|\bpanic\b|\btraceback\b|\btypeerror\b|\bsyntaxerror\b|\bvalueerror\b|\bruntimeerror\b|\bkeyerror\b|:[0-9]+:[0-9]+|\bFAILED\b|\bERROR\b)", re.IGNORECASE)

_LANG_EXT_MAP: Dict[str, str] = {
    ".py": "python",
    ".rs": "rust",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".sol": "solidity",
}

_SYMBOL_PATTERNS: Dict[str, List[Tuple[str, re.Pattern[str]]]] = {
    "rust": [
        ("fn", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")),
        ("struct", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)")),
        ("enum", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)")),
        ("trait", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)")),
    ],
    "javascript": [
        ("function", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)")),
        ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)")),
        ("const", re.compile(r"^\s*export\s+(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=")),
    ],
    "typescript": [
        ("function", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)")),
        ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)")),
        ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)")),
        ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=")),
        ("const", re.compile(r"^\s*export\s+(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=]+)?\s*=")),
    ],
    "go": [
        ("func", re.compile(r"^\s*func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)")),
        ("type", re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b")),
    ],
    "solidity": [
        ("contract", re.compile(r"^\s*(?:abstract\s+)?(?:contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)")),
        ("function", re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)")),
        ("event", re.compile(r"^\s*event\s+([A-Za-z_][A-Za-z0-9_]*)")),
    ],
}


def strip_ansi(text: str) -> str:
    """Strip ANSI terminal color/cursor escape sequences."""
    return _ANSI_RE.sub("", str(text or ""))


_SECRET_ASSIGN_RE = re.compile(r"(?i)\b(password|passwd|secret|api_?key|access_?token|refresh_?token|auth_?token|token)\b(\s*[:=]\s*)([\"']?)([^\s\"',;]{6,})\3")
_LOCAL_USER_PATH_RE = re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+/")
_HIGH_PRIORITY_SIGNAL_RE = re.compile(r"\b(?:AssertionError|FAILED|panicked at|SyntaxError|TypeError|ReferenceError|ValueError|RuntimeError|KeyError)\b")


def compress_diagnostic_output(
    raw_text: str,
    *,
    passed: bool,
    max_pass_tokens: int = 35,
    max_fail_tokens: int = 180,
) -> Dict[str, Any]:
    """Compress diagnostic output with full-text multiline secret redaction and exact combined token cap."""
    budget = max(1, int(max_pass_tokens if passed else max_fail_tokens))
    ansi_free = strip_ansi(raw_text)
    ansi_free = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        ansi_free,
    )
    ansi_free = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED]{m.group(3)}", ansi_free)
    scrubbed_full, _ = scrub_sensitive_text(ansi_free)
    raw_lines = [defang_control_tokens(ln) for ln in scrubbed_full.splitlines()]
    raw_tokens = estimate_tokens(scrubbed_full)

    if passed:
        last_line = ""
        for ln in reversed(raw_lines):
            s = ln.strip()
            if s and not _NOISE_RE.search(s):
                last_line = s[:100]
                break
        summary = last_line or "PASS"
        while estimate_tokens(summary) > budget and summary:
            summary = summary[: max(0, len(summary) - 2)].rstrip()
        return {
            "schema": ZERO_TOKEN_DIAG_SCHEMA,
            "status": "PASS",
            "summary": summary,
            "error_lines": [],
            "raw_tokens": raw_tokens,
            "estimated_tokens": estimate_tokens(summary),
            "truncated": len(raw_lines) > 1 or estimate_tokens(scrubbed_full) > estimate_tokens(summary),
        }

    filtered = [ln.strip()[:220] for ln in raw_lines if ln.strip() and not _NOISE_RE.search(ln)]
    hi_sig = [ln for ln in filtered if _HIGH_PRIORITY_SIGNAL_RE.search(ln)]
    lo_sig = [ln for ln in filtered if _SIGNAL_RE.search(ln) and not _HIGH_PRIORITY_SIGNAL_RE.search(ln)]
    signal = hi_sig + lo_sig
    pool = signal if signal else filtered[-12:]
    truncated = len(filtered) > len(pool)
    chosen: List[str] = []
    used = 0
    for ln in pool:
        cost = estimate_tokens(ln) + 1
        if used + cost > budget:
            truncated = True
            if not chosen:
                chosen.append(ln[: max(24, budget * 3)])
            break
        chosen.append(ln)
        used += cost
    if len(pool) > len(chosen):
        truncated = True
    text_out = "\n".join(chosen)
    while estimate_tokens(text_out) > budget and len(chosen) > 1:
        chosen.pop()
        truncated = True
        text_out = "\n".join(chosen)
    if estimate_tokens(text_out) > budget and chosen:
        while estimate_tokens(chosen[0]) > budget and chosen[0]:
            chosen[0] = chosen[0][: max(0, len(chosen[0]) - 2)].rstrip()
            truncated = True
        text_out = chosen[0]
    summary = chosen[0][:160] if chosen else "FAIL"
    return {
        "schema": ZERO_TOKEN_DIAG_SCHEMA,
        "status": "FAIL",
        "summary": summary,
        "error_lines": chosen,
        "raw_tokens": raw_tokens,
        "estimated_tokens": estimate_tokens(text_out),
        "truncated": truncated,
    }


def _strip_c_comments(src: str) -> str:
    """Strip `/* ... */` and `// ...` comments while preserving line counts."""
    def _keep_newlines(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    no_block = re.sub(r"/\*[\s\S]*?\*/", _keep_newlines, src)
    out_lines: List[str] = []
    for ln in no_block.splitlines():
        if ln.lstrip().startswith("//"):
            out_lines.append("")
        else:
            out_lines.append(ln)
    return "\n".join(out_lines)


def _outline_python(src: str, max_symbols: int) -> Tuple[str, List[Dict[str, Any]]]:
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return "FALLBACK_NO_AST", []
    syms: List[Dict[str, Any]] = []
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            syms.append({"name": node.name, "kind": type(node).__name__, "line": int(getattr(node, "lineno", 0))})
            if len(syms) >= max_symbols:
                break
    return "OK", syms


def _outline_regex(src: str, lang: str, max_symbols: int) -> List[Dict[str, Any]]:
    patterns = _SYMBOL_PATTERNS.get(lang, [])
    if not patterns:
        return []
    clean_src = _strip_c_comments(src)
    syms: List[Dict[str, Any]] = []
    for lineno, line in enumerate(clean_src.splitlines(), start=1):
        for kind, pat in patterns:
            m = pat.match(line)
            if m:
                syms.append({"name": m.group(1), "kind": kind, "line": lineno})
                if len(syms) >= max_symbols:
                    return syms
                break
    return syms


def focus_code_outline(target_dir: Path | str, rel_files: Sequence[str], *, max_symbols: int = 40) -> Dict[str, Any]:
    """Build compact multi-language `CodeFocus/1` outline with SHA-256 and sanitized paths."""
    tdir = Path(target_dir).resolve()
    cap = max(1, min(int(max_symbols), 200))
    entries: List[Dict[str, Any]] = []
    total_src_tokens = 0
    for raw_rel in sorted(set(str(r).strip().replace("\\", "/") for r in rel_files if str(r).strip())):
        safe_rel = _LOCAL_USER_PATH_RE.sub("[LOCAL_PATH]/", defang_control_tokens(raw_rel))[:200]
        try:
            _, raw_bytes = read_confined_regular_bytes(tdir, raw_rel)
        except (OSError, PermissionError, ValueError):
            entries.append({"path": safe_rel, "status": "UNREADABLE", "symbols": []})
            continue
        sha = hashlib.sha256(raw_bytes).hexdigest()
        text = raw_bytes.decode("utf-8", errors="ignore")
        total_src_tokens += estimate_tokens(text)
        lang = _LANG_EXT_MAP.get(Path(raw_rel).suffix.lower(), "text")
        if lang == "python":
            status, syms = _outline_python(text, cap)
        elif lang in _SYMBOL_PATTERNS:
            status, syms = "OK", _outline_regex(text, lang, cap)
        else:
            status, syms = "OUTLINE_UNSUPPORTED", []
        entries.append({
            "path": safe_rel,
            "language": lang,
            "sha256": sha,
            "short_sha": sha[:12],
            "line_count": len(text.splitlines()),
            "status": status,
            "symbols": syms,
        })
    return {
        "schema": CODE_FOCUS_SCHEMA,
        "files": entries,
        "file_count": len(entries),
        "raw_source_tokens": total_src_tokens,
    }


def format_status_brief(status_rep: Mapping[str, Any]) -> Dict[str, Any]:
    """Compact projection of `FlowEngine.get_status` minimizing token overhead."""
    st = status_rep.get("state") if isinstance(status_rep.get("state"), Mapping) else {}
    em = st.get("execution_model") if isinstance(st.get("execution_model"), Mapping) else {}
    return {
        "ok": bool(status_rep.get("ok")),
        "task_id": str(st.get("task_id") or ""),
        "stage": str(st.get("stage") or ""),
        "tier": str(st.get("risk_tier") or ""),
        "lane": str(em.get("lane") or ""),
        "gate_passed": bool(st.get("gate_passed", False)),
        "drifted": bool(status_rep.get("drifted", False)),
        "tree_hash_short": str(status_rep.get("live_tree_hash") or st.get("verified_tree_hash") or "")[:12],
        "attempts": len(st.get("attempts") or ()),
    }


def format_metrics_brief(metrics_rep: Mapping[str, Any]) -> Dict[str, Any]:
    """Compact projection of `FlowEngine.collect_metrics` minimizing token overhead."""
    return {
        "ok": bool(metrics_rep.get("ok")),
        "total": int(metrics_rep.get("total_runs") or 0),
        "delivered": int(metrics_rep.get("delivered_count") or 0),
        "cheap_pass_rate_pct": float(metrics_rep.get("cheap_pass_rate_pct") or 0.0),
        "locked_high": int(metrics_rep.get("locked_high_count") or 0),
        "xfam_verified": int(metrics_rep.get("cross_family_verified_count") or 0),
        "invalid_receipts": int(metrics_rep.get("invalid_receipt_count") or 0),
    }
