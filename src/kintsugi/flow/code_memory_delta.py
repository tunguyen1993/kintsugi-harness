"""Source-bound compact `CodeMemoryDelta/1` builder & fact validator (`kintsugi.flow.code_memory_delta`)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from kintsugi.flow.guards import read_confined_regular_bytes
from kintsugi.runtime.review_sanitizer import defang_control_tokens

CODE_MEMORY_DELTA_SCHEMA = "CodeMemoryDelta/1"
MAX_SYMBOLS_PER_FILE = 40
MAX_FACT_LEN = 220


def _extract_python_symbols(src: str) -> List[str]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    names: List[str] = []
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.append(node.name)
            if len(names) >= MAX_SYMBOLS_PER_FILE:
                break
    return names


def _safe_file_sha256(target_dir: Path, rel_path: str) -> str:
    try:
        _, raw = read_confined_regular_bytes(target_dir, rel_path)
    except (OSError, PermissionError, ValueError):
        return ""
    return hashlib.sha256(raw).hexdigest()


def build_code_memory_delta(
    target_dir: Path | str,
    changed_files: Sequence[str],
    *,
    attempt_id: str,
    facts: Sequence[Mapping[str, Any]] = (),
) -> Dict[str, Any]:
    """Build compact advisory memory delta containing paths, hashes, symbols, and source-bound facts.

    Raw source code is strictly excluded. Every carried fact binds `{path, sha256, attempt}`.
    """
    tdir = Path(target_dir).resolve()
    files_out: List[Dict[str, Any]] = []
    file_hashes: Dict[str, str] = {}
    for raw_rel in sorted(set(str(r).strip().replace("\\", "/") for r in changed_files if str(r).strip())):
        try:
            _, raw_bytes = read_confined_regular_bytes(tdir, raw_rel)
        except (OSError, PermissionError, ValueError):
            continue
        sha = hashlib.sha256(raw_bytes).hexdigest()
        file_hashes[raw_rel] = sha
        symbols: List[str] = []
        if raw_rel.endswith(".py"):
            symbols = _extract_python_symbols(raw_bytes.decode("utf-8", errors="ignore"))
        files_out.append({"path": raw_rel, "sha256": sha, "symbols": symbols})

    bound_facts: List[Dict[str, Any]] = []
    for item in facts:
        if not isinstance(item, Mapping):
            continue
        fact_txt = defang_control_tokens(str(item.get("fact") or "")).strip()[:MAX_FACT_LEN]
        src_obj = item.get("source") if isinstance(item.get("source"), Mapping) else {}
        src_path = str(src_obj.get("path") or item.get("path") or "").strip().replace("\\", "/")
        if not fact_txt or not src_path:
            continue
        src_sha = str(src_obj.get("sha256") or file_hashes.get(src_path) or _safe_file_sha256(tdir, src_path))
        if not src_sha:
            continue
        bound_facts.append(
            {
                "fact": fact_txt,
                "source": {
                    "path": src_path,
                    "sha256": src_sha,
                    "attempt": str(src_obj.get("attempt") or attempt_id),
                },
            }
        )

    return {
        "schema": CODE_MEMORY_DELTA_SCHEMA,
        "attempt_id": str(attempt_id),
        "advisory_only": True,
        "files": files_out,
        "facts": bound_facts,
    }


def filter_valid_facts(
    delta_doc: Mapping[str, Any],
    target_dir: Path | str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Partition carried facts into `(valid_facts, invalidated_facts)` using live source SHA-256."""
    tdir = Path(target_dir).resolve()
    valid: List[Dict[str, Any]] = []
    invalidated: List[Dict[str, Any]] = []
    for item in delta_doc.get("facts", []):
        if not isinstance(item, Mapping):
            continue
        src = item.get("source") if isinstance(item.get("source"), Mapping) else {}
        src_path = str(src.get("path") or "").strip().replace("\\", "/")
        exp_sha = str(src.get("sha256") or "").strip().lower()
        if not src_path or not exp_sha:
            invalidated.append({"fact": item.get("fact", ""), "reason": "MISSING_PROVENANCE"})
            continue
        live_sha = _safe_file_sha256(tdir, src_path)
        if not live_sha:
            invalidated.append({"fact": item.get("fact", ""), "path": src_path, "reason": "SOURCE_MISSING"})
        elif live_sha.lower() != exp_sha:
            invalidated.append({"fact": item.get("fact", ""), "path": src_path, "reason": "SOURCE_DIGEST_CHANGED"})
        else:
            valid.append(dict(item))
    return valid, invalidated
