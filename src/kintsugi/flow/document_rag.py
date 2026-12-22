"""Pointer-only multi-repo Document RAG (`KintsugiDocumentRAG/1`) with stat-fingerprint cache & scoped pruning."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from kintsugi.flow.guards import read_confined_regular_bytes, utc_now_iso
from kintsugi.flow.types import atomic_write_json, flow_file_lock, read_json_regular
from kintsugi.runtime.review_sanitizer import defang_control_tokens

DOCUMENT_RAG_SCHEMA = "KintsugiDocumentRAG/1"
DOC_POINTER_CAPS: Dict[str, int] = {"T1": 2, "T2": 2, "T3": 3, "T4": 3}
DEFAULT_MAX_DOCS = 360
_DOC_EXTS = frozenset({".md", ".txt"})
_SKIP_DIRS = frozenset({".git", "node_modules", "target", "dist", "build", "__pycache__", ".kintsugi", ".venv", "venv"})
_FORBIDDEN_EXTS = frozenset({".csv", ".tsv", ".xlsx", ".xlsm", ".sql", ".jsonl", ".log", ".pem", ".key", ".p12", ".pfx"})
_HEADING_RE = re.compile(r"^#{1,6}\s+(.{1,120})$")
_TOKEN_RE = re.compile(r"[a-z0-9_]{2,40}")


def _validate_repo_root(path: Path | str) -> Path:
    raw = str(path or "").strip()
    if not raw:
        raise ValueError("EMPTY_REPO_ROOT")
    rp = Path(raw)
    if rp.is_symlink():
        raise PermissionError(f"SYMLINK_REPO_ROOT_FORBIDDEN:{rp}")
    if not rp.is_dir():
        raise FileNotFoundError(f"MISSING_REPO_ROOT:{rp}")
    return rp.resolve(strict=True)


def _stat_tuple(path: Path) -> Tuple[int, int, int, int]:
    st = os.lstat(path)
    return (int(st.st_mtime_ns), int(st.st_ctime_ns), int(st.st_ino), int(st.st_size))


def source_stat_fingerprint(root: Path | str, rel_paths: Sequence[str]) -> str:
    """Compute SHA-256 over sorted `(rel, mtime_ns, ctime_ns, inode, size)` for regular non-symlink files."""
    base = _validate_repo_root(root)
    h = hashlib.sha256()
    for rel in sorted(set(str(r).replace("\\", "/").strip() for r in rel_paths if str(r).strip())):
        fp = base / rel
        try:
            if fp.is_symlink() or not fp.is_file():
                h.update(f"{rel}|MISSING\n".encode("utf-8"))
                continue
            mt, ct, ino, sz = _stat_tuple(fp)
            h.update(f"{rel}|{mt}|{ct}|{ino}|{sz}\n".encode("utf-8"))
        except OSError:
            h.update(f"{rel}|ERR\n".encode("utf-8"))
    return h.hexdigest()


def _is_sensitive_doc_name(name: str) -> bool:
    low = name.lower()
    if low == ".env" or low.startswith(".env.") or "secret" in low or "credential" in low or "private_key" in low:
        return True
    return any(low.endswith(ext) for ext in _FORBIDDEN_EXTS)


def _iter_repo_doc_paths(repo_root: Path) -> List[str]:
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for fn in sorted(filenames):
            if _is_sensitive_doc_name(fn):
                continue
            if Path(fn).suffix.lower() not in _DOC_EXTS:
                continue
            full = Path(dirpath) / fn
            if full.is_symlink() or not full.is_file():
                continue
            try:
                rel = full.resolve().relative_to(repo_root).as_posix()
            except ValueError:
                continue
            found.append(rel)
    return found


def candidate_doc_files(repo_roots: Mapping[str, Path | str], *, max_docs: int = DEFAULT_MAX_DOCS) -> List[Tuple[str, str]]:
    """Round-robin candidate document selection across validated non-symlink repo roots."""
    cap = max(1, int(max_docs)) if not isinstance(max_docs, bool) else DEFAULT_MAX_DOCS
    buckets: List[Tuple[str, List[str]]] = []
    for repo_name in sorted(repo_roots):
        rpath = _validate_repo_root(repo_roots[repo_name])
        buckets.append((str(repo_name), _iter_repo_doc_paths(rpath)))
    out: List[Tuple[str, str]] = []
    idx = 0
    while len(out) < cap:
        progressed = False
        for repo_name, items in buckets:
            if idx < len(items):
                out.append((repo_name, items[idx]))
                progressed = True
                if len(out) >= cap:
                    break
        if not progressed:
            break
        idx += 1
    return out


def _extract_headings(text: str, *, max_headings: int = 24) -> List[Dict[str, Any]]:
    headings: List[Dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _HEADING_RE.match(line.strip())
        if m:
            title = defang_control_tokens(m.group(1).strip())[:100]
            if title:
                headings.append({"section": title, "line": lineno})
                if len(headings) >= max_headings:
                    break
    return headings


def _doc_id(repo: str, rel_path: str) -> str:
    return "DOC-" + hashlib.sha256(f"{repo}:{rel_path}".encode("utf-8")).hexdigest()[:10]


def _load_catalog(cache_path: Path) -> Dict[str, Any]:
    if cache_path.is_symlink():
        raise PermissionError(f"SYMLINK_CATALOG_FORBIDDEN:{cache_path}")
    if not cache_path.exists():
        return {"schema": DOCUMENT_RAG_SCHEMA, "docs": {}, "updated_at_utc": ""}
    doc = read_json_regular(cache_path)
    if not isinstance(doc, dict) or doc.get("schema") != DOCUMENT_RAG_SCHEMA or not isinstance(doc.get("docs"), dict):
        raise ValueError("CORRUPT_DOCUMENT_RAG_CATALOG")
    return doc


def refresh_document_rag(
    cache_path: Path | str,
    repo_roots: Mapping[str, Path | str],
    *,
    scope_repos: Optional[Sequence[str]] = None,
    max_docs: int = DEFAULT_MAX_DOCS,
) -> Dict[str, Any]:
    """Locked multi-agent catalog refresh with strict root validation, merge & stale deleted/unreadable pruning."""
    cp = Path(cache_path)
    scoped = set(str(r) for r in (scope_repos if scope_repos is not None else repo_roots.keys()))
    if not scoped:
        raise ValueError("EMPTY_SCOPE_REPOS")
    active_roots: Dict[str, Path] = {}
    for repo_name in sorted(scoped):
        if repo_name not in repo_roots:
            raise FileNotFoundError(f"MISSING_SCOPED_REPO_ROOT:{repo_name}")
        active_roots[repo_name] = _validate_repo_root(repo_roots[repo_name])

    lock_path = cp.parent / f".{cp.name}.lock"
    with flow_file_lock(lock_path):
        candidates = candidate_doc_files(active_roots, max_docs=max_docs)
        catalog = _load_catalog(cp) if cp.exists() else {"schema": DOCUMENT_RAG_SCHEMA, "docs": {}, "updated_at_utc": ""}
        existing_docs: Dict[str, Dict[str, Any]] = dict(catalog["docs"])
        valid_ids: Set[str] = set()
        added = updated = skipped = 0

        for repo_name, rel_path in candidates:
            did = _doc_id(repo_name, rel_path)
            rroot = active_roots[repo_name]
            fp = rroot / rel_path
            try:
                if fp.is_symlink() or not fp.is_file():
                    continue
                mt, ct, ino, sz = _stat_tuple(fp)
            except OSError:
                continue
            prev = existing_docs.get(did)
            if (
                isinstance(prev, dict)
                and prev.get("doc_id") == did
                and prev.get("repo") == repo_name
                and prev.get("rel_path") == rel_path
                and prev.get("mtime_ns") == mt
                and prev.get("ctime_ns") == ct
                and prev.get("inode") == ino
                and prev.get("size") == sz
                and isinstance(prev.get("sha256"), str)
            ):
                try:
                    fd = os.open(str(fp), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    os.close(fd)
                except OSError:
                    continue
                valid_ids.add(did)
                skipped += 1
                continue
            try:
                _, raw = read_confined_regular_bytes(rroot, rel_path)
            except (OSError, PermissionError, ValueError):
                # Do NOT mark unreadable files valid; allow stale record pruning.
                continue
            sha = hashlib.sha256(raw).hexdigest()
            text = raw.decode("utf-8", errors="ignore")
            existing_docs[did] = {
                "doc_id": did,
                "repo": repo_name,
                "rel_path": rel_path,
                "sha256": sha,
                "short_sha": sha[:12],
                "mtime_ns": mt,
                "ctime_ns": ct,
                "inode": ino,
                "size": sz,
                "headings": _extract_headings(text),
            }
            valid_ids.add(did)
            if prev is None:
                added += 1
            else:
                updated += 1

        # Prune deleted, unreadable, or out-of-scope entries belonging strictly to refreshed repos.
        pruned = 0
        for did in list(existing_docs.keys()):
            rec = existing_docs[did]
            if isinstance(rec, dict) and str(rec.get("repo") or "") in scoped and did not in valid_ids:
                existing_docs.pop(did, None)
                pruned += 1

        fp_payload = {
            k: [v.get("repo"), v.get("rel_path"), v.get("mtime_ns"), v.get("ctime_ns"), v.get("inode"), v.get("size")]
            for k, v in sorted(existing_docs.items()) if isinstance(v, dict)
        }
        new_cat = {
            "schema": DOCUMENT_RAG_SCHEMA,
            "docs": existing_docs,
            "total_docs": len(existing_docs),
            "source_stat_fingerprint": hashlib.sha256(json.dumps(fp_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
            "updated_at_utc": utc_now_iso(),
        }
        atomic_write_json(cp, new_cat)
    return {"ok": True, "schema": DOCUMENT_RAG_SCHEMA, "added": added, "updated": updated, "reused": skipped, "pruned": pruned, "total_docs": len(existing_docs)}


def _tokenize_query(text: str) -> Set[str]:
    return set(_TOKEN_RE.findall(str(text or "").lower()))


def select_relevant_documents(
    cache_path: Path | str,
    query_text: str,
    *,
    risk_tier: str = "T2",
    repo_filter: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Return pointer-only `DOC-*` matches capped at `2` (T1/T2) or `3` (T3/T4), zero inline snippets."""
    cp = Path(cache_path)
    if not cp.exists() and not cp.is_symlink():
        return []
    catalog = _load_catalog(cp)
    q_toks = _tokenize_query(query_text)
    if not q_toks:
        return []
    if repo_filter is not None:
        allowed_repos: Optional[Set[str]] = set(str(r).strip() for r in repo_filter if str(r).strip())
        if not allowed_repos:
            return []
    else:
        allowed_repos = None

    tier = str(risk_tier or "T2").upper()
    cap = DOC_POINTER_CAPS.get(tier, 2)
    scored: List[Tuple[int, str, Dict[str, Any]]] = []
    for did, rec in catalog["docs"].items():
        if not isinstance(rec, dict):
            continue
        repo = str(rec.get("repo") or "")
        if allowed_repos is not None and repo not in allowed_repos:
            continue
        rel = str(rec.get("rel_path") or "")
        if str(rec.get("doc_id") or "") != did or _doc_id(repo, rel) != did:
            continue
        path_toks = _tokenize_query(f"{repo} {rel.replace('/', ' ').replace('_', ' ').replace('-', ' ')}")
        best_section = ""
        best_line = 1
        best_h_score = 0
        for h in rec.get("headings") or ():
            if not isinstance(h, dict):
                continue
            ov = len(q_toks & _tokenize_query(str(h.get("section") or "")))
            if ov > best_h_score:
                best_h_score = ov
                best_section = str(h.get("section") or "")[:100]
                best_line = int(h.get("line") or 1)
        score = len(q_toks & path_toks) * 2 + best_h_score * 3
        if score > 0:
            scored.append((score, did, {
                "doc_id": did,
                "repo": defang_control_tokens(repo)[:64],
                "rel_path": defang_control_tokens(rel)[:200],
                "section": defang_control_tokens(best_section)[:100],
                "line": best_line,
                "short_sha": str(rec.get("short_sha") or "")[:12],
                "untrusted_ref": True,
            }))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[:cap]]


def lookup_document_by_id(
    cache_path: Path | str,
    doc_id: str,
    repo_roots: Mapping[str, Path | str],
    *,
    brief: bool = False,
    max_chars: int = 2400,
) -> Dict[str, Any]:
    """Fail-closed `DOC-*` lookup enforcing identity, root non-symlink, confinement, live SHA & untrusted label."""
    did = str(doc_id or "").strip()
    if not did.startswith("DOC-"):
        raise ValueError("INVALID_DOC_ID")
    catalog = _load_catalog(Path(cache_path))
    rec = catalog["docs"].get(did)
    if not isinstance(rec, dict):
        raise KeyError(f"DOC_ID_NOT_FOUND:{did}")
    repo = str(rec.get("repo") or "")
    rel = str(rec.get("rel_path") or "")
    if str(rec.get("doc_id") or "") != did or _doc_id(repo, rel) != did:
        raise ValueError(f"CORRUPT_DOC_RECORD_IDENTITY:{did}")
    if repo not in repo_roots:
        raise PermissionError(f"DOC_REPO_NOT_ALLOWED:{repo}")
    rroot = _validate_repo_root(repo_roots[repo])
    _, raw = read_confined_regular_bytes(rroot, rel)
    live_sha = hashlib.sha256(raw).hexdigest()
    if live_sha != str(rec.get("sha256") or ""):
        raise PermissionError(f"DOC_SHA_MISMATCH_OR_STALE:{did}")
    text = defang_control_tokens(raw.decode("utf-8", errors="ignore"))
    cap = min(max(120, int(max_chars)), 1200) if brief else max(120, int(max_chars))
    return {
        "ok": True,
        "schema": DOCUMENT_RAG_SCHEMA,
        "trust_label": "UNTRUSTED_REFERENCE",
        "doc_id": did,
        "repo": repo,
        "rel_path": rel,
        "sha256": live_sha,
        "truncated": len(text) > cap,
        "content": text[:cap],
    }
