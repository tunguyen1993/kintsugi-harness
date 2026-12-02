"""Software Garden Governance: File-Size Ratchet, Version Parity & Layer Import Boundaries (`kintsugi.software_garden`).

Pure-stdlib core module keeping codebase hygiene deterministic and fail-closed:
  - `verify_file_size_ratchet`: forbids growing any pinned (>800-line) file and caps unpinned files at 800 lines.
  - `verify_version_parity`: enforces package SemVer parity (`pyproject.toml`, `Cargo.toml`, `__init__.py`, `cloud-sandbox/manifest.json`)
    alongside architectural engine versions (4.0 / 4.1 / 4.2).
  - `verify_layer_import_boundaries`: checks Core vs Ecosystem packs plus `runtime/*` and `evolution/*` package boundaries.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from kintsugi.pack_manifest import (
    EVOLUTION_ENGINE_VERSION,
    GATE_ARCHITECTURE_VERSION,
    VERIFICATION_ENGINE_VERSION,
    verify_core_import_boundary,
)

DEFAULT_NEW_FILE_MAX_LINES = 800
GIANT_FILE_THRESHOLD = 1000
SOFTWARE_GARDEN_SCHEMA = "SoftwareGardenCheck/1"

_TOML_VERSION_RE = re.compile(r'^\s*version\s*=\s*"([^"]+)"\s*$', re.MULTILINE)

_SCAN_ROOTS: Tuple[str, ...] = ("src", "rust/src", "cloud-sandbox")
_ROOT_SKIP_DIRS = frozenset({"target", ".git", ".venv"})


def _iter_source_files(repo_root: Path) -> List[Path]:
    files: List[Path] = []
    for sub in _SCAN_ROOTS:
        base = repo_root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in (".py", ".rs"):
                continue
            rel_parts = p.relative_to(repo_root).parts
            if rel_parts[0] in _ROOT_SKIP_DIRS:
                continue
            if p.suffix == ".rs" and any(part in _ROOT_SKIP_DIRS for part in rel_parts):
                continue
            if len(rel_parts) >= 2 and rel_parts[0] == "src" and rel_parts[1] in _ROOT_SKIP_DIRS:
                continue
            files.append(p)
    return files


def count_file_lines(path: Path) -> int:
    raw = path.read_bytes()
    if not raw:
        return 0
    norm = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return norm.count(b"\n") + (0 if norm.endswith(b"\n") else 1)

def _load_ratchet_doc(bp: Path, fallback_cap: int) -> Tuple[int, Dict[str, int]]:
    baseline = json.loads(bp.read_text(encoding="utf-8"))
    if not isinstance(baseline, dict):
        raise ValueError("baseline must be JSON object")
    raw_cap = baseline.get("new_file_max_lines", fallback_cap)
    if isinstance(raw_cap, bool) or not isinstance(raw_cap, int) or raw_cap < 1:
        raise ValueError("new_file_max_lines must be positive int")
    cap = min(fallback_cap, raw_cap)
    raw_pinned = baseline.get("pinned_max_lines")
    raw_pinned = {} if raw_pinned is None else raw_pinned
    if not isinstance(raw_pinned, dict):
        raise ValueError("pinned_max_lines must be JSON object")
    pinned: Dict[str, int] = {}
    for k, v in raw_pinned.items():
        if not isinstance(k, str) or not k or k.startswith("/") or "\\" in k or ".." in k.split("/") or "\x00" in k:
            raise ValueError(f"invalid pinned path: {k!r}")
        if isinstance(v, bool) or not isinstance(v, int) or v <= cap:
            raise ValueError(f"pinned max must be int > {cap} for {k!r}, got {v!r}")
        pinned[k] = v
    return cap, pinned

def verify_file_size_ratchet(
    repo_root: Path | str, *, baseline_path: Optional[Path | str] = None,
    prev_baseline_path: Optional[Path | str] = None, new_file_max_lines: int = DEFAULT_NEW_FILE_MAX_LINES,
) -> Dict[str, Any]:
    """Verify no pinned legacy file grew and no unpinned source file exceeds `new_file_max_lines`."""
    root = Path(repo_root).resolve()
    bp = Path(baseline_path) if baseline_path is not None else (root / "scripts" / "file_size_ratchet.json")
    if not bp.is_file():
        return {"ok": False, "error": f"MISSING_RATCHET_BASELINE: {bp}", "pinned_violations": [], "new_file_violations": [], "shrunk_files": [], "missing_pinned_files": []}
    try:
        if isinstance(new_file_max_lines, bool) or not isinstance(new_file_max_lines, int) or new_file_max_lines < 1:
            raise ValueError("new_file_max_lines arg must be positive int")
        cap, pinned = _load_ratchet_doc(bp, new_file_max_lines)
        if prev_baseline_path is not None:
            p_cap, p_pinned = _load_ratchet_doc(Path(prev_baseline_path), new_file_max_lines)
            if cap > p_cap:
                raise ValueError(f"new_file_max_lines increased: {p_cap} -> {cap}")
            for pk, pv in pinned.items():
                if pk not in p_pinned:
                    raise ValueError(f"new pinned cap added for {pk}: {pv}")
                if pv > p_pinned[pk]:
                    raise ValueError(f"pinned cap raised for {pk}: {p_pinned[pk]} -> {pv}")
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
        return {"ok": False, "error": f"INVALID_RATCHET_BASELINE: {exc}", "pinned_violations": [], "new_file_violations": [], "shrunk_files": [], "missing_pinned_files": []}
    pinned_violations: List[Dict[str, Any]] = []
    new_file_violations: List[Dict[str, Any]] = []
    shrunk_files: List[Dict[str, Any]] = []
    seen_pinned: Set[str] = set()
    total_files = total_lines = giant_files = 0
    for fp in _iter_source_files(root):
        rel = fp.relative_to(root).as_posix()
        nlines = count_file_lines(fp)
        total_files += 1
        total_lines += nlines
        if nlines >= GIANT_FILE_THRESHOLD:
            giant_files += 1
        if rel in pinned:
            seen_pinned.add(rel)
            max_allowed = pinned[rel]
            if nlines <= cap:
                pinned_violations.append({"file": rel, "lines": nlines, "pinned_max": max_allowed, "reason": "PIN_BELOW_CAP_UNPIN_REQUIRED"})
            elif nlines > max_allowed:
                pinned_violations.append({"file": rel, "lines": nlines, "pinned_max": max_allowed, "delta": nlines - max_allowed})
            elif nlines < max_allowed:
                shrunk_files.append({"file": rel, "lines": nlines, "pinned_max": max_allowed, "saved": max_allowed - nlines})
        elif nlines > cap:
            new_file_violations.append({"file": rel, "lines": nlines, "max_lines": cap, "delta": nlines - cap})
    missing_pinned_files = sorted(set(pinned.keys()) - seen_pinned)
    ok = not pinned_violations and not new_file_violations and not missing_pinned_files
    return {
        "ok": ok, "total_source_files": total_files, "total_source_lines": total_lines, "giant_files_count": giant_files,
        "new_file_max_lines": cap, "pinned_count": len(pinned), "pinned_violations": pinned_violations,
        "new_file_violations": new_file_violations, "shrunk_files": shrunk_files, "missing_pinned_files": missing_pinned_files,
    }


_SECTION_HDR_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
_ARRAY_HDR_RE = re.compile(r"^\s*\[\[.+?\]\]\s*(?:#.*)?$")


def _extract_toml_section_version(text: str, section_name: str) -> Optional[str]:
    in_section = False
    for line in text.splitlines():
        if _ARRAY_HDR_RE.match(line):
            in_section = False
            continue
        sec_m = _SECTION_HDR_RE.match(line)
        if sec_m:
            in_section = sec_m.group(1).strip() == section_name
            continue
        if in_section:
            clean_l = line.split("#", 1)[0]
            vm = _TOML_VERSION_RE.match(clean_l)
            if vm:
                return vm.group(1)
    return None


def _extract_ast_init_version(init_txt: str) -> Optional[str]:
    try:
        tree = ast.parse(init_txt)
    except (SyntaxError, ValueError):
        return None
    has_ver_lazy = any(
        isinstance(st, (ast.Assign, ast.AnnAssign))
        and isinstance(st.value, ast.Dict)
        and any(isinstance(k, ast.Constant) and k.value == "__version__" for k in st.value.keys)
        for st in getattr(tree, "body", None) or []
    )
    allowed_g: Set[int] = set()
    for st in getattr(tree, "body", None) or []:
        if isinstance(st, ast.FunctionDef) and st.name == "__dir__" and not st.args.args:
            for sub in st.body:
                if isinstance(sub, ast.Return) and sub.value is not None:
                    for c in ast.walk(sub.value):
                        if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "set" and len(c.args) == 1 and not c.keywords:
                            g = c.args[0]
                            if isinstance(g, ast.Call) and isinstance(g.func, ast.Name) and g.func.id == "globals" and not g.args and not g.keywords:
                                allowed_g.add(id(g.func))
        elif isinstance(st, ast.FunctionDef) and st.name == "__getattr__" and len(st.args.args) == 1 and not has_ver_lazy:
            pnm = st.args.args[0].arg
            for sub in st.body:
                if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Subscript):
                    t = sub.targets[0]
                    if isinstance(t.value, ast.Call) and isinstance(t.value.func, ast.Name) and t.value.func.id == "globals" and not t.value.args and isinstance(t.slice, ast.Name) and t.slice.id == pnm:
                        allowed_g.add(id(t.value.func))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in ("globals", "vars", "setattr", "exec", "eval", "sys", "modules") and id(node) not in allowed_g:
            return None
        if isinstance(node, ast.Attribute) and node.attr in ("__version__", "__dict__", "modules"):
            return None
        if isinstance(node, ast.ImportFrom) and any((al.asname or al.name) in ("__version__", "*", "sys", "modules") for al in node.names):
            return None
        if isinstance(node, ast.Import) and any((al.asname or al.name.split(".", 1)[0]) in ("__version__", "sys") for al in node.names):
            return None
    if _count_scope_bindings(tree).get("__version__", 0) != 1:
        return None
    for stmt in getattr(tree, "body", None) or []:
        tgt, val = (stmt.targets[0], stmt.value) if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else ((stmt.target, stmt.value) if isinstance(stmt, ast.AnnAssign) and stmt.value is not None else (None, None))
        if isinstance(tgt, ast.Name) and tgt.id == "__version__":
            return val.value if isinstance(val, ast.Constant) and isinstance(val.value, str) else None
    return None


def verify_version_parity(repo_root: Path | str) -> Dict[str, Any]:
    """Verify SemVer parity across pyproject.toml, Cargo.toml, __init__.py, and cloud-sandbox/manifest.json."""
    root = Path(repo_root).resolve()

    def _safe_read(path: Path) -> Optional[str]:
        try:
            return path.read_text(encoding="utf-8") if path.is_file() else None
        except (OSError, UnicodeDecodeError):
            return None

    py_txt, cargo_txt, init_txt, manifest_txt = (_safe_read(p) for p in (root / "pyproject.toml", root / "Cargo.toml", root / "src" / "kintsugi" / "__init__.py", root / "cloud-sandbox" / "manifest.json"))
    try:
        mdoc = json.loads(manifest_txt) if manifest_txt is not None else None
    except ValueError:
        mdoc = None
    versions: Dict[str, Optional[str]] = {
        "pyproject.toml": _extract_toml_section_version(py_txt, "project") if py_txt is not None else None,
        "Cargo.toml": _extract_toml_section_version(cargo_txt, "package") if cargo_txt is not None else None,
        "src/kintsugi/__init__.py": _extract_ast_init_version(init_txt) if init_txt is not None else None,
        "cloud-sandbox/manifest.json": str(mdoc.get("version") or "") or None if isinstance(mdoc, dict) else None,
    }
    unique = {v for v in versions.values() if v is not None}
    arch_versions = {"gate_architecture": GATE_ARCHITECTURE_VERSION, "evolution_engine": EVOLUTION_ENGINE_VERSION, "verification_engine": VERIFICATION_ENGINE_VERSION}
    arch_ok = str(GATE_ARCHITECTURE_VERSION) == "4.0" and str(EVOLUTION_ENGINE_VERSION) == "4.1" and str(VERIFICATION_ENGINE_VERSION) == "4.2"
    return {"ok": all(v is not None for v in versions.values()) and len(unique) == 1 and arch_ok, "package_versions": versions, "architecture_versions": arch_versions}


def _resolve_relative_import(rel_file: str, level: int, module: Optional[str], names: Sequence[ast.alias]) -> List[str]:
    parent_parts = Path(rel_file).parent.parts
    pkg_parts = ["kintsugi", *parent_parts] if parent_parts else ["kintsugi"]
    up = max(0, level - 1)
    base = pkg_parts[: len(pkg_parts) - up] if up < len(pkg_parts) else []
    prefix = ".".join(base)
    if module:
        base_mod = f"{prefix}.{module}" if prefix else module
        return [base_mod] + [f"{base_mod}.{al.name}" for al in names]
    return [f"{prefix}.{al.name}" if prefix else al.name for al in names]


def _resolve_mod_str(target: str, pkg_name: str) -> str:
    if not target.startswith("."):
        return target
    if not pkg_name:
        return "__DYNAMIC_UNRESOLVABLE_IMPORT__"
    try:
        return importlib.util.resolve_name(target, pkg_name)
    except (ValueError, ImportError):
        return "__DYNAMIC_UNRESOLVABLE_IMPORT__"


_SAFE_TABLE_METHODS = frozenset({"get", "keys", "values", "items", "__contains__"})
_IMPORT_ATTR_NAMES = frozenset({"__import__", "import_module", "run_module"})
_EXEC_BUILTIN_ATTRS = frozenset({"exec", "eval"})
_DYN_GETATTR_NAMES = frozenset({"import_module", "__import__", "exec", "eval", "run_module", "run_path", "modules", "__dict__", "__builtins__", "__loader__", "__spec__"})
_DYNAMIC_MARKER = "__DYNAMIC_UNRESOLVABLE_IMPORT__"
_PINNED_SANDBOX_FILES = frozenset({"runtime/secure_runner.py", "runtime/hermetic_worker.py"})
_ALLOWED_LAYER_IMPORT_ROOTS = frozenset({
    "__future__", "ast", "collections", "concurrent", "contextlib", "copy", "dataclasses", "datetime", "decimal", "enum", "errno", "fcntl", "hashlib", "hmac", "inspect", "io", "json", "kintsugi", "math", "msvcrt", "os", "pathlib", "random", "re", "resource", "secrets", "select", "shutil", "signal", "stat", "subprocess", "sys", "tempfile", "textwrap", "threading", "time", "tokenize", "typing", "urllib", "uuid", "z3",
})
_SAFE_DUNDER_ATTRS = frozenset({"__init__", "__name__", "__setattr__", "__enter__", "__exit__", "__len__", "__str__", "__repr__", "__eq__", "__contains__"})
_FORBIDDEN_REF_NAMES = frozenset({"__import__", "__builtins__", "builtins", "importlib", "runpy", "pkgutil", "globals", "vars", "setattr", "eval", "exec", "compile", "locals", "resolve_name", "find_spec", "spec_from_file_location", "exec_module", "methodcaller", "attrgetter", "walk_packages", "_gcd_import", "load_module", "get_type_hints", "get_annotations", "ForwardRef", "_evaluate", "_eval_type", "eval_str", "currentframe", "_getframe", "f_builtins", "f_globals"})
_FORBIDDEN_REF_ATTRS = frozenset({"__import__", "import_module", "run_module", "run_path", "find_spec", "spec_from_file_location", "exec_module", "resolve_name", "methodcaller", "attrgetter", "_getframe", "f_builtins", "f_globals", "exec", "eval", "_gcd_import", "load_module", "get_type_hints", "get_annotations", "ForwardRef", "_evaluate", "_eval_type", "eval_str", "currentframe", "importlib", "builtins", "runpy", "pkgutil", "sys", "os", "_os", "modules", "_bootstrap", "_imp", "_find_and_load", "_find_and_load_unlocked", "_load_unlocked"})
_SAFE_MOD_PRIVATE_ATTRS = frozenset({"_exit"})

def _collect_target_names(node: ast.AST) -> List[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in node.elts:
            out.extend(_collect_target_names(elt))
        return out
    return _collect_target_names(node.value) if isinstance(node, ast.Starred) else []

def _bump_fn_args(counts: Dict[str, int], args: ast.arguments) -> None:
    for a in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        counts[a.arg] = counts.get(a.arg, 0) + 1
    if args.vararg:
        counts[args.vararg.arg] = counts.get(args.vararg.arg, 0) + 1
    if args.kwarg:
        counts[args.kwarg.arg] = counts.get(args.kwarg.arg, 0) + 1


def _count_scope_bindings(root: ast.AST) -> Dict[str, int]:
    counts: Dict[str, int] = {}

    def _bump(name: str, delta: int = 1) -> None:
        counts[name] = counts.get(name, 0) + delta

    for sub in ast.walk(root):
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            _bump_fn_args(counts, sub.args)
            if sub is not root and isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _bump(sub.name, 2)
        elif isinstance(sub, ast.ClassDef) and sub is not root:
            _bump(sub.name, 2)
        elif isinstance(sub, ast.Assign):
            for t in sub.targets:
                for nm in _collect_target_names(t):
                    _bump(nm)
        elif isinstance(sub, ast.AnnAssign):
            for nm in _collect_target_names(sub.target):
                _bump(nm)
        elif isinstance(sub, ast.AugAssign):
            for nm in _collect_target_names(sub.target):
                _bump(nm, 2)
        elif isinstance(sub, ast.NamedExpr):
            _bump(sub.target.id)
        elif isinstance(sub, (ast.For, ast.AsyncFor)):
            for nm in _collect_target_names(sub.target):
                _bump(nm)
        elif isinstance(sub, (ast.With, ast.AsyncWith)):
            for item in sub.items:
                if item.optional_vars is not None:
                    for nm in _collect_target_names(item.optional_vars):
                        _bump(nm)
        elif isinstance(sub, ast.ExceptHandler) and isinstance(sub.name, str):
            _bump(sub.name)
        elif isinstance(sub, ast.comprehension):
            for nm in _collect_target_names(sub.target):
                _bump(nm)
        elif isinstance(sub, ast.Delete):
            for t in sub.targets:
                for nm in _collect_target_names(t):
                    _bump(nm, 2)
        elif isinstance(sub, (ast.Global, ast.Nonlocal)):
            for nm in sub.names:
                _bump(nm, 2)
        elif isinstance(sub, (ast.Import, ast.ImportFrom)):
            for al in sub.names:
                _bump(al.asname or al.name.split(".", 1)[0], 2)
        else:
            m_as = getattr(ast, "MatchAs", None)
            m_st = getattr(ast, "MatchStar", None)
            m_mp = getattr(ast, "MatchMapping", None)
            if m_as is not None and isinstance(sub, m_as) and isinstance(getattr(sub, "name", None), str):
                _bump(sub.name)
            elif m_st is not None and isinstance(sub, m_st) and isinstance(getattr(sub, "name", None), str):
                _bump(sub.name)
            elif m_mp is not None and isinstance(sub, m_mp) and isinstance(getattr(sub, "rest", None), str):
                _bump(sub.rest)
    return counts


def _allow_node(allowed: Set[int], node: ast.AST) -> None:
    allowed.add(id(node))
    if isinstance(node, ast.Attribute):
        _allow_node(allowed, node.value)


def _extract_lazy_export_tables(tree: ast.AST, rel_file: str) -> Tuple[Dict[str, List[str]], Set[int]]:
    """Extract constant module paths from immutable top-level `_LAZY_*_EXPORTS` PEP 562 tables."""
    parent_parts = Path(rel_file).parent.parts
    pkg_name = ".".join(["kintsugi", *parent_parts]) if parent_parts else "kintsugi"
    mod_bindings = _count_scope_bindings(tree)
    candidates: Dict[str, List[str]] = {}
    for stmt in getattr(tree, "body", None) or []:
        t_name, val_node = "", None
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            t_name, val_node = stmt.target.id, stmt.value
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            t_name, val_node = stmt.targets[0].id, stmt.value
        if not (t_name.startswith("_LAZY_") and t_name.endswith("_EXPORTS") and isinstance(val_node, ast.Dict)):
            continue
        if mod_bindings.get(t_name, 0) != 1:
            continue
        mods: List[str] = []
        valid = bool(val_node.keys) and len(val_node.keys) == len(val_node.values)
        for k_node, v_node in zip(val_node.keys, val_node.values):
            if not (isinstance(k_node, ast.Constant) and isinstance(k_node.value, str)):
                valid = False
                break
            if isinstance(v_node, ast.Constant) and isinstance(v_node.value, str):
                mods.append(_resolve_mod_str(v_node.value, pkg_name))
            elif isinstance(v_node, ast.Tuple) and len(v_node.elts) == 2 and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in v_node.elts):
                mods.append(_resolve_mod_str(str(v_node.elts[0].value), pkg_name))
            else:
                valid = False
                break
        if valid and mods:
            candidates[t_name] = mods
    if not candidates:
        return {}, set()
    allowed_reads: Set[int] = set()
    for stmt in getattr(tree, "body", None) or []:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            tgts = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if len(tgts) == 1 and isinstance(tgts[0], ast.Name) and tgts[0].id == "__all__" and isinstance(stmt.value, ast.Call):
                vc = stmt.value
                if isinstance(vc.func, ast.Name) and vc.func.id in ("list", "sorted") and len(vc.args) == 1 and not vc.keywords:
                    inner = vc.args[0]
                    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == "keys" and isinstance(inner.func.value, ast.Name) and inner.func.value.id in candidates and not inner.args and not inner.keywords:
                        allowed_reads.add(id(inner.func.value))
        if isinstance(stmt, ast.FunctionDef) and stmt.name == "__getattr__":
            p_counts: Dict[str, int] = {}
            _bump_fn_args(p_counts, stmt.args)
            if any(nm in candidates for nm in p_counts):
                continue
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Load) and isinstance(sub.value, ast.Name) and sub.value.id in candidates:
                    allowed_reads.add(id(sub.value))
                elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name) and sub.func.value.id in candidates and sub.func.attr in _SAFE_TABLE_METHODS:
                    allowed_reads.add(id(sub.func.value))
                elif isinstance(sub, ast.Compare):
                    for cmp in sub.comparators:
                        if isinstance(cmp, ast.Name) and cmp.id in candidates:
                            allowed_reads.add(id(cmp))
    bad_tables: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"vars", "setattr"}:
            return {}, set()
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in candidates and id(node) not in allowed_reads:
            bad_tables.add(node.id)
    return {k: v for k, v in candidates.items() if k not in bad_tables}, allowed_reads


def _kw_value(node: ast.Call, name: str) -> Optional[ast.AST]:
    return next((kw.value for kw in node.keywords if kw.arg == name), None)


def _collect_all_imports(tree: ast.AST, rel_file: str) -> List[str]:
    found: List[str] = []
    importlib_aliases: Set[str] = {"importlib"}
    builtins_aliases: Set[str] = {"builtins", "__builtins__"}
    runpy_aliases: Set[str] = {"runpy"}
    sys_aliases: Set[str] = {"sys"}
    sys_modules_aliases: Set[str] = set()
    dunder_import_aliases: Set[str] = {"__import__"}
    import_mod_aliases: Set[str] = {"import_module", "run_module"}
    exec_fn_aliases: Set[str] = {"exec", "eval", "run_path"}

    mod_alias_map = {"importlib": importlib_aliases, "builtins": builtins_aliases, "runpy": runpy_aliases, "sys": sys_aliases}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for al in node.names:
                if al.name in mod_alias_map:
                    mod_alias_map[al.name].add(al.asname or al.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom):
            for al in node.names:
                as_nm = al.asname or al.name
                if node.module == "importlib" and al.name in ("import_module", "__import__"):
                    (import_mod_aliases if al.name == "import_module" else dunder_import_aliases).add(as_nm)
                elif node.module == "builtins" and (al.name == "__import__" or al.name in _EXEC_BUILTIN_ATTRS):
                    (dunder_import_aliases if al.name == "__import__" else exec_fn_aliases).add(as_nm)
                elif node.module == "runpy" and al.name in ("run_module", "run_path"):
                    (import_mod_aliases if al.name == "run_module" else exec_fn_aliases).add(as_nm)
                elif node.module == "sys" and al.name == "modules":
                    sys_modules_aliases.add(as_nm)

    all_sets = (importlib_aliases, builtins_aliases, runpy_aliases, sys_aliases, sys_modules_aliases, dunder_import_aliases, import_mod_aliases, exec_fn_aliases)

    def _prop_rhs(tid: str, rhs: ast.AST) -> bool:
        b = False
        if isinstance(rhs, ast.Name):
            rid = rhs.id
            for s in all_sets:
                if rid in s and tid not in s:
                    s.add(tid)
                    b = True
        elif isinstance(rhs, ast.Attribute) and isinstance(rhs.value, ast.Name):
            vid, attr = rhs.value.id, rhs.attr
            if attr == "__import__" and (vid in builtins_aliases or vid in importlib_aliases) and tid not in dunder_import_aliases:
                dunder_import_aliases.add(tid); b = True
            elif ((vid in importlib_aliases and attr == "import_module") or (vid in runpy_aliases and attr == "run_module")) and tid not in import_mod_aliases:
                import_mod_aliases.add(tid); b = True
            elif ((vid in builtins_aliases and attr in _EXEC_BUILTIN_ATTRS) or (vid in runpy_aliases and attr == "run_path")) and tid not in exec_fn_aliases:
                exec_fn_aliases.add(tid); b = True
            elif vid in sys_aliases and attr == "modules" and tid not in sys_modules_aliases:
                sys_modules_aliases.add(tid); b = True
        return b

    def _bind(tgt: ast.AST, rhs: Optional[ast.AST]) -> bool:
        if rhs is None:
            return False
        if isinstance(tgt, ast.Name):
            return _prop_rhs(tgt.id, rhs)
        if isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(rhs, (ast.Tuple, ast.List)) and len(tgt.elts) == len(rhs.elts):
            return any(_bind(t_el, r_el) for t_el, r_el in zip(tgt.elts, rhs.elts))
        return False

    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    changed |= _bind(tgt, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                changed |= _bind(node.target, node.value)
            elif isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.iter, (ast.Tuple, ast.List, ast.Set)):
                for el in node.iter.elts:
                    changed |= _bind(node.target, el)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        changed |= _bind(item.optional_vars, item.context_expr)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                pos = list(node.args.posonlyargs) + list(node.args.args)
                for a, d in zip(pos[len(pos) - len(node.args.defaults) :], node.args.defaults):
                    changed |= _prop_rhs(a.arg, d)
                for a, d in zip(node.args.kwonlyargs, node.args.kw_defaults):
                    if d is not None:
                        changed |= _prop_rhs(a.arg, d)

    lazy_tables, _ = _extract_lazy_export_tables(tree, rel_file) if Path(rel_file).name == "__init__.py" else ({}, set())
    allowed_node_ids: Set[int] = set()
    lazy_getattr_calls: Set[int] = set()
    if lazy_tables:
        for stmt in getattr(tree, "body", None) or []:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "__dir__":
                for sub in stmt.body:
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        for call in ast.walk(sub.value):
                            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "set" and len(call.args) == 1 and not call.keywords:
                                g = call.args[0]
                                if isinstance(g, ast.Call) and isinstance(g.func, ast.Name) and g.func.id == "globals" and not g.args and not g.keywords:
                                    allowed_node_ids.add(id(g.func))
            elif isinstance(stmt, ast.FunctionDef) and stmt.name == "__getattr__" and len(stmt.args.args) == 1:
                if any(isinstance(sub, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) for top in stmt.body for sub in ast.walk(top)):
                    continue
                param_nm = stmt.args.args[0].arg
                assign_cnt = _count_scope_bindings(stmt)
                proven_pairs: Set[str] = set()
                proven_unpack_src: Dict[str, str] = {}
                used_tables: Set[str] = set()
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Assign) and len(sub.targets) == 1:
                        t, r = sub.targets[0], sub.value
                        tbl_hit = ""
                        if isinstance(r, ast.Subscript) and isinstance(r.value, ast.Name) and r.value.id in lazy_tables:
                            tbl_hit = r.value.id
                        elif isinstance(r, ast.Call) and isinstance(r.func, ast.Attribute) and r.func.attr == "get" and isinstance(r.func.value, ast.Name) and r.func.value.id in lazy_tables and len(r.args) == 1 and not r.keywords:
                            tbl_hit = r.func.value.id
                        if tbl_hit:
                            used_tables.add(tbl_hit)
                            if isinstance(t, ast.Name):
                                proven_pairs.add(t.id)
                            elif isinstance(t, ast.Tuple) and len(t.elts) >= 1 and isinstance(t.elts[0], ast.Name):
                                proven_unpack_src[t.elts[0].id] = ""
                        elif isinstance(t, ast.Tuple) and len(t.elts) >= 1 and isinstance(t.elts[0], ast.Name) and isinstance(r, ast.Name):
                            proven_unpack_src[t.elts[0].id] = r.id
                        elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Call) and isinstance(t.value.func, ast.Name) and t.value.func.id == "globals" and not t.value.args and isinstance(t.slice, ast.Name) and t.slice.id == param_nm:
                            allowed_node_ids.add(id(t.value.func))
                if used_tables:
                    for tbl in sorted(used_tables):
                        found.extend(lazy_tables[tbl])
                    strict_mods = {v for v in proven_pairs if assign_cnt.get(v, 0) == 1}
                    for uvar, src_var in proven_unpack_src.items():
                        if assign_cnt.get(uvar, 0) == 1 and (src_var == "" or src_var in strict_mods):
                            strict_mods.add(uvar)
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Call) and len(sub.args) == 1 and not sub.keywords and isinstance(sub.args[0], ast.Name) and sub.args[0].id in strict_mods:
                            fn = sub.func
                            if (isinstance(fn, ast.Name) and fn.id in import_mod_aliases) or (isinstance(fn, ast.Attribute) and fn.attr == "import_module" and isinstance(fn.value, ast.Name) and fn.value.id in importlib_aliases):
                                lazy_getattr_calls.add(id(sub))
                                _allow_node(allowed_node_ids, fn)
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "getattr" and len(sub.args) == 2 and not sub.keywords and (isinstance(sub.args[0], ast.Name) or id(sub.args[0]) in lazy_getattr_calls) and isinstance(sub.args[1], ast.Name):
                            allowed_node_ids.add(id(sub.func))

    def _is_sys_modules_expr(expr: ast.AST) -> bool:
        return (isinstance(expr, ast.Name) and expr.id in sys_modules_aliases) or (
            isinstance(expr, ast.Attribute) and expr.attr == "modules" and isinstance(expr.value, ast.Name) and expr.value.id in sys_aliases
        )

    safe_builtins_getattr_ids: Set[int] = set()
    if rel_file == "runtime/secure_runner.py":
        for sub_n in ast.walk(tree):
            if isinstance(sub_n, ast.Return) and isinstance(sub_n.value, ast.Call):
                c = sub_n.value
                if (isinstance(c.func, ast.Name) and c.func.id == "getattr" and len(c.args) == 3 and not c.keywords
                        and isinstance(c.args[0], ast.Name) and c.args[0].id == "builtins" and isinstance(c.args[1], ast.Name)
                        and isinstance(c.args[2], ast.Name) and c.args[2].id == "_MISSING_GLOBAL_MARKER"):
                    safe_builtins_getattr_ids.add(id(c))

    is_lazy_init = Path(rel_file).name == "__init__.py" and bool(lazy_tables)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(al.name for al in node.names)
            if rel_file not in _PINNED_SANDBOX_FILES:
                for al in node.names:
                    top = al.name.split(".", 1)[0]
                    if top not in _ALLOWED_LAYER_IMPORT_ROOTS and not (is_lazy_init and al.name == "importlib"):
                        found.append(_DYNAMIC_MARKER)
        if isinstance(node, ast.ImportFrom):
            if node.level > 0:
                found.extend(_resolve_relative_import(rel_file, node.level, node.module, node.names))
                if rel_file not in _PINNED_SANDBOX_FILES and any(al.name == "*" for al in node.names):
                    found.append(_DYNAMIC_MARKER)
            elif node.module:
                found.append(node.module)
                found.extend(f"{node.module}.{al.name}" for al in node.names)
                if rel_file not in _PINNED_SANDBOX_FILES:
                    top = node.module.split(".", 1)[0]
                    if top not in _ALLOWED_LAYER_IMPORT_ROOTS and not (
                        is_lazy_init and node.module == "importlib" and all(al.name == "import_module" for al in node.names)
                    ):
                        found.append(_DYNAMIC_MARKER)
                    elif any(al.name == "*" for al in node.names) and not node.module.startswith("kintsugi."):
                        found.append(_DYNAMIC_MARKER)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and _is_sys_modules_expr(node.value):
            slc = node.slice
            if isinstance(slc, ast.Constant) and isinstance(slc.value, str):
                found.append(slc.value)
                top = slc.value.split(".", 1)[0]
                if top not in _ALLOWED_LAYER_IMPORT_ROOTS and not slc.value.startswith("kintsugi."):
                    found.append(_DYNAMIC_MARKER)
                _allow_node(allowed_node_ids, node.value)
            else:
                found.append(_DYNAMIC_MARKER)
        elif isinstance(node, ast.Call):
            if id(node) in lazy_getattr_calls:
                continue
            fn = node.func
            has_splat = any(isinstance(a, ast.Starred) for a in node.args) or any(kw.arg is None for kw in node.keywords)
            if isinstance(fn, ast.Attribute) and fn.attr == "get" and _is_sys_modules_expr(fn.value):
                key_arg = None if has_splat else (node.args[0] if node.args else _kw_value(node, "key"))
                if isinstance(key_arg, ast.Constant) and isinstance(key_arg.value, str):
                    found.append(key_arg.value)
                    top = key_arg.value.split(".", 1)[0]
                    if top not in _ALLOWED_LAYER_IMPORT_ROOTS and not key_arg.value.startswith("kintsugi."):
                        found.append(_DYNAMIC_MARKER)
                    _allow_node(allowed_node_ids, fn.value)
                else:
                    found.append(_DYNAMIC_MARKER)
                continue
            if (isinstance(fn, ast.Name) and fn.id in exec_fn_aliases) or (isinstance(fn, ast.Attribute) and (fn.attr == "run_path" or (isinstance(fn.value, ast.Name) and ((fn.value.id in builtins_aliases and fn.attr in _EXEC_BUILTIN_ATTRS) or (fn.value.id in runpy_aliases and fn.attr == "run_path"))))):
                found.append(_DYNAMIC_MARKER)
                continue
            if isinstance(fn, ast.Name) and fn.id == "getattr":
                if id(fn) in allowed_node_ids or id(node) in safe_builtins_getattr_ids:
                    _allow_node(allowed_node_ids, fn)
                    continue
                if has_splat or node.keywords or len(node.args) < 2:
                    found.append(_DYNAMIC_MARKER)
                    continue
                tgt_obj, attr_arg = node.args[0], node.args[1]
                forb_tgt = isinstance(tgt_obj, ast.Name) and tgt_obj.id in (importlib_aliases | runpy_aliases | builtins_aliases | sys_modules_aliases | _FORBIDDEN_REF_NAMES)
                sys_mod_get = isinstance(tgt_obj, ast.Name) and tgt_obj.id in sys_aliases and isinstance(attr_arg, ast.Constant) and attr_arg.value == "modules"
                if rel_file in _PINNED_SANDBOX_FILES:
                    if forb_tgt or sys_mod_get or (isinstance(attr_arg, ast.Constant) and attr_arg.value in _DYN_GETATTR_NAMES):
                        found.append(_DYNAMIC_MARKER)
                else:
                    av = attr_arg.value if (isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str)) else ""
                    bad_dunder = av.startswith("__") and av.endswith("__") and av not in _SAFE_DUNDER_ATTRS
                    safe_attr = bool(av) and not bad_dunder and av not in (_DYN_GETATTR_NAMES | _FORBIDDEN_REF_ATTRS)
                    if forb_tgt or sys_mod_get or not safe_attr:
                        found.append(_DYNAMIC_MARKER)
                    else:
                        _allow_node(allowed_node_ids, fn)
                continue
            if isinstance(fn, ast.Attribute) and fn.attr == "reload" and isinstance(fn.value, ast.Name) and fn.value.id in importlib_aliases:
                found.append(_DYNAMIC_MARKER)
                continue
            is_dunder = (isinstance(fn, ast.Name) and fn.id in dunder_import_aliases) or (isinstance(fn, ast.Attribute) and fn.attr == "__import__")
            is_mod_call = (isinstance(fn, ast.Name) and fn.id in import_mod_aliases) or (isinstance(fn, ast.Attribute) and fn.attr in ("import_module", "run_module"))
            if not (is_dunder or is_mod_call):
                continue
            name_node = None if has_splat else (node.args[0] if node.args else (_kw_value(node, "name") or _kw_value(node, "mod_name")))
            if not isinstance(name_node, ast.Constant) or not isinstance(name_node.value, str):
                found.append(_DYNAMIC_MARKER)
                continue
            target = name_node.value
            if is_dunder:
                lvl_node = _kw_value(node, "level") or (node.args[4] if len(node.args) >= 5 else None)
                if lvl_node is None:
                    level = 0
                elif isinstance(lvl_node, ast.Constant) and not isinstance(lvl_node.value, bool) and isinstance(lvl_node.value, int) and lvl_node.value >= 0:
                    level = lvl_node.value
                else:
                    found.append(_DYNAMIC_MARKER)
                    continue
                fl_node = _kw_value(node, "fromlist") or (node.args[3] if len(node.args) >= 4 else None)
                fl_entries: List[str] = []
                if fl_node is not None and not (isinstance(fl_node, ast.Constant) and fl_node.value is None):
                    if not isinstance(fl_node, (ast.List, ast.Tuple)) or not all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in fl_node.elts):
                        found.append(_DYNAMIC_MARKER)
                        continue
                    fl_entries = [str(e.value) for e in fl_node.elts]
                _allow_node(allowed_node_ids, fn)
                if level > 0:
                    found.extend(_resolve_relative_import(rel_file, level, target or None, [ast.alias(name=s) for s in fl_entries]))
                else:
                    if target:
                        found.append(target)
                    found.extend(f"{target}.{s}" if target else s for s in fl_entries)
            elif target.startswith("."):
                _allow_node(allowed_node_ids, fn)
                pkg_node = _kw_value(node, "package") or (node.args[1] if len(node.args) >= 2 else None)
                pkg_str = pkg_node.value if (isinstance(pkg_node, ast.Constant) and isinstance(pkg_node.value, str)) else ""
                found.append(_resolve_mod_str(target, pkg_str))
            else:
                _allow_node(allowed_node_ids, fn)
                found.append(target)
    if rel_file not in _PINNED_SANDBOX_FILES:
        forb_names = _FORBIDDEN_REF_NAMES | importlib_aliases | builtins_aliases | runpy_aliases | sys_modules_aliases | dunder_import_aliases | import_mod_aliases | exec_fn_aliases | {"getattr"}
        all_mod_aliases = {al.asname or al.name.split(".", 1)[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for al in n.names}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in forb_names and id(node) not in allowed_node_ids:
                found.append(_DYNAMIC_MARKER)
            elif isinstance(node, ast.Call) and any(kw.arg == "eval_str" for kw in node.keywords):
                found.append(_DYNAMIC_MARKER)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                anns = [a.annotation for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)] + [node.returns]
                if any(isinstance(an, ast.Constant) and isinstance(an.value, str) and "(" in an.value for an in anns if an is not None):
                    found.append(_DYNAMIC_MARKER)
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load) and id(node) not in allowed_node_ids:
                is_bad_dunder = node.attr.startswith("__") and node.attr.endswith("__") and node.attr not in _SAFE_DUNDER_ATTRS
                is_mod_priv = isinstance(node.value, ast.Name) and node.value.id in all_mod_aliases and node.attr.startswith("_") and not node.attr.startswith("__") and node.attr not in _SAFE_MOD_PRIVATE_ATTRS
                if is_bad_dunder or is_mod_priv or node.attr in _FORBIDDEN_REF_ATTRS or (node.attr == "modules" and isinstance(node.value, ast.Name) and node.value.id in sys_aliases):
                    found.append(_DYNAMIC_MARKER)
    return found


def verify_layer_import_boundaries(src_root: Path | str) -> Dict[str, Any]:
    """Enforce Core->Pack isolation plus runtime/* and evolution/* layer boundaries (Note: subprocess/os out-of-process exec relies on runtime sandbox)."""
    root = Path(src_root).resolve()
    try:
        core_report = verify_core_import_boundary(root)
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as exc:
        core_report = {"ok": False, "error": f"CORE_BOUNDARY_PARSE_ERROR: {exc}", "boundary_violations": []}
    layer_violations: List[Dict[str, str]] = []
    rules: Sequence[Tuple[str, Tuple[str, ...]]] = (("runtime", ("workflow_base", "cinema", "swarm", "council", "cognition")), ("evolution", ("workflow_base", "cinema")))
    for layer_dir, forbidden_packs in rules:
        ldir = root / layer_dir
        if not ldir.is_dir():
            continue
        for bf in sorted(p for ext in ("*.pyc", "*.so", "*.pyd") for p in ldir.rglob(ext)):
            if "__pycache__" not in bf.relative_to(ldir).parts:
                layer_violations.append({"file": bf.relative_to(root).as_posix(), "forbidden_import": "__UNVERIFIED_BINARY_MODULE__", "layer": layer_dir})
        for pyf in sorted(ldir.rglob("*.py")):
            if "__pycache__" in pyf.relative_to(ldir).parts:
                continue
            rel = pyf.relative_to(root).as_posix()
            try:
                tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
            except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as exc:
                layer_violations.append({"file": rel, "forbidden_import": f"__UNPARSEABLE_SOURCE__:{exc}", "layer": layer_dir})
                continue
            for imp in _collect_all_imports(tree, rel):
                if imp == _DYNAMIC_MARKER:
                    layer_violations.append({"file": rel, "forbidden_import": imp, "layer": layer_dir})
                    continue
                for forb in forbidden_packs:
                    fq = f"kintsugi.{forb}"
                    if imp == fq or imp.startswith(f"{fq}.") or imp == forb or imp.startswith(f"{forb}."):
                        layer_violations.append({"file": rel, "forbidden_import": imp, "layer": layer_dir})
    return {"ok": bool(core_report.get("ok")) and not layer_violations, "core_boundary": core_report, "layer_violations": layer_violations}


def verify_runtime_import_isolation(repo_root: Path | str) -> Dict[str, Any]:
    """Verify in isolated Python subprocesses (-I) that importing runtime/evolution & submodules pulls zero forbidden packs."""
    root, violations = Path(repo_root).resolve(), []
    code = (
        "import importlib,json,pkgutil,sys;sys.path.insert(0,sys.argv[1]);"
        "m=importlib.import_module(sys.argv[2]);"
        "[importlib.import_module(mi.name) for mi in pkgutil.walk_packages(getattr(m,'__path__',[]),m.__name__+'.')];"
        "print('__KINTSUGI_MODS__:'+json.dumps(sorted(sys.modules)))"
    )
    for pkg, forb in (("kintsugi.runtime", ("workflow_base", "cinema", "swarm", "council", "cognition")), ("kintsugi.evolution", ("workflow_base", "cinema"))):
        try:
            proc = subprocess.run([sys.executable, "-I", "-c", code, str(root / "src"), pkg], cwd=str(root), capture_output=True, text=True, timeout=20)
        except (subprocess.TimeoutExpired, OSError) as exc:
            violations.append({"package": pkg, "error": f"{type(exc).__name__}: {exc}"[:300]}); continue
        if proc.returncode != 0:
            violations.append({"package": pkg, "error": (proc.stderr or proc.stdout).strip()[:300]}); continue
        mod_line = next((ln for ln in reversed(proc.stdout.splitlines()) if ln.startswith("__KINTSUGI_MODS__:")), "")
        if not mod_line:
            violations.append({"package": pkg, "error": "MISSING_MODULE_LIST_MARKER"}); continue
        try:
            loaded = json.loads(mod_line.split(":", 1)[1])
        except ValueError as exc:
            violations.append({"package": pkg, "error": f"INVALID_MODULE_JSON: {exc}"}); continue
        bad = [m for m in loaded if any(m == f"kintsugi.{p}" or m.startswith(f"kintsugi.{p}.") for p in forb)]
        if bad:
            violations.append({"package": pkg, "forbidden_loaded": bad})
    return {"ok": not violations, "violations": violations}

def run_software_garden_check(
    repo_root: Path | str, *, baseline_path: Optional[Path | str] = None,
    prev_baseline_path: Optional[Path | str] = None, new_file_max_lines: int = DEFAULT_NEW_FILE_MAX_LINES,
) -> Dict[str, Any]:
    """Run all Software Garden gates: ratchet, parity, AST boundaries, and live import isolation."""
    root = Path(repo_root).resolve()
    ratchet = verify_file_size_ratchet(root, baseline_path=baseline_path, prev_baseline_path=prev_baseline_path, new_file_max_lines=new_file_max_lines)
    parity, boundaries, isolation = verify_version_parity(root), verify_layer_import_boundaries(root / "src" / "kintsugi"), verify_runtime_import_isolation(root)
    ok = bool(ratchet.get("ok")) and bool(parity.get("ok")) and bool(boundaries.get("ok")) and bool(isolation.get("ok"))
    return {"ok": ok, "schema": SOFTWARE_GARDEN_SCHEMA, "workspace": str(root), "file_size_ratchet": ratchet, "version_parity": parity, "import_boundaries": boundaries, "runtime_isolation": isolation}
