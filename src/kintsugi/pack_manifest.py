"""Kintsugi v4.0 Core vs Ecosystem Pack Boundary & Manifest (`kintsugi.pack_manifest`)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

GATE_ARCHITECTURE_VERSION = "4.0"
EVOLUTION_ENGINE_VERSION = "4.1"
VERIFICATION_ENGINE_VERSION = "4.2"
FLOW_ENGINE_VERSION = "4.6"
VERIFICATION_INTEGRITY_VERSION = "4.6"

CORE_MODULES: Tuple[str, ...] = (
    "models",
    "domains",
    "config",
    "crypto_ed25519",
    "shield",
    "paranoid_core",
    "outbound_dlp",
    "scanner",
    "native_bridge",
    "hooks",
    "ledger",
    "compiler",
    "compressor",
    "starter_pack",
    "taint_ifc",
    "gate_mcp",
    "scar_verifier",
    "pack_manifest",
    "software_garden",
    "flow.types",
    "flow.guards",
    "flow.criteria_binding",
    "flow.code_memory_delta",
    "flow.manifest_summary",
    "flow.audit_cache",
    "flow.context_pack",
    "flow.document_rag",
    "flow.zero_token_diag",
    "flow.review_snapshot",
    "flow.atomic_patch",
    "flow.risk_gates",
    "flow.red_and_coverage",
    "flow.patch_preflight",
    "flow.engine",
    "flow.trial_plan",
    "flow.trial_ledger",
    "flow.candidate_evidence",
    "flow.candidate_selection",
    "flow.evidence_views",
    "flow.experience_store",
    "flow.adaptation",
    "flow.adaptation_demo",
    "runtime.action_receipts",
    "runtime.verification_bundle",
    "runtime.workspace_broker",
    "runtime.safety_block_guard",
    "runtime.agent_loop_guard",
    "runtime.review_sanitizer",
)

PACK_MANIFEST: Dict[str, Tuple[str, ...]] = {
    "workflows": (
        "workflow_base",
    ),
    "council": (
        "swarm",
        "council",
        "compactor",
        "cognition",
    ),
    "labs": (
        "cinema",
        "crs_engine",
        "forge",
        "synthesis",
        "composition",
        "foresight",
        "integrator",
        "self_model",
        "evolution_v2",
        "evolution.evolution_v3",
        "evolution.evolution_v4",
        "evolution.adaptation_bridge",
    ),
}

DEFAULT_MAX_CORE_LOC = 22_000


def _module_to_rel_path(module_name: str) -> str:
    return module_name.replace(".", "/") + ".py"


def _iter_module_level_stmts(stmts: Iterable[ast.stmt]) -> Iterable[ast.stmt]:
    try_types = (ast.Try, getattr(ast, "TryStar")) if hasattr(ast, "TryStar") else (ast.Try,)
    for node in stmts:
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(node, ast.ClassDef):
            yield from _iter_module_level_stmts(node.body)
        elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            yield from _iter_module_level_stmts(node.body)
            yield from _iter_module_level_stmts(node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            yield from _iter_module_level_stmts(node.body)
        elif isinstance(node, try_types):
            yield from _iter_module_level_stmts(node.body)
            for handler in node.handlers:
                yield from _iter_module_level_stmts(handler.body)
            yield from _iter_module_level_stmts(node.orelse)
            yield from _iter_module_level_stmts(node.finalbody)
        elif hasattr(ast, "Match") and isinstance(node, ast.Match):
            for case in node.cases:
                yield from _iter_module_level_stmts(case.body)


def _top_level_kintsugi_imports(tree: ast.Module, module_name: str = "") -> List[str]:
    imported: List[str] = []
    full_mod = f"kintsugi.{module_name}" if module_name else "kintsugi"
    pkg_parts = full_mod.split(".")[:-1] if module_name else ["kintsugi"]
    for node in _iter_module_level_stmts(tree.body):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "kintsugi" or alias.name.startswith("kintsugi."):
                    imported.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = ""
            if node.level and node.level > 0:
                ascend = node.level - 1
                if ascend <= len(pkg_parts):
                    anchor = pkg_parts[: len(pkg_parts) - ascend]
                    base = ".".join(anchor + ([node.module] if node.module else []))
            elif node.module:
                base = node.module
            if not base or not (base == "kintsugi" or base.startswith("kintsugi.")):
                continue
            imported.append(base)
            for alias in node.names:
                if alias.name and alias.name != "*":
                    imported.append(f"{base}.{alias.name}")
    return imported


def _matches_pack_prefix(imported_mod: str, pack_prefixes: Iterable[str]) -> Optional[str]:
    for prefix in pack_prefixes:
        full_prefix = f"kintsugi.{prefix}"
        if imported_mod == full_prefix or imported_mod.startswith(f"{full_prefix}."):
            return prefix
        if "." in prefix:
            parent_prefix = f"kintsugi.{prefix.rsplit('.', 1)[0]}"
            if imported_mod == parent_prefix:
                return prefix
    return None


def verify_core_import_boundary(
    src_root: Optional[Path | str] = None,
    *,
    max_core_loc: int = DEFAULT_MAX_CORE_LOC,
) -> Dict[str, Any]:
    """Verify Core LOC budget and ensure ZERO top-level imports from Core into Ecosystem packs."""
    root = Path(src_root) if src_root is not None else (Path(__file__).resolve().parent)
    pack_prefixes = [mod for mods in PACK_MANIFEST.values() for mod in mods]

    violations: List[Dict[str, str]] = []
    core_loc_by_file: Dict[str, int] = {}
    core_total_loc = 0

    for mod_name in CORE_MODULES:
        rel_path = _module_to_rel_path(mod_name)
        file_path = root / rel_path
        if not file_path.is_file():
            continue
        text = file_path.read_text(encoding="utf-8")
        line_count = len(text.splitlines())
        core_loc_by_file[rel_path] = line_count
        core_total_loc += line_count

        tree = ast.parse(text, filename=str(file_path))
        for imp in _top_level_kintsugi_imports(tree, mod_name):
            matched_pack = _matches_pack_prefix(imp, pack_prefixes)
            if matched_pack is not None:
                violations.append(
                    {
                        "core_file": rel_path,
                        "forbidden_import": imp,
                        "pack_module": matched_pack,
                    }
                )

    loc_within_budget = core_total_loc <= max_core_loc
    ok = len(violations) == 0 and loc_within_budget
    return {
        "ok": ok,
        "gate_architecture_version": GATE_ARCHITECTURE_VERSION,
        "core_modules_present": len(core_loc_by_file),
        "core_total_loc": core_total_loc,
        "max_core_loc": max_core_loc,
        "loc_within_budget": loc_within_budget,
        "boundary_violations": violations,
        "core_loc_by_file": core_loc_by_file,
        "packs": {k: list(v) for k, v in PACK_MANIFEST.items()},
    }
