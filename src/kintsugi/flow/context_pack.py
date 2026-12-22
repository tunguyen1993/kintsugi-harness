"""Tier-budgeted `TaskContextPack/1`, durable external action ledger, and read-audit (`kintsugi.flow.context_pack`)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from kintsugi.compressor import estimate_tokens
from kintsugi.flow.code_memory_delta import filter_valid_facts
from kintsugi.flow.guards import read_confined_regular_bytes, utc_now_iso
from kintsugi.flow.types import atomic_write_json as _atomic_write_json
from kintsugi.flow.types import flow_file_lock as _locked
from kintsugi.flow.types import read_json_regular as _read_json_regular
from kintsugi.runtime.review_sanitizer import defang_control_tokens, sanitize_review_bundle

TASK_CONTEXT_PACK_SCHEMA = "KintsugiTaskContextPack/1"
EXTERNAL_ACTIONS_SCHEMA = "KintsugiExternalActionLedger/1"

CONTEXT_PACK_BUDGETS: Dict[str, int] = {
    "T1": 1200,
    "T2": 1200,
    "T3": 2000,
    "T4": 2000,
}

_SAFE_REQUEST_KEY_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_SAFE_ACTION_KIND_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_HEX_RE = re.compile(r"^[0-9a-f]{16,64}$")


class ContextBudgetOverflowError(ValueError):
    """Raised when mandatory instructions alone exceed the tier token budget."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def select_lessons_with_active_guards(
    lessons: Sequence[Mapping[str, Any]],
    *,
    active_guard_ids: Optional[Set[str]] = None,
    current_scope: str = "",
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Fail-closed lesson filter: suppress a lesson ONLY when its exact `enforced_by` guard is active and in scope."""
    guards = set(active_guard_ids or ())
    scope_norm = str(current_scope or "").strip().lower()
    kept: List[Dict[str, Any]] = []
    omitted_ids: List[str] = []
    for raw in lessons:
        if not isinstance(raw, Mapping):
            continue
        lid = str(raw.get("id") or "")
        enforced = bool(raw.get("enforced_by_guard", False))
        guard_id = str(raw.get("enforced_by") or "").strip()
        lesson_scope = str(raw.get("scope") or "").strip().lower()
        scope_match = (not lesson_scope) or (lesson_scope == "*") or (lesson_scope == scope_norm)
        if enforced and guard_id and guard_id in guards and scope_match:
            omitted_ids.append(lid or guard_id)
            continue
        kept.append(
            {
                "id": defang_control_tokens(lid)[:64],
                "text": defang_control_tokens(str(raw.get("text") or "")),
                "enforced_by": defang_control_tokens(guard_id)[:64],
            }
        )
    return kept, omitted_ids


def focus_python_symbols(target_dir: Path | str, rel_files: Sequence[str], *, max_symbols: int = 20) -> List[Dict[str, Any]]:
    """Extract compact stdlib AST symbol outlines for Python files; safe fallback on syntax errors."""
    tdir = Path(target_dir).resolve()
    out: List[Dict[str, Any]] = []
    for rel in sorted(set(str(r).strip().replace("\\", "/") for r in rel_files if str(r).strip())):
        if not rel.endswith(".py"):
            continue
        try:
            _, raw = read_confined_regular_bytes(tdir, rel)
            src = raw.decode("utf-8", errors="ignore")
            tree = ast.parse(src, filename=rel)
        except (OSError, PermissionError, ValueError, SyntaxError):
            out.append({"path": rel, "status": "FALLBACK_NO_AST", "symbols": []})
            continue
        syms: List[Dict[str, Any]] = []
        for node in tree.body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                syms.append({"name": node.name, "kind": type(node).__name__, "line": int(getattr(node, "lineno", 0))})
                if len(syms) >= max_symbols:
                    break
        out.append({"path": rel, "status": "OK", "symbols": syms})
    return out


def _read_action_ledger(run_dir: Path) -> Dict[str, Any]:
    lp = run_dir / "external_actions.json"
    if not lp.exists():
        return {"schema": EXTERNAL_ACTIONS_SCHEMA, "actions": {}}
    doc = _read_json_regular(lp)
    if doc.get("schema") != EXTERNAL_ACTIONS_SCHEMA or not isinstance(doc.get("actions"), dict):
        raise ValueError("CORRUPT_EXTERNAL_ACTION_LEDGER")
    return doc


def register_external_action(
    run_dir: Path,
    *,
    request_key: str,
    target: str,
    body: str,
    action_kind: str = "outbound_message",
) -> Dict[str, Any]:
    """Durably persist an external action under interprocess lock; block duplicate retries."""
    rk = str(request_key or "").strip()
    if not _SAFE_REQUEST_KEY_RE.match(rk):
        raise ValueError("INVALID_REQUEST_KEY")
    ak = str(action_kind or "outbound_message").strip()
    if not _SAFE_ACTION_KIND_RE.match(ak):
        raise ValueError("INVALID_ACTION_KIND")
    with _locked(run_dir / ".external_actions.lock"):
        ledger = _read_action_ledger(run_dir)
        actions: Dict[str, Any] = ledger["actions"]
        if rk in actions:
            existing = actions[rk]
            st = str(existing.get("status") or "PENDING")
            if st == "CONFIRMED":
                raise PermissionError(f"DUPLICATE_EXTERNAL_ACTION_BLOCKED:{rk}:ALREADY_CONFIRMED")
            raise PermissionError(f"RECONCILE_REQUIRED:{rk}:STATUS_{st}")
        body_sha = _sha256_text(body)
        target_sha = _sha256_text(target)
        effect_id = hashlib.sha256(f"{rk}|{ak}|{body_sha}".encode("utf-8")).hexdigest()[:16]
        entry = {
            "effect_id": effect_id,
            "request_key": rk,
            "action_kind": ak,
            "target": str(target),
            "target_sha256": target_sha,
            "body": str(body),
            "body_sha256": body_sha,
            "status": "PENDING",
            "provider_receipt": "",
            "receipt_sha256": "",
            "created_at_utc": utc_now_iso(),
            "updated_at_utc": utc_now_iso(),
        }
        actions[rk] = entry
        _atomic_write_json(run_dir / "external_actions.json", ledger)
    return {
        "effect_id": effect_id,
        "request_key": rk,
        "status": "PENDING",
        "body_sha256": body_sha,
        "ledger_ref": f"external_actions.json#{rk}",
    }


def confirm_external_action(run_dir: Path, *, request_key: str, provider_receipt: str) -> Dict[str, Any]:
    """Confirm a pending external action under lock with its receipt digest."""
    rk = str(request_key or "").strip()
    if not _SAFE_REQUEST_KEY_RE.match(rk):
        raise ValueError("INVALID_REQUEST_KEY")
    with _locked(run_dir / ".external_actions.lock"):
        ledger = _read_action_ledger(run_dir)
        actions: Dict[str, Any] = ledger["actions"]
        if rk not in actions:
            raise KeyError(f"EXTERNAL_ACTION_NOT_FOUND:{rk}")
        entry = actions[rk]
        entry["status"] = "CONFIRMED"
        entry["provider_receipt"] = str(provider_receipt or "")
        entry["receipt_sha256"] = _sha256_text(str(provider_receipt or ""))
        entry["updated_at_utc"] = utc_now_iso()
        _atomic_write_json(run_dir / "external_actions.json", ledger)
        eid = str(entry["effect_id"])
        rsha = str(entry["receipt_sha256"])
    return {"effect_id": eid, "request_key": rk, "status": "CONFIRMED", "receipt_sha256": rsha}


def export_action_pointers(run_dir: Path) -> List[Dict[str, str]]:
    """Export ONLY validated typed pointers and opaque digests (never verbatim content)."""
    try:
        ledger = _read_action_ledger(run_dir)
    except (OSError, ValueError, PermissionError):
        return [{"status": "LEDGER_ERROR", "ledger_ref": "external_actions.json"}]
    pointers: List[Dict[str, str]] = []
    for rk in sorted(ledger.get("actions", {}).keys()):
        if not _SAFE_REQUEST_KEY_RE.match(str(rk)):
            pointers.append({"status": "INVALID_POINTER", "ledger_ref": "external_actions.json"})
            continue
        entry = ledger["actions"][rk]
        eid = str(entry.get("effect_id") or "")
        bsha = str(entry.get("body_sha256") or "")
        rsha = str(entry.get("receipt_sha256") or "")
        st = str(entry.get("status") or "").upper()
        ak = str(entry.get("action_kind") or "")
        if st not in ("PENDING", "CONFIRMED", "FAILED") or not _HEX_RE.match(eid) or not _HEX_RE.match(bsha):
            pointers.append({"status": "INVALID_POINTER", "ledger_ref": f"external_actions.json#{rk}"})
            continue
        pointers.append(
            {
                "effect_id": eid,
                "request_key": rk,
                "action_kind": ak if _SAFE_ACTION_KIND_RE.match(ak) else "unknown",
                "status": st,
                "body_sha256": bsha,
                "receipt_sha256": rsha if (not rsha or _HEX_RE.match(rsha)) else "",
                "ledger_ref": f"external_actions.json#{rk}",
            }
        )
    return pointers


def record_pack_read_audit(
    run_dir: Path,
    *,
    pack_sha256: str,
    principal: str = "runtime",
    model_family: str = "unknown",
    attempt_id: str = "",
) -> Dict[str, Any]:
    """Append metadata-only pack access record using descriptor-safe no-follow open."""
    event = {
        "pack_sha256": str(pack_sha256 or ""),
        "principal": defang_control_tokens(str(principal or "runtime"))[:64],
        "model_family": defang_control_tokens(str(model_family or "unknown"))[:64],
        "attempt_id": str(attempt_id or "")[:32],
        "read_at_utc": utc_now_iso(),
    }
    log_path = run_dir / "pack_read_audit.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(log_path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"NON_REGULAR_AUDIT_LOG:{log_path}")
        line = (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        os.write(fd, line)
    finally:
        os.close(fd)
    return event


def _pack_tokens(pack: Mapping[str, Any]) -> int:
    return estimate_tokens(json.dumps(pack, sort_keys=True, separators=(",", ":")))


def build_task_context_pack(
    *,
    task_id: str,
    risk_tier: str,
    target_dir: Path | str,
    scope_files: Sequence[str],
    mandatory_instructions: Sequence[str] = (),
    lessons: Sequence[Mapping[str, Any]] = (),
    active_guard_ids: Optional[Set[str]] = None,
    current_scope: str = "",
    memory_delta: Optional[Mapping[str, Any]] = None,
    run_dir: Optional[Path] = None,
    extra_untrusted: Optional[Mapping[str, Any]] = None,
    document_pointers: Sequence[Mapping[str, Any]] = (),
    tier_lesson_cap: Optional[int] = None,
) -> Dict[str, Any]:
    """Compile a strictly bounded, sanitized, pointer-only `TaskContextPack/1`."""
    tier = str(risk_tier or "T2").upper()
    budget = CONTEXT_PACK_BUDGETS.get(tier, 1200)
    mandatory_clean = [defang_control_tokens(str(x)).strip() for x in mandatory_instructions if str(x).strip()]
    mandatory_tokens = estimate_tokens("\n".join(mandatory_clean)) if mandatory_clean else 0
    if mandatory_tokens > budget:
        raise ContextBudgetOverflowError(f"MANDATORY_CONTEXT_EXCEEDS_BUDGET:{mandatory_tokens}>{budget}:{tier}")

    kept_lessons, omitted_lessons = select_lessons_with_active_guards(
        lessons, active_guard_ids=active_guard_ids, current_scope=current_scope
    )
    if tier_lesson_cap is not None and not isinstance(tier_lesson_cap, bool) and int(tier_lesson_cap) >= 0:
        kept_lessons = kept_lessons[: int(tier_lesson_cap)]
    symbols = focus_python_symbols(target_dir, scope_files)
    valid_facts: List[Dict[str, Any]] = []
    invalidated_facts: List[Dict[str, Any]] = []
    if memory_delta:
        valid_facts, invalidated_facts = filter_valid_facts(memory_delta, target_dir)
    pointers = export_action_pointers(run_dir) if run_dir is not None else []
    doc_cap = 3 if tier in ("T3", "T4") else 2
    doc_ptrs = [
        {
            "doc_id": defang_control_tokens(str(d.get("doc_id") or ""))[:32],
            "repo": defang_control_tokens(str(d.get("repo") or ""))[:64],
            "rel_path": defang_control_tokens(str(d.get("rel_path") or ""))[:200],
            "section": defang_control_tokens(str(d.get("section") or ""))[:100],
            "line": int(d.get("line") or 1) if not isinstance(d.get("line"), bool) else 1,
            "short_sha": defang_control_tokens(str(d.get("short_sha") or ""))[:12],
            "untrusted_ref": True,
        }
        for d in document_pointers if isinstance(d, Mapping) and str(d.get("doc_id") or "").startswith("DOC-")
    ][:doc_cap]

    pack: Dict[str, Any] = {
        "schema": TASK_CONTEXT_PACK_SCHEMA,
        "task_id": str(task_id),
        "risk_tier": tier,
        "authority_source": "runtime_only",
        "token_budget": budget,
        "mandatory_tokens": mandatory_tokens,
        "mandatory_instructions": mandatory_clean,
        "lessons": list(kept_lessons),
        "omitted_enforced_lesson_ids": omitted_lessons,
        "symbol_focus": symbols,
        "verified_facts": list(valid_facts),
        "invalidated_facts": invalidated_facts,
        "external_action_pointers": pointers,
    }
    if doc_ptrs:
        pack["document_pointers"] = doc_ptrs
    if extra_untrusted:
        pack["metadata"] = sanitize_review_bundle(extra_untrusted)
    sanitized = sanitize_review_bundle(pack)
    sanitized["estimated_tokens"] = budget
    sanitized["pack_sha256"] = "0" * 64
    # Enforce hard ceiling on the final serialized pack including footer fields.
    while _pack_tokens(sanitized) > budget:
        if sanitized.get("invalidated_facts"):
            sanitized["invalidated_facts"].pop()
        elif sanitized.get("document_pointers"):
            sanitized["document_pointers"].pop()
        elif sanitized.get("symbol_focus"):
            sanitized["symbol_focus"].pop()
        elif sanitized.get("verified_facts"):
            sanitized["verified_facts"].pop()
        elif sanitized.get("lessons"):
            sanitized["lessons"].pop()
        elif sanitized.get("metadata"):
            sanitized.pop("metadata", None)
        else:
            break
    final_tokens = _pack_tokens(sanitized)
    if final_tokens > budget:
        raise ContextBudgetOverflowError(f"PACK_EXCEEDS_BUDGET:{final_tokens}>{budget}:{tier}")
    sanitized["estimated_tokens"] = final_tokens
    sanitized["pack_sha256"] = _sha256_text(json.dumps(sanitized, sort_keys=True, separators=(",", ":")))
    return sanitized
