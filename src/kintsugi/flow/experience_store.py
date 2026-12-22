"""Shadow-only verified experience store (`VerifiedExperience/1`) for bounded harness adaptation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Union

from kintsugi.flow.evidence_views import assert_no_evaluator_leak
from kintsugi.flow.guards import scan_bytes_leaks_chunked, validate_task_id
from kintsugi.flow.review_snapshot import build_agent_memory_pack
from kintsugi.flow.types import atomic_write_json, flow_file_lock
from kintsugi.runtime.review_sanitizer import defang_control_tokens

EXPERIENCE_SCHEMA = "VerifiedExperience/1"
EXPERIENCE_STORE_SCHEMA = "VerifiedExperienceStore/1"
TIER_EXPERIENCE_CAPS: Dict[str, int] = {"T1": 3, "T2": 5, "T3": 5, "T4": 5}
ACTIVE_EXPERIENCE_STATUSES = frozenset({"SHADOW"})
INACTIVE_EXPERIENCE_STATUSES = frozenset({"RETIRED", "EXPIRED"})
RETIRE_ALLOWED_STATUSES = frozenset({"RETIRED", "EXPIRED"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_FORBIDDEN_TRAJECTORY_FIELDS = frozenset({
    "raw_trajectory", "trajectory", "messages", "transcript",
    "conversation", "prompt_history", "tool_outputs", "stdout", "stderr",
})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_domain(domain: str) -> str:
    clean = str(domain or "").strip().lower()
    if not _DOMAIN_RE.match(clean):
        raise ValueError(f"INVALID_DOMAIN:{domain!r}")
    return clean


def _normalize_iso_utc(raw: str, field_name: str) -> str:
    clean = str(raw or "").strip()
    if not clean:
        return ""
    if not _ISO_UTC_RE.match(clean):
        raise ValueError(f"INVALID_UTC_TIMESTAMP:{field_name}:{raw!r}")
    try:
        datetime.fromisoformat(clean[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"INVALID_UTC_CALENDAR_DATE:{field_name}:{raw!r}") from exc
    return clean


def _assert_no_symlink_target(path: Path) -> None:
    if path.is_symlink():
        raise PermissionError(f"SYMLINK_FORBIDDEN:{path}")
    if path.parent.is_symlink():
        raise PermissionError(f"SYMLINK_PARENT_FORBIDDEN:{path.parent}")


def _read_store_doc(store_path: Path) -> Dict[str, Any]:
    _assert_no_symlink_target(store_path)
    if not store_path.exists():
        return {"schema": EXPERIENCE_STORE_SCHEMA, "entries": []}
    fd = os.open(str(store_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    fh_opened = False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PermissionError(f"NOT_REGULAR_FILE:{store_path}")
        fh_opened = True
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = fh.read()
    finally:
        if not fh_opened:
            os.close(fd)
    doc = json.loads(raw)
    if not isinstance(doc, Mapping) or doc.get("schema") != EXPERIENCE_STORE_SCHEMA:
        raise ValueError("INVALID_EXPERIENCE_STORE_SCHEMA")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        raise ValueError("INVALID_EXPERIENCE_STORE_ENTRIES")
    return {"schema": EXPERIENCE_STORE_SCHEMA, "entries": [dict(e) for e in entries if isinstance(e, Mapping)]}


def _reject_trajectory_fields(node: Any) -> None:
    if isinstance(node, Mapping):
        for ek, ev in node.items():
            if str(ek).strip().lower() in _FORBIDDEN_TRAJECTORY_FIELDS:
                raise ValueError(f"RAW_TRAJECTORY_FORBIDDEN:{ek}")
            _reject_trajectory_fields(ev)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _reject_trajectory_fields(item)


def _scan_payload_fail_closed(payload: Mapping[str, Any]) -> None:
    raw_bytes = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    leaks = scan_bytes_leaks_chunked(raw_bytes, public_external=True)
    if leaks:
        raise ValueError(f"EXPERIENCE_DLP_REJECTED:{','.join(leaks)}")
    assert_no_evaluator_leak(payload)


def _compute_experience_id(entry_core: Mapping[str, Any]) -> str:
    canonical = json.dumps(entry_core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "exp-" + hashlib.sha256(canonical).hexdigest()[:16]


def load_experiences(store_path: Union[Path, str]) -> List[Dict[str, Any]]:
    """Load all experience entries safely without following symlinks."""
    return _read_store_doc(Path(store_path))["entries"]


def record_experience(
    store_path: Union[Path, str], *, cue: str = "", lesson: str = "", domain: str = "",
    evidence_sha256: str = "", task_id: str = "", task_order: int = 0,
    changed_components: Sequence[str] = (), confounded: bool = False,
    ablation_verified: bool = False, expires_at_utc: str = "", no_entry: bool = False,
    extra_fields: Optional[Mapping[str, Any]] = None, recorded_at_utc: str = "",
) -> Dict[str, Any]:
    """Record a shadow-only `VerifiedExperience/1` entry, or emit explicit `NO_ENTRY`."""
    clean_cue = str(cue or "").strip()
    clean_lesson = str(lesson or "").strip()
    clean_sha = str(evidence_sha256 or "").strip().lower()
    if no_entry is True or not clean_cue or not clean_lesson or not clean_sha:
        return {"ok": True, "recorded": False, "reason": "NO_ENTRY"}

    if not _HEX64_RE.match(clean_sha):
        raise ValueError("INVALID_EVIDENCE_SHA256")
    clean_domain = _normalize_domain(domain)
    clean_tid = validate_task_id(task_id) if str(task_id or "").strip() else "unspecified"
    if type(task_order) is not int or task_order < 0:
        raise ValueError(f"INVALID_TASK_ORDER:{task_order!r}")
    if type(confounded) is not bool or type(ablation_verified) is not bool:
        raise ValueError("INVALID_CONFOUNDED_OR_ABLATION_BOOL")
    clean_exp_utc = _normalize_iso_utc(expires_at_utc, "expires_at_utc")
    clean_rec_utc = _normalize_iso_utc(recorded_at_utc, "recorded_at_utc") or _utc_now_iso()

    if extra_fields is not None:
        if not isinstance(extra_fields, Mapping):
            raise ValueError("INVALID_EXTRA_FIELDS")
        _reject_trajectory_fields(extra_fields)
        _scan_payload_fail_closed(extra_fields)

    _scan_payload_fail_closed({"cue": clean_cue, "lesson": clean_lesson, "domain": clean_domain, "task_id": clean_tid})
    comps = sorted({str(c).strip() for c in (changed_components or ()) if str(c).strip()})
    core = {
        "schema": EXPERIENCE_SCHEMA, "domain": clean_domain, "task_id": clean_tid,
        "task_order": task_order, "cue": defang_control_tokens(clean_cue)[:240],
        "lesson": defang_control_tokens(clean_lesson)[:480], "evidence_sha256": clean_sha,
        "changed_components": comps, "confounded": confounded or (len(comps) > 1 and not ablation_verified),
        "expires_at_utc": clean_exp_utc,
    }
    exp_id = _compute_experience_id(core)
    entry: Dict[str, Any] = {"experience_id": exp_id, **core, "status": "SHADOW", "recorded_at_utc": clean_rec_utc}
    _scan_payload_fail_closed(entry)

    target = Path(store_path)
    _assert_no_symlink_target(target)
    with flow_file_lock(target.parent / f".{target.name}.lock"):
        doc = _read_store_doc(target)
        for existing in doc["entries"]:
            if existing.get("experience_id") == exp_id:
                return {"ok": True, "recorded": False, "reason": "DUPLICATE", "experience_id": exp_id, "entry": dict(existing)}
        doc["entries"].append(entry)
        atomic_write_json(target, doc)
    return {"ok": True, "recorded": True, "reason": "RECORDED_SHADOW", "experience_id": exp_id, "entry": entry}


def update_experience_status(store_path: Union[Path, str], experience_id: str, *, new_status: str) -> Dict[str, Any]:
    """Transition an existing experience strictly to `RETIRED` or `EXPIRED` (never `ENFORCED`)."""
    target_status = str(new_status or "").strip().upper()
    if target_status not in RETIRE_ALLOWED_STATUSES:
        raise ValueError(f"INVALID_RETIRE_STATUS:{new_status!r}")
    target = Path(store_path)
    _assert_no_symlink_target(target)
    with flow_file_lock(target.parent / f".{target.name}.lock"):
        doc = _read_store_doc(target)
        for entry in doc["entries"]:
            if entry.get("experience_id") == experience_id:
                entry["status"] = target_status
                atomic_write_json(target, doc)
                return {"ok": True, "updated": True, "experience_id": experience_id, "status": target_status}
    return {"ok": False, "updated": False, "reason": "EXPERIENCE_NOT_FOUND", "experience_id": experience_id}


def _validate_stored_entry(
    item: Any, *, target_domain: str, max_task_order: Optional[int],
    check_now: str, include_confounded: bool,
) -> Optional[Dict[str, Any]]:
    if not isinstance(item, Mapping) or item.get("schema") != EXPERIENCE_SCHEMA:
        return None
    if str(item.get("domain") or "").strip().lower() != target_domain:
        return None
    status = str(item.get("status") or "").strip().upper()
    if status in INACTIVE_EXPERIENCE_STATUSES or status not in ACTIVE_EXPERIENCE_STATUSES:
        return None
    order = item.get("task_order")
    if type(order) is not int or order < 0 or (max_task_order is not None and order >= max_task_order):
        return None
    conf = item.get("confounded")
    if type(conf) is not bool or (not include_confounded and conf):
        return None
    cue, lesson = item.get("cue"), item.get("lesson")
    ev_sha, tid = item.get("evidence_sha256"), item.get("task_id")
    comps = item.get("changed_components")
    if (
        type(cue) is not str or not cue.strip() or type(lesson) is not str or not lesson.strip()
        or type(ev_sha) is not str or not _HEX64_RE.match(ev_sha.strip().lower())
        or type(tid) is not str or not isinstance(comps, list) or not all(type(c) is str for c in comps)
    ):
        return None
    try:
        if tid != "unspecified":
            validate_task_id(tid)
        exp_utc = _normalize_iso_utc(str(item.get("expires_at_utc") or ""), "expires_at_utc")
        rec_utc = _normalize_iso_utc(str(item.get("recorded_at_utc") or ""), "recorded_at_utc")
        if not rec_utc or rec_utc > check_now or (exp_utc and exp_utc <= check_now):
            return None
        _reject_trajectory_fields(item)
        _scan_payload_fail_closed(item)
    except ValueError:
        return None
    core = {
        "schema": EXPERIENCE_SCHEMA, "domain": target_domain, "task_id": tid,
        "task_order": order, "cue": cue, "lesson": lesson,
        "evidence_sha256": ev_sha.strip().lower(), "changed_components": comps,
        "confounded": conf, "expires_at_utc": exp_utc,
    }
    if item.get("experience_id") != _compute_experience_id(core):
        return None
    return dict(item)


def select_experiences(
    store_or_entries: Union[Path, str, Sequence[Mapping[str, Any]]], *, domain: str,
    max_task_order: Optional[int] = None, risk_tier: str = "T2",
    now_utc: Optional[str] = None, include_confounded: bool = True,
) -> List[Dict[str, Any]]:
    """Select active SHADOW experiences with strict domain isolation, future exclusion, and tier caps."""
    target_domain = _normalize_domain(domain)
    if max_task_order is not None and (type(max_task_order) is not int or max_task_order < 0):
        raise ValueError(f"INVALID_MAX_TASK_ORDER:{max_task_order!r}")
    cap = TIER_EXPERIENCE_CAPS.get(str(risk_tier or "T2").strip().upper(), 5)
    check_now = _normalize_iso_utc(now_utc or "", "now_utc") or _utc_now_iso()
    raw_entries: Sequence[Mapping[str, Any]] = (
        load_experiences(store_or_entries) if isinstance(store_or_entries, (Path, str)) else list(store_or_entries)
    )
    eligible: List[Dict[str, Any]] = []
    for item in raw_entries:
        valid = _validate_stored_entry(
            item, target_domain=target_domain, max_task_order=max_task_order,
            check_now=check_now, include_confounded=include_confounded,
        )
        if valid is not None:
            eligible.append(valid)
    eligible.sort(key=lambda e: (1 if e.get("confounded") else 0, -int(e.get("task_order", 0)), str(e.get("experience_id", ""))))
    return eligible[:cap]


def build_experience_pack(
    *, task_id: str, risk_tier: str, target_dir: Union[Path, str], scope_files: Sequence[str],
    domain: str, store_or_entries: Union[Path, str, Sequence[Mapping[str, Any]]],
    max_task_order: Optional[int] = None, mandatory_instructions: Sequence[str] = (),
    active_guard_ids: Optional[Set[str]] = None, current_scope: str = "",
    existing_pack_sha: str = "", expected_pack_sha: str = "", context_pack_stale: bool = False,
    document_pointers: Sequence[Mapping[str, Any]] = (), memory_delta: Optional[Mapping[str, Any]] = None,
    run_dir: Optional[Path] = None, now_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Select scoped SHADOW experiences and embed them into `AgentMemoryPack/1`."""
    selected = select_experiences(
        store_or_entries, domain=domain, max_task_order=max_task_order, risk_tier=risk_tier, now_utc=now_utc,
    )
    lessons = [
        {"id": str(e.get("experience_id") or ""), "text": f"[{e.get('cue', '')}] {e.get('lesson', '')}",
         "enforced_by": "", "scope": str(e.get("domain") or "")}
        for e in selected
    ]
    memory_pack = build_agent_memory_pack(
        task_id=task_id, risk_tier=risk_tier, target_dir=target_dir, scope_files=scope_files,
        mandatory_instructions=mandatory_instructions, lessons=lessons, active_guard_ids=active_guard_ids,
        current_scope=current_scope or domain, existing_pack_sha=existing_pack_sha,
        expected_pack_sha=expected_pack_sha, context_pack_stale=context_pack_stale,
        document_pointers=document_pointers, memory_delta=memory_delta, run_dir=run_dir,
    )
    return {
        "schema": EXPERIENCE_SCHEMA,
        "domain": _normalize_domain(domain),
        "experience_ids": [str(e.get("experience_id") or "") for e in selected],
        "selected_count": len(selected),
        "memory_pack": memory_pack,
    }
