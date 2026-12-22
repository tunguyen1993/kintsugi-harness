"""Compact `ReviewTaskSnapshot/1`, `AgentMemoryPack/1`, `SkillCard/1` & explicit catalog routing."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

from kintsugi.compressor import estimate_tokens
from kintsugi.flow.context_pack import build_task_context_pack
from kintsugi.runtime.review_sanitizer import defang_control_tokens, sanitize_review_bundle

REVIEW_TASK_SNAPSHOT_SCHEMA = "ReviewTaskSnapshot/1"
AGENT_MEMORY_PACK_SCHEMA = "AgentMemoryPack/1"
SKILL_CARD_SCHEMA = "SkillCard/1"

TIER_LESSON_CAPS: Dict[str, int] = {"T1": 3, "T2": 5, "T3": 5, "T4": 5}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_SNAPSHOT_ALLOWLIST = frozenset({
    "task_id",
    "title",
    "platform",
    "risk_tier",
    "scope_files",
    "deliverables",
    "criteria",
    "test_commands",
    "plan",
    "verified_tree_hash",
    "criteria_sha256",
    "measurement_sha256",
    "diff_summary",
    "evidence_refs",
})
_IMPERATIVE_RE = re.compile(r"^(?:[-*]\s+|\d+\.\s+|#{1,4}\s+)")
_HARD_RULE_RE = re.compile(r"\b(?:must|never|always|forbid|require|fail[- ]closed|block)\b", re.IGNORECASE)
_NEGATION_PREFIX_RE = re.compile(r"(?:\b(?:not|no|never|without|avoid|skip|disable|don't|do\s+not|cannot|can't)\s+(?:use\s+|run\s+|enable\s+|load\s+)?(?:the\s+)?[\"'`$]*)$", re.IGNORECASE)


def build_review_task_snapshot(task_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Strip planner bookkeeping/repeated metadata, retaining only essential review fields."""
    if not isinstance(task_doc, Mapping):
        raise TypeError("task_doc must be a mapping")
    projected: Dict[str, Any] = {"schema": REVIEW_TASK_SNAPSHOT_SCHEMA}
    for key in sorted(_SNAPSHOT_ALLOWLIST):
        if key in task_doc:
            projected[key] = task_doc[key]
    return sanitize_review_bundle(projected)


def build_agent_memory_pack(
    *,
    task_id: str,
    risk_tier: str,
    target_dir: Path | str,
    scope_files: Sequence[str],
    mandatory_instructions: Sequence[str] = (),
    lessons: Sequence[Mapping[str, Any]] = (),
    active_guard_ids: Optional[Set[str]] = None,
    current_scope: str = "",
    existing_pack_sha: str = "",
    expected_pack_sha: str = "",
    context_pack_stale: bool = False,
    document_pointers: Sequence[Mapping[str, Any]] = (),
    memory_delta: Optional[Mapping[str, Any]] = None,
    run_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Return a short pointer only when BOTH SHAs are valid 64-hex and match and pack is not stale."""
    tier = str(risk_tier or "T2").upper()
    ex_sha = str(existing_pack_sha or "").strip().lower()
    want_sha = str(expected_pack_sha or "").strip().lower()
    if (
        not context_pack_stale
        and _HEX64_RE.fullmatch(ex_sha)
        and _HEX64_RE.fullmatch(want_sha)
        and ex_sha == want_sha
    ):
        return {
            "schema": AGENT_MEMORY_PACK_SCHEMA,
            "mode": "POINTER_ONLY",
            "task_id": defang_control_tokens(str(task_id))[:64],
            "risk_tier": tier,
            "context_pack_sha": ex_sha,
            "reused": True,
        }

    cap = TIER_LESSON_CAPS.get(tier, 5)
    pack = build_task_context_pack(
        task_id=task_id,
        risk_tier=tier,
        target_dir=target_dir,
        scope_files=scope_files,
        mandatory_instructions=mandatory_instructions,
        lessons=lessons,
        active_guard_ids=active_guard_ids,
        current_scope=current_scope,
        memory_delta=memory_delta,
        run_dir=run_dir,
        document_pointers=document_pointers,
        tier_lesson_cap=cap,
    )
    return {
        "schema": AGENT_MEMORY_PACK_SCHEMA,
        "mode": "FULL_REBUILD",
        "task_id": defang_control_tokens(str(task_id))[:64],
        "risk_tier": tier,
        "lesson_cap": cap,
        "context_pack_sha": pack["pack_sha256"],
        "reused": False,
        "context_pack": pack,
    }


def distill_skill_card(markdown_text: str, *, skill_id: str, max_tokens: int = 240) -> Dict[str, Any]:
    """Distill verbose skill markdown per-line preserving headings & hard rules strictly within budget."""
    budget = max(1, int(max_tokens))
    raw_lines = str(markdown_text or "").splitlines()
    # Defang per line to preserve markdown line/heading structure.
    lines = [defang_control_tokens(ln).strip() for ln in raw_lines]
    lines = [ln for ln in lines if ln]
    prioritized: List[str] = []
    secondary: List[str] = []
    for ln in lines:
        if ln.startswith("#") or _HARD_RULE_RE.search(ln):
            prioritized.append(ln[:180])
        elif _IMPERATIVE_RE.match(ln):
            secondary.append(ln[:160])

    selected: List[str] = []
    used = 0
    for ln in prioritized + secondary:
        cost = estimate_tokens(ln) + 1
        if used + cost > budget:
            break
        selected.append(ln)
        used += cost

    body = "\n".join(selected)
    if not body and lines:
        body = lines[0]
    while estimate_tokens(body) > budget and body:
        body = body[: max(0, len(body) - 4)].rstrip()

    raw_tokens = estimate_tokens("\n".join(lines))
    card_tokens = estimate_tokens(body)
    return {
        "schema": SKILL_CARD_SCHEMA,
        "skill_id": defang_control_tokens(str(skill_id or "unknown"))[:80],
        "card_text": body,
        "raw_tokens": raw_tokens,
        "estimated_tokens": card_tokens,
        "token_budget": budget,
        "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }


def resolve_skill_route(
    task_text: str,
    catalog_skills: Sequence[Mapping[str, Any]],
    *,
    explicit_skill: str = "",
) -> Dict[str, Any]:
    """Enforce `active_prompt_injection=False` and ignore negated skill mentions."""
    explicit_norm = str(explicit_skill or "").strip().lower()
    task_norm = str(task_text or "").lower()
    matched: List[Dict[str, Any]] = []
    for item in catalog_skills:
        if not isinstance(item, Mapping):
            continue
        sid = str(item.get("id") or item.get("name") or "").strip()
        if not sid:
            continue
        sid_low = sid.lower()
        is_exact = bool(explicit_norm) and sid_low == explicit_norm
        named_in_task = False
        if not is_exact:
            for m in re.finditer(rf"(?<![a-z0-9_-]){re.escape(sid_low)}(?![a-z0-9_-])", task_norm):
                prefix = task_norm[max(0, m.start() - 32):m.start()]
                if not _NEGATION_PREFIX_RE.search(prefix):
                    named_in_task = True
                    break
        if is_exact or named_in_task:
            matched.append({
                "id": defang_control_tokens(sid)[:80],
                "path": defang_control_tokens(str(item.get("path") or ""))[:200],
                "activation": "EXPLICIT_FLAG" if is_exact else "EXPLICIT_TASK_MENTION",
            })
    return {
        "active_prompt_injection": False,
        "matched_skills": matched,
        "selected_count": len(matched),
    }


def canonical_snapshot_sha256(snapshot: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a sanitized review task snapshot."""
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()
