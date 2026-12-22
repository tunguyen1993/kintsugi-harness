"""`RedOnBase/1` genuine test-failure gate & `RuntimeCaseCoverage/1` 13-class edge coverage lock."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Set

from kintsugi.flow.guards import validate_exec_argv
from kintsugi.runtime.review_sanitizer import defang_control_tokens

RED_ON_BASE_SCHEMA = "RedOnBase/1"
RUNTIME_COVERAGE_SCHEMA = "RuntimeCaseCoverage/1"

RUNTIME_CASE_KINDS = frozenset({"happy", "negative", "edge"})
RUNTIME_EDGE_CLASSES: Dict[str, str] = {
    "empty": "Empty inputs, lists, or filters",
    "invalid_input": "Malformed formats, negatives, wrong types",
    "boundary": "Zero, min/max, length limits, rounding",
    "special_chars": "Unicode, emoji, quotes, long strings",
    "persistence": "Reload and verify durable state",
    "network_error": "API error/timeout without partial writes",
    "permission": "Unauthorized actor blocked (401/403)",
    "duplicate_submit": "Repeated submission stays idempotent",
    "state_transition": "Forbidden action on terminal state",
    "multi_region": "Locale, timezone, currency isolation",
    "large_data": "Pagination, batch size, large payloads",
    "concurrency": "Concurrent writers / race safety",
    "legacy_data": "Records missing newly added fields",
}

TIER_REQUIRED_EDGE_CLASSES: Dict[str, List[str]] = {
    "T1": ["empty", "special_chars"],
    "T2": ["empty", "special_chars", "invalid_input", "boundary", "network_error"],
    "T3": ["empty", "special_chars", "invalid_input", "boundary", "network_error", "permission", "duplicate_submit", "state_transition", "persistence"],
    "T4": sorted(RUNTIME_EDGE_CLASSES.keys()),
}

_SYNTAX_IMPORT_RE = re.compile(r"\b(?:SyntaxError|IndentationError|ImportError|ModuleNotFoundError|NameError|ReferenceError|TypeError)\b")
_COLLECTION_ERR_RE = re.compile(r"(?:ERROR collecting|no tests ran|collected 0 items|error: could not compile)", re.IGNORECASE)
_ENV_ERR_RE = re.compile(r"(?:command not found|No such file or directory|PermissionError|ENOSPC|FileNotFoundError)", re.IGNORECASE)
_STRONG_ASSERT_FAIL_RE = re.compile(r"(?:\bAssertionError\b|\bpanicked at\b.*\bassert|\bassertion\s+(?:`[^`]+`\s+)?failed\b|\bAssertionFailed\b|\bE\s+assert\b|FAIL:\s+\S+\s+\()", re.IGNORECASE)

_DIFF_EDGE_TRIGGERS: List[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:auth|rbac|role|permission|jwt|guard)\b", re.IGNORECASE), "permission"),
    (re.compile(r"\b(?:price|amount|decimal|round|balance|ledger|tax)\b", re.IGNORECASE), "boundary"),
    (re.compile(r"\b(?:lock|mutex|flock|async|thread|race|concurrent)\b", re.IGNORECASE), "concurrency"),
    (re.compile(r"\b(?:retry|idempoten\w*|dedup\w*|request_key)\b", re.IGNORECASE), "duplicate_submit"),
    (re.compile(r"\b(?:timeout|fetch|http|request|socket)\b", re.IGNORECASE), "network_error"),
    (re.compile(r"\b(?:locale|timezone|currency|region|i18n)\b", re.IGNORECASE), "multi_region"),
]


def _normalize_tier(risk_tier: str) -> str:
    tier = str(risk_tier or "").strip().upper()
    if tier not in TIER_REQUIRED_EDGE_CLASSES:
        raise ValueError(f"INVALID_RISK_TIER:{risk_tier}")
    return tier


def classify_red_on_base_outcome(returncode: int, stdout: str, stderr: str) -> str:
    """Classify base-branch test execution; ONLY `RED_ASSERTION_FAIL` proves a test catches the bug."""
    if returncode == 0:
        return "PASS_ON_BASE"
    combined = f"{stdout or ''}\n{stderr or ''}"
    if _COLLECTION_ERR_RE.search(combined):
        return "COLLECTION_ERROR"
    if _SYNTAX_IMPORT_RE.search(combined):
        return "SYNTAX_OR_IMPORT_ERROR"
    if _ENV_ERR_RE.search(combined):
        return "ENV_OR_TOOL_ERROR"
    if _STRONG_ASSERT_FAIL_RE.search(combined):
        return "RED_ASSERTION_FAIL"
    return "ENV_OR_TOOL_ERROR"


def verify_red_on_base(argv: Sequence[str], cwd: Path | str, *, timeout_sec: int = 60) -> Dict[str, Any]:
    """Run a new test command on the unmodified base checkout and prove genuine assertion failure."""
    clean_argv = validate_exec_argv(argv)
    try:
        proc = subprocess.run(
            clean_argv,
            cwd=str(Path(cwd).resolve()),
            capture_output=True,
            text=True,
            timeout=max(1, int(timeout_sec)),
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"schema": RED_ON_BASE_SCHEMA, "ok": False, "outcome": "TIMEOUT", "returncode": -1, "diagnostic": "RED_ON_BASE_TIMEOUT"}
    except (OSError, FileNotFoundError) as exc:
        return {"schema": RED_ON_BASE_SCHEMA, "ok": False, "outcome": "ENV_OR_TOOL_ERROR", "returncode": -1, "diagnostic": defang_control_tokens(str(exc))[:240]}
    outcome = classify_red_on_base_outcome(proc.returncode, proc.stdout, proc.stderr)
    diag = defang_control_tokens((proc.stderr or proc.stdout or "")[-400:])
    return {
        "schema": RED_ON_BASE_SCHEMA,
        "ok": outcome == "RED_ASSERTION_FAIL",
        "outcome": outcome,
        "returncode": proc.returncode,
        "diagnostic": diag,
    }


def derive_required_edge_classes(risk_tier: str, diff_text: str = "") -> List[str]:
    """Union tier-required edge classes with diff-triggered risk classes."""
    tier = _normalize_tier(risk_tier)
    req: Set[str] = set(TIER_REQUIRED_EDGE_CLASSES[tier])
    if diff_text:
        for pat, cls_name in _DIFF_EDGE_TRIGGERS:
            if pat.search(diff_text):
                req.add(cls_name)
    return sorted(req)


def _canonical_plan_sha(core: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()


def plan_runtime_case_coverage(
    task_id: str,
    risk_tier: str,
    cases: Sequence[Mapping[str, Any]],
    *,
    diff_text: str = "",
) -> Dict[str, Any]:
    """Lock a SHA-256-bound runtime coverage plan enforcing `happy+negative+edge` and required classes."""
    tier = _normalize_tier(risk_tier)
    required_classes = derive_required_edge_classes(tier, diff_text)
    if not isinstance(cases, Sequence) or isinstance(cases, (str, bytes)) or not cases:
        raise ValueError("NON_EMPTY_COVERAGE_CASES_REQUIRED")

    norm_cases: List[Dict[str, str]] = []
    seen_ids: Set[str] = set()
    seen_kinds: Set[str] = set()
    seen_edges: Set[str] = set()
    for raw in cases:
        if not isinstance(raw, Mapping):
            raise ValueError("COVERAGE_CASE_MUST_BE_MAPPING")
        cid = str(raw.get("id") or "").strip()
        kind = str(raw.get("kind") or "").strip().lower()
        eclass = str(raw.get("edge_class") or "").strip().lower()
        if not cid or cid in seen_ids:
            raise ValueError(f"INVALID_OR_DUPLICATE_CASE_ID:{cid}")
        if kind not in RUNTIME_CASE_KINDS:
            raise ValueError(f"INVALID_CASE_KIND:{kind}")
        if eclass and eclass not in RUNTIME_EDGE_CLASSES:
            raise ValueError(f"UNKNOWN_EDGE_CLASS:{eclass}")
        seen_ids.add(cid)
        seen_kinds.add(kind)
        if eclass:
            seen_edges.add(eclass)
        norm_cases.append({"id": cid, "kind": kind, "edge_class": eclass})

    missing_kinds = sorted(RUNTIME_CASE_KINDS - seen_kinds)
    missing_edges = sorted(set(required_classes) - seen_edges)
    if missing_kinds:
        raise ValueError(f"MISSING_CASE_KINDS:{missing_kinds}")
    if missing_edges:
        raise ValueError(f"MISSING_REQUIRED_EDGE_CLASSES:{missing_edges}")

    core = {
        "schema": RUNTIME_COVERAGE_SCHEMA,
        "task_id": str(task_id),
        "risk_tier": tier,
        "required_edge_classes": required_classes,
        "cases": sorted(norm_cases, key=lambda c: c["id"]),
    }
    return {**core, "plan_sha256": _canonical_plan_sha(core)}


def verify_runtime_case_coverage(plan_doc: Mapping[str, Any], results_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Re-validate tier/edge completeness, locked `plan_sha256`, and reject duplicate/failed case results."""
    if not isinstance(plan_doc, Mapping) or plan_doc.get("schema") != RUNTIME_COVERAGE_SCHEMA:
        return {"ok": False, "reason": "INVALID_PLAN_SCHEMA"}
    if not isinstance(results_doc, Mapping):
        return {"ok": False, "reason": "INVALID_RESULTS_SCHEMA"}
    try:
        tier = _normalize_tier(str(plan_doc.get("risk_tier") or ""))
    except ValueError:
        return {"ok": False, "reason": "INVALID_PLAN_TIER"}

    raw_plan_cases = plan_doc.get("cases")
    if not isinstance(raw_plan_cases, list) or not raw_plan_cases:
        return {"ok": False, "reason": "EMPTY_OR_INVALID_PLAN_CASES"}

    core = {k: plan_doc.get(k) for k in ("schema", "task_id", "risk_tier", "required_edge_classes", "cases")}
    expected_sha = _canonical_plan_sha(core)
    if str(plan_doc.get("plan_sha256") or "") != expected_sha:
        return {"ok": False, "reason": "PLAN_SHA_MISMATCH"}
    if str(results_doc.get("plan_sha256") or "") != expected_sha:
        return {"ok": False, "reason": "RESULTS_PLAN_SHA_MISMATCH"}

    # Re-enforce tier & kind completeness (rejects forged empty/incomplete signed plans).
    plan_kinds: Set[str] = set()
    plan_edges: Set[str] = set()
    plan_ids: List[str] = []
    for c in raw_plan_cases:
        if not isinstance(c, Mapping) or not isinstance(c.get("id"), str) or not c["id"].strip():
            return {"ok": False, "reason": "INVALID_PLAN_CASE_ENTRY"}
        plan_ids.append(c["id"])
        plan_kinds.add(str(c.get("kind") or "").lower())
        ec = str(c.get("edge_class") or "").lower()
        if ec:
            plan_edges.add(ec)
    if len(plan_ids) != len(set(plan_ids)):
        return {"ok": False, "reason": "DUPLICATE_PLAN_CASE_ID"}
    if not RUNTIME_CASE_KINDS.issubset(plan_kinds):
        return {"ok": False, "reason": "PLAN_MISSING_CASE_KINDS"}
    required_for_tier = set(TIER_REQUIRED_EDGE_CLASSES[tier])
    declared_req = set(str(x) for x in (plan_doc.get("required_edge_classes") or ()))
    if not (required_for_tier | declared_req).issubset(plan_edges):
        return {"ok": False, "reason": "PLAN_MISSING_REQUIRED_EDGE_CLASSES"}

    raw_results = results_doc.get("cases")
    if not isinstance(raw_results, list):
        return {"ok": False, "reason": "RESULTS_CASES_NOT_LIST"}
    status_by_id: Dict[str, str] = {}
    duplicates: List[str] = []
    for entry in raw_results:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("id"), str):
            return {"ok": False, "reason": "INVALID_RESULT_ENTRY"}
        cid = entry["id"]
        if cid in status_by_id:
            duplicates.append(cid)
            continue
        status_by_id[cid] = str(entry.get("status") or "").strip().lower()
    if duplicates:
        return {"ok": False, "reason": "DUPLICATE_RESULT_CASE_IDS", "duplicate_cases": sorted(set(duplicates))}

    failed: List[str] = []
    missing: List[str] = []
    for cid in plan_ids:
        if cid not in status_by_id:
            missing.append(cid)
        elif status_by_id[cid] != "passed":
            failed.append(f"{cid}:{status_by_id[cid]}")
    ok = not missing and not failed
    return {"ok": ok, "plan_sha256": expected_sha, "missing_cases": missing, "failed_cases": failed}
