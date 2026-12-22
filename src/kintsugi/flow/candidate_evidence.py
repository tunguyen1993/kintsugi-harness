"""Provenance-bound evidence contract & comparability checks (`CandidateEvidence/1`)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from kintsugi.flow.trial_plan import compute_config_sha256, resolve_plan_effective_configs, validate_trial_plan
from kintsugi.runtime.verification_bundle import verify_and_replay_bundle

CANDIDATE_EVIDENCE_SCHEMA = "CandidateEvidence/1"
VALID_EXECUTION_STATUS = frozenset({"completed", "failed", "timeout", "error", "cancelled"})
VALID_DELIVERY_STATUS = frozenset({"delivered", "missing", "rejected"})
VALID_VERIFICATION_STATUS = frozenset({"verified_pass", "verified_fail", "red_on_base", "unverified"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA_FIELDS: Tuple[str, ...] = (
    "plan_sha256",
    "parent_sha256",
    "baseline_tree_sha256",
    "candidate_tree_sha256",
    "effective_config_sha256",
    "criteria_sha256",
    "measurement_sha256",
    "coverage_plan_sha256",
    "verification_payload_digest",
)
_COMPARABLE_FIELDS: Tuple[str, ...] = (
    "task_id",
    "plan_sha256",
    "criteria_sha256",
    "measurement_sha256",
    "coverage_plan_sha256",
    "baseline_tree_sha256",
)


def compute_evidence_digest(evidence: Mapping[str, Any]) -> str:
    """Return canonical SHA-256 hex digest of a `CandidateEvidence/1` record."""
    clean = {k: v for k, v in evidence.items() if k != "evidence_digest"}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value.strip().lower()))


def _strip_sha256_prefix(value: Any) -> str:
    raw = str(value or "").strip().lower()
    return raw[7:] if raw.startswith("sha256:") else raw


def _nonneg_int_ok(value: Any) -> bool:
    return type(value) is int and value >= 0


def build_candidate_evidence(
    *,
    task_id: str,
    plan_sha256: str,
    candidate_id: str,
    parent_sha256: str,
    baseline_tree_sha256: str,
    candidate_tree_sha256: str,
    effective_config_sha256: str,
    criteria_sha256: str,
    measurement_sha256: str,
    coverage_plan_sha256: str,
    verification_payload_digest: str,
    execution_status: str,
    delivery_status: str,
    verification_status: str,
    input_tokens: int,
    output_tokens: int,
    latency_ms: int,
    criteria_passed: int,
    criteria_total: int,
    policy_ok: bool = True,
    weakening_ok: bool = True,
    dlp_ok: bool = True,
    sandbox_verified: bool = True,
    is_baseline: bool = False,
    red_on_base_verified: bool = False,
    changed_components: Optional[List[str]] = None,
    ablation_verified: bool = False,
    config_snapshot: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct a canonical `CandidateEvidence/1` dict with confounded tagging."""
    for bname, bval in (
        ("policy_ok", policy_ok), ("weakening_ok", weakening_ok), ("dlp_ok", dlp_ok),
        ("sandbox_verified", sandbox_verified), ("is_baseline", is_baseline),
        ("red_on_base_verified", red_on_base_verified), ("ablation_verified", ablation_verified),
    ):
        if type(bval) is not bool:
            raise ValueError(f"INVALID_BOOL:{bname}")
    comps = sorted({str(c).strip() for c in (changed_components or []) if str(c).strip()})
    confounded = len(comps) > 1 and not ablation_verified
    doc: Dict[str, Any] = {
        "schema": CANDIDATE_EVIDENCE_SCHEMA,
        "task_id": str(task_id),
        "plan_sha256": str(plan_sha256).lower(),
        "candidate_id": str(candidate_id),
        "parent_sha256": str(parent_sha256).lower(),
        "baseline_tree_sha256": str(baseline_tree_sha256).lower(),
        "candidate_tree_sha256": str(candidate_tree_sha256).lower(),
        "effective_config_sha256": str(effective_config_sha256).lower(),
        "criteria_sha256": str(criteria_sha256).lower(),
        "measurement_sha256": str(measurement_sha256).lower(),
        "coverage_plan_sha256": str(coverage_plan_sha256).lower(),
        "verification_payload_digest": str(verification_payload_digest).lower(),
        "execution_status": str(execution_status),
        "delivery_status": str(delivery_status),
        "verification_status": str(verification_status),
        "input_tokens": int(input_tokens),
        "output_tokens": int(output_tokens),
        "latency_ms": int(latency_ms),
        "criteria_passed": int(criteria_passed),
        "criteria_total": int(criteria_total),
        "policy_ok": policy_ok,
        "weakening_ok": weakening_ok,
        "dlp_ok": dlp_ok,
        "sandbox_verified": sandbox_verified,
        "is_baseline": is_baseline,
        "red_on_base_verified": red_on_base_verified,
        "changed_components": comps,
        "ablation_verified": ablation_verified,
        "confounded": confounded,
    }
    if config_snapshot is not None:
        doc["config_snapshot"] = dict(config_snapshot)
    doc["evidence_digest"] = compute_evidence_digest(doc)
    return doc


def verify_candidate_evidence(
    evidence: Mapping[str, Any],
    *,
    plan: Mapping[str, Any],
    expected_baseline_tree_sha256: str = "",
    expected_criteria_sha256: str = "",
    expected_coverage_plan_sha256: str = "",
    bundle_path: Optional[Union_Path] = None,
    workspace_root: Optional[Union_Path] = None,
    trust_dir: Optional[Union_Path] = None,
    require_sandbox: bool = True,
    allow_verified_fail: bool = False,
) -> Dict[str, Any]:
    """Fail-closed validation of `CandidateEvidence/1` including optional Ed25519 bundle verification."""
    errors: List[str] = []
    if not isinstance(evidence, Mapping):
        return {"ok": False, "eligible": False, "errors": ["EVIDENCE_NOT_MAPPING"], "confounded": False}
    if evidence.get("schema") != CANDIDATE_EVIDENCE_SCHEMA:
        errors.append("INVALID_EVIDENCE_SCHEMA")

    plan_check = validate_trial_plan(plan)
    if not plan_check["ok"]:
        errors.append(f"INVALID_PLAN:{','.join(plan_check['errors'])}")

    for sf in _SHA_FIELDS:
        if not _is_hex64(evidence.get(sf)):
            errors.append(f"INVALID_SHA256:{sf}")

    if str(evidence.get("plan_sha256") or "").lower() != str(plan.get("plan_sha256") or "").lower():
        errors.append("PLAN_SHA256_MISMATCH")
    if str(evidence.get("task_id") or "") != str(plan.get("task_id") or ""):
        errors.append("TASK_ID_MISMATCH")
    raw_cid = evidence.get("candidate_id")
    if not isinstance(raw_cid, str) or not raw_cid or raw_cid != raw_cid.strip():
        errors.append("EMPTY_CANDIDATE_ID" if not isinstance(raw_cid, str) or not raw_cid.strip() else "NON_CANONICAL_CANDIDATE_ID")
        cid = ""
    else:
        cid = raw_cid

    if plan_check["ok"]:
        spec_map = plan["spec"]
        nodes_by_id = {str(n["node_id"]): n for n in plan["nodes"]}
        node = nodes_by_id.get(cid)
        if node is None:
            errors.append("UNKNOWN_CANDIDATE_NODE")
        else:
            if (evidence.get("is_baseline") is True) != (node.get("role") == "baseline"):
                errors.append("BASELINE_ROLE_MISMATCH")
            eff_map = resolve_plan_effective_configs(plan["nodes"], spec_map.get("base_config") or {})
            expected_eff = compute_config_sha256(eff_map[cid])
            if str(evidence.get("effective_config_sha256") or "").lower() != expected_eff:
                errors.append("EFFECTIVE_CONFIG_SHA256_MISMATCH")
        if str(evidence.get("baseline_tree_sha256") or "").lower() != str(spec_map.get("baseline_sha256") or "").lower():
            errors.append("PLAN_BASELINE_MISMATCH")
        if str(evidence.get("criteria_sha256") or "").lower() != str(spec_map.get("criteria_sha256") or "").lower():
            errors.append("PLAN_CRITERIA_MISMATCH")
    if "config_snapshot" in evidence:
        snap = evidence.get("config_snapshot")
        if not isinstance(snap, Mapping):
            errors.append("INVALID_CONFIG_SNAPSHOT")
        elif compute_config_sha256(snap) != str(evidence.get("effective_config_sha256") or "").lower():
            errors.append("CONFIG_SNAPSHOT_SHA256_MISMATCH")

    if expected_baseline_tree_sha256 and str(evidence.get("baseline_tree_sha256") or "").lower() != expected_baseline_tree_sha256.lower():
        errors.append("BASELINE_TREE_MISMATCH")
    if expected_criteria_sha256 and str(evidence.get("criteria_sha256") or "").lower() != expected_criteria_sha256.lower():
        errors.append("CRITERIA_SHA256_MISMATCH")
    if expected_coverage_plan_sha256 and str(evidence.get("coverage_plan_sha256") or "").lower() != expected_coverage_plan_sha256.lower():
        errors.append("COVERAGE_PLAN_MISMATCH")

    exec_stat = evidence.get("execution_status")
    deliv_stat = evidence.get("delivery_status")
    ver_stat = evidence.get("verification_status")
    if not isinstance(exec_stat, str) or exec_stat not in VALID_EXECUTION_STATUS:
        errors.append("INVALID_EXECUTION_STATUS")
    if not isinstance(deliv_stat, str) or deliv_stat not in VALID_DELIVERY_STATUS:
        errors.append("INVALID_DELIVERY_STATUS")
    if not isinstance(ver_stat, str) or ver_stat not in VALID_VERIFICATION_STATUS:
        errors.append("INVALID_VERIFICATION_STATUS")

    for nf in ("input_tokens", "output_tokens", "latency_ms", "criteria_passed", "criteria_total"):
        if not _nonneg_int_ok(evidence.get(nf)):
            errors.append(f"INVALID_METRIC:{nf}")
    if _nonneg_int_ok(evidence.get("criteria_passed")) and _nonneg_int_ok(evidence.get("criteria_total")):
        if int(evidence["criteria_passed"]) > int(evidence["criteria_total"]):
            errors.append("CRITERIA_PASSED_EXCEEDS_TOTAL")

    for bf, code in (("policy_ok", "POLICY_GATE_FAILED"), ("weakening_ok", "WEAKENING_GUARD_FAILED"), ("dlp_ok", "DLP_GATE_FAILED")):
        if evidence.get(bf) is not True:
            errors.append(code)

    effective_require_sandbox = require_sandbox or bool(
        isinstance(plan.get("spec"), Mapping) and plan["spec"].get("sandbox_required") is True
    )
    if effective_require_sandbox and evidence.get("sandbox_verified") is not True:
        errors.append("SANDBOX_REQUIRED_UNVERIFIED")

    is_baseline = evidence.get("is_baseline") is True
    red_ok = evidence.get("red_on_base_verified") is True
    ver_stat = evidence.get("verification_status")
    exec_stat = evidence.get("execution_status")
    deliv_stat = evidence.get("delivery_status")

    if exec_stat == "timeout":
        errors.append("EXECUTION_TIMEOUT")
    elif exec_stat != "completed":
        errors.append("EXECUTION_NOT_COMPLETED")
    if deliv_stat != "delivered":
        errors.append("DELIVERY_NOT_COMPLETE")

    if ver_stat == "verified_pass":
        pass
    elif is_baseline and ver_stat == "red_on_base" and red_ok:
        pass
    elif allow_verified_fail and not is_baseline and ver_stat == "verified_fail":
        pass
    else:
        errors.append("VERIFICATION_NOT_ESTABLISHED")

    raw_ev_digest = evidence.get("evidence_digest")
    if not raw_ev_digest:
        errors.append("MISSING_EVIDENCE_DIGEST")
    elif not _is_hex64(raw_ev_digest):
        errors.append("INVALID_EVIDENCE_DIGEST")
    elif str(raw_ev_digest).strip().lower() != compute_evidence_digest(evidence):
        errors.append("EVIDENCE_DIGEST_MISMATCH")

    bundle_verified = False
    if bundle_path is not None:
        if workspace_root is None or trust_dir is None:
            errors.append("BUNDLE_CONTEXT_MISSING")
        else:
            b_res = verify_and_replay_bundle(
                Path(bundle_path),
                workspace_root=Path(workspace_root),
                trust_dir=Path(trust_dir),
                re_execute=False,
            )
            if not b_res.get("ok"):
                errors.append(f"BUNDLE_INVALID:{b_res.get('reason') or b_res.get('error') or b_res.get('status') or 'FAILED'}")
            else:
                b_raw = b_res.get("payload_digest") or b_res.get("bundle_payload_sha256") or b_res.get("payload_sha256")
                b_digest = _strip_sha256_prefix(b_raw)
                ev_payload_digest = _strip_sha256_prefix(evidence.get("verification_payload_digest"))
                if not _is_hex64(b_digest):
                    errors.append("BUNDLE_PAYLOAD_DIGEST_MISSING")
                elif b_digest != ev_payload_digest:
                    errors.append("BUNDLE_PAYLOAD_DIGEST_MISMATCH")
                b_verdict = str(b_res.get("verdict") or "").upper()
                if is_baseline and ver_stat == "red_on_base":
                    if b_verdict in ("", "PASS", "VERIFIED_PASS", "VERIFIED"):
                        errors.append("BUNDLE_VERDICT_CONTRADICTS_RED_BASELINE")
                elif not is_baseline and b_verdict not in ("", "PASS", "VERIFIED_PASS", "VERIFIED"):
                    errors.append("BUNDLE_VERDICT_NOT_PASS")
                bundle_verified = not any(e.startswith("BUNDLE_") for e in errors)

    raw_comps = evidence.get("changed_components")
    if raw_comps is None:
        comps: List[str] = []
    elif isinstance(raw_comps, (list, tuple)) and all(isinstance(c, str) for c in raw_comps):
        comps = [c.strip() for c in raw_comps if c.strip()]
    else:
        errors.append("INVALID_CHANGED_COMPONENTS")
        comps = []
    confounded = len(set(comps)) > 1 and evidence.get("ablation_verified") is not True
    return {
        "ok": not errors,
        "eligible": not errors,
        "candidate_id": str(evidence.get("candidate_id") or ""),
        "is_baseline": is_baseline,
        "confounded": confounded,
        "bundle_verified": bundle_verified,
        "errors": errors,
    }


def check_comparability(baseline_ev: Mapping[str, Any], candidate_ev: Mapping[str, Any]) -> Dict[str, Any]:
    """Verify baseline and candidate share identical task, plan, criteria, measurement, coverage, and base tree."""
    mismatches: List[str] = []
    if not isinstance(baseline_ev, Mapping) or not isinstance(candidate_ev, Mapping):
        return {"ok": False, "comparable": False, "mismatches": ["INVALID_MAPPING"]}
    for field_name in _COMPARABLE_FIELDS:
        bv = str(baseline_ev.get(field_name) or "").strip().lower()
        cv = str(candidate_ev.get(field_name) or "").strip().lower()
        if not bv or not cv or bv != cv:
            mismatches.append(f"MISMATCH:{field_name}")
    if baseline_ev.get("criteria_total") != candidate_ev.get("criteria_total"):
        mismatches.append("MISMATCH:criteria_total")
    return {"ok": not mismatches, "comparable": not mismatches, "mismatches": mismatches}


Union_Path = Any
