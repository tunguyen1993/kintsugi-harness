"""Zero-LLM bounded harness adaptation orchestrator (`HarnessAdaptation/1`)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Protocol, Sequence, Tuple, Union, runtime_checkable

from kintsugi.flow.candidate_evidence import (
    VALID_DELIVERY_STATUS, VALID_EXECUTION_STATUS, VALID_VERIFICATION_STATUS,
    build_candidate_evidence, verify_candidate_evidence,
)
from kintsugi.flow.candidate_selection import CANDIDATE_SELECTION_SCHEMA, select_candidate
from kintsugi.flow.evidence_views import build_selector_view
from kintsugi.flow.experience_store import record_experience, select_experiences
from kintsugi.flow.guards import scan_bytes_leaks_chunked
from kintsugi.flow.trial_ledger import TrialLedger
from kintsugi.flow.trial_plan import TrialSpec, build_trial_plan, compute_config_sha256, resolve_plan_effective_configs
from kintsugi.runtime.review_sanitizer import defang_control_tokens

ADAPTATION_SCHEMA = "HarnessAdaptation/1"
ALLOWED_ADAPTATION_COMPONENTS: FrozenSet[str] = frozenset({
    "verify_order", "doc_pointers", "diag_budget",
    "lesson_selection", "coverage_hints", "domain_checklist",
})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ZERO_SHA = hashlib.sha256(b"kintsugi-zero-default").hexdigest()
_DEFAULT_INV_CYCLE: Tuple[Dict[str, Any], ...] = (
    {"verify_order": ["guard", "unit", "integration"]},
    {"diag_budget": "compact_first"}, {"lesson_selection": "non_confounded_first"},
)
_DEFAULT_DOM_CYCLE: Tuple[Dict[str, Any], ...] = (
    {"domain_checklist": ["schema_bounds", "fail_closed_defaults"]},
    {"coverage_hints": ["edge_cases", "negative_paths"]}, {"doc_pointers": ["contracts", "invariants"]},
)


@runtime_checkable
class TrialAdapter(Protocol):
    """Pluggable deterministic or live executor for single trial DAG nodes."""

    def run_trial(
        self, node: Mapping[str, Any], *, effective_config: Mapping[str, Any],
        plan: Mapping[str, Any], sandbox_required: bool,
        experiences: Sequence[Mapping[str, Any]] = (),
    ) -> Dict[str, Any]:
        """Execute one DAG node and return structured trial metrics."""
        ...


def _sha256_obj(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()


def validate_adaptation_patch(patch: Mapping[str, Any], *, label: str = "patch") -> Dict[str, Any]:
    """Validate that a patch mapping touches ONLY `ALLOWED_ADAPTATION_COMPONENTS`."""
    if not isinstance(patch, Mapping):
        raise ValueError(f"INVALID_PATCH_MAPPING:{label}")
    cleaned: Dict[str, Any] = {}
    for raw_name in sorted(patch.keys(), key=str):
        comp = str(raw_name).strip()
        if comp not in ALLOWED_ADAPTATION_COMPONENTS:
            raise ValueError(f"DISALLOWED_ADAPTATION_COMPONENT:{comp}")
        cleaned[comp] = patch[raw_name]
    return cleaned


def _changed_components(base_config: Mapping[str, Any], patch: Mapping[str, Any]) -> List[str]:
    return [c for c, v in sorted(patch.items()) if c not in base_config or base_config[c] != v]


def propose_variants(
    base_config: Mapping[str, Any], *, inv_proposals: Sequence[Mapping[str, Any]] = (),
    dom_proposals: Sequence[Mapping[str, Any]] = (), k: int = 1,
    experiences: Sequence[Mapping[str, Any]] = (),
) -> Dict[str, Any]:
    """Build zero-LLM orthogonal INV and DOM component patches, rejecting disallowed components."""
    if not isinstance(base_config, Mapping):
        raise ValueError("INVALID_BASE_CONFIG")
    if type(k) is not int or k < 1 or k > 8:
        raise ValueError(f"INVALID_VARIANT_K:{k!r}")
    exp_cues = [str(e.get("cue") or "").strip() for e in experiences if isinstance(e, Mapping) and str(e.get("cue") or "").strip()]
    if inv_proposals:
        inv_out = [validate_adaptation_patch(p, label=f"inv[{i}]") for i, p in enumerate(inv_proposals)]
    else:
        inv_out = [validate_adaptation_patch(copy.deepcopy(_DEFAULT_INV_CYCLE[i % len(_DEFAULT_INV_CYCLE)]), label=f"inv_default[{i}]") for i in range(k)]
    if dom_proposals:
        dom_out = [validate_adaptation_patch(p, label=f"dom[{i}]") for i, p in enumerate(dom_proposals)]
    else:
        dom_out = []
        for i in range(k):
            cand = copy.deepcopy(_DEFAULT_DOM_CYCLE[i % len(_DEFAULT_DOM_CYCLE)])
            if i == 0 and exp_cues:
                cand["domain_checklist"] = list(cand["domain_checklist"]) + exp_cues[:2]
            dom_out.append(validate_adaptation_patch(cand, label=f"dom_default[{i}]"))
    shared = sorted({c for p in inv_out for c in p} & {c for p in dom_out for c in p})
    return {"inv_patches": inv_out[:k], "dom_patches": dom_out[:k], "shared_components": shared, "orthogonal": not shared}


def compose_variants(
    base_config: Mapping[str, Any], inv_patch: Mapping[str, Any],
    dom_patch: Mapping[str, Any], *, ablation_verified: bool = False,
) -> Dict[str, Any]:
    """Merge orthogonal INV + DOM patches fail-closed on conflict and tag `confounded`."""
    if not isinstance(base_config, Mapping):
        raise ValueError("INVALID_BASE_CONFIG")
    if type(ablation_verified) is not bool:
        raise ValueError("INVALID_ABLATION_VERIFIED_BOOL")
    clean_inv = validate_adaptation_patch(inv_patch, label="inv_patch")
    clean_dom = validate_adaptation_patch(dom_patch, label="dom_patch")
    conflicts = sorted(c for c in (set(clean_inv) & set(clean_dom)) if clean_inv[c] != clean_dom[c])
    if conflicts:
        raise ValueError(f"MERGE_CONFLICT:{','.join(conflicts)}")
    merged_patch: Dict[str, Any] = {**clean_inv, **clean_dom}
    composed = {**base_config, **merged_patch}
    changed = _changed_components(base_config, merged_patch)
    return {
        "config": composed, "patch": merged_patch, "changed_components": changed,
        "ablation_verified": ablation_verified, "confounded": len(changed) > 1 and not ablation_verified,
    }


def _strict_metric(trial_out: Mapping[str, Any], name: str) -> Tuple[int, bool]:
    val = trial_out.get(name)
    return (val, True) if (type(val) is int and val >= 0) else (0, False)


def _scrub_err(text: Any) -> str:
    raw = str(text or "")[:240]
    if not raw:
        return ""
    return "[REDACTED_DLP]" if scan_bytes_leaks_chunked(raw.encode("utf-8"), public_external=True) else defang_control_tokens(raw)[:240]


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip().lower()))


def _build_node_evidence(
    *, spec: TrialSpec, plan_sha: str, node: Mapping[str, Any], effective_config: Mapping[str, Any],
    trial_out: Mapping[str, Any], measurement_sha: str, coverage_sha: str, ablation_verified: bool,
) -> Dict[str, Any]:
    is_base = node["role"] == "baseline"
    changed = [] if is_base else _changed_components(spec.base_config, effective_config)
    cand_tree = str(trial_out.get("candidate_tree_sha256") or "").strip().lower()
    payload_sha = str(trial_out.get("verification_payload_digest") or "").strip().lower()
    raw_exec, raw_deliv, raw_ver = trial_out.get("execution_status"), trial_out.get("delivery_status"), trial_out.get("verification_status")
    exec_ok = isinstance(raw_exec, str) and raw_exec in VALID_EXECUTION_STATUS
    deliv_ok = isinstance(raw_deliv, str) and raw_deliv in VALID_DELIVERY_STATUS
    ver_ok = isinstance(raw_ver, str) and raw_ver in VALID_VERIFICATION_STATUS
    in_tok, ok_in = _strict_metric(trial_out, "input_tokens")
    out_tok, ok_out = _strict_metric(trial_out, "output_tokens")
    lat_ms, ok_lat = _strict_metric(trial_out, "latency_ms")
    c_pass, ok_cp = _strict_metric(trial_out, "criteria_passed")
    c_tot, ok_ct = _strict_metric(trial_out, "criteria_total")
    metrics_ok = ok_in and ok_out and ok_lat and ok_cp and ok_ct and (c_pass <= c_tot)
    valid_contract = (raw_exec == "cancelled") or (exec_ok and deliv_ok and ver_ok and metrics_ok and _is_hex64(cand_tree) and _is_hex64(payload_sha))
    policy_ok = (trial_out.get("policy_ok") is True) and valid_contract
    weakening_ok, dlp_ok = trial_out.get("weakening_ok") is True, trial_out.get("dlp_ok") is True
    sandbox_ok, red_ok = trial_out.get("sandbox_verified") is True, trial_out.get("red_on_base_verified") is True
    ver_stat = str(raw_ver) if (valid_contract and ver_ok and policy_ok and weakening_ok and dlp_ok and (not spec.sandbox_required or sandbox_ok)) else "unverified"
    return build_candidate_evidence(
        task_id=spec.task_id, plan_sha256=plan_sha, candidate_id=str(node["node_id"]),
        parent_sha256=spec.baseline_sha256, baseline_tree_sha256=spec.baseline_sha256,
        candidate_tree_sha256=cand_tree, effective_config_sha256=compute_config_sha256(effective_config),
        criteria_sha256=spec.criteria_sha256, measurement_sha256=measurement_sha,
        coverage_plan_sha256=coverage_sha, verification_payload_digest=payload_sha,
        execution_status=str(raw_exec) if exec_ok else "error", delivery_status=str(raw_deliv) if deliv_ok else "missing",
        verification_status=ver_stat, input_tokens=in_tok, output_tokens=out_tok, latency_ms=lat_ms,
        criteria_passed=c_pass, criteria_total=c_tot, policy_ok=policy_ok, weakening_ok=weakening_ok,
        dlp_ok=dlp_ok, sandbox_verified=sandbox_ok, is_baseline=is_base, red_on_base_verified=red_ok,
        changed_components=changed, ablation_verified=bool(ablation_verified) if not is_base else False,
        config_snapshot=effective_config,
    )


def _derive_ledger_outcome(ev: Mapping[str, Any], *, sandbox_required: bool, preflight_cancelled: bool = False) -> Tuple[str, str]:
    if preflight_cancelled and ev.get("execution_status") == "cancelled":
        return "cancelled", "budget_exceeded"
    if (
        (sandbox_required and ev.get("sandbox_verified") is not True)
        or not (ev.get("policy_ok") is True and ev.get("weakening_ok") is True and ev.get("dlp_ok") is True)
        or not (_is_hex64(ev.get("candidate_tree_sha256")) and _is_hex64(ev.get("verification_payload_digest")))
    ):
        return "failed", "invalid_candidate"
    if ev.get("execution_status") == "timeout":
        return "failed", "timeout"
    if ev.get("execution_status") != "completed":
        return "failed", "execution_failed"
    if ev.get("delivery_status") != "delivered":
        return "failed", "invalid_candidate"
    ver = ev.get("verification_status")
    if ver == "verified_pass" or (ver == "red_on_base" and ev.get("is_baseline") is True and ev.get("red_on_base_verified") is True):
        return "passed", ""
    return "failed", "kept_base"


def _budget_block_reason(ledger: TrialLedger, spec: TrialSpec, adapter: TrialAdapter) -> str:
    costs = ledger.reconcile_costs()
    if costs["budget_exceeded"]:
        return "BUDGET_EXCEEDED:" + ",".join(costs["budget_exceeded"])
    default_llm = getattr(adapter, "uses_llm_session", False) is True
    if (default_llm or costs["actual_llm_sessions"] > 0) and costs["actual_llm_sessions"] >= spec.max_llm_sessions:
        return "BUDGET_EXCEEDED:max_llm_sessions"
    if costs["actual_rollouts"] + 1 > spec.max_rollouts:
        return "BUDGET_EXCEEDED:max_rollouts"
    for field_name in ("total_input_tokens", "total_output_tokens", "total_latency_ms"):
        limit_name = field_name.replace("total_", "max_")
        if costs[field_name] >= getattr(spec, limit_name):
            return f"BUDGET_EXCEEDED:{limit_name}"
    return ""


def _abstain_result(spec: TrialSpec, plan_sha: str, reason: str, prior_sel: Mapping[str, Any]) -> Dict[str, Any]:
    core = {
        "schema": CANDIDATE_SELECTION_SCHEMA, "task_id": spec.task_id, "plan_sha256": plan_sha,
        "decision": "ABSTAIN", "chosen_id": "", "reason": reason,
        "id_map": dict(prior_sel.get("id_map") or {}), "disqualified": list(prior_sel.get("disqualified") or []),
        "diversity": dict(prior_sel.get("diversity") or {}),
    }
    return {"ok": False, **core, "selection_digest": _sha256_obj(core)}


def _cache_entry_for_node(
    cid: str, meas_sha: str, cov_sha: str, sandbox_req: bool, prior_ids: Sequence[str],
    cache_entries: Mapping[str, Mapping[str, Any]],
) -> Optional[Dict[str, Any]]:
    prov_id = _sha256_obj({
        "cache_key": cid, "measurement_sha256": meas_sha, "coverage_plan_sha256": cov_sha,
        "sandbox_required": sandbox_req, "prior_experience_ids": list(prior_ids),
    })
    if prov_id in cache_entries and isinstance(cache_entries[prov_id], Mapping):
        return dict(cache_entries[prov_id])
    raw = cache_entries.get(cid)
    if (
        isinstance(raw, Mapping)
        and str(raw.get("measurement_sha256") or "").lower() == meas_sha
        and str(raw.get("coverage_plan_sha256") or "").lower() == cov_sha
        and raw.get("sandbox_required") is sandbox_req
        and list(raw.get("prior_experience_ids") or []) == list(prior_ids)
    ):
        return dict(raw)
    return None


def _fail_stub(exec_status: str, baseline_ev: Optional[Mapping[str, Any]], *, is_llm_session: bool = False) -> Dict[str, Any]:
    return {
        "execution_status": exec_status, "delivery_status": "missing",
        "verification_status": "unverified", "sandbox_verified": False,
        "policy_ok": False, "weakening_ok": False, "dlp_ok": False, "is_llm_session": is_llm_session,
        "input_tokens": 0, "output_tokens": 0, "latency_ms": 0, "criteria_passed": 0,
        "criteria_total": int(baseline_ev["criteria_total"]) if baseline_ev else 0,
    }


def _exec_node(
    adapter: TrialAdapter, node: Mapping[str, Any], eff_cfg: Mapping[str, Any], plan: Mapping[str, Any],
    spec: TrialSpec, prior_exps: Sequence[Mapping[str, Any]], baseline_out: Optional[Mapping[str, Any]],
    baseline_ev: Optional[Mapping[str, Any]], base_cache_id: str, cached_hit: Optional[Mapping[str, Any]],
) -> Tuple[Dict[str, Any], bool, str]:
    if node["role"] != "baseline" and str(node["cache_key"]) == base_cache_id and baseline_out is not None:
        return dict(baseline_out), True, ""
    if cached_hit is not None:
        return dict(cached_hit), True, ""
    try:
        raw_out = adapter.run_trial(node, effective_config=eff_cfg, plan=plan, sandbox_required=spec.sandbox_required, experiences=prior_exps)
        return (dict(raw_out) if isinstance(raw_out, Mapping) else {}), False, ""
    except Exception as exc:
        return _fail_stub("error", baseline_ev, is_llm_session=(getattr(adapter, "uses_llm_session", False) is True)), False, _scrub_err(exc)


def run_adaptation(
    spec_or_dict: Union[TrialSpec, Mapping[str, Any]], adapter: TrialAdapter, *,
    inv_proposals: Sequence[Mapping[str, Any]] = (), dom_proposals: Sequence[Mapping[str, Any]] = (),
    experience_store_path: Optional[Union[Path, str]] = None, task_order: int = 1,
    risk_tier: str = "T2", experience_hint: Optional[Mapping[str, Any]] = None,
    no_entry: bool = False, min_cost_savings_pct: float = 5.0,
    measurement_sha256: str = "", coverage_plan_sha256: str = "",
    existing_cache: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ablation_verified: bool = False, now_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Orchestrate plan -> baseline -> INV/DOM -> compose -> ledger -> select -> experience/NO_ENTRY."""
    spec = TrialSpec.from_mapping(spec_or_dict)
    if not isinstance(adapter, TrialAdapter):
        raise TypeError("INVALID_TRIAL_ADAPTER")
    meas_sha = str(measurement_sha256 or "").strip().lower() or _ZERO_SHA
    cov_sha = str(coverage_plan_sha256 or "").strip().lower() or _ZERO_SHA
    prior_exps = (
        select_experiences(experience_store_path, domain=spec.domain, max_task_order=task_order, risk_tier=risk_tier, now_utc=now_utc)
        if experience_store_path is not None else []
    )
    proposed = propose_variants(spec.base_config, inv_proposals=inv_proposals, dom_proposals=dom_proposals, k=spec.k, experiences=prior_exps)
    inv_patches, dom_patches = proposed["inv_patches"], proposed["dom_patches"]
    compose_patches = [
        compose_variants(
            spec.base_config, inv_patches[i] if i < len(inv_patches) else {},
            dom_patches[i] if i < len(dom_patches) else {}, ablation_verified=ablation_verified,
        )["patch"]
        for i in range(spec.k)
    ]
    plan = build_trial_plan(spec, inv_patches=inv_patches, dom_patches=dom_patches, compose_patches=compose_patches)
    plan_sha = str(plan["plan_sha256"])
    eff_cfg_map = resolve_plan_effective_configs(plan["nodes"], spec.base_config)
    ledger = TrialLedger(plan)
    cache_entries: Dict[str, Mapping[str, Any]] = dict(existing_cache or {})
    hints_by_node: Dict[str, Mapping[str, Any]] = {}
    base_cache_id = str(plan["nodes"][0]["cache_key"])
    baseline_out: Optional[Dict[str, Any]] = None
    baseline_ev: Optional[Dict[str, Any]] = None
    candidate_evs: List[Dict[str, Any]] = []
    ev_by_id: Dict[str, Dict[str, Any]] = {}

    budget_aborted = False
    prior_ids = [str(e.get("experience_id") or "") for e in prior_exps]
    for node in plan["nodes"]:
        nid, cid, is_base = str(node["node_id"]), str(node["cache_key"]), node["role"] == "baseline"
        eff_cfg = eff_cfg_map[nid]
        cached_hit = _cache_entry_for_node(cid, meas_sha, cov_sha, spec.sandbox_required, prior_ids, cache_entries)
        will_use_cache = (not is_base and cid == base_cache_id and baseline_out is not None) or (cached_hit is not None)
        budget_reason = "" if will_use_cache else _budget_block_reason(ledger, spec, adapter)
        if budget_reason:
            budget_aborted = True
            trial_out, used_cache, err_msg = _fail_stub("cancelled", baseline_ev), False, budget_reason
        else:
            trial_out, used_cache, err_msg = _exec_node(adapter, node, eff_cfg, plan, spec, prior_exps, baseline_out, baseline_ev, base_cache_id, cached_hit)
        default_llm = getattr(adapter, "uses_llm_session", False) is True
        raw_llm = trial_out.get("is_llm_session", default_llm)
        if type(raw_llm) is not bool:
            is_llm_flag = not used_cache
            trial_out = {**trial_out, "policy_ok": False, "verification_status": "unverified"}
            err_msg = err_msg or "INVALID_IS_LLM_SESSION_BOOL"
        else:
            is_llm_flag = False if used_cache else raw_llm
        if isinstance(trial_out.get("experience_hint"), Mapping):
            hints_by_node[nid] = dict(trial_out["experience_hint"])
        ev = _build_node_evidence(
            spec=spec, plan_sha=plan_sha, node=node, effective_config=eff_cfg, trial_out=trial_out,
            measurement_sha=meas_sha, coverage_sha=cov_sha, ablation_verified=ablation_verified,
        )
        outcome, f_kind = _derive_ledger_outcome(ev, sandbox_required=spec.sandbox_required, preflight_cancelled=bool(budget_reason))
        if spec.sandbox_required and ev.get("sandbox_verified") is not True and not err_msg:
            err_msg = "SANDBOX_REQUIRED_UNVERIFIED"
        ledger.record_attempt(
            nid, outcome=outcome, execution_status=str(ev["execution_status"]),
            delivery_status=str(ev["delivery_status"]), verification_status=str(ev["verification_status"]),
            input_tokens=0 if used_cache else int(ev["input_tokens"]), output_tokens=0 if used_cache else int(ev["output_tokens"]),
            latency_ms=0 if used_cache else int(ev["latency_ms"]), cached=used_cache,
            kept_base=(not is_base and outcome != "passed"), is_llm_session=is_llm_flag, failure_kind=f_kind, finalize=True, error=err_msg,
        )
        ev_by_id[nid] = ev
        if is_base:
            baseline_out, baseline_ev = (None if budget_reason else trial_out), ev
        else:
            candidate_evs.append(ev)

    ledger_doc = ledger.to_dict()
    summary = ledger_doc["summary"]
    selection = select_candidate(
        baseline_ev, candidate_evs, plan=plan, require_sandbox=spec.sandbox_required,
        min_cost_savings_pct=min_cost_savings_pct, mode=spec.mode,
    )
    if not summary["ok"] or budget_aborted:
        reason = "BUDGET_EXCEEDED" if (budget_aborted or summary["costs"]["budget_exceeded"]) else "LEDGER_INVALID"
        selection = _abstain_result(spec, plan_sha, reason, selection)
    selector_view = build_selector_view(baseline_ev or {}, candidate_evs, task_id=spec.task_id, plan_sha256=plan_sha, mode=spec.mode)
    exp_res: Dict[str, Any] = {"ok": True, "recorded": False, "reason": "NO_ENTRY"}
    if experience_store_path is not None:
        chosen_id = str(selection.get("chosen_id") or "")
        chosen_ev = ev_by_id.get(chosen_id)
        hint = dict(experience_hint) if isinstance(experience_hint, Mapping) else dict(hints_by_node.get(chosen_id) or {})
        if (
            no_entry or budget_aborted or not summary["ok"] or selection.get("decision") != "ADOPT" or chosen_ev is None
            or not verify_candidate_evidence(chosen_ev, plan=plan, require_sandbox=spec.sandbox_required)["ok"]
        ):
            exp_res = record_experience(experience_store_path, no_entry=True)
        else:
            exp_res = record_experience(
                experience_store_path, cue=str(hint.get("cue") or ""), lesson=str(hint.get("lesson") or ""),
                domain=spec.domain, evidence_sha256=str(chosen_ev["evidence_digest"]),
                task_id=spec.task_id, task_order=task_order,
                changed_components=list(chosen_ev.get("changed_components") or ()),
                confounded=bool(chosen_ev.get("confounded", False)),
                ablation_verified=ablation_verified, recorded_at_utc=now_utc or "",
            )
    return {
        "schema": ADAPTATION_SCHEMA, "ok": bool(summary["ok"] and selection["decision"] in ("ADOPT", "KEEP_BASE")),
        "task_id": spec.task_id, "domain": spec.domain, "task_order": task_order,
        "plan": plan, "ledger": ledger_doc, "baseline_evidence": baseline_ev,
        "candidate_evidences": candidate_evs, "selection": selection, "selector_view": selector_view,
        "experience_result": exp_res, "prior_experience_ids": prior_ids,
        "cache_hits": int(summary["costs"]["cache_hits"]),
    }
