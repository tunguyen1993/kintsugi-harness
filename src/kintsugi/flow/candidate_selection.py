"""Deterministic blind candidate selection (`CandidateSelection/1`) with baseline retention & ABSTAIN."""

from __future__ import annotations

import hashlib
import json
import random
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from kintsugi.flow.candidate_evidence import check_comparability, compute_evidence_digest, verify_candidate_evidence
from kintsugi.flow.trial_plan import resolve_plan_effective_configs

CANDIDATE_SELECTION_SCHEMA = "CandidateSelection/1"


def _anon_label(idx: int) -> str:
    out = ""
    n = int(idx) + 1
    while n:
        n, rem = divmod(n - 1, 26)
        out = chr(ord("A") + rem) + out
    return out


def assign_candidate_ids(
    labels: Sequence[str],
    *,
    task_id: str,
    plan_sha256: str,
    mode: str = "parallel",
) -> Dict[str, str]:
    """Deterministically shuffle candidate labels into opaque IDs (`A, B, ..., Z, AA...`)."""
    seed_hex = hashlib.sha256(f"{task_id}|{plan_sha256}|{mode}".encode("utf-8")).hexdigest()[:16]
    ordered = sorted(set(str(x) for x in labels if str(x).strip()))
    random.Random(int(seed_hex, 16)).shuffle(ordered)
    return {_anon_label(i): lbl for i, lbl in enumerate(ordered)}


def _config_line_set(cfg: Mapping[str, Any]) -> set:
    lines = set()
    for k, v in sorted(cfg.items()):
        lines.add(f"{k}={json.dumps(v, sort_keys=True, ensure_ascii=True)}")
    return lines


def measure_diversity(candidate_configs: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Compute distinct count, mean Jaccard distance, and convergence flag across candidate configs."""
    if not candidate_configs:
        return {"n_total": 0, "n_distinct": 0, "mean_jaccard_distance": 0.0, "converged": True}
    sets = [_config_line_set(c if isinstance(c, Mapping) else {}) for c in candidate_configs]
    distinct = {frozenset(s) for s in sets}
    if len(sets) < 2:
        return {"n_total": len(sets), "n_distinct": len(distinct), "mean_jaccard_distance": 0.0, "converged": True}
    dists: List[float] = []
    for i in range(len(sets)):
        for j in range(i + 1, len(sets)):
            union = sets[i] | sets[j]
            if not union:
                dists.append(0.0)
            else:
                dists.append(1.0 - (len(sets[i] & sets[j]) / len(union)))
    mean_d = round(sum(dists) / len(dists), 4)
    return {
        "n_total": len(sets),
        "n_distinct": len(distinct),
        "mean_jaccard_distance": mean_d,
        "converged": len(distinct) <= 1 or mean_d == 0.0,
    }


def _total_tokens(ev: Mapping[str, Any]) -> int:
    return int(ev.get("input_tokens", 0)) + int(ev.get("output_tokens", 0))


def _selection_digest(payload: Mapping[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def select_candidate(
    baseline_ev: Optional[Mapping[str, Any]],
    candidate_evs: Sequence[Mapping[str, Any]],
    *,
    plan: Mapping[str, Any],
    require_sandbox: bool = True,
    min_cost_savings_pct: float = 5.0,
    mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Choose `ADOPT`, `KEEP_BASE`, or `ABSTAIN` strictly from verified comparable evidence."""
    task_id = str(plan.get("task_id") or "")
    plan_sha = str(plan.get("plan_sha256") or "")
    eff_mode = str(mode or plan.get("mode") or "parallel")

    def _emit(
        decision: str,
        chosen_id: str,
        reason: str,
        id_map: Dict[str, str],
        disqualified: List[Dict[str, Any]],
        diversity: Dict[str, Any],
        ok_flag: bool,
    ) -> Dict[str, Any]:
        core = {
            "schema": CANDIDATE_SELECTION_SCHEMA,
            "task_id": task_id,
            "plan_sha256": plan_sha,
            "decision": decision,
            "chosen_id": chosen_id,
            "reason": reason,
            "id_map": id_map,
            "disqualified": disqualified,
            "diversity": diversity,
        }
        return {
            "ok": ok_flag,
            **core,
            "selection_digest": _selection_digest(core),
        }

    disqualified: List[Dict[str, Any]] = []
    if not isinstance(baseline_ev, Mapping):
        return _emit("ABSTAIN", "", "BASELINE_EVIDENCE_MISSING", {}, disqualified, measure_diversity([]), False)

    if baseline_ev.get("is_baseline") is not True:
        disqualified.append({"candidate_id": str(baseline_ev.get("candidate_id") or "base"), "reasons": ["BASELINE_ROLE_INVALID"]})
        return _emit("ABSTAIN", "", "BASELINE_ROLE_INVALID", {}, disqualified, measure_diversity([]), False)

    base_check = verify_candidate_evidence(
        baseline_ev,
        plan=plan,
        require_sandbox=require_sandbox,
    )
    if not base_check["ok"]:
        disqualified.append({"candidate_id": str(baseline_ev.get("candidate_id") or "base"), "reasons": base_check["errors"]})
        return _emit("ABSTAIN", "", "BASELINE_EVIDENCE_INVALID", {}, disqualified, measure_diversity([]), False)

    raw_base_id = baseline_ev.get("candidate_id")
    if not isinstance(raw_base_id, str) or not raw_base_id or raw_base_id != raw_base_id.strip():
        disqualified.append({"candidate_id": str(raw_base_id or "base"), "reasons": ["NON_CANONICAL_CANDIDATE_ID"]})
        return _emit("ABSTAIN", "", "NON_CANONICAL_CANDIDATE_ID", {}, disqualified, measure_diversity([]), False)

    base_id = raw_base_id
    base_passed_ver = baseline_ev["verification_status"] == "verified_pass"
    base_crit = int(baseline_ev["criteria_passed"])
    base_tok = _total_tokens(baseline_ev)
    base_lat = int(baseline_ev["latency_ms"])

    cid_counts: Dict[str, int] = {}
    for cand in candidate_evs:
        if isinstance(cand, Mapping) and isinstance(cand.get("candidate_id"), str):
            norm_cid = cand["candidate_id"].strip()
            cid_counts[norm_cid] = cid_counts.get(norm_cid, 0) + 1

    plan_eff_configs: Dict[str, Dict[str, Any]] = {}
    if isinstance(plan.get("nodes"), list) and isinstance(plan.get("spec"), Mapping):
        try:
            plan_eff_configs = resolve_plan_effective_configs(plan["nodes"], plan["spec"].get("base_config") or {})
        except ValueError:
            plan_eff_configs = {}

    eligible: List[Tuple[str, Mapping[str, Any]]] = []
    configs: List[Mapping[str, Any]] = []

    for cand in candidate_evs:
        if not isinstance(cand, Mapping):
            disqualified.append({"candidate_id": "<invalid>", "reasons": ["EVIDENCE_NOT_MAPPING"]})
            continue
        raw_cid = cand.get("candidate_id")
        if not isinstance(raw_cid, str) or not raw_cid or raw_cid != raw_cid.strip():
            disqualified.append({"candidate_id": str(raw_cid or ""), "reasons": ["NON_CANONICAL_CANDIDATE_ID"]})
            continue
        cid = raw_cid
        if cid == base_id or cid_counts.get(cid, 0) > 1:
            disqualified.append({"candidate_id": cid, "reasons": ["DUPLICATE_CANDIDATE_ID"]})
            continue
        if cand.get("is_baseline") is True:
            disqualified.append({"candidate_id": cid, "reasons": ["CANDIDATE_IS_BASELINE"]})
            continue
        ev_chk = verify_candidate_evidence(cand, plan=plan, require_sandbox=require_sandbox)
        if not ev_chk["ok"]:
            disqualified.append({"candidate_id": cid, "reasons": ev_chk["errors"]})
            continue
        cmp_chk = check_comparability(baseline_ev, cand)
        if not cmp_chk["ok"]:
            disqualified.append({"candidate_id": cid, "reasons": cmp_chk["mismatches"]})
            continue
        if cand["verification_status"] != "verified_pass":
            disqualified.append({"candidate_id": cid, "reasons": ["CANDIDATE_NOT_VERIFIED_PASS"]})
            continue
        eligible.append((cid, cand))
        snap = cand.get("config_snapshot")
        if isinstance(snap, Mapping) and snap:
            configs.append(snap)
        elif cid in plan_eff_configs:
            configs.append(plan_eff_configs[cid])
        else:
            configs.append({"effective_config_sha256": str(cand.get("effective_config_sha256") or "")})

    all_labels = [base_id] + [str(c.get("candidate_id") or "") for c in candidate_evs if isinstance(c, Mapping)]
    id_map = assign_candidate_ids(all_labels, task_id=task_id, plan_sha256=plan_sha, mode=eff_mode)
    diversity = measure_diversity(configs)

    if not eligible:
        if not base_passed_ver:
            return _emit("ABSTAIN", "", "NO_ELIGIBLE_CANDIDATE_AND_BASELINE_RED", id_map, disqualified, diversity, False)
        return _emit("KEEP_BASE", base_id, "NO_ELIGIBLE_IMPROVEMENT", id_map, disqualified, diversity, True)

    def _rank_key(item: Tuple[str, Mapping[str, Any]]) -> Tuple[int, int, int, str]:
        _cid, ev = item
        return (
            -int(ev["criteria_passed"]),
            _total_tokens(ev),
            int(ev["latency_ms"]),
            compute_evidence_digest(ev),
        )

    best_id, best_ev = sorted(eligible, key=_rank_key)[0]
    best_crit = int(best_ev["criteria_passed"])
    best_tok = _total_tokens(best_ev)
    best_lat = int(best_ev["latency_ms"])

    if not base_passed_ver:
        return _emit("ADOPT", best_id, "CANDIDATE_FIXES_RED_BASELINE", id_map, disqualified, diversity, True)
    if best_crit > base_crit:
        return _emit("ADOPT", best_id, "HIGHER_CRITERIA_PASSED", id_map, disqualified, diversity, True)
    if best_crit == base_crit and base_tok > 0 and best_tok < base_tok:
        savings_pct = ((base_tok - best_tok) / base_tok) * 100.0
        if savings_pct >= float(min_cost_savings_pct):
            return _emit("ADOPT", best_id, f"LOWER_COST_SAVINGS_{savings_pct:.1f}PCT", id_map, disqualified, diversity, True)
    if best_crit == base_crit and best_tok == base_tok and best_lat < base_lat and (base_lat - best_lat) >= 10:
        return _emit("KEEP_BASE", base_id, "QUALITY_AND_COST_EQUAL_KEEP_BASE", id_map, disqualified, diversity, True)
    return _emit("KEEP_BASE", base_id, "BASELINE_MEETS_OR_BEATS_CANDIDATES", id_map, disqualified, diversity, True)
