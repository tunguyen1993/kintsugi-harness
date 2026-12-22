"""Labs bridge connecting `kintsugi.flow` adaptation evidence to `evolution_v4` causal ablation."""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Dict, List, Mapping, Sequence

from kintsugi.evolution.evolution_v4 import (
    DEFAULT_WILSON_Z,
    CausalAblationResult,
    MatchedTaskTrial,
)
from kintsugi.flow.candidate_evidence import (
    CANDIDATE_EVIDENCE_SCHEMA,
    VALID_VERIFICATION_STATUS,
    _SHA_FIELDS,
    _is_hex64,
    check_comparability,
    compute_evidence_digest,
    verify_candidate_evidence,
)

ADAPTATION_BRIDGE_SCHEMA = "AdaptationEvolutionBridge/1"


def _strict_nonneg_int(value: Any, field_name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"INVALID_NONNEG_INT:{field_name}:{value!r}")
    return value


def _validate_bridge_evidence(
    ev: Mapping[str, Any], *, label: str, expect_baseline: bool, require_sandbox: bool,
    plan: Any = None,
) -> None:
    if ev.get("schema") != CANDIDATE_EVIDENCE_SCHEMA:
        raise ValueError(f"INVALID_EVIDENCE_SCHEMA:{label}")
    raw_cid = ev.get("candidate_id")
    if not isinstance(raw_cid, str) or not raw_cid or raw_cid != raw_cid.strip():
        raise ValueError(f"NON_CANONICAL_CANDIDATE_ID:{label}")
    if type(ev.get("is_baseline")) is not bool:
        raise ValueError(f"INVALID_IS_BASELINE_BOOL:{label}")
    raw_digest = ev.get("evidence_digest")
    if not _is_hex64(raw_digest) or str(raw_digest).strip().lower() != compute_evidence_digest(ev):
        raise ValueError(f"EVIDENCE_DIGEST_INVALID:{label}")
    for sf in _SHA_FIELDS:
        if not _is_hex64(ev.get(sf)):
            raise ValueError(f"INVALID_SHA256:{label}:{sf}")
    if ev.get("execution_status") != "completed":
        raise ValueError(f"EXECUTION_NOT_COMPLETED:{label}")
    if ev.get("delivery_status") != "delivered":
        raise ValueError(f"DELIVERY_NOT_COMPLETE:{label}")
    ver_stat = ev.get("verification_status")
    if not isinstance(ver_stat, str) or ver_stat not in VALID_VERIFICATION_STATUS:
        raise ValueError(f"INVALID_VERIFICATION_STATUS:{label}")
    passed = _strict_nonneg_int(ev.get("criteria_passed"), f"{label}.criteria_passed")
    total = _strict_nonneg_int(ev.get("criteria_total"), f"{label}.criteria_total")
    if passed > total:
        raise ValueError(f"CRITERIA_PASSED_EXCEEDS_TOTAL:{label}")
    for bf in ("policy_ok", "weakening_ok", "dlp_ok"):
        if ev.get(bf) is not True:
            raise ValueError(f"GATE_FAILED:{label}:{bf}")
    if require_sandbox and ev.get("sandbox_verified") is not True:
        raise ValueError(f"SANDBOX_REQUIRED_UNVERIFIED:{label}")
    if expect_baseline:
        if ev.get("is_baseline") is not True:
            raise ValueError(f"EXPECTED_BASELINE:{label}")
        if ver_stat == "red_on_base" and ev.get("red_on_base_verified") is not True:
            raise ValueError(f"RED_ON_BASE_UNVERIFIED:{label}")
        if ver_stat not in ("verified_pass", "red_on_base"):
            raise ValueError(f"BASELINE_VERIFICATION_UNESTABLISHED:{label}")
    else:
        if ev.get("is_baseline") is True:
            raise ValueError(f"UNEXPECTED_BASELINE:{label}")
        if ver_stat not in ("verified_pass", "verified_fail"):
            raise ValueError(f"CANDIDATE_VERIFICATION_UNESTABLISHED:{label}")
    if plan is not None:
        v_res = verify_candidate_evidence(
            ev, plan=plan, require_sandbox=require_sandbox, allow_verified_fail=not expect_baseline,
        )
        if not v_res["ok"]:
            raise ValueError(f"PLAN_VERIFICATION_FAILED:{label}:{','.join(v_res['errors'])}")


def to_matched_trials(
    pairs: Sequence[Mapping[str, Any]], *, require_sandbox: bool = True,
) -> List[MatchedTaskTrial]:
    """Convert comparable verified baseline/candidate evidence pairs into `MatchedTaskTrial` rows."""
    trials: List[MatchedTaskTrial] = []
    seen_pairs: set = set()
    seen_cands: set = set()
    seen_task_plan_cands: set = set()
    for idx, pair in enumerate(pairs):
        if not isinstance(pair, Mapping):
            raise ValueError(f"INVALID_PAIR_MAPPING:{idx}")
        family_id = pair.get("family_id")
        if type(family_id) is not str or not family_id.strip():
            raise ValueError(f"INVALID_FAMILY_ID:{idx}")
        base_ev = pair.get("baseline")
        cand_ev = pair.get("candidate")
        if not isinstance(base_ev, Mapping) or not isinstance(cand_ev, Mapping):
            raise ValueError(f"INVALID_PAIR_EVIDENCE:{idx}")
        plan = pair.get("plan")
        _validate_bridge_evidence(base_ev, label=f"baseline[{idx}]", expect_baseline=True, require_sandbox=require_sandbox, plan=plan)
        _validate_bridge_evidence(cand_ev, label=f"candidate[{idx}]", expect_baseline=False, require_sandbox=require_sandbox, plan=plan)
        if base_ev["candidate_id"] == cand_ev["candidate_id"]:
            raise ValueError(f"INVALID_ROLE_PAIRING:{idx}:same_candidate_id")
        cmp_chk = check_comparability(base_ev, cand_ev)
        if not cmp_chk["ok"]:
            raise ValueError(f"INCOMPARABLE_TRIAL_PAIR:{idx}:{','.join(cmp_chk['mismatches'])}")

        b_dig = str(base_ev["evidence_digest"]).strip().lower()
        c_dig = str(cand_ev["evidence_digest"]).strip().lower()
        tpc = (str(base_ev["task_id"]), str(base_ev["plan_sha256"]).lower(), str(cand_ev["candidate_id"]))
        if (b_dig, c_dig) in seen_pairs or c_dig in seen_cands or tpc in seen_task_plan_cands:
            raise ValueError(f"DUPLICATE_MATCHED_EVIDENCE:{idx}:{tpc[0]}:{tpc[2]}")
        seen_pairs.add((b_dig, c_dig))
        seen_cands.add(c_dig)
        seen_task_plan_cands.add(tpc)

        base_in = _strict_nonneg_int(base_ev.get("input_tokens"), "baseline.input_tokens")
        base_out = _strict_nonneg_int(base_ev.get("output_tokens"), "baseline.output_tokens")
        cand_in = _strict_nonneg_int(cand_ev.get("input_tokens"), "candidate.input_tokens")
        cand_out = _strict_nonneg_int(cand_ev.get("output_tokens"), "candidate.output_tokens")
        base_lat = _strict_nonneg_int(base_ev.get("latency_ms"), "baseline.latency_ms")
        cand_lat = _strict_nonneg_int(cand_ev.get("latency_ms"), "candidate.latency_ms")

        with_passed = cand_ev.get("verification_status") == "verified_pass"
        without_passed = base_ev.get("verification_status") == "verified_pass"
        explicit_reg = pair.get("baseline_regression", False)
        if type(explicit_reg) is not bool:
            raise ValueError(f"INVALID_BASELINE_REGRESSION_BOOL:{idx}")
        regressed = explicit_reg or (without_passed and not with_passed)

        trials.append(
            MatchedTaskTrial(
                family_id=family_id.strip(),
                task_id=str(base_ev["task_id"]),
                with_passed=with_passed,
                without_passed=without_passed,
                with_fp=_strict_nonneg_int(pair.get("with_fp", 0), "with_fp"),
                without_fp=_strict_nonneg_int(pair.get("without_fp", 0), "without_fp"),
                baseline_regression=regressed,
                tokens_used=base_in + base_out + cand_in + cand_out,
                latency_ms=Decimal(base_lat + cand_lat),
            )
        )
    return trials


def _serialize_ablation(res: CausalAblationResult) -> Dict[str, Any]:
    return {
        "schema": res.schema,
        "strategy_id": res.strategy_id,
        "revision": res.revision,
        "train_families": list(res.train_families),
        "heldout_families": list(res.heldout_families),
        "disjoint_verified": res.disjoint_verified,
        "heldout_verified": res.heldout_verified,
        "total_matched": res.total_matched,
        "with_successes": res.with_successes,
        "without_successes": res.without_successes,
        "with_success_rate": str(res.with_success_rate),
        "without_success_rate": str(res.without_success_rate),
        "raw_uplift": str(res.raw_uplift),
        "with_wilson_lb": res.with_wilson_lb,
        "with_wilson_ub": res.with_wilson_ub,
        "without_wilson_lb": res.without_wilson_lb,
        "without_wilson_ub": res.without_wilson_ub,
        "wilson_lb_delta": res.wilson_lb_delta,
        "uplift_wilson_lb": res.uplift_wilson_lb,
        "improved_count": res.improved_count,
        "regressed_count": res.regressed_count,
        "false_positives_with": res.false_positives_with,
        "false_positives_without": res.false_positives_without,
        "false_positive_delta": res.false_positive_delta,
        "baseline_regressions": res.baseline_regressions,
        "z_score": res.z_score,
        "min_sample_size": res.min_sample_size,
        "min_wilson_lb": res.min_wilson_lb,
        "passed": res.passed,
        "eligible_for_promotion": res.eligible_for_promotion,
        "rejection_reasons": list(res.rejection_reasons),
        "evidence_digest": res.evidence_digest,
    }


def evaluate_adaptation(
    *,
    strategy_id: str,
    revision: int = 1,
    train_families: Sequence[Any],
    heldout_families: Sequence[Any],
    pairs: Sequence[Mapping[str, Any]],
    z_score: float = DEFAULT_WILSON_Z,
    min_sample_size: int = 5,
    min_wilson_lb: float = 0.5,
    extra_baseline_regressions: int = 0,
    require_sandbox: bool = True,
) -> Dict[str, Any]:
    """Evaluate adaptation evidence pairs via `CausalAblationResult.from_trials` without auto-promoting."""
    trials = to_matched_trials(pairs, require_sandbox=require_sandbox)
    result = CausalAblationResult.from_trials(
        strategy_id=strategy_id,
        revision=revision,
        train_families=train_families,
        heldout_families=heldout_families,
        trials=trials,
        z_score=z_score,
        min_sample_size=min_sample_size,
        min_wilson_lb=min_wilson_lb,
        extra_baseline_regressions=extra_baseline_regressions,
    )
    total_spend = sum(t.tokens_used for t in trials)
    total_lat = sum((t.latency_ms for t in trials), Decimal("0"))
    return {
        "schema": ADAPTATION_BRIDGE_SCHEMA,
        "trial_count": len(trials),
        "total_combined_spend": total_spend,
        "total_combined_latency_ms": str(total_lat),
        "ablation": _serialize_ablation(result),
        "eligible_for_promotion": result.eligible_for_promotion,
        "auto_promoted": False,
        "enforced": False,
        "recommended_stage": "SHADOW",
    }
