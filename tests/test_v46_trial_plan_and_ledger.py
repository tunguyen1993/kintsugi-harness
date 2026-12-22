"""Kintsugi Harness v4.6.0 tests for `trial_plan` and `trial_ledger`."""

from __future__ import annotations

import copy
import hashlib
import pytest

from kintsugi.flow.trial_ledger import (
    TRIAL_LEDGER_SCHEMA,
    TrialLedger,
    verify_trial_ledger,
)
from kintsugi.flow.trial_plan import (
    TRIAL_PLAN_SCHEMA,
    TrialSpec,
    build_trial_plan,
    compute_config_sha256,
    compute_trial_cache_key,
    resolve_plan_effective_configs,
    validate_trial_plan,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64


def _make_spec(**overrides) -> TrialSpec:
    base = {
        "task_id": "v46-demo-01",
        "domain": "backend",
        "mode": "parallel",
        "k": 2,
        "baseline_sha256": HEX_A,
        "criteria_sha256": HEX_B,
        "policy_sha256": HEX_C,
        "evaluator_version": "4.6.0",
        "max_llm_sessions": 0,
        "max_rollouts": 10,
        "max_input_tokens": 5000,
        "max_output_tokens": 2000,
        "max_latency_ms": 10000,
        "sandbox_required": True,
        "base_config": {"verify_order": "fast_first"},
    }
    base.update(overrides)
    return TrialSpec(**base)


def _complete_all_nodes(ledger: TrialLedger, plan: dict, *, outcome: str = "passed") -> None:
    for node in plan["nodes"]:
        ledger.record_attempt(
            node["node_id"],
            outcome=outcome,
            execution_status="completed",
            delivery_status="delivered",
            verification_status="verified_pass" if outcome == "passed" else "verified_fail",
            input_tokens=100,
            output_tokens=40,
            latency_ms=50,
        )


def test_parallel_plan_structure_determinism_and_validation():
    spec = _make_spec(mode="parallel", k=2)
    plan1 = build_trial_plan(
        spec,
        inv_patches=[{"diag_budget": 400}, {"diag_budget": 600}],
        dom_patches=[{"doc_pointers": 2}, {"doc_pointers": 3}],
        compose_patches=[{"verify_order": "risk_first"}],
    )
    plan2 = build_trial_plan(
        spec.to_dict(),
        inv_patches=[{"diag_budget": 400}, {"diag_budget": 600}],
        dom_patches=[{"doc_pointers": 2}, {"doc_pointers": 3}],
        compose_patches=[{"verify_order": "risk_first"}],
    )
    assert plan1["schema"] == TRIAL_PLAN_SCHEMA
    assert plan1["plan_sha256"] == plan2["plan_sha256"]
    assert plan1["planned_count"] == 1 + 2 * 3
    check = validate_trial_plan(plan1)
    assert check["ok"] is True and check["errors"] == []

    compose_node = next(n for n in plan1["nodes"] if n["node_id"] == "compose_1")
    assert set(compose_node["depends_on"]) == {"inv_1", "inv_2", "dom_1", "dom_2"}
    assert compose_node["round_index"] == 2


def test_sequential_plan_chains_rounds_and_inherits_parent_config():
    spec = _make_spec(mode="sequential", k=2, base_config={"verify_order": "fast_first"})
    plan = build_trial_plan(
        spec,
        inv_patches=[{"diag_budget": 300}, {"lesson_selection": "strict"}],
        dom_patches=[{"doc_pointers": 2}, {"coverage_hints": ["edges"]}],
        compose_patches=[{"diag_budget": 300, "doc_pointers": 2}, {"lesson_selection": "strict", "coverage_hints": ["edges"]}],
    )
    assert plan["planned_count"] == 1 + 2 * 3
    assert validate_trial_plan(plan)["ok"] is True

    by_id = {n["node_id"]: n for n in plan["nodes"]}
    assert by_id["r1_inv"]["depends_on"] == ["base"]
    assert by_id["r1_compose"]["depends_on"] == ["r1_inv", "r1_dom"]
    assert by_id["r2_inv"]["depends_on"] == ["r1_compose"]
    assert by_id["r2_dom"]["parent_id"] == "r1_compose"

    # P2-04: r2_inv inherits r1_compose config (diag_budget + doc_pointers) on top of base_config
    eff = resolve_plan_effective_configs(plan["nodes"], spec.base_config)
    assert eff["r2_inv"] == {
        "verify_order": "fast_first",
        "diag_budget": 300,
        "doc_pointers": 2,
        "lesson_selection": "strict",
    }
    expected_ck = compute_trial_cache_key(
        task_id=spec.task_id,
        effective_config_sha256=compute_config_sha256(eff["r2_inv"]),
        baseline_sha256=spec.baseline_sha256,
        criteria_sha256=spec.criteria_sha256,
        policy_sha256=spec.policy_sha256,
        evaluator_version=spec.evaluator_version,
    )
    assert by_id["r2_inv"]["cache_key"] == expected_ck


def test_cache_key_binds_all_dimensions():
    cfg_sha = compute_config_sha256({"a": 1, "b": 2})
    assert cfg_sha == compute_config_sha256({"b": 2, "a": 1})
    base_kw = {
        "task_id": "task-cache-1",
        "effective_config_sha256": cfg_sha,
        "baseline_sha256": HEX_A,
        "criteria_sha256": HEX_B,
        "policy_sha256": HEX_C,
        "evaluator_version": "4.6.0",
    }
    k0 = compute_trial_cache_key(**base_kw)
    for field_name, alt_val in (
        ("task_id", "task-cache-2"),
        ("effective_config_sha256", HEX_D),
        ("baseline_sha256", HEX_D),
        ("criteria_sha256", HEX_D),
        ("policy_sha256", HEX_D),
        ("evaluator_version", "4.6.1"),
    ):
        kw = dict(base_kw)
        kw[field_name] = alt_val
        assert compute_trial_cache_key(**kw) != k0

    spec = _make_spec(k=1)
    plan = build_trial_plan(spec)
    by_id = {n["node_id"]: n for n in plan["nodes"]}
    assert by_id["inv_1"]["cache_key"] == by_id["base"]["cache_key"]


def test_trial_spec_and_plan_validation_reject_invalid_inputs_and_drift():
    with pytest.raises(ValueError, match="INVALID_TRIAL_MODE"):
        _make_spec(mode="diagonal")
    with pytest.raises(ValueError, match="INVALID_POSITIVE_INT:k"):
        _make_spec(k=0)
    with pytest.raises(ValueError, match="INVALID_POSITIVE_INT:k"):
        _make_spec(k=9)
    with pytest.raises(ValueError, match="INVALID_POSITIVE_INT:k"):
        _make_spec(k=True)
    with pytest.raises(ValueError, match="INVALID_SHA256:baseline_sha256"):
        _make_spec(baseline_sha256="not-hex")
    with pytest.raises(ValueError, match="INVALID_NONNEG_INT:max_llm_sessions"):
        _make_spec(max_llm_sessions=-1)
    with pytest.raises(ValueError, match="INVALID_SANDBOX_REQUIRED_BOOL"):
        _make_spec(sandbox_required="yes")
    with pytest.raises(ValueError, match="EMPTY_DOMAIN"):
        _make_spec(domain="  ")

    plan = build_trial_plan(_make_spec(k=1))

    # Tampered node invalidates SHA
    tampered = copy.deepcopy(plan)
    tampered["nodes"][0]["variant_id"] = "tampered"
    res = validate_trial_plan(tampered)
    assert res["ok"] is False and "PLAN_SHA256_MISMATCH" in res["errors"]

    # P1-06: Top-level fields must match spec, and raw spec must carry all canonical keys
    mismatch_top = copy.deepcopy(plan)
    mismatch_top["task_id"] = "other-task"
    assert validate_trial_plan(mismatch_top)["ok"] is False

    missing_spec_key = copy.deepcopy(plan)
    missing_spec_key["spec"].pop("max_input_tokens")
    assert validate_trial_plan(missing_spec_key)["ok"] is False

    bad_base_role = copy.deepcopy(plan)
    bad_base_role["nodes"][0]["role"] = "inv"
    assert validate_trial_plan(bad_base_role)["ok"] is False

    # Cycle / non-canonical dependency mutation rejected
    cyclic = copy.deepcopy(plan)
    cyclic["nodes"][0]["depends_on"] = ["inv_1"]
    cyclic["nodes"][1]["depends_on"] = ["base"]
    res_c = validate_trial_plan(cyclic)
    assert res_c["ok"] is False and any(("DAG_CYCLE_DETECTED" in e or "CANONICAL_GRAPH_MISMATCH" in e) for e in res_c["errors"])

    # Missing baseline node & bad planned_count
    no_base = copy.deepcopy(plan)
    no_base["nodes"] = [n for n in no_base["nodes"] if n["node_id"] != "base"]
    assert "MISSING_BASELINE_NODE" in validate_trial_plan(no_base)["errors"]

    bad_count = copy.deepcopy(plan)
    bad_count["planned_count"] = 999
    assert "PLANNED_COUNT_MISMATCH" in validate_trial_plan(bad_count)["errors"]


def test_trial_ledger_identity_retries_cache_hits_and_cost_reconciliation():
    spec = _make_spec(k=1, max_rollouts=5, max_llm_sessions=0, max_input_tokens=1000, max_output_tokens=500, max_latency_ms=1000)
    plan = build_trial_plan(spec)
    ledger = TrialLedger(plan)

    ledger.record_attempt("base", outcome="failed", input_tokens=50, output_tokens=10, latency_ms=20, failure_kind="execution_failed", finalize=False)
    ledger.record_attempt("base", outcome="passed", input_tokens=100, output_tokens=20, latency_ms=30, is_retry=True, finalize=True)
    ledger.record_attempt("inv_1", outcome="passed", input_tokens=0, output_tokens=0, latency_ms=5, cached=True, finalize=True)
    ledger.record_attempt("dom_1", outcome="failed", input_tokens=80, output_tokens=15, latency_ms=25, kept_base=True, failure_kind="kept_base", finalize=True)
    ledger.record_attempt("compose_1", outcome="skipped", input_tokens=0, output_tokens=0, latency_ms=0, failure_kind="invalid_candidate", finalize=True)

    summary = ledger.assert_complete()
    assert summary["ok"] is True
    assert summary["planned"] == 4
    assert summary["terminal_total"] == 4
    assert summary["counts"] == {"passed": 2, "failed": 1, "skipped": 1, "cancelled": 0}
    assert summary["kept_base_nodes"] == ["dom_1"]
    assert summary["invalid_candidate_nodes"] == ["compose_1"]

    costs = summary["costs"]
    assert costs["actual_attempts"] == 5
    assert costs["actual_rollouts"] == 3  # skipped node excluded from actual_rollouts
    assert costs["cache_hits"] == 1
    assert costs["retries"] == 1
    assert costs["baseline_input_tokens"] == 150
    assert costs["candidate_input_tokens"] == 80
    assert costs["total_input_tokens"] == 230
    assert costs["total_output_tokens"] == 45
    assert costs["total_latency_ms"] == 80
    assert costs["budget_exceeded"] == []

    doc = ledger.to_dict()
    assert doc["schema"] == TRIAL_LEDGER_SCHEMA
    assert verify_trial_ledger(plan, doc)["ok"] is True


def test_trial_ledger_fails_closed_on_missing_duplicate_unknown_and_budget():
    spec = _make_spec(k=1, max_llm_sessions=0, max_rollouts=2, max_input_tokens=150, max_output_tokens=100, max_latency_ms=100)
    plan = build_trial_plan(spec)
    ledger = TrialLedger(plan)

    with pytest.raises(ValueError, match="UNKNOWN_NODE_ID"):
        ledger.record_attempt("ghost_node", outcome="passed")

    ledger.record_attempt("base", outcome="passed", input_tokens=200, output_tokens=20, latency_ms=120, is_llm_session=True)
    with pytest.raises(ValueError, match="DUPLICATE_TERMINAL_NODE"):
        ledger.record_attempt("base", outcome="failed")

    incomplete = ledger.assert_complete()
    assert incomplete["ok"] is False
    assert any("MISSING_NODES" in e for e in incomplete["errors"])
    assert any("DUPLICATE_TERMINAL_NODE" in e for e in incomplete["errors"])
    assert any("UNKNOWN_NODE_ID" in e for e in incomplete["errors"])
    assert "max_llm_sessions" in incomplete["costs"]["budget_exceeded"]
    assert "max_input_tokens" in incomplete["costs"]["budget_exceeded"]
    assert "max_latency_ms" in incomplete["costs"]["budget_exceeded"]

    bad_doc = ledger.to_dict()
    bad_doc["plan_sha256"] = hashlib.sha256(b"other").hexdigest()
    assert verify_trial_ledger(plan, bad_doc)["ok"] is False
    assert verify_trial_ledger(plan, {"schema": "Wrong/1"})["ok"] is False


def test_trial_ledger_strict_bools_task_id_terminal_and_summary_tamper():
    spec = _make_spec(k=1)
    plan = build_trial_plan(spec)
    ledger = TrialLedger(plan)
    with pytest.raises(ValueError, match="INVALID_OUTCOME"):
        ledger.record_attempt("base", outcome="maybe")
    with pytest.raises(ValueError, match="INVALID_FAILURE_KIND"):
        ledger.record_attempt("base", outcome="failed", failure_kind="cosmic_ray")
    with pytest.raises(ValueError, match="INVALID_NONNEG_INT"):
        ledger.record_attempt("base", outcome="passed", input_tokens=-1)
    with pytest.raises(ValueError, match="INVALID_BOOL"):
        ledger.record_attempt("base", outcome="passed", cached="false")  # type: ignore[arg-type]

    _complete_all_nodes(ledger, plan)
    valid_doc = ledger.to_dict()

    # P1-05: Strict bool enforcement on serialized attempts
    for bfield in ("cached", "kept_base", "is_llm_session", "is_retry", "finalized"):
        bad_bool = copy.deepcopy(valid_doc)
        bad_bool["attempts"][0][bfield] = "true"
        assert verify_trial_ledger(plan, bad_bool)["ok"] is False

    # P2-05: Mismatched task_id, tampered terminal_nodes, tampered summary
    bad_tid = copy.deepcopy(valid_doc)
    bad_tid["task_id"] = "wrong-task"
    assert verify_trial_ledger(plan, bad_tid)["ok"] is False

    bad_term = copy.deepcopy(valid_doc)
    bad_term["terminal_nodes"]["base"]["outcome"] = "failed"
    assert verify_trial_ledger(plan, bad_term)["ok"] is False

    bad_sum = copy.deepcopy(valid_doc)
    bad_sum["summary"]["planned"] = 999
    assert verify_trial_ledger(plan, bad_sum)["ok"] is False

    # R2-P2: tampered role / attempt_index / bool-vs-int / DLP scrubbing / cancelled rollout count
    bad_role = copy.deepcopy(valid_doc)
    bad_role["attempts"][0]["role"] = "inv"
    assert verify_trial_ledger(plan, bad_role)["ok"] is False

    bad_idx = copy.deepcopy(valid_doc)
    bad_idx["attempts"][0]["attempt_index"] = 99
    assert verify_trial_ledger(plan, bad_idx)["ok"] is False

    bad_bool_int = copy.deepcopy(valid_doc)
    bad_bool_int["summary"]["ok"] = 1
    assert verify_trial_ledger(plan, bad_bool_int)["ok"] is False

    dlp_ledger = TrialLedger(plan)
    local_path = "/Us" + "ers/alice/secret.py"
    att = dlp_ledger.record_attempt("base", outcome="cancelled", execution_status="cancelled", failure_kind="budget_exceeded", error=f"boom {local_path}")
    assert att["error"] == "[REDACTED_DLP]"
    assert dlp_ledger.reconcile_costs()["actual_rollouts"] == 0

    # Option A P2-1: Non-finalized retry on already-terminal node rejected
    with pytest.raises(ValueError, match="DUPLICATE_TERMINAL_NODE"):
        dlp_ledger.record_attempt("base", outcome="failed", finalize=False)

    # Option A P1-02: Contradictory passed+cancelled/failed rejected; non-preflight cancelled counts as rollout
    ctr_ledger = TrialLedger(plan)
    for bad_exec in ("cancelled", "failed", "timeout", "error"):
        with pytest.raises(ValueError):
            ctr_ledger.record_attempt("base", outcome="passed", execution_status=bad_exec)
    ctr_ledger.record_attempt("base", outcome="failed", execution_status="cancelled", failure_kind="invalid_candidate")
    assert ctr_ledger.reconcile_costs()["actual_rollouts"] == 1


def test_canonical_graph_rejects_non_canonical_plan_even_with_valid_sha():
    from kintsugi.flow.trial_plan import _compute_plan_sha256

    spec = _make_spec(k=1)
    plan = build_trial_plan(spec)

    # R2-P1-01: Non-empty base patch rejected even if plan_sha256 is recomputed
    bad_base = copy.deepcopy(plan)
    bad_base["nodes"][0]["config_patch"] = {"verify_order": "tampered"}
    bad_base["plan_sha256"] = _compute_plan_sha256(bad_base["spec"], bad_base["nodes"])
    assert validate_trial_plan(bad_base)["ok"] is False

    # Renamed node ID rejected even if plan_sha256 is recomputed
    bad_id = copy.deepcopy(plan)
    bad_id["nodes"][1]["node_id"] = "rogue_1"
    bad_id["nodes"][3]["depends_on"] = ["rogue_1", "dom_1"]
    bad_id["plan_sha256"] = _compute_plan_sha256(bad_id["spec"], bad_id["nodes"])
    assert validate_trial_plan(bad_id)["ok"] is False
