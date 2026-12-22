"""Kintsugi Harness v4.6.0 tests for `candidate_evidence`, `candidate_selection`, and `evidence_views`."""

from __future__ import annotations

import copy
from unittest.mock import patch

import pytest

from kintsugi.flow.candidate_evidence import (
    CANDIDATE_EVIDENCE_SCHEMA,
    build_candidate_evidence,
    check_comparability,
    compute_evidence_digest,
    verify_candidate_evidence,
)
from kintsugi.flow.candidate_selection import (
    CANDIDATE_SELECTION_SCHEMA,
    assign_candidate_ids,
    measure_diversity,
    select_candidate,
)
from kintsugi.flow.evidence_views import (
    EVIDENCE_BOUNDARY_NOTE,
    EVIDENCE_VIEW_SCHEMA,
    assert_no_evaluator_leak,
    build_evaluator_view,
    build_proposer_view,
    build_selector_view,
)
from kintsugi.flow.trial_plan import (
    TrialSpec,
    build_trial_plan,
    compute_config_sha256,
    resolve_plan_effective_configs,
)

HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_4 = "4" * 64
HEX_5 = "5" * 64
HEX_6 = "6" * 64
HEX_7 = "7" * 64
HEX_8 = "8" * 64


def _make_plan(*, mode: str = "parallel"):
    spec = TrialSpec(
        task_id="v46-ev-01",
        domain="security",
        mode=mode,
        k=2,
        baseline_sha256=HEX_1,
        criteria_sha256=HEX_2,
        policy_sha256=HEX_3,
        base_config={"verify_order": "strict"},
    )
    if mode == "sequential":
        return build_trial_plan(
            spec,
            inv_patches=[{"diag_budget": 300}, {"lesson_selection": "strict"}],
            dom_patches=[{"doc_pointers": 2}, {"coverage_hints": ["edges"]}],
            compose_patches=[{"diag_budget": 300, "doc_pointers": 2}, {"lesson_selection": "strict", "coverage_hints": ["edges"]}],
        )
    return build_trial_plan(spec)


def _make_ev(plan: dict, candidate_id: str, **overrides) -> dict:
    eff_map = resolve_plan_effective_configs(plan["nodes"], plan["spec"]["base_config"])
    eff_cfg = eff_map.get(candidate_id, dict(plan["spec"]["base_config"]))
    eff_sha = compute_config_sha256(eff_cfg)
    kw = {
        "task_id": plan["task_id"],
        "plan_sha256": plan["plan_sha256"],
        "candidate_id": candidate_id,
        "parent_sha256": HEX_1,
        "baseline_tree_sha256": HEX_1,
        "candidate_tree_sha256": HEX_4,
        "effective_config_sha256": eff_sha,
        "criteria_sha256": HEX_2,
        "measurement_sha256": HEX_6,
        "coverage_plan_sha256": HEX_7,
        "verification_payload_digest": HEX_4,
        "execution_status": "completed",
        "delivery_status": "delivered",
        "verification_status": "verified_pass",
        "input_tokens": 800,
        "output_tokens": 200,
        "latency_ms": 500,
        "criteria_passed": 4,
        "criteria_total": 4,
        "policy_ok": True,
        "weakening_ok": True,
        "dlp_ok": True,
        "sandbox_verified": True,
        "is_baseline": candidate_id == "base",
        "red_on_base_verified": False,
        "changed_components": [] if candidate_id == "base" else ["verify_order"],
        "ablation_verified": False,
        "config_snapshot": eff_cfg,
    }
    kw.update(overrides)
    return build_candidate_evidence(**kw)


def test_evidence_build_verify_confounded_plan_binding_and_tamper():
    plan = _make_plan()
    ev = _make_ev(plan, "inv_1", changed_components=["verify_order", "diag_budget"], ablation_verified=False)
    assert ev["schema"] == CANDIDATE_EVIDENCE_SCHEMA
    assert ev["confounded"] is True
    assert ev["evidence_digest"] == compute_evidence_digest(ev)

    ver = verify_candidate_evidence(ev, plan=plan, expected_criteria_sha256=HEX_2)
    assert ver["ok"] is True and ver["eligible"] is True and ver["confounded"] is True

    ev_abl = _make_ev(plan, "compose_1", changed_components=["verify_order", "diag_budget"], ablation_verified=True)
    assert ev_abl["confounded"] is False

    # Tampered metric invalidates digest
    tampered = copy.deepcopy(ev)
    tampered["input_tokens"] = 1
    assert "EVIDENCE_DIGEST_MISMATCH" in verify_candidate_evidence(tampered, plan=plan)["errors"]

    # P1-02: Missing evidence_digest fails closed
    no_digest = copy.deepcopy(ev)
    no_digest.pop("evidence_digest")
    assert "MISSING_EVIDENCE_DIGEST" in verify_candidate_evidence(no_digest, plan=plan)["errors"]

    # P1-02: Unknown candidate node & role mismatch & effective_config mismatch
    unknown = _make_ev(plan, "rogue_node")
    assert "UNKNOWN_CANDIDATE_NODE" in verify_candidate_evidence(unknown, plan=plan)["errors"]

    role_bad = _make_ev(plan, "inv_1", is_baseline=True)
    assert "BASELINE_ROLE_MISMATCH" in verify_candidate_evidence(role_bad, plan=plan)["errors"]

    cfg_bad = _make_ev(plan, "inv_1", effective_config_sha256=HEX_8)
    assert "EFFECTIVE_CONFIG_SHA256_MISMATCH" in verify_candidate_evidence(cfg_bad, plan=plan)["errors"]

    base_bad = _make_ev(plan, "inv_1", baseline_tree_sha256=HEX_8)
    assert "PLAN_BASELINE_MISMATCH" in verify_candidate_evidence(base_bad, plan=plan)["errors"]

    crit_bad = _make_ev(plan, "inv_1", criteria_sha256=HEX_8)
    assert "PLAN_CRITERIA_MISMATCH" in verify_candidate_evidence(crit_bad, plan=plan)["errors"]


def test_evidence_bundle_payload_digest_sha256_prefix_and_missing():
    plan = _make_plan()
    ev = _make_ev(plan, "inv_1", verification_payload_digest=HEX_4)

    # P1-01: verify_and_replay_bundle returns payload_digest with sha256: prefix
    with patch("kintsugi.flow.candidate_evidence.verify_and_replay_bundle") as mock_vr:
        mock_vr.return_value = {"ok": True, "payload_digest": f"sha256:{HEX_4}", "verdict": "PASS"}
        res_ok = verify_candidate_evidence(ev, plan=plan, bundle_path="/tmp/b.json", workspace_root="/tmp", trust_dir="/tmp")
        assert res_ok["ok"] is True and res_ok["bundle_verified"] is True

        mock_vr.return_value = {"ok": True, "verdict": "PASS"}
        res_miss = verify_candidate_evidence(ev, plan=plan, bundle_path="/tmp/b.json", workspace_root="/tmp", trust_dir="/tmp")
        assert res_miss["ok"] is False and "BUNDLE_PAYLOAD_DIGEST_MISSING" in res_miss["errors"]

        mock_vr.return_value = {"ok": True, "payload_digest": f"sha256:{HEX_8}", "verdict": "PASS"}
        res_mis = verify_candidate_evidence(ev, plan=plan, bundle_path="/tmp/b.json", workspace_root="/tmp", trust_dir="/tmp")
        assert res_mis["ok"] is False and "BUNDLE_PAYLOAD_DIGEST_MISMATCH" in res_mis["errors"]

        # Option A P1-04: Real verify_and_replay_bundle shape (no "verdict" key) contradicts red_on_base baseline
        base_red = _make_ev(plan, "base", is_baseline=True, verification_status="red_on_base", red_on_base_verified=True, criteria_passed=1, verification_payload_digest=HEX_4)
        mock_vr.return_value = {"ok": True, "status": "SIGNATURE_AND_HASHES_VERIFIED", "re_executed": False, "payload_digest": f"sha256:{HEX_4}"}
        res_red_pass = verify_candidate_evidence(base_red, plan=plan, bundle_path="/tmp/b.json", workspace_root="/tmp", trust_dir="/tmp")
        assert res_red_pass["ok"] is False and "BUNDLE_VERDICT_CONTRADICTS_RED_BASELINE" in res_red_pass["errors"]


def test_evidence_sequential_parent_config_binding():
    plan = _make_plan(mode="sequential")
    ev_ok = _make_ev(plan, "r2_inv")
    assert verify_candidate_evidence(ev_ok, plan=plan)["ok"] is True

    # Using only base_config hash (missing inherited r1_compose fields) must fail closed
    ev_stale = _make_ev(plan, "r2_inv", effective_config_sha256=compute_config_sha256({"verify_order": "strict"}))
    assert "EFFECTIVE_CONFIG_SHA256_MISMATCH" in verify_candidate_evidence(ev_stale, plan=plan)["errors"]


def test_evidence_fails_closed_on_policy_sandbox_timeout_and_missing_bundle_ctx():
    plan = _make_plan()
    bad_ev = _make_ev(
        plan, "inv_1",
        execution_status="timeout", delivery_status="missing", verification_status="unverified",
        policy_ok=False, weakening_ok=False, dlp_ok=False, sandbox_verified=False,
        criteria_passed=5, criteria_total=4,
    )
    res = verify_candidate_evidence(bad_ev, plan=plan, require_sandbox=True)
    assert res["ok"] is False
    for code in (
        "EXECUTION_TIMEOUT", "DELIVERY_NOT_COMPLETE", "VERIFICATION_NOT_ESTABLISHED",
        "POLICY_GATE_FAILED", "WEAKENING_GUARD_FAILED", "DLP_GATE_FAILED",
        "SANDBOX_REQUIRED_UNVERIFIED", "CRITERIA_PASSED_EXCEEDS_TOTAL",
    ):
        assert code in res["errors"]

    base_red = _make_ev(plan, "base", is_baseline=True, verification_status="red_on_base", red_on_base_verified=True, criteria_passed=2)
    assert verify_candidate_evidence(base_red, plan=plan)["ok"] is True

    cand_red = _make_ev(plan, "inv_1", is_baseline=False, verification_status="red_on_base", red_on_base_verified=True)
    assert verify_candidate_evidence(cand_red, plan=plan)["ok"] is False

    valid_ev = _make_ev(plan, "inv_1")
    res_b = verify_candidate_evidence(valid_ev, plan=plan, bundle_path="/tmp/nonexistent.json")
    assert res_b["ok"] is False and "BUNDLE_CONTEXT_MISSING" in res_b["errors"]


def test_comparability_detects_every_drift_dimension():
    plan = _make_plan()
    base = _make_ev(plan, "base")
    same = _make_ev(plan, "inv_1")
    assert check_comparability(base, same)["ok"] is True

    for field_name, alt_val in (
        ("task_id", "other-task"),
        ("plan_sha256", HEX_8),
        ("criteria_sha256", HEX_8),
        ("measurement_sha256", HEX_8),
        ("coverage_plan_sha256", HEX_8),
        ("baseline_tree_sha256", HEX_8),
        ("criteria_total", 99),
    ):
        drifted = _make_ev(plan, "inv_1", **{field_name: alt_val})
        chk = check_comparability(base, drifted)
        assert chk["ok"] is False and f"MISMATCH:{field_name}" in chk["mismatches"]


def test_selection_adopt_keep_base_abstain_and_blind_ids():
    plan = _make_plan()
    ids1 = assign_candidate_ids(["base", "inv_1", "dom_1"], task_id=plan["task_id"], plan_sha256=plan["plan_sha256"])
    ids2 = assign_candidate_ids(["dom_1", "base", "inv_1"], task_id=plan["task_id"], plan_sha256=plan["plan_sha256"])
    assert ids1 == ids2 and set(ids1.keys()) == {"A", "B", "C"}

    assert measure_diversity([{"a": 1}, {"a": 1}])["converged"] is True
    assert measure_diversity([{"a": 1, "b": 2}, {"a": 1, "c": 3}])["converged"] is False

    # 1) Missing baseline -> ABSTAIN
    sel_miss = select_candidate(None, [], plan=plan)
    assert sel_miss["schema"] == CANDIDATE_SELECTION_SCHEMA and sel_miss["decision"] == "ABSTAIN" and sel_miss["ok"] is False

    # 2) Red baseline + verified green candidate -> ADOPT
    base_red = _make_ev(plan, "base", verification_status="red_on_base", red_on_base_verified=True, criteria_passed=2)
    cand_fix = _make_ev(plan, "inv_1", criteria_passed=4)
    sel_fix = select_candidate(base_red, [cand_fix], plan=plan)
    assert sel_fix["ok"] is True and sel_fix["decision"] == "ADOPT" and sel_fix["chosen_id"] == "inv_1"

    # 3) Red baseline + ineligible candidate -> ABSTAIN
    bad_cand = _make_ev(plan, "inv_1", criteria_sha256=HEX_8)
    sel_abstain = select_candidate(base_red, [bad_cand], plan=plan)
    assert sel_abstain["ok"] is False and sel_abstain["decision"] == "ABSTAIN"

    # 4) Passing baseline + tiny <5% savings -> KEEP_BASE
    base_ok = _make_ev(plan, "base", criteria_passed=4, input_tokens=800, output_tokens=200, latency_ms=500)
    cand_tiny = _make_ev(plan, "dom_1", criteria_passed=4, input_tokens=790, output_tokens=190, latency_ms=480)
    sel_keep = select_candidate(base_ok, [cand_tiny], plan=plan, min_cost_savings_pct=5.0)
    assert sel_keep["ok"] is True and sel_keep["decision"] == "KEEP_BASE" and sel_keep["chosen_id"] == "base"

    # 5) Passing baseline + >=5% savings -> ADOPT
    cand_cheap = _make_ev(plan, "inv_2", criteria_passed=4, input_tokens=600, output_tokens=200, latency_ms=450)
    sel_cheap = select_candidate(base_ok, [cand_cheap], plan=plan, min_cost_savings_pct=5.0)
    assert sel_cheap["ok"] is True and sel_cheap["decision"] == "ADOPT" and sel_cheap["chosen_id"] == "inv_2"

    # 6) Duplicate candidate IDs: ALL occurrences disqualified order-independently
    sel_dup = select_candidate(base_ok, [cand_cheap, cand_cheap], plan=plan)
    assert sel_dup["decision"] == "KEEP_BASE"
    assert sum(1 for d in sel_dup["disqualified"] if "DUPLICATE_CANDIDATE_ID" in d["reasons"]) == 2

    # 7) R2-P1-02: Non-baseline baseline_ev -> ABSTAIN; candidate is_baseline -> disqualified; id_map parity with selector view
    bad_base_role = _make_ev(plan, "base", is_baseline=False)
    sel_bad_base = select_candidate(bad_base_role, [cand_cheap], plan=plan)
    assert sel_bad_base["ok"] is False and sel_bad_base["decision"] == "ABSTAIN" and sel_bad_base["reason"] == "BASELINE_ROLE_INVALID"

    cand_as_base = _make_ev(plan, "dom_2", is_baseline=True)
    sel_cand_base = select_candidate(base_ok, [cand_as_base], plan=plan)
    assert any("CANDIDATE_IS_BASELINE" in d["reasons"] for d in sel_cand_base["disqualified"])

    sview = build_selector_view(base_ok, [cand_cheap], task_id=plan["task_id"], plan_sha256=plan["plan_sha256"], mode=plan["mode"])
    sel_pair = select_candidate(base_ok, [cand_cheap], plan=plan, mode=plan["mode"])
    assert {r["anon_id"] for r in sview["candidates"]} == set(sel_pair["id_map"].keys())

    # 8) R2-P2: strict bool in build_candidate_evidence, plan sandbox floor, allow_verified_fail
    with pytest.raises(ValueError):
        _make_ev(plan, "inv_1", policy_ok="true")
    no_sb = _make_ev(plan, "inv_1", sandbox_verified=False)
    assert verify_candidate_evidence(no_sb, plan=plan, require_sandbox=False)["ok"] is False
    vf = _make_ev(plan, "inv_1", verification_status="verified_fail", criteria_passed=1)
    assert verify_candidate_evidence(vf, plan=plan)["ok"] is False
    assert verify_candidate_evidence(vf, plan=plan, allow_verified_fail=True)["ok"] is True

    # 9) R3-P2: min_cost_savings_pct=0 with equal tokens stays KEEP_BASE; omitted mode inherits plan mode
    cand_eq_tok = _make_ev(plan, "dom_1", criteria_passed=4, input_tokens=800, output_tokens=200, latency_ms=400)
    sel_eq = select_candidate(base_ok, [cand_eq_tok], plan=plan, min_cost_savings_pct=0.0)
    assert sel_eq["decision"] == "KEEP_BASE"

    seq_plan = _make_plan(mode="sequential")
    seq_base = _make_ev(seq_plan, "base")
    seq_cand = _make_ev(seq_plan, "r1_inv")
    assert select_candidate(seq_base, [seq_cand], plan=seq_plan)["id_map"] == select_candidate(seq_base, [seq_cand], plan=seq_plan, mode="sequential")["id_map"]

    # Option A P1-03 + P2-2 + P2-3: whitespace-padded ID, unhashable status/component, diversity fallback
    ws_ev = _make_ev(plan, " inv_1 ")
    assert verify_candidate_evidence(ws_ev, plan=plan)["ok"] is False
    sel_ws = select_candidate(base_ok, [cand_cheap, ws_ev], plan=plan)
    assert any(" inv_1 " in d["candidate_id"] for d in sel_ws["disqualified"])

    uh_ev = _make_ev(plan, "inv_1")
    uh_ev["execution_status"] = ["completed"]
    uh_ev["changed_components"] = [["bad"]]
    assert verify_candidate_evidence(uh_ev, plan=plan)["ok"] is False

    # Identical effective configs without config_snapshot collapse to n_distinct==1, converged==True
    c_no_cfg_1 = _make_ev(plan, "inv_1", input_tokens=790, config_snapshot=None)
    c_no_cfg_2 = _make_ev(plan, "dom_1", input_tokens=785, config_snapshot=None)
    sel_div_same = select_candidate(base_ok, [c_no_cfg_1, c_no_cfg_2], plan=plan)
    assert sel_div_same["diversity"]["n_distinct"] == 1 and sel_div_same["diversity"]["converged"] is True

    # Distinct effective configs without config_snapshot report n_distinct==2, converged==False
    diff_plan = build_trial_plan(
        TrialSpec(task_id="v46-div-01", domain="security", mode="parallel", k=2, baseline_sha256=HEX_1, criteria_sha256=HEX_2, policy_sha256=HEX_3),
        inv_patches=[{"diag_budget": 100}, {"diag_budget": 200}],
        dom_patches=[{"doc_pointers": 1}, {"doc_pointers": 2}],
    )
    diff_base = _make_ev(diff_plan, "base")
    diff_c1 = _make_ev(diff_plan, "inv_1", config_snapshot=None)
    diff_c2 = _make_ev(diff_plan, "dom_1", config_snapshot=None)
    sel_div_diff = select_candidate(diff_base, [diff_c1, diff_c2], plan=diff_plan)
    assert sel_div_diff["diversity"]["n_distinct"] == 2 and sel_div_diff["diversity"]["converged"] is False


def test_evidence_views_isolation_leak_blocking_and_budget_trimming():
    plan = _make_plan()
    with pytest.raises(ValueError, match="EVALUATOR_VERDICT_LEAK_BLOCKED"):
        assert_no_evaluator_leak({"nested": {"grader_verdict": "pass"}})
    with pytest.raises(ValueError, match="EVALUATOR_VERDICT_LEAK_BLOCKED"):
        assert_no_evaluator_leak({"note": "hidden answer_key inside text"})

    # P2-01: Proposer view trims memory_delta and task_snapshot to honor tight token cap
    pview = build_proposer_view(
        {"task_id": "t1", "grader_verdict": "secret", "summary": "safe " * 1500},
        diagnostics_summary="line " * 2000,
        risk_tier="T1",
        experiences=[{"lesson": f"tip {i}", "rubric_score": 99} for i in range(10)],
        document_pointers=[{"doc_id": f"DOC-{i}"} for i in range(10)],
        memory_delta={"blob": "delta " * 1500},
    )
    assert pview["schema"] == EVIDENCE_VIEW_SCHEMA
    assert pview["role"] == "proposer"
    assert pview["boundary"] == EVIDENCE_BOUNDARY_NOTE
    assert pview["estimated_tokens"] <= pview["token_budget"]
    assert "grader_verdict" not in pview["task_snapshot"]
    assert all("rubric_score" not in e for e in pview["experiences"])
    assert_no_evaluator_leak(pview)

    # Option A P2-4: Oversized unknown risk_tier normalized to T2 within token cap
    pview_tier = build_proposer_view({"task_id": "t1"}, risk_tier="X" * 5000)
    assert pview_tier["risk_tier"] == "T2" and pview_tier["estimated_tokens"] <= pview_tier["token_budget"]

    with pytest.raises(ValueError, match="EVALUATOR_VERDICT_LEAK_BLOCKED"):
        build_proposer_view({"summary": "leaked judge_verdict value"})

    base = _make_ev(plan, "base")
    cand = _make_ev(plan, "inv_1")
    sview = build_selector_view(base, [cand], task_id=plan["task_id"], plan_sha256=plan["plan_sha256"])
    assert sview["role"] == "selector" and len(sview["candidates"]) == 2
    for row in sview["candidates"]:
        assert "candidate_id" not in row and "config_snapshot" not in row
        assert row["anon_id"] in {"A", "B"}
    assert_no_evaluator_leak(sview)

    other = _make_ev(plan, "inv_2", criteria_sha256=HEX_8)
    eview = build_evaluator_view([base, cand, other], criteria_sha256=HEX_2)
    assert eview["role"] == "evaluator"
    assert [r["candidate_id"] for r in eview["records"]] == ["base", "inv_1"]
