"""Kintsugi Harness v4.6.0 tests for `experience_store`, `adaptation`, `adaptation_demo`, and `adaptation_bridge`."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any, Dict, Mapping, Sequence

import pytest

from kintsugi.evolution.adaptation_bridge import (
    ADAPTATION_BRIDGE_SCHEMA,
    evaluate_adaptation,
    to_matched_trials,
)
from kintsugi.evolution.evolution_v4 import CorpusLeakageError
from kintsugi.flow.adaptation import (
    ADAPTATION_SCHEMA,
    ALLOWED_ADAPTATION_COMPONENTS,
    compose_variants,
    propose_variants,
    run_adaptation,
    validate_adaptation_patch,
)
from kintsugi.flow.adaptation_demo import ADAPTATION_DEMO_SCHEMA, run_adaptation_demo
from kintsugi.flow.candidate_evidence import build_candidate_evidence
from kintsugi.flow.experience_store import (
    EXPERIENCE_SCHEMA,
    build_experience_pack,
    load_experiences,
    record_experience,
    select_experiences,
    update_experience_status,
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
FIXED_NOW = "2026-12-22T12:00:00Z"


class _StrictAdapter:
    def __init__(
        self,
        *,
        sandbox_ok: bool = True,
        fail_base_red: bool = False,
        omit_flags: bool = False,
        omit_digests: bool = False,
        string_flag: bool = False,
        input_tokens: int = 300,
    ) -> None:
        self.calls = 0
        self.sandbox_ok = sandbox_ok
        self.fail_base_red = fail_base_red
        self.omit_flags = omit_flags
        self.omit_digests = omit_digests
        self.string_flag = string_flag
        self.input_tokens = input_tokens

    def run_trial(
        self,
        node: Mapping[str, Any],
        *,
        effective_config: Mapping[str, Any],
        plan: Mapping[str, Any],
        sandbox_required: bool,
        experiences: Sequence[Mapping[str, Any]] = (),
    ) -> Dict[str, Any]:
        del effective_config, sandbox_required, experiences
        self.calls += 1
        role = node["role"]
        nid = str(node["node_id"])
        out: Dict[str, Any] = {
            "execution_status": "completed",
            "delivery_status": "delivered",
            "criteria_total": 3,
            "output_tokens": 80,
            "latency_ms": 150,
            "is_llm_session": False,
        }
        if not self.omit_flags:
            out["policy_ok"] = "true" if self.string_flag else True
            out["weakening_ok"] = True
            out["dlp_ok"] = True
            out["sandbox_verified"] = self.sandbox_ok
        if not self.omit_digests:
            out["candidate_tree_sha256"] = hashlib.sha256(f"tree:{plan['task_id']}:{nid}".encode()).hexdigest()
            out["verification_payload_digest"] = hashlib.sha256(f"ver:{plan['task_id']}:{nid}".encode()).hexdigest()
        if role == "baseline" and self.fail_base_red:
            out.update({
                "verification_status": "red_on_base",
                "red_on_base_verified": True,
                "criteria_passed": 1,
                "input_tokens": 500,
                "output_tokens": 100,
                "latency_ms": 200,
            })
        else:
            out.update({
                "verification_status": "verified_pass",
                "criteria_passed": 3,
                "input_tokens": self.input_tokens if role == "inv" else max(self.input_tokens, 480),
                "experience_hint": {
                    "cue": "check_schema_first",
                    "lesson": "Validate input schema before expensive integration calls.",
                },
            })
        return out


def test_experience_store_no_entry_shadow_isolation_caps_retire_and_read_validation():
    with tempfile.TemporaryDirectory() as td:
        store = Path(td) / "exp_store.json"

        assert record_experience(store, no_entry=True)["reason"] == "NO_ENTRY"
        assert record_experience(store, cue="", lesson="x", domain="api", evidence_sha256=HEX_1)["reason"] == "NO_ENTRY"
        assert record_experience(store, cue="c", lesson="", domain="api", evidence_sha256=HEX_1)["reason"] == "NO_ENTRY"
        assert record_experience(store, cue="c", lesson="l", domain="api", evidence_sha256="")["reason"] == "NO_ENTRY"
        assert not store.exists()

        for idx in range(6):
            r = record_experience(
                store, cue=f"cue_{idx}", lesson=f"Safe deterministic lesson {idx}.", domain="api",
                evidence_sha256=hashlib.sha256(f"ev-{idx}".encode()).hexdigest(),
                task_id=f"api-t{idx}", task_order=idx + 1,
                changed_components=["verify_order"], recorded_at_utc=FIXED_NOW,
            )
            assert r["ok"] is True and r["recorded"] is True and r["entry"]["status"] == "SHADOW"

        dup = record_experience(
            store, cue="cue_0", lesson="Safe deterministic lesson 0.", domain="api",
            evidence_sha256=hashlib.sha256(b"ev-0").hexdigest(),
            task_id="api-t0", task_order=1, changed_components=["verify_order"], recorded_at_utc=FIXED_NOW,
        )
        assert dup["recorded"] is False and dup["reason"] == "DUPLICATE"

        record_experience(
            store, cue="web_tip", lesson="Frontend tip.", domain="web",
            evidence_sha256=HEX_2, task_id="web-1", task_order=1, recorded_at_utc=FIXED_NOW,
        )
        expired = record_experience(
            store, cue="old_tip", lesson="Expired tip.", domain="api",
            evidence_sha256=HEX_3, task_id="api-old", task_order=1,
            expires_at_utc="2025-01-01T00:00:00Z", recorded_at_utc=FIXED_NOW,
        )

        # R2-P2: Removing expires_at_utc invalidates experience_id on read
        exp_entry = record_experience(
            store, cue="exp_bound", lesson="Bound expiry lesson.", domain="api",
            evidence_sha256=HEX_4, task_id="api-exp", task_order=1,
            expires_at_utc="2027-01-01T00:00:00Z", recorded_at_utc=FIXED_NOW,
        )
        raw_doc = json.loads(store.read_text(encoding="utf-8"))
        tampered = dict(raw_doc["entries"][0])
        tampered["experience_id"] = "exp-deadbeefdeadbeef"
        tampered["lesson"] = "Tampered lesson"
        raw_doc["entries"].append(tampered)
        for row in raw_doc["entries"]:
            if row.get("experience_id") == exp_entry["experience_id"]:
                row["expires_at_utc"] = ""
        store.write_text(json.dumps(raw_doc), encoding="utf-8")

        sel_t1 = select_experiences(store, domain="api", max_task_order=6, risk_tier="T1", now_utc=FIXED_NOW)
        assert len(sel_t1) == 3
        assert all(e["domain"] == "api" and e["task_order"] < 6 for e in sel_t1)
        assert all(e["experience_id"] not in ("exp-deadbeefdeadbeef", exp_entry["experience_id"]) for e in sel_t1)

        sel_t2 = select_experiences(store, domain="api", max_task_order=6, risk_tier="T2", now_utc=FIXED_NOW)
        assert len(sel_t2) == 5
        assert all(e["experience_id"] != expired["experience_id"] for e in sel_t2)

        ret_id = sel_t1[0]["experience_id"]
        with pytest.raises(ValueError, match="INVALID_RETIRE_STATUS"):
            update_experience_status(store, ret_id, new_status="ENFORCED")

        # Option A P2-5: Impossible calendar date rejected; future recorded_at_utc excluded by timestamp (not cap)
        with pytest.raises(ValueError):
            record_experience(
                store, cue="bad_dt", lesson="Bad date.", domain="api",
                evidence_sha256=HEX_5, task_id="api-dt", task_order=1,
                recorded_at_utc="2026-02-30T00:00:00Z",
            )
        iso_store = Path(td) / "iso_fut_store.json"
        fut_rec = record_experience(
            iso_store, cue="fut_rec", lesson="Future recorded.", domain="api",
            evidence_sha256=HEX_6, task_id="api-fut", task_order=1,
            recorded_at_utc="2027-06-01T00:00:00Z",
        )
        past_rec = record_experience(
            iso_store, cue="past_rec", lesson="Past recorded.", domain="api",
            evidence_sha256=HEX_7, task_id="api-past", task_order=1,
            recorded_at_utc="2026-12-01T00:00:00Z",
        )
        iso_sel = select_experiences(iso_store, domain="api", max_task_order=10, risk_tier="T2", now_utc=FIXED_NOW)
        assert [e["experience_id"] for e in iso_sel] == [past_rec["experience_id"]]
        assert all(e["experience_id"] != fut_rec["experience_id"] for e in iso_sel)
        assert update_experience_status(store, ret_id, new_status="RETIRED")["updated"] is True
        sel_after = select_experiences(store, domain="api", max_task_order=10, risk_tier="T2", now_utc=FIXED_NOW)
        assert all(e["experience_id"] != ret_id for e in sel_after)

        sample_file = Path(td) / "app.py"
        sample_file.write_text("x = 1\n", encoding="utf-8")
        pack = build_experience_pack(
            task_id="api-t7", risk_tier="T1", target_dir=td, scope_files=["app.py"],
            domain="api", store_or_entries=store, max_task_order=10, now_utc=FIXED_NOW,
        )
        assert pack["schema"] == EXPERIENCE_SCHEMA and pack["selected_count"] == 3
        assert pack["memory_pack"]["schema"] == "AgentMemoryPack/1"


def test_experience_store_rejects_symlinks_dlp_paths_rfc1918_grader_and_trajectories():
    with tempfile.TemporaryDirectory() as td:
        real = Path(td) / "real.json"
        sym = Path(td) / "sym.json"
        real.write_text('{"schema":"VerifiedExperienceStore/1","entries":[]}', encoding="utf-8")
        sym.symlink_to(real)
        with pytest.raises(PermissionError, match="SYMLINK_FORBIDDEN"):
            load_experiences(sym)
        with pytest.raises(PermissionError, match="SYMLINK_FORBIDDEN"):
            record_experience(sym, cue="c", lesson="l", domain="api", evidence_sha256=HEX_1)

        local_path = "/Us" + "ers/alice/proj/file.py"
        private_ip = "192.168." + "1.50"
        pem_block = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIE" + "SYNTH" * 8 + "\n-----END " + "RSA PRIVATE KEY-----"
        for bad_lesson in (
            f"Check {local_path} first",
            f"Reach host {private_ip} directly",
            f"Found {pem_block}",
            "Inspect grader_verdict before editing",
        ):
            with pytest.raises(ValueError):
                record_experience(real, cue="bad", lesson=bad_lesson, domain="api", evidence_sha256=HEX_1)

        with pytest.raises(ValueError, match="RAW_TRAJECTORY_FORBIDDEN"):
            record_experience(
                real, cue="c", lesson="safe lesson", domain="api", evidence_sha256=HEX_1,
                extra_fields={"raw_trajectory": [{"step": 1}]},
            )


def test_adaptation_strict_adapter_budget_gate_cache_hit_and_sandbox():
    assert ALLOWED_ADAPTATION_COMPONENTS == frozenset({
        "verify_order", "doc_pointers", "diag_budget",
        "lesson_selection", "coverage_hints", "domain_checklist",
    })
    with pytest.raises(ValueError, match="DISALLOWED_ADAPTATION_COMPONENT"):
        validate_adaptation_patch({"model_weights": "bad"})
    with pytest.raises(ValueError, match="DISALLOWED_ADAPTATION_COMPONENT"):
        propose_variants({}, inv_proposals=[{"security_bypass": True}])
    with pytest.raises(ValueError, match="MERGE_CONFLICT"):
        compose_variants({}, {"diag_budget": "low"}, {"diag_budget": "high"})
    assert compose_variants({}, {"verify_order": ["unit"]}, {"doc_pointers": ["api"]}, ablation_verified=False)["confounded"] is True
    assert compose_variants({}, {"verify_order": ["unit"]}, {"doc_pointers": ["api"]}, ablation_verified=True)["confounded"] is False

    spec = TrialSpec(
        task_id="adp-cache-01", domain="backend", mode="parallel", k=1,
        baseline_sha256=HEX_1, criteria_sha256=HEX_2, policy_sha256=HEX_3,
        max_rollouts=8, max_input_tokens=4000, max_output_tokens=1000, max_latency_ms=5000,
        sandbox_required=True, base_config={"verify_order": ["guard", "unit", "integration"]},
    )
    with tempfile.TemporaryDirectory() as td:
        store = Path(td) / "store.json"

        # Cache hit skips redundant rollout
        adapter = _StrictAdapter(sandbox_ok=True, fail_base_red=True)
        res = run_adaptation(
            spec, adapter, inv_proposals=[{}], dom_proposals=[{"coverage_hints": ["edges"]}],
            experience_store_path=store, task_order=1, now_utc=FIXED_NOW,
        )
        assert res["schema"] == ADAPTATION_SCHEMA and res["cache_hits"] >= 1 and adapter.calls < 4

        # P1-03: Omitted flags, string flag, or omitted digests fail closed -> ABSTAIN + NO_ENTRY
        for bad_kw in ({"omit_flags": True}, {"string_flag": True}, {"omit_digests": True}, {"sandbox_ok": False}):
            bad_ad = _StrictAdapter(fail_base_red=True, **bad_kw)
            res_bad = run_adaptation(spec, bad_ad, experience_store_path=store, task_order=2, now_utc=FIXED_NOW)
            assert res_bad["ok"] is False
            assert res_bad["selection"]["decision"] == "ABSTAIN"
            assert res_bad["experience_result"]["reason"] == "NO_ENTRY"

        # P1-04: Pre-rollout budget gate cancels remaining non-cached nodes without calling adapter -> ABSTAIN + NO_ENTRY
        tight_spec = TrialSpec(
            task_id="adp-budget-01", domain="backend", mode="parallel", k=1,
            baseline_sha256=HEX_1, criteria_sha256=HEX_2, policy_sha256=HEX_3,
            max_rollouts=1, max_input_tokens=5000, max_output_tokens=1000, max_latency_ms=5000,
            sandbox_required=True, base_config={"verify_order": ["integration"]},
        )
        budget_ad = _StrictAdapter(sandbox_ok=True, fail_base_red=True)
        res_bud = run_adaptation(tight_spec, budget_ad, experience_store_path=store, task_order=3, now_utc=FIXED_NOW)
        assert budget_ad.calls == 1
        assert res_bud["ok"] is False
        assert res_bud["selection"]["decision"] == "ABSTAIN"
        assert res_bud["experience_result"]["reason"] == "NO_ENTRY"
        assert res_bud["ledger"]["summary"]["counts"]["cancelled"] >= 1

        # R2-P1-03: Missing metric / missing status fails closed (never defaults to 0/completed)
        class _BadMetricAdapter:
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                del effective_config, sandbox_required, experiences
                return {
                    "verification_status": "verified_pass", "criteria_passed": 3, "criteria_total": 3,
                    "policy_ok": True, "weakening_ok": True, "dlp_ok": True, "sandbox_verified": True,
                    "candidate_tree_sha256": HEX_1, "verification_payload_digest": HEX_2,
                }

        res_mm = run_adaptation(spec, _BadMetricAdapter(), experience_store_path=store, task_order=4, now_utc=FIXED_NOW)
        assert res_mm["ok"] is False and res_mm["selection"]["decision"] == "ABSTAIN"
        assert res_mm["baseline_evidence"]["policy_ok"] is False

        # R2-P1-04: Pre-rollout max_llm_sessions guard blocks before invoking adapter
        class _LlmFlagAdapter(_StrictAdapter):
            uses_llm_session = True

        res_llm0 = run_adaptation(spec, _LlmFlagAdapter(fail_base_red=True), experience_store_path=store, task_order=5, now_utc=FIXED_NOW)
        assert res_llm0["ok"] is False and res_llm0["selection"]["decision"] == "ABSTAIN"
        assert res_llm0["ledger"]["summary"]["counts"]["cancelled"] == 4

        # R2-P1-05: Stale existing_cache with mismatched measurement_sha256 is NOT reused
        stale_plan = build_trial_plan(spec)
        stale_key = stale_plan["nodes"][1]["cache_key"]
        stale_cache = {stale_key: {"measurement_sha256": HEX_7, "execution_status": "completed", "delivery_status": "delivered", "verification_status": "verified_pass", "criteria_passed": 3, "criteria_total": 3, "input_tokens": 1, "output_tokens": 1, "latency_ms": 1, "policy_ok": True, "weakening_ok": True, "dlp_ok": True, "sandbox_verified": True, "candidate_tree_sha256": HEX_1, "verification_payload_digest": HEX_2}}
        fresh_ad = _StrictAdapter(sandbox_ok=True, fail_base_red=True)
        res_stale = run_adaptation(spec, fresh_ad, existing_cache=stale_cache, task_order=6, now_utc=FIXED_NOW)
        assert res_stale["cache_hits"] < 2

        # R2-P2: Exception containing local path scrubbed to [REDACTED_DLP]
        class _LeakyErrAdapter:
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                raise RuntimeError("failed at " + "/Us" + "ers/alice/secret.py")

        res_err = run_adaptation(spec, _LeakyErrAdapter(), task_order=7, now_utc=FIXED_NOW)
        errs = [a["error"] for a in res_err["ledger"]["attempts"]]
        assert "[REDACTED_DLP]" in errs
        assert all(("/Us" + "ers/alice") not in e and "secret.py" not in e for e in errs)

        # R3-P1: uses_llm_session=True omitting is_llm_session under max_llm_sessions=1 runs only baseline and abstains
        class _ImplicitLlmAdapter(_StrictAdapter):
            uses_llm_session = True
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                out = super().run_trial(node, effective_config=effective_config, plan=plan, sandbox_required=sandbox_required, experiences=experiences)
                out.pop("is_llm_session", None)
                return out

        spec_llm1 = TrialSpec(
            task_id="adp-llm-1", domain="backend", mode="parallel", k=1,
            baseline_sha256=HEX_1, criteria_sha256=HEX_2, policy_sha256=HEX_3,
            max_llm_sessions=1, max_rollouts=8, max_input_tokens=5000, max_output_tokens=1000, max_latency_ms=5000,
            sandbox_required=True, base_config={"verify_order": ["integration"]},
        )
        llm1_ad = _ImplicitLlmAdapter(fail_base_red=True)
        res_llm1 = run_adaptation(spec_llm1, llm1_ad, task_order=8, now_utc=FIXED_NOW)
        assert llm1_ad.calls == 1
        assert res_llm1["ledger"]["summary"]["costs"]["actual_llm_sessions"] == 1
        assert res_llm1["selection"]["decision"] == "ABSTAIN"

        # R3-P2: Default proposals are deep-copied (mutating nested list doesn't leak to subsequent calls)
        p1 = propose_variants({}, k=1)
        p1["inv_patches"][0]["verify_order"].append("mutated")
        p2 = propose_variants({}, k=1)
        assert "mutated" not in p2["inv_patches"][0]["verify_order"]

        # R3-P2: Unhashable status value fails closed without TypeError
        class _UnhashableStatusAdapter:
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                del effective_config, sandbox_required, experiences
                return {
                    "execution_status": ["completed"], "delivery_status": "delivered", "verification_status": "verified_pass",
                    "criteria_passed": 3, "criteria_total": 3, "input_tokens": 10, "output_tokens": 5, "latency_ms": 10,
                    "policy_ok": True, "weakening_ok": True, "dlp_ok": True, "sandbox_verified": True,
                    "candidate_tree_sha256": HEX_1, "verification_payload_digest": HEX_2,
                }

        res_uh = run_adaptation(spec, _UnhashableStatusAdapter(), task_order=9, now_utc=FIXED_NOW)
        assert res_uh["ok"] is False and res_uh["selection"]["decision"] == "ABSTAIN"

        # R4-P1: Raising LLM adapter under max_llm_sessions=1 still charges 1 session and cancels remaining nodes
        class _RaisingLlmAdapter:
            uses_llm_session = True
            def __init__(self):
                self.calls = 0
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                self.calls += 1
                raise RuntimeError("timeout")

        raise_ad = _RaisingLlmAdapter()
        res_rl = run_adaptation(spec_llm1, raise_ad, task_order=10, now_utc=FIXED_NOW)
        assert raise_ad.calls == 1
        assert res_rl["ledger"]["summary"]["costs"]["actual_llm_sessions"] == 1
        assert res_rl["selection"]["decision"] == "ABSTAIN"

        # R4-P2: Cached red_on_base baseline reused as non-baseline candidate records failed/kept_base
        red_base_only = _StrictAdapter(sandbox_ok=True, fail_base_red=True)
        res_rb = run_adaptation(
            spec, red_base_only, inv_proposals=[{}], dom_proposals=[{"coverage_hints": ["edges"]}],
            task_order=11, now_utc=FIXED_NOW,
        )
        inv_term = res_rb["ledger"]["terminal_nodes"]["inv_1"]
        assert inv_term["outcome"] == "failed" and inv_term["failure_kind"] == "kept_base"
        assert res_rb["ledger"]["terminal_nodes"]["base"]["outcome"] == "passed"

        # Option A P1-01: Non-bool is_llm_session still charges session under max_llm_sessions=1 and fails closed
        class _NonBoolLlmAdapter(_StrictAdapter):
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                out = super().run_trial(node, effective_config=effective_config, plan=plan, sandbox_required=sandbox_required, experiences=experiences)
                out["is_llm_session"] = "no"
                return out

        nb_ad = _NonBoolLlmAdapter(fail_base_red=True)
        res_nb = run_adaptation(spec_llm1, nb_ad, task_order=12, now_utc=FIXED_NOW)
        assert nb_ad.calls == 1 and res_nb["ledger"]["summary"]["costs"]["actual_llm_sessions"] == 1
        assert res_nb["baseline_evidence"]["policy_ok"] is False and res_nb["selection"]["decision"] == "ABSTAIN"

        # Zero-cap (max_llm_sessions=0) malformed is_llm_session also charges session & trips budget_exceeded
        nb_ad0 = _NonBoolLlmAdapter(fail_base_red=True)
        res_nb0 = run_adaptation(spec, nb_ad0, task_order=12, now_utc=FIXED_NOW)
        assert res_nb0["ledger"]["summary"]["costs"]["actual_llm_sessions"] >= 1
        assert "max_llm_sessions" in res_nb0["ledger"]["summary"]["costs"]["budget_exceeded"]
        assert res_nb0["selection"]["decision"] == "ABSTAIN"

        # Option A P1-02: Adapter-returned execution_status="cancelled" still counts as rollout
        class _SelfCancelAdapter(_StrictAdapter):
            def run_trial(self, node, *, effective_config, plan, sandbox_required, experiences=()):
                out = super().run_trial(node, effective_config=effective_config, plan=plan, sandbox_required=sandbox_required, experiences=experiences)
                out["execution_status"] = "cancelled"
                return out

        sc_ad = _SelfCancelAdapter(fail_base_red=True)
        res_sc = run_adaptation(tight_spec, sc_ad, task_order=13, now_utc=FIXED_NOW)
        assert sc_ad.calls == 1 and res_sc["ledger"]["summary"]["costs"]["actual_rollouts"] == 1
        assert res_sc["selection"]["decision"] == "ABSTAIN"


def test_adaptation_demo_deterministic_excludes_future_and_guards_existing_file():
    with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
        d1 = run_adaptation_demo(work_dir=td1)
        d2 = run_adaptation_demo(work_dir=td2)
        assert d1["schema"] == ADAPTATION_DEMO_SCHEMA and d1["ok"] is True
        assert d1["task1_baseline_status"] == "red_on_base"
        assert d1["task1_decision"] == "ADOPT"
        assert d1["task1_experience_status"] == "SHADOW"
        assert d1["task2_reused_task1_experience"] is True
        assert d1["task2_excluded_future_task3"] is True
        assert d1["demo_digest"] == d2["demo_digest"]

        # P2-03: Refuse to overwrite pre-existing different sample.py
        conflict_dir = Path(td1) / "conflict"
        conflict_dir.mkdir()
        (conflict_dir / "sample.py").write_text("# user code\n", encoding="utf-8")
        with pytest.raises(FileExistsError):
            run_adaptation_demo(work_dir=conflict_dir)


def test_evolution_adaptation_bridge_enforces_full_evidence_contract_and_costs():
    def _pair(idx: int, *, base_overrides=None, cand_overrides=None) -> Dict[str, Any]:
        spec = TrialSpec(
            task_id=f"br-{idx}", domain="backend", mode="parallel", k=1,
            baseline_sha256=HEX_1, criteria_sha256=HEX_2, policy_sha256=HEX_3,
        )
        plan = build_trial_plan(spec)
        eff = resolve_plan_effective_configs(plan["nodes"], plan["spec"]["base_config"])
        base_kw = dict(
            task_id=plan["task_id"], plan_sha256=plan["plan_sha256"], candidate_id="base",
            parent_sha256=HEX_1, baseline_tree_sha256=HEX_1, candidate_tree_sha256=HEX_1,
            effective_config_sha256=compute_config_sha256(eff["base"]), criteria_sha256=HEX_2,
            measurement_sha256=HEX_5, coverage_plan_sha256=HEX_6, verification_payload_digest=HEX_7,
            execution_status="completed", delivery_status="delivered", verification_status="red_on_base",
            input_tokens=400, output_tokens=100, latency_ms=200, criteria_passed=1, criteria_total=3,
            is_baseline=True, red_on_base_verified=True,
        )
        if base_overrides:
            base_kw.update(base_overrides)
        cand_kw = dict(
            task_id=plan["task_id"], plan_sha256=plan["plan_sha256"], candidate_id="inv_1",
            parent_sha256=HEX_1, baseline_tree_sha256=HEX_1, candidate_tree_sha256=HEX_4,
            effective_config_sha256=compute_config_sha256(eff["inv_1"]), criteria_sha256=HEX_2,
            measurement_sha256=HEX_5, coverage_plan_sha256=HEX_6, verification_payload_digest=HEX_7,
            execution_status="completed", delivery_status="delivered", verification_status="verified_pass",
            input_tokens=300, output_tokens=50, latency_ms=120, criteria_passed=3, criteria_total=3,
        )
        if cand_overrides:
            cand_kw.update(cand_overrides)
        return {
            "family_id": f"fam-{idx}",
            "plan": plan,
            "baseline": build_candidate_evidence(**base_kw),
            "candidate": build_candidate_evidence(**cand_kw),
        }

    pairs = [_pair(i) for i in range(6)]
    trials = to_matched_trials(pairs)
    assert len(trials) == 6 and trials[0].tokens_used == 850 and str(trials[0].latency_ms) == "320"

    with pytest.raises(CorpusLeakageError):
        evaluate_adaptation(
            strategy_id="strat-v46", train_families=["fam-0"],
            heldout_families=["fam-1", "fam-2", "fam-3", "fam-4", "fam-5"], pairs=pairs, min_sample_size=4,
        )

    res = evaluate_adaptation(
        strategy_id="strat-v46", train_families=["train-a", "train-b"],
        heldout_families=["fam-0", "fam-1", "fam-2", "fam-3", "fam-4", "fam-5"], pairs=pairs, min_sample_size=4,
    )
    assert res["schema"] == ADAPTATION_BRIDGE_SCHEMA
    assert res["total_combined_spend"] == 6 * 850 and res["total_combined_latency_ms"] == "1920"
    assert res["auto_promoted"] is False and res["enforced"] is False and res["recommended_stage"] == "SHADOW"

    # P1-07: Enforce full contract (missing digest, policy_ok=False, sandbox_verified=False, wrong role)
    no_dig = _pair(7)
    no_dig["candidate"].pop("evidence_digest")
    with pytest.raises(ValueError):
        to_matched_trials([no_dig])

    for bad_cand_kw in (
        {"policy_ok": False}, {"weakening_ok": False}, {"dlp_ok": False},
        {"sandbox_verified": False}, {"is_baseline": True}, {"execution_status": "failed"},
    ):
        with pytest.raises(ValueError):
            to_matched_trials([_pair(8, cand_overrides=bad_cand_kw)])

    bad_pair = _pair(9, cand_overrides={"criteria_sha256": HEX_7})
    with pytest.raises(ValueError):
        to_matched_trials([bad_pair])

    # R2-P1-06: Duplicate matched evidence rejected even with different family_id; verified_fail regression accepted
    dup_ev = _pair(10)
    dup_ev_clone = {**dup_ev, "family_id": "fam-different"}
    with pytest.raises(ValueError, match="DUPLICATE_MATCHED_EVIDENCE"):
        to_matched_trials([dup_ev, dup_ev_clone])

    reg_pair = _pair(11, base_overrides={"verification_status": "verified_pass", "criteria_passed": 3, "red_on_base_verified": False}, cand_overrides={"verification_status": "verified_fail", "criteria_passed": 1})
    reg_trials = to_matched_trials([reg_pair])
    assert reg_trials[0].with_passed is False and reg_trials[0].baseline_regression is True

    # Option A P1-03 & P2-02: Whitespace-padded candidate_id & unhashable verification_status rejected in bridge
    ws_pair = _pair(12, cand_overrides={"candidate_id": " inv_1 "})
    with pytest.raises(ValueError):
        to_matched_trials([ws_pair])

    uh_pair = _pair(13)
    uh_pair["candidate"]["verification_status"] = []
    with pytest.raises(ValueError):
        to_matched_trials([uh_pair])
