"""Offline zero-LLM two-task adaptation demo (`HarnessAdaptationDemo/1`)."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence, Union

from kintsugi.flow.adaptation import run_adaptation
from kintsugi.flow.experience_store import build_experience_pack, record_experience
from kintsugi.flow.trial_plan import TrialSpec

ADAPTATION_DEMO_SCHEMA = "HarnessAdaptationDemo/1"
DEMO_FIXED_UTC = "2026-12-22T00:00:00Z"
DEMO_DOMAIN = "schema_validation"
_BASE_SHA = hashlib.sha256(b"demo-baseline-tree-v1").hexdigest()
_CRIT_SHA = hashlib.sha256(b"demo-criteria-v1").hexdigest()
_POLICY_SHA = hashlib.sha256(b"demo-policy-v1").hexdigest()
_MEAS_SHA = hashlib.sha256(b"demo-measurement-v1").hexdigest()
_COV_SHA = hashlib.sha256(b"demo-coverage-v1").hexdigest()
_FUTURE_EVIDENCE_SHA = hashlib.sha256(b"demo-future-task-3-evidence").hexdigest()


def _demo_sha(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()


class DeterministicTrialAdapter:
    """Offline zero-LLM adapter modeling red-baseline -> candidate adoption -> experience reuse."""

    def run_trial(
        self, node: Mapping[str, Any], *, effective_config: Mapping[str, Any],
        plan: Mapping[str, Any], sandbox_required: bool,
        experiences: Sequence[Mapping[str, Any]] = (),
    ) -> Dict[str, Any]:
        task_id = str(plan.get("task_id") or "")
        role = str(node.get("role") or "")
        nid = str(node.get("node_id") or "")
        base_sha = str((plan.get("spec") or {}).get("baseline_sha256") or _BASE_SHA)
        has_prior = len(experiences) > 0
        cand_tree = base_sha if role == "baseline" else _demo_sha({"task_id": task_id, "node_id": nid, "cfg": dict(effective_config)})
        base_ok = {
            "execution_status": "completed", "delivery_status": "delivered",
            "policy_ok": True, "weakening_ok": True, "dlp_ok": True, "is_llm_session": False,
            "sandbox_verified": bool(sandbox_required), "criteria_total": 3,
            "candidate_tree_sha256": cand_tree,
        }
        if task_id == "demo-task-1":
            if role == "baseline":
                out = {**base_ok, "verification_status": "red_on_base", "red_on_base_verified": True,
                       "criteria_passed": 1, "input_tokens": 600, "output_tokens": 200, "latency_ms": 420}
            elif role == "inv":
                out = {**base_ok, "verification_status": "verified_pass", "criteria_passed": 3,
                       "input_tokens": 420, "output_tokens": 140, "latency_ms": 280,
                       "experience_hint": {"cue": "verify_order_red_base",
                                           "lesson": "Run guard and unit checks before integration to catch schema drift early."}}
            else:
                in_tok, out_tok, lat = (500, 180, 340) if role == "dom" else (460, 160, 310)
                out = {**base_ok, "verification_status": "verified_pass", "criteria_passed": 3,
                       "input_tokens": in_tok, "output_tokens": out_tok, "latency_ms": lat}
        elif role == "baseline":
            out = {**base_ok, "verification_status": "verified_pass", "criteria_passed": 3,
                   "input_tokens": 540, "output_tokens": 180, "latency_ms": 360}
        else:
            out = {**base_ok, "verification_status": "verified_pass", "criteria_passed": 3,
                   "input_tokens": 360 if has_prior else 520, "output_tokens": 120,
                   "latency_ms": 240 if has_prior else 350,
                   "experience_hint": {"cue": "reuse_guard_first_order",
                                       "lesson": "Reapplying guard-first ordering lowers repeated schema validation tokens."}}
        out["verification_payload_digest"] = _demo_sha({
            "task_id": task_id, "node_id": nid, "role": role, "has_prior": has_prior,
            "criteria_passed": out["criteria_passed"], "verification_status": out["verification_status"],
        })
        return out


def _demo_spec(task_id: str) -> TrialSpec:
    return TrialSpec(
        task_id=task_id, domain=DEMO_DOMAIN, mode="parallel", k=1,
        baseline_sha256=_BASE_SHA, criteria_sha256=_CRIT_SHA, policy_sha256=_POLICY_SHA,
        evaluator_version="4.6.0", max_llm_sessions=0, max_rollouts=8,
        max_input_tokens=8_000, max_output_tokens=4_000, max_latency_ms=10_000,
        sandbox_required=True, base_config={"verify_order": ["integration", "unit"]},
    )


def _execute_demo(root: Path) -> Dict[str, Any]:
    store_path = root / "experiences.json"
    sample_content = "def validate_row(row):\n    return isinstance(row, dict)\n"
    sample_path = root / "sample.py"
    if sample_path.exists():
        if sample_path.is_symlink() or sample_path.read_text(encoding="utf-8") != sample_content:
            raise FileExistsError(f"REFUSING_TO_OVERWRITE:{sample_path}")
    else:
        sample_path.write_text(sample_content, encoding="utf-8")
    adapter = DeterministicTrialAdapter()
    t1 = run_adaptation(
        _demo_spec("demo-task-1"), adapter, experience_store_path=store_path, task_order=1,
        risk_tier="T2", measurement_sha256=_MEAS_SHA, coverage_plan_sha256=_COV_SHA, now_utc=DEMO_FIXED_UTC,
    )
    t1_exp_id = str(t1["experience_result"].get("experience_id") or "")
    t1_exp_status = str((t1["experience_result"].get("entry") or {}).get("status") or "")
    future_res = record_experience(
        store_path, cue="future_task_3_probe",
        lesson="Seeded future task lesson must remain excluded from task order 2.",
        domain=DEMO_DOMAIN, evidence_sha256=_FUTURE_EVIDENCE_SHA, task_id="demo-task-3",
        task_order=3, changed_components=["domain_checklist"], recorded_at_utc=DEMO_FIXED_UTC,
    )
    future_exp_id = str(future_res.get("experience_id") or "")
    pack = build_experience_pack(
        task_id="demo-task-2", risk_tier="T2", target_dir=root, scope_files=["sample.py"],
        domain=DEMO_DOMAIN, store_or_entries=store_path, max_task_order=2, now_utc=DEMO_FIXED_UTC,
    )
    t2 = run_adaptation(
        _demo_spec("demo-task-2"), adapter, experience_store_path=store_path, task_order=2,
        risk_tier="T2", measurement_sha256=_MEAS_SHA, coverage_plan_sha256=_COV_SHA, now_utc=DEMO_FIXED_UTC,
    )
    t2_priors = list(t2["prior_experience_ids"])
    reused_t1 = bool(t1_exp_id) and t1_exp_id in t2_priors
    excluded_t3 = bool(future_exp_id) and future_exp_id not in t2_priors
    digest_core = {
        "schema": ADAPTATION_DEMO_SCHEMA, "domain": DEMO_DOMAIN,
        "task1_decision": t1["selection"]["decision"], "task1_chosen_id": t1["selection"]["chosen_id"],
        "task1_selection_digest": t1["selection"]["selection_digest"], "task1_exp_id": t1_exp_id,
        "task1_exp_status": t1_exp_status, "future_task3_exp_id": future_exp_id,
        "task2_prior_ids": t2_priors, "task2_decision": t2["selection"]["decision"],
        "task2_chosen_id": t2["selection"]["chosen_id"], "task2_selection_digest": t2["selection"]["selection_digest"],
        "reused_t1": reused_t1, "excluded_t3": excluded_t3,
        "pack_mode": pack["memory_pack"]["mode"], "pack_sha256": pack["memory_pack"]["context_pack_sha"],
    }
    demo_digest = hashlib.sha256(
        json.dumps(digest_core, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    ok = bool(t1["ok"]) and bool(t2["ok"]) and t1["selection"]["decision"] == "ADOPT" and t1_exp_status == "SHADOW" and reused_t1 and excluded_t3
    return {
        "schema": ADAPTATION_DEMO_SCHEMA, "ok": ok, "domain": DEMO_DOMAIN,
        "task1_decision": t1["selection"]["decision"], "task1_chosen_id": t1["selection"]["chosen_id"],
        "task1_baseline_status": t1["baseline_evidence"]["verification_status"],
        "task1_experience_id": t1_exp_id, "task1_experience_status": t1_exp_status,
        "future_task3_seeded_id": future_exp_id, "task2_prior_experience_ids": t2_priors,
        "task2_decision": t2["selection"]["decision"], "task2_chosen_id": t2["selection"]["chosen_id"],
        "task2_reused_task1_experience": reused_t1, "task2_excluded_future_task3": excluded_t3,
        "experience_pack_mode": pack["memory_pack"]["mode"],
        "experience_pack_sha256": pack["memory_pack"]["context_pack_sha"],
        "demo_digest": demo_digest,
    }


def run_adaptation_demo(work_dir: Optional[Union[Path, str]] = None) -> Dict[str, Any]:
    """Run the deterministic offline two-task adaptation demo with zero LLM calls."""
    if work_dir is not None:
        root = Path(work_dir)
        root.mkdir(parents=True, exist_ok=True)
        return _execute_demo(root)
    with tempfile.TemporaryDirectory(prefix="kintsugi-adapt-demo-") as tmp:
        return _execute_demo(Path(tmp))
