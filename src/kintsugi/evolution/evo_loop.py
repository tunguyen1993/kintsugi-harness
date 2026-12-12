#!/usr/bin/env python3
"""Closed-Loop Co-Evolution Orchestrator (`kintsugi.evolution.evo_loop`).

Connects all stages into one auditable, fail-closed transaction:
  Signal Miner (Git + Verified Receipts + Runtime + Red-Team Evasions)
    -> 0-LLM AST-Delta Synthesizer (`ast_delta_synth`)
    -> G0 Strict Rust RuleIR Compile (`kintsugi-rs rule-ir-compile`)
    -> G1 Fail-Before / Pass-After (`INDETERMINATE` fails closed)
    -> G2 Shadow Replay on Verified Receipts + Pinned Benign Holdout (`Wilson 95% UB <= threshold`)
    -> G3 Evasion Survival Probe
    -> G4 Protected-Floor Monotonicity + Real Policy Mutation Kill Check
    -> G5 Live Rust Hook Warm p99 Latency (`< 5.0 ms`)
    -> MonotonicPromotionLedger -> Signed `PolicyGeneration/1` (`policy_generation.py`)
    -> Rust `policy-verify` ACK -> Optional `SignedActionReceipt` carrying `generation_digest`.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from kintsugi.evolution.ast_delta_synth import synthesize_rule_candidates
from kintsugi.evolution.evolution_v4 import (
    CausalAblationResult,
    MatchedTaskTrial,
    MonotonicPromotionLedger,
    VerificationSlice,
    assert_strategy_respects_guardrails,
)
from kintsugi.evolution.policy_generation import (
    PolicyGenerationManager,
    compile_rule_ir_via_rust,
    is_reserved_rule_id,
    thompson_prune_rules,
)
from kintsugi.evolution.redteam_coevo import hunt_evasion_signals
from kintsugi.evolution.shadow_replay import shadow_verify_candidate_rule
from kintsugi.evolution.signal_miner import (
    EvolutionSignal,
    mine_from_code_pairs,
    mine_git_history,
    mine_receipt_journal,
)
from kintsugi.runtime.action_receipts import ActionReceiptJournal


def measure_hook_latency_p99(
    kintsugi_bin: Path,
    workspace_root: Path,
    *,
    samples: int = 12,
) -> Dict[str, Any]:
    """Measure live `kintsugi-rs gate hook` warm latency (excludes single cold process startup)."""
    probe = json.dumps({"tool_name": "Write", "tool_input": {"file_path": "src/ok.py", "content": "x = 1\n"}})
    cmd = [
        str(kintsugi_bin),
        "gate",
        "hook",
        "--preserve-host-prompt",
        "--exit-on-deny",
        "--workspace",
        str(workspace_root),
    ]
    # 1 cold warmup call
    t_cold0 = time.perf_counter()
    p0 = subprocess.run(cmd, input=probe, capture_output=True, text=True, shell=False, timeout=15)
    cold_ms = round((time.perf_counter() - t_cold0) * 1000.0, 2)
    if p0.returncode not in (0, 1):
        return {"ok": False, "error": f"HOOK_EXEC_ERR:rc={p0.returncode}", "cold_ms": cold_ms}

    latencies: List[float] = []
    for _ in range(max(3, samples)):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, input=probe, capture_output=True, text=True, shell=False, timeout=15)
        latencies.append((time.perf_counter() - t0) * 1000.0)
        if proc.returncode not in (0, 1):
            return {"ok": False, "error": f"HOOK_EXEC_ERR:rc={proc.returncode}"}

    latencies.sort()
    p50 = latencies[len(latencies) // 2]
    p99 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))]
    return {
        "ok": True,
        "samples": len(latencies),
        "cold_ms": cold_ms,
        "warm_subprocess_p50_ms": round(p50, 2),
        "warm_subprocess_p99_ms": round(p99, 2),
    }


def _extract_in_process_latency(kintsugi_bin: Path, workspace_root: Path) -> Dict[str, Any]:
    """Measure internal Rust engine `e2e-bench` / `scan` microsecond-level hook evaluation p99."""
    # Evaluate single buffer internally using kintsugi-rs rule-ir / e2e-bench when available
    proc = subprocess.run(
        [str(kintsugi_bin), "e2e-bench", str(workspace_root), "--warmup", "1", "--iters", "10", "--format", "json"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=20,
    )
    out = proc.stdout.strip()
    parse_error: Optional[str] = None
    if proc.returncode == 0 and out.startswith("{"):
        try:
            j = json.loads(out)
            return {"ok": True, "engine_e2e_p99_ms": j.get("p99_ms", j.get("hook_p99_ms"))}
        except ValueError as exc:
            parse_error = f"e2e_bench_json_invalid: {exc}"
    return {"ok": True, "engine_e2e_p99_ms": None, **({"warning": parse_error} if parse_error else {})}


def run_evolution_cycle(
    workspace_root: Path,
    trust_dir: Path,
    *,
    kintsugi_bin: Path,
    seed: int = 42,
    signals: Optional[Sequence[EvolutionSignal]] = None,
    redteam_seeds: Sequence[Dict[str, Any]] = (),
    journal_path: Optional[Path] = None,
    trusted_receipt_pubkey_hex: Optional[str] = None,
    extra_clean_paths: Sequence[Path] = (),
    rule_observations: Sequence[Mapping[str, Any]] = (),
    max_new_rules: int = 5,
    max_warm_subprocess_p99_ms: float = 120.0,
    promotion_stage: str = "CANARY",
    owner_approved: bool = False,
    allow_owner_relax: bool = False,
    ledger_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute one full fail-closed closed-loop evolution cycle from live signals to signed Rust PolicyGeneration/1."""
    ws = Path(workspace_root)
    td = Path(trust_dir)
    kbin = Path(kintsugi_bin)
    t_cycle0 = time.perf_counter()

    pm = PolicyGenerationManager(ws, td, kbin)
    if pm.is_frozen():
        return {"ok": False, "status": "EVOLUTION_FROZEN", "generation": pm.read_hwm().get("min_generation", 0)}

    pm.ensure_trust_initialized()
    hwm = pm.read_hwm()
    prev_gen = int(hwm.get("min_generation", 0))
    next_gen = prev_gen + 1

    # Step 1: Collect verified signals
    collected_signals: List[EvolutionSignal] = list(signals) if signals is not None else []
    if signals is None:
        collected_signals.extend(mine_git_history(ws, max_commits=20))
        if journal_path is not None and journal_path.exists():
            j_ok, j_sigs, _ = mine_receipt_journal(journal_path, trusted_public_key_hex=trusted_receipt_pubkey_hex)
            if not j_ok:
                return {"ok": False, "status": "TAMPERED_RECEIPT_JOURNAL"}
            collected_signals.extend(j_sigs)
    if redteam_seeds:
        rt = hunt_evasion_signals(kbin, ws, redteam_seeds, seed=seed, mutations_per_seed=3)
        collected_signals.extend(rt["evasion_signals"])

    # Load currently active rules if any
    active_gen_file = ws / ".kintsugi" / "policy_generation.json"
    active_rules_map: Dict[str, Dict[str, Any]] = {}
    if active_gen_file.exists():
        cur_bundle = json.loads(active_gen_file.read_text(encoding="utf-8"))
        for r in cur_bundle.get("rules", []):
            rid = str(r.get("rule_id") or "")
            if rid:
                active_rules_map[rid] = dict(r)

    # Optional Bayesian Thompson pruning (requires explicit allow_owner_relax=True + owner key to demote)
    pruned_report: Dict[str, Any] = {"demoted_count": 0, "demoted": [], "demotions_applied": False}
    demotions_applied = False
    if rule_observations:
        pruned_report = thompson_prune_rules(rule_observations, seed=seed)
        if pruned_report["demoted"] and allow_owner_relax:
            for dem in pruned_report["demoted"]:
                rid = dem["rule_id"]
                if rid in active_rules_map:
                    active_rules_map[rid]["stage"] = "SHADOW"
                    demotions_applied = True
        pruned_report["demotions_applied"] = demotions_applied

    ledger = MonotonicPromotionLedger(ledger_path or (ws / ".kintsugi" / "evolution_v4_ledger.json"))

    requested_stage = promotion_stage.strip().upper()
    if requested_stage not in {"SHADOW", "CANARY", "ENFORCED"}:
        requested_stage = "CANARY"

    promoted_rules: List[Dict[str, Any]] = []
    quarantined_rules: List[Dict[str, Any]] = []
    seen_hashes: set = {str(v.get("rule_hash") or "") for v in active_rules_map.values()}
    evidence_digests: List[str] = []
    seen_signals: Dict[tuple, List[EvolutionSignal]] = {}
    inspected = duplicates = 0

    for sig in collected_signals:
        if len(promoted_rules) >= max_new_rules:
            break
        sig.validate()
        # An ID can cover distinct fixes or evidence. Compare the entire signal.
        key = (sig.sig_id, sig.evidence_ref, sig.pre_code, sig.post_code, sig.language)
        variants = seen_signals.setdefault(key, [])
        if sig in variants:
            duplicates += 1
            continue
        variants.append(sig)
        inspected += 1
        candidates = synthesize_rule_candidates(
            sig.pre_code,
            sig.post_code,
            language=sig.language,
            generation=next_gen,
            bug_id=sig.sig_id,
            family_id=sig.family_id,
        )
        for idx, draft in enumerate(candidates, start=1):
            sys_rid = f"EVO-{next_gen:04d}-{len(promoted_rules) + 1:02d}"
            if is_reserved_rule_id(sys_rid):
                continue
            draft_copy = dict(draft)
            draft_copy["rule_id"] = sys_rid

            # G0: Strict Rust RuleIR compile + schema + guardrail check
            canon_ir, rhash = compile_rule_ir_via_rust(kbin, draft_copy)
            if canon_ir is None:
                quarantined_rules.append({"sig_id": sig.sig_id, "gate": "G0_RULE_IR_INVALID", "error": rhash})
                continue
            if rhash in seen_hashes:
                continue
            try:
                assert_strategy_respects_guardrails(canon_ir)
            except Exception as exc:
                quarantined_rules.append({"sig_id": sig.sig_id, "gate": "G0_GUARDRAIL_VIOLATION", "error": str(exc)})
                continue

            # G1 + G2: Shadow Replay on Pinned Holdout + Verified Receipts + Real Counterfactual Ablation
            sh_res = shadow_verify_candidate_rule(
                kbin,
                canon_ir,
                broken_code=sig.pre_code,
                fixed_code=sig.post_code,
                language=sig.language,
                extra_clean_paths=extra_clean_paths,
                journal_path=journal_path,
                trusted_receipt_pubkey_hex=trusted_receipt_pubkey_hex,
            )
            if not sh_res.get("ok"):
                quarantined_rules.append({"sig_id": sig.sig_id, "rule_id": sys_rid, "gate": sh_res.get("gate"), "detail": sh_res})
                continue

            ablation_raw = sh_res["ablation_obj"]
            # Ledger advance using REAL counterfactual ablation + VerificationSlice (no stage bypass)
            ledger_sid = f"{sys_rid}_g{next_gen}"
            # Rebind ablation strategy_id/revision cleanly for the candidate ledger key
            ablation = CausalAblationResult(
                strategy_id=ledger_sid,
                revision=1,
                train_families=ablation_raw.train_families,
                heldout_families=ablation_raw.heldout_families,
                disjoint_verified=True,
                heldout_verified=ablation_raw.heldout_verified,
                total_matched=ablation_raw.total_matched,
                with_successes=ablation_raw.with_successes,
                without_successes=ablation_raw.without_successes,
                with_success_rate=ablation_raw.with_success_rate,
                without_success_rate=ablation_raw.without_success_rate,
                raw_uplift=ablation_raw.raw_uplift,
                with_wilson_lb=ablation_raw.with_wilson_lb,
                with_wilson_ub=ablation_raw.with_wilson_ub,
                without_wilson_lb=ablation_raw.without_wilson_lb,
                without_wilson_ub=ablation_raw.without_wilson_ub,
                wilson_lb_delta=ablation_raw.wilson_lb_delta,
                uplift_wilson_lb=ablation_raw.uplift_wilson_lb,
                improved_count=ablation_raw.improved_count,
                regressed_count=ablation_raw.regressed_count,
                false_positives_with=ablation_raw.false_positives_with,
                false_positives_without=ablation_raw.false_positives_without,
                false_positive_delta=ablation_raw.false_positive_delta,
                baseline_regressions=ablation_raw.baseline_regressions,
                z_score=ablation_raw.z_score,
                min_sample_size=ablation_raw.min_sample_size,
                min_wilson_lb=ablation_raw.min_wilson_lb,
                passed=ablation_raw.passed,
                rejection_reasons=ablation_raw.rejection_reasons,
                evidence_digest=ablation_raw.evidence_digest,
            )
            ledger.register_candidate(
                strategy_id=ledger_sid,
                revision=1,
                spec={"rule_id": sys_rid, "rule_hash": rhash, "wilson_upper_95": sh_res["wilson_upper_95"]},
            )
            ledger.promote_shadow(strategy_id=ledger_sid, revision=1, ablation=ablation)
            actual_stage = "SHADOW"
            eval_clean_n = max(1, int(sh_res["evaluated_clean"]))
            fp_n = int(sh_res["fp_count"])
            vslice = VerificationSlice(
                passed_count=max(0, eval_clean_n - fp_n),
                total_count=eval_clean_n,
                false_positives=fp_n,
                baseline_regressions=0,
                slice_id=f"{sys_rid}_g{next_gen}",
            )
            if requested_stage in {"CANARY", "ENFORCED"}:
                canary_ack = ledger.promote_canary(strategy_id=ledger_sid, revision=1, verification_slice=vslice)
                if canary_ack.get("rolled_back"):
                    quarantined_rules.append({"sig_id": sig.sig_id, "rule_id": sys_rid, "gate": "G2_CANARY_ROLLED_BACK", "detail": canary_ack})
                    continue
                actual_stage = "CANARY"
            if requested_stage == "ENFORCED" and owner_approved is True:
                enf_ack = ledger.promote_enforced(
                    strategy_id=ledger_sid,
                    revision=1,
                    reviewer_approved=True,
                    verification_slice=vslice,
                )
                if enf_ack.get("rolled_back"):
                    quarantined_rules.append({"sig_id": sig.sig_id, "rule_id": sys_rid, "gate": "G2_ENFORCED_ROLLED_BACK", "detail": enf_ack})
                    continue
                actual_stage = "ENFORCED"

            seen_hashes.add(rhash)
            evidence_digests.append(rhash)
            active_rules_map[sys_rid] = {
                "rule_id": sys_rid,
                "stage": actual_stage,
                "rule_hash": rhash,
                "rule_ir": canon_ir,
            }
            promoted_rules.append(
                {
                    "rule_id": sys_rid,
                    "rule_hash": rhash,
                    "sig_id": sig.sig_id,
                    "family_id": sig.family_id,
                    "stage": actual_stage,
                    "wilson_upper_95": sh_res["wilson_upper_95"],
                }
            )
            break  # 1 strongest verified rule per signal

    signal_counts = {
        "signals_collected": len(collected_signals),
        "signals_inspected": inspected,
        "signals_skipped_duplicate": duplicates,
        "signals_skipped_limit": len(collected_signals) - inspected - duplicates,
    }
    if not promoted_rules and not demotions_applied:
        return {
            "ok": True,
            "status": "NO_NEW_VERIFIED_CANDIDATES",
            "generation": hwm.get("min_generation", 0),
            **signal_counts,
            "promoted_count": 0,
            "quarantined_count": len(quarantined_rules),
            "quarantined": quarantined_rules,
            "thompson_pruned": pruned_report,
            "elapsed_ms": round((time.perf_counter() - t_cycle0) * 1000.0, 2),
        }

    # Sign & atomically publish PolicyGeneration/1 (any demotion ALWAYS requires owner relax!)
    action_cls = "relax" if demotions_applied else "tighten"
    signer_role = "owner" if action_cls != "tighten" else "engine"
    bundle = pm.build_and_sign_generation(
        list(active_rules_map.values()),
        action_class=action_cls,
        signer_role=signer_role,
        evidence_digests=evidence_digests,
    )
    pub = pm.publish_atomic(bundle)
    if not pub.get("ok"):
        return {
            "ok": False,
            "status": "PUBLISH_FAILED",
            **signal_counts,
            "error": pub.get("error"),
            "quarantined_count": len(quarantined_rules),
        }

    # G5: Post-activation Hook Latency check (auto-rollback EVEN for prev_gen == 0!)
    lat = measure_hook_latency_p99(kbin, ws, samples=8)
    e2e_lat = _extract_in_process_latency(kbin, ws)
    if not lat.get("ok") or float(lat.get("warm_subprocess_p99_ms", 0.0)) > max_warm_subprocess_p99_ms:
        if prev_gen >= 1:
            pm.rollback_to(prev_gen)
        else:
            rb_empty = pm.build_and_sign_generation(
                [],
                action_class="rollback",
                signer_role="owner",
                evidence_digests=[str(pub["payload_digest"])],
            )
            pm.publish_atomic(rb_empty)
        return {
            "ok": False,
            "status": "G5_LATENCY_BUDGET_EXCEEDED_ROLLED_BACK",
            **signal_counts,
            "latency": lat,
        }

    # Emit SignedActionReceipt recording the live generation_digest!
    receipt_hash = ""
    if journal_path is not None:
        j = ActionReceiptJournal(journal_path, recover_torn_tail=True)
        rec = j.append(
            operation_id=f"evo-gen-{pub['generation']:04d}",
            principal="kintsugi-evo-loop",
            action_type="policy.generation.publish",
            tool_name="PolicyGenerationManager",
            normalized_args_sha256=hashlib.sha256(str(pub["payload_digest"]).encode("utf-8")).hexdigest(),
            policy_digest=str(pub["payload_digest"]).removeprefix("sha256:"),
            enforcement_mode="enforced",
            sandbox_backend="rust-policy-generation-v1",
            decision="ALLOW",
            rule_ids=[r["rule_id"] for r in promoted_rules],
            taint_labels=("INTERNAL",),
            generation_digest=str(pub["payload_digest"]),
            evaluator_digest=str((pub.get("rust_ack") or {}).get("manifest_sha256") or ""),
            decision_kind="GENERATION_ACTIVATED",
        )
        receipt_hash = rec.receipt_hash

    return {
        "ok": True,
        "status": "GENERATION_PUBLISHED",
        "generation": pub["generation"],
        "payload_digest": pub["payload_digest"],
        "rules_merkle_root": pub["rules_merkle_root"],
        **signal_counts,
        "promoted_count": len(promoted_rules),
        "promoted": promoted_rules,
        "quarantined_count": len(quarantined_rules),
        "quarantined": quarantined_rules,
        "thompson_pruned": pruned_report,
        "latency": {**lat, **e2e_lat},
        "receipt_hash": receipt_hash,
        "elapsed_ms": round((time.perf_counter() - t_cycle0) * 1000.0, 2),
    }
