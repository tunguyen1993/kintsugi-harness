"""Kintsugi Harness v4.6.0 CLI exit-code, Core budget, boundary, and frozen-file guard tests."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from kintsugi.flow.adaptation_demo import DEMO_DOMAIN, DEMO_FIXED_UTC, run_adaptation_demo
from kintsugi.flow.candidate_evidence import build_candidate_evidence
from kintsugi.flow.experience_store import record_experience
from kintsugi.flow.trial_ledger import TrialLedger
from kintsugi.flow.trial_plan import (
    TrialSpec,
    build_trial_plan,
    compute_config_sha256,
    resolve_plan_effective_configs,
)
from kintsugi.pack_manifest import (
    CORE_MODULES,
    EVOLUTION_ENGINE_VERSION,
    FLOW_ENGINE_VERSION,
    GATE_ARCHITECTURE_VERSION,
    PACK_MANIFEST,
    VERIFICATION_ENGINE_VERSION,
    VERIFICATION_INTEGRITY_VERSION,
    _matches_pack_prefix,
    _top_level_kintsugi_imports,
    verify_core_import_boundary,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_4 = "4" * 64
HEX_5 = "5" * 64
HEX_6 = "6" * 64
HEX_7 = "7" * 64

FROZEN_LINE_COUNTS = {
    "src/kintsugi/flow/engine.py": 798,
    "src/kintsugi/cli.py": 1929,
    "src/kintsugi/evolution/delivery_telemetry.py": 580,
    "src/kintsugi/evolution/evolution_v4.py": 2227,
    "src/kintsugi/software_garden.py": 798,
    "src/kintsugi/runtime/verification_bundle.py": 797,
}


def _run_cli(*args: str) -> tuple[int, dict, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "kintsugi", "flow", *args],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30, check=False,
    )
    out = (proc.stdout or "").strip()
    data = json.loads(out) if out.startswith("{") else {}
    return proc.returncode, data, proc.stderr


def test_core_budget_versions_boundary_manifest_and_frozen_files():
    assert GATE_ARCHITECTURE_VERSION == "4.0"
    assert EVOLUTION_ENGINE_VERSION == "4.1"
    assert VERIFICATION_ENGINE_VERSION == "4.2"
    assert FLOW_ENGINE_VERSION == "4.6"
    assert VERIFICATION_INTEGRITY_VERSION == "4.6"
    assert len(CORE_MODULES) == 48
    assert "evolution.adaptation_bridge" in PACK_MANIFEST["labs"]

    # P1-08: Manifest version parity
    manifest = json.loads((REPO_ROOT / "cloud-sandbox" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == "4.6.0"
    assert manifest["edition_version"] == "4.6.0"
    assert manifest["cloud_sandbox_edition_version"] == "4.6.0"

    boundary = verify_core_import_boundary(REPO_ROOT / "src" / "kintsugi")
    assert boundary["ok"] is True
    assert boundary["core_modules_present"] == 48
    assert boundary["core_total_loc"] <= 22_000
    assert boundary["boundary_violations"] == []

    # P2-06 + R2-P2: Relative, alias & module-level control-flow imports into Labs are detected
    pack_prefixes = [mod for mods in PACK_MANIFEST.values() for mod in mods]
    for snippet, mod_name in (
        ("from ..evolution.adaptation_bridge import to_matched_trials\n", "flow.adaptation"),
        ("from kintsugi import evolution\n", "flow.adaptation"),
        ("from kintsugi.evolution import adaptation_bridge\n", "flow.adaptation"),
        ("from .. import evolution\n", "flow.adaptation"),
        ("if True:\n    import kintsugi.evolution.adaptation_bridge\n", "flow.adaptation"),
        ("try:\n    from kintsugi.evolution import adaptation_bridge\nexcept ImportError:\n    pass\n", "flow.adaptation"),
        ("class C:\n    from kintsugi.evolution import adaptation_bridge\n", "flow.adaptation"),
    ):
        imps = _top_level_kintsugi_imports(ast.parse(snippet), mod_name)
        assert any(_matches_pack_prefix(i, pack_prefixes) is not None for i in imps), (snippet, imps)

    # Deferred function-body import remains permitted
    fn_imps = _top_level_kintsugi_imports(ast.parse("def f():\n    from kintsugi.evolution import adaptation_bridge\n"), "compiler")
    assert fn_imps == []

    for rel_path, expected_lines in FROZEN_LINE_COUNTS.items():
        actual_lines = len((REPO_ROOT / rel_path).read_text(encoding="utf-8").splitlines())
        assert actual_lines == expected_lines, (rel_path, actual_lines, expected_lines)

    cli_flow_lines = len((REPO_ROOT / "src/kintsugi/flow/cli_flow.py").read_text(encoding="utf-8").splitlines())
    assert cli_flow_lines <= 500


def test_adapt_demo_cli_and_deterministic_digest():
    direct = run_adaptation_demo()
    rc1, out1, _ = _run_cli("adapt-demo")
    rc2, out2, _ = _run_cli("adapt-demo")
    assert rc1 == 0 and rc2 == 0 and out1["ok"] is True and out2["ok"] is True
    assert out1["demo_digest"] == out2["demo_digest"] == direct["demo_digest"]


def test_all_seven_v46_cli_subcommands_exit_codes():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        spec_dict = TrialSpec(
            task_id="demo-task-1", domain=DEMO_DOMAIN, mode="parallel", k=1,
            baseline_sha256=HEX_1, criteria_sha256=HEX_2, policy_sha256=HEX_3,
            max_rollouts=8, base_config={"verify_order": ["integration", "unit"]},
        ).to_dict()
        spec_path = tmp / "spec.json"
        spec_path.write_text(json.dumps(spec_dict), encoding="utf-8")

        # 1) trial-plan: exit 0 valid, exit 2 missing file
        rc, plan_doc, _ = _run_cli("trial-plan", "--spec", str(spec_path))
        assert rc == 0 and plan_doc["ok"] is True
        rc_bad, _, _ = _run_cli("trial-plan", "--spec", str(tmp / "missing.json"))
        assert rc_bad == 2

        # 2) trial-check: exit 0 complete, exit 1 incomplete, exit 2 bad JSON
        plan_only = build_trial_plan(spec_dict)
        plan_only_path = tmp / "plan_only.json"
        plan_only_path.write_text(json.dumps(plan_only), encoding="utf-8")
        ledger = TrialLedger(plan_only)
        for node in plan_only["nodes"]:
            ledger.record_attempt(node["node_id"], outcome="passed", input_tokens=10, output_tokens=5, latency_ms=10)
        ledger_ok = tmp / "ledger_ok.json"
        ledger_ok.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
        rc, out, _ = _run_cli("trial-check", "--plan", str(plan_only_path), "--ledger", str(ledger_ok))
        assert rc == 0 and out["ok"] is True

        inc_ledger = TrialLedger(plan_only)
        inc_ledger.record_attempt("base", outcome="passed")
        ledger_inc = tmp / "ledger_inc.json"
        ledger_inc.write_text(json.dumps(inc_ledger.to_dict()), encoding="utf-8")
        rc1, out1, _ = _run_cli("trial-check", "--plan", str(plan_only_path), "--ledger", str(ledger_inc))
        assert rc1 == 1 and out1["ok"] is False

        bad_json = tmp / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        rc2, _, _ = _run_cli("trial-check", "--plan", str(plan_only_path), "--ledger", str(bad_json))
        assert rc2 == 2

        # 3) candidate-check: exit 0 valid, exit 1 tampered digest, exit 2 missing file
        eff_base_sha = compute_config_sha256(resolve_plan_effective_configs(plan_only["nodes"], plan_only["spec"]["base_config"])["base"])
        base_ev = build_candidate_evidence(
            task_id=plan_only["task_id"], plan_sha256=plan_only["plan_sha256"], candidate_id="base",
            parent_sha256=HEX_1, baseline_tree_sha256=HEX_1, candidate_tree_sha256=HEX_1,
            effective_config_sha256=eff_base_sha, criteria_sha256=HEX_2, measurement_sha256=HEX_5,
            coverage_plan_sha256=HEX_6, verification_payload_digest=HEX_7,
            execution_status="completed", delivery_status="delivered", verification_status="verified_pass",
            input_tokens=500, output_tokens=100, latency_ms=200, criteria_passed=3, criteria_total=3, is_baseline=True,
        )
        base_ev_path = tmp / "base_ev.json"
        base_ev_path.write_text(json.dumps(base_ev), encoding="utf-8")
        rc, out, _ = _run_cli("candidate-check", "--evidence", str(base_ev_path), "--plan", str(plan_only_path))
        assert rc == 0 and out["ok"] is True

        tampered_ev = dict(base_ev, input_tokens=999)
        tampered_path = tmp / "tampered_ev.json"
        tampered_path.write_text(json.dumps(tampered_ev), encoding="utf-8")
        rc1, out1, _ = _run_cli("candidate-check", "--evidence", str(tampered_path), "--plan", str(plan_only_path))
        assert rc1 == 1 and out1["ok"] is False

        rc2, _, _ = _run_cli("candidate-check", "--evidence", str(tmp / "missing_ev.json"), "--plan", str(plan_only_path))
        assert rc2 == 2

        # R2-P2: --no-sandbox override forbidden when plan specifies sandbox_required=True
        rc_sb, out_sb, _ = _run_cli("candidate-check", "--evidence", str(base_ev_path), "--plan", str(plan_only_path), "--no-sandbox")
        assert rc_sb == 2 and "SANDBOX_OVERRIDE_FORBIDDEN_BY_PLAN" in out_sb.get("error", "")

        # 4) candidate-select: exit 0 KEEP_BASE, exit 1 ABSTAIN, exit 2 invalid candidates type
        cands_empty = tmp / "cands_empty.json"
        cands_empty.write_text("[]", encoding="utf-8")
        rc, out, _ = _run_cli(
            "candidate-select", "--baseline", str(base_ev_path), "--candidates", str(cands_empty), "--plan", str(plan_only_path)
        )
        assert rc == 0 and out["decision"] == "KEEP_BASE"

        base_red = build_candidate_evidence(
            task_id=plan_only["task_id"], plan_sha256=plan_only["plan_sha256"], candidate_id="base",
            parent_sha256=HEX_1, baseline_tree_sha256=HEX_1, candidate_tree_sha256=HEX_1,
            effective_config_sha256=eff_base_sha, criteria_sha256=HEX_2, measurement_sha256=HEX_5,
            coverage_plan_sha256=HEX_6, verification_payload_digest=HEX_7,
            execution_status="completed", delivery_status="delivered", verification_status="red_on_base",
            input_tokens=500, output_tokens=100, latency_ms=200, criteria_passed=1, criteria_total=3,
            is_baseline=True, red_on_base_verified=True,
        )
        base_red_path = tmp / "base_red.json"
        base_red_path.write_text(json.dumps(base_red), encoding="utf-8")
        rc1, out1, _ = _run_cli(
            "candidate-select", "--baseline", str(base_red_path), "--candidates", str(cands_empty), "--plan", str(plan_only_path)
        )
        assert rc1 == 1 and out1["decision"] == "ABSTAIN"

        cands_bad = tmp / "cands_bad.json"
        cands_bad.write_text("{}", encoding="utf-8")
        rc2, _, _ = _run_cli(
            "candidate-select", "--baseline", str(base_ev_path), "--candidates", str(cands_bad), "--plan", str(plan_only_path)
        )
        assert rc2 == 2

        rc_sb2, out_sb2, _ = _run_cli(
            "candidate-select", "--baseline", str(base_ev_path), "--candidates", str(cands_empty), "--plan", str(plan_only_path), "--no-sandbox"
        )
        assert rc_sb2 == 2 and "SANDBOX_OVERRIDE_FORBIDDEN_BY_PLAN" in out_sb2.get("error", "")

        # R3-P2: candidate-select rejects conflicting explicit --mode and inherits plan mode when omitted
        rc_mm, out_mm, _ = _run_cli(
            "candidate-select", "--baseline", str(base_ev_path), "--candidates", str(cands_empty),
            "--plan", str(plan_only_path), "--mode", "sequential",
        )
        assert rc_mm == 2 and "SELECTION_MODE_MISMATCH_WITH_PLAN" in out_mm.get("error", "")

        seq_spec = dict(spec_dict, mode="sequential")
        seq_plan = build_trial_plan(seq_spec)
        seq_plan_path = tmp / "seq_plan.json"
        seq_plan_path.write_text(json.dumps(seq_plan), encoding="utf-8")
        seq_base_ev = build_candidate_evidence(
            task_id=seq_plan["task_id"], plan_sha256=seq_plan["plan_sha256"], candidate_id="base",
            parent_sha256=HEX_1, baseline_tree_sha256=HEX_1, candidate_tree_sha256=HEX_1,
            effective_config_sha256=compute_config_sha256(resolve_plan_effective_configs(seq_plan["nodes"], seq_plan["spec"]["base_config"])["base"]),
            criteria_sha256=HEX_2, measurement_sha256=HEX_5, coverage_plan_sha256=HEX_6, verification_payload_digest=HEX_7,
            execution_status="completed", delivery_status="delivered", verification_status="verified_pass",
            input_tokens=500, output_tokens=100, latency_ms=200, criteria_passed=3, criteria_total=3, is_baseline=True,
        )
        seq_base_path = tmp / "seq_base_ev.json"
        seq_base_path.write_text(json.dumps(seq_base_ev), encoding="utf-8")
        rc_sq, out_sq, _ = _run_cli("candidate-select", "--baseline", str(seq_base_path), "--candidates", str(cands_empty), "--plan", str(seq_plan_path))
        assert rc_sq == 0 and out_sq["decision"] == "KEEP_BASE"

        # 5) adapt: exit 2 without --demo-adapter (ADAPTER_REQUIRED), exit 0 with --demo-adapter, exit 2 invalid proposal
        rc_no_ad, out_no_ad, _ = _run_cli("adapt", "--spec", str(spec_path))
        assert rc_no_ad == 2 and "ADAPTER_REQUIRED" in out_no_ad.get("error", "")

        exp_store = tmp / "exp_store.json"
        rc, out, _ = _run_cli(
            "adapt", "--spec", str(spec_path), "--demo-adapter", "--experience-store", str(exp_store),
            "--task-order", "1", "--now-utc", DEMO_FIXED_UTC,
        )
        assert rc == 0 and out["ok"] is True and out["adapter_mode"] == "deterministic_demo"
        assert out["selection"]["decision"] == "ADOPT"

        bad_prop = tmp / "bad_prop.json"
        bad_prop.write_text(json.dumps([{"forbidden_comp": 1}]), encoding="utf-8")
        rc2, _, _ = _run_cli("adapt", "--spec", str(spec_path), "--demo-adapter", "--inv-proposals", str(bad_prop))
        assert rc2 == 2

        # 6) experience-select: exit 0 valid, exit 2 invalid domain
        record_experience(
            exp_store, cue="cli_cue", lesson="CLI verified lesson.", domain=DEMO_DOMAIN,
            evidence_sha256=HEX_1, task_id="cli-t1", task_order=1, recorded_at_utc=DEMO_FIXED_UTC,
        )
        rc, out, _ = _run_cli("experience-select", "--store", str(exp_store), "--domain", DEMO_DOMAIN, "--now-utc", DEMO_FIXED_UTC)
        assert rc == 0 and out["ok"] is True and out["count"] >= 1

        rc2, _, _ = _run_cli("experience-select", "--store", str(exp_store), "--domain", "bad domain!")
        assert rc2 == 2
