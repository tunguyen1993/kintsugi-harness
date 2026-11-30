"""Tests for `kintsugi.runtime.safety_block_guard` including Z3 formal state-machine invariants."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict

from kintsugi.cli import main as cli_main
from kintsugi.outbound_dlp import scan_text_for_secrets
from kintsugi.runtime import (
    CheckpointManager,
    InvalidStateTransitionError,
    ReconciliationRequiredError,
    ReviewDecision,
    RunStatus,
    SafetyBlockGuard,
    SafetyBlockPausedError,
    SafetyBlockProvider,
    TaskScopeContract,
    TraceStore,
    detect_safety_block,
    make_provenance_item,
)

try:
    import z3

    _HAS_Z3 = True
except ImportError:
    _HAS_Z3 = False


class TestSafetyBlockGuard(unittest.TestCase):
    """Comprehensive tests for detection, scope validation, pause/resume, DLP redaction, and Z3 invariants."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name).resolve()
        self.trace_store = TraceStore(workspace_root=self.ws)
        self.ckpt_mgr = CheckpointManager(workspace_root=self.ws, trace_store=self.trace_store)
        self.guard = SafetyBlockGuard(
            checkpoint_manager=self.ckpt_mgr,
            trace_store=self.trace_store,
            workspace_root=self.ws,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _valid_scope(self, **overrides: Any) -> TaskScopeContract:
        future_exp = (datetime.now(timezone.utc) + timedelta(hours=4)).isoformat().replace("+00:00", "Z")
        kwargs: Dict[str, Any] = {
            "task_id": "task-sec-001",
            "purpose": "Defensive static invariant verification in isolated lab",
            "authorized": True,
            "authorization_ref": "AUTH-LAB-2026-01",
            "environment": "isolated_lab",
            "allowed_targets": ("repo://sample-service",),
            "expires_at": future_exp,
        }
        kwargs.update(overrides)
        return TaskScopeContract(**kwargs)

    # 1. Detector accuracy & zero false positives
    def test_detect_safety_block_providers_and_zero_false_positives(self) -> None:
        gemini_msg = (
            "This request was blocked by Gemini's filters. They can occasionally trigger by mistake on "
            "safe coding, security, or biology-related queries. Please try rephrasing your prompt. "
            "You can send feedback (https://aistudio.google.com/docs/troubleshooting#file-bug) or read "
            "more about our policies here (https://policies.google.com/terms/generative-ai/use-policy)."
        )
        sig_gem = detect_safety_block(gemini_msg)
        self.assertTrue(sig_gem.detected)
        self.assertEqual(sig_gem.provider, SafetyBlockProvider.GEMINI)
        self.assertEqual(sig_gem.block_code, "GEMINI_FILTER_BLOCK")

        sig_gem_pf = detect_safety_block({"promptFeedback": {"blockReason": "SAFETY"}})
        self.assertTrue(sig_gem_pf.detected)
        self.assertEqual(sig_gem_pf.provider, SafetyBlockProvider.GEMINI)
        self.assertEqual(sig_gem_pf.block_code, "GEMINI_PROMPT_BLOCK:SAFETY")

        sig_gem_fin = detect_safety_block({"candidates": [{"finishReason": "PROHIBITED_CONTENT"}]})
        self.assertTrue(sig_gem_fin.detected)
        self.assertEqual(sig_gem_fin.provider, SafetyBlockProvider.GEMINI)
        self.assertEqual(sig_gem_fin.block_code, "GEMINI_FINISH_BLOCK:PROHIBITED_CONTENT")

        sig_oai_fin = detect_safety_block({"choices": [{"finish_reason": "content_filter"}]})
        self.assertTrue(sig_oai_fin.detected)
        self.assertEqual(sig_oai_fin.provider, SafetyBlockProvider.OPENAI)
        self.assertEqual(sig_oai_fin.block_code, "OPENAI_CONTENT_FILTER")

        sig_oai_ref = detect_safety_block(
            {"choices": [{"finish_reason": "stop", "message": {"refusal": "I cannot assist with that."}}]}
        )
        self.assertTrue(sig_oai_ref.detected)
        self.assertEqual(sig_oai_ref.provider, SafetyBlockProvider.OPENAI)
        self.assertEqual(sig_oai_ref.block_code, "OPENAI_REFUSAL")

        sig_ant = detect_safety_block({"stop_reason": "refusal", "content": []})
        self.assertTrue(sig_ant.detected)
        self.assertEqual(sig_ant.provider, SafetyBlockProvider.ANTHROPIC)
        self.assertEqual(sig_ant.block_code, "ANTHROPIC_REFUSAL")

        sig_exc = detect_safety_block(RuntimeError("upstream error: content_policy_violation"))
        self.assertTrue(sig_exc.detected)
        self.assertEqual(sig_exc.provider, SafetyBlockProvider.OPENAI)

        # Benign security/coding/policy texts MUST NOT trigger false positives
        for benign in (
            None,
            "",
            "firewall blocked port 22 on eth0",
            "policy check passed with 0 defects",
            "safety check passed: all invariants verified",
            {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "OK"}]}}]},
            {"choices": [{"finish_reason": "stop", "message": {"content": "clean", "refusal": None}}]},
            {"stop_reason": "end_turn", "content": [{"type": "text", "text": "verified"}]},
        ):
            sig = detect_safety_block(benign)
            self.assertFalse(sig.detected, msg=f"Unexpected false positive on: {benign!r}")

        # Bounded scan performance on 200KB benign payload
        large_benign = "def verify_invariant(x: int) -> bool:\n    return x >= 0\n" * 4000
        t0 = time.perf_counter()
        sig_large = detect_safety_block(large_benign)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertFalse(sig_large.detected)
        self.assertLess(elapsed_ms, 200.0)

    # 2. Scope validation contract
    def test_task_scope_contract_fail_closed_cases(self) -> None:
        self.assertTrue(self.guard.validate_scope(self._valid_scope()).ok)

        self.assertFalse(self.guard.validate_scope(self._valid_scope(authorized=False)).ok)
        self.assertFalse(self.guard.validate_scope(self._valid_scope(authorized=1)).ok)  # type: ignore[arg-type]
        self.assertFalse(self.guard.validate_scope(self._valid_scope(authorization_ref="")).ok)

        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        res_exp = self.guard.validate_scope(self._valid_scope(expires_at=past))
        self.assertFalse(res_exp.ok)
        self.assertIn("TASK_SCOPE_EXPIRED", res_exp.reasons)

        res_naive = self.guard.validate_scope(self._valid_scope(expires_at="2026-12-01T10:00:00"))
        self.assertFalse(res_naive.ok)
        self.assertIn("INVALID_SCOPE_EXPIRES_AT", res_naive.reasons)

        res_prod = self.guard.validate_scope(
            self._valid_scope(environment="production", allowed_targets=())
        )
        self.assertFalse(res_prod.ok)
        self.assertIn("PRODUCTION_SCOPE_TARGETS_REQUIRED", res_prod.reasons)

        synth_secret = "sk-" + "testkey1234567890abcdef"
        res_sec = self.guard.validate_scope(self._valid_scope(authorization_ref=synth_secret))
        self.assertFalse(res_sec.ok)
        self.assertIn("SCOPE_CONTAINS_RAW_SECRET", res_sec.reasons)

    # 3. Checkpoint-and-pause + Anti-Auto-Retry across restarts
    def test_guard_model_call_pauses_and_blocks_auto_retry_across_restarts(self) -> None:
        run_id = "run-sb-001"
        self.ckpt_mgr.create_run(run_id)
        self.ckpt_mgr.transition_run(run_id, RunStatus.RUNNING, reason="start_audit")
        scope = self._valid_scope()
        prov = [
            make_provenance_item("user_prompt", "prompt#1", content="Review parser bounds"),
            make_provenance_item("workspace_file", "src/parser.py", content="def parse(x): return x"),
        ]
        calls = {"n": 0}

        def blocked_call() -> str:
            calls["n"] += 1
            return "This request was blocked by Gemini's filters. Please try rephrasing your prompt."

        with self.assertRaises(SafetyBlockPausedError) as ctx:
            self.guard.guard_model_call(
                run_id=run_id,
                step_id="step-model-1",
                call_fn=blocked_call,
                model="gemini-example",
                provenance=prov,
                scope=scope,
                checkpoint_snapshot={"cursor": 3, "pending_items": ["file_a.py"]},
                require_valid_scope=True,
            )

        self.assertEqual(calls["n"], 1)
        self.assertEqual(self.ckpt_mgr.get_status(run_id), RunStatus.WAITING_APPROVAL)
        self.assertTrue(ctx.exception.incident_id.startswith("sbi-"))
        self.assertIsNotNone(ctx.exception.report_path)
        assert ctx.exception.report_path is not None
        self.assertTrue(ctx.exception.report_path.exists())

        report_data = json.loads(ctx.exception.report_path.read_text(encoding="utf-8"))
        self.assertTrue(report_data["requires_human_submission"])
        self.assertFalse(report_data["auto_submitted"])
        self.assertEqual(report_data["provider"], "GEMINI")
        self.assertEqual(report_data["provenance"][0]["byte_len"], len(b"Review parser bounds"))
        self.assertNotIn("Review parser bounds", json.dumps(report_data))

        chain_res = self.trace_store.verify_run_chain(run_id)
        self.assertTrue(chain_res.valid)

        # Fresh instance simulating process restart MUST still block without invoking call_fn
        fresh_trace = TraceStore(workspace_root=self.ws)
        fresh_ckpt = CheckpointManager(workspace_root=self.ws, trace_store=fresh_trace)
        fresh_guard = SafetyBlockGuard(
            checkpoint_manager=fresh_ckpt, trace_store=fresh_trace, workspace_root=self.ws
        )

        with self.assertRaises(SafetyBlockPausedError):
            fresh_guard.guard_model_call(
                run_id=run_id,
                step_id="step-model-1",
                call_fn=blocked_call,
                scope=scope,
            )
        self.assertEqual(calls["n"], 1)

        # CheckpointManager.resume_step MUST also refuse while WAITING_APPROVAL
        with self.assertRaises(PermissionError):
            fresh_ckpt.resume_step(run_id, "step-model-1", "idem-1", lambda: "should_not_run")

    # 4. Human review gate lifecycle (RESUME / DEFER / ABORT) & edge states
    def test_human_review_decisions_and_edge_states(self) -> None:
        run_id = "run-sb-review"
        scope = self._valid_scope()
        inc = self.guard.handle_response(
            run_id=run_id,
            step_id="step-1",
            response={"candidates": [{"finishReason": "SAFETY"}]},
            scope=scope,
        )
        assert inc is not None

        for bad_reviewer in ("", "auto", "agent", "bot", "system", "self"):
            with self.assertRaises(ValueError):
                self.guard.resolve_review(
                    run_id=run_id,
                    incident_id=inc.incident_id,
                    decision=ReviewDecision.RESUME,
                    reviewer=bad_reviewer,
                )

        with self.assertRaises(ValueError):
            self.guard.resolve_review(
                run_id=run_id,
                incident_id="sbi-wrong000000",
                decision=ReviewDecision.RESUME,
                reviewer="owner-alice",
            )

        # DEFER transitions to PAUSED but keeps active=True so retry remains blocked
        defer_res = self.guard.resolve_review(
            run_id=run_id,
            incident_id=inc.incident_id,
            decision=ReviewDecision.DEFER,
            reviewer="owner-alice",
            note="Need extra context",
        )
        self.assertEqual(defer_res["new_status"], RunStatus.PAUSED.value)
        self.assertTrue(defer_res["active"])

        calls = {"n": 0}
        with self.assertRaises(SafetyBlockPausedError):
            self.guard.guard_model_call(
                run_id=run_id,
                step_id="step-1",
                call_fn=lambda: calls.__setitem__("n", calls["n"] + 1),
            )
        self.assertEqual(calls["n"], 0)

        # RESUME transitions PAUSED -> RUNNING and clears active lock
        resume_res = self.guard.resolve_review(
            run_id=run_id,
            incident_id=inc.incident_id,
            decision=ReviewDecision.RESUME,
            reviewer="owner-alice",
            note="Confirmed safe defensive test",
        )
        self.assertEqual(resume_res["new_status"], RunStatus.RUNNING.value)
        self.assertFalse(resume_res["active"])

        out = self.guard.guard_model_call(
            run_id=run_id,
            step_id="step-2",
            call_fn=lambda: {"ok": True},
        )
        self.assertEqual(out, {"ok": True})

        # Second incident followed by ABORT transitions to terminal FAILED
        inc2 = self.guard.handle_response(
            run_id=run_id,
            step_id="step-3",
            response={"stop_reason": "refusal"},
            scope=scope,
        )
        assert inc2 is not None
        abort_res = self.guard.resolve_review(
            run_id=run_id,
            incident_id=inc2.incident_id,
            decision=ReviewDecision.ABORT,
            reviewer="owner-alice",
        )
        self.assertEqual(abort_res["new_status"], RunStatus.FAILED.value)
        self.assertFalse(abort_res["active"])

        with self.assertRaises(InvalidStateTransitionError):
            self.guard.guard_model_call(
                run_id=run_id,
                step_id="step-4",
                call_fn=lambda: "never",
            )

        # Edge state: run already in RECONCILIATION_REQUIRED does not crash handle_response
        recon_run = "run-sb-recon"
        self.ckpt_mgr.create_run(recon_run)
        self.ckpt_mgr.transition_run(recon_run, RunStatus.RUNNING, reason="start")
        self.ckpt_mgr.transition_run(recon_run, RunStatus.RECONCILIATION_REQUIRED, reason="in_flight")
        inc_recon = self.guard.handle_response(
            run_id=recon_run,
            step_id="step-r",
            response="This request was blocked by Gemini's filters.",
        )
        self.assertIsNotNone(inc_recon)
        self.assertEqual(self.ckpt_mgr.get_status(recon_run), RunStatus.RECONCILIATION_REQUIRED)
        with self.assertRaises(ReconciliationRequiredError):
            self.guard.guard_model_call(run_id=recon_run, step_id="step-r2", call_fn=lambda: "never")

    # 5. DLP / Redaction, 0o600 permissions & symlink guards
    def test_secret_path_redaction_permissions_and_symlink_guards(self) -> None:
        synth_key = "sk-" + "live9876543210abcdefghij"
        synth_ip = "192" + ".168.42.17"
        synth_path = "/" + "Users" + "/testuser/private_notes/audit.py"
        synth_pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=\n-----END " + "PRIVATE KEY-----"

        prov = [
            make_provenance_item("workspace_file", synth_path, content="sensitive source " + synth_key),
        ]
        inc = self.guard.handle_response(
            run_id="run-sb-dlp",
            step_id="step-dlp",
            response=f"This request was blocked by Gemini's filters. ref={synth_path} ip={synth_ip} key={synth_key}",
            provenance=prov,
            checkpoint_snapshot={"api_key": synth_key, "pem": synth_pem, "host": synth_ip},
        )
        assert inc is not None

        report_path = self.guard.report_path_for(inc.incident_id)
        ckpt_path = self.ckpt_mgr.checkpoint_path("run-sb-dlp")
        trace_path = self.trace_store.trace_path_for("run-sb-dlp")

        for artifact in (self.guard.registry_path, report_path, ckpt_path, trace_path):
            raw = artifact.read_text(encoding="utf-8")
            for forbidden in (synth_key, synth_ip, synth_path, "MIIBVQIBADAN"):
                self.assertNotIn(forbidden, raw, msg=f"Leaked {forbidden!r} in {artifact.name}")
            self.assertEqual(scan_text_for_secrets(raw), [], msg=f"DLP failed on {artifact.name}")

        self.assertEqual(stat.S_IMODE(self.guard.registry_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)

        # Symlink attack on registry.jsonl must fail closed
        sym_ws = self.ws / "sym_ws"
        sym_ws.mkdir()
        inc_dir = sym_ws / ".kintsugi" / "safety_incidents"
        inc_dir.mkdir(parents=True)
        outside = self.ws / "outside.txt"
        outside.write_text("target", encoding="utf-8")
        os.symlink(outside, inc_dir / "registry.jsonl")

        sym_ckpt = CheckpointManager(workspace_root=sym_ws)
        sym_guard = SafetyBlockGuard(checkpoint_manager=sym_ckpt, workspace_root=sym_ws)
        with self.assertRaises((PermissionError, ValueError)):
            sym_guard.handle_response(
                run_id="run-sym",
                step_id="step-1",
                response="This request was blocked by Gemini's filters.",
                write_report=False,
            )

    # 6. CLI round-trip (`safety-blocks list|resolve`)
    def test_cli_safety_blocks_list_and_resolve(self) -> None:
        inc = self.guard.handle_response(
            run_id="run-cli-01",
            step_id="step-cli",
            response="This request was blocked by Gemini's filters.",
            scope=self._valid_scope(),
        )
        assert inc is not None

        buf_list = io.StringIO()
        with contextlib.redirect_stdout(buf_list):
            rc_list = cli_main(
                ["safety-blocks", "list", "--workspace", str(self.ws), "--pending-only"]
            )
        self.assertEqual(rc_list, 0)
        list_payload = json.loads(buf_list.getvalue())
        self.assertTrue(list_payload["ok"])
        self.assertEqual(list_payload["count"], 1)
        self.assertEqual(list_payload["incidents"][0]["incident_id"], inc.incident_id)

        buf_res = io.StringIO()
        with contextlib.redirect_stdout(buf_res):
            rc_res = cli_main(
                [
                    "safety-blocks",
                    "resolve",
                    "--workspace",
                    str(self.ws),
                    "--run-id",
                    "run-cli-01",
                    "--incident-id",
                    inc.incident_id,
                    "--decision",
                    "RESUME",
                    "--reviewer",
                    "owner-tu",
                    "--note",
                    "Verified safe local scope",
                ]
            )
        self.assertEqual(rc_res, 0)
        res_payload = json.loads(buf_res.getvalue())
        self.assertTrue(res_payload["ok"])
        self.assertEqual(res_payload["resolution"]["new_status"], "RUNNING")
        self.assertFalse(res_payload["resolution"]["active"])

        # After RESUME, --pending-only returns 0 incidents
        buf_after = io.StringIO()
        with contextlib.redirect_stdout(buf_after):
            rc_after = cli_main(
                ["safety-blocks", "list", "--workspace", str(self.ws), "--pending-only"]
            )
        self.assertEqual(rc_after, 0)
        self.assertEqual(json.loads(buf_after.getvalue())["count"], 0)

    # 7. Z3 SMT Formal State-Machine Invariant Proof
    @unittest.skipUnless(_HAS_Z3, "z3-solver not installed")
    def test_z3_formal_anti_auto_retry_and_transition_invariants(self) -> None:
        # States: 0=PENDING, 1=RUNNING, 2=WAITING_APPROVAL, 3=PAUSED, 4=RECONCILIATION, 5=FAILED, 6=COMPLETED
        # Actions per step: 0=MODEL_CALL_OK, 1=MODEL_CALL_BLOCKED, 2=HUMAN_RESUME, 3=HUMAN_DEFER, 4=HUMAN_ABORT
        PENDING, RUNNING, WAITING, PAUSED, RECON, FAILED, COMPLETED = range(7)
        CALL_OK, CALL_BLOCK, H_RESUME, H_DEFER, H_ABORT = range(5)

        steps = 6
        s = [z3.Int(f"status_{t}") for t in range(steps + 1)]
        active = [z3.Bool(f"active_{t}") for t in range(steps + 1)]
        act = [z3.Int(f"act_{t}") for t in range(steps)]
        call_exec = [z3.Bool(f"call_exec_{t}") for t in range(steps)]

        solver = z3.Solver()
        solver.add(s[0] == RUNNING, active[0] == False)  # noqa: E712

        for t in range(steps):
            solver.add(act[t] >= 0, act[t] <= 4)
            is_model_act = z3.Or(act[t] == CALL_OK, act[t] == CALL_BLOCK)
            can_invoke = z3.And(
                z3.Or(s[t] == PENDING, s[t] == RUNNING, s[t] == PAUSED),
                z3.Not(active[t]),
            )
            # guard_model_call executes call_fn iff action is model call AND run is not paused/terminal/recon
            solver.add(call_exec[t] == z3.And(is_model_act, can_invoke))

            # Transition rules matching SafetyBlockGuard + ALLOWED_TRANSITIONS
            solver.add(
                z3.If(
                    act[t] == CALL_OK,
                    z3.And(s[t + 1] == s[t], active[t + 1] == active[t]),
                    z3.If(
                        act[t] == CALL_BLOCK,
                        z3.If(
                            can_invoke,
                            z3.And(s[t + 1] == WAITING, active[t + 1] == True),  # noqa: E712
                            z3.And(s[t + 1] == s[t], active[t + 1] == active[t]),
                        ),
                        z3.If(
                            act[t] == H_RESUME,
                            z3.If(
                                z3.And(active[t], z3.Or(s[t] == WAITING, s[t] == PAUSED)),
                                z3.And(s[t + 1] == RUNNING, active[t + 1] == False),  # noqa: E712
                                z3.And(s[t + 1] == s[t], active[t + 1] == active[t]),
                            ),
                            z3.If(
                                act[t] == H_DEFER,
                                z3.If(
                                    z3.And(active[t], z3.Or(s[t] == WAITING, s[t] == PAUSED)),
                                    z3.And(s[t + 1] == PAUSED, active[t + 1] == True),  # noqa: E712
                                    z3.And(s[t + 1] == s[t], active[t + 1] == active[t]),
                                ),
                                # H_ABORT
                                z3.If(
                                    z3.And(active[t], z3.Or(s[t] == WAITING, s[t] == PAUSED)),
                                    z3.And(s[t + 1] == FAILED, active[t + 1] == False),  # noqa: E712
                                    z3.And(s[t + 1] == s[t], active[t + 1] == active[t]),
                                ),
                            ),
                        ),
                    ),
                )
            )
            # Invariant: no forbidden transitions outside ALLOWED_TRANSITIONS
            solver.add(s[t] != RECON, s[t] != COMPLETED)

        # Prove UNSAT: a safety block at t1 followed by call_exec at t2 > t1 with NO H_RESUME in (t1, t2)
        bad_auto_retry = z3.Or(
            [
                z3.And(
                    call_exec[t1],
                    act[t1] == CALL_BLOCK,
                    call_exec[t2],
                    z3.And([act[k] != H_RESUME for k in range(t1 + 1, t2)]),
                )
                for t1 in range(steps)
                for t2 in range(t1 + 1, steps)
            ]
        )

        # Prove UNSAT: ABORT at t1 followed by call_exec at any t2 > t1
        bad_after_abort = z3.Or(
            [
                z3.And(s[t1 + 1] == FAILED, call_exec[t2])
                for t1 in range(steps)
                for t2 in range(t1 + 1, steps)
            ]
        )

        # Prove UNSAT: a valid DEFER without subsequent RESUME allows call_exec
        bad_after_defer = z3.Or(
            [
                z3.And(
                    act[t1] == H_DEFER,
                    active[t1],
                    z3.Or(s[t1] == WAITING, s[t1] == PAUSED),
                    call_exec[t2],
                    z3.And([act[k] != H_RESUME for k in range(t1 + 1, t2)]),
                )
                for t1 in range(steps)
                for t2 in range(t1 + 1, steps)
            ]
        )

        solver.add(z3.Or(bad_auto_retry, bad_after_abort, bad_after_defer))
        self.assertEqual(solver.check(), z3.unsat)


if __name__ == "__main__":
    unittest.main()
