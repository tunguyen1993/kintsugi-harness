"""Deterministic 4-stage `FlowEngine 4.4` orchestrator, Two-Track Speed-Race Fast Lane & Telemetry."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kintsugi.flow.guards import (
    analyze_test_source,
    classify_risk_tier,
    compare_weakening,
    compute_content_tree_hash,
    load_owner_weakening_ledger,
    read_confined_regular_bytes,
    read_regular_file_bytes_verified,
    safe_resolve_under_root,
    scan_bytes_leaks_chunked,
    scan_file_leaks_chunked,
    utc_now_iso,
    validate_exec_argv,
    validate_task_id,
    verify_cross_family_receipt,
)
from kintsugi.flow.audit_cache import get_audit_cache_status, lookup_latest_reusable, verify_cross_family_receipt_v2
from kintsugi.runtime.review_sanitizer import build_measurement_provenance, defang_control_tokens
from kintsugi.flow.code_memory_delta import build_code_memory_delta
from kintsugi.flow.context_pack import build_task_context_pack, record_pack_read_audit
from kintsugi.flow.criteria_binding import bind_criteria_to_execution
from kintsugi.flow.manifest_summary import build_manifest_summary, record_failure, skip_dependents
from kintsugi.flow.test_diff_ast import compare_tests
from kintsugi.flow.types import (
    FLOW_ENGINE_VERSION,
    FLOW_HANDOFF_SCHEMA,
    FLOW_METRICS_SCHEMA,
    FLOW_STATE_SCHEMA,
    MAX_CONSECUTIVE_FAILURES,
    SMALL_TASK_MAX_FILES,
    SMALL_TASK_MAX_LOC,
    EscalationLane,
    ExecutionModelState,
    FlowState,
    HandoffManifest,
    TwoTrackScope,
    atomic_write_json as _atomic_write_json,
    atomic_write_text as _atomic_write_text,
    canonical_lane,
    flow_file_lock,
    lane_rank,
    read_json_regular as _read_json_regular,
)


def _snapshot_tree_hash(snapshot: Dict[str, bytes]) -> str:
    manifest = bytearray()
    for rel in sorted(snapshot):
        fsha = hashlib.sha256(snapshot[rel]).hexdigest()
        manifest.extend(f"{rel}\0{fsha}\n".encode("utf-8"))
    return hashlib.sha256(bytes(manifest)).hexdigest()


class FlowEngine:
    """Fail-closed 4-stage execution workflow engine (`T1..T4`, `M1..M8`, `TwoTrackScope`)."""

    def __init__(self, workspace: Path | str) -> None:
        self.workspace = Path(workspace).resolve()
        self.runs_root = self.workspace / ".kintsugi" / "flow_runs"

    def run_dir(self, task_id: str) -> Path:
        clean_id = validate_task_id(task_id)
        return self.runs_root / clean_id

    def _read_state(self, rdir: Path) -> FlowState:
        return FlowState.from_dict(_read_json_regular(rdir / "state.json"))

    def _write_state(self, rdir: Path, st: FlowState) -> None:
        st.updated_at_utc = utc_now_iso()
        _atomic_write_json(rdir / "state.json", st.to_dict())

    def _evaluate_escalation(
        self, prev: Optional[ExecutionModelState], *, risk_tier: str, protected_scope: bool,
        file_count: int, changed_loc: int = 0, failed: bool = False, failure_kind: str = "",
        force_high: bool = False, force_apex: bool = False,
    ) -> ExecutionModelState:
        reasons = list(prev.escalation_reasons) if prev else []
        prev_rank = prev.rank if prev else 0
        fails = (prev.consecutive_failures if prev else 0) + 1 if failed else 0
        if failed and failure_kind:
            last_fk = failure_kind
        else:
            last_fk = prev.last_failure_kind if prev else None

        target_rank = prev_rank
        if protected_scope or risk_tier in ("T3", "T4") or file_count > SMALL_TASK_MAX_FILES or changed_loc > SMALL_TASK_MAX_LOC or force_high:
            if target_rank < 2:
                target_rank = 2
                reasons.append("scope_or_tier_requires_high_frontier")
        if force_apex or (prev_rank >= 2 and fails >= MAX_CONSECUTIVE_FAILURES):
            target_rank = 3
            reasons.append("apex_forced_or_high_2_strike")
        elif failed and fails >= MAX_CONSECUTIVE_FAILURES and target_rank < 2:
            target_rank = 2
            reasons.append("2_strike_auto_escalate_high")

        canon = canonical_lane({0: "cheap_fast", 1: "mid_standard", 2: "high_frontier", 3: "apex_council"}[target_rank])
        return ExecutionModelState(
            lane=canon,
            rank=lane_rank(canon),
            escalated=(target_rank > 0 and prev is not None and target_rank > prev_rank),
            escalation_reasons=reasons,
            consecutive_failures=fails if target_rank == prev_rank else 0,
            last_failure_kind=last_fk,
            updated_at_utc=utc_now_iso(),
        )

    def _snapshot_scoped_files(self, tdir: Path, rel_files: Sequence[str]) -> Dict[str, bytes]:
        snap: Dict[str, bytes] = {}
        for rel in sorted(set(rel_files)):
            _, raw_bytes = read_confined_regular_bytes(tdir, rel)
            snap[rel] = raw_bytes
        return snap

    def _check_weakening(self, rdir: Path, st: FlowState, snapshot: Optional[Dict[str, bytes]] = None) -> List[str]:
        base_doc = _read_json_regular(rdir / "weakening-baseline.json")
        base_metrics = base_doc.get("files", {})
        unlocks = load_owner_weakening_ledger(rdir)
        issues: List[str] = []
        tdir = Path(st.target_dir)
        for rel in st.scope_files:
            if rel not in base_metrics:
                continue
            bm = base_metrics[rel]
            if snapshot is not None and rel in snapshot:
                raw_bytes = snapshot[rel]
            else:
                _, raw_bytes = read_confined_regular_bytes(tdir, rel)
            src = raw_bytes.decode("utf-8", errors="replace")
            cm = analyze_test_source(rel, src)
            from kintsugi.flow.types import TestMetrics

            base_obj = TestMetrics(**bm)
            file_issues = compare_weakening(rel, base_obj, cm)
            if file_issues:
                live_sha = hashlib.sha256(raw_bytes).hexdigest()
                if unlocks.get(rel) == live_sha:
                    continue
                issues.extend(file_issues)
        return issues

    def _compute_ast_verdict(self, rdir: Path, st: FlowState, snap: Dict[str, bytes], weak_issues: List[str]) -> str:
        if weak_issues:
            return "CHANGED_OR_WEAKENED"
        wb_path = rdir / "weakening-baseline.json"
        try:
            wb_files = _read_json_regular(wb_path).get("files", {}) if wb_path.exists() else {}
        except (OSError, ValueError, PermissionError, json.JSONDecodeError):
            return "PARSE_OR_IO_ERROR"
        req_py = [rel for rel in st.scope_files if rel.endswith(".py") and (rel in wb_files or "test_" in snap.get(rel, b"").decode("utf-8", errors="ignore") or "TestCase" in snap.get(rel, b"").decode("utf-8", errors="ignore"))]
        bpath = rdir / "baseline-sources.json"
        if not bpath.exists() or bpath.is_symlink():
            return "PARSE_OR_IO_ERROR" if req_py else "NO_WEAKENING_DETECTED"
        try:
            bdoc = _read_json_regular(bpath)
            base_files = bdoc.get("files") if isinstance(bdoc, dict) else None
            if not isinstance(base_files, dict) or bdoc.get("schema") != "KintsugiBaselineSources/1":
                return "PARSE_OR_IO_ERROR"
        except (OSError, ValueError, PermissionError, json.JSONDecodeError):
            return "PARSE_OR_IO_ERROR"
        if any(not isinstance(base_files.get(rel), str) or not base_files[rel].strip() for rel in req_py):
            return "PARSE_OR_IO_ERROR"
        rank = {"NO_WEAKENING_DETECTED": 0, "NO_TEST_CHANGES": 0, "NEEDS_REVIEW_INCONCLUSIVE": 1, "CHANGED_OR_WEAKENED": 2, "PARSE_OR_IO_ERROR": 3}
        worst = "NO_WEAKENING_DETECTED"
        for rel, old_src in base_files.items():
            if not isinstance(old_src, str) or (rel in req_py and not old_src.strip()):
                return "PARSE_OR_IO_ERROR"
            if rel in snap and rank.get(v := str(compare_tests(rel, old_src, snap[rel].decode("utf-8", errors="replace")).get("verdict") or "NO_WEAKENING_DETECTED"), 0) > rank.get(worst, 0):
                worst = v
        return worst

    def _run_checked_commands(self, exec_argvs: Sequence[Sequence[str]], cwd: Path) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for raw_argv in exec_argvs:
            argv = validate_exec_argv(raw_argv)
            cmd_sha = hashlib.sha256(json.dumps(argv, separators=(",", ":")).encode("utf-8")).hexdigest()
            try:
                proc = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=120, shell=False, check=False)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"EXEC_CMD_TIMEOUT:{cmd_sha[:12]}") from exc
            results.append({
                "argv": [defang_control_tokens(a)[:120] for a in argv],
                "command_digest": cmd_sha,
                "returncode": proc.returncode,
                "stdout_tail": defang_control_tokens(proc.stdout[-400:]),
                "stderr_tail": defang_control_tokens(proc.stderr[-400:]),
            })
            if proc.returncode != 0:
                safe_err = defang_control_tokens(proc.stderr.strip()[:200])
                raise RuntimeError(f"EXEC_CMD_FAILED(rc={proc.returncode}): {cmd_sha[:12]} -> {safe_err}")
        return results

    def init_task(
        self, task_id: str, title: str, target_dir: Path | str, scope_files: Sequence[str], *,
        deliverables: Sequence[str] = (), platform: str = "general",
        protected_scope: bool = False, track_scope: str = TwoTrackScope.CODE_AND_PR_TASKS_ONLY,
    ) -> Dict[str, Any]:
        if track_scope != TwoTrackScope.CODE_AND_PR_TASKS_ONLY:
            raise ValueError(f"NON_CODE_TRACK_EXEMPT:{track_scope}")
        rdir = self.run_dir(validate_task_id(task_id))
        with flow_file_lock(rdir / ".flow.lock"):
            return self._init_locked(rdir, validate_task_id(task_id), title, target_dir, scope_files, deliverables=deliverables, platform=platform, protected_scope=protected_scope, track_scope=track_scope)

    def _init_locked(
        self, rdir: Path, clean_id: str, title: str, target_dir: Path | str, scope_files: Sequence[str], *,
        deliverables: Sequence[str] = (), platform: str = "general",
        protected_scope: bool = False, track_scope: str = TwoTrackScope.CODE_AND_PR_TASKS_ONLY,
    ) -> Dict[str, Any]:
        tdir = Path(target_dir).resolve(strict=True)
        merged_scope = sorted(set([str(s).strip() for s in list(scope_files) + list(deliverables) if str(s).strip()]))
        if not merged_scope:
            raise ValueError("SCOPE_FILES_REQUIRED")
        snap = self._snapshot_scoped_files(tdir, merged_scope)
        init_hash = _snapshot_tree_hash(snap)
        tier = classify_risk_tier(merged_scope, protected_scope=protected_scope)
        rdir.mkdir(parents=True, exist_ok=True)
        baseline_files: Dict[str, Any] = {}
        baseline_py_srcs: Dict[str, str] = {}
        for rel in merged_scope:
            src_txt = snap[rel].decode("utf-8", errors="replace")
            m = analyze_test_source(rel, src_txt)
            if m is not None:
                baseline_files[rel] = m.to_dict()
            if rel.endswith(".py") and (m is not None or "test_" in src_txt or "TestCase" in src_txt):
                baseline_py_srcs[rel] = src_txt
        _atomic_write_json(rdir / "weakening-baseline.json", {"schema": "KintsugiWeakeningBaseline/1", "files": baseline_files})
        _atomic_write_json(rdir / "baseline-sources.json", {"schema": "KintsugiBaselineSources/1", "files": baseline_py_srcs})
        _atomic_write_json(rdir / "criteria.json", {"schema": "KintsugiCriteria/1", "origin": "auto", "open_questions": ["Confirm runtime verification command and target criteria."], "criteria": [{"id": "C1", "summary": title, "verification_kind": "runtime_cmd", "required": True, "evidence": ""}]})
        em = self._evaluate_escalation(None, risk_tier=tier, protected_scope=protected_scope, file_count=len(merged_scope))
        spec_hash = hashlib.sha256(f"{clean_id}|{title}|{platform}|{tier}|{','.join(merged_scope)}".encode("utf-8")).hexdigest()
        now = utc_now_iso()
        st = FlowState(
            schema=FLOW_STATE_SCHEMA, task_id=clean_id, title=title, platform=platform, track_scope=track_scope,
            target_dir=str(tdir), workspace=str(self.workspace), scope_files=merged_scope,
            deliverables=[str(d).strip() for d in deliverables if str(d).strip()],
            risk_tier=tier, protected_scope=protected_scope, stage="INIT", spec_hash=spec_hash, init_tree_hash=init_hash,
            cross_family_required=(protected_scope or tier in ("T2", "T3", "T4")), started_lane=em.lane,
            execution_model=em, created_at_utc=now, updated_at_utc=now,
        )
        self._write_state(rdir, st)
        return {"ok": True, "engine_version": FLOW_ENGINE_VERSION, "state": st.to_dict()}

    def run_gate(self, task_id: str, *, exec_argvs: Sequence[Sequence[str]] = (), public_external: bool = False) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        with flow_file_lock(rdir / ".flow.lock"):
            return self._gate_locked(rdir, exec_argvs=exec_argvs, public_external=public_external)

    def _gate_locked(self, rdir: Path, *, exec_argvs: Sequence[Sequence[str]] = (), public_external: bool = False) -> Dict[str, Any]:
        st = self._read_state(rdir)
        tdir = Path(st.target_dir)
        issues: List[str] = []
        try:
            snap_pre = self._snapshot_scoped_files(tdir, st.scope_files)
            issues.extend(self._check_weakening(rdir, st, snapshot=snap_pre))
            for raw_bytes in snap_pre.values():
                issues.extend(scan_bytes_leaks_chunked(raw_bytes, public_external=public_external))
            if issues:
                raise RuntimeError("; ".join(issues))
            cmd_res = self._run_checked_commands(exec_argvs, tdir)
            tree_hash = _snapshot_tree_hash(self._snapshot_scoped_files(tdir, st.scope_files))
            st.gate_passed, st.stage, st.verified_tree_hash = True, "GATE_PASS", tree_hash
            if st.execution_model:
                st.execution_model.consecutive_failures = 0
            self._write_state(rdir, st)
            return {"ok": True, "stage": st.stage, "tree_hash": tree_hash, "commands": cmd_res}
        except Exception as exc:
            st.gate_passed, st.stage = False, "GATE_FAIL"
            st.execution_model = self._evaluate_escalation(
                st.execution_model, risk_tier=st.risk_tier, protected_scope=st.protected_scope,
                file_count=len(st.scope_files), failed=True, failure_kind="gate_failed",
            )
            self._write_state(rdir, st)
            return {"ok": False, "stage": st.stage, "error": str(exc), "issues": issues, "execution_model": st.execution_model.to_dict()}

    def run_verify(
        self,
        task_id: str,
        *,
        final: bool = True,
        exec_argvs: Sequence[Sequence[str]] = (),
        public_external: bool = False,
        execution_evidence_path: Optional[Path | str] = None,
        collection_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self._verify(
            task_id, final, exec_argvs, public_external,
            execution_evidence_path=execution_evidence_path,
            collection_result=collection_result,
        )

    def _verify(
        self, task_id: str, final: bool, exec_argvs: Sequence[Sequence[str]], public_external: bool,
        *,
        gate_result: Optional[Dict[str, Any]] = None,
        execution_evidence_path: Optional[Path | str] = None,
        collection_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        with flow_file_lock(rdir / ".flow.lock"):
            return self._verify_locked(
                rdir, final, exec_argvs, public_external, gate_result=gate_result,
                execution_evidence_path=execution_evidence_path, collection_result=collection_result,
            )

    def _verify_locked(
        self, rdir: Path, final: bool, exec_argvs: Sequence[Sequence[str]], public_external: bool,
        *,
        gate_result: Optional[Dict[str, Any]] = None,
        execution_evidence_path: Optional[Path | str] = None,
        collection_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        st = self._read_state(rdir)
        tdir = Path(st.target_dir)
        attempt_id = f"a{len(st.attempts) + 1:02d}"
        # Fail-closed: invalidate any prior SUBMIT_READY BEFORE executing verification commands.
        st.attempts.append(attempt_id)
        st.gate_passed = False
        st.stage = "VERIFYING"
        self._write_state(rdir, st)
        manifest: Dict[str, Any] = {
            "attempt": attempt_id, "final": bool(final), "status": "PENDING",
            "tree_hash": "", "deliverable_hashes": {}, "commands": [],
            "phases": {}, "recorded_at_utc": utc_now_iso(),
        }
        try:
            cpath = rdir / "criteria.json"
            cdoc = _read_json_regular(cpath)
            if cdoc.get("origin") != "authored":
                record_failure(manifest, "criteria", "CRITERIA_NOT_AUTHORED")
                raise ValueError("CRITERIA_NOT_AUTHORED")
            if cdoc.get("open_questions"):
                record_failure(manifest, "criteria", "CRITERIA_OPEN_QUESTIONS_REMAINING")
                raise ValueError("CRITERIA_OPEN_QUESTIONS_REMAINING")
            crit_items = cdoc.get("criteria", [])
            if not crit_items or any(bool(c.get("required", True)) and not str(c.get("evidence", "")).strip() for c in crit_items):
                record_failure(manifest, "criteria", "CRITERIA_EVIDENCE_MISSING")
                raise ValueError("CRITERIA_EVIDENCE_MISSING")
            manifest["phases"]["criteria"] = {"status": "PASS"}
            criteria_sha = hashlib.sha256(json.dumps(cdoc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

            try:
                cmd_res = gate_result["commands"] if gate_result is not None else self._run_checked_commands(exec_argvs, tdir)
            except Exception as cmd_exc:
                record_failure(manifest, "exec_cmd", "EXEC_CMD_FAILED", defang_control_tokens(str(cmd_exc)))
                raise
            manifest["commands"] = cmd_res
            if not cmd_res and any(c.get("required", True) and c.get("verification_kind") == "runtime_cmd" for c in crit_items):
                record_failure(manifest, "exec_cmd", "RUNTIME_CMD_NOT_EXECUTED")
                raise ValueError("RUNTIME_CMD_NOT_EXECUTED")
            if execution_evidence_path and not cmd_res:
                record_failure(manifest, "exec_cmd", "EXECUTION_EVIDENCE_REQUIRES_EXECUTED_CMD")
                raise ValueError("EXECUTION_EVIDENCE_REQUIRES_EXECUTED_CMD")
            manifest["phases"]["exec_cmd"] = {"status": "PASS"}

            deliv_targets = st.deliverables or st.scope_files
            snap = self._snapshot_scoped_files(tdir, list(st.scope_files) + list(deliv_targets))
            weak_issues = self._check_weakening(rdir, st, snapshot=snap)
            ast_verdict = self._compute_ast_verdict(rdir, st, snap, weak_issues)
            issues = list(weak_issues)
            for rel in st.scope_files:
                issues.extend(scan_bytes_leaks_chunked(snap[rel], public_external=public_external))
            if issues:
                if weak_issues:
                    _atomic_write_json(rdir / "criteria_binding.json", bind_criteria_to_execution(crit_items, None, ast_verdict=ast_verdict, collection_result=collection_result, expected_tree_hash=manifest["tree_hash"], expected_attempt_id=attempt_id))
                phase_name = "weakening_guard" if weak_issues else "leak_scan"
                record_failure(manifest, phase_name, "VERIFY_GUARD_FAILED", defang_control_tokens("; ".join(issues)))
                raise RuntimeError(f"VERIFY_GUARD_FAILED:{issues}")
            manifest["phases"]["weakening_guard"] = {"status": "PASS"}
            manifest["phases"]["leak_scan"] = {"status": "PASS"}

            tree_hash = _snapshot_tree_hash({rel: snap[rel] for rel in st.scope_files})
            manifest["tree_hash"] = tree_hash
            if gate_result is not None and tree_hash != gate_result["tree_hash"]:
                record_failure(manifest, "tree_drift", "GATE_TREE_HASH_DRIFT")
                raise RuntimeError("GATE_TREE_HASH_DRIFT")
            manifest["phases"]["tree_drift"] = {"status": "PASS"}

            prov = build_measurement_provenance(
                scope="criteria_binding",
                head_tree=tree_hash,
                base_selection_sha256=str((collection_result or {}).get("base_ids_sha256") or ""),
                head_selection_sha256=str((collection_result or {}).get("head_ids_sha256") or ""),
            )
            ev_doc = _read_json_regular(Path(execution_evidence_path)) if execution_evidence_path else None
            exp_cmd_digest = str(cmd_res[0].get("command_digest") or "") if (ev_doc is not None and cmd_res) else ""
            binding = bind_criteria_to_execution(
                crit_items, ev_doc, ast_verdict=ast_verdict, collection_result=collection_result,
                expected_tree_hash=tree_hash, expected_attempt_id=attempt_id,
                expected_command_digest=exp_cmd_digest, measurement_sha256=prov["measurement_sha256"],
                execution_evidence_provided=bool(execution_evidence_path),
            )
            _atomic_write_json(rdir / "criteria_binding.json", binding)
            manifest["measurement_sha256"] = prov["measurement_sha256"]
            if not binding["passed"]:
                record_failure(manifest, "criteria_binding", "CRITERIA_BINDING_FAILED", json.dumps(binding.get("execution", {})))
                raise RuntimeError("CRITERIA_BINDING_FAILED")
            manifest["phases"]["criteria_binding"] = {"status": "PASS"}

            dhashes = {rel: hashlib.sha256(snap[rel]).hexdigest() for rel in deliv_targets}
            manifest["deliverable_hashes"] = dhashes
            manifest["status"] = "PASS"
            _atomic_write_json(rdir / "attempts" / attempt_id / "manifest.json", manifest)
            summary = build_manifest_summary(manifest, measurement=prov)
            _atomic_write_json(rdir / "attempts" / attempt_id / "summary.json", summary)
            _atomic_write_json(rdir / "summary.json", summary)
            delta = build_code_memory_delta(tdir, st.scope_files, attempt_id=attempt_id)
            _atomic_write_json(rdir / "code_memory_delta.json", delta)

            if st.execution_model:
                st.execution_model.consecutive_failures = 0
            st.verified_tree_hash = tree_hash
            st.deliverable_hashes = dhashes
            st.criteria_sha256 = criteria_sha
            st.measurement_sha256 = prov["measurement_sha256"]
            if final:
                st.gate_passed = True
                st.stage = "AUDIT_REQUIRED" if st.cross_family_required else "SUBMIT_READY"
            else:
                st.gate_passed = False
                st.stage = "VERIFY_NONFINAL"
            self._write_state(rdir, st)
            return {"ok": True, "stage": st.stage, "attempt": attempt_id, "tree_hash": tree_hash, "deliverable_hashes": dhashes, "summary": summary}
        except Exception as exc:
            if not manifest.get("failed_phase"):
                record_failure(manifest, "verify", type(exc).__name__, defang_control_tokens(str(exc)))
            skip_dependents(manifest, ("criteria", "exec_cmd", "weakening_guard", "leak_scan", "tree_drift", "criteria_binding", "deliver"))
            _atomic_write_json(rdir / "attempts" / attempt_id / "manifest.json", manifest)
            summary = build_manifest_summary(manifest, raw_diagnostic=defang_control_tokens(str(exc)))
            _atomic_write_json(rdir / "attempts" / attempt_id / "summary.json", summary)
            _atomic_write_json(rdir / "summary.json", summary)
            st.gate_passed = False
            st.stage = "VERIFY_FAIL"
            self._write_state(rdir, st)
            raise

    def run_deliver(
        self, task_id: str, *, receipt_path: Optional[Path | str] = None,
        pubkey_hex: Optional[str] = None, hmac_key: Optional[bytes] = None,
        summary: str = "", public_external: bool = False,
        reuse_audit: bool = False, expected_audit_key: str = "",
    ) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        with flow_file_lock(rdir / ".flow.lock"):
            return self._deliver_locked(
                rdir, receipt_path=receipt_path, pubkey_hex=pubkey_hex, hmac_key=hmac_key,
                summary=summary, public_external=public_external,
                reuse_audit=reuse_audit, expected_audit_key=expected_audit_key,
            )

    def _deliver_locked(
        self, rdir: Path, *, receipt_path: Optional[Path | str] = None,
        pubkey_hex: Optional[str] = None, hmac_key: Optional[bytes] = None,
        summary: str = "", public_external: bool = False,
        reuse_audit: bool = False, expected_audit_key: str = "",
    ) -> Dict[str, Any]:
        st = self._read_state(rdir)
        if st.stage not in ("AUDIT_REQUIRED", "SUBMIT_READY", "DELIVERED"):
            raise PermissionError(f"DELIVER_REQUIRES_VERIFIED_STAGE:{st.stage}")
        tdir = Path(st.target_dir)
        snap = self._snapshot_scoped_files(tdir, list(st.scope_files) + list(st.deliverable_hashes.keys()))
        live_hash = _snapshot_tree_hash({rel: snap[rel] for rel in st.scope_files})
        weak_issues = self._check_weakening(rdir, st, snapshot=snap)
        leak_issues: List[str] = []
        for rel in st.scope_files:
            leak_issues.extend(scan_bytes_leaks_chunked(snap[rel], public_external=public_external))

        cdoc = _read_json_regular(rdir / "criteria.json")
        live_criteria_sha = hashlib.sha256(json.dumps(cdoc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        criteria_fresh = (not st.criteria_sha256) or (st.criteria_sha256 == live_criteria_sha)
        m7_ok = True
        stored_receipt_rel = ""
        if reuse_audit and receipt_path:
            raise ValueError("CONFLICTING_AUDIT_REUSE_AND_RECEIPT_PATH")
        if reuse_audit:
            if not expected_audit_key:
                raise PermissionError("EXPECTED_AUDIT_KEY_REQUIRED_FOR_REUSE")
            hit = lookup_latest_reusable(
                rdir, expected_task_id=st.task_id, expected_tree_hash=live_hash,
                expected_audit_key=expected_audit_key,
                expected_criteria_sha256=live_criteria_sha,
                expected_measurement_sha256=st.measurement_sha256,
                require_bindings=True, pubkey_hex=pubkey_hex, hmac_key=hmac_key,
            )
            if not hit.get("reusable"):
                raise PermissionError(f"AUDIT_CACHE_REJECTED:{hit.get('reason')}")
            dest = rdir / "cross_family_receipt.json"
            _atomic_write_json(dest, hit["receipt"])
            stored_receipt_rel = dest.name
        elif st.cross_family_required:
            if not receipt_path:
                raise PermissionError("M7_CROSS_FAMILY_RECEIPT_REQUIRED")
            rpath = Path(receipt_path)
            rdoc = _read_json_regular(rpath)
            if not verify_cross_family_receipt(rdoc, st.task_id, live_hash, pubkey_hex=pubkey_hex, hmac_key=hmac_key):
                raise PermissionError("M7_INVALID_CROSS_FAMILY_RECEIPT")
            dest = rdir / "cross_family_receipt.json"
            _atomic_write_json(dest, rdoc)
            stored_receipt_rel = dest.name
        elif receipt_path:
            rdoc = _read_json_regular(Path(receipt_path))
            m7_ok = verify_cross_family_receipt(rdoc, st.task_id, live_hash, pubkey_hex=pubkey_hex, hmac_key=hmac_key)
            if m7_ok:
                dest = rdir / "cross_family_receipt.json"
                _atomic_write_json(dest, rdoc)
                stored_receipt_rel = dest.name

        gates = {
            "M1_scope_confined": True,
            "M2_gate_passed": st.gate_passed,
            "M3_tree_hash_fresh": bool(st.verified_tree_hash) and st.verified_tree_hash == live_hash,
            "M4_no_test_weakening": not weak_issues,
            "M5_zero_leak_clean": not leak_issues,
            "M6_criteria_converged": cdoc.get("origin") == "authored" and not cdoc.get("open_questions") and criteria_fresh,
            "M7_cross_family_verified": m7_ok,
            "M8_deliverable_hashes_bound": bool(st.deliverable_hashes)
            and all(
                hashlib.sha256(snap[k]).hexdigest() == v
                for k, v in st.deliverable_hashes.items()
            ),
        }
        failed_gates = [k for k, ok in gates.items() if not ok]
        if failed_gates:
            raise RuntimeError(f"M1_M8_CLOSURE_FAILED:{failed_gates}")

        handoff = HandoffManifest(
            schema=FLOW_HANDOFF_SCHEMA,
            task_id=st.task_id,
            platform=st.platform,
            stage="DELIVERED",
            risk_tier=st.risk_tier,
            verified_tree_hash=live_hash,
            deliverable_hashes=st.deliverable_hashes,
            gates=gates,
            cross_family_receipt=stored_receipt_rel,
            cross_family_verified=bool(st.cross_family_required and stored_receipt_rel),
            summary=summary or f"Delivered {st.task_id} ({st.risk_tier})",
            delivered_at_utc=utc_now_iso(),
            criteria_sha256=live_criteria_sha,
            measurement_sha256=st.measurement_sha256,
        )
        _atomic_write_json(rdir / "handoff.json", handoff.to_dict())
        _atomic_write_text(
            rdir / "report.md",
            f"# {st.task_id} — {st.title}\n\n- Tier: `{st.risk_tier}`\n- Tree Hash: `{live_hash}`\n- Gates: `8/8 PASS`\n",
        )
        st.stage = "DELIVERED"
        self._write_state(rdir, st)
        return {"ok": True, "stage": "DELIVERED", "handoff": handoff.to_dict()}

    def run_quick(
        self, task_id: str, title: str, target_dir: Path | str, scope_files: Sequence[str],
        exec_argvs: Sequence[Sequence[str]], *, deliverables: Sequence[str] = (),
        platform: str = "general", protected_scope: bool = False, summary: str = "",
    ) -> Dict[str, Any]:
        merged = sorted(set([str(s).strip() for s in list(scope_files) + list(deliverables) if str(s).strip()]))
        if not exec_argvs:
            raise ValueError("FLOW_QUICK_REQUIRES_EXEC_ARGV")
        if protected_scope or len(merged) > SMALL_TASK_MAX_FILES or classify_risk_tier(merged, protected_scope=protected_scope) != "T1":
            raise PermissionError("FLOW_QUICK_RESTRICTED_TO_NON_PROTECTED_T1_DOCS")
        clean_id = validate_task_id(task_id)
        rdir = self.run_dir(clean_id)
        with flow_file_lock(rdir / ".flow.lock"):
            self._init_locked(rdir, clean_id, title, target_dir, scope_files, deliverables=deliverables, platform=platform, protected_scope=False)
            _atomic_write_json(
                rdir / "criteria.json",
                {
                    "schema": "KintsugiCriteria/1", "origin": "authored", "open_questions": [],
                    "criteria": [{"id": "C1", "summary": title, "verification_kind": "runtime_cmd", "required": True, "evidence": defang_control_tokens(" ".join(exec_argvs[0]))[:120]}],
                },
            )
            g_res = self._gate_locked(rdir, exec_argvs=exec_argvs, public_external=False)
            if not g_res.get("ok"):
                raise RuntimeError(f"FLOW_QUICK_GATE_FAILED:{g_res.get('error')}")
            self._verify_locked(rdir, final=True, exec_argvs=(), public_external=False, gate_result=g_res)
            return self._deliver_locked(rdir, summary=summary or f"flow-quick T1 delivered: {title}", public_external=False)

    def verify_handoff(
        self, *, task_id: str = "", handoff_path: str | Path = "",
        deliverables: Sequence[str | Path] = (), expected_platform: str = "",
        require_cross_family: bool = False, leak_check_only: bool = False,
        speed_race: bool = False, public_external: bool = True,
        pubkey_hex: Optional[str] = None, hmac_key: Optional[bytes] = None,
        audit_read: bool = False, principal: str = "runtime", model_family: str = "unknown",
    ) -> Dict[str, Any]:
        # Two-Track Speed-Race Fast Lane: bypass 4-stage ceremony unless explicit task/handoff requested.
        if leak_check_only or (speed_race and not task_id and not handoff_path):
            all_leaks: Dict[str, List[str]] = {}
            for dp in deliverables:
                found = scan_file_leaks_chunked(Path(dp), public_external=public_external)
                if found:
                    all_leaks[str(dp)] = found
            if all_leaks:
                raise PermissionError(f"SPEED_LANE_LEAK_BLOCKED:{all_leaks}")
            return {"ok": True, "mode": "speed_race_leak_check_only" if speed_race else "leak_check_only", "checked_files": len(deliverables)}

        if handoff_path:
            hpath = Path(handoff_path)
            rdir = hpath.parent
        elif task_id:
            rdir = self.run_dir(task_id)
            hpath = rdir / "handoff.json"
        else:
            raise ValueError("TASK_ID_OR_HANDOFF_REQUIRED")

        hdoc = _read_json_regular(hpath)
        st = self._read_state(rdir)
        if st.stage != "DELIVERED" or hdoc.get("schema") != FLOW_HANDOFF_SCHEMA or hdoc.get("task_id") != st.task_id:
            raise PermissionError("HANDOFF_NOT_DELIVERED")
        if expected_platform and st.platform != expected_platform:
            raise PermissionError(f"PLATFORM_MISMATCH:{st.platform}!={expected_platform}")
        gates = dict(hdoc.get("gates", {}))
        if len(gates) < 8 or not all(gates.get(f"M{i}_{k}", False) is True for i, k in [
            (1, "scope_confined"), (2, "gate_passed"), (3, "tree_hash_fresh"), (4, "no_test_weakening"),
            (5, "zero_leak_clean"), (6, "criteria_converged"), (7, "cross_family_verified"), (8, "deliverable_hashes_bound"),
        ]):
            raise PermissionError("HANDOFF_M1_M8_INCOMPLETE")

        tdir = Path(st.target_dir)
        dhashes = dict(hdoc.get("deliverable_hashes", {}))
        if not dhashes:
            raise PermissionError("EMPTY_DELIVERABLE_HASHES")
        snap = self._snapshot_scoped_files(tdir, list(st.scope_files) + list(dhashes.keys()))
        live_hash = _snapshot_tree_hash({rel: snap[rel] for rel in st.scope_files})
        if live_hash != hdoc.get("verified_tree_hash"):
            raise PermissionError("LIVE_TREE_HASH_DRIFT_AFTER_DELIVERY")
        for rel, exp_sha in dhashes.items():
            raw_bytes = snap[rel]
            if hashlib.sha256(raw_bytes).hexdigest() != exp_sha:
                raise PermissionError(f"DELIVERABLE_HASH_DRIFT:{rel}")
            leaks = scan_bytes_leaks_chunked(raw_bytes, public_external=public_external)
            if leaks:
                raise PermissionError(f"DELIVERABLE_LEAK:{rel}:{leaks}")

        for dp in deliverables:
            raw_dp = read_regular_file_bytes_verified(Path(dp))
            leaks = scan_bytes_leaks_chunked(raw_dp, public_external=public_external)
            if leaks:
                raise PermissionError(f"EXTRA_DELIVERABLE_LEAK:{dp}:{leaks}")
            dp_sha = hashlib.sha256(raw_dp).hexdigest()
            if dp_sha not in dhashes.values():
                raise PermissionError(f"DELIVERABLE_SUBSTITUTION_REJECTED:{dp}")

        hd_crit, st_crit = str(hdoc.get("criteria_sha256") or ""), str(st.criteria_sha256 or "")
        hd_meas, st_meas = str(hdoc.get("measurement_sha256") or ""), str(st.measurement_sha256 or "")
        live_crit_sha = ""
        if st_crit or hd_crit:
            cdoc = _read_json_regular(rdir / "criteria.json")
            live_crit_sha = hashlib.sha256(json.dumps(cdoc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            if not (st_crit and hd_crit and st_crit == hd_crit == live_crit_sha):
                raise PermissionError("HANDOFF_CRITERIA_BINDING_MISMATCH")
        if (st_meas or hd_meas) and not (st_meas and hd_meas and st_meas == hd_meas):
            raise PermissionError("HANDOFF_MEASUREMENT_BINDING_MISMATCH")

        if require_cross_family or st.cross_family_required:
            rfile = str(hdoc.get("cross_family_receipt") or "cross_family_receipt.json")
            rpath = safe_resolve_under_root(rdir, rfile)
            rdoc = _read_json_regular(rpath)
            v1_ok = verify_cross_family_receipt(rdoc, st.task_id, live_hash, pubkey_hex=pubkey_hex, hmac_key=hmac_key)
            v2_ok = False
            if not v1_ok and rdoc.get("audit_key"):
                v2_hit = lookup_latest_reusable(
                    rdir, expected_task_id=st.task_id, expected_tree_hash=live_hash,
                    expected_audit_key=str(rdoc.get("audit_key") or ""),
                    expected_criteria_sha256=live_crit_sha,
                    expected_measurement_sha256=st_meas,
                    require_bindings=True, pubkey_hex=pubkey_hex, hmac_key=hmac_key,
                )
                v2_ok = bool(v2_hit.get("reusable")) and v2_hit.get("receipt") == rdoc
            if not (v1_ok or v2_ok):
                raise PermissionError("HANDOFF_CROSS_FAMILY_VERIFICATION_FAILED")
        if audit_read:
            h_sha = hashlib.sha256(hpath.read_bytes()).hexdigest()
            record_pack_read_audit(
                rdir, pack_sha256=h_sha, principal=principal,
                model_family=model_family, attempt_id=st.attempts[-1] if st.attempts else "",
            )
        return {"ok": True, "mode": "full_handoff_verified", "task_id": st.task_id, "tree_hash": live_hash}

    def evaluate_route(
        self, task_id: str, *, failed: bool = False, failure_kind: str = "",
        changed_files: int = 0, changed_loc: int = 0, force_high: bool = False, force_apex: bool = False,
    ) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        with flow_file_lock(rdir / ".flow.lock"):
            st = self._read_state(rdir)
            updated = self._evaluate_escalation(
                st.execution_model, risk_tier=st.risk_tier, protected_scope=st.protected_scope,
                file_count=max(len(st.scope_files), changed_files), changed_loc=changed_loc,
                failed=failed, failure_kind=failure_kind, force_high=force_high, force_apex=force_apex,
            )
            st.execution_model = updated
            self._write_state(rdir, st)
        return {"ok": True, "task_id": st.task_id, "execution_model": updated.to_dict()}

    def get_status(self, task_id: str) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        st = self._read_state(rdir)
        live_hash = compute_content_tree_hash(Path(st.target_dir), st.scope_files)
        return {"ok": True, "state": st.to_dict(), "live_tree_hash": live_hash, "drifted": bool(st.verified_tree_hash and st.verified_tree_hash != live_hash)}

    def get_summary(self, task_id: str) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        spath = rdir / "summary.json"
        if not spath.is_file():
            return {"ok": False, "error": "SUMMARY_NOT_FOUND"}
        return {"ok": True, "summary": _read_json_regular(spath)}

    def get_memory_delta(self, task_id: str) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        dpath = rdir / "code_memory_delta.json"
        if not dpath.is_file():
            return {"ok": False, "error": "MEMORY_DELTA_NOT_FOUND"}
        return {"ok": True, "memory_delta": _read_json_regular(dpath)}

    def get_audit_cache_status(self, task_id: str) -> Dict[str, Any]:
        return get_audit_cache_status(self.run_dir(task_id))

    def get_context_pack(
        self, task_id: str, *, active_guard_ids: Optional[set[str]] = None, audit_read: bool = False,
        principal: str = "runtime", model_family: str = "unknown",
    ) -> Dict[str, Any]:
        rdir = self.run_dir(task_id)
        st = self._read_state(rdir)
        delta_doc = _read_json_regular(rdir / "code_memory_delta.json") if (rdir / "code_memory_delta.json").is_file() else None
        pack = build_task_context_pack(
            task_id=st.task_id, risk_tier=st.risk_tier, target_dir=st.target_dir,
            scope_files=st.scope_files, active_guard_ids=active_guard_ids,
            current_scope=st.platform, memory_delta=delta_doc, run_dir=rdir,
        )
        if audit_read:
            record_pack_read_audit(
                rdir, pack_sha256=pack["pack_sha256"], principal=principal,
                model_family=model_family, attempt_id=st.attempts[-1] if st.attempts else "",
            )
        return {"ok": True, "context_pack": pack}

    def collect_metrics(self, *, pubkey_hex: Optional[str] = None, hmac_key: Optional[bytes] = None) -> Dict[str, Any]:
        total = delivered = cheap_started = cheap_passed = locked_high = xfam_verified = invalid_receipts = 0
        if self.runs_root.is_dir():
            for d in sorted(self.runs_root.iterdir()):
                if not d.is_dir() or d.is_symlink() or not (d / "state.json").is_file():
                    continue
                total += 1
                st = self._read_state(d)
                if st.stage == "DELIVERED":
                    delivered += 1
                if st.started_lane == EscalationLane.CHEAP_FAST:
                    cheap_started += 1
                    model = st.execution_model
                    if (
                        st.stage == "DELIVERED"
                        and model is not None
                        and model.lane == EscalationLane.CHEAP_FAST
                        and not model.escalation_reasons
                    ):
                        cheap_passed += 1
                if st.started_lane == EscalationLane.HIGH_FRONTIER:
                    locked_high += 1
                rfile = d / "cross_family_receipt.json"
                if rfile.is_file() and not rfile.is_symlink():
                    try:
                        rdoc = _read_json_regular(rfile)
                        head_doc = get_audit_cache_status(d)
                        v1_ok = verify_cross_family_receipt(rdoc, st.task_id, st.verified_tree_hash, pubkey_hex=pubkey_hex, hmac_key=hmac_key)
                        exp_key = str(head_doc.get("latest_audit_key") or "") if head_doc.get("has_head") else ""
                        v2_ok = bool(exp_key) and verify_cross_family_receipt_v2(
                            rdoc, expected_task_id=st.task_id, expected_tree_hash=st.verified_tree_hash,
                            expected_audit_key=exp_key, pubkey_hex=pubkey_hex, hmac_key=hmac_key,
                        )
                        if v1_ok or v2_ok:
                            xfam_verified += 1
                    except (ValueError, KeyError, json.JSONDecodeError):
                        invalid_receipts += 1
        rate = round((cheap_passed / cheap_started) * 100.0, 2) if cheap_started else 0.0
        return {
            "ok": True,
            "schema": FLOW_METRICS_SCHEMA,
            "total_runs": total,
            "delivered_count": delivered,
            "cheap_started_count": cheap_started,
            "cheap_pass_count": cheap_passed,
            "cheap_pass_rate_pct": rate,
            "locked_high_count": locked_high,
            "cross_family_verified_count": xfam_verified,
            "invalid_receipt_count": invalid_receipts,
        }
