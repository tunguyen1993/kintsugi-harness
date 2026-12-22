"""CLI subcommands for `kintsugi flow ...` (`Kintsugi Harness v4.6.0`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional

from kintsugi.crypto_ed25519 import Ed25519Keypair
from kintsugi.flow.engine import FlowEngine
from kintsugi.flow.guards import parse_exec_argv_spec, sign_cross_family_receipt


def register_flow_parsers(sub: Any) -> None:
    p_flow = sub.add_parser("flow", help="FlowEngine 4.6 deterministic workflow, RAG, focus, risk gates & verified adaptation")
    fsub = p_flow.add_subparsers(dest="flow_action", required=True)

    p_in = fsub.add_parser("init", help="Initialize a Code/PR workflow task")
    p_in.add_argument("--workspace", default=".")
    p_in.add_argument("--task-id", required=True)
    p_in.add_argument("--title", required=True)
    p_in.add_argument("--target-dir", required=True)
    p_in.add_argument("--scope-files", required=True, help="Comma-separated relative file paths")
    p_in.add_argument("--deliverables", default="")
    p_in.add_argument("--platform", default="general")
    p_in.add_argument("--protected", action="store_true")

    p_gt = fsub.add_parser("gate", help="Run fast 0-LLM gate checks + optional --exec-argv")
    p_gt.add_argument("--workspace", default=".")
    p_gt.add_argument("--task-id", required=True)
    p_gt.add_argument("--exec-argv", action="append", default=[])
    p_gt.add_argument("--public", action="store_true")

    p_vf = fsub.add_parser("verify", help="Verify authored criteria, deliverables & runtime command")
    p_vf.add_argument("--workspace", default=".")
    p_vf.add_argument("--task-id", required=True)
    p_vf.add_argument("--exec-argv", action="append", default=[])
    p_vf.add_argument("--execution-evidence", default=None)
    p_vf.add_argument("--public", action="store_true")

    p_dl = fsub.add_parser("deliver", help="Enforce M1..M8 closure and write handoff.json")
    p_dl.add_argument("--workspace", default=".")
    p_dl.add_argument("--task-id", required=True)
    p_dl.add_argument("--receipt", default=None)
    p_dl.add_argument("--pubkey-hex", default=None)
    p_dl.add_argument("--summary", default="")
    p_dl.add_argument("--reuse-audit", action="store_true")
    p_dl.add_argument("--expected-audit-key", default="")
    p_dl.add_argument("--public", action="store_true")

    p_qk = fsub.add_parser("quick", help="Single-call fast path locked to non-protected T1 docs/configs")
    p_qk.add_argument("--workspace", default=".")
    p_qk.add_argument("--task-id", required=True)
    p_qk.add_argument("--title", required=True)
    p_qk.add_argument("--target-dir", required=True)
    p_qk.add_argument("--scope-files", required=True)
    p_qk.add_argument("--exec-argv", action="append", required=True)
    p_qk.add_argument("--deliverables", default="")
    p_qk.add_argument("--summary", default="")

    p_vh = fsub.add_parser("verify-handoff", help="Verify DELIVERED handoff.json or speed-race leak scan")
    p_vh.add_argument("--workspace", default=".")
    p_vh.add_argument("--task-id", default="")
    p_vh.add_argument("--handoff", default="")
    p_vh.add_argument("--deliverable", action="append", default=[])
    p_vh.add_argument("--expected-platform", default="")
    p_vh.add_argument("--require-cross-family", action="store_true")
    p_vh.add_argument("--leak-check-only", action="store_true")
    p_vh.add_argument("--speed-race", action="store_true")
    p_vh.add_argument("--internal", action="store_true")
    p_vh.add_argument("--audit-read", action="store_true")
    p_vh.add_argument("--pubkey-hex", default=None)

    p_rt = fsub.add_parser("route", help="Evaluate monotonic escalation lane")
    p_rt.add_argument("--workspace", default=".")
    p_rt.add_argument("--task-id", required=True)
    p_rt.add_argument("--failed", action="store_true")
    p_rt.add_argument("--failure-kind", default="")
    p_rt.add_argument("--changed-files", type=int, default=0)
    p_rt.add_argument("--changed-loc", type=int, default=0)
    p_rt.add_argument("--force-high", action="store_true")
    p_rt.add_argument("--force-apex", action="store_true")

    p_st = fsub.add_parser("status", help="Show live state and content tree drift")
    p_st.add_argument("--workspace", default=".")
    p_st.add_argument("--task-id", required=True)
    p_st.add_argument("--brief", action="store_true")

    p_mt = fsub.add_parser("metrics", help="Aggregate 0-LLM FlowEngine telemetry")
    p_mt.add_argument("--workspace", default=".")
    p_mt.add_argument("--pubkey-hex", default=None)
    p_mt.add_argument("--brief", action="store_true")

    for cname, chelp in (
        ("summary", "Show failure-first ManifestSummary/1"),
        ("memory-delta", "Show source-bound CodeMemoryDelta/1"),
        ("audit-cache", "Show monotonic CrossFamilyReceipt/2 audit cache status"),
    ):
        pc = fsub.add_parser(cname, help=chelp)
        pc.add_argument("--workspace", default=".")
        pc.add_argument("--task-id", required=True)

    p_ctx = fsub.add_parser("context", help="Build tier-budgeted TaskContextPack/1")
    p_ctx.add_argument("--workspace", default=".")
    p_ctx.add_argument("--task-id", required=True)
    p_ctx.add_argument("--audit-read", action="store_true")
    p_ctx.add_argument("--format", choices=("json",), default="json")

    p_sr = fsub.add_parser("sign-receipt", help="Sign a Cross-Family Ed25519 audit receipt")
    p_sr.add_argument("--task-id", required=True)
    p_sr.add_argument("--tree-hash", required=True)
    p_sr.add_argument("--implementer", required=True)
    p_sr.add_argument("--auditor", required=True)
    p_sr.add_argument("--seed-hex", required=True)
    p_sr.add_argument("--out", required=True)

    p_rr = fsub.add_parser("rag-refresh", help="Refresh pointer-only multi-repo DocumentRAG/1 catalog")
    p_rr.add_argument("--cache", required=True)
    p_rr.add_argument("--repo", action="append", required=True, help="name=path")
    p_rr.add_argument("--max-docs", type=int, default=360)

    p_rs = fsub.add_parser("rag-select", help="Select pointer-only DOC-* refs without snippets")
    p_rs.add_argument("--cache", required=True)
    p_rs.add_argument("--query", required=True)
    p_rs.add_argument("--tier", default="T2")
    p_rs.add_argument("--repo-filter", default=None)

    p_rl = fsub.add_parser("rag-lookup", help="Fail-closed DOC-* lookup with SHA check")
    p_rl.add_argument("--cache", required=True)
    p_rl.add_argument("--doc-id", required=True)
    p_rl.add_argument("--repo", action="append", required=True, help="name=path")
    p_rl.add_argument("--brief", action="store_true")

    p_fc = fsub.add_parser("focus", help="Build compact multi-language CodeFocus/1 outline")
    p_fc.add_argument("--target-dir", required=True)
    p_fc.add_argument("--files", required=True)
    p_fc.add_argument("--max-symbols", type=int, default=40)

    p_cd = fsub.add_parser("compress-diag", help="Compress diagnostic log file into ZeroTokenDiag/1")
    p_cd.add_argument("--file", required=True)
    p_cd.add_argument("--passed", action="store_true")

    p_rv = fsub.add_parser("review-snapshot", help="Project task JSON into compact ReviewTaskSnapshot/1")
    p_rv.add_argument("--file", required=True)

    for gname, ghelp in (("blindspot", "Score unified diff into BlindSpotScore/1"), ("cyber-gate", "Scan diff across 5 security surfaces"), ("log-hygiene", "Scan diff for operational boundaries and sensitive logs")):
        pg = fsub.add_parser(gname, help=ghelp)
        pg.add_argument("--diff-file", required=True)
        if gname == "blindspot":
            pg.add_argument("--guard-paths", default="")
        elif gname == "cyber-gate":
            pg.add_argument("--justifications", default="")

    p_cp = fsub.add_parser("coverage-plan", help="Lock SHA-256-bound RuntimeCaseCoverage/1 plan")
    p_cp.add_argument("--file", required=True)
    p_cv = fsub.add_parser("coverage-verify", help="Verify results JSON against locked coverage plan")
    p_cv.add_argument("--plan", required=True)
    p_cv.add_argument("--results", required=True)

    p_pa = fsub.add_parser("patch-audit", help="Audit .patch + optional PR body for leaks/binary patches")
    p_pa.add_argument("--patch", required=True)
    p_pa.add_argument("--pr-body", default="")

    p_tp = fsub.add_parser("trial-plan", help="Build a SHA-256-locked HarnessTrialPlan/1 DAG")
    p_tp.add_argument("--spec", required=True)
    p_tp.add_argument("--inv-patches", default="")
    p_tp.add_argument("--dom-patches", default="")
    p_tp.add_argument("--compose-patches", default="")

    p_tc = fsub.add_parser("trial-check", help="Verify HarnessTrialLedger/1 against HarnessTrialPlan/1")
    p_tc.add_argument("--plan", required=True)
    p_tc.add_argument("--ledger", required=True)

    p_cc = fsub.add_parser("candidate-check", help="Verify CandidateEvidence/1 against HarnessTrialPlan/1")
    p_cc.add_argument("--evidence", required=True)
    p_cc.add_argument("--plan", required=True)
    p_cc.add_argument("--no-sandbox", action="store_true")
    p_cc.add_argument("--expected-baseline-tree", default="")
    p_cc.add_argument("--expected-criteria", default="")
    p_cc.add_argument("--expected-coverage", default="")
    p_cc.add_argument("--bundle", default="")
    p_cc.add_argument("--workspace-root", default="")
    p_cc.add_argument("--trust-dir", default="")

    p_cs = fsub.add_parser("candidate-select", help="Select ADOPT, KEEP_BASE, or ABSTAIN from verified evidence")
    p_cs.add_argument("--baseline", required=True)
    p_cs.add_argument("--candidates", required=True)
    p_cs.add_argument("--plan", required=True)
    p_cs.add_argument("--no-sandbox", action="store_true")
    p_cs.add_argument("--min-cost-savings-pct", type=float, default=5.0)
    p_cs.add_argument("--mode", default=None)

    p_ad = fsub.add_parser("adapt", help="Run zero-LLM bounded harness adaptation loop")
    p_ad.add_argument("--spec", required=True)
    p_ad.add_argument("--demo-adapter", action="store_true", help="Explicitly select offline DeterministicTrialAdapter")
    p_ad.add_argument("--inv-proposals", default="")
    p_ad.add_argument("--dom-proposals", default="")
    p_ad.add_argument("--experience-store", default="")
    p_ad.add_argument("--task-order", type=int, default=1)
    p_ad.add_argument("--tier", default="T2")
    p_ad.add_argument("--no-entry", action="store_true")
    p_ad.add_argument("--min-cost-savings-pct", type=float, default=5.0)
    p_ad.add_argument("--measurement-sha256", default="")
    p_ad.add_argument("--coverage-plan-sha256", default="")
    p_ad.add_argument("--ablation-verified", action="store_true")
    p_ad.add_argument("--now-utc", default="")

    p_es = fsub.add_parser("experience-select", help="Select domain-isolated SHADOW experiences")
    p_es.add_argument("--store", required=True)
    p_es.add_argument("--domain", required=True)
    p_es.add_argument("--max-task-order", type=int, default=None)
    p_es.add_argument("--tier", default="T2")
    p_es.add_argument("--now-utc", default="")
    p_es.add_argument("--exclude-confounded", action="store_true")

    p_dm = fsub.add_parser("adapt-demo", help="Run offline deterministic two-task adaptation demo")
    p_dm.add_argument("--work-dir", default="")


def _split_csv(raw: str) -> List[str]:
    return [x.strip() for x in str(raw or "").split(",") if x.strip()]


def _parse_repo_map(raw_items: List[str]) -> dict:
    out = {}
    for raw in raw_items:
        if "=" not in raw:
            raise ValueError(f"INVALID_REPO_SPEC:{raw}")
        k, v = raw.split("=", 1)
        k_s, v_s = k.strip(), v.strip()
        if not k_s or not v_s:
            raise ValueError(f"INVALID_REPO_SPEC:{raw}")
        out[k_s] = v_s
    return out


def _read_text_regular(path_str: str) -> str:
    p = Path(path_str)
    if p.is_symlink() or not p.is_file():
        raise FileNotFoundError(f"MISSING_OR_SYMLINK_FILE:{p}")
    return p.read_text(encoding="utf-8", errors="replace")


def _handle_v45_cli(act: str, args: Any) -> Optional[dict]:
    if act == "rag-refresh":
        from kintsugi.flow.document_rag import refresh_document_rag
        return refresh_document_rag(args.cache, _parse_repo_map(args.repo), max_docs=args.max_docs)
    if act == "rag-select":
        from kintsugi.flow.document_rag import select_relevant_documents
        rf = None if args.repo_filter is None else _split_csv(args.repo_filter)
        docs = select_relevant_documents(args.cache, args.query, risk_tier=args.tier, repo_filter=rf)
        return {"ok": True, "pointers": docs, "count": len(docs)}
    if act == "rag-lookup":
        from kintsugi.flow.document_rag import lookup_document_by_id
        return lookup_document_by_id(args.cache, args.doc_id, _parse_repo_map(args.repo), brief=bool(args.brief))
    if act == "focus":
        from kintsugi.flow.zero_token_diag import focus_code_outline
        return {"ok": True, **focus_code_outline(args.target_dir, _split_csv(args.files), max_symbols=args.max_symbols)}
    if act == "compress-diag":
        from kintsugi.flow.zero_token_diag import compress_diagnostic_output
        return {"ok": True, **compress_diagnostic_output(_read_text_regular(args.file), passed=bool(args.passed))}
    if act == "review-snapshot":
        from kintsugi.flow.review_snapshot import build_review_task_snapshot
        return {"ok": True, "snapshot": build_review_task_snapshot(json.loads(_read_text_regular(args.file)))}
    if act == "blindspot":
        from kintsugi.flow.risk_gates import evaluate_blindspot_score
        return {"ok": True, **evaluate_blindspot_score(_read_text_regular(args.diff_file), guard_paths=_split_csv(args.guard_paths))}
    if act == "cyber-gate":
        from kintsugi.flow.risk_gates import scan_diff_cybersecurity
        just = json.loads(_read_text_regular(args.justifications)) if args.justifications else None
        return scan_diff_cybersecurity(_read_text_regular(args.diff_file), justifications=just)
    if act == "log-hygiene":
        from kintsugi.flow.risk_gates import scan_diff_log_hygiene
        return scan_diff_log_hygiene(_read_text_regular(args.diff_file))
    if act == "coverage-plan":
        from kintsugi.flow.red_and_coverage import plan_runtime_case_coverage
        raw = json.loads(_read_text_regular(args.file))
        return {"ok": True, "plan": plan_runtime_case_coverage(raw["task_id"], raw.get("risk_tier", "T2"), raw["cases"], diff_text=raw.get("diff_text", ""))}
    if act == "coverage-verify":
        from kintsugi.flow.red_and_coverage import verify_runtime_case_coverage
        plan_raw = json.loads(_read_text_regular(args.plan))
        plan_doc = plan_raw["plan"] if isinstance(plan_raw, dict) and isinstance(plan_raw.get("plan"), dict) else plan_raw
        return verify_runtime_case_coverage(plan_doc, json.loads(_read_text_regular(args.results)))
    if act == "patch-audit":
        from kintsugi.flow.patch_preflight import audit_patch_bundle
        pr_txt = _read_text_regular(args.pr_body) if args.pr_body else ""
        return audit_patch_bundle(_read_text_regular(args.patch), pr_body=pr_txt)
    return None


def _handle_v46_cli(act: str, args: Any) -> Optional[dict]:
    if act == "trial-plan":
        from kintsugi.flow.trial_plan import build_trial_plan
        spec_raw = json.loads(_read_text_regular(args.spec))
        inv_p = json.loads(_read_text_regular(args.inv_patches)) if args.inv_patches else ()
        dom_p = json.loads(_read_text_regular(args.dom_patches)) if args.dom_patches else ()
        comp_p = json.loads(_read_text_regular(args.compose_patches)) if args.compose_patches else ()
        plan_doc = build_trial_plan(spec_raw, inv_patches=inv_p, dom_patches=dom_p, compose_patches=comp_p)
        return {"ok": True, **plan_doc}
    if act == "trial-check":
        from kintsugi.flow.trial_ledger import verify_trial_ledger
        plan_doc = json.loads(_read_text_regular(args.plan))
        ledger_doc = json.loads(_read_text_regular(args.ledger))
        return verify_trial_ledger(plan_doc, ledger_doc)
    if act == "candidate-check":
        from kintsugi.flow.candidate_evidence import verify_candidate_evidence
        ev_doc = json.loads(_read_text_regular(args.evidence))
        plan_doc = json.loads(_read_text_regular(args.plan))
        if bool(args.no_sandbox) and isinstance(plan_doc, dict) and (plan_doc.get("spec") or {}).get("sandbox_required") is True:
            raise ValueError("SANDBOX_OVERRIDE_FORBIDDEN_BY_PLAN")
        return verify_candidate_evidence(
            ev_doc, plan=plan_doc,
            expected_baseline_tree_sha256=args.expected_baseline_tree,
            expected_criteria_sha256=args.expected_criteria,
            expected_coverage_plan_sha256=args.expected_coverage,
            bundle_path=args.bundle or None,
            workspace_root=args.workspace_root or None,
            trust_dir=args.trust_dir or None,
            require_sandbox=not bool(args.no_sandbox),
        )
    if act == "candidate-select":
        from kintsugi.flow.candidate_selection import select_candidate
        base_doc = json.loads(_read_text_regular(args.baseline))
        cands_raw = json.loads(_read_text_regular(args.candidates))
        if not isinstance(cands_raw, list):
            raise ValueError("INVALID_CANDIDATES_LIST")
        plan_doc = json.loads(_read_text_regular(args.plan))
        if bool(args.no_sandbox) and isinstance(plan_doc, dict) and (plan_doc.get("spec") or {}).get("sandbox_required") is True:
            raise ValueError("SANDBOX_OVERRIDE_FORBIDDEN_BY_PLAN")
        plan_mode = str(plan_doc.get("mode") or "parallel") if isinstance(plan_doc, dict) else "parallel"
        if args.mode is not None and str(args.mode) != plan_mode:
            raise ValueError("SELECTION_MODE_MISMATCH_WITH_PLAN")
        return select_candidate(
            base_doc, cands_raw, plan=plan_doc,
            require_sandbox=not bool(args.no_sandbox),
            min_cost_savings_pct=float(args.min_cost_savings_pct),
            mode=plan_mode,
        )
    if act == "adapt":
        from kintsugi.flow.adaptation import run_adaptation
        from kintsugi.flow.adaptation_demo import DeterministicTrialAdapter
        if not bool(args.demo_adapter):
            raise ValueError("ADAPTER_REQUIRED:pass --demo-adapter for offline execution")
        spec_raw = json.loads(_read_text_regular(args.spec))
        inv_p = json.loads(_read_text_regular(args.inv_proposals)) if args.inv_proposals else ()
        dom_p = json.loads(_read_text_regular(args.dom_proposals)) if args.dom_proposals else ()
        res = run_adaptation(
            spec_raw, DeterministicTrialAdapter(), inv_proposals=inv_p, dom_proposals=dom_p,
            experience_store_path=args.experience_store or None, task_order=int(args.task_order),
            risk_tier=str(args.tier), no_entry=bool(args.no_entry),
            min_cost_savings_pct=float(args.min_cost_savings_pct),
            measurement_sha256=args.measurement_sha256, coverage_plan_sha256=args.coverage_plan_sha256,
            ablation_verified=bool(args.ablation_verified), now_utc=args.now_utc or None,
        )
        return {**res, "adapter_mode": "deterministic_demo"}
    if act == "experience-select":
        from kintsugi.flow.experience_store import select_experiences
        items = select_experiences(
            args.store, domain=args.domain, max_task_order=args.max_task_order,
            risk_tier=str(args.tier), now_utc=args.now_utc or None,
            include_confounded=not bool(args.exclude_confounded),
        )
        return {"ok": True, "domain": str(args.domain).strip().lower(), "count": len(items), "experiences": items}
    if act == "adapt-demo":
        from kintsugi.flow.adaptation_demo import run_adaptation_demo
        return run_adaptation_demo(work_dir=args.work_dir or None)
    return None


def handle_flow_cli(args: Any) -> Optional[int]:
    if getattr(args, "command", None) != "flow":
        return None
    act = args.flow_action
    try:
        v46_rep = _handle_v46_cli(act, args)
        if v46_rep is not None:
            print(json.dumps(v46_rep, indent=2, ensure_ascii=False))
            return 0 if v46_rep.get("ok") else 1
        v45_rep = _handle_v45_cli(act, args)
        if v45_rep is not None:
            print(json.dumps(v45_rep, indent=2, ensure_ascii=False))
            return 0 if v45_rep.get("ok") else 1
        if act == "sign-receipt":
            kp = Ed25519Keypair.from_seed(bytes.fromhex(args.seed_hex.strip()))
            doc = sign_cross_family_receipt(
                args.task_id, args.tree_hash, args.implementer, args.auditor, "PASS", ed25519_keypair=kp
            )
            out_p = Path(args.out)
            if out_p.is_symlink():
                raise PermissionError(f"SYMLINK_WRITE_FORBIDDEN:{out_p}")
            out_p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps({"ok": True, "receipt": doc}, indent=2))
            return 0

        eng = FlowEngine(args.workspace)
        if act == "init":
            rep = eng.init_task(
                args.task_id, args.title, args.target_dir, _split_csv(args.scope_files),
                deliverables=_split_csv(args.deliverables), platform=args.platform, protected_scope=bool(args.protected),
            )
        elif act == "gate":
            argvs = [parse_exec_argv_spec(x) for x in args.exec_argv]
            rep = eng.run_gate(args.task_id, exec_argvs=argvs, public_external=bool(args.public))
        elif act == "verify":
            argvs = [parse_exec_argv_spec(x) for x in args.exec_argv]
            rep = eng.run_verify(
                args.task_id, exec_argvs=argvs, public_external=bool(args.public),
                execution_evidence_path=args.execution_evidence,
            )
        elif act == "deliver":
            rep = eng.run_deliver(
                args.task_id, receipt_path=args.receipt, pubkey_hex=args.pubkey_hex,
                summary=args.summary, public_external=bool(args.public),
                reuse_audit=bool(args.reuse_audit), expected_audit_key=args.expected_audit_key,
            )
        elif act == "quick":
            argvs = [parse_exec_argv_spec(x) for x in args.exec_argv]
            rep = eng.run_quick(
                args.task_id, args.title, args.target_dir, _split_csv(args.scope_files), argvs,
                deliverables=_split_csv(args.deliverables), summary=args.summary,
            )
        elif act == "verify-handoff":
            rep = eng.verify_handoff(
                task_id=args.task_id, handoff_path=args.handoff, deliverables=args.deliverable,
                expected_platform=args.expected_platform, require_cross_family=bool(args.require_cross_family),
                leak_check_only=bool(args.leak_check_only), speed_race=bool(args.speed_race),
                public_external=not bool(args.internal), pubkey_hex=args.pubkey_hex,
                audit_read=bool(args.audit_read),
            )
        elif act == "route":
            rep = eng.evaluate_route(
                args.task_id, failed=bool(args.failed), failure_kind=args.failure_kind,
                changed_files=args.changed_files, changed_loc=args.changed_loc,
                force_high=bool(args.force_high), force_apex=bool(args.force_apex),
            )
        elif act == "status":
            rep = eng.get_status(args.task_id)
            if bool(getattr(args, "brief", False)):
                from kintsugi.flow.zero_token_diag import format_status_brief
                rep = format_status_brief(rep)
        elif act == "metrics":
            rep = eng.collect_metrics(pubkey_hex=args.pubkey_hex)
            if bool(getattr(args, "brief", False)):
                from kintsugi.flow.zero_token_diag import format_metrics_brief
                rep = format_metrics_brief(rep)
        elif act == "summary":
            rep = eng.get_summary(args.task_id)
        elif act == "memory-delta":
            rep = eng.get_memory_delta(args.task_id)
        elif act == "audit-cache":
            rep = eng.get_audit_cache_status(args.task_id)
        elif act == "context":
            rep = eng.get_context_pack(args.task_id, audit_read=bool(args.audit_read))
        else:
            return None
        if not rep.get("ok"):
            from kintsugi.runtime.review_sanitizer import defang_control_tokens

            def _clean_diag(val: Any) -> Any:
                if isinstance(val, str):
                    return defang_control_tokens(val)[:300]
                if isinstance(val, list):
                    return [_clean_diag(x) for x in val]
                if isinstance(val, dict):
                    return {defang_control_tokens(str(k)): _clean_diag(v) for k, v in val.items()}
                return val

            rep = dict(rep)
            for dk in ("error", "issues"):
                if dk in rep:
                    rep[dk] = _clean_diag(rep[dk])
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1
    except Exception as exc:
        from kintsugi.runtime.review_sanitizer import defang_control_tokens

        print(json.dumps({"ok": False, "error": defang_control_tokens(str(exc))[:300]}))
        return 2
