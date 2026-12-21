"""CLI subcommands for `kintsugi flow ...` (`Kintsugi Harness v4.4.0`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional

from kintsugi.crypto_ed25519 import Ed25519Keypair
from kintsugi.flow.engine import FlowEngine
from kintsugi.flow.guards import parse_exec_argv_spec, sign_cross_family_receipt


def register_flow_parsers(sub: Any) -> None:
    p_flow = sub.add_parser("flow", help="FlowEngine 4.4 deterministic workflow (init | gate | verify | deliver | quick | verify-handoff | route | status | metrics | summary | memory-delta | audit-cache | context | sign-receipt)")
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

    p_mt = fsub.add_parser("metrics", help="Aggregate 0-LLM FlowEngine telemetry")
    p_mt.add_argument("--workspace", default=".")
    p_mt.add_argument("--pubkey-hex", default=None)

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


def _split_csv(raw: str) -> List[str]:
    return [x.strip() for x in str(raw or "").split(",") if x.strip()]


def handle_flow_cli(args: Any) -> Optional[int]:
    if getattr(args, "command", None) != "flow":
        return None
    act = args.flow_action
    try:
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
        elif act == "metrics":
            rep = eng.collect_metrics(pubkey_hex=args.pubkey_hex)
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
