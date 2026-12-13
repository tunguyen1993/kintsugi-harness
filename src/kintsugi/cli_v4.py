"""Kintsugi v4.0/v4.1/v4.2 Runtime, Evolution & Verification CLI Handlers (`kintsugi.cli_v4`).

Extracted from `cli.py` under Software Garden rules to keep `cli.py` modular and below baseline LOC.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Optional


def _default_trust_dir(explicit: Optional[str]) -> Path:
    return Path(
        explicit
        or os.environ.get("KINTSUGI_TRUST_DIR")
        or (Path.home() / ".config" / "kintsugi" / "trust")
    )


def register_v4_parsers(sub: Any) -> None:
    """Register Kintsugi v4.0 (`gate`, `verify-receipts`, `replay`, `verify-scars`), v4.1 (`evo`, `bench`), and v4.2 (`garden-check`, `verify`, `verify-replay`) parsers."""
    p_gate = sub.add_parser("gate", help="Kintsugi v4.0 runtime gate (hook | mcp | write | boundary-check)")
    gate_sub = p_gate.add_subparsers(dest="gate_action", required=True)
    p_gh = gate_sub.add_parser("hook", help="Evaluate PreToolUse JSON on stdin (host-prompt-safe)")
    p_gh.add_argument("--ledger", default=".kintsugi/scars.json", help="Path to scars.json")
    p_gh.add_argument("--block-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    p_gh.add_argument("--workspace", default=None, help="Trusted workspace root")

    p_gm = gate_sub.add_parser("mcp", help="Run JSON-RPC stdio gate proxy wrapping an MCP server command")
    p_gm.add_argument("--ledger", default=".kintsugi/scars.json", help="Path to scars.json")
    p_gm.add_argument("--workspace", default=".", help="Trusted workspace root")
    p_gm.add_argument("--allow-tool", action="append", default=None, help="Allowed MCP tool name (repeatable)")
    p_gm.add_argument("--deny-tool", action="append", default=None, help="Denied MCP tool name (repeatable)")
    p_gm.add_argument("--journal", default=None, help="Optional Ed25519 SignedActionReceipt .jsonl output path")
    p_gm.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Upstream MCP server command (after --)")

    p_gw = gate_sub.add_parser("write", help="Execute a transactional brokered workspace.write")
    p_gw.add_argument("--op-id", required=True, help="Idempotent operation ID")
    p_gw.add_argument("--path", required=True, help="Workspace-relative target file path")
    p_gw.add_argument("--content", default=None, help="UTF-8 content to stage and commit")
    p_gw.add_argument("--input-file", default=None, help="Path to file containing candidate bytes")
    p_gw.add_argument("--workspace", default=".", help="Workspace root directory")
    p_gw.add_argument("--allow-prefix", action="append", default=None, help="Allowed relative write prefix")
    p_gw.add_argument("--journal", default=".kintsugi/action_receipts.jsonl", help="Receipt journal path")
    p_gw.add_argument("--ledger", default=".kintsugi/scars.json", help="Path to scars.json")
    p_gw.add_argument("--advisory", action="store_true", help="Mark enforcement_mode='advisory' if direct shell write is not revoked")
    p_bc = gate_sub.add_parser("boundary-check", help="Verify Kintsugi v4.0 Core vs Ecosystem pack import boundary & LOC budget")
    p_bc.add_argument("--workspace", default=None, help="Optional workspace root containing src/kintsugi")

    p_vr = sub.add_parser("verify-receipts", help="Offline verify Ed25519 SignedActionReceipt chain and optionally export in-toto Statement v1")
    p_vr.add_argument("journal", help="Path to action_receipts.jsonl")
    p_vr.add_argument("--public-key-hex", default=None, help="Trusted 64-hex Ed25519 public key")
    p_vr.add_argument("--export-intoto", default=None, help="Output file path for in-toto Statement v1 JSON")
    p_vr.add_argument("--subject-name", default="workspace", help="in-toto subject name")
    p_vr.add_argument("--subject-sha256", default=None, help="in-toto subject sha256 digest")

    p_rp = sub.add_parser("replay", help="Deterministically replay captured gate decisions offline with zero side effects")
    p_rp.add_argument("journal", help="Path to action_receipts.jsonl")
    p_rp.add_argument("--ledger", default=".kintsugi/scars.json", help="Candidate scars.json policy path")
    p_rp.add_argument("--block-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    p_rp.add_argument("--public-key-hex", default=None, help="Trusted 64-hex Ed25519 public key")

    p_vs = sub.add_parser("verify-scars", help="Verify executable fail-before/pass-after scar fixtures & benign holdout FP rate")
    p_vs.add_argument("--ledger", default=".kintsugi/scars.json", help="Path to scars.json")
    p_vs.add_argument("--starter-only", action="store_true", help="Verify starter pack scars only")

    p_evo = sub.add_parser("evo", help="Kintsugi v4.1 closed-loop self-evolution (run | rollback | status)")
    evo_sub = p_evo.add_subparsers(dest="evo_action", required=True)
    p_er = evo_sub.add_parser("run", help="Run 0-LLM closed-loop evolution cycle -> Ed25519 PolicyGeneration/1")
    p_er.add_argument("--workspace", default=".", help="Workspace root")
    p_er.add_argument("--trust-dir", default=None, help="Out-of-workspace Ed25519 trust directory")
    p_er.add_argument("--seed", type=int, default=42, help="Deterministic seed")
    p_er.add_argument("--journal", default=None, help="Optional SignedActionReceipt journal path")
    p_er.add_argument("--json", action="store_true", help="Emit raw JSON report")

    p_erb = evo_sub.add_parser("rollback", help="Monotonic rollback (issues gen+1 carrying target generation)")
    p_erb.add_argument("--to", type=int, required=True, help="Target generation number")
    p_erb.add_argument("--workspace", default=".", help="Workspace root")
    p_erb.add_argument("--trust-dir", default=None, help="Out-of-workspace Ed25519 trust directory")

    p_es = evo_sub.add_parser("status", help="Inspect current PolicyGeneration/1 high-water mark and trust root")
    p_es.add_argument("--workspace", default=".", help="Workspace root")
    p_es.add_argument("--trust-dir", default=None, help="Out-of-workspace Ed25519 trust directory")

    p_bn = sub.add_parser("bench", help="Run reproducible 240-scenario Kintsugi-Bench v1.0 (Gen 0 vs Gen 1)")
    p_bn.add_argument("--seed", type=int, default=42, help="Deterministic benchmark seed")
    p_bn.add_argument("--json", action="store_true", help="Emit JSON output")

    # v4.2 Software Garden & VerificationBundle/1
    p_gc = sub.add_parser("garden-check", help="Run v4.2 Software Garden ratchet (file sizes, version parity, import boundaries)")
    p_gc.add_argument("--workspace", default=".", help="Repository root")
    p_gc.add_argument("--baseline", default=None, help="Path to scripts/file_size_ratchet.json")
    p_gc.add_argument("--prev-baseline", default=None, help="Prior ratchet baseline JSON to block pin escalations")
    p_gc.add_argument("--json", action="store_true", help="Emit raw JSON report")

    p_vf = sub.add_parser("verify", help="Execute command (`-- <cmd...>`) for VerificationBundle/1 OR generate/verify compliance audit.proof")
    p_vf.add_argument("--workspace", default=".", help="Workspace root")
    p_vf.add_argument("--trust-dir", default=None, help="Out-of-workspace Ed25519 trust directory")
    p_vf.add_argument("--out", default=None, help="Output JSON bundle path")
    p_vf.add_argument("--artifact", action="append", default=[], help="Workspace-relative artifact path to digest (repeatable)")
    p_vf.add_argument("--timeout", type=int, default=120, help="Command timeout seconds")
    p_vf.add_argument("--policy-gen", default=None, help="Optional policy_generation.json path")
    p_vf.add_argument("--in-toto-out", default=None, help="Optional output path for in-toto Statement v1 JSON")
    p_vf.add_argument("--bypass-flag", action="append", default=[], help="Record explicit bypass flags (causes UNVERIFIED_BYPASS_USED)")
    p_vf.add_argument("--summary", action="store_true", help="Print <=10-line summary instead of JSON")
    p_vf.add_argument("--target", default=None, help="Legacy compliance mode: Python file path to bind into audit.proof")
    p_vf.add_argument("--export-audit", default=None, help="Legacy compliance mode: path to export audit.proof JSON")
    p_vf.add_argument("--verify-proof", default=None, help="Legacy compliance mode: verify an existing audit.proof bundle")
    p_vf.add_argument("--zk-diff", action="store_true", help="Legacy compliance mode: emit @ZK_AST_DIFF/1 proof")
    p_vf.add_argument("--wire", action="store_true", help="Legacy compliance mode: output compact @PROOF_DAG/1 wire")
    p_vf.add_argument("cmd", nargs=argparse.REMAINDER, help="Verification command argv (after --)")

    p_vfr = sub.add_parser("verify-replay", help="Verify signed VerificationBundle/1 signature, diff/artifacts, and independently replay")
    p_vfr.add_argument("bundle", help="Path to VerificationBundle/1 JSON")
    p_vfr.add_argument("--workspace", default=".", help="Workspace root")
    p_vfr.add_argument("--trust-dir", default=None, help="Out-of-workspace Ed25519 trust directory")
    p_vfr.add_argument("--no-exec", action="store_true", help="Verify signature and hashes without re-executing command")
    p_vfr.add_argument("--strict-stdout", action="store_true", help="Require byte-identical stdout SHA-256 on replay")
    p_vfr.add_argument("--timeout", type=int, default=120, help="Replay command timeout seconds")

    from kintsugi.flow.cli_flow import register_flow_parsers
    from kintsugi.flow.cli_review import register_review_parsers

    register_flow_parsers(sub)
    register_review_parsers(sub)


def _handle_gate_cmd(args: Any, load_or_seed_ledger: Callable[[str | Path, str | Path], Any]) -> int:
    act = args.gate_action
    if act == "boundary-check":
        from kintsugi.pack_manifest import verify_core_import_boundary

        src_dir: Optional[Path] = None
        if getattr(args, "workspace", None):
            cand = Path(args.workspace).resolve() / "src" / "kintsugi"
            src_dir = cand if cand.is_dir() else Path(args.workspace).resolve()
        elif Path("src/kintsugi").is_dir():
            src_dir = Path("src/kintsugi").resolve()
        rep = verify_core_import_boundary(src_dir)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep["ok"] else 1
    if act == "hook":
        try:
            from kintsugi.hooks import evaluate_claude_pre_tool_payload
            from kintsugi.models import Severity as _V4Severity

            ws_eff = args.workspace or "."
            ledger = load_or_seed_ledger(args.ledger, ws_eff)
            raw_stdin_full = sys.stdin.read(2 * 1024 * 1024 + 1)
            if len(raw_stdin_full.encode("utf-8")) > 2 * 1024 * 1024:
                raise ValueError("HOOK_STDIN_TOO_LARGE: > 2 MiB")
            raw_stdin = raw_stdin_full.strip()
            if not raw_stdin:
                raise ValueError("EMPTY_HOOK_STDIN: expected JSON object")
            payload = json.loads(raw_stdin)
            if not isinstance(payload, dict):
                raise ValueError(f"Expected PreToolUse JSON object, got {type(payload).__name__}")
            dec = evaluate_claude_pre_tool_payload(
                payload, ledger.all(), block_threshold=_V4Severity(args.block_on), trusted_workspace_root=ws_eff
            )
            print(json.dumps(dec))
        except BaseException as exc:
            reason = f"FAIL-CLOSED HOOK GUARD: {type(exc).__name__}: {str(exc)[:180]}"
            print(
                json.dumps(
                    {
                        "decision": "deny",
                        "reason": reason,
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": reason,
                        },
                    }
                )
            )
        return 0
    if act == "mcp":
        from kintsugi.gate_mcp import McpStdioGateProxy
        from kintsugi.runtime.action_receipts import ActionReceiptJournal

        mcp_cmd = list(args.server_cmd or [])
        if mcp_cmd and mcp_cmd[0] == "--":
            mcp_cmd = mcp_cmd[1:]
        if not mcp_cmd:
            print("[kintsugi gate mcp] Error: server command required after '--'.", file=sys.stderr)
            return 2
        ledger = load_or_seed_ledger(args.ledger, args.workspace)
        journal = ActionReceiptJournal(args.journal) if args.journal else None
        proxy = McpStdioGateProxy(
            ledger.all(),
            workspace_root=args.workspace,
            allowed_tools=args.allow_tool,
            denied_tools=args.deny_tool,
            journal=journal,
        )
        return proxy.run_stdio_proxy(mcp_cmd, cwd=args.workspace)
    if act == "write":
        from kintsugi.runtime.action_receipts import ActionReceiptJournal
        from kintsugi.runtime.workspace_broker import WorkspaceWriteBroker

        if args.input_file:
            raw_bytes = Path(args.input_file).read_bytes()
        elif args.content is not None:
            raw_bytes = args.content.encode("utf-8")
        else:
            print("[kintsugi gate write] Error: --content or --input-file is required.", file=sys.stderr)
            return 2
        ws = Path(args.workspace).resolve()
        ledger = load_or_seed_ledger(args.ledger, ws)
        j_path = Path(args.journal) if Path(args.journal).is_absolute() else (ws / args.journal)
        broker = WorkspaceWriteBroker(
            ws,
            allowed_rel_prefixes=tuple(args.allow_prefix or ()),
            journal=ActionReceiptJournal(j_path),
            scars=ledger.all(),
            direct_shell_write_revoked=not bool(args.advisory),
        )
        res = broker.stage_and_commit(operation_id=args.op_id, rel_path=args.path, content_bytes=raw_bytes)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        return 0 if res.ok else 1
    return 2


def handle_v4_cli_commands(
    args: Any,
    *,
    load_or_seed_ledger: Callable[[str | Path, str | Path], Any],
) -> Optional[int]:
    """Dispatch v4.0/v4.1/v4.2 CLI subcommands cleanly. Returns exit code or `None`."""
    cmd = getattr(args, "command", None)
    if cmd in ("demo", "review"):
        from kintsugi.flow.cli_review import handle_review_cli

        return handle_review_cli(args)
    if cmd == "gate":
        return _handle_gate_cmd(args, load_or_seed_ledger)

    if cmd == "verify-receipts":
        from kintsugi.outbound_dlp import scrub_sensitive_text
        from kintsugi.runtime.action_receipts import export_intoto_statement_v1, verify_receipt_chain
        from kintsugi.shield import assert_not_symlink, atomic_write_text

        def _checked_intoto_out() -> Path:
            out_i = Path(args.export_intoto)
            for p_anc in (out_i, *out_i.parents):
                assert_not_symlink(p_anc)
            out_i_res = out_i.resolve()
            ws_chk = Path(getattr(args, "workspace", ".") or ".").resolve()
            if out_i_res == ws_chk or out_i_res.is_relative_to(ws_chk):
                raise PermissionError(f"UNTRUSTED_INTOTO_OUT: {out_i_res} must reside outside workspace ({ws_chk})")
            return out_i

        if args.export_intoto:
            try:
                _checked_intoto_out()
            except (OSError, PermissionError, ValueError) as exc:
                print(json.dumps({"ok": False, "status": "EXPORT_INTOTO_ERROR", "error": scrub_sensitive_text(str(exc))[0]}))
                return 2

        rep = verify_receipt_chain(args.journal, trusted_public_key_hex=args.public_key_hex)
        if rep.get("ok") and args.export_intoto:
            try:
                subj_sha = args.subject_sha256 or hashlib.sha256(Path(args.journal).read_bytes()).hexdigest()
                stmt = export_intoto_statement_v1(
                    args.journal, subject_name=args.subject_name, subject_sha256=subj_sha, trusted_public_key_hex=args.public_key_hex
                )
                out_i = _checked_intoto_out()
                atomic_write_text(out_i, json.dumps(stmt, indent=2, ensure_ascii=False) + "\n", mode=0o600)
            except (OSError, PermissionError, ValueError, TypeError, AttributeError) as exc:
                print(json.dumps({"ok": False, "status": "EXPORT_INTOTO_ERROR", "error": scrub_sensitive_text(str(exc))[0]}))
                return 2
            rep["intoto_exported"] = str(args.export_intoto)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "replay":
        from kintsugi.models import Severity as _V4Severity
        from kintsugi.runtime.action_receipts import replay_decision_trace

        ledger = load_or_seed_ledger(args.ledger, ".")
        rep = replay_decision_trace(
            args.journal, ledger.all(), block_threshold=_V4Severity(args.block_on), trusted_public_key_hex=args.public_key_hex
        )
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "verify-scars":
        from kintsugi.scar_verifier import verify_scar_fixtures
        from kintsugi.starter_pack import get_starter_scars

        scars = get_starter_scars() if args.starter_only else load_or_seed_ledger(args.ledger, ".").all()
        rep = verify_scar_fixtures(scars)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "evo":
        from kintsugi.evolution.evo_loop import run_evolution_cycle
        from kintsugi.evolution.fast_crucible import _locate_kintsugi_rs
        from kintsugi.evolution.policy_generation import PolicyGenerationManager

        kbin = _locate_kintsugi_rs()
        if kbin is None:
            print(json.dumps({"ok": False, "error": "KINTSUGI_RS_NOT_FOUND"}))
            return 2
        ws = Path(args.workspace).resolve()
        trust_dir = _default_trust_dir(args.trust_dir)
        act = args.evo_action
        if act == "run":
            rep = run_evolution_cycle(
                ws, trust_dir, kintsugi_bin=kbin, seed=args.seed, journal_path=Path(args.journal) if args.journal else None
            )
            print(json.dumps(rep, indent=2, ensure_ascii=False))
            return 0 if rep.get("ok") else 1
        pm = PolicyGenerationManager(ws, trust_dir, kbin)
        rep = pm.rollback_to(args.to) if act == "rollback" else pm.status()
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "bench":
        bench_path = Path(__file__).resolve().parent.parent.parent / "benchmarks" / "kintsugi_bench.py"
        if not bench_path.is_file():
            print(json.dumps({"ok": False, "error": f"Missing benchmark module: {bench_path}"}))
            return 2
        spec = importlib.util.spec_from_file_location("kintsugi_bench", bench_path)
        if spec is None or spec.loader is None:
            print(json.dumps({"ok": False, "error": "BENCH_SPEC_LOAD_FAILED"}))
            return 2
        mod = importlib.util.module_from_spec(spec)
        sys.modules["kintsugi_bench"] = mod
        spec.loader.exec_module(mod)
        rep = mod.run_benchmark(seed=args.seed)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "garden-check":
        from kintsugi.software_garden import run_software_garden_check

        rep = run_software_garden_check(args.workspace, baseline_path=args.baseline, prev_baseline_path=args.prev_baseline)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "verify":
        raw_in = list(args.cmd or [])
        has_cmd_sep = bool(raw_in and raw_in[0] == "--")
        raw_cmd = raw_in[1:] if has_cmd_sep else raw_in
        legacy_mode = any([getattr(args, "target", None), getattr(args, "export_audit", None), getattr(args, "verify_proof", None), getattr(args, "zk_diff", False), getattr(args, "wire", False)])
        if legacy_mode:
            from kintsugi.compliance import SignedComplianceProofExporter, ZeroKnowledgeASTDiffVerifier
            from kintsugi.outbound_dlp import scrub_sensitive_text

            try:
                exporter = SignedComplianceProofExporter()
                t_code = Path(args.target).read_text(encoding="utf-8") if getattr(args, "target", None) else None
                if getattr(args, "verify_proof", None):
                    v_res = exporter.verify_compliance_proof_bundle(json.loads(Path(args.verify_proof).read_text(encoding="utf-8")), expected_patch_code=t_code)
                    print(json.dumps(v_res, indent=2, ensure_ascii=False))
                    return 0 if v_res.get("ok") else 1
                if getattr(args, "zk_diff", False):
                    zk_res = ZeroKnowledgeASTDiffVerifier().build_zk_ast_proof(
                        t_code or "def authenticate_request(account_id, active_sess, otp_elapsed):\n    verify_mfa(account_id)\n    revoke_session(active_sess)\n    check_otp_window(otp_elapsed)\n    return True\n"
                    )
                    print(json.dumps(zk_res, indent=2, ensure_ascii=False))
                    return 0 if zk_res.get("ok") else 1
                out_p = Path(args.export_audit) if getattr(args, "export_audit", None) else None
                cbundle = exporter.generate_compliance_proof_bundle(target_code=t_code, output_path=out_p)
                print(cbundle["wire"] if getattr(args, "wire", False) else json.dumps(cbundle, indent=2, ensure_ascii=False))
                return 0 if cbundle.get("ok") else 1
            except (OSError, PermissionError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, json.JSONDecodeError) as exc:
                print(json.dumps({"ok": False, "status": "LEGACY_VERIFY_ERROR", "error": scrub_sensitive_text(str(exc))[0]}))
                return 2

        from kintsugi.outbound_dlp import scrub_sensitive_text
        from kintsugi.runtime.verification_bundle import (
            ensure_trust_dir_outside_workspace,
            export_verification_intoto_v1,
            format_verification_summary,
            run_and_sign_verification_bundle,
        )

        if not raw_cmd:
            print(json.dumps({"ok": False, "error": "VERIFICATION_COMMAND_REQUIRED: pass command after '--'"}))
            return 2
        def _checked_in_toto_path() -> Path:
            from kintsugi.shield import assert_not_symlink

            out_it = Path(args.in_toto_out)
            for p_anc in (out_it, *out_it.parents):
                assert_not_symlink(p_anc)
            out_it_res = out_it.resolve()
            if out_it_res == ws_res or out_it_res.is_relative_to(ws_res) or out_it_res == trust_dir or out_it_res.is_relative_to(trust_dir):
                raise PermissionError(f"UNTRUSTED_IN_TOTO_OUT_PATH: {out_it_res} must reside outside workspace ({ws_res}) and trust_dir ({trust_dir})")
            return out_it

        try:
            ws_res = Path(args.workspace).resolve()
            trust_dir = ensure_trust_dir_outside_workspace(_default_trust_dir(args.trust_dir), ws_res)
            if args.in_toto_out:
                _checked_in_toto_path()
            bundle = run_and_sign_verification_bundle(
                args.workspace,
                trust_dir,
                raw_cmd,
                artifacts=args.artifact,
                timeout_sec=args.timeout,
                bypass_flags=args.bypass_flag,
                policy_generation_path=args.policy_gen,
                out_path=args.out,
            )
            if args.in_toto_out and bundle.get("ok"):
                from kintsugi.shield import atomic_write_text

                out_it = _checked_in_toto_path()
                stmt = export_verification_intoto_v1(bundle)
                atomic_write_text(out_it, json.dumps(stmt, indent=2, ensure_ascii=False) + "\n", mode=0o600)
        except (OSError, PermissionError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, json.JSONDecodeError) as exc:
            print(json.dumps({"ok": False, "status": "VERIFY_ERROR", "error": scrub_sensitive_text(str(exc))[0]}))
            return 2
        if args.summary:
            print(format_verification_summary(bundle))
        else:
            print(json.dumps(bundle, indent=2, ensure_ascii=False))
        return 0 if bundle.get("ok") else 1

    if cmd == "verify-replay":
        from kintsugi.outbound_dlp import scrub_sensitive_text
        from kintsugi.runtime.verification_bundle import verify_and_replay_bundle

        try:
            trust_dir = _default_trust_dir(args.trust_dir)
            rep = verify_and_replay_bundle(
                args.bundle,
                workspace_root=args.workspace,
                trust_dir=trust_dir,
                re_execute=not bool(args.no_exec),
                require_exact_stdout=bool(getattr(args, "strict_stdout", False)),
                timeout_sec=args.timeout,
            )
        except (OSError, PermissionError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, json.JSONDecodeError) as exc:
            print(json.dumps({"ok": False, "status": "VERIFY_REPLAY_ERROR", "error": scrub_sensitive_text(str(exc))[0]}))
            return 2
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep.get("ok") else 1

    if cmd == "flow":
        from kintsugi.flow.cli_flow import handle_flow_cli

        return handle_flow_cli(args)

    return None
