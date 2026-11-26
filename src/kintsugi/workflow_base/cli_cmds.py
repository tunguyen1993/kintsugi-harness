"""CLI subcommands for `kintsugi workflow ...` (Base Workflow Factory)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from kintsugi.workflow_base.store import (
    init_workflow,
    list_workflows,
    package_workflow,
    run_workflow,
    teach_input,
    teach_rule,
    teach_template,
    verify_workflow_gold,
    workflow_status,
)
from kintsugi.workflow_base.tabular_io import read_records, write_csv
from kintsugi.workflow_base.vault import DocumentPrivacyVault, infer_privacy_policy


def _parse_kv_pairs(items: Optional[List[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ValueError(f"Expected KEY=VALUE pair, got {raw!r}")
        k, v = raw.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def register_workflow_parsers(sub: Any) -> None:
    p_wf = sub.add_parser(
        "workflow",
        help="Named Business/Accounting Workflow Base (teach step-by-step, local Privacy Vault, Decimal Truth Gate, package Skill)",
    )
    wf_sub = p_wf.add_subparsers(dest="wf_action", required=True)

    # init
    p_init = wf_sub.add_parser("init", help="Create a new named workflow skeleton")
    p_init.add_argument("name", help="Unique workflow slug (e.g. accounting-vat-reconcile)")
    p_init.add_argument("--title", default="", help="Human-readable title")
    p_init.add_argument("--domain", default="accounting", help="Domain tag (accounting, audit, hr, ceo-ops, finance)")
    p_init.add_argument("--description", default="", help="Short description")
    p_init.add_argument("--root", default="workflows", help="Directory housing named workflows")

    # list
    p_list = wf_sub.add_parser("list", help="List all named workflows under --root")
    p_list.add_argument("--root", default="workflows", help="Directory housing named workflows")

    # status
    p_st = wf_sub.add_parser("status", help="Inspect taught steps, privacy policy, rules & template of a workflow")
    p_st.add_argument("name", help="Workflow slug")
    p_st.add_argument("--root", default="workflows", help="Directory housing named workflows")

    # teach-input
    p_ti = wf_sub.add_parser("teach-input", help="Step 1: Teach an input source schema & auto-detect sensitive columns")
    p_ti.add_argument("name", help="Workflow slug")
    p_ti.add_argument("--source", required=True, help="Logical source name (e.g. invoices, bank_statement)")
    p_ti.add_argument("--file", required=True, help="Sample input file (.csv, .tsv, .xlsx, .xml, .json)")
    p_ti.add_argument("--role", choices=["primary", "secondary"], default="primary")
    p_ti.add_argument("--key", default="", help="Primary key column name (e.g. invoice_no)")
    p_ti.add_argument("--scale-money", action="store_true", help="Enable secret local Decimal scaling on money columns")
    p_ti.add_argument("--root", default="workflows")

    # teach-template
    p_tt = wf_sub.add_parser("teach-template", help="Step 4: Teach output template schema (.xlsx or .csv)")
    p_tt.add_argument("name", help="Workflow slug")
    p_tt.add_argument("--file", required=True, help="Template file (.xlsx or .csv)")
    p_tt.add_argument("--map", action="append", default=[], help="Column mapping OUTPUT_COL=SOURCE_COL (repeatable)")
    p_tt.add_argument("--sum-col", action="append", default=None, help="Output numeric column to verify & sum with live =SUM() formula")
    p_tt.add_argument("--key", default="", help="Output primary key column for zero-hallucination check")
    p_tt.add_argument("--root", default="workflows")

    # teach-filter
    p_tf = wf_sub.add_parser("teach-filter", help="Step 2: Teach a deterministic filter or Decimal validation rule")
    p_tf.add_argument("name", help="Workflow slug")
    p_tf.add_argument("--spec", required=True, help="JSON rule spec (e.g. '{\"id\":\"F1\",\"type\":\"deduplicate\",\"key_columns\":[\"invoice_no\"]}')")
    p_tf.add_argument("--root", default="workflows")

    # teach-mapping
    p_tm = wf_sub.add_parser("teach-mapping", help="Step 3: Teach a deterministic classification/accounting mapping rule")
    p_tm.add_argument("name", help="Workflow slug")
    p_tm.add_argument("--spec", required=True, help="JSON mapping spec (e.g. '{\"id\":\"M1\",\"when\":{\"description\":{\"contains\":\"cloud\"}},\"set\":{\"account\":\"6427\"}}')")
    p_tm.add_argument("--root", default="workflows")

    # record-scar
    p_sc = wf_sub.add_parser("record-scar", help="Record a learned Business Scar from a user correction (overrides generic rules)")
    p_sc.add_argument("name", help="Workflow slug")
    p_sc.add_argument("--id", required=True, help="Scar ID (e.g. SCAR-VAT-001)")
    p_sc.add_argument("--when", required=True, help="JSON condition dict matching the corrected case")
    p_sc.add_argument("--set", dest="set_fields", required=True, help="JSON fields to set when matched")
    p_sc.add_argument("--reason", default="", help="Human explanation of why this correction matters")
    p_sc.add_argument("--root", default="workflows")

    # run
    p_run = wf_sub.add_parser("run", help="Execute a taught workflow end-to-end (Privacy Vault + Filter + Template + Truth Gate)")
    p_run.add_argument("name", help="Workflow slug")
    p_run.add_argument("--input", action="append", required=True, help="Input binding SOURCE_NAME=PATH (repeatable)")
    p_run.add_argument("--out", required=True, help="Output directory for report (.xlsx/.csv), shielded files, vault & audit trail")
    p_run.add_argument("--scale-money", action="store_true", help="Scale monetary columns by secret local factor K in shielded files")
    p_run.add_argument("--ai-classifications", default=None, help="Optional JSON file with LLM classifications for shielded review queue")
    p_run.add_argument("--strict", action="store_true", help="Fail Truth Gate if any row still needs human/AI review")
    p_run.add_argument("--root", default="workflows")

    # verify-gold
    p_vg = wf_sub.add_parser("verify-gold", help="Compare actual report cell-by-cell against hand-crafted Gold Output")
    p_vg.add_argument("name", help="Workflow slug")
    p_vg.add_argument("--actual", required=True, help="Generated report file (.csv or .xlsx)")
    p_vg.add_argument("--expected", required=True, help="Hand-crafted Gold Output file (.csv or .xlsx)")
    p_vg.add_argument("--key", default="", help="Primary key column")
    p_vg.add_argument("--root", default="workflows")

    # package
    p_pk = wf_sub.add_parser("package", help="Compile WORKFLOW_SKILL.md + SHA-256 manifest + clean .zip (excludes private vault/runs/gold)")
    p_pk.add_argument("name", help="Workflow slug")
    p_pk.add_argument("--out", default=None, help="Optional output .zip path")
    p_pk.add_argument("--root", default="workflows")

    # vault-shield & vault-restore (standalone offline privacy tools)
    p_vs = wf_sub.add_parser("vault-shield", help="Standalone offline document shield (tokenize PII/Tax IDs/Bank Accts -> 0600 vault)")
    p_vs.add_argument("--file", required=True, help="Input document (.csv, .tsv, .xlsx, .xml, .json)")
    p_vs.add_argument("--policy", default=None, help="Optional privacy_policy.json (auto-inferred if omitted)")
    p_vs.add_argument("--vault", required=True, help="Local 0600 vault JSON path")
    p_vs.add_argument("--out", required=True, help="Output shielded CSV path")
    p_vs.add_argument("--scale-money", action="store_true", help="Also scale monetary columns by local secret factor K")

    p_vr = wf_sub.add_parser("vault-restore", help="Standalone offline document restore (tokens -> real identifiers)")
    p_vr.add_argument("--file", required=True, help="Shielded CSV/JSON file")
    p_vr.add_argument("--vault", required=True, help="Local 0600 vault JSON path")
    p_vr.add_argument("--out", required=True, help="Output restored CSV path")


def handle_workflow_command(args: argparse.Namespace) -> Optional[int]:
    if getattr(args, "command", None) != "workflow":
        return None
    act = args.wf_action

    if act == "init":
        res = init_workflow(Path(args.root), args.name, title=args.title, domain=args.domain, description=args.description)
    elif act == "list":
        res = {"ok": True, "workflows": list_workflows(Path(args.root))}
    elif act == "status":
        res = workflow_status(Path(args.root), args.name)
    elif act == "teach-input":
        res = teach_input(
            Path(args.root),
            args.name,
            source_name=args.source,
            sample_file=Path(args.file),
            role=args.role,
            key_column=args.key,
            scale_money=True if args.scale_money else None,
        )
    elif act == "teach-template":
        res = teach_template(
            Path(args.root),
            args.name,
            template_file=Path(args.file),
            column_mapping=_parse_kv_pairs(args.map),
            sum_columns=args.sum_col,
            output_key_column=args.key,
        )
    elif act == "teach-filter":
        res = teach_rule(Path(args.root), args.name, kind="filter", rule_spec=json.loads(args.spec))
    elif act == "teach-mapping":
        res = teach_rule(Path(args.root), args.name, kind="mapping", rule_spec=json.loads(args.spec))
    elif act == "record-scar":
        spec = {
            "id": args.id,
            "when": json.loads(args.when),
            "set": json.loads(args.set_fields),
            "reason": args.reason,
        }
        res = teach_rule(Path(args.root), args.name, kind="scar", rule_spec=spec)
    elif act == "run":
        inp_map = {k: Path(v) for k, v in _parse_kv_pairs(args.input).items()}
        res = run_workflow(
            Path(args.root),
            args.name,
            inputs=inp_map,
            out_dir=Path(args.out),
            scale_money=True if args.scale_money else None,
            ai_classifications_file=Path(args.ai_classifications) if args.ai_classifications else None,
            strict_truth_gate=bool(args.strict),
        )
    elif act == "verify-gold":
        res = verify_workflow_gold(
            Path(args.root),
            args.name,
            actual_file=Path(args.actual),
            expected_file=Path(args.expected),
            key_column=args.key,
        )
    elif act == "package":
        res = package_workflow(
            Path(args.root),
            args.name,
            out_zip=Path(args.out) if args.out else None,
        )
    elif act == "vault-shield":
        headers, rows, _ = read_records(Path(args.file))
        policy = (
            json.loads(Path(args.policy).read_text(encoding="utf-8"))
            if args.policy
            else infer_privacy_policy(headers)
        )
        vault = DocumentPrivacyVault(Path(args.vault))
        shielded, report = vault.shield_records(rows, policy, scale_money=bool(args.scale_money))
        write_csv(Path(args.out), headers, shielded)
        res = {"ok": True, "out": str(args.out), "vault": str(args.vault), "privacy_report": report}
    elif act == "vault-restore":
        headers, rows, _ = read_records(Path(args.file))
        vault = DocumentPrivacyVault(Path(args.vault))
        restored = vault.restore_records(rows)
        write_csv(Path(args.out), headers, restored)
        res = {"ok": True, "out": str(args.out), "rows_restored": len(restored)}
    else:
        raise ValueError(f"Unknown workflow action: {act}")

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok", True) else 1
