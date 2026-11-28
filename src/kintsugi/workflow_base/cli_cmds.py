"""CLI subcommands for `kintsugi workflow ...` (Base Workflow Factory)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from kintsugi.workflow_base.approval_ledger import (
    ApprovalLedger,
    OwnerApprovalSigner,
    provision_owner_keypair,
)
from kintsugi.workflow_base.discovery import (
    confirm_and_package_blueprint,
    customize_blueprint,
    discover_workflow_from_folder,
)
from kintsugi.workflow_base.engine import resolve_period_bounds
from kintsugi.workflow_base.intake import (
    assess_workflow_intake,
    workflow_onboarding_guide,
)
from kintsugi.workflow_base.store import (
    _read_json,
    _resolve_workflow_dir,
    _write_json,
    init_workflow,
    list_workflows,
    package_workflow,
    run_workflow,
    teach_input,
    teach_rule,
    teach_template,
    verify_holdout_period,
    verify_workflow_gold,
    workflow_status,
)
from kintsugi.workflow_base.tabular_io import read_records, read_records_with_sha256, write_csv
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
    p_run.add_argument("--period", default=None, help="Dynamic target period (e.g. 2026-11, 2026-Q4, 2026)")
    p_run.add_argument("--locale", choices=["auto", "vn_eu", "us"], default=None, help="Explicit number format locale")
    p_run.add_argument("--run-mode", choices=["preview", "finalize"], default="preview", help="preview (safe) or finalize (book-closing, requires PRODUCTION_VERIFIED + Ed25519 owner approval)")
    p_run.add_argument("--expected-run-digest", default="", help="Run digest from preview required for --run-mode finalize")
    p_run.add_argument("--approved-by", default="", help="Authenticated human owner identity for --run-mode finalize")
    p_run.add_argument("--challenge-id", default="", help="Optional explicit challenge ID")
    p_run.add_argument("--approval-token", default="", help="Optional explicit owner-signed approval token")
    p_run.add_argument("--owner-public-key", default=None, help="Optional owner public verification key path (verify-only)")
    p_run.add_argument("--owner-public-key-hex", default="", help="Optional hex-encoded owner public verification key (verify-only)")
    p_run.add_argument("--holdout-expected", default=None, help="Independent Gold Output file for blind cross-period Holdout verification")
    p_run.add_argument("--holdout-oracle", default=None, help="Owner-signed holdout oracle envelope JSON path (REQUIRED with --holdout-expected)")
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

    # guide & intake (Zero-CLI conversational agent helpers — fail-closed missing-data check)
    p_guide = wf_sub.add_parser(
        "guide",
        help="Return plain-language onboarding checklist (inputs, output/template, rules, privacy) for any industry",
    )
    p_guide.add_argument("--industry", default="general", help="Industry (general, accounting, audit, hr, sales, operations, legal)")
    p_guide.add_argument("--lang", default="vi", choices=["vi", "en"], help="Response language")

    p_intake = wf_sub.add_parser(
        "intake",
        help="Fail-closed missing-data intake audit: stops and asks user whenever inputs, output/template, OCR, or rules are missing",
    )
    p_intake.add_argument("name", help="Unique workflow slug")
    p_intake.add_argument("--folder", default=None, help="Folder of user-dropped files")
    p_intake.add_argument("--file", action="append", default=[], help="Individual file path (repeatable)")
    p_intake.add_argument("--output", default=None, help="Optional explicit output/template file")
    p_intake.add_argument("--primary-input", default=None, help="Optional explicit primary input file")
    p_intake.add_argument("--title", default="", help="Human-readable workflow title")
    p_intake.add_argument("--domain", default="general", help="Industry / domain tag")
    p_intake.add_argument("--scale-money", action="store_true", help="Enable secret local Decimal scaling")
    p_intake.add_argument("--locale", choices=["auto", "vn_eu", "us"], default="auto", help="Explicit number format locale")
    p_intake.add_argument("--ignore-media-files", action="store_true", help="Skip media files after explicit user confirmation")
    p_intake.add_argument("--extract-media-local", action="store_true", help="Run 100% offline local PDF text / OS Vision OCR staging")
    p_intake.add_argument("--ignore-aux-files", action="store_true", help="Skip auxiliary docs after explicit user confirmation")
    p_intake.add_argument("--lang", default="vi", choices=["vi", "en"], help="Response language")
    p_intake.add_argument("--root", default="workflows")

    # discover (Part 2: reverse-engineer workflow blueprint from a folder of historical work)
    p_disc = wf_sub.add_parser(
        "discover",
        help="Auto-infer template, column map, filter/mapping rules & privacy policy from historical work folder",
    )
    p_disc.add_argument("name", help="Unique workflow slug to create/update")
    p_disc.add_argument("--folder", required=True, help="Folder containing past input files & completed output report")
    p_disc.add_argument("--output", default=None, help="Optional explicit historical output/template file path")
    p_disc.add_argument("--primary-input", default=None, help="Optional explicit primary input file path")
    p_disc.add_argument("--title", default="", help="Human-readable workflow title")
    p_disc.add_argument("--domain", default="accounting", help="Domain tag")
    p_disc.add_argument("--scale-money", action="store_true", help="Enable secret local Decimal scaling in privacy policy")
    p_disc.add_argument("--locale", choices=["auto", "vn_eu", "us"], default="auto", help="Explicit number format locale")
    p_disc.add_argument("--root", default="workflows")

    # customize (Part 2: edit any part of draft blueprint before user approval)
    p_cust = wf_sub.add_parser(
        "customize",
        help="Customize draft blueprint (privacy, rules, template mapping) & re-run historical backtest",
    )
    p_cust.add_argument("name", help="Workflow slug")
    p_cust.add_argument("--patch", default=None, help="Inline JSON patch dict merged into draft_blueprint.json")
    p_cust.add_argument("--patch-file", default=None, help="Path to JSON patch file")
    p_cust.add_argument("--add-filter", default=None, help="Optional JSON filter rule to add/update by id")
    p_cust.add_argument("--add-mapping", default=None, help="Optional JSON mapping rule to add/update by id")
    p_cust.add_argument("--add-scar", default=None, help="Optional JSON business scar to add/update by id")
    p_cust.add_argument("--remove-rule", action="append", default=[], help="Remove an inferred filter/mapping/scar rule by id (repeatable)")
    p_cust.add_argument("--resolve-questions", action="store_true", help="Mark open questions as resolved after customization")
    p_cust.add_argument("--root", default="workflows")

    # confirm (Part 2: explicit human Ed25519 approval gate -> 3-tier release)
    p_conf = wf_sub.add_parser(
        "confirm",
        help="Confirm reviewed blueprint (--approve --expected-sha256 --approved-by) under 3-tier release gate",
    )
    p_conf.add_argument("name", help="Workflow slug")
    p_conf.add_argument("--approve", action="store_true", help="Explicit owner confirmation to lock workflow")
    p_conf.add_argument("--expected-sha256", default="", help="REQUIRED blueprint SHA-256 digest to bind approval")
    p_conf.add_argument(
        "--export-mode",
        choices=["staging_replay", "production", "unverified_template_only"],
        default="staging_replay",
        help="staging_replay (for blind Holdout), production (ONLY after Holdout passed), or unverified_template_only (blank template only)",
    )
    p_conf.add_argument("--approved-by", default="", help="Authenticated local human owner identity (required)")
    p_conf.add_argument("--challenge-id", default="", help="Optional explicit SQLite challenge ID")
    p_conf.add_argument("--approval-token", default="", help="Optional explicit owner-signed approval token")
    p_conf.add_argument("--owner-private-key", default=None, help="Optional local owner private key path for direct terminal signing (outside MCP)")
    p_conf.add_argument("--owner-public-key", default=None, help="Optional owner public verification key path (verify-only)")
    p_conf.add_argument("--owner-public-key-hex", default="", help="Optional hex-encoded owner public verification key (verify-only)")
    p_conf.add_argument("--no-package", action="store_true", help="Commit confirmed workflow without generating .zip")
    p_conf.add_argument("--out", default=None, help="Optional output .zip path")
    p_conf.add_argument("--root", default="workflows")

    # Owner-boundary asymmetric key & signing subcommands (strictly run in owner's terminal outside MCP!)
    p_pkgen = wf_sub.add_parser(
        "provision-keys",
        help="Provision an asymmetric owner signing keypair (private key kept strictly outside workflow/MCP root)",
    )
    p_pkgen.add_argument("--private-key", required=True, help="Output path for owner private signing key (0600, outside workflow root)")
    p_pkgen.add_argument("--public-key", required=True, help="Output path for owner public verification key")
    p_pkgen.add_argument("--forbidden-root", default=None, help="Optional directory root where private key is forbidden to reside")

    p_sign = wf_sub.add_parser(
        "sign-challenge",
        help="Owner-boundary CLI signer: sign an approval challenge using the owner's private key outside MCP",
    )
    p_sign.add_argument("name", help="Workflow slug")
    p_sign.add_argument("--private-key", required=True, help="Owner private signing key file path (0600)")
    p_sign.add_argument("--approved-by", required=True, help="Authenticated human owner identity")
    p_sign.add_argument("--challenge-id", default="", help="Existing SQLite challenge ID to sign (if omitted, issues a new challenge)")
    p_sign.add_argument(
        "--scope",
        choices=["blueprint_confirm", "period_close", "period_reopen"],
        default="blueprint_confirm",
        help="Challenge scope when issuing a new challenge",
    )
    p_sign.add_argument("--target-digest", default="", help="Blueprint or run SHA-256 digest when issuing a new challenge")
    p_sign.add_argument("--export-mode", default="", help="Export mode (e.g. staging_replay, production, finalize, reopen)")
    p_sign.add_argument("--period", default="", help="Period tag when signing period_close or period_reopen")
    p_sign.add_argument("--public-key", default=None, help="Optional owner public verification key path")
    p_sign.add_argument("--root", default="workflows")

    p_seal = wf_sub.add_parser(
        "seal-holdout",
        help="Owner-boundary CLI holdout sealer: cryptographically seal holdout inputs, gold output & expectations outside MCP",
    )
    p_seal.add_argument("name", help="Workflow slug")
    p_seal.add_argument("--private-key", required=True, help="Owner private signing key file path (0600)")
    p_seal.add_argument("--period", required=True, help="Blind holdout period (e.g. 2026-11)")
    p_seal.add_argument("--input", action="append", required=True, help="Input binding SOURCE_NAME=PATH (repeatable)")
    p_seal.add_argument("--expected", required=True, help="Independent holdout Gold Output file path (.xlsx or .csv)")
    p_seal.add_argument("--out", required=True, help="Output JSON path for owner-signed holdout_oracle_envelope")
    p_seal.add_argument("--expected-rejected-keys", default="[]", help="JSON array of expected rejected keys (default: '[]')")
    p_seal.add_argument("--expected-rejection-reasons", default="{}", help="JSON map of rejected_key -> rule_id (default: '{}')")
    p_seal.add_argument("--expected-matched-secondary-pairs", default="{}", help="JSON map of primary_key -> matched_secondary_rows (default: '{}')")
    p_seal.add_argument("--sealed-by", required=True, help="Human owner identity sealing the holdout oracle")
    p_seal.add_argument("--root", default="workflows")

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
        pub_key_p = Path(args.owner_public_key) if args.owner_public_key else None
        pub_key_hex = str(args.owner_public_key_hex or "").strip() or None
        if args.holdout_expected or args.holdout_oracle:
            if not args.period:
                raise ValueError("HOLDOUT_PERIOD_REQUIRED: pass --period (e.g. 2026-11) with --holdout-expected")
            if not args.holdout_expected:
                raise ValueError("HOLDOUT_EXPECTED_FILE_REQUIRED: pass --holdout-expected with --holdout-oracle")
            res = verify_holdout_period(
                Path(args.root),
                args.name,
                inputs=inp_map,
                expected_file=Path(args.holdout_expected),
                out_dir=Path(args.out),
                period=args.period,
                locale_number_format=args.locale,
                holdout_oracle_envelope=Path(args.holdout_oracle) if args.holdout_oracle else None,
                owner_public_key_path=pub_key_p,
                owner_public_key_hex=pub_key_hex,
            )
        else:
            res = run_workflow(
                Path(args.root),
                args.name,
                inputs=inp_map,
                out_dir=Path(args.out),
                period=args.period,
                locale_number_format=args.locale,
                scale_money=True if args.scale_money else None,
                ai_classifications_file=Path(args.ai_classifications) if args.ai_classifications else None,
                strict_truth_gate=bool(args.strict),
                run_mode=args.run_mode,
                expected_run_digest=args.expected_run_digest,
                challenge_id=args.challenge_id,
                approval_token=args.approval_token,
                approved_by=args.approved_by,
                owner_public_key_path=pub_key_p,
                owner_public_key_hex=pub_key_hex,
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
    elif act == "guide":
        res = workflow_onboarding_guide(industry=args.industry, language=args.lang)
    elif act == "intake":
        res = assess_workflow_intake(
            Path(args.root),
            args.name,
            folder=Path(args.folder) if args.folder else None,
            files=[Path(f) for f in args.file] if args.file else None,
            title=args.title,
            domain=args.domain,
            output_file=Path(args.output) if args.output else None,
            primary_input_file=Path(args.primary_input) if args.primary_input else None,
            scale_money=bool(args.scale_money),
            locale_number_format=args.locale,
            ignore_media_files=bool(args.ignore_media_files),
            extract_media_local=bool(args.extract_media_local),
            ignore_aux_files=bool(args.ignore_aux_files),
            language=args.lang,
        )
    elif act == "discover":
        res = discover_workflow_from_folder(
            Path(args.root),
            args.name,
            Path(args.folder),
            title=args.title,
            domain=args.domain,
            output_file=Path(args.output) if args.output else None,
            primary_input_file=Path(args.primary_input) if args.primary_input else None,
            scale_money=bool(args.scale_money),
            locale_number_format=args.locale,
        )
    elif act == "customize":
        patch_obj = None
        if args.patch_file:
            patch_obj = json.loads(Path(args.patch_file).read_text(encoding="utf-8"))
        elif args.patch:
            patch_obj = json.loads(args.patch)
        res = customize_blueprint(
            Path(args.root),
            args.name,
            patch=patch_obj,
            add_filter_rule=json.loads(args.add_filter) if args.add_filter else None,
            add_mapping_rule=json.loads(args.add_mapping) if args.add_mapping else None,
            add_business_scar=json.loads(args.add_scar) if args.add_scar else None,
            remove_rule_ids=args.remove_rule or None,
            resolve_questions=bool(args.resolve_questions),
        )
    elif act == "confirm":
        cid = str(args.challenge_id or "").strip()
        tok = str(args.approval_token or "").strip()
        actor = str(args.approved_by or "").strip()
        pub_key_p = Path(args.owner_public_key) if args.owner_public_key else None
        pub_key_hex = str(args.owner_public_key_hex or "").strip() or None
        # Owner-boundary CLI signing: ONLY signs when owner explicitly provides --owner-private-key in their terminal!
        if args.approve and args.expected_sha256.strip() and actor and (not cid or not tok) and args.owner_private_key:
            wf_dir = _resolve_workflow_dir(Path(args.root), args.name)
            signer = OwnerApprovalSigner(private_key_path=Path(args.owner_private_key))
            if pub_key_p is None and pub_key_hex is None:
                pub_key_hex = signer.public_key_hex
            ledger = ApprovalLedger(
                wf_dir / "vault" / "approvals.sqlite",
                public_key_path=pub_key_p,
                public_key_hex=pub_key_hex,
                verify_only=True,
            )
            chg = ledger.issue_challenge(
                workflow=wf_dir.name,
                scope="blueprint_confirm",
                target_digest=args.expected_sha256.strip(),
                export_mode=args.export_mode,
            )
            cid = chg["challenge_id"]
            tok = signer.sign_challenge(chg, approved_by=actor)
        res = confirm_and_package_blueprint(
            Path(args.root),
            args.name,
            approved=bool(args.approve),
            expected_blueprint_sha256=args.expected_sha256,
            export_mode=args.export_mode,
            approved_by=actor,
            challenge_id=cid,
            approval_token=tok,
            owner_public_key_path=pub_key_p,
            owner_public_key_hex=pub_key_hex,
            package=not bool(args.no_package),
            out_zip=Path(args.out) if args.out else None,
        )
    elif act == "provision-keys":
        info = provision_owner_keypair(
            Path(args.private_key),
            Path(args.public_key),
            forbidden_root=Path(args.forbidden_root) if args.forbidden_root else None,
        )
        safe_info = {k: v for k, v in info.items() if "private_key_hex" not in k.lower() and "secret" not in k.lower()}
        res = {"ok": True, **safe_info}
    elif act == "sign-challenge":
        wf_dir = _resolve_workflow_dir(Path(args.root), args.name)
        signer = OwnerApprovalSigner(private_key_path=Path(args.private_key))
        pub_key_p = Path(args.public_key) if args.public_key else None
        ledger = ApprovalLedger(
            wf_dir / "vault" / "approvals.sqlite",
            public_key_path=pub_key_p,
            public_key_hex=None if pub_key_p is not None else signer.public_key_hex,
            verify_only=True,
        )
        cid = str(args.challenge_id or "").strip()
        if cid:
            chg = ledger.get_challenge(cid)
            if chg is None:
                raise ValueError(f"UNKNOWN_APPROVAL_CHALLENGE: {cid!r}")
        else:
            tdig = str(args.target_digest or "").strip()
            if not tdig:
                raise ValueError("TARGET_DIGEST_REQUIRED: pass --challenge-id or --target-digest")
            chg = ledger.issue_challenge(
                workflow=wf_dir.name,
                scope=args.scope,
                target_digest=tdig,
                export_mode=args.export_mode,
                period=args.period,
            )
            cid = str(chg["challenge_id"])
        actor = str(args.approved_by or "").strip()
        tok = signer.sign_challenge(chg, approved_by=actor)
        res = {
            "ok": True,
            "workflow": wf_dir.name,
            "challenge_id": cid,
            "approval_token": tok,
            "approved_by": actor,
            "public_key_hex": signer.public_key_hex,
            "challenge": chg,
        }
    elif act == "seal-holdout":
        wf_dir = _resolve_workflow_dir(Path(args.root), args.name)
        filter_rules = _read_json(wf_dir / "rules" / "filter_rules.json", [])
        fy_start: Optional[int] = None
        for r in filter_rules:
            if isinstance(r, dict) and r.get("enabled", True) and r.get("type") == "period_window":
                if r.get("fiscal_year_start_month") is not None:
                    fy_start = int(r["fiscal_year_start_month"])
                    break
        period_clean = str(args.period).strip()
        d_start, d_end = resolve_period_bounds(period_clean, fiscal_year_start_month=fy_start)
        period_bounds = f"{d_start.isoformat()}..{d_end.isoformat()}"

        inp_map = {k: Path(v) for k, v in _parse_kv_pairs(args.input).items()}
        inputs_sha256: Dict[str, str] = {}
        for sname, spath in sorted(inp_map.items()):
            _, _, _, fsha, _ = read_records_with_sha256(spath)
            inputs_sha256[str(sname)] = fsha
        _, _, _, exp_sha, _ = read_records_with_sha256(Path(args.expected))

        exp_rej_keys = json.loads(args.expected_rejected_keys)
        exp_rej_reasons = json.loads(args.expected_rejection_reasons)
        exp_matched_pairs = json.loads(args.expected_matched_secondary_pairs)
        if not isinstance(exp_rej_keys, list):
            raise ValueError("INVALID_EXPECTED_REJECTED_KEYS: expected JSON array")
        if not isinstance(exp_rej_reasons, dict):
            raise ValueError("INVALID_EXPECTED_REJECTION_REASONS: expected JSON object")
        if not isinstance(exp_matched_pairs, dict):
            raise ValueError("INVALID_EXPECTED_MATCHED_SECONDARY_PAIRS: expected JSON object")

        signer = OwnerApprovalSigner(private_key_path=Path(args.private_key))
        sealed_by = str(args.sealed_by or "").strip()
        envelope = signer.seal_holdout_oracle(
            workflow=wf_dir.name,
            period=period_clean,
            period_bounds=period_bounds,
            expected_file_sha256=exp_sha,
            expected_inputs_sha256=inputs_sha256,
            expected_rejected_keys=[str(x) for x in exp_rej_keys],
            expected_rejection_reasons={str(k): str(v) for k, v in exp_rej_reasons.items()},
            expected_matched_secondary_pairs={str(k): str(v) for k, v in exp_matched_pairs.items()},
            sealed_by=sealed_by,
        )
        out_p = Path(args.out)
        _write_json(out_p, envelope, mode_0600=True)
        res = {
            "ok": True,
            "workflow": wf_dir.name,
            "period": period_clean,
            "period_bounds": period_bounds,
            "expected_file_sha256": exp_sha,
            "inputs_sha256": inputs_sha256,
            "oracle_path": str(out_p),
            "public_key_hex": signer.public_key_hex,
            "envelope": envelope,
        }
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
