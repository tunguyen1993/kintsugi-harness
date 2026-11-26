"""Named Workflow Registry, Step-by-Step Teacher & Clean Packager.

Every business/office/accounting workflow gets its own isolated slug directory:
  workflows/<workflow_name>/
    ├── workflow.json
    ├── privacy_policy.json
    ├── inputs_schema.json
    ├── steps/01..05_*.json
    ├── templates/template_contract.json
    ├── rules/{filter_rules,mapping_rules,business_scars}.json
    ├── checks/truth_gate.json
    ├── WORKFLOW_SKILL.md
    └── .gitignore (excludes vault/, runs/, gold_samples/ by default!)
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from kintsugi.workflow_base.engine import (
    apply_classification_and_scars,
    apply_filter_rules,
    project_to_template,
    run_truth_gate,
    verify_against_gold,
)
from kintsugi.workflow_base.tabular_io import (
    inspect_template,
    read_records,
    write_csv,
    write_xlsx,
)
from kintsugi.workflow_base.vault import DocumentPrivacyVault, infer_privacy_policy

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_PRIVATE_DIRS = {"vault", "runs", "gold_samples"}


def validate_workflow_name(name: str) -> str:
    slug = (name or "").strip().lower()
    if not _SLUG_RE.fullmatch(slug):
        raise ValueError(
            f"INVALID_WORKFLOW_NAME: {name!r} (must match ^[a-z0-9][a-z0-9_-]{{1,63}}$)"
        )
    return slug


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_json(path: Path, data: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _read_json(path: Path, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _resolve_workflow_dir(root: Path, name: str) -> Path:
    slug = validate_workflow_name(name)
    base = Path(root).resolve()
    wf_dir = (base / slug).resolve()
    if wf_dir.parent != base:
        raise ValueError(f"PATH_ESCAPE_REJECTED: {name!r}")
    return wf_dir


def render_workflow_skill_md(wf_dir: Path) -> str:
    """Compile the workflow's taught steps, rules, privacy & truth gate into WORKFLOW_SKILL.md."""
    meta = _read_json(wf_dir / "workflow.json", {})
    privacy = _read_json(wf_dir / "privacy_policy.json", {})
    inputs = _read_json(wf_dir / "inputs_schema.json", {"sources": {}})
    tpl = _read_json(wf_dir / "templates" / "template_contract.json", {})
    filters = _read_json(wf_dir / "rules" / "filter_rules.json", [])
    mappings = _read_json(wf_dir / "rules" / "mapping_rules.json", [])
    scars = _read_json(wf_dir / "rules" / "business_scars.json", [])
    truth = _read_json(wf_dir / "checks" / "truth_gate.json", {})

    slug = meta.get("name", wf_dir.name)
    title = meta.get("title", slug)
    domain = meta.get("domain", "operations")

    src_lines = []
    for sname, sspec in (inputs.get("sources") or {}).items():
        cols = ", ".join((sspec.get("columns") or [])[:10])
        src_lines.append(f"- `{sname}` (role: `{sspec.get('role', 'primary')}`, key: `{sspec.get('key_column', '-')}`): {cols}")
    if not src_lines:
        src_lines.append("- *(Not taught yet — run `kintsugi workflow teach-input`)*")

    tok_cols = privacy.get("tokenize_columns") or {}
    priv_lines = [f"- `{c}` -> `[{cat}_NNN]`" for c, cat in tok_cols.items()] or ["- *(Auto-detected on `teach-input`)*"]

    tpl_headers = ", ".join(tpl.get("headers") or []) or "*(Not taught yet — run `kintsugi workflow teach-template`)*"
    md = [
        f"# Kintsugi Workflow Skill: `{slug}`",
        "",
        f"> **Title:** {title}  ",
        f"> **Domain:** `{domain}` · **Version:** `{meta.get('version', '1.0.0')}` · **Updated:** `{_utc_now()}`",
        "",
        "## Mandatory 5-Step Execution Protocol (Fail-Closed)",
        "",
        "1. **Step 1 — Ingest & Local Data Privacy Vault (`100% Offline`):**",
        "   Never upload raw invoices, bank statements, tax IDs, or personal records directly to an LLM.",
        "   Tokenize all configured sensitive columns 1-to-1 into local `0600` vault and verify `PASS_ZERO_LEAK`.",
        "2. **Step 2 — Deterministic Filtering & Exact `Decimal` Validation:**",
        f"   Execute `{len(filters)}` hard filter rule(s) (period bounds, deduplication, status exclusion, exact `Decimal` math, bank proof).",
        "3. **Step 3 — Business Scars & Classification (AI Only on Shielded Ambiguous Rows):**",
        f"   Apply `{len(scars)}` learned business scar(s) first, then `{len(mappings)}` mapping rule(s).",
        "   Only rows marked `NEEDS_AI_OR_REVIEW` in the shielded queue may be sent to an LLM for semantic classification.",
        "4. **Step 4 — Fill Locked Output Template & Local Restore:**",
        "   Project accepted rows onto the exact locked template schema with live Excel `=SUM(...)` formulas and restore real identifiers offline.",
        "5. **Step 5 — Truth Gate & Audit Trail:**",
        f"   Verify `ZERO_HALLUCINATED_IDS`, `EXACT_SUM_RECONCILIATION` (`{truth.get('sum_columns', [])}`), and emit `Audit_Trail`.",
        "",
        "## Registered Input Sources",
        *src_lines,
        "",
        "## Privacy Policy (Local Reversible Tokenization)",
        *priv_lines,
        "",
        "## Output Template Contract",
        f"- **Sheet:** `{tpl.get('sheet_name', 'Report')}`",
        f"- **Columns:** {tpl_headers}",
        "",
        "## CLI Execution",
        "```bash",
        f"kintsugi workflow run {slug} --input primary=<path> --out ./out_{slug}",
        "```",
        "",
    ]
    text = "\n".join(md)
    (wf_dir / "WORKFLOW_SKILL.md").write_text(text, encoding="utf-8")
    return text


def init_workflow(
    root: Path,
    name: str,
    *,
    title: str = "",
    domain: str = "accounting",
    description: str = "",
) -> Dict[str, Any]:
    """Create a fresh named base workflow directory ready to be taught step-by-step."""
    wf_dir = _resolve_workflow_dir(root, name)
    slug = wf_dir.name
    if (wf_dir / "workflow.json").exists():
        raise FileExistsError(f"WORKFLOW_ALREADY_EXISTS: {wf_dir}")

    for sub in ("steps", "templates", "rules", "checks", "gold_samples"):
        (wf_dir / sub).mkdir(parents=True, exist_ok=True)

    # Protect local sensitive artifacts from accidental git commits!
    (wf_dir / ".gitignore").write_text(
        "# Never commit local privacy vaults, real client runs, or private gold samples\n"
        "vault/\nruns/\ngold_samples/\n*.vault.json\n*.0600.json\n*private_vault*\n*.lock\n",
        encoding="utf-8",
    )

    now = _utc_now()
    workflow_meta = {
        "schema_version": "1.0",
        "name": slug,
        "title": title or slug.replace("-", " ").title(),
        "domain": domain,
        "description": description or f"Verified Kintsugi workflow for {slug}",
        "version": "1.0.0",
        "created_utc": now,
        "updated_utc": now,
        "steps": [
            {"id": "01_ingest_and_shield", "status": "pending", "purpose": "Ingest documents & tokenize sensitive fields offline"},
            {"id": "02_filter_and_validate", "status": "pending", "purpose": "Run deterministic filters & exact Decimal checks"},
            {"id": "03_reconcile_and_classify", "status": "pending", "purpose": "Apply business scars, mapping rules & shielded AI queue"},
            {"id": "04_fill_template", "status": "pending", "purpose": "Project onto locked output template with live Excel formulas"},
            {"id": "05_truth_gate_and_restore", "status": "pending", "purpose": "Restore real identifiers, run Truth Gate & emit Audit Trail"},
        ],
    }
    _write_json(wf_dir / "workflow.json", workflow_meta)
    _write_json(wf_dir / "privacy_policy.json", infer_privacy_policy([]))
    _write_json(wf_dir / "inputs_schema.json", {"schema_version": "1.0", "primary_source": "", "sources": {}})
    _write_json(wf_dir / "templates" / "template_contract.json", {
        "schema_version": "1.0",
        "sheet_name": "Report",
        "headers": [],
        "column_mapping": {},
        "defaults": {},
        "sum_columns": [],
    })
    _write_json(wf_dir / "rules" / "filter_rules.json", [])
    _write_json(wf_dir / "rules" / "mapping_rules.json", [])
    _write_json(wf_dir / "rules" / "business_scars.json", [])
    _write_json(wf_dir / "checks" / "truth_gate.json", {
        "schema_version": "1.0",
        "source_key_column": "",
        "output_key_column": "",
        "required_output_columns": [],
        "sum_columns": [],
        "allow_pending_review": True,
    })
    for st in workflow_meta["steps"]:
        _write_json(wf_dir / "steps" / f"{st['id']}.json", st)

    render_workflow_skill_md(wf_dir)
    return {"ok": True, "workflow": slug, "path": str(wf_dir), "status": "INITIALIZED"}


def _mark_step(wf_dir: Path, step_id: str, status: str, detail: str = "") -> None:
    meta = _read_json(wf_dir / "workflow.json")
    for st in meta.get("steps", []):
        if st["id"] == step_id:
            st["status"] = status
            if detail:
                st["detail"] = detail
            _write_json(wf_dir / "steps" / f"{step_id}.json", st)
    meta["updated_utc"] = _utc_now()
    _write_json(wf_dir / "workflow.json", meta)


def teach_input(
    root: Path,
    name: str,
    *,
    source_name: str,
    sample_file: Path,
    role: str = "primary",
    key_column: str = "",
    scale_money: Optional[bool] = None,
) -> Dict[str, Any]:
    """Step 1 Teacher: inspect a sample input file, lock schema, and auto-detect privacy columns."""
    wf_dir = _resolve_workflow_dir(root, name)
    headers, rows, meta = read_records(Path(sample_file))

    schema = _read_json(wf_dir / "inputs_schema.json", {"schema_version": "1.0", "primary_source": "", "sources": {}})
    if role == "primary" or not schema.get("primary_source"):
        schema["primary_source"] = source_name
    schema.setdefault("sources", {})[source_name] = {
        "role": role,
        "format": meta.get("format", ""),
        "columns": headers,
        "key_column": key_column or (headers[0] if headers else ""),
        "sample_rows_seen": len(rows),
    }
    _write_json(wf_dir / "inputs_schema.json", schema)

    # Merge inferred privacy policy without clobbering user overrides
    cur_priv = _read_json(wf_dir / "privacy_policy.json", infer_privacy_policy([]))
    inferred = infer_privacy_policy(headers)
    merged_tok = dict(inferred["tokenize_columns"])
    merged_tok.update(cur_priv.get("tokenize_columns") or {})
    cur_priv["tokenize_columns"] = merged_tok
    cur_priv["money_columns"] = sorted(set(cur_priv.get("money_columns") or []) | set(inferred["money_columns"]))
    if scale_money is not None:
        cur_priv["scale_money_enabled"] = bool(scale_money)
    _write_json(wf_dir / "privacy_policy.json", cur_priv)

    if role == "primary" and key_column:
        truth = _read_json(wf_dir / "checks" / "truth_gate.json", {})
        truth["source_key_column"] = key_column
        if not truth.get("output_key_column"):
            truth["output_key_column"] = key_column
        _write_json(wf_dir / "checks" / "truth_gate.json", truth)

    _mark_step(wf_dir, "01_ingest_and_shield", "configured", f"sources={list(schema['sources'].keys())}")
    render_workflow_skill_md(wf_dir)
    return {
        "ok": True,
        "workflow": wf_dir.name,
        "source": source_name,
        "columns": headers,
        "sample_rows": len(rows),
        "auto_protected_columns": cur_priv["tokenize_columns"],
        "detected_money_columns": cur_priv["money_columns"],
    }


def teach_template(
    root: Path,
    name: str,
    *,
    template_file: Path,
    column_mapping: Optional[Dict[str, str]] = None,
    sum_columns: Optional[Sequence[str]] = None,
    output_key_column: str = "",
    copy_template: bool = True,
) -> Dict[str, Any]:
    """Step 4 Teacher: inspect an output template (.xlsx/.csv) and lock its contract."""
    wf_dir = _resolve_workflow_dir(root, name)
    tpl_path = Path(template_file)
    insp = inspect_template(tpl_path)

    if copy_template:
        dest = wf_dir / "templates" / f"output_template{tpl_path.suffix.lower()}"
        shutil.copy2(tpl_path, dest)

    cur = _read_json(wf_dir / "templates" / "template_contract.json", {})
    merged_map = dict(cur.get("column_mapping") or {})
    if column_mapping:
        merged_map.update(column_mapping)

    inferred_sums = list(sum_columns) if sum_columns is not None else list(cur.get("sum_columns") or [])
    if not inferred_sums:
        # Infer money columns from headers matching money hints
        inferred_sums = infer_privacy_policy(insp.headers)["money_columns"]

    contract = {
        "schema_version": "1.0",
        "sheet_name": insp.sheet_name,
        "headers": insp.headers,
        "header_row": insp.header_row,
        "data_start_row": insp.data_start_row,
        "template_formulas": insp.formulas,
        "merged_cells": insp.merged_cells,
        "hidden_rows": insp.hidden_rows,
        "column_mapping": merged_map,
        "defaults": dict(cur.get("defaults") or {}),
        "sum_columns": inferred_sums,
    }
    _write_json(wf_dir / "templates" / "template_contract.json", contract)

    truth = _read_json(wf_dir / "checks" / "truth_gate.json", {})
    truth["required_output_columns"] = insp.headers
    truth["sum_columns"] = inferred_sums
    if output_key_column:
        truth["output_key_column"] = output_key_column
    _write_json(wf_dir / "checks" / "truth_gate.json", truth)

    _mark_step(wf_dir, "04_fill_template", "configured", f"sheet={insp.sheet_name}, cols={len(insp.headers)}")
    _mark_step(wf_dir, "05_truth_gate_and_restore", "configured", f"sum_columns={inferred_sums}")
    render_workflow_skill_md(wf_dir)
    return {"ok": True, "workflow": wf_dir.name, "template_contract": contract}


def teach_rule(
    root: Path,
    name: str,
    *,
    kind: str,
    rule_spec: Dict[str, Any],
) -> Dict[str, Any]:
    """Step 2/3 Teacher: add or update a filter rule, mapping rule, or business scar."""
    wf_dir = _resolve_workflow_dir(root, name)
    file_map = {
        "filter": (wf_dir / "rules" / "filter_rules.json", "02_filter_and_validate"),
        "mapping": (wf_dir / "rules" / "mapping_rules.json", "03_reconcile_and_classify"),
        "scar": (wf_dir / "rules" / "business_scars.json", "03_reconcile_and_classify"),
    }
    if kind not in file_map:
        raise ValueError(f"INVALID_RULE_KIND: {kind!r} (expected filter, mapping, or scar)")
    rpath, step_id = file_map[kind]
    rules: List[Dict[str, Any]] = _read_json(rpath, [])
    rid = str(rule_spec.get("id") or f"{kind.upper()}_{len(rules) + 1:03d}")
    entry = dict(rule_spec)
    entry["id"] = rid
    entry.setdefault("enabled", True)
    entry.setdefault("added_utc", _utc_now())

    replaced = False
    for i, existing in enumerate(rules):
        if existing.get("id") == rid:
            rules[i] = entry
            replaced = True
            break
    if not replaced:
        rules.append(entry)
    _write_json(rpath, rules)
    _mark_step(wf_dir, step_id, "configured", f"{kind}_count={len(rules)}")
    render_workflow_skill_md(wf_dir)
    return {"ok": True, "workflow": wf_dir.name, "kind": kind, "rule_id": rid, "total_rules": len(rules)}


def run_workflow(
    root: Path,
    name: str,
    *,
    inputs: Dict[str, Path],
    out_dir: Path,
    scale_money: Optional[bool] = None,
    ai_classifications_file: Optional[Path] = None,
    strict_truth_gate: bool = False,
) -> Dict[str, Any]:
    """Execute the full 5-step workflow offline with Privacy Vault, Decimal Rules & Truth Gate."""
    wf_dir = _resolve_workflow_dir(root, name)
    if not (wf_dir / "workflow.json").exists():
        raise FileNotFoundError(f"WORKFLOW_NOT_FOUND: {wf_dir}")

    # Fail-closed guard: refuse running an unconfirmed discovery/intake draft!
    draft_bp = _read_json(wf_dir / "draft_blueprint.json")
    if isinstance(draft_bp, dict) and str(draft_bp.get("status") or "") not in ("CONFIRMED", "CONFIRMED_AND_PACKAGED"):
        raise RuntimeError(
            f"WORKFLOW_NOT_CONFIRMED_YET: '{wf_dir.name}' is still in status '{draft_bp.get('status')}' — explicit user confirmation is required before execution"
        )

    schema = _read_json(wf_dir / "inputs_schema.json", {})
    privacy = _read_json(wf_dir / "privacy_policy.json", infer_privacy_policy([]))
    tpl = _read_json(wf_dir / "templates" / "template_contract.json", {})
    filter_rules = _read_json(wf_dir / "rules" / "filter_rules.json", [])
    mapping_rules = list(_read_json(wf_dir / "rules" / "mapping_rules.json", []))
    # Load local-only private learned mappings (stored in vault/, excluded from shareable .zip!)
    private_mappings = _read_json(wf_dir / "vault" / "private_mapping_rules.json", [])
    if isinstance(private_mappings, list) and private_mappings:
        mapping_rules.extend(private_mappings)
    scars = list(_read_json(wf_dir / "rules" / "business_scars.json", []))
    private_scars = _read_json(wf_dir / "vault" / "private_business_scars.json", [])
    if isinstance(private_scars, list) and private_scars:
        scars.extend(private_scars)
    truth_cfg = _read_json(wf_dir / "checks" / "truth_gate.json", {})
    if strict_truth_gate:
        truth_cfg = dict(truth_cfg, allow_pending_review=False)

    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    vault_path = out_path / "private_vault.0600.json"

    primary_name = schema.get("primary_source") or next(iter(inputs.keys()))
    resolved_inputs: Dict[str, Path] = dict(inputs)
    if primary_name not in resolved_inputs:
        # Allow stable logical aliases ('primary', 'primary_input') or original sample stem
        # so next month's run never requires remembering last month's filename!
        src_meta = (schema.get("sources") or {}).get(primary_name) or {}
        orig_stem = Path(str(src_meta.get("original_sample_filename") or "")).stem
        for alias in ("primary", "primary_input", orig_stem):
            if alias and alias in resolved_inputs:
                resolved_inputs[primary_name] = resolved_inputs.pop(alias)
                break
        if primary_name not in resolved_inputs and len(resolved_inputs) == 1 and len(schema.get("sources") or {}) <= 1:
            sole_key = next(iter(resolved_inputs.keys()))
            resolved_inputs[primary_name] = resolved_inputs.pop(sole_key)
    # Also resolve secondary source aliases cleanly by original sample stem if needed
    for sname, smeta in (schema.get("sources") or {}).items():
        if sname == primary_name or sname in resolved_inputs:
            continue
        orig_stem = Path(str((smeta or {}).get("original_sample_filename") or "")).stem
        if orig_stem and orig_stem in resolved_inputs:
            resolved_inputs[sname] = resolved_inputs.pop(orig_stem)
    if primary_name not in resolved_inputs:
        raise ValueError(f"MISSING_PRIMARY_INPUT: expected source '{primary_name}', got {list(inputs.keys())}")

    # Step 1: Ingest all sources + Local Reversible Privacy Vault (0600 + Fail-Closed Leak Check)
    raw_sources: Dict[str, List[Dict[str, str]]] = {}
    for sname, spath in resolved_inputs.items():
        _, srows, _ = read_records(Path(spath))
        raw_sources[sname] = srows

    vault = DocumentPrivacyVault(vault_path=vault_path)
    shielded_primary, priv_report = vault.shield_records(
        raw_sources[primary_name], privacy, scale_money=scale_money
    )
    shielded_secondary: Dict[str, List[Dict[str, str]]] = {}
    for sname, srows in raw_sources.items():
        if sname != primary_name:
            sec_headers = [k for k in (srows[0].keys() if srows else []) if not k.startswith("_")]
            sec_inferred = infer_privacy_policy(sec_headers)
            sec_policy = dict(privacy)
            merged_tok = dict(sec_inferred.get("tokenize_columns") or {})
            merged_tok.update(privacy.get("tokenize_columns") or {})
            sec_policy["tokenize_columns"] = merged_tok
            sec_policy["money_columns"] = sorted(
                (set(sec_inferred.get("money_columns") or []) | set(privacy.get("money_columns") or []))
                - set(merged_tok.keys())
            )
            sh_sec, _ = vault.shield_records(srows, sec_policy, scale_money=scale_money)
            shielded_secondary[sname] = sh_sec

    # Persist shielded primary CSV so users can inspect or upload safely to any LLM!
    sh_headers = [k for k in (shielded_primary[0].keys() if shielded_primary else []) if not k.startswith("_")]
    write_csv(out_path / "step1_shielded_for_ai.csv", sh_headers, shielded_primary)

    # Step 2: Deterministic Filter & Exact Decimal Validation (on raw exact records for exact threshold rules;
    # note: thresholds like >= 20,000,000 must run on real unscaled amounts locally!)
    sec_real = {k: v for k, v in raw_sources.items() if k != primary_name}
    accepted, rejected, audit_events = apply_filter_rules(
        raw_sources[primary_name], filter_rules, secondary_sources=sec_real
    )

    # Step 3: Business Scars + Mapping Rules + optional AI classifications (restore AI tokens if supplied!)
    ai_map: Dict[str, Dict[str, str]] = {}
    if ai_classifications_file:
        raw_ai = json.loads(Path(ai_classifications_file).read_text(encoding="utf-8"))
        for k, v in raw_ai.items():
            rk = vault.restore_text(str(k))
            if isinstance(v, dict):
                ai_map[rk] = {str(ck): vault.restore_text(str(cv)) for ck, cv in v.items()}

    pk_col = (schema.get("sources") or {}).get(primary_name, {}).get("key_column") or truth_cfg.get("source_key_column")
    # Identify classification target columns from mapping rules / scars
    target_cols = sorted({
        k
        for rule in (*scars, *mapping_rules)
        for k in (rule.get("set") or {}).keys()
    })
    classified, review_queue_raw = apply_classification_and_scars(
        accepted,
        mapping_rules,
        scars,
        ai_classifications=ai_map,
        primary_key_column=pk_col,
        target_columns=target_cols,
    )

    # Export AI review queue STRICTLY SHIELDED (strip raw audit_flags containing unscaled amounts/keys!)
    review_queue_shielded: List[Dict[str, str]] = []
    if review_queue_raw:
        sanitized_queue = [
            {k: v for k, v in rec.items() if k != "audit_flags"}
            for rec in review_queue_raw
        ]
        review_queue_shielded, _ = vault.shield_records(sanitized_queue, privacy, scale_money=scale_money)
    _write_json(out_path / "step3_ai_review_queue_shielded.json", review_queue_shielded)

    # Step 4: Project to Locked Template + Emit CSV & Multi-Sheet XLSX (with live Excel =SUM formulas + Audit_Trail!)
    out_headers, out_rows = project_to_template(classified, tpl)
    sum_cols = list(tpl.get("sum_columns") or truth_cfg.get("sum_columns") or [])
    report_csv = write_csv(out_path / f"{wf_dir.name}_report.csv", out_headers, out_rows)

    audit_sheet_headers = ["source_row", "rule_id", "action", "reason"]
    rejected_sheet_headers = [
        k for k in (rejected[0].keys() if rejected else ["_source_row", "_reject_rule", "_reject_reason"])
    ]
    sheets = [
        (str(tpl.get("sheet_name") or "Report"), out_headers, out_rows, sum_cols),
        ("Audit_Trail", audit_sheet_headers, audit_events, []),
    ]
    if rejected:
        sheets.append(("Rejected_Rows", rejected_sheet_headers, rejected, []))
    report_xlsx = write_xlsx(out_path / f"{wf_dir.name}_report.xlsx", sheets)

    # Step 5: Accounting & Deliverable Truth Gate
    truth_result = run_truth_gate(
        source_rows=raw_sources[primary_name],
        output_rows=out_rows,
        output_headers=out_headers,
        truth_config=truth_cfg,
        privacy_report=priv_report,
    )
    summary = {
        "ok": truth_result["ok"],
        "workflow": wf_dir.name,
        "run_utc": _utc_now(),
        "inputs_count": {k: len(v) for k, v in raw_sources.items()},
        "accepted_rows": len(out_rows),
        "rejected_rows": len(rejected),
        "ai_review_queue_count": len(review_queue_shielded),
        "privacy_report": priv_report,
        "truth_gate": truth_result,
        "artifacts": {
            "report_xlsx": str(report_xlsx),
            "report_csv": str(report_csv),
            "shielded_for_ai_csv": str(out_path / "step1_shielded_for_ai.csv"),
            "ai_review_queue_shielded_json": str(out_path / "step3_ai_review_queue_shielded.json"),
            "private_vault_0600": str(vault_path),
        },
        "audit_events": audit_events,
    }
    _write_json(out_path / "audit_summary.json", summary)
    return summary


def package_workflow(root: Path, name: str, *, out_zip: Optional[Path] = None) -> Dict[str, Any]:
    """Compile WORKFLOW_SKILL.md, stamp SHA-256 manifest.json, and package clean shareable .zip."""
    wf_dir = _resolve_workflow_dir(root, name)
    if not (wf_dir / "workflow.json").exists():
        raise FileNotFoundError(f"WORKFLOW_NOT_FOUND: {wf_dir}")

    render_workflow_skill_md(wf_dir)
    manifest_files: Dict[str, str] = {}
    pack_paths: List[Path] = []
    for p in sorted(wf_dir.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel_parts = p.relative_to(wf_dir).parts
        if any(part in _PRIVATE_DIRS for part in rel_parts):
            continue
        if (
            p.name == "manifest.json"
            or p.name.endswith((".vault.json", ".0600.json", ".zip", ".lock"))
            or "private_vault" in p.name
            or p.name.startswith(".")
        ):
            continue
        rel_str = "/".join(rel_parts)
        manifest_files[rel_str] = hashlib.sha256(p.read_bytes()).hexdigest()
        pack_paths.append(p)

    manifest = {
        "schema_version": "1.0",
        "workflow": wf_dir.name,
        "packaged_utc": _utc_now(),
        "excluded_private_dirs": sorted(_PRIVATE_DIRS),
        "file_count": len(manifest_files),
        "files": manifest_files,
    }
    manifest_path = wf_dir / "manifest.json"
    _write_json(manifest_path, manifest)

    zip_dest = Path(out_zip) if out_zip else (wf_dir.parent / f"{wf_dir.name}.kintsugi-workflow.zip")
    zip_dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in pack_paths:
            arcname = f"{wf_dir.name}/{'/'.join(p.relative_to(wf_dir).parts)}"
            zf.write(p, arcname=arcname)
        zf.write(manifest_path, arcname=f"{wf_dir.name}/manifest.json")

    return {
        "ok": True,
        "workflow": wf_dir.name,
        "files_packaged": len(manifest_files) + 1,
        "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "zip_path": str(zip_dest),
        "excluded_private_dirs": sorted(_PRIVATE_DIRS),
    }


def list_workflows(root: Path) -> List[Dict[str, Any]]:
    base = Path(root)
    if not base.exists():
        return []
    items: List[Dict[str, Any]] = []
    for child in sorted(base.iterdir()):
        wf_json = child / "workflow.json"
        if child.is_dir() and wf_json.is_file():
            meta = _read_json(wf_json, {})
            steps = meta.get("steps") or []
            done = sum(1 for s in steps if s.get("status") == "configured")
            items.append({
                "name": meta.get("name", child.name),
                "title": meta.get("title", ""),
                "domain": meta.get("domain", ""),
                "steps_configured": f"{done}/{len(steps)}",
                "updated_utc": meta.get("updated_utc", ""),
            })
    return items


def workflow_status(root: Path, name: str) -> Dict[str, Any]:
    wf_dir = _resolve_workflow_dir(root, name)
    meta = _read_json(wf_dir / "workflow.json")
    if not meta:
        raise FileNotFoundError(f"WORKFLOW_NOT_FOUND: {wf_dir}")
    return {
        "ok": True,
        "workflow": meta,
        "inputs_schema": _read_json(wf_dir / "inputs_schema.json", {}),
        "privacy_policy": _read_json(wf_dir / "privacy_policy.json", {}),
        "template_contract": _read_json(wf_dir / "templates" / "template_contract.json", {}),
        "counts": {
            "filter_rules": len(_read_json(wf_dir / "rules" / "filter_rules.json", [])),
            "mapping_rules": len(_read_json(wf_dir / "rules" / "mapping_rules.json", [])),
            "business_scars": len(_read_json(wf_dir / "rules" / "business_scars.json", [])),
        },
        "truth_gate": _read_json(wf_dir / "checks" / "truth_gate.json", {}),
    }


def verify_workflow_gold(
    root: Path,
    name: str,
    *,
    actual_file: Path,
    expected_file: Path,
    key_column: str = "",
) -> Dict[str, Any]:
    wf_dir = _resolve_workflow_dir(root, name)
    truth = _read_json(wf_dir / "checks" / "truth_gate.json", {})
    tpl = _read_json(wf_dir / "templates" / "template_contract.json", {})
    pk = key_column or truth.get("output_key_column") or truth.get("source_key_column") or "id"
    _, act_rows, _ = read_records(Path(actual_file))
    exp_headers, exp_rows, _ = read_records(Path(expected_file))
    num_cols = list(tpl.get("sum_columns") or truth.get("sum_columns") or [])
    return verify_against_gold(
        act_rows,
        exp_rows,
        key_column=pk,
        compare_columns=exp_headers,
        numeric_columns=num_cols,
    )
