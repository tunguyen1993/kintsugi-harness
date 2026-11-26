"""Auto-Discovery, Blueprint Inference, Customization & Approval Gate (Part 2).

Drop a folder containing historical inputs (invoices/bank statements/etc.) AND
previously completed output reports (.xlsx/.csv) -> Kintsugi inspects them 100%
offline, automatically infers:
  1. Which files are raw inputs (primary + secondary) vs historical outputs/templates
  2. Primary join keys & value-based column mappings (even when column names differ!)
  3. Contrastive filter rules (exclude_values, deduplicate, date_range,
     decimal_equation, threshold_requires_match) from kept vs dropped rows
  4. Derived classification rules (e.g. account_code / category) + open questions
  5. Locked output template contract (sheet, columns, live Excel formulas) & privacy policy
  6. Live Backtest replay against the historical output (`backtest_accuracy_pct`)

Generates human-readable `BLUEPRINT_REPORT.md` + editable `draft_blueprint.json`
in state `AWAITING_USER_CONFIRMATION`. Users can customize any section before
calling `confirm_and_package_blueprint(..., approved=True)` to lock & package.
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import os
import tempfile
import zipfile
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from kintsugi.workflow_base.engine import (
    _parse_date_flex,
    apply_classification_and_scars,
    apply_filter_rules,
    project_to_template,
    verify_against_gold,
)
from kintsugi.workflow_base.store import (
    _mark_step,
    _read_json,
    _resolve_workflow_dir,
    _utc_now,
    _write_json,
    init_workflow,
    package_workflow,
    render_workflow_skill_md,
)
from kintsugi.workflow_base.tabular_io import inspect_template, read_records
from kintsugi.workflow_base.vault import infer_privacy_policy, parse_decimal_strict

_SUPPORTED_EXTS = {".csv", ".tsv", ".xlsx", ".xml", ".json", ".jsonl"}
_OUTPUT_NAME_HINTS = (
    "report", "final", "output", "result", "summary", "ledger", "template",
    "bao_cao", "baocao", "ket_qua", "ketqua", "so_cai", "bang_ke", "hoach_toan",
    "hach_toan", "kiem_toan", "tong_hop", "pnl", "gold", "bang_luong", "payroll_final",
    "kpi", "dashboard", "scorecard", "forecast", "reconciled", "approved", "working_paper",
    "tracker", "mau_bao_cao", "mau_xuat",
)
_INPUT_NAME_HINTS = (
    "invoice", "hoa_don", "hoadon", "bank", "sao_ke", "saoke", "statement",
    "raw", "source", "input", "chung_tu", "receipt", "payroll_raw", "bill",
    "timesheet", "cham_cong", "attendance", "orders", "don_hang", "leads", "crm",
    "inventory", "ton_kho", "tickets", "export", "dump", "contracts", "hop_dong",
    "employees", "nhan_su", "dau_vao", "giao_dich",
)


def _norm_val(v: Any) -> str:
    return str(v or "").strip().lower()


def _try_decimal(v: Any) -> Optional[Decimal]:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return parse_decimal_strict(s)
    except ValueError:
        return None


_NON_NUMERIC_CODE_HINTS = (
    "code", "account", "tk_", "tai_khoan", "tax_id", "mst", "ma_so_thue",
    "bank", "stk", "so_tk", "phone", "sdt", "cccd", "cmnd", "ssn", "zip",
    "postal", "invoice_no", "so_hd", "doc_no", "voucher",
)


def _is_numeric_col(rows: Sequence[Dict[str, str]], col: str) -> bool:
    cl = col.strip().lower().replace("-", "_").replace(" ", "_")
    if cl == "id" or cl.endswith("_id") or any(h in cl for h in _NON_NUMERIC_CODE_HINTS):
        return False
    vals = [str(r.get(col, "") or "").strip() for r in rows if str(r.get(col, "") or "").strip()]
    if not vals:
        return False
    # Exclude identifier-like zero-padded tax/bank/phone numbers (leading 0 with >=6 digits)
    if any(v.startswith("0") and len(v) >= 6 and v.isdigit() for v in vals):
        return False
    parsed = sum(1 for v in vals if _try_decimal(v) is not None)
    return parsed / len(vals) >= 0.9


def _is_date_col(rows: Sequence[Dict[str, str]], col: str) -> bool:
    vals = [str(r.get(col, "") or "").strip() for r in rows if str(r.get(col, "") or "").strip()]
    if not vals:
        return False
    parsed = sum(1 for v in vals if _parse_date_flex(v) is not None)
    return parsed / len(vals) >= 0.85


def _scan_folder_files(folder: Path) -> List[Path]:
    raw_root = Path(folder)
    if raw_root.is_symlink():
        raise ValueError(f"SYMLINK_REJECTED: {raw_root}")
    root = raw_root.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"DISCOVERY_FOLDER_NOT_FOUND: {root}")
    found: List[Path] = []
    for p in sorted(root.rglob("*")):
        rel_parts = p.relative_to(root).parts
        if any(part.startswith((".", "~$")) for part in rel_parts):
            continue
        if p.is_symlink() or not p.is_file():
            continue
        if p.suffix.lower() in _SUPPORTED_EXTS:
            found.append(p)
    if not found:
        raise ValueError(f"NO_SUPPORTED_DOCUMENTS_FOUND in {root} (supported: {sorted(_SUPPORTED_EXTS)})")
    return found


def _profile_file(path: Path) -> Dict[str, Any]:
    headers, rows, meta = read_records(path)
    formulas = meta.get("formulas") or {}
    stem_l = path.stem.lower()
    out_score = 0
    if any(h in stem_l for h in _OUTPUT_NAME_HINTS):
        out_score += 4
    if any(h in stem_l for h in _INPUT_NAME_HINTS):
        out_score -= 3
    if formulas:
        out_score += 3
    if path.suffix.lower() == ".xml":
        out_score -= 3  # e-invoice XML is almost always raw input
    return {
        "path": path,
        "name": path.name,
        "stem": path.stem,
        "format": meta.get("format", ""),
        "headers": headers,
        "rows": rows,
        "meta": meta,
        "formulas": formulas,
        "out_score": out_score,
    }


def _find_best_join_key(
    in_profile: Dict[str, Any], out_profile: Dict[str, Any]
) -> Tuple[str, str, float, Set[str]]:
    """Find (input_key_col, output_key_col, overlap_ratio, matched_values) via value overlap."""
    best: Tuple[float, int, str, str, Set[str]] = (-1.0, 0, "", "", set())
    in_rows = in_profile["rows"]
    out_rows = out_profile["rows"]
    if not in_rows or not out_rows:
        return "", "", 0.0, set()

    for oc in out_profile["headers"]:
        o_vals = {_norm_val(r.get(oc, "")) for r in out_rows if _norm_val(r.get(oc, ""))}
        if not o_vals:
            continue
        # Key columns should be nearly unique in the output report
        o_unique_ratio = len(o_vals) / max(1, len(out_rows))
        if o_unique_ratio < 0.7:
            continue
        for ic in in_profile["headers"]:
            if _is_numeric_col(in_rows, ic) and _is_numeric_col(out_rows, oc):
                # Avoid picking plain money amounts as join keys when IDs exist
                continue
            i_vals = {_norm_val(r.get(ic, "")) for r in in_rows if _norm_val(r.get(ic, ""))}
            if not i_vals:
                continue
            shared = o_vals & i_vals
            if not shared:
                continue
            cov = len(shared) / len(o_vals)
            # Bonus for non-date ID-like column names
            bonus = 0.0
            if any(k in (ic + " " + oc).lower() for k in ("no", "id", "so_hd", "ma_", "code", "ref", "key")):
                bonus += 0.15
            if _is_date_col(out_rows, oc):
                bonus -= 0.35
            score = cov + bonus
            if score > best[0] or (score == best[0] and len(shared) > best[1]):
                best = (score, len(shared), ic, oc, shared)

    if best[1] == 0:
        return "", "", 0.0, set()
    return best[2], best[3], round(min(1.0, best[1] / max(1, len(out_rows))), 4), best[4]


def _infer_column_mapping(
    in_profile: Dict[str, Any],
    out_profile: Dict[str, Any],
    in_key: str,
    out_key: str,
) -> Tuple[Dict[str, str], List[str]]:
    """Infer exact output_col -> input_col mapping by comparing aligned cell values."""
    # Map first occurrence of each key in input to align against output rows
    in_by_key: Dict[str, Dict[str, str]] = {}
    for r in in_profile["rows"]:
        kv = _norm_val(r.get(in_key, ""))
        if kv and kv not in in_by_key:
            in_by_key[kv] = r

    aligned: List[Tuple[Dict[str, str], Dict[str, str]]] = []
    for orow in out_profile["rows"]:
        kv = _norm_val(orow.get(out_key, ""))
        if kv and kv in in_by_key:
            aligned.append((in_by_key[kv], orow))

    mapping: Dict[str, str] = {}
    derived_cols: List[str] = []
    if not aligned:
        return mapping, list(out_profile["headers"])

    for oc in out_profile["headers"]:
        if oc == out_key:
            mapping[oc] = in_key
            continue
        best_ic = ""
        best_rate = 0.0
        for ic in in_profile["headers"]:
            matches = 0
            for ir, orow in aligned:
                iv = str(ir.get(ic, "") or "").strip()
                ov = str(orow.get(oc, "") or "").strip()
                if iv.lower() == ov.lower():
                    matches += 1
                else:
                    di, do = _try_decimal(iv), _try_decimal(ov)
                    if di is not None and do is not None and di == do:
                        matches += 1
                    else:
                        dt_i, dt_o = _parse_date_flex(iv), _parse_date_flex(ov)
                        if dt_i is not None and dt_o is not None and dt_i == dt_o:
                            matches += 1
            rate = matches / len(aligned)
            if rate > best_rate or (rate == best_rate and ic.lower() == oc.lower()):
                best_rate = rate
                best_ic = ic
        if best_rate >= 0.85 and best_ic:
            mapping[oc] = best_ic
        else:
            derived_cols.append(oc)

    return mapping, derived_cols


def _infer_contrastive_filters(
    primary_profile: Dict[str, Any],
    secondary_profiles: Sequence[Dict[str, Any]],
    in_key: str,
    kept_key_set: Set[str],
    out_count: int,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Contrast kept_rows vs dropped_rows to automatically infer deterministic filter rules."""
    in_rows = primary_profile["rows"]
    headers = primary_profile["headers"]
    rules: List[Dict[str, Any]] = []
    notes: List[str] = []

    # Separate first-occurrence kept rows from duplicates & dropped rows
    seen_keys: Dict[str, int] = {}
    kept_rows: List[Dict[str, str]] = []
    dup_dropped_rows: List[Dict[str, str]] = []
    other_dropped_rows: List[Dict[str, str]] = []

    for r in in_rows:
        kv = _norm_val(r.get(in_key, ""))
        if kv in kept_key_set:
            if kv in seen_keys:
                dup_dropped_rows.append(r)
            else:
                seen_keys[kv] = 1
                kept_rows.append(r)
        else:
            other_dropped_rows.append(r)

    if not kept_rows:
        return rules, ["Could not align any input rows with output keys."]

    # 1. Deduplication rule if duplicates existed in input but output kept 1 per key
    if dup_dropped_rows and len(kept_rows) == out_count:
        rules.append({
            "id": "AUTO_DEDUP",
            "type": "deduplicate",
            "key_columns": [in_key],
            "enabled": True,
            "evidence": f"Dropped {len(dup_dropped_rows)} duplicate row(s) on '{in_key}'",
        })

    # 2. Exclude-values rule on categorical/status columns (values seen ONLY in dropped rows)
    remaining_dropped = list(other_dropped_rows)
    for col in headers:
        if col == in_key or _is_numeric_col(in_rows, col) or _is_date_col(in_rows, col):
            continue
        kept_vals = {_norm_val(r.get(col, "")) for r in kept_rows if _norm_val(r.get(col, ""))}
        # Require low cardinality (status/flag column) so we don't exclude unique vendor names!
        all_vals = {_norm_val(r.get(col, "")) for r in in_rows if _norm_val(r.get(col, ""))}
        if not kept_vals or len(all_vals) > max(6, len(in_rows) // 2):
            continue
        if len(kept_vals) <= 3:
            drop_only = sorted({
                str(r.get(col, "")).strip()
                for r in remaining_dropped
                if _norm_val(r.get(col, "")) and _norm_val(r.get(col, "")) not in kept_vals
            })
            if drop_only and any(k in col.lower() for k in ("status", "trang_thai", "state", "type", "loai", "flag", "valid")):
                rules.append({
                    "id": f"AUTO_EXCLUDE_{col.upper()}",
                    "type": "exclude_values",
                    "column": col,
                    "values": drop_only,
                    "enabled": True,
                    "evidence": f"Values {drop_only} appeared exclusively in dropped rows",
                })
                ban_l = {v.lower() for v in drop_only}
                remaining_dropped = [r for r in remaining_dropped if _norm_val(r.get(col, "")) not in ban_l]

    # 3. Date-range rule if kept rows sit strictly within a date window while dropped rows fall outside
    for col in headers:
        if not _is_date_col(kept_rows, col):
            continue
        k_dates = [d for d in (_parse_date_flex(r.get(col, "")) for r in kept_rows) if d is not None]
        if not k_dates:
            continue
        d_min, d_max = min(k_dates), max(k_dates)
        # Expand to full calendar month if all kept rows belong to 1 month
        if d_min.year == d_max.year and d_min.month == d_max.month:
            win_start = _dt.date(d_min.year, d_min.month, 1)
            next_m = _dt.date(d_min.year + (1 if d_min.month == 12 else 0), 1 if d_min.month == 12 else d_min.month + 1, 1)
            win_end = next_m - _dt.timedelta(days=1)
        else:
            win_start, win_end = d_min, d_max

        out_of_win = [
            r for r in remaining_dropped
            if (d := _parse_date_flex(r.get(col, ""))) is not None and (d < win_start or d > win_end)
        ]
        if out_of_win:
            rules.append({
                "id": "AUTO_DATE_RANGE",
                "type": "date_range",
                "column": col,
                "start": win_start.isoformat(),
                "end": win_end.isoformat(),
                "enabled": True,
                "evidence": f"All {len(kept_rows)} kept rows fall within [{win_start}..{win_end}]; {len(out_of_win)} dropped row(s) fall outside",
            })
            remaining_dropped = [r for r in remaining_dropped if r not in out_of_win]
            break

    # 4. Exact Decimal Equation (a + b == c): holds on 100% of kept rows AND fails on >=1 dropped row!
    num_cols = [c for c in headers if _is_numeric_col(in_rows, c)]
    if len(num_cols) >= 3:
        found_eq = False
        for rhs in num_cols:
            if found_eq:
                break
            others = [c for c in num_cols if c != rhs]
            for i in range(len(others)):
                for j in range(i + 1, len(others)):
                    c1, c2 = others[i], others[j]
                    kept_ok = all(
                        (_try_decimal(r.get(c1)) or Decimal("0")) + (_try_decimal(r.get(c2)) or Decimal("0"))
                        == (_try_decimal(r.get(rhs)) or Decimal("0"))
                        for r in kept_rows
                    )
                    if not kept_ok:
                        continue
                    # Ensure non-trivial (at least one kept row has non-zero c1 and c2)
                    if not any((_try_decimal(r.get(c1)) or Decimal("0")) != 0 and (_try_decimal(r.get(c2)) or Decimal("0")) != 0 for r in kept_rows):
                        continue
                    eq_failed = [
                        r for r in remaining_dropped
                        if (_try_decimal(r.get(c1)) or Decimal("0")) + (_try_decimal(r.get(c2)) or Decimal("0"))
                        != (_try_decimal(r.get(rhs)) or Decimal("0"))
                    ]
                    if eq_failed or len(kept_rows) >= 2:
                        rules.append({
                            "id": "AUTO_DECIMAL_EQUATION",
                            "type": "decimal_equation",
                            "lhs_sum": [c1, c2],
                            "rhs": rhs,
                            "tolerance": "0",
                            "enabled": True,
                            "evidence": f"Exact Decimal identity `{c1} + {c2} == {rhs}` holds on 100% of kept rows and caught {len(eq_failed)} invalid row(s)",
                        })
                        remaining_dropped = [r for r in remaining_dropped if r not in eq_failed]
                        found_eq = True
                        break
                if found_eq:
                    break

    # 5. Secondary-source reconciliation threshold (e.g. bank statement proof for high-value invoices!)
    if remaining_dropped and secondary_profiles and num_cols:
        # Pick the primary total-like numeric column (largest median value)
        amt_col = max(
            num_cols,
            key=lambda c: sum((_try_decimal(r.get(c)) or Decimal("0")) for r in kept_rows),
        )
        for sec in secondary_profiles:
            sec_num_cols = [c for c in sec["headers"] if _is_numeric_col(sec["rows"], c)]
            if not sec_num_cols:
                continue
            sec_amt_col = max(
                sec_num_cols,
                key=lambda c: sum((_try_decimal(r.get(c)) or Decimal("0")) for r in sec["rows"]),
            )
            sec_amts = {_try_decimal(r.get(sec_amt_col)) for r in sec["rows"]}
            # Find optional ref column in secondary matching primary in_key
            sec_ref_col = ""
            p_keys_all = {_norm_val(r.get(in_key, "")) for r in in_rows if _norm_val(r.get(in_key, ""))}
            for sc in sec["headers"]:
                s_vals = {_norm_val(r.get(sc, "")) for r in sec["rows"] if _norm_val(r.get(sc, ""))}
                if s_vals & p_keys_all:
                    sec_ref_col = sc
                    break

            unmatched_drops = [r for r in remaining_dropped if _try_decimal(r.get(amt_col)) not in sec_amts]
            if not unmatched_drops:
                continue
            min_drop_amt = min((_try_decimal(r.get(amt_col)) or Decimal("0")) for r in unmatched_drops)
            # Check if every kept row >= threshold IS present in secondary!
            # Snap clean standard threshold (e.g. 20,000,000 if kept below is <20M and dropped >=20M)
            kept_unmatched = [r for r in kept_rows if _try_decimal(r.get(amt_col)) not in sec_amts]
            max_kept_unmatched = max(((_try_decimal(r.get(amt_col)) or Decimal("0")) for r in kept_unmatched), default=Decimal("0"))
            if min_drop_amt > max_kept_unmatched:
                # Choose clean round threshold (20,000,000 if inside range, else min_drop_amt)
                threshold = Decimal("20000000") if (max_kept_unmatched < Decimal("20000000") <= min_drop_amt) else min_drop_amt
                kept_high_all_matched = all(
                    (_try_decimal(r.get(amt_col)) in sec_amts)
                    for r in kept_rows
                    if (_try_decimal(r.get(amt_col)) or Decimal("0")) >= threshold
                )
                if kept_high_all_matched:
                    sec_logical = sec.get("logical_name") or sec["stem"]
                    spec: Dict[str, Any] = {
                        "id": f"AUTO_MATCH_{sec_logical.upper()}",
                        "type": "threshold_requires_match",
                        "amount_column": amt_col,
                        "threshold": str(threshold),
                        "secondary_source": sec_logical,
                        "secondary_amount_column": sec_amt_col,
                        "tolerance": "0",
                        "enabled": True,
                        "evidence": (
                            f"All kept rows with {amt_col} >= {threshold} matched '{sec_logical}.{sec_amt_col}', "
                            f"while {len(unmatched_drops)} dropped row(s) lacked matching proof"
                        ),
                    }
                    if sec_ref_col:
                        spec["primary_ref_column"] = in_key
                        spec["secondary_ref_column"] = sec_ref_col
                    rules.append(spec)
                    remaining_dropped = [r for r in remaining_dropped if r not in unmatched_drops]
                    break

    if remaining_dropped:
        notes.append(
            f"{len(remaining_dropped)} dropped row(s) could not be explained automatically by standard rules — "
            "please confirm why those rows were excluded or add a custom filter."
        )
    return rules, notes


def _infer_derived_mappings(
    in_profile: Dict[str, Any],
    out_profile: Dict[str, Any],
    in_key: str,
    out_key: str,
    derived_cols: Sequence[str],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Infer deterministic classification rules for derived output columns (e.g. account_code)."""
    in_by_key = {_norm_val(r.get(in_key, "")): r for r in in_profile["rows"] if _norm_val(r.get(in_key, ""))}
    aligned = [
        (in_by_key[_norm_val(orow.get(out_key, ""))], orow)
        for orow in out_profile["rows"]
        if _norm_val(orow.get(out_key, "")) in in_by_key
    ]
    if not aligned or not derived_cols:
        return [], []

    # Candidate predictor text columns in input (prefer vendor/partner, then description)
    vendor_cols = [c for c in in_profile["headers"] if any(h in c.lower() for h in ("vendor", "supplier", "ncc", "partner", "company", "khach", "don_vi"))]
    desc_cols = [c for c in in_profile["headers"] if any(h in c.lower() for h in ("desc", "noi_dung", "dien_giai", "memo", "item", "note"))]
    predictor_cols = vendor_cols + desc_cols

    rules: List[Dict[str, Any]] = []
    questions: List[str] = []
    idx = 0

    for dcol in derived_cols:
        if dcol.lower() in ("review_status", "classified_by", "audit_flags"):
            continue
        # Try exact 1-to-1 predictor column mapping (e.g. vendor -> account_code)
        learned_rows = 0
        for pcol in predictor_cols:
            val_to_targets: Dict[str, Set[str]] = {}
            for ir, orow in aligned:
                pv = str(ir.get(pcol, "") or "").strip()
                tv = str(orow.get(dcol, "") or "").strip()
                if pv and tv:
                    val_to_targets.setdefault(pv, set()).add(tv)
            consistent = {pv: next(iter(tvs)) for pv, tvs in val_to_targets.items() if len(tvs) == 1}
            if consistent:
                for pv, tv in sorted(consistent.items()):
                    idx += 1
                    rules.append({
                        "id": f"AUTO_MAP_{idx:03d}",
                        "when": {pcol: {"equals": pv}},
                        "set": {dcol: tv},
                        "enabled": True,
                        "evidence": f"Observed `{pcol} == {pv!r}` -> `{dcol} = {tv!r}` in historical output",
                    })
                    learned_rows += sum(1 for ir, _ in aligned if str(ir.get(pcol, "") or "").strip() == pv)
                break
        if learned_rows < len(aligned):
            questions.append(
                f"Derived column '{dcol}': auto-learned rules cover {learned_rows}/{len(aligned)} row(s); "
                "please confirm general keyword/account rules or allow AI review queue for unseen vendors."
            )
    return rules, questions


def _run_blueprint_backtest(
    blueprint: Dict[str, Any],
    primary_rows: Sequence[Dict[str, str]],
    secondary_sources: Dict[str, Sequence[Dict[str, str]]],
    expected_rows: Sequence[Dict[str, str]],
    expected_headers: Sequence[str],
) -> Dict[str, Any]:
    """Replay the inferred blueprint on historical data and score exact cell accuracy."""
    accepted, rejected, _ = apply_filter_rules(
        primary_rows,
        blueprint.get("filter_rules") or [],
        secondary_sources=secondary_sources,
    )
    target_cols = sorted({
        k
        for r in (*(blueprint.get("business_scars") or []), *(blueprint.get("mapping_rules") or []))
        for k in (r.get("set") or {}).keys()
    })
    classified, review_q = apply_classification_and_scars(
        accepted,
        blueprint.get("mapping_rules") or [],
        blueprint.get("business_scars") or [],
        primary_key_column=blueprint.get("primary_key_column"),
        target_columns=target_cols,
    )
    _, projected = project_to_template(classified, blueprint.get("template_contract") or {})
    out_pk = (blueprint.get("truth_gate") or {}).get("output_key_column") or blueprint.get("output_key_column") or ""
    num_cols = list((blueprint.get("template_contract") or {}).get("sum_columns") or [])
    gold = verify_against_gold(
        projected,
        expected_rows,
        key_column=out_pk,
        compare_columns=expected_headers,
        numeric_columns=num_cols,
    )
    return {
        "accepted_rows": len(projected),
        "rejected_rows": len(rejected),
        "pending_review_rows": len(review_q),
        "gold_comparison": gold,
    }


def render_blueprint_report_md(blueprint: Dict[str, Any]) -> str:
    """Render a clean human-readable confirmation report before packaging."""
    bt = blueprint.get("backtest") or {}
    gold = bt.get("gold_comparison") or {}
    tpl = blueprint.get("template_contract") or {}
    priv = blueprint.get("privacy_policy") or {}

    lines = [
        f"# Workflow Discovery & Confirmation Report: `{blueprint['name']}`",
        "",
        f"> **Status:** `{blueprint['status']}`  ",
        f"> **Backtest Replay Accuracy vs Historical Output:** **`{gold.get('cell_accuracy_pct', 0)}%`** "
        f"(`{gold.get('status', 'N/A')}`, matched `{gold.get('cells_matched', 0)}/{gold.get('cells_checked', 0)}` cells)",
        "",
        "## 1. Discovered Files & Roles",
        f"- **Primary Input:** `{blueprint['primary_source']}` (`{blueprint['discovered_files']['primary_input']}`)",
    ]
    for sname, spath in (blueprint["discovered_files"].get("secondary_inputs") or {}).items():
        lines.append(f"- **Secondary Input:** `{sname}` (`{spath}`)")
    lines.append(f"- **Historical Output / Template:** `{blueprint['discovered_files']['historical_output']}`")

    lines.extend([
        "",
        "## 2. Inferred Output Template Contract",
        f"- **Sheet:** `{tpl.get('sheet_name', 'Report')}`",
        f"- **Columns ({len(tpl.get('headers') or [])}):** {', '.join(f'`{h}`' for h in (tpl.get('headers') or []))}",
        f"- **Live Formulas Detected:** `{len(tpl.get('template_formulas') or {})}`",
        f"- **Sum / Total Columns:** `{tpl.get('sum_columns', [])}`",
        "- **Column Mapping (Output <- Input):**",
    ])
    for oc, ic in (tpl.get("column_mapping") or {}).items():
        lines.append(f"  - `{oc}` <- `{ic}`")

    lines.extend(["", f"## 3. Inferred Filter & Reconciliation Rules ({len(blueprint.get('filter_rules') or [])})"])
    for r in blueprint.get("filter_rules") or []:
        lines.append(f"- **`{r['id']}`** (`{r['type']}`): {r.get('evidence', json.dumps(r, ensure_ascii=False))}")

    lines.extend(["", f"## 4. Inferred Classification / Mapping Rules ({len(blueprint.get('mapping_rules') or [])})"])
    tok_set = set((priv.get("tokenize_columns") or {}).keys())
    for m in blueprint.get("mapping_rules") or []:
        when_keys = set((m.get("when") or {}).keys())
        if when_keys & tok_set:
            lines.append(f"- **`{m['id']}`**: matches local private key `{sorted(when_keys)}` -> `{m.get('set')}` *(stored in local vault, excluded from shareable package)*")
        else:
            lines.append(f"- **`{m['id']}`**: `{m.get('when')}` -> `{m.get('set')}`")

    lines.extend(["", "## 5. Auto-Detected Privacy Protection (Local Reversible Token Vault)"])
    for col, cat in (priv.get("tokenize_columns") or {}).items():
        lines.append(f"- `{col}` -> `[{cat}_NNN]`")
    lines.append(f"- **Financial Money Scaling:** `{priv.get('scale_money_enabled', False)}` on `{priv.get('money_columns', [])}`")

    lines.extend(["", "## 6. Open Questions / Items for Your Confirmation"])
    qs = blueprint.get("open_questions") or []
    if qs:
        for q in qs:
            lines.append(f"- [ ] {q}")
    else:
        lines.append("- No open questions remaining.")

    if str(blueprint.get("status") or "") not in ("CONFIRMED", "CONFIRMED_AND_PACKAGED"):
        lines.extend([
            "",
            "## Next Step (Confirm or Customize)",
            "Reply in chat to confirm or request adjustments to any rule, column mapping, or privacy setting.",
            "",
        ])
    else:
        lines.append("")
    return "\n".join(lines)


def compute_blueprint_sha256(blueprint: Dict[str, Any]) -> str:
    """Deterministic SHA-256 digest over canonical blueprint semantics for approval binding."""
    canonical = {
        "name": blueprint.get("name"),
        "title": blueprint.get("title"),
        "domain": blueprint.get("domain"),
        "inputs_schema": blueprint.get("inputs_schema"),
        "privacy_policy": blueprint.get("privacy_policy"),
        "template_contract": blueprint.get("template_contract"),
        "filter_rules": blueprint.get("filter_rules"),
        "mapping_rules": blueprint.get("mapping_rules"),
        "business_scars": blueprint.get("business_scars"),
        "truth_gate": blueprint.get("truth_gate"),
    }
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_exact_backtest_pass(backtest: Optional[Dict[str, Any]]) -> bool:
    """Exact integer verification (no rounded float % shortcuts; zero pending review rows)."""
    if not isinstance(backtest, dict):
        return False
    if int(backtest.get("pending_review_rows", 0)) != 0:
        return False
    gold = backtest.get("gold_comparison")
    if not isinstance(gold, dict):
        return False
    return (
        gold.get("ok") is True
        and gold.get("status") == "GOLD_MATCH_100"
        and int(gold.get("cells_checked", 0)) > 0
        and int(gold.get("cells_matched", -1)) == int(gold.get("cells_checked", 0))
        and not (gold.get("missing_keys") or [])
        and not (gold.get("extra_keys") or [])
        and not (gold.get("mismatches") or [])
        and not (gold.get("duplicate_actual_keys") or [])
        and not (gold.get("duplicate_expected_keys") or [])
    )


def discover_workflow_from_folder(
    root: Path,
    name: str,
    folder: Optional[Path] = None,
    *,
    explicit_files: Optional[Sequence[Path]] = None,
    title: str = "",
    domain: str = "accounting",
    output_file: Optional[Path] = None,
    primary_input_file: Optional[Path] = None,
    scale_money: bool = False,
) -> Dict[str, Any]:
    """Scan a folder (or explicit authorized file list) of historical work, infer blueprint, and backtest it."""
    if explicit_files is not None:
        files: List[Path] = []
        for raw_fp in explicit_files:
            p = Path(raw_fp)
            if p.is_symlink():
                raise ValueError(f"SYMLINK_REJECTED: {p}")
            rp = p.resolve()
            if rp.is_file() and rp.suffix.lower() in _SUPPORTED_EXTS:
                files.append(rp)
        if not files:
            raise ValueError("NO_SUPPORTED_DOCUMENTS_FOUND in explicit_files")
    else:
        if folder is None:
            raise ValueError("DISCOVERY_FOLDER_OR_FILES_REQUIRED")
        files = _scan_folder_files(Path(folder))
    profiles = [_profile_file(p) for p in files]

    # Pick historical output/template file
    if output_file:
        out_raw = Path(output_file)
        if out_raw.is_symlink():
            raise ValueError(f"SYMLINK_REJECTED: {out_raw}")
        out_p = out_raw.resolve()
        out_prof = next((pr for pr in profiles if pr["path"].resolve() == out_p), None) or _profile_file(out_p)
    else:
        if len(profiles) < 2:
            raise ValueError("DISCOVERY_NEEDS_INPUT_AND_OUTPUT: folder must contain at least 1 input file and 1 historical output file (or pass --output)")
        # Rank output candidates by heuristic score + presence of formulas / smaller row count
        out_prof = max(profiles, key=lambda pr: (pr["out_score"], len(pr["formulas"]), -len(pr["rows"])))

    input_profs = [pr for pr in profiles if pr["path"].resolve() != out_prof["path"].resolve()]
    if not input_profs:
        raise ValueError("DISCOVERY_NO_INPUT_FILES: no input files remained after selecting historical output")

    # Pick primary input file via highest key overlap with historical output
    if primary_input_file:
        pi_raw = Path(primary_input_file)
        if pi_raw.is_symlink():
            raise ValueError(f"SYMLINK_REJECTED: {pi_raw}")
        pi_p = pi_raw.resolve()
        primary_prof = next((pr for pr in input_profs if pr["path"].resolve() == pi_p), None) or _profile_file(pi_p)
        in_key, out_key, overlap, matched_vals = _find_best_join_key(primary_prof, out_prof)
    else:
        scored_inputs = []
        for pr in input_profs:
            ik, ok, ov, mv = _find_best_join_key(pr, out_prof)
            scored_inputs.append((ov, len(mv), len(pr["rows"]), pr, ik, ok, mv))
        scored_inputs.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
        overlap, _, _, primary_prof, in_key, out_key, matched_vals = scored_inputs[0]

    if not in_key or not out_key:
        raise ValueError(
            f"DISCOVERY_NO_JOIN_KEY: could not align '{primary_prof['name']}' with historical output '{out_prof['name']}'"
        )

    # Assign stable logical source roles (decoupled from period-specific filenames like *_thang_10!)
    primary_logical = "primary_input"
    primary_prof["logical_name"] = primary_logical
    secondary_profs = [pr for pr in input_profs if pr["path"].resolve() != primary_prof["path"].resolve()]
    for s_idx, sp in enumerate(secondary_profs, start=1):
        sp["logical_name"] = f"secondary_input_{s_idx}"

    col_mapping, derived_cols = _infer_column_mapping(primary_prof, out_prof, in_key, out_key)
    filter_rules, filter_notes = _infer_contrastive_filters(
        primary_prof, secondary_profs, in_key, matched_vals, len(out_prof["rows"])
    )
    mapping_rules, map_questions = _infer_derived_mappings(
        primary_prof, out_prof, in_key, out_key, derived_cols
    )

    tpl_insp = inspect_template(out_prof["path"])
    out_num_cols = [c for c in tpl_insp.headers if _is_numeric_col(out_prof["rows"], c)]
    template_contract = {
        "schema_version": "1.0",
        "sheet_name": tpl_insp.sheet_name,
        "headers": tpl_insp.headers,
        "header_row": tpl_insp.header_row,
        "data_start_row": tpl_insp.data_start_row,
        "template_formulas": tpl_insp.formulas,
        "merged_cells": tpl_insp.merged_cells,
        "hidden_rows": tpl_insp.hidden_rows,
        "column_mapping": col_mapping,
        "defaults": {},
        "sum_columns": out_num_cols,
    }

    # Merge header-hint money columns WITH every column participating in inferred decimal equations
    # and output sum_columns — strictly verified numeric & disjoint from tokenize_columns!
    privacy = infer_privacy_policy(primary_prof["headers"])
    tok_keys = set((privacy.get("tokenize_columns") or {}).keys())
    coupled_money: Set[str] = {
        c for c in (privacy.get("money_columns") or [])
        if c not in tok_keys and _is_numeric_col(primary_prof["rows"], c)
    }
    for rule in filter_rules:
        if rule.get("type") == "decimal_equation":
            for c in rule.get("lhs_sum") or []:
                cs = str(c)
                if cs not in tok_keys and _is_numeric_col(primary_prof["rows"], cs):
                    coupled_money.add(cs)
            if rule.get("rhs"):
                rs = str(rule["rhs"])
                if rs not in tok_keys and _is_numeric_col(primary_prof["rows"], rs):
                    coupled_money.add(rs)
        elif rule.get("type") == "threshold_requires_match" and rule.get("amount_column"):
            ac = str(rule["amount_column"])
            if ac not in tok_keys and _is_numeric_col(primary_prof["rows"], ac):
                coupled_money.add(ac)
    for sc in out_num_cols:
        mapped_src = col_mapping.get(sc, sc)
        if mapped_src in primary_prof["headers"] and mapped_src not in tok_keys and _is_numeric_col(primary_prof["rows"], mapped_src):
            coupled_money.add(mapped_src)
    privacy["money_columns"] = sorted(coupled_money)
    if scale_money:
        privacy["scale_money_enabled"] = True

    inputs_schema = {
        "schema_version": "1.0",
        "primary_source": primary_logical,
        "sources": {
            primary_logical: {
                "role": "primary",
                "format": primary_prof["format"],
                "columns": primary_prof["headers"],
                "key_column": in_key,
                "original_sample_filename": primary_prof["name"],
                "sample_rows_seen": len(primary_prof["rows"]),
            },
            **{
                sp["logical_name"]: {
                    "role": "secondary",
                    "format": sp["format"],
                    "columns": sp["headers"],
                    "key_column": sp["headers"][0] if sp["headers"] else "",
                    "original_sample_filename": sp["name"],
                    "sample_rows_seen": len(sp["rows"]),
                }
                for sp in secondary_profs
            },
        },
    }

    truth_gate = {
        "schema_version": "1.0",
        "source_key_column": in_key,
        "output_key_column": out_key,
        "required_output_columns": tpl_insp.headers,
        "sum_columns": out_num_cols,
        "allow_pending_review": True,
    }

    # Ensure workflow skeleton exists (re-entrant if already initialized)
    wf_dir = _resolve_workflow_dir(root, name)
    if not (wf_dir / "workflow.json").exists():
        init_workflow(root, name, title=title, domain=domain)

    blueprint: Dict[str, Any] = {
        "schema_version": "1.0",
        "name": wf_dir.name,
        "title": title or wf_dir.name.replace("-", " ").title(),
        "domain": domain,
        "status": "AWAITING_USER_CONFIRMATION",
        "discovered_utc": _utc_now(),
        "primary_source": primary_logical,
        "primary_key_column": in_key,
        "output_key_column": out_key,
        "key_overlap_ratio": overlap,
        "backtest_stale": False,
        "discovered_files": {
            "source_folder": str(Path(folder).resolve()) if folder is not None else "",
            "primary_input": str(primary_prof["path"]),
            "secondary_inputs": {sp["logical_name"]: str(sp["path"]) for sp in secondary_profs},
            "historical_output": str(out_prof["path"]),
        },
        "inputs_schema": inputs_schema,
        "privacy_policy": privacy,
        "template_contract": template_contract,
        "filter_rules": filter_rules,
        "mapping_rules": mapping_rules,
        "business_scars": [],
        "truth_gate": truth_gate,
        "open_questions": filter_notes + map_questions,
    }

    sec_map = {sp["logical_name"]: sp["rows"] for sp in secondary_profs}
    blueprint["backtest"] = _run_blueprint_backtest(
        blueprint, primary_prof["rows"], sec_map, out_prof["rows"], tpl_insp.headers
    )
    blueprint["blueprint_sha256"] = compute_blueprint_sha256(blueprint)

    _write_json(wf_dir / "draft_blueprint.json", blueprint)
    report_md = render_blueprint_report_md(blueprint)
    (wf_dir / "BLUEPRINT_REPORT.md").write_text(report_md, encoding="utf-8")

    return {
        "ok": True,
        "status": "AWAITING_USER_CONFIRMATION",
        "workflow": wf_dir.name,
        "blueprint_sha256": blueprint["blueprint_sha256"],
        "blueprint_path": str(wf_dir / "draft_blueprint.json"),
        "report_md_path": str(wf_dir / "BLUEPRINT_REPORT.md"),
        "backtest": blueprint["backtest"],
        "inferred_summary": {
            "primary_input": primary_prof["name"],
            "primary_source_role": primary_logical,
            "secondary_inputs": [sp["name"] for sp in secondary_profs],
            "secondary_source_roles": [sp["logical_name"] for sp in secondary_profs],
            "historical_output": out_prof["name"],
            "join_key": f"{in_key} <-> {out_key}",
            "mapped_columns": len(col_mapping),
            "derived_columns": derived_cols,
            "filter_rules_count": len(filter_rules),
            "mapping_rules_count": len(mapping_rules),
            "protected_columns": list(privacy["tokenize_columns"].keys()),
            "scaled_money_columns": list(privacy["money_columns"]),
        },
        "open_questions": blueprint["open_questions"],
    }


def _deep_merge(base: Dict[str, Any], patch: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _upsert_rule(rules: List[Dict[str, Any]], new_rule: Dict[str, Any]) -> None:
    rid = str(new_rule.get("id") or "")
    if rid:
        for idx, existing in enumerate(rules):
            if str(existing.get("id") or "") == rid:
                rules[idx] = copy.deepcopy(new_rule)
                return
    rules.append(copy.deepcopy(new_rule))


_ALLOWED_PATCH_KEYS = {
    "title",
    "domain",
    "privacy_policy",
    "template_contract",
    "filter_rules",
    "mapping_rules",
    "business_scars",
    "truth_gate",
}


def _summarize_backtest_no_pii(backtest: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Return integer replay summary counts without echoing raw cell values or sensitive keys."""
    if not isinstance(backtest, dict):
        return None
    gc = backtest.get("gold_comparison") or {}
    return {
        "accepted_rows": backtest.get("accepted_rows", 0),
        "rejected_rows": backtest.get("rejected_rows", 0),
        "pending_review_rows": backtest.get("pending_review_rows", 0),
        "gold_comparison": {
            "ok": bool(gc.get("ok", False)),
            "status": gc.get("status", "N/A"),
            "expected_rows": gc.get("expected_rows", 0),
            "actual_rows": gc.get("actual_rows", 0),
            "cells_checked": gc.get("cells_checked", 0),
            "cells_matched": gc.get("cells_matched", 0),
            "cell_accuracy_pct": gc.get("cell_accuracy_pct", 0.0),
            "missing_rows_count": len(gc.get("missing_keys") or []),
            "extra_rows_count": len(gc.get("extra_keys") or []),
            "mismatched_cells_count": len(gc.get("mismatches") or []),
        },
    }


def customize_blueprint(
    root: Path,
    name: str,
    *,
    patch: Optional[Dict[str, Any]] = None,
    add_filter_rule: Optional[Dict[str, Any]] = None,
    add_mapping_rule: Optional[Dict[str, Any]] = None,
    add_business_scar: Optional[Dict[str, Any]] = None,
    remove_rule_ids: Optional[Sequence[str]] = None,
    resolve_questions: bool = False,
) -> Dict[str, Any]:
    """Customize allowlisted sections of a draft blueprint and immediately re-run historical backtest."""
    wf_dir = _resolve_workflow_dir(root, name)
    bp_path = wf_dir / "draft_blueprint.json"
    if not bp_path.exists():
        raise FileNotFoundError(f"DRAFT_BLUEPRINT_NOT_FOUND: workflow draft '{name}' has not been initialized yet")

    bp = _read_json(bp_path)
    if patch:
        if not isinstance(patch, dict):
            raise ValueError("INVALID_PATCH: expected dict")
        disallowed = sorted(set(patch.keys()) - _ALLOWED_PATCH_KEYS)
        if disallowed:
            raise ValueError(f"DISALLOWED_PATCH_KEYS: {disallowed} (allowed: {sorted(_ALLOWED_PATCH_KEYS)})")
        bp = _deep_merge(bp, patch)
    if remove_rule_ids:
        rm_set = {str(x).strip() for x in remove_rule_ids if str(x).strip()}
        for list_key in ("filter_rules", "mapping_rules", "business_scars"):
            bp[list_key] = [r for r in (bp.get(list_key) or []) if str(r.get("id") or "") not in rm_set]
    if add_filter_rule:
        _upsert_rule(bp.setdefault("filter_rules", []), add_filter_rule)
    if add_mapping_rule:
        _upsert_rule(bp.setdefault("mapping_rules", []), add_mapping_rule)
    if add_business_scar:
        _upsert_rule(bp.setdefault("business_scars", []), add_business_scar)
    if resolve_questions:
        bp["open_questions"] = []
    bp["status"] = "AWAITING_USER_CONFIRMATION"
    bp["customized_utc"] = _utc_now()

    # Re-run live backtest if historical files are still accessible locally; otherwise mark stale (fail-closed!)
    df = bp.get("discovered_files") or {}
    p_in = Path(df.get("primary_input", ""))
    p_out = Path(df.get("historical_output", ""))
    if p_in.is_file() and p_out.is_file() and not bp.get("blank_template_mode", False):
        _, p_rows, _ = read_records(p_in)
        o_headers, o_rows, _ = read_records(p_out)
        if o_rows:
            sec_map = {}
            for sname, spath in (df.get("secondary_inputs") or {}).items():
                if Path(spath).is_file():
                    _, srows, _ = read_records(Path(spath))
                    sec_map[sname] = srows
            bp["backtest"] = _run_blueprint_backtest(bp, p_rows, sec_map, o_rows, o_headers)
            bp["backtest_stale"] = False
        else:
            bp["backtest_stale"] = True
    else:
        bp["backtest_stale"] = True

    bp["blueprint_sha256"] = compute_blueprint_sha256(bp)
    _write_json(bp_path, bp)
    (wf_dir / "BLUEPRINT_REPORT.md").write_text(render_blueprint_report_md(bp), encoding="utf-8")
    return {
        "ok": True,
        "status": bp["status"],
        "workflow": wf_dir.name,
        "blueprint_sha256": bp["blueprint_sha256"],
        "backtest_stale": bool(bp.get("backtest_stale", False)),
        "backtest": _summarize_backtest_no_pii(bp.get("backtest")),
        "open_questions": bp.get("open_questions"),
    }


def _split_shareable_and_private_rules(
    rules: Sequence[Dict[str, Any]],
    tokenize_columns: Dict[str, str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Split rules referencing sensitive/tokenized columns (local vault-only) from generic shareable rules."""
    tok_set = set(tokenize_columns.keys())
    shareable: List[Dict[str, Any]] = []
    private_only: List[Dict[str, Any]] = []
    for raw_r in rules:
        clean_r = copy.deepcopy(raw_r)
        clean_r.pop("evidence", None)
        when_cols = set((clean_r.get("when") or {}).keys())
        if when_cols & tok_set:
            private_only.append(clean_r)
        else:
            shareable.append(clean_r)
    return shareable, private_only


def _scrub_blueprint_for_shareable_package(
    bp: Dict[str, Any],
    shareable_mappings: List[Dict[str, Any]],
    private_mappings_count: int,
) -> Dict[str, Any]:
    """Strip absolute paths, sample evidence, raw mismatches, and private learned rules before packaging."""
    clean = copy.deepcopy(bp)
    df = clean.get("discovered_files") or {}
    clean["discovered_files"] = {
        "primary_input": Path(str(df.get("primary_input", ""))).name if df.get("primary_input") else "",
        "secondary_inputs": {
            k: Path(str(v)).name for k, v in (df.get("secondary_inputs") or {}).items()
        },
        "historical_output": Path(str(df.get("historical_output", ""))).name if df.get("historical_output") else "",
    }
    for r in clean.get("filter_rules") or []:
        r.pop("evidence", None)
    clean["mapping_rules"] = copy.deepcopy(shareable_mappings)
    clean["private_learned_mappings_count"] = private_mappings_count
    bt = clean.get("backtest")
    if isinstance(bt, dict) and isinstance(bt.get("gold_comparison"), dict):
        gc = bt["gold_comparison"]
        gc["mismatches"] = []
        gc["missing_keys"] = []
        gc["extra_keys"] = []
    return clean


def _verify_clean_zip(zip_path: Path, forbidden_substrings: Sequence[str]) -> None:
    """Fail-closed post-package ZIP audit verifying zero private dirs, vault dumps, or local path leaks."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            base = Path(name).name
            if (
                any(seg in name.split("/") for seg in ("vault", "runs", "gold_samples"))
                or base.endswith((".vault.json", ".0600.json", ".lock"))
                or "private_vault" in base
            ):
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_PRIVATE_ENTRY: {name}")
            if name.endswith((".json", ".md", ".txt")):
                body = zf.read(name).decode("utf-8", errors="replace")
                if '"token_to_raw"' in body or "LOCAL PRIVATE VAULT ONLY" in body:
                    raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_VAULT_CONTENT in {name}")
                for bad in forbidden_substrings:
                    if bad and len(bad) >= 4 and bad in body:
                        raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_LOCAL_PATH_LEAK in {name}")


def confirm_and_package_blueprint(
    root: Path,
    name: str,
    *,
    approved: bool = False,
    expected_blueprint_sha256: str = "",
    require_digest: bool = False,
    allow_unverified_backtest: bool = False,
    package: bool = True,
    out_zip: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fail-closed Confirmation Gate: binds approval to digest, separates private rules, audits staged ZIP atomically."""
    wf_dir = _resolve_workflow_dir(root, name)
    bp_path = wf_dir / "draft_blueprint.json"
    if not bp_path.exists():
        raise FileNotFoundError(f"DRAFT_BLUEPRINT_NOT_FOUND: {bp_path}")

    bp = _read_json(bp_path)
    current_sha = compute_blueprint_sha256(bp)
    bp["blueprint_sha256"] = current_sha

    if not approved:
        return {
            "ok": False,
            "status": "AWAITING_USER_CONFIRMATION",
            "workflow": wf_dir.name,
            "blueprint_sha256": current_sha,
            "message": "Explicit user approval is required before locking and packaging the workflow.",
            "report_md_path": str(wf_dir / "BLUEPRINT_REPORT.md"),
            "open_questions": bp.get("open_questions") or [],
        }

    if require_digest and not expected_blueprint_sha256.strip():
        return {
            "ok": False,
            "status": "MISSING_BLUEPRINT_DIGEST",
            "workflow": wf_dir.name,
            "current_blueprint_sha256": current_sha,
            "message": "expected_blueprint_sha256 is required to bind approval to the exact draft reviewed by the user.",
        }

    if expected_blueprint_sha256 and expected_blueprint_sha256.strip() != current_sha:
        return {
            "ok": False,
            "status": "BLUEPRINT_DIGEST_MISMATCH",
            "workflow": wf_dir.name,
            "expected_blueprint_sha256": expected_blueprint_sha256,
            "current_blueprint_sha256": current_sha,
            "message": "Draft blueprint changed since the user reviewed it; please re-present the latest summary for confirmation.",
        }

    if bp.get("open_questions"):
        return {
            "ok": False,
            "status": "OPEN_QUESTIONS_UNRESOLVED",
            "workflow": wf_dir.name,
            "blueprint_sha256": current_sha,
            "open_questions": bp.get("open_questions") or [],
            "message": "Unresolved open questions remain; resolve or customize before locking and packaging.",
        }

    exact_bt = _is_exact_backtest_pass(bp.get("backtest"))
    stale_bt = bool(bp.get("backtest_stale", False))
    if (stale_bt or not exact_bt) and not allow_unverified_backtest:
        return {
            "ok": False,
            "status": "BACKTEST_STALE_REVERIFY_REQUIRED" if stale_bt else "BACKTEST_NOT_EXACT_100",
            "workflow": wf_dir.name,
            "blueprint_sha256": current_sha,
            "backtest_stale": stale_bt,
            "backtest": _summarize_backtest_no_pii(bp.get("backtest")),
            "message": (
                "Historical backtest is stale or not an exact 100% match. Re-verify against historical "
                "samples or explicitly confirm user-customized rule delta (`allow_unverified_backtest=true`)."
            ),
        }

    # Separate private learned mappings & business scars (referencing tokenized vendor/PII columns) into local vault/ ONLY!
    tok_cols = dict((bp.get("privacy_policy") or {}).get("tokenize_columns") or {})
    shareable_mappings, private_mappings = _split_shareable_and_private_rules(
        bp.get("mapping_rules") or [], tok_cols
    )
    shareable_scars, private_scars = _split_shareable_and_private_rules(
        bp.get("business_scars") or [], tok_cols
    )
    clean_filters = [
        {k: v for k, v in r.items() if k != "evidence"} for r in (bp.get("filter_rules") or [])
    ]

    # Collect all local parent directories to assert ZERO path leaks in shareable ZIP!
    df = bp.get("discovered_files") or {}
    forbidden_paths: Set[str] = set()
    for raw_p in (
        df.get("source_folder"),
        df.get("primary_input"),
        df.get("historical_output"),
        *(df.get("secondary_inputs") or {}).values(),
    ):
        if raw_p:
            ps = str(raw_p).strip()
            p_obj = Path(ps)
            if p_obj.is_absolute():
                forbidden_paths.add(str(p_obj))
                if p_obj.parent != p_obj:
                    forbidden_paths.add(str(p_obj.parent))

    # Commit scrubbed canonical workflow files + local-only private mappings in vault/
    meta = _read_json(wf_dir / "workflow.json", {})
    meta["title"] = bp.get("title", meta.get("title", wf_dir.name))
    meta["domain"] = bp.get("domain", meta.get("domain", "accounting"))
    meta["approved_utc"] = _utc_now()
    meta["updated_utc"] = _utc_now()
    meta["confirmed_blueprint_sha256"] = current_sha
    meta["backtest_verified_exact"] = bool(exact_bt and not stale_bt)
    meta["discovery_backtest_accuracy_pct"] = (
        (bp.get("backtest") or {}).get("gold_comparison", {}).get("cell_accuracy_pct")
        if not stale_bt
        else None
    )
    _write_json(wf_dir / "workflow.json", meta)
    _write_json(wf_dir / "inputs_schema.json", bp["inputs_schema"])
    _write_json(wf_dir / "privacy_policy.json", bp["privacy_policy"])
    _write_json(wf_dir / "templates" / "template_contract.json", bp["template_contract"])
    _write_json(wf_dir / "rules" / "filter_rules.json", clean_filters)
    _write_json(wf_dir / "rules" / "mapping_rules.json", shareable_mappings)
    _write_json(wf_dir / "rules" / "business_scars.json", shareable_scars)
    _write_json(wf_dir / "checks" / "truth_gate.json", bp["truth_gate"])

    if private_mappings:
        priv_map_path = wf_dir / "vault" / "private_mapping_rules.json"
        _write_json(priv_map_path, private_mappings)
        if os.name == "posix":
            os.chmod(priv_map_path, 0o600)
    if private_scars:
        priv_scar_path = wf_dir / "vault" / "private_business_scars.json"
        _write_json(priv_scar_path, private_scars)
        if os.name == "posix":
            os.chmod(priv_scar_path, 0o600)

    _mark_step(wf_dir, "01_ingest_and_shield", "configured", "confirmed_from_discovery")
    _mark_step(wf_dir, "02_filter_and_validate", "configured", f"rules={len(clean_filters)}")
    _mark_step(wf_dir, "03_reconcile_and_classify", "configured", f"mappings={len(shareable_mappings)}, private={len(private_mappings)}")
    _mark_step(wf_dir, "04_fill_template", "configured", f"cols={len(bp['template_contract'].get('headers') or [])}")
    _mark_step(wf_dir, "05_truth_gate_and_restore", "configured", "confirmed_truth_gate")

    bp_clean = _scrub_blueprint_for_shareable_package(bp, shareable_mappings, len(private_mappings))
    bp_clean["business_scars"] = copy.deepcopy(shareable_scars)
    bp_clean["private_business_scars_count"] = len(private_scars)
    bp_clean["confirmed_utc"] = _utc_now()
    bp_clean["status"] = "CONFIRMED"
    _write_json(bp_path, bp_clean)
    (wf_dir / "BLUEPRINT_REPORT.md").write_text(render_blueprint_report_md(bp_clean), encoding="utf-8")
    render_workflow_skill_md(wf_dir)

    pkg_res = None
    final_status = "CONFIRMED"
    if package:
        # Stage ZIP to temp file, verify hygiene fail-closed, unlink on error, atomic replace on PASS!
        final_zip = Path(out_zip) if out_zip else (wf_dir.parent / f"{wf_dir.name}.kintsugi-workflow.zip")
        final_zip.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_zip_str = tempfile.mkstemp(prefix=".wf_stage_", suffix=".zip", dir=str(final_zip.parent))
        os.close(fd)
        tmp_zip = Path(tmp_zip_str)
        try:
            pkg_res = package_workflow(root, wf_dir.name, out_zip=tmp_zip)
            _verify_clean_zip(tmp_zip, sorted(forbidden_paths))
            os.replace(tmp_zip, final_zip)
            pkg_res["zip_path"] = str(final_zip)
        except Exception:
            if tmp_zip.exists():
                tmp_zip.unlink()
            raise
        # Keep draft_blueprint.json UNMODIFIED after packaging so manifest.json SHA-256 stays 100% valid!
        final_status = "CONFIRMED_AND_PACKAGED"

    return {
        "ok": True,
        "status": final_status,
        "workflow": wf_dir.name,
        "blueprint_sha256": current_sha,
        "backtest_verified_exact": bool(exact_bt and not stale_bt),
        "private_mappings_kept_local": len(private_mappings),
        "workflow_dir": str(wf_dir),
        "skill_md": str(wf_dir / "WORKFLOW_SKILL.md"),
        "package": pkg_res,
    }
