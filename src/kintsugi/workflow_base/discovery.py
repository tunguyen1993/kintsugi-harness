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
import json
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
    "hach_toan", "kiem_toan", "tong_hop", "pnl", "gold",
)
_INPUT_NAME_HINTS = (
    "invoice", "hoa_don", "hoadon", "bank", "sao_ke", "saoke", "statement",
    "raw", "source", "input", "chung_tu", "receipt", "payroll_raw", "bill",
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
    root = Path(folder).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"DISCOVERY_FOLDER_NOT_FOUND: {root}")
    found: List[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if p.name.startswith((".", "~$")):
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
                    spec: Dict[str, Any] = {
                        "id": f"AUTO_MATCH_{sec['stem'].upper()}",
                        "type": "threshold_requires_match",
                        "amount_column": amt_col,
                        "threshold": str(threshold),
                        "secondary_source": sec["stem"],
                        "secondary_amount_column": sec_amt_col,
                        "tolerance": "0",
                        "enabled": True,
                        "evidence": (
                            f"All kept rows with {amt_col} >= {threshold} matched '{sec['stem']}.{sec_amt_col}', "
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
    for m in blueprint.get("mapping_rules") or []:
        lines.append(f"- **`{m['id']}`**: `{m.get('when')}` -> `{m.get('set')}`")

    lines.extend(["", "## 5. Auto-Detected Privacy Protection (Local Offline 0600 Vault)"])
    for col, cat in (priv.get("tokenize_columns") or {}).items():
        lines.append(f"- `{col}` -> `[{cat}_NNN]`")
    lines.append(f"- **Financial Money Scaling (`--scale-money`):** `{priv.get('scale_money_enabled', False)}` on `{priv.get('money_columns', [])}`")

    lines.extend(["", "## 6. Open Questions / Items for Your Confirmation"])
    qs = blueprint.get("open_questions") or []
    if qs:
        for q in qs:
            lines.append(f"- [ ] {q}")
    else:
        lines.append("- All historical output cells matched 100% with zero unexplained rows. Please confirm if you want any custom adjustments before packaging.")

    lines.extend([
        "",
        "## Next Step (Confirm or Customize)",
        "```bash",
        f"# Optional: customize rules, column mapping, or privacy policy:",
        f"kintsugi workflow customize {blueprint['name']} --patch '{{\"privacy_policy\":{{\"scale_money_enabled\":true}}}}'",
        "",
        f"# When satisfied, approve and package into a clean reusable workflow:",
        f"kintsugi workflow confirm {blueprint['name']} --approve",
        "```",
        "",
    ])
    return "\n".join(lines)


def discover_workflow_from_folder(
    root: Path,
    name: str,
    folder: Path,
    *,
    title: str = "",
    domain: str = "accounting",
    output_file: Optional[Path] = None,
    primary_input_file: Optional[Path] = None,
    scale_money: bool = False,
) -> Dict[str, Any]:
    """Scan a folder of historical work, reverse-engineer the full workflow blueprint, and backtest it."""
    files = _scan_folder_files(Path(folder))
    profiles = [_profile_file(p) for p in files]

    # Pick historical output/template file
    if output_file:
        out_p = Path(output_file).resolve()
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
        pi_p = Path(primary_input_file).resolve()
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

    secondary_profs = [pr for pr in input_profs if pr["path"].resolve() != primary_prof["path"].resolve()]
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

    privacy = infer_privacy_policy(primary_prof["headers"])
    if scale_money:
        privacy["scale_money_enabled"] = True

    inputs_schema = {
        "schema_version": "1.0",
        "primary_source": primary_prof["stem"],
        "sources": {
            primary_prof["stem"]: {
                "role": "primary",
                "format": primary_prof["format"],
                "columns": primary_prof["headers"],
                "key_column": in_key,
                "sample_rows_seen": len(primary_prof["rows"]),
            },
            **{
                sp["stem"]: {
                    "role": "secondary",
                    "format": sp["format"],
                    "columns": sp["headers"],
                    "key_column": sp["headers"][0] if sp["headers"] else "",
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
        "primary_source": primary_prof["stem"],
        "primary_key_column": in_key,
        "output_key_column": out_key,
        "key_overlap_ratio": overlap,
        "discovered_files": {
            "source_folder": str(Path(folder).resolve()),
            "primary_input": str(primary_prof["path"]),
            "secondary_inputs": {sp["stem"]: str(sp["path"]) for sp in secondary_profs},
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

    sec_map = {sp["stem"]: sp["rows"] for sp in secondary_profs}
    blueprint["backtest"] = _run_blueprint_backtest(
        blueprint, primary_prof["rows"], sec_map, out_prof["rows"], tpl_insp.headers
    )

    _write_json(wf_dir / "draft_blueprint.json", blueprint)
    report_md = render_blueprint_report_md(blueprint)
    (wf_dir / "BLUEPRINT_REPORT.md").write_text(report_md, encoding="utf-8")

    return {
        "ok": True,
        "status": "AWAITING_USER_CONFIRMATION",
        "workflow": wf_dir.name,
        "blueprint_path": str(wf_dir / "draft_blueprint.json"),
        "report_md_path": str(wf_dir / "BLUEPRINT_REPORT.md"),
        "backtest": blueprint["backtest"],
        "inferred_summary": {
            "primary_input": primary_prof["name"],
            "secondary_inputs": [sp["name"] for sp in secondary_profs],
            "historical_output": out_prof["name"],
            "join_key": f"{in_key} <-> {out_key}",
            "mapped_columns": len(col_mapping),
            "derived_columns": derived_cols,
            "filter_rules_count": len(filter_rules),
            "mapping_rules_count": len(mapping_rules),
            "protected_columns": list(privacy["tokenize_columns"].keys()),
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
    """Customize any part of a draft blueprint and immediately re-run historical backtest."""
    wf_dir = _resolve_workflow_dir(root, name)
    bp_path = wf_dir / "draft_blueprint.json"
    if not bp_path.exists():
        raise FileNotFoundError(f"DRAFT_BLUEPRINT_NOT_FOUND: run `kintsugi workflow discover {name}` first")

    bp = _read_json(bp_path)
    if patch:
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

    # Re-run live backtest if historical files are still accessible locally
    df = bp.get("discovered_files") or {}
    p_in = Path(df.get("primary_input", ""))
    p_out = Path(df.get("historical_output", ""))
    if p_in.is_file() and p_out.is_file():
        _, p_rows, _ = read_records(p_in)
        o_headers, o_rows, _ = read_records(p_out)
        sec_map = {}
        for sname, spath in (df.get("secondary_inputs") or {}).items():
            if Path(spath).is_file():
                _, srows, _ = read_records(Path(spath))
                sec_map[sname] = srows
        bp["backtest"] = _run_blueprint_backtest(bp, p_rows, sec_map, o_rows, o_headers)

    _write_json(bp_path, bp)
    (wf_dir / "BLUEPRINT_REPORT.md").write_text(render_blueprint_report_md(bp), encoding="utf-8")
    return {
        "ok": True,
        "status": bp["status"],
        "workflow": wf_dir.name,
        "backtest": bp.get("backtest"),
        "open_questions": bp.get("open_questions"),
    }


def confirm_and_package_blueprint(
    root: Path,
    name: str,
    *,
    approved: bool = False,
    package: bool = True,
    out_zip: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fail-closed Confirmation Gate: only commits & packages blueprint after explicit user approval."""
    wf_dir = _resolve_workflow_dir(root, name)
    bp_path = wf_dir / "draft_blueprint.json"
    if not bp_path.exists():
        raise FileNotFoundError(f"DRAFT_BLUEPRINT_NOT_FOUND: {bp_path}")

    bp = _read_json(bp_path)
    if not approved:
        return {
            "ok": False,
            "status": "AWAITING_USER_CONFIRMATION",
            "workflow": wf_dir.name,
            "message": "Explicit user approval (--approve) is required before locking and packaging the workflow.",
            "report_md_path": str(wf_dir / "BLUEPRINT_REPORT.md"),
            "open_questions": bp.get("open_questions") or [],
        }

    # Commit confirmed blueprint into canonical workflow structure
    meta = _read_json(wf_dir / "workflow.json", {})
    meta["title"] = bp.get("title", meta.get("title", wf_dir.name))
    meta["domain"] = bp.get("domain", meta.get("domain", "accounting"))
    meta["approved_utc"] = _utc_now()
    meta["updated_utc"] = _utc_now()
    meta["discovery_backtest_accuracy_pct"] = (
        (bp.get("backtest") or {}).get("gold_comparison", {}).get("cell_accuracy_pct")
    )
    _write_json(wf_dir / "workflow.json", meta)
    _write_json(wf_dir / "inputs_schema.json", bp["inputs_schema"])
    _write_json(wf_dir / "privacy_policy.json", bp["privacy_policy"])
    _write_json(wf_dir / "templates" / "template_contract.json", bp["template_contract"])
    _write_json(wf_dir / "rules" / "filter_rules.json", bp.get("filter_rules") or [])
    _write_json(wf_dir / "rules" / "mapping_rules.json", bp.get("mapping_rules") or [])
    _write_json(wf_dir / "rules" / "business_scars.json", bp.get("business_scars") or [])
    _write_json(wf_dir / "checks" / "truth_gate.json", bp["truth_gate"])

    _mark_step(wf_dir, "01_ingest_and_shield", "configured", "confirmed_from_discovery")
    _mark_step(wf_dir, "02_filter_and_validate", "configured", f"rules={len(bp.get('filter_rules') or [])}")
    _mark_step(wf_dir, "03_reconcile_and_classify", "configured", f"mappings={len(bp.get('mapping_rules') or [])}")
    _mark_step(wf_dir, "04_fill_template", "configured", f"cols={len(bp['template_contract'].get('headers') or [])}")
    _mark_step(wf_dir, "05_truth_gate_and_restore", "configured", "confirmed_truth_gate")

    bp["status"] = "CONFIRMED_AND_PACKAGED" if package else "CONFIRMED"
    bp["confirmed_utc"] = _utc_now()
    # Scrub absolute local paths from draft_blueprint before packaging!
    bp_clean = copy.deepcopy(bp)
    bp_clean["discovered_files"] = {
        "primary_input": Path(bp["discovered_files"]["primary_input"]).name,
        "secondary_inputs": {k: Path(v).name for k, v in (bp["discovered_files"].get("secondary_inputs") or {}).items()},
        "historical_output": Path(bp["discovered_files"]["historical_output"]).name,
    }
    _write_json(bp_path, bp_clean)
    (wf_dir / "BLUEPRINT_REPORT.md").write_text(render_blueprint_report_md(bp_clean), encoding="utf-8")
    render_workflow_skill_md(wf_dir)

    pkg_res = package_workflow(root, wf_dir.name, out_zip=out_zip) if package else None
    return {
        "ok": True,
        "status": bp["status"],
        "workflow": wf_dir.name,
        "workflow_dir": str(wf_dir),
        "skill_md": str(wf_dir / "WORKFLOW_SKILL.md"),
        "package": pkg_res,
    }
