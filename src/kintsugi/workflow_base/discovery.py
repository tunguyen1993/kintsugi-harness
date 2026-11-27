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
import re
import tempfile
import zipfile
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from kintsugi.workflow_base.approval_ledger import ApprovalLedger, _ensure_private_vault_dir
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
    compute_effective_rules_sha256,
    init_workflow,
    render_workflow_skill_md,
    stage_and_verify_shareable_zip,
)
from kintsugi.workflow_base.tabular_io import inspect_template, read_records
from kintsugi.workflow_base.vault import (
    _format_exact_decimal,
    _vault_file_lock,
    fold_vietnamese_ascii,
    infer_privacy_policy,
    parse_decimal_strict,
    scan_text_for_inline_pii,
)

_FORBIDDEN_APPROVER_NAMES = {"", "ai", "llm", "model", "assistant", "bot", "agent", "auto", "system"}
_GENERIC_DESC_STOPWORDS = {
    "dich", "vu", "thang", "nam", "quy", "mua", "ban", "thue", "chi", "tra", "cho", "cua", "tai", "cong",
    "ty", "cty", "hoa", "don", "thanh", "toan", "phi", "tien", "ky", "so", "theo",
    "hd", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t11", "t12",
    "for", "the", "and", "with", "from", "month", "invoice", "service", "payment",
}
_COMPANY_PREFIX_RE = re.compile(
    r"^(?:cong\s+ty\s+(?:tnhh\s+|cp\s+|co\s+phan\s+)?|cty\s+(?:tnhh\s+|cp\s+)?|company\s+|corp\.?\s+)",
    re.IGNORECASE,
)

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


def _try_decimal(v: Any, locale: str = "auto") -> Optional[Decimal]:
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return parse_decimal_strict(s, locale=locale)
    except ValueError:
        return None


_NON_NUMERIC_CODE_HINTS = (
    "code", "account", "tk_", "tai_khoan", "tax_id", "mst", "ma_so_thue",
    "bank", "stk", "so_tk", "phone", "sdt", "cccd", "cmnd", "ssn", "zip",
    "postal", "invoice_no", "so_hd", "doc_no", "voucher",
)


def _is_numeric_col(rows: Sequence[Dict[str, str]], col: str, *, locale: str = "auto") -> bool:
    cl = col.strip().lower().replace("-", "_").replace(" ", "_")
    if cl == "id" or cl.endswith("_id") or any(h in cl for h in _NON_NUMERIC_CODE_HINTS):
        return False
    vals = [str(r.get(col, "") or "").strip() for r in rows if str(r.get(col, "") or "").strip()]
    if not vals:
        return False
    if any(v.startswith("0") and len(v) >= 6 and v.isdigit() for v in vals):
        return False
    parsed = sum(1 for v in vals if _try_decimal(v, locale=locale) is not None)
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


def _find_best_join_key_detailed(
    in_profile: Dict[str, Any],
    out_profile: Dict[str, Any],
    *,
    locale_number_format: str = "auto",
) -> Dict[str, Any]:
    """Find best join key with explicit tie detection, empty-key count, and strict overlap ratio."""
    in_rows = in_profile["rows"]
    out_rows = out_profile["rows"]
    total_out = len(out_rows)
    if not in_rows or not out_rows:
        return {
            "in_key": "",
            "out_key": "",
            "overlap": 0.0,
            "matched_values": set(),
            "tied_candidates": [],
            "empty_out_keys": 0,
            "duplicate_out_keys": 0,
            "total_out_rows": total_out,
        }

    in_loc = "us" if str(in_profile.get("format") or "").lower() == "xlsx" else locale_number_format
    out_loc = "us" if str(out_profile.get("format") or "").lower() == "xlsx" else locale_number_format
    candidates: List[Tuple[float, int, float, str, str, Set[str], int, int]] = []
    for oc in out_profile["headers"]:
        raw_o = [_norm_val(r.get(oc, "")) for r in out_rows]
        empty_o = sum(1 for v in raw_o if not v)
        non_empty_o = [v for v in raw_o if v]
        o_vals = set(non_empty_o)
        dup_o = len(non_empty_o) - len(o_vals)
        if not o_vals:
            continue
        # Key columns should be nearly unique among non-empty output keys (so empty keys still surface cleanly!)
        o_unique_ratio = len(o_vals) / max(1, len(non_empty_o))
        if o_unique_ratio < 0.7:
            continue
        for ic in in_profile["headers"]:
            if (
                _is_numeric_col(in_rows, ic, locale=in_loc)
                and _is_numeric_col(out_rows, oc, locale=out_loc)
            ):
                # Avoid picking plain money amounts as join keys when IDs exist
                continue
            i_vals = {_norm_val(r.get(ic, "")) for r in in_rows if _norm_val(r.get(ic, ""))}
            if not i_vals:
                continue
            shared = o_vals & i_vals
            if not shared:
                continue
            # Strict coverage counts empty/missing output keys in denominator (never hides missing keys!)
            strict_cov = len(shared) / max(1, total_out)
            pair_l = (ic + " " + oc).lower()
            bonus = 0.0
            if any(k in pair_l for k in ("invoice_no", "so_hd", "so_hoa_don", "order_id", "ma_don", "emp_id", "ma_nv", "voucher", "doc_no", "ma_gd", "record_id")):
                bonus += 0.25
            elif any(k in pair_l for k in ("no", "id", "so_", "ma_", "code", "ref", "key")):
                bonus += 0.15
            # Entity attributes (tax_id/mst/phone/email/bank/vendor) are weaker row keys than document IDs
            if any(k in pair_l for k in ("tax_id", "mst", "ma_so_thue", "email", "phone", "sdt", "stk", "bank_acct", "bank_account", "vendor", "ten_ncc")):
                bonus -= 0.10
            if _is_date_col(out_rows, oc):
                bonus -= 0.35
            score = round(strict_cov + bonus, 6)
            candidates.append((score, len(shared), strict_cov, ic, oc, shared, empty_o, dup_o))

    if not candidates:
        return {
            "in_key": "",
            "out_key": "",
            "overlap": 0.0,
            "matched_values": set(),
            "tied_candidates": [],
            "empty_out_keys": 0,
            "duplicate_out_keys": 0,
            "total_out_rows": total_out,
        }

    candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
    top = candidates[0]
    tied = [
        (c[3], c[4], round(c[2], 4))
        for c in candidates
        if abs(c[0] - top[0]) < 1e-9 and c[1] == top[1]
    ]
    return {
        "in_key": top[3],
        "out_key": top[4],
        "overlap": round(min(1.0, top[2]), 4),
        "matched_values": top[5],
        "tied_candidates": tied,
        "empty_out_keys": top[6],
        "duplicate_out_keys": top[7],
        "total_out_rows": total_out,
    }


def _find_best_join_key(
    in_profile: Dict[str, Any],
    out_profile: Dict[str, Any],
    *,
    locale_number_format: str = "auto",
) -> Tuple[str, str, float, Set[str]]:
    """Find (input_key_col, output_key_col, overlap_ratio, matched_values) via value overlap."""
    det = _find_best_join_key_detailed(
        in_profile, out_profile, locale_number_format=locale_number_format
    )
    return det["in_key"], det["out_key"], det["overlap"], det["matched_values"]


def _infer_column_mapping(
    in_profile: Dict[str, Any],
    out_profile: Dict[str, Any],
    in_key: str,
    out_key: str,
    *,
    locale_number_format: str = "auto",
    in_locale: Optional[str] = None,
    out_locale: Optional[str] = None,
) -> Tuple[Dict[str, str], List[str]]:
    """Infer exact output_col -> input_col mapping by comparing aligned cell values."""
    eff_in_loc = in_locale or ("us" if str(in_profile.get("format") or "").lower() == "xlsx" else locale_number_format)
    eff_out_loc = out_locale or ("us" if str(out_profile.get("format") or "").lower() == "xlsx" else locale_number_format)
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
                    di = _try_decimal(iv, locale=eff_in_loc)
                    do = _try_decimal(ov, locale=eff_out_loc)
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
    *,
    locale_number_format: str = "auto",
    in_locale: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Contrast kept_rows vs dropped_rows to automatically infer deterministic filter rules."""
    in_rows = primary_profile["rows"]
    headers = primary_profile["headers"]
    eff_in_loc = in_locale or ("us" if str(primary_profile.get("format") or "").lower() == "xlsx" else locale_number_format)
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
        if col == in_key or _is_numeric_col(in_rows, col, locale=eff_in_loc) or _is_date_col(in_rows, col):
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

    # 3. Dynamic period_window (preferred for single calendar month) or fixed date_range
    for col in headers:
        if not _is_date_col(kept_rows, col):
            continue
        k_dates = [d for d in (_parse_date_flex(r.get(col, "")) for r in kept_rows) if d is not None]
        if not k_dates:
            continue
        d_min, d_max = min(k_dates), max(k_dates)
        is_single_month = d_min.year == d_max.year and d_min.month == d_max.month
        if is_single_month:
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
            if is_single_month:
                default_p = f"{d_min.year:04d}-{d_min.month:02d}"
                rules.append({
                    "id": "AUTO_PERIOD_WINDOW",
                    "type": "period_window",
                    "column": col,
                    "granularity": "month",
                    "default_period": default_p,
                    "fiscal_year_start_month": 1,
                    "enabled": True,
                    "evidence": (
                        f"All {len(kept_rows)} kept rows fall within dynamic period '{default_p}' "
                        f"[{win_start}..{win_end}]; {len(out_of_win)} dropped row(s) fall outside"
                    ),
                })
            else:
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
    num_cols = [c for c in headers if _is_numeric_col(in_rows, c, locale=eff_in_loc)]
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
                        (_try_decimal(r.get(c1), locale=eff_in_loc) or Decimal("0"))
                        + (_try_decimal(r.get(c2), locale=eff_in_loc) or Decimal("0"))
                        == (_try_decimal(r.get(rhs), locale=eff_in_loc) or Decimal("0"))
                        for r in kept_rows
                    )
                    if not kept_ok:
                        continue
                    if not any(
                        (_try_decimal(r.get(c1), locale=eff_in_loc) or Decimal("0")) != 0
                        and (_try_decimal(r.get(c2), locale=eff_in_loc) or Decimal("0")) != 0
                        for r in kept_rows
                    ):
                        continue
                    eq_failed = [
                        r for r in remaining_dropped
                        if (_try_decimal(r.get(c1), locale=eff_in_loc) or Decimal("0"))
                        + (_try_decimal(r.get(c2), locale=eff_in_loc) or Decimal("0"))
                        != (_try_decimal(r.get(rhs), locale=eff_in_loc) or Decimal("0"))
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
        amt_col = max(
            num_cols,
            key=lambda c: sum((_try_decimal(r.get(c), locale=eff_in_loc) or Decimal("0")) for r in kept_rows),
        )
        for sec in secondary_profiles:
            sec_locale = "us" if str(sec.get("format") or "").lower() == "xlsx" else locale_number_format
            sec_num_cols = [c for c in sec["headers"] if _is_numeric_col(sec["rows"], c, locale=sec_locale)]
            if not sec_num_cols:
                continue
            sec_amt_col = max(
                sec_num_cols,
                key=lambda c: sum((_try_decimal(r.get(c), locale=sec_locale) or Decimal("0")) for r in sec["rows"]),
            )
            sec_amts = {_try_decimal(r.get(sec_amt_col), locale=sec_locale) for r in sec["rows"]}
            # Find ref column in secondary matching primary in_key (exact OR word-boundary narrative match!)
            sec_ref_col = ""
            p_keys_all = {_norm_val(r.get(in_key, "")) for r in in_rows if _norm_val(r.get(in_key, ""))}
            for sc in sec["headers"]:
                s_vals = {_norm_val(r.get(sc, "")) for r in sec["rows"] if _norm_val(r.get(sc, ""))}
                if s_vals & p_keys_all:
                    sec_ref_col = sc
                    break
            if not sec_ref_col:
                for sc in sec["headers"]:
                    if any(
                        re.search(r"(?<![A-Za-z0-9])" + re.escape(pk) + r"(?![A-Za-z0-9])", str(r.get(sc, "")), re.IGNORECASE)
                        for r in sec["rows"]
                        for pk in p_keys_all
                        if len(pk) >= 4
                    ):
                        sec_ref_col = sc
                        break

            unmatched_drops = [r for r in remaining_dropped if _try_decimal(r.get(amt_col), locale=eff_in_loc) not in sec_amts]
            if not unmatched_drops:
                continue
            min_drop_amt = min((_try_decimal(r.get(amt_col), locale=eff_in_loc) or Decimal("0")) for r in unmatched_drops)
            kept_unmatched = [r for r in kept_rows if _try_decimal(r.get(amt_col), locale=eff_in_loc) not in sec_amts]
            max_kept_unmatched = max(((_try_decimal(r.get(amt_col), locale=eff_in_loc) or Decimal("0")) for r in kept_unmatched), default=Decimal("0"))
            if min_drop_amt > max_kept_unmatched:
                threshold = Decimal("20000000") if (max_kept_unmatched < Decimal("20000000") <= min_drop_amt) else min_drop_amt
                kept_high_all_matched = all(
                    (_try_decimal(r.get(amt_col), locale=eff_in_loc) in sec_amts)
                    for r in kept_rows
                    if (_try_decimal(r.get(amt_col), locale=eff_in_loc) or Decimal("0")) >= threshold
                )
                if kept_high_all_matched:
                    sec_logical = sec.get("logical_name") or sec["stem"]
                    threshold_str = _format_exact_decimal(threshold)
                    spec: Dict[str, Any] = {
                        "id": f"AUTO_MATCH_{sec_logical.upper()}",
                        "type": "threshold_requires_match",
                        "amount_column": amt_col,
                        "threshold": threshold_str,
                        "secondary_source": sec_logical,
                        "secondary_amount_column": sec_amt_col,
                        "tolerance": "0",
                        "allow_narrative_ref_match": True,
                        "enabled": True,
                        "evidence": (
                            f"All kept rows with {amt_col} >= {threshold_str} matched '{sec_logical}.{sec_amt_col}', "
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


def _extract_general_keywords(text: str) -> List[str]:
    """Extract clean non-numeric domain unigrams & bigrams from a description string for generalizable mapping."""
    folded = fold_vietnamese_ascii(text)
    toks = [t for t in re.findall(r"[a-z]{2,}", folded) if t not in _GENERIC_DESC_STOPWORDS]
    cands: List[str] = []
    # Prefer informative bigrams first (e.g. 'may in', 'tu van'), then clean unigrams (e.g. 'server', 'cloud')
    for i in range(len(toks) - 1):
        cands.append(f"{toks[i]} {toks[i+1]}")
    for t in toks:
        if len(t) >= 4:
            cands.append(t)
    return cands


def _infer_derived_mappings(
    in_profile: Dict[str, Any],
    out_profile: Dict[str, Any],
    in_key: str,
    out_key: str,
    derived_cols: Sequence[str],
    *,
    tokenize_columns: Optional[Dict[str, str]] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Infer deterministic classification rules — PREFERRING general non-PII description/category keywords over private vendor names!"""
    in_by_key: Dict[str, Dict[str, str]] = {}
    for r in in_profile["rows"]:
        k = _norm_val(r.get(in_key, ""))
        if k and k not in in_by_key:
            # Keep the FIRST occurrence per key (matching deduplicate order so trailing duplicates never poison keyword inference!)
            in_by_key[k] = r
    aligned = [
        (in_by_key[_norm_val(orow.get(out_key, ""))], orow)
        for orow in out_profile["rows"]
        if _norm_val(orow.get(out_key, "")) in in_by_key
    ]
    if not aligned or not derived_cols:
        return [], []

    tok_set = set((tokenize_columns or {}).keys())
    desc_cols = [
        c for c in in_profile["headers"]
        if c not in tok_set and any(h in c.lower() for h in ("desc", "noi_dung", "dien_giai", "memo", "item", "category", "loai", "nhom", "note"))
    ]
    vendor_cols = [
        c for c in in_profile["headers"]
        if any(h in c.lower() for h in ("vendor", "supplier", "ncc", "partner", "company", "khach", "don_vi"))
    ]

    rules: List[Dict[str, Any]] = []
    questions: List[str] = []
    idx = 0

    for dcol in derived_cols:
        if dcol.lower() in ("review_status", "classified_by", "audit_flags"):
            continue

        non_empty_targets = sum(1 for _, orow in aligned if str(orow.get(dcol, "") or "").strip())
        if non_empty_targets == 0:
            continue

        # 1. Try GENERAL non-PII description/category keyword rules FIRST (shareable & generalizes to unseen vendors!)
        learned_rows = 0
        for pcol in desc_cols:
            kw_to_targets: Dict[str, Set[str]] = {}
            row_kws: List[Tuple[List[str], str]] = []
            for ir, orow in aligned:
                tv = str(orow.get(dcol, "") or "").strip()
                kws = _extract_general_keywords(str(ir.get(pcol, "") or ""))
                row_kws.append((kws, tv))
                if tv:
                    for kw in set(kws):
                        kw_to_targets.setdefault(kw, set()).add(tv)
            pure_kws = {kw: next(iter(tvs)) for kw, tvs in kw_to_targets.items() if len(tvs) == 1}
            if not pure_kws:
                continue
            # Pick discriminating keyword(s) per target value so multi-keyword targets emit `contains_any`!
            chosen_per_target: Dict[str, List[str]] = {}
            for kws, tv in row_kws:
                if not tv:
                    continue
                if any(kw in kws for kw in chosen_per_target.get(tv, [])):
                    continue
                for kw in kws:
                    if pure_kws.get(kw) == tv:
                        chosen_per_target.setdefault(tv, []).append(kw)
                        break
            # Re-evaluate coverage strictly against the actual emitted rules!
            verified_covered = sum(
                1 for kws, tv in row_kws
                if tv and any(kw in kws for kw in chosen_per_target.get(tv, []))
            )
            if verified_covered == non_empty_targets and chosen_per_target:
                for tv, chosen_kws in sorted(chosen_per_target.items()):
                    idx += 1
                    if len(chosen_kws) == 1:
                        when_clause = {pcol: {"contains": chosen_kws[0]}}
                        ev_str = f"General non-PII keyword `{pcol}` contains `{chosen_kws[0]!r}` -> `{dcol} = {tv!r}`"
                    else:
                        when_clause = {pcol: {"contains_any": chosen_kws}}
                        ev_str = f"General non-PII keywords `{pcol}` contains_any `{chosen_kws!r}` -> `{dcol} = {tv!r}`"
                    rules.append({
                        "id": f"AUTO_KW_MAP_{idx:03d}",
                        "when": when_clause,
                        "set": {dcol: tv},
                        "enabled": True,
                        "evidence": ev_str,
                    })
                learned_rows = verified_covered
                break

        # 2. Fallback to private vendor 1-to-1 rules ONLY if non-PII description keywords couldn't cover all rows
        if learned_rows < non_empty_targets:
            for pcol in vendor_cols:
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
                        learned_rows += sum(
                            1 for ir, orow in aligned
                            if str(ir.get(pcol, "") or "").strip() == pv
                            and str(orow.get(dcol, "") or "").strip() == tv
                        )
                    break

        if learned_rows < non_empty_targets:
            questions.append(
                f"Derived column '{dcol}': auto-learned rules cover {learned_rows}/{non_empty_targets} row(s); "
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
    loc = str(blueprint.get("locale_number_format") or "auto")
    df = blueprint.get("discovered_files") or {}
    primary_path = str(df.get("primary_input") or "")
    out_path = str(df.get("historical_output") or "")
    sec_paths = df.get("secondary_inputs") or {}
    in_loc = "us" if primary_path.lower().endswith(".xlsx") else loc
    out_loc = "us" if out_path.lower().endswith(".xlsx") else loc
    sec_locs = {
        str(sn): ("us" if str(sp).lower().endswith(".xlsx") else loc)
        for sn, sp in sec_paths.items()
    }
    accepted, rejected, _ = apply_filter_rules(
        primary_rows,
        blueprint.get("filter_rules") or [],
        secondary_sources=secondary_sources,
        locale_number_format=in_loc,
        secondary_locales=sec_locs,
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
        locale_number_format=in_loc,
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
        locale_number_format=loc,
        actual_locale=in_loc,
        expected_locale=out_loc,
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


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_blueprint_sha256(blueprint: Dict[str, Any]) -> str:
    """Deterministic SHA-256 digest binding rules, version, period, source bytes, exceptions & backtest preview totals."""
    bt = blueprint.get("backtest") if isinstance(blueprint.get("backtest"), dict) else {}
    gc = bt.get("gold_comparison") if isinstance(bt.get("gold_comparison"), dict) else {}
    default_period = ""
    for fr in blueprint.get("filter_rules") or []:
        if fr.get("enabled", True) and fr.get("type") == "period_window" and fr.get("default_period"):
            default_period = str(fr["default_period"])
            break
    canonical = {
        "schema_version": blueprint.get("schema_version", "2.0"),
        "version": blueprint.get("version", "1.0.0"),
        "name": blueprint.get("name"),
        "title": str(blueprint.get("title") or ""),
        "domain": blueprint.get("domain"),
        "default_period": default_period,
        "locale_number_format": blueprint.get("locale_number_format", "auto"),
        "timezone_offset_hours": int(blueprint.get("timezone_offset_hours", 7)),
        "blank_template_mode": bool(blueprint.get("blank_template_mode", False)),
        "source_file_digests": blueprint.get("source_file_digests") or {},
        "inputs_schema": blueprint.get("inputs_schema"),
        "privacy_policy": blueprint.get("privacy_policy"),
        "template_contract": blueprint.get("template_contract"),
        "filter_rules": blueprint.get("filter_rules"),
        "mapping_rules": blueprint.get("mapping_rules"),
        "business_scars": blueprint.get("business_scars"),
        "truth_gate": blueprint.get("truth_gate"),
        "open_questions": blueprint.get("open_questions") or [],
        "backtest_preview": {
            "status": gc.get("status", "NONE"),
            "cells_matched": int(gc.get("cells_matched", 0)),
            "cells_checked": int(gc.get("cells_checked", 0)),
            "actual_totals": gc.get("actual_totals") or {},
            "pending_review_rows": int(bt.get("pending_review_rows", 0)),
            "stale": bool(blueprint.get("backtest_stale", False)),
        },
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
    locale_number_format: str = "auto",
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

    # Pick primary input file via highest key overlap & enforce strict join-key gates inside discovery core too!
    if primary_input_file:
        pi_raw = Path(primary_input_file)
        if pi_raw.is_symlink():
            raise ValueError(f"SYMLINK_REJECTED: {pi_raw}")
        pi_p = pi_raw.resolve()
        primary_prof = next((pr for pr in input_profs if pr["path"].resolve() == pi_p), None) or _profile_file(pi_p)
        best_det = _find_best_join_key_detailed(
            primary_prof, out_prof, locale_number_format=locale_number_format
        )
    else:
        scored_inputs = []
        for pr in input_profs:
            det = _find_best_join_key_detailed(
                pr, out_prof, locale_number_format=locale_number_format
            )
            scored_inputs.append((det["overlap"], len(det["matched_values"]), len(pr["rows"]), pr, det))
        scored_inputs.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
        _, _, _, primary_prof, best_det = scored_inputs[0]

    in_key = best_det["in_key"]
    out_key = best_det["out_key"]
    overlap = best_det["overlap"]
    matched_vals = best_det["matched_values"]

    if not in_key or not out_key:
        raise ValueError(
            f"DISCOVERY_NO_JOIN_KEY: could not align '{primary_prof['name']}' with historical output '{out_prof['name']}'"
        )
    if len(best_det.get("tied_candidates") or []) >= 2:
        raise ValueError(f"AMBIGUOUS_JOIN_KEY_TIE: tied join candidates {best_det['tied_candidates'][:5]}")
    if int(best_det.get("empty_out_keys", 0)) > 0 or int(best_det.get("duplicate_out_keys", 0)) > 0:
        raise ValueError(
            f"INVALID_OUTPUT_JOIN_KEY: empty={best_det['empty_out_keys']}, duplicates={best_det['duplicate_out_keys']}"
        )
    if float(overlap) < 1.0:
        raise ValueError(
            f"INCOMPLETE_INPUT_COVERAGE: inputs cover only {len(matched_vals)}/{best_det['total_out_rows']} output rows ({overlap * 100:.1f}%)"
        )

    # Assign stable logical source roles (decoupled from period-specific filenames like *_thang_10!)
    primary_logical = "primary_input"
    primary_prof["logical_name"] = primary_logical
    secondary_profs = [pr for pr in input_profs if pr["path"].resolve() != primary_prof["path"].resolve()]
    for s_idx, sp in enumerate(secondary_profs, start=1):
        sp["logical_name"] = f"secondary_input_{s_idx}"

    in_locale = "us" if str(primary_prof.get("format") or "").lower() == "xlsx" else locale_number_format
    out_locale = "us" if str(out_prof.get("format") or "").lower() == "xlsx" else locale_number_format

    privacy_pre = infer_privacy_policy(primary_prof["headers"])
    col_mapping, derived_cols = _infer_column_mapping(
        primary_prof,
        out_prof,
        in_key,
        out_key,
        locale_number_format=locale_number_format,
        in_locale=in_locale,
        out_locale=out_locale,
    )
    filter_rules, filter_notes = _infer_contrastive_filters(
        primary_prof, secondary_profs, in_key, matched_vals, len(out_prof["rows"]),
        locale_number_format=locale_number_format,
        in_locale=in_locale,
    )
    mapping_rules, map_questions = _infer_derived_mappings(
        primary_prof, out_prof, in_key, out_key, derived_cols,
        tokenize_columns=privacy_pre.get("tokenize_columns"),
    )

    tpl_insp = inspect_template(out_prof["path"])
    out_num_cols = [c for c in tpl_insp.headers if _is_numeric_col(out_prof["rows"], c, locale=out_locale)]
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
        if c not in tok_keys and _is_numeric_col(primary_prof["rows"], c, locale=in_locale)
    }
    for rule in filter_rules:
        if rule.get("type") == "decimal_equation":
            for c in rule.get("lhs_sum") or []:
                cs = str(c)
                if cs not in tok_keys and _is_numeric_col(primary_prof["rows"], cs, locale=in_locale):
                    coupled_money.add(cs)
            if rule.get("rhs"):
                rs = str(rule["rhs"])
                if rs not in tok_keys and _is_numeric_col(primary_prof["rows"], rs, locale=in_locale):
                    coupled_money.add(rs)
        elif rule.get("type") == "threshold_requires_match" and rule.get("amount_column"):
            ac = str(rule["amount_column"])
            if ac not in tok_keys and _is_numeric_col(primary_prof["rows"], ac, locale=in_locale):
                coupled_money.add(ac)
    for sc in out_num_cols:
        mapped_src = col_mapping.get(sc, sc)
        if (
            mapped_src in primary_prof["headers"]
            and mapped_src not in tok_keys
            and _is_numeric_col(primary_prof["rows"], mapped_src, locale=in_locale)
        ):
            coupled_money.add(mapped_src)
    privacy["money_columns"] = sorted(coupled_money)
    if scale_money:
        privacy["scale_money_enabled"] = True

    required_sec_names = {
        str(r.get("secondary_source") or "")
        for r in filter_rules
        if r.get("enabled", True) and r.get("type") == "threshold_requires_match"
    }
    inputs_schema = {
        "schema_version": "1.0",
        "primary_source": primary_logical,
        "sources": {
            primary_logical: {
                "role": "primary",
                "required": True,
                "format": primary_prof["format"],
                "columns": primary_prof["headers"],
                "key_column": in_key,
                "original_sample_filename": primary_prof["name"],
                "sample_rows_seen": len(primary_prof["rows"]),
            },
            **{
                sp["logical_name"]: {
                    "role": "secondary",
                    "required": sp["logical_name"] in required_sec_names,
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

    source_file_digests: Dict[str, str] = {
        "primary_input": _sha256_file(primary_prof["path"]),
        "historical_output": _sha256_file(out_prof["path"]),
    }
    for sp in secondary_profs:
        source_file_digests[sp["logical_name"]] = _sha256_file(sp["path"])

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
        "locale_number_format": str(locale_number_format or "auto").strip().lower(),
        "status": "AWAITING_USER_CONFIRMATION",
        "discovered_utc": _utc_now(),
        "primary_source": primary_logical,
        "primary_key_column": in_key,
        "output_key_column": out_key,
        "key_overlap_ratio": overlap,
        "backtest_stale": False,
        "source_file_digests": source_file_digests,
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

    _write_json(wf_dir / "draft_blueprint.json", blueprint, mode_0600=True)
    report_md = render_blueprint_report_md(blueprint)
    rep_p = wf_dir / "BLUEPRINT_REPORT.md"
    rep_p.write_text(report_md, encoding="utf-8")
    if os.name == "posix":
        os.chmod(rep_p, 0o600)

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
    "locale_number_format",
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
    _write_json(bp_path, bp, mode_0600=True)
    rep_p = wf_dir / "BLUEPRINT_REPORT.md"
    rep_p.write_text(render_blueprint_report_md(bp), encoding="utf-8")
    if os.name == "posix":
        os.chmod(rep_p, 0o600)
    return {
        "ok": True,
        "status": bp["status"],
        "workflow": wf_dir.name,
        "blueprint_sha256": bp["blueprint_sha256"],
        "backtest_stale": bool(bp.get("backtest_stale", False)),
        "backtest": _summarize_backtest_no_pii(bp.get("backtest")),
        "open_questions": bp.get("open_questions"),
    }


def _expand_partner_variants(raw_val: str) -> Set[str]:
    """Generate diacritic-folded & prefix-stripped partner name variants (e.g. 'Cong Ty Cloud Viet' -> 'cloud viet')."""
    out: Set[str] = set()
    f = fold_vietnamese_ascii(raw_val)
    if len(f) >= 4:
        out.add(f)
    stripped = _COMPANY_PREFIX_RE.sub("", f).strip()
    if len(stripped) >= 4 and stripped != f:
        out.add(stripped)
        out.add(f"cty {stripped}")
    return out


def _collect_known_sensitive_values(
    bp: Dict[str, Any],
    tokenize_columns: Dict[str, str],
) -> Set[str]:
    """Extract raw sensitive client strings AND diacritic/shortened partner variants from local samples."""
    known: Set[str] = set()
    df = bp.get("discovered_files") or {}
    paths: List[Path] = []
    for raw_p in (
        df.get("primary_input"),
        df.get("historical_output"),
        *(df.get("secondary_inputs") or {}).values(),
    ):
        if raw_p:
            p = Path(str(raw_p))
            if p.is_file() and not p.is_symlink():
                paths.append(p)
    tok_cols_lower = {c.lower() for c in tokenize_columns}
    for p in paths:
        try:
            hdrs, rows, _ = read_records(p)
        except (ValueError, OSError, zipfile.BadZipFile):
            continue
        sec_tok = set(infer_privacy_policy(hdrs).get("tokenize_columns", {}).keys())
        watch_cols = [h for h in hdrs if h in tokenize_columns or h in sec_tok or h.lower() in tok_cols_lower]
        for r in rows:
            for c in watch_cols:
                v = str(r.get(c, "") or "").strip()
                if len(v) >= 4:
                    known.add(v)
                    known.update(_expand_partner_variants(v))
            for val in r.values():
                s = str(val or "").strip()
                if len(s) >= 6:
                    for _, hit in scan_text_for_inline_pii(s):
                        if len(hit) >= 4:
                            known.add(hit)
    return known


def _rule_contains_sensitive_data(
    rule: Dict[str, Any],
    tokenize_columns: Dict[str, str],
    known_sensitive_values: Sequence[str],
) -> bool:
    """Return True if a rule references any tokenized column, inline PII, or known client/partner variant."""
    tok_set = set(tokenize_columns.keys())
    when_cols = set((rule.get("when") or {}).keys())
    set_cols = set((rule.get("set") or {}).keys())
    if (when_cols | set_cols) & tok_set:
        return True
    col_ref = str(rule.get("column") or "")
    if col_ref and col_ref in tok_set:
        return True
    blob = json.dumps(rule, ensure_ascii=False, sort_keys=True)
    if scan_text_for_inline_pii(blob):
        return True
    blob_fold = fold_vietnamese_ascii(blob)
    for sv in known_sensitive_values:
        sv_f = fold_vietnamese_ascii(sv)
        if sv_f and len(sv_f) >= 4 and sv_f in blob_fold:
            return True
    return False


def _split_shareable_and_private_rules(
    rules: Sequence[Dict[str, Any]],
    tokenize_columns: Dict[str, str],
    known_sensitive_values: Sequence[str] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Split rules referencing sensitive columns, inline PII, or client/partner variants into local vault-only."""
    shareable: List[Dict[str, Any]] = []
    private_only: List[Dict[str, Any]] = []
    for raw_r in rules:
        full_r = copy.deepcopy(raw_r)
        clean_r = {k: v for k, v in full_r.items() if k not in ("evidence", "reason", "notes", "comment", "description")}
        if _rule_contains_sensitive_data(full_r, tokenize_columns, known_sensitive_values):
            private_only.append(full_r)
        else:
            shareable.append(clean_r)
    return shareable, private_only


def _scrub_blueprint_for_shareable_package(
    bp: Dict[str, Any],
    shareable_mappings: List[Dict[str, Any]],
    private_mappings_count: int,
) -> Dict[str, Any]:
    """Strip absolute paths, sample evidence, raw mismatches, and private learned rules for local clean report."""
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


def _collect_forbidden_paths(bp: Dict[str, Any]) -> List[str]:
    """Collect local absolute paths & parent dirs to assert ZERO path leaks in shareable ZIP."""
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
    return sorted(forbidden_paths)


def _atomic_publish_bytes(dest: Path, data: bytes) -> None:
    """Write verified bytes to a sibling temp file in dest.parent and atomically os.replace into dest."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(prefix=".wf_final_", suffix=dest.suffix or ".tmp", dir=str(dest.parent))
    os.close(fd)
    tmp_p = Path(tmp_str)
    try:
        tmp_p.write_bytes(data)
        os.replace(tmp_p, dest)
    except Exception:
        if tmp_p.exists():
            tmp_p.unlink()
        raise


def _verify_source_files_unchanged(bp: Dict[str, Any]) -> Optional[str]:
    """FAIL-CLOSED bidirectional source integrity check: missing/extra/swapped roles, symlinks, or changed bytes ALL fail!"""
    if bool(bp.get("blank_template_mode", False)):
        return None
    digests = bp.get("source_file_digests")
    if not isinstance(digests, dict) or not digests:
        return "Missing `source_file_digests` provenance binding in blueprint"
    df = bp.get("discovered_files") or {}
    role_to_path: Dict[str, str] = {}
    if df.get("primary_input"):
        role_to_path["primary_input"] = str(df["primary_input"])
    if df.get("historical_output"):
        role_to_path["historical_output"] = str(df["historical_output"])
    for srole, sp in (df.get("secondary_inputs") or {}).items():
        role_to_path[str(srole)] = str(sp)

    schema_sources = (bp.get("inputs_schema") or {}).get("sources") or {}
    if not isinstance(schema_sources, dict) or not schema_sources:
        return "Missing `inputs_schema.sources` provenance binding in blueprint"
    expected_roles: Set[str] = {str(k) for k in schema_sources.keys()}
    if df.get("historical_output") or "historical_output" in digests:
        expected_roles.add("historical_output")

    digest_roles: Set[str] = {str(k) for k in digests.keys()}
    if digest_roles != expected_roles:
        missing_r = sorted(expected_roles - digest_roles)
        extra_r = sorted(digest_roles - expected_roles)
        return (
            f"Source digest role set mismatch against inputs_schema "
            f"(missing={missing_r}, unexpected={extra_r})"
        )
    path_roles: Set[str] = set(role_to_path.keys())
    if path_roles != expected_roles:
        missing_p = sorted(expected_roles - path_roles)
        extra_p = sorted(path_roles - expected_roles)
        return (
            f"Discovered file role set mismatch against inputs_schema "
            f"(missing={missing_p}, unexpected={extra_p})"
        )

    for role in sorted(expected_roles):
        expected_sha = str(digests.get(role) or "")
        p_str = role_to_path.get(role)
        if not p_str:
            return f"Missing local file path for discovered role '{role}'"
        if not expected_sha:
            return f"Missing SHA-256 digest for discovered role '{role}'"
        p = Path(p_str)
        if p.is_symlink():
            return f"Source file for role '{role}' became a symlink (rejected fail-closed)"
        if not p.is_file():
            return f"Source file for role '{role}' is missing on disk"
        actual_sha = _sha256_file(p)
        if actual_sha != expected_sha:
            return f"Source file for role '{role}' changed on disk since discovery (expected {expected_sha[:12]}, got {actual_sha[:12]})"
    return None


def _maybe_sanitize_confirm_result(payload: Dict[str, Any], sanitize_for_chat: bool) -> Dict[str, Any]:
    """Hide local absolute filesystem paths from confirmation payloads returned into MCP chat."""
    if not sanitize_for_chat:
        return payload
    out = copy.deepcopy(payload)
    for key in ("report_md_path", "workflow_dir", "skill_md"):
        val = out.get(key)
        if isinstance(val, str) and val.strip():
            out[key] = Path(val).name
    pkg = out.get("package")
    if isinstance(pkg, dict):
        zp = pkg.get("zip_path")
        if isinstance(zp, str) and zp.strip():
            pkg["zip_path"] = Path(zp).name
    return out


def confirm_and_package_blueprint(
    root: Path,
    name: str,
    *,
    approved: bool = False,
    expected_blueprint_sha256: str = "",
    export_mode: str = "staging_replay",
    approved_by: str = "",
    allowed_approvers: Optional[Sequence[str]] = None,
    challenge_id: str = "",
    approval_token: str = "",
    owner_public_key_path: Optional[Path] = None,
    owner_public_key_hex: Optional[str] = None,
    owner_key_path: Optional[Path] = None,
    package: bool = True,
    out_zip: Optional[Path] = None,
    sanitize_for_chat: bool = False,
) -> Dict[str, Any]:
    """Serialized, Fail-Closed Confirmation & 3-Tier Release Gate with Asymmetric Owner Approval & Zero-Mutation Staging.

    3-Tier Release Ladder (NO digest disable flag, NO LLM self-approval, NO GOLD_MISMATCH bypass!):
      1. `staging_replay`: locks rules locally for blind cross-period Holdout replay (`STAGING_REPLAY_ONLY`,
         `not_for_book_closing=True`, NEVER publishes a production shareable `.zip`).
      2. `production`: HARD-BLOCKED (`HOLDOUT_REQUIRED_OR_RULES_DRIFT`) until `ApprovalLedger` holds a passed
         owner-sealed Holdout verification receipt (`HLD-*`) matching BOTH this EXACT `blueprint_sha256` AND
         `effective_rules_sha256`! Only then publishes `PRODUCTION_VERIFIED` (`not_for_book_closing=False`)
         + schema-allowlisted DLP-audited `.zip`.
      3. `unverified_template_only`: blank templates ONLY (`UNVERIFIED_TEMPLATE_ONLY`, `KHÔNG DÙNG ĐỂ CHỐT SỔ`).
    """
    wf_dir = _resolve_workflow_dir(root, name)
    bp_path = wf_dir / "draft_blueprint.json"
    if not bp_path.exists():
        raise FileNotFoundError(f"DRAFT_BLUEPRINT_NOT_FOUND: {bp_path.name if sanitize_for_chat else bp_path}")

    _ensure_private_vault_dir(wf_dir / "vault")
    lock_file = wf_dir / "vault" / "confirm"

    # Serialize ENTIRE check -> stage -> DLP verify -> disk commit -> SQLite receipt under one lock!
    with _vault_file_lock(lock_file):
        bp = _read_json(bp_path)
        current_sha = compute_blueprint_sha256(bp)
        bp["blueprint_sha256"] = current_sha

        mode = str(export_mode or "staging_replay").strip().lower()
        if mode not in ("staging_replay", "production", "unverified_template_only"):
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": "INVALID_EXPORT_MODE",
                "workflow": wf_dir.name,
                "message": f"export_mode must be 'staging_replay', 'production', or 'unverified_template_only', got {export_mode!r}",
            }, sanitize_for_chat)

        if not approved:
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": "AWAITING_USER_CONFIRMATION",
                "workflow": wf_dir.name,
                "blueprint_sha256": current_sha,
                "message": "Explicit human owner approval is required before locking and packaging the workflow.",
                "report_md_path": str(wf_dir / "BLUEPRINT_REPORT.md"),
                "open_questions": bp.get("open_questions") or [],
            }, sanitize_for_chat)

        if not expected_blueprint_sha256.strip():
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": "MISSING_BLUEPRINT_DIGEST",
                "workflow": wf_dir.name,
                "current_blueprint_sha256": current_sha,
                "message": "expected_blueprint_sha256 is mandatory to bind approval to the exact draft reviewed.",
            }, sanitize_for_chat)

        if expected_blueprint_sha256.strip() != current_sha:
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": "BLUEPRINT_DIGEST_MISMATCH",
                "workflow": wf_dir.name,
                "expected_blueprint_sha256": expected_blueprint_sha256,
                "current_blueprint_sha256": current_sha,
                "message": "Draft blueprint changed since review; please re-present the latest summary for confirmation.",
            }, sanitize_for_chat)

        # Fail-closed source integrity check runs BEFORE idempotent replay too!
        tamper_msg = _verify_source_files_unchanged(bp)
        if tamper_msg:
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": "SOURCE_FILE_MODIFIED_SINCE_DISCOVERY",
                "workflow": wf_dir.name,
                "blueprint_sha256": current_sha,
                "message": f"{tamper_msg}. Re-run intake/discovery before confirming.",
            }, sanitize_for_chat)

        # Strictly verify-only public-key ledger — NEVER signs inside confirm_and_package_blueprint!
        ledger = ApprovalLedger(
            wf_dir / "vault" / "approvals.sqlite",
            public_key_path=owner_public_key_path if owner_public_key_path is not None else owner_key_path,
            public_key_hex=owner_public_key_hex,
            verify_only=True,
        )
        existing_same = ledger.find_approval(
            workflow=wf_dir.name,
            blueprint_sha256=current_sha,
            export_mode=mode,
            approved_by=str(approved_by or "").strip() or None,
        )
        cur_meta = _read_json(wf_dir / "workflow.json", {})
        is_idempotent_replay = (
            existing_same is not None
            and str(cur_meta.get("confirmed_blueprint_sha256") or "") == current_sha
            and str(bp.get("status") or "") in ("STAGING_REPLAY_READY", "CONFIRMED", "CONFIRMED_AND_PACKAGED")
            and str(cur_meta.get("export_mode") or "") == mode
        )

        # Mandatory cryptographic public-key human-approval verification (LLM CANNOT self-approve!)
        ver = ledger.verify_and_consume_challenge(
            challenge_id=challenge_id,
            approval_token=approval_token,
            approved_by=approved_by,
            expected_workflow=wf_dir.name,
            expected_scope="blueprint_confirm",
            expected_digest=current_sha,
            expected_export_mode=mode,
            expected_period="",
            allowed_approvers=allowed_approvers,
            allow_already_consumed_for_idempotent_key=is_idempotent_replay,
        )
        if not ver.get("ok"):
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": str(ver.get("status") or "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN"),
                "workflow": wf_dir.name,
                "blueprint_sha256": current_sha,
                "message": str(ver.get("message") or "Human approval signature verification failed."),
            }, sanitize_for_chat)
        actor = str(ver["approved_by"])

        # Idempotent replay (only when source integrity + signature verified AND live rules still match!)
        if is_idempotent_replay:
            live_eff_sha = compute_effective_rules_sha256(wf_dir)
            if mode == "production":
                rec_eff_sha = str(existing_same.get("effective_rules_sha256") or "").strip()
                replay_ho = ledger.has_passed_holdout(
                    wf_dir.name,
                    current_sha,
                    required_effective_rules_sha256=live_eff_sha,
                    require_verified_oracle=True,
                )
                if (
                    replay_ho is None
                    or not rec_eff_sha
                    or rec_eff_sha != live_eff_sha
                    or str(existing_same.get("holdout_oracle_digest") or "").strip()
                    != str(replay_ho.get("oracle_digest") or "").strip()
                ):
                    return _maybe_sanitize_confirm_result({
                        "ok": False,
                        "status": "HOLDOUT_REQUIRED_OR_RULES_DRIFT",
                        "workflow": wf_dir.name,
                        "blueprint_sha256": current_sha,
                        "effective_rules_sha256": live_eff_sha,
                        "message": (
                            "Blocked fail-closed: live effective runtime rules drifted from verified "
                            "Holdout / production approval receipt."
                        ),
                    }, sanitize_for_chat)
            should_pack = bool(package and mode in ("production", "unverified_template_only"))
            final_zip = Path(out_zip) if out_zip else (wf_dir.parent / f"{wf_dir.name}.kintsugi-workflow.zip")
            pkg_payload = None
            # Prefer the active latest receipt for (workflow, current_sha, mode) so an older approver's replay
            # never overwrites or promotes a stale zip_sha256 over a newer approver's packaged artifact!
            active_latest_for_bp = (
                ledger.latest_approval_for_blueprint(wf_dir.name, current_sha, export_mode=mode) or existing_same
            )
            synced_zip_sha = str(active_latest_for_bp.get("zip_sha256") or "")
            synced_manifest_sha = str(active_latest_for_bp.get("manifest_sha256") or "")
            if should_pack:
                disk_matches_active = (
                    final_zip.is_file()
                    and bool(synced_zip_sha.strip())
                    and hashlib.sha256(final_zip.read_bytes()).hexdigest() == synced_zip_sha.strip()
                )
                if not disk_matches_active:
                    tok_cols_replay = dict((bp.get("privacy_policy") or {}).get("tokenize_columns") or {})
                    known_sensitive_replay = sorted(_collect_known_sensitive_values(bp, tok_cols_replay))
                    forbidden_paths_replay = _collect_forbidden_paths(bp)
                    with tempfile.TemporaryDirectory(prefix="kintsugi_wf_replay_") as stage_dir:
                        staged_zip_target = Path(stage_dir) / final_zip.name
                        tmp_z, p_inf, manifest_bytes_replay = stage_and_verify_shareable_zip(
                            wf_dir,
                            out_zip=staged_zip_target,
                            forbidden_substrings=forbidden_paths_replay,
                            known_sensitive_values=known_sensitive_replay,
                        )
                        verified_replay_bytes = tmp_z.read_bytes()
                    (wf_dir / "manifest.json").write_bytes(manifest_bytes_replay)
                    _atomic_publish_bytes(final_zip, verified_replay_bytes)
                    ledger.update_approval_zip_sha256(
                        workflow=wf_dir.name,
                        blueprint_sha256=current_sha,
                        zip_sha256=p_inf["zip_sha256"],
                        manifest_sha256=p_inf["manifest_sha256"],
                        export_mode=mode,
                        approved_by=str(active_latest_for_bp.get("approved_by") or actor),
                    )
                    synced_zip_sha = p_inf["zip_sha256"]
                    synced_manifest_sha = p_inf["manifest_sha256"]
                    if str(bp.get("status") or "") == "CONFIRMED":
                        bp["status"] = "CONFIRMED_AND_PACKAGED"
                        _write_json(bp_path, bp, mode_0600=True)
                    p_inf["zip_path"] = str(final_zip)
                    pkg_payload = dict(p_inf, idempotent_replay=True)
                else:
                    pkg_payload = {
                        "ok": True,
                        "workflow": wf_dir.name,
                        "manifest_sha256": synced_manifest_sha,
                        "zip_sha256": synced_zip_sha,
                        "zip_path": str(final_zip),
                        "idempotent_replay": True,
                    }
            replay_receipt = ledger.record_or_get_approval(
                workflow=wf_dir.name,
                blueprint_sha256=current_sha,
                export_mode=mode,
                verification_tier=str(existing_same.get("verification_tier") or ""),
                approved_by=actor,
                challenge_id=str(existing_same.get("challenge_id") or challenge_id),
                manifest_sha256=synced_manifest_sha,
                zip_sha256=synced_zip_sha,
                effective_rules_sha256=str(existing_same.get("effective_rules_sha256") or live_eff_sha),
                holdout_oracle_digest=str(existing_same.get("holdout_oracle_digest") or ""),
                promote_if_stale=False,
            )
            if synced_zip_sha:
                replay_receipt["zip_sha256"] = synced_zip_sha
            if synced_manifest_sha:
                replay_receipt["manifest_sha256"] = synced_manifest_sha
            return _maybe_sanitize_confirm_result({
                "ok": True,
                "status": "STAGING_REPLAY_READY" if mode == "staging_replay" else ("CONFIRMED_AND_PACKAGED" if should_pack else "CONFIRMED"),
                "workflow": wf_dir.name,
                "blueprint_sha256": current_sha,
                "effective_rules_sha256": live_eff_sha,
                "export_mode": mode,
                "verification_tier": existing_same.get("verification_tier"),
                "not_for_book_closing": mode != "production",
                "backtest_verified_exact": mode in ("staging_replay", "production"),
                "approval_receipt": replay_receipt,
                "workflow_dir": str(wf_dir),
                "skill_md": str(wf_dir / "WORKFLOW_SKILL.md"),
                "package": pkg_payload,
            }, sanitize_for_chat)

        if bp.get("open_questions"):
            return _maybe_sanitize_confirm_result({
                "ok": False,
                "status": "OPEN_QUESTIONS_UNRESOLVED",
                "workflow": wf_dir.name,
                "blueprint_sha256": current_sha,
                "open_questions": bp.get("open_questions") or [],
                "message": "Unresolved open questions remain; resolve or customize before locking.",
            }, sanitize_for_chat)

        is_blank = bool(bp.get("blank_template_mode", False))
        exact_bt = _is_exact_backtest_pass(bp.get("backtest"))
        stale_bt = bool(bp.get("backtest_stale", False))
        passed_ho: Optional[Dict[str, Any]] = None

        if mode in ("staging_replay", "production"):
            if is_blank:
                return _maybe_sanitize_confirm_result({
                    "ok": False,
                    "status": "BLANK_TEMPLATE_NOT_PRODUCTION_VERIFIED",
                    "workflow": wf_dir.name,
                    "blueprint_sha256": current_sha,
                    "message": (
                        "Blank-template workflows lack historical backtest proof. Supply a completed sample "
                        "or export explicitly with `export_mode='unverified_template_only'` (NOT FOR BOOK CLOSING)."
                    ),
                }, sanitize_for_chat)
            if stale_bt or not exact_bt:
                return _maybe_sanitize_confirm_result({
                    "ok": False,
                    "status": "BACKTEST_STALE_REVERIFY_REQUIRED" if stale_bt else "GOLD_MISMATCH_BLOCKED",
                    "workflow": wf_dir.name,
                    "blueprint_sha256": current_sha,
                    "backtest_stale": stale_bt,
                    "backtest": _summarize_backtest_no_pii(bp.get("backtest")),
                    "message": (
                        "Blocked fail-closed: historical backtest is stale, has pending review rows, or failed "
                        "exact 100% GOLD_MATCH_100 verification."
                    ),
                }, sanitize_for_chat)
            if mode == "production":
                verification_tier = "PRODUCTION_VERIFIED"
                not_for_book_closing = False
                warning_banner = ""
            else:
                verification_tier = "STAGING_REPLAY_ONLY"
                not_for_book_closing = True
                warning_banner = "STAGING_REPLAY_ONLY — CHỈ DÙNG ĐỂ CHẠY THỬ/HOLDOUT, KHÔNG DÙNG CHỐT SỔ"
        else:
            if not is_blank:
                return _maybe_sanitize_confirm_result({
                    "ok": False,
                    "status": "GOLD_MISMATCH_BLOCKED",
                    "workflow": wf_dir.name,
                    "blueprint_sha256": current_sha,
                    "backtest": _summarize_backtest_no_pii(bp.get("backtest")),
                    "message": "`unverified_template_only` is strictly reserved for blank templates, never to bypass GOLD_MISMATCH.",
                }, sanitize_for_chat)
            verification_tier = "UNVERIFIED_TEMPLATE_ONLY"
            not_for_book_closing = True
            warning_banner = "UNVERIFIED_TEMPLATE_ONLY — KHÔNG DÙNG ĐỂ CHỐT SỔ (NOT FOR BOOK CLOSING)"

        # Extract known raw sensitive values + diacritic/prefix-stripped partner variants!
        tok_cols = dict((bp.get("privacy_policy") or {}).get("tokenize_columns") or {})
        known_sensitive = sorted(_collect_known_sensitive_values(bp, tok_cols))

        shareable_mappings, private_mappings = _split_shareable_and_private_rules(
            bp.get("mapping_rules") or [], tok_cols, known_sensitive
        )
        shareable_scars, private_scars = _split_shareable_and_private_rules(
            bp.get("business_scars") or [], tok_cols, known_sensitive
        )
        clean_filters = [
            {k: v for k, v in r.items() if k not in ("evidence", "reason", "notes", "comment", "description")}
            for r in (bp.get("filter_rules") or [])
        ]
        for fr in clean_filters:
            if _rule_contains_sensitive_data(fr, tok_cols, known_sensitive):
                raise RuntimeError(
                    f"ZIP_HYGIENE_VIOLATION_FILTER_RULE_PII: filter rule '{fr.get('id', '?')}' contains sensitive client data or PII"
                )

        # Collect local absolute paths & dirs to assert ZERO path leaks in shareable ZIP!
        forbidden_paths = _collect_forbidden_paths(bp)

        # Build candidate metadata, overrides & WORKFLOW_SKILL.md IN MEMORY first (ZERO disk mutations before Holdout + DLP PASS!)
        now_s = _utc_now()
        cand_meta = copy.deepcopy(_read_json(wf_dir / "workflow.json", {}))
        cand_meta["title"] = bp.get("title", cand_meta.get("title", wf_dir.name))
        cand_meta["domain"] = bp.get("domain", cand_meta.get("domain", "accounting"))
        cand_meta["version"] = bp.get("version", cand_meta.get("version", "1.0.0"))
        cand_meta["locale_number_format"] = bp.get("locale_number_format", "auto")
        cand_meta["timezone_offset_hours"] = int(bp.get("timezone_offset_hours", 7))
        cand_meta["approved_utc"] = now_s
        cand_meta["updated_utc"] = now_s
        cand_meta["confirmed_blueprint_sha256"] = current_sha
        cand_meta["export_mode"] = mode
        cand_meta["verification_tier"] = verification_tier
        cand_meta["not_for_book_closing"] = not_for_book_closing
        if warning_banner:
            cand_meta["warning_banner"] = warning_banner
        else:
            cand_meta.pop("warning_banner", None)
        cand_meta["backtest_verified_exact"] = bool(exact_bt and not stale_bt)
        cand_meta["steps"] = [
            {"id": "01_ingest_and_shield", "status": "configured"},
            {"id": "02_filter_and_validate", "status": "configured"},
            {"id": "03_reconcile_and_classify", "status": "configured"},
            {"id": "04_fill_template", "status": "configured"},
            {"id": "05_truth_gate_and_restore", "status": "configured"},
        ]

        cand_overrides: Dict[str, Any] = {
            "workflow.json": cand_meta,
            "inputs_schema.json": bp["inputs_schema"],
            "privacy_policy.json": bp["privacy_policy"],
            "templates/template_contract.json": bp["template_contract"],
            "rules/filter_rules.json": clean_filters,
            "rules/mapping_rules.json": shareable_mappings,
            "rules/business_scars.json": shareable_scars,
            "checks/truth_gate.json": bp["truth_gate"],
        }

        # Compute exact effective runtime rules digest over the candidate materialized config!
        cand_eff_rules_sha = compute_effective_rules_sha256(
            wf_dir,
            overrides={
                **cand_overrides,
                "vault/private_mapping_rules.json": private_mappings,
                "vault/private_business_scars.json": private_scars,
            },
        )
        if mode == "production":
            passed_ho = ledger.has_passed_holdout(
                wf_dir.name,
                current_sha,
                required_effective_rules_sha256=cand_eff_rules_sha,
                require_verified_oracle=True,
            )
            if passed_ho is None:
                return _maybe_sanitize_confirm_result({
                    "ok": False,
                    "status": "HOLDOUT_REQUIRED_OR_RULES_DRIFT",
                    "workflow": wf_dir.name,
                    "blueprint_sha256": current_sha,
                    "effective_rules_sha256": cand_eff_rules_sha,
                    "message": (
                        "Production release blocked fail-closed: first confirm with `export_mode='staging_replay'`, "
                        "pass owner-sealed blind cross-period Holdout verification (`verify_holdout_period`) matching "
                        f"effective rules digest '{cand_eff_rules_sha[:12]}', then approve `export_mode='production'`."
                    ),
                }, sanitize_for_chat)
            hp_list = list(cand_meta.get("holdout_verified_periods") or [])
            hp = str(passed_ho.get("holdout_period") or "")
            if hp and hp not in hp_list:
                hp_list.append(hp)
            cand_meta["holdout_verified_periods"] = hp_list

        cand_skill_md = render_workflow_skill_md(
            wf_dir,
            meta_override=cand_meta,
            data_overrides=cand_overrides,
            write_disk=False,
        )
        cand_overrides["WORKFLOW_SKILL.md"] = cand_skill_md

        # STAGE & DLP-AUDIT shareable ZIP in system temp dir BEFORE mutating ANY file in wf_dir or out_zip.parent!
        should_pack = bool(package and mode in ("production", "unverified_template_only"))
        verified_zip_bytes: Optional[bytes] = None
        pkg_res: Optional[Dict[str, Any]] = None
        manifest_bytes: Optional[bytes] = None
        final_zip = Path(out_zip) if out_zip else (wf_dir.parent / f"{wf_dir.name}.kintsugi-workflow.zip")
        if should_pack:
            with tempfile.TemporaryDirectory(prefix="kintsugi_wf_stage_") as stage_dir:
                staged_zip_target = Path(stage_dir) / final_zip.name
                tmp_zip, pkg_res, manifest_bytes = stage_and_verify_shareable_zip(
                    wf_dir,
                    out_zip=staged_zip_target,
                    overrides=cand_overrides,
                    forbidden_substrings=forbidden_paths,
                    known_sensitive_values=known_sensitive,
                )
                verified_zip_bytes = tmp_zip.read_bytes()
                pkg_res["zip_path"] = str(final_zip)

        # All validation, Holdout & DLP checks PASSED -> now commit exact cand_overrides, publish verified ZIP, and commit SQLite receipt!
        _write_json(wf_dir / "workflow.json", cand_overrides["workflow.json"])
        _write_json(wf_dir / "inputs_schema.json", cand_overrides["inputs_schema.json"])
        _write_json(wf_dir / "privacy_policy.json", cand_overrides["privacy_policy.json"])
        _write_json(wf_dir / "templates" / "template_contract.json", cand_overrides["templates/template_contract.json"])
        _write_json(wf_dir / "rules" / "filter_rules.json", cand_overrides["rules/filter_rules.json"])
        _write_json(wf_dir / "rules" / "mapping_rules.json", cand_overrides["rules/mapping_rules.json"])
        _write_json(wf_dir / "rules" / "business_scars.json", cand_overrides["rules/business_scars.json"])
        _write_json(wf_dir / "checks" / "truth_gate.json", cand_overrides["checks/truth_gate.json"])
        for st in cand_meta["steps"]:
            _write_json(wf_dir / "steps" / f"{st['id']}.json", st)

        _write_json(wf_dir / "vault" / "private_mapping_rules.json", private_mappings, mode_0600=True)
        _write_json(wf_dir / "vault" / "private_business_scars.json", private_scars, mode_0600=True)

        # Re-verify materialized effective rules digest on disk matches candidate digest identically!
        eff_rules_sha = compute_effective_rules_sha256(wf_dir)
        if eff_rules_sha != cand_eff_rules_sha:
            raise RuntimeError(
                f"EFFECTIVE_RULES_MATERIALIZATION_MISMATCH: disk={eff_rules_sha[:12]} != candidate={cand_eff_rules_sha[:12]}"
            )

        # Write exact verbatim cand_skill_md so disk & ZIP/manifest.json match byte-for-byte!
        (wf_dir / "WORKFLOW_SKILL.md").write_text(cand_skill_md, encoding="utf-8")

        if verified_zip_bytes is not None and manifest_bytes is not None:
            (wf_dir / "manifest.json").write_bytes(manifest_bytes)
            _atomic_publish_bytes(final_zip, verified_zip_bytes)

        final_status = (
            "STAGING_REPLAY_READY"
            if mode == "staging_replay"
            else ("CONFIRMED_AND_PACKAGED" if should_pack else "CONFIRMED")
        )
        bp["confirmed_utc"] = now_s
        bp["export_mode"] = mode
        bp["verification_tier"] = verification_tier
        bp["status"] = final_status
        bp["private_learned_mappings_count"] = len(private_mappings)
        bp["private_business_scars_count"] = len(private_scars)
        _write_json(bp_path, bp, mode_0600=True)

        bp_clean = _scrub_blueprint_for_shareable_package(bp, shareable_mappings, len(private_mappings))
        bp_clean["business_scars"] = copy.deepcopy(shareable_scars)
        bp_clean["private_business_scars_count"] = len(private_scars)
        rep_p = wf_dir / "BLUEPRINT_REPORT.md"
        rep_p.write_text(render_blueprint_report_md(bp_clean), encoding="utf-8")
        if os.name == "posix":
            os.chmod(rep_p, 0o600)

        holdout_oracle_digest = str((passed_ho or {}).get("oracle_digest") or "")
        receipt = ledger.record_or_get_approval(
            workflow=wf_dir.name,
            blueprint_sha256=current_sha,
            export_mode=mode,
            verification_tier=verification_tier,
            approved_by=actor,
            challenge_id=challenge_id,
            manifest_sha256=str((pkg_res or {}).get("manifest_sha256") or ""),
            zip_sha256=str((pkg_res or {}).get("zip_sha256") or ""),
            effective_rules_sha256=eff_rules_sha,
            holdout_oracle_digest=holdout_oracle_digest,
            metadata={
                "not_for_book_closing": not_for_book_closing,
                "private_mappings_kept_local": len(private_mappings),
                "private_scars_kept_local": len(private_scars),
                "holdout_verification_id": str((passed_ho or {}).get("verification_id") or ""),
                "effective_rules_sha256": eff_rules_sha,
                "holdout_oracle_digest": holdout_oracle_digest,
            },
        )
        if pkg_res is not None:
            new_zip_sha = str(pkg_res.get("zip_sha256") or "")
            new_manifest_sha = str(pkg_res.get("manifest_sha256") or "")
            if (
                new_zip_sha
                and (
                    str(receipt.get("zip_sha256") or "") != new_zip_sha
                    or str(receipt.get("manifest_sha256") or "") != new_manifest_sha
                )
            ):
                ledger.update_approval_zip_sha256(
                    workflow=wf_dir.name,
                    blueprint_sha256=current_sha,
                    zip_sha256=new_zip_sha,
                    manifest_sha256=new_manifest_sha,
                    export_mode=mode,
                    approved_by=actor,
                )
                receipt["zip_sha256"] = new_zip_sha
                receipt["manifest_sha256"] = new_manifest_sha

        return _maybe_sanitize_confirm_result({
            "ok": True,
            "status": final_status,
            "workflow": wf_dir.name,
            "blueprint_sha256": current_sha,
            "effective_rules_sha256": eff_rules_sha,
            "export_mode": mode,
            "verification_tier": verification_tier,
            "not_for_book_closing": not_for_book_closing,
            "warning_banner": warning_banner,
            "backtest_verified_exact": bool(exact_bt and not stale_bt),
            "private_mappings_kept_local": len(private_mappings),
            "private_scars_kept_local": len(private_scars),
            "approval_receipt": receipt,
            "workflow_dir": str(wf_dir),
            "skill_md": str(wf_dir / "WORKFLOW_SKILL.md"),
            "package": pkg_res,
        }, sanitize_for_chat)
