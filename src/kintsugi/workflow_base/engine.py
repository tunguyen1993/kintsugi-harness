"""Deterministic Filter, Reconcile, Classify, Truth Gate & Gold Verifier.

All monetary math uses exact `decimal.Decimal` (zero binary float drift).
Rules run deterministically; ambiguous rows that match no hard rule or
business scar are routed to a shielded `ai_review_queue` for human/AI review.
"""

from __future__ import annotations

import calendar as _cal
import datetime as _dt
import re as _re
from decimal import Decimal
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from kintsugi.workflow_base.tabular_io import (
    EXCEL_MAX_SIGNIFICANT_DIGITS,
    count_significant_digits,
)
from kintsugi.workflow_base.vault import fold_vietnamese_ascii, parse_decimal_strict

_ISO_TS_RE = _re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|[+-]\d{2}:?\d{2})?$",
    _re.IGNORECASE,
)


def _format_exact_decimal(d: Decimal) -> str:
    """Format an exact finite Decimal as fixed-point text (never scientific notation)."""
    s = format(d, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return "0" if s in ("", "-0") else s


def _parse_rule_decimal(raw: Any) -> Decimal:
    """Parse canonical JSON rule numeric constants using US dot-decimal first, then auto fallback."""
    try:
        return parse_decimal_strict(raw, locale="us", blank_as_zero=False)
    except ValueError:
        return parse_decimal_strict(raw, locale="auto", blank_as_zero=False)


def resolve_period_bounds(
    period_spec: str,
    *,
    fiscal_year_start_month: Optional[int] = None,
) -> Tuple[_dt.date, _dt.date]:
    """Parse dynamic period spec (`YYYY-MM`, `YYYY-Q1..Q4`, `FY2026-Q1`, `YYYY`, or `START..END`)."""
    s = str(period_spec or "").strip()
    if not s:
        raise ValueError("EMPTY_PERIOD_SPEC")
    if ".." in s:
        left, right = [p.strip() for p in s.split("..", 1)]
        d1, d2 = _parse_date_flex(left), _parse_date_flex(right)
        if d1 is None or d2 is None or d1 > d2:
            raise ValueError(f"INVALID_PERIOD_RANGE: {period_spec!r}")
        return d1, d2
    m_ym = _re.fullmatch(r"(\d{4})-(\d{2})", s)
    if m_ym:
        yr, mo = int(m_ym.group(1)), int(m_ym.group(2))
        if not (1 <= mo <= 12):
            raise ValueError(f"INVALID_PERIOD_MONTH: {period_spec!r}")
        last_day = _cal.monthrange(yr, mo)[1]
        return _dt.date(yr, mo, 1), _dt.date(yr, mo, last_day)
    m_fyq = _re.fullmatch(r"[Ff][Yy](\d{4})-[Qq]([1-4])", s)
    if m_fyq:
        if fiscal_year_start_month is None or not (1 <= int(fiscal_year_start_month) <= 12):
            raise ValueError(
                f"FISCAL_CALENDAR_REQUIRED: '{period_spec}' requires explicit fiscal_year_start_month (1..12)"
            )
        yr, q = int(m_fyq.group(1)), int(m_fyq.group(2))
        fy_start = int(fiscal_year_start_month)
        offset = (q - 1) * 3
        m0 = ((fy_start - 1 + offset) % 12) + 1
        y0 = yr + ((fy_start - 1 + offset) // 12)
        m1 = ((fy_start - 1 + offset + 2) % 12) + 1
        y1 = yr + ((fy_start - 1 + offset + 2) // 12)
        return _dt.date(y0, m0, 1), _dt.date(y1, m1, _cal.monthrange(y1, m1)[1])
    m_q = _re.fullmatch(r"(\d{4})-[Qq]([1-4])", s)
    if m_q:
        yr, q = int(m_q.group(1)), int(m_q.group(2))
        fy_start = int(fiscal_year_start_month) if fiscal_year_start_month is not None else 1
        if not (1 <= fy_start <= 12):
            raise ValueError(f"INVALID_FISCAL_YEAR_START_MONTH: {fy_start}")
        offset = (q - 1) * 3
        m0 = ((fy_start - 1 + offset) % 12) + 1
        y0 = yr + ((fy_start - 1 + offset) // 12)
        m1 = ((fy_start - 1 + offset + 2) % 12) + 1
        y1 = yr + ((fy_start - 1 + offset + 2) // 12)
        return _dt.date(y0, m0, 1), _dt.date(y1, m1, _cal.monthrange(y1, m1)[1])
    m_y = _re.fullmatch(r"(\d{4})", s)
    if m_y:
        yr = int(m_y.group(1))
        return _dt.date(yr, 1, 1), _dt.date(yr, 12, 31)
    raise ValueError(f"UNSUPPORTED_PERIOD_SPEC: {period_spec!r} (expected YYYY-MM, YYYY-Q1..Q4, FYyyyy-Q1..Q4, YYYY, or START..END)")


def resolve_period_bounds_half_open(
    period_spec: str,
    *,
    fiscal_year_start_month: Optional[int] = None,
) -> Tuple[_dt.date, _dt.date]:
    """Return half-open date interval `[start, end_exclusive)` for dynamic period specs."""
    d_start, d_end_incl = resolve_period_bounds(
        period_spec,
        fiscal_year_start_month=fiscal_year_start_month,
    )
    return d_start, d_end_incl + _dt.timedelta(days=1)


def _parse_date_flex(raw: str, tz_offset_hours: int = 7) -> Optional[_dt.date]:
    """Parse ISO/VN/US dates & timezone-aware timestamps into business-timezone calendar date."""
    s = (raw or "").strip()
    if not s:
        return None
    # Normalize ISO-8601 timestamps cleanly for Python 3.9+ `fromisoformat()` compatibility:
    # handles `Z`/`z`, space separator, compact `+HHMM`/`-HHMM`, and arbitrary fractional digits (e.g. `.5Z`).
    m_iso = _ISO_TS_RE.match(s)
    if m_iso:
        date_part, hm_part, sec_part, frac_part, tz_part = m_iso.groups()
        sec_norm = sec_part if sec_part is not None else "00"
        time_part = f"{hm_part}:{sec_norm}"
        frac_norm = f".{frac_part[:6].ljust(6, '0')}" if frac_part is not None else ""
        if tz_part:
            if tz_part.upper() == "Z":
                tz_norm = "+00:00"
            elif ":" not in tz_part:
                tz_norm = f"{tz_part[:3]}:{tz_part[3:]}"
            else:
                tz_norm = tz_part
        else:
            tz_norm = ""
        iso_norm = f"{date_part}T{time_part}{frac_norm}{tz_norm}"
        try:
            dt_obj = _dt.datetime.fromisoformat(iso_norm)
        except ValueError:
            return None
        if dt_obj.tzinfo is not None:
            biz_tz = _dt.timezone(_dt.timedelta(hours=int(tz_offset_hours)))
            return dt_obj.astimezone(biz_tz).date()
        return dt_obj.date()
    if "T" in s:
        s = s.split("T", 1)[0]
    elif " " in s:
        s = s.split(" ", 1)[0]
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%Y/%m/%d", "%d-%m-%Y", "%m/%d/%Y"):
        try:
            return _dt.datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None


def _row_matches_condition(
    row: Dict[str, Any],
    cond: Dict[str, Any],
    *,
    locale_number_format: str = "auto",
) -> bool:
    """Evaluate declarative condition dict (`equals`, `contains`, `contains_any`, `not_contains`, `gte`, `lte`, `gt`, `lt`, `in`)."""
    for field, expected in cond.items():
        val = str(row.get(field, "") or "").strip()
        if isinstance(expected, dict):
            if "equals" in expected and val.lower() != str(expected["equals"]).strip().lower():
                return False
            if "contains" in expected:
                if fold_vietnamese_ascii(str(expected["contains"])) not in fold_vietnamese_ascii(val):
                    return False
            if "contains_any" in expected:
                val_folded = fold_vietnamese_ascii(val)
                if not any(
                    fold_vietnamese_ascii(str(tok)) in val_folded
                    for tok in (expected["contains_any"] or [])
                ):
                    return False
            if "not_contains" in expected:
                if fold_vietnamese_ascii(str(expected["not_contains"])) in fold_vietnamese_ascii(val):
                    return False
            if "in" in expected:
                allowed = {str(x).strip().lower() for x in expected["in"]}
                if val.lower() not in allowed:
                    return False
            if "gte" in expected:
                if parse_decimal_strict(val, locale=locale_number_format) < _parse_rule_decimal(expected["gte"]):
                    return False
            if "lte" in expected:
                if parse_decimal_strict(val, locale=locale_number_format) > _parse_rule_decimal(expected["lte"]):
                    return False
            if "gt" in expected:
                if parse_decimal_strict(val, locale=locale_number_format) <= _parse_rule_decimal(expected["gt"]):
                    return False
            if "lt" in expected:
                if parse_decimal_strict(val, locale=locale_number_format) >= _parse_rule_decimal(expected["lt"]):
                    return False
        else:
            if val.lower() != str(expected).strip().lower():
                return False
    return True


def _build_secondary_index(
    secondary_rows: Sequence[Dict[str, Any]],
    amount_col: str,
    ref_col: Optional[str] = None,
    *,
    locale_number_format: str = "auto",
) -> Tuple[Dict[Decimal, List[Tuple[int, Dict[str, Any]]]], Dict[str, List[Tuple[int, Dict[str, Any]]]]]:
    by_amount: Dict[Decimal, List[Tuple[int, Dict[str, Any]]]] = {}
    by_ref: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    for idx, row in enumerate(secondary_rows):
        amt = parse_decimal_strict(row.get(amount_col, "0"), locale=locale_number_format)
        by_amount.setdefault(amt, []).append((idx, row))
        if ref_col:
            rv = str(row.get(ref_col, "") or "").strip().lower()
            if rv:
                by_ref.setdefault(rv, []).append((idx, row))
    return by_amount, by_ref


def apply_filter_rules(
    primary_rows: Sequence[Dict[str, Any]],
    filter_rules: Sequence[Dict[str, Any]],
    *,
    secondary_sources: Optional[Dict[str, Sequence[Dict[str, Any]]]] = None,
    run_period: Optional[str] = None,
    require_explicit_period: bool = False,
    timezone_offset_hours: int = 7,
    locale_number_format: str = "auto",
    secondary_locales: Optional[Dict[str, str]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Run deterministic filter & reconciliation rules.

    Returns `(accepted_rows, rejected_rows, audit_events)`.
    Each rejected row includes `_reject_rule` and `_reject_reason`.
    """
    secondary = secondary_sources or {}
    accepted: List[Dict[str, Any]] = [dict(r) for r in primary_rows]
    rejected: List[Dict[str, Any]] = []
    audit_events: List[Dict[str, Any]] = []

    for rule in filter_rules:
        if not rule.get("enabled", True):
            continue
        rtype = str(rule.get("type", "")).strip()
        rid = str(rule.get("id") or f"RULE_{rtype}")
        action = str(rule.get("action") or "reject").strip().lower()  # "reject" or "flag"
        next_accepted: List[Dict[str, Any]] = []

        if rtype in ("date_range", "period_window"):
            col = str(rule["column"])
            tz_off = int(rule.get("timezone_offset_hours", timezone_offset_hours))
            d_end_excl: Optional[_dt.date] = None
            if rtype == "period_window":
                if require_explicit_period and not str(run_period or "").strip():
                    raise ValueError(
                        f"PERIOD_REQUIRED_FOR_RULE: '{rid}' requires explicit `period` (e.g. '2026-11'); "
                        "refusing to silently fall back to prior-period default."
                    )
                eff_period = str(run_period or rule.get("default_period") or "").strip()
                if not eff_period:
                    raise ValueError(f"PERIOD_REQUIRED_FOR_RULE: '{rid}' requires `period` (e.g. '2026-11')")
                fy_m = rule.get("fiscal_year_start_month")
                d_min, d_end_excl = resolve_period_bounds_half_open(
                    eff_period,
                    fiscal_year_start_month=int(fy_m) if fy_m is not None else None,
                )
            else:
                d_min = _parse_date_flex(str(rule.get("start") or ""), tz_offset_hours=tz_off)
                d_max_incl = _parse_date_flex(str(rule.get("end") or ""), tz_offset_hours=tz_off)
                d_end_excl = (d_max_incl + _dt.timedelta(days=1)) if d_max_incl is not None else None
            for row in accepted:
                d_val = _parse_date_flex(str(row.get(col, "")), tz_offset_hours=tz_off)
                reason = ""
                if d_val is None:
                    reason = f"Invalid or missing date in '{col}': {row.get(col, '')!r}"
                elif d_min and d_val < d_min:
                    reason = f"Date {d_val} is before period start {d_min}"
                elif d_end_excl and d_val >= d_end_excl:
                    reason = f"Date {d_val} is on/after period end_exclusive {d_end_excl}"
                if reason:
                    _handle_violation(row, rid, reason, action, next_accepted, rejected, audit_events)
                else:
                    next_accepted.append(row)

        elif rtype == "exclude_values":
            col = str(rule["column"])
            banned = {str(v).strip().lower() for v in (rule.get("values") or [])}
            for row in accepted:
                val = str(row.get(col, "") or "").strip()
                if val.lower() in banned:
                    reason = f"Excluded value '{val}' in '{col}'"
                    _handle_violation(row, rid, reason, action, next_accepted, rejected, audit_events)
                else:
                    next_accepted.append(row)

        elif rtype == "deduplicate":
            key_cols = list(rule.get("key_columns") or [rule.get("column", "id")])
            seen: Dict[Tuple[str, ...], str] = {}
            for row in accepted:
                key = tuple(str(row.get(c, "") or "").strip().lower() for c in key_cols)
                if any(key) and key in seen:
                    reason = f"Duplicate key {dict(zip(key_cols, key))} (first seen at row {seen[key]})"
                    _handle_violation(row, rid, reason, action, next_accepted, rejected, audit_events)
                else:
                    if any(key):
                        seen[key] = str(row.get("_source_row", "?"))
                    next_accepted.append(row)

        elif rtype == "decimal_equation":
            lhs_cols = list(rule.get("lhs_sum") or [])
            rhs_col = str(rule["rhs"])
            tol = _parse_rule_decimal(rule.get("tolerance", "0"))
            for row in accepted:
                lhs_total = sum((parse_decimal_strict(row.get(c, "0"), locale=locale_number_format) for c in lhs_cols), Decimal("0"))
                rhs_val = parse_decimal_strict(row.get(rhs_col, "0"), locale=locale_number_format)
                diff = abs(lhs_total - rhs_val)
                if diff > tol:
                    reason = (
                        f"Exact Decimal mismatch: sum({lhs_cols})={lhs_total} != {rhs_col}={rhs_val} "
                        f"(diff={diff}, tol={tol})"
                    )
                    _handle_violation(row, rid, reason, action, next_accepted, rejected, audit_events)
                else:
                    next_accepted.append(row)

        elif rtype == "threshold_requires_match":
            amt_col = str(rule["amount_column"])
            threshold = _parse_rule_decimal(rule["threshold"])
            sec_name = str(rule["secondary_source"])
            sec_amt_col = str(rule["secondary_amount_column"])
            ref_col = rule.get("primary_ref_column")
            sec_ref_col = rule.get("secondary_ref_column")
            curr_col = str(rule.get("currency_column") or "").strip()
            sec_curr_col = str(rule.get("secondary_currency_column") or curr_col).strip()
            tol = _parse_rule_decimal(rule.get("tolerance", "0"))
            allow_one_to_many = bool(rule.get("allow_one_to_many", False))
            allow_many_to_one = bool(rule.get("allow_many_to_one", False))
            allow_shared = bool(rule.get("allow_shared_secondary_match", False))
            allow_narrative = bool(rule.get("allow_narrative_ref_match", True))
            check_abs = bool(rule.get("check_abs_amount", False))
            valid_unpaid_col = str(rule.get("valid_unpaid_status_column") or "").strip()
            valid_unpaid_vals = {str(x).strip().lower() for x in (rule.get("valid_unpaid_values") or [])}
            sec_rows = secondary.get(sec_name, [])
            sec_loc = (secondary_locales or {}).get(sec_name, locale_number_format)
            by_amt, by_ref = _build_secondary_index(
                sec_rows, sec_amt_col, sec_ref_col, locale_number_format=sec_loc
            )
            used_sec_indices: Set[int] = set()

            def _currencies_compatible(p_row: Dict[str, Any], s_row: Dict[str, Any]) -> bool:
                if not curr_col:
                    return True
                p_curr = str(p_row.get(curr_col, "") or "").strip()
                s_curr = str(s_row.get(sec_curr_col, "") or "").strip() if sec_curr_col else ""
                if p_curr or s_curr:
                    return bool(p_curr and s_curr and p_curr.upper() == s_curr.upper())
                return True

            def _find_sec_candidates_for_ref(
                ref_val: str,
                narrative_enabled: bool = allow_narrative,
            ) -> List[Tuple[int, Dict[str, Any]]]:
                if not ref_val:
                    return []
                exact = [
                    (s_idx, cand)
                    for s_idx, cand in by_ref.get(ref_val, [])
                    if allow_shared or s_idx not in used_sec_indices
                ]
                if not narrative_enabled or not sec_ref_col:
                    return exact
                exact_set = {s_idx for s_idx, _ in exact}
                # Word-boundary token match inside bank narrative (e.g. "TT DOT 2 HD-SP"):
                # ALWAYS union exact + narrative (exact-first, deduplicated by s_idx) so mixed 1:n split payments match!
                pat = _re.compile(r"(?<![A-Za-z0-9])" + _re.escape(ref_val) + r"(?![A-Za-z0-9])", _re.IGNORECASE)
                narrative: List[Tuple[int, Dict[str, Any]]] = []
                for s_idx, cand in enumerate(sec_rows):
                    if s_idx in exact_set:
                        continue
                    if not allow_shared and s_idx in used_sec_indices:
                        continue
                    narr = str(cand.get(sec_ref_col, "") or "")
                    if pat.search(narr):
                        narrative.append((s_idx, cand))
                return exact + narrative

            # 1. Evaluate `valid_unpaid` FIRST so deferred/approved unpaid rows are skipped from BOTH n:1 batching & rejection!
            valid_unpaid_indices: Set[int] = set()
            if valid_unpaid_col and valid_unpaid_vals:
                for r_idx, row in enumerate(accepted):
                    cur_ps = str(row.get(valid_unpaid_col, "") or "").strip().lower()
                    if cur_ps in valid_unpaid_vals:
                        valid_unpaid_indices.add(r_idx)

            # 2. Optional explicit n:1 batch payment grouping across ALL non-valid_unpaid invoices (incl. below-threshold!)
            many_to_one_matched: Dict[int, Tuple[int, str]] = {}
            if allow_many_to_one and ref_col and sec_ref_col:
                for s_idx, cand in enumerate(sec_rows):
                    if not allow_shared and s_idx in used_sec_indices:
                        continue
                    narr = str(cand.get(sec_ref_col, "") or "")
                    s_amt = parse_decimal_strict(cand.get(sec_amt_col, "0"), locale=sec_loc)
                    grp_rows: List[Tuple[int, Decimal]] = []
                    for r_idx, row in enumerate(accepted):
                        if r_idx in valid_unpaid_indices or r_idx in many_to_one_matched:
                            continue
                        if not _currencies_compatible(row, cand):
                            continue
                        rv = str(row.get(ref_col, "") or "").strip()
                        if rv and _re.search(r"(?<![A-Za-z0-9])" + _re.escape(rv) + r"(?![A-Za-z0-9])", narr, _re.IGNORECASE):
                            amt = parse_decimal_strict(row.get(amt_col, "0"), locale=locale_number_format)
                            grp_rows.append((r_idx, amt))
                    if len(grp_rows) >= 2 and abs(sum((a for _, a in grp_rows), Decimal("0")) - s_amt) <= tol:
                        if not allow_shared:
                            used_sec_indices.add(s_idx)
                        sec_id = str(cand.get(next(iter(cand.keys()), ""), s_idx + 1))
                        for r_idx, _ in grp_rows:
                            many_to_one_matched[r_idx] = (s_idx, sec_id)

            for r_idx, row in enumerate(accepted):
                # Separate explicitly approved valid unpaid invoices FIRST (e.g. deferred credit terms)
                if r_idx in valid_unpaid_indices:
                    row["payment_status"] = "VALID_UNPAID"
                    next_accepted.append(row)
                    continue
                if r_idx in many_to_one_matched:
                    s_idx, _ = many_to_one_matched[r_idx]
                    row["_matched_secondary"] = sec_name
                    row["_matched_secondary_rows"] = str(s_idx + 1)
                    row["_matched_secondary_mode"] = "n:1"
                    next_accepted.append(row)
                    continue
                amt = parse_decimal_strict(row.get(amt_col, "0"), locale=locale_number_format)
                eff_amt = abs(amt) if check_abs else amt
                if eff_amt < threshold:
                    next_accepted.append(row)
                    continue
                matched_indices: List[int] = []
                if ref_col and sec_ref_col:
                    # When explicit reference columns are configured, require BOTH ref, currency & amount match
                    # (never silently cross-match an unrelated transfer just because the amount coincides!).
                    rv = str(row.get(ref_col, "") or "").strip().lower()
                    avail = [
                        (s_idx, cand)
                        for s_idx, cand in _find_sec_candidates_for_ref(rv, allow_narrative)
                        if _currencies_compatible(row, cand)
                    ]
                    for s_idx, cand in avail:
                        c_amt = parse_decimal_strict(cand.get(sec_amt_col, "0"), locale=sec_loc)
                        if abs(c_amt - amt) <= tol:
                            matched_indices = [s_idx]
                            break
                    if not matched_indices and allow_one_to_many and len(avail) >= 2:
                        # 1:n split-payment reconciliation ONLY when explicitly enabled AND sum conserves exact amount!
                        total_avail = sum(
                            (parse_decimal_strict(c.get(sec_amt_col, "0"), locale=sec_loc) for _, c in avail),
                            Decimal("0"),
                        )
                        if abs(total_avail - amt) <= tol:
                            matched_indices = [s_idx for s_idx, _ in avail]
                else:
                    for cand_amt, cands in by_amt.items():
                        if abs(cand_amt - amt) <= tol:
                            for s_idx, s_row in cands:
                                if (allow_shared or s_idx not in used_sec_indices) and _currencies_compatible(row, s_row):
                                    matched_indices = [s_idx]
                                    break
                            if matched_indices:
                                break
                if not matched_indices:
                    reason = (
                        f"Amount {amt} >= threshold {threshold} missing matching proof in "
                        f"secondary source '{sec_name}'"
                    )
                    _handle_violation(row, rid, reason, action, next_accepted, rejected, audit_events)
                else:
                    if not allow_shared:
                        used_sec_indices.update(matched_indices)
                    row["_matched_secondary"] = sec_name
                    row["_matched_secondary_rows"] = ",".join(str(i + 1) for i in matched_indices)
                    row["_matched_secondary_mode"] = "1:n" if len(matched_indices) > 1 else "1:1"
                    next_accepted.append(row)

        else:
            raise ValueError(f"UNSUPPORTED_FILTER_RULE_TYPE: {rtype!r}")

        accepted = next_accepted

    return accepted, rejected, audit_events


def _handle_violation(
    row: Dict[str, Any],
    rule_id: str,
    reason: str,
    action: str,
    accepted: List[Dict[str, Any]],
    rejected: List[Dict[str, Any]],
    audit_events: List[Dict[str, Any]],
) -> None:
    audit_events.append({
        "source_row": row.get("_source_row", ""),
        "rule_id": rule_id,
        "action": action,
        "reason": reason,
    })
    if action == "flag":
        existing = str(row.get("audit_flags") or "").strip()
        tag = f"{rule_id}: {reason}"
        row["audit_flags"] = f"{existing}; {tag}" if existing else tag
        row["review_status"] = "NEEDS_ACCOUNTANT_REVIEW"
        accepted.append(row)
    else:
        bad = dict(row)
        bad["_reject_rule"] = rule_id
        bad["_reject_reason"] = reason
        rejected.append(bad)


def apply_classification_and_scars(
    rows: Sequence[Dict[str, Any]],
    mapping_rules: Sequence[Dict[str, Any]],
    business_scars: Sequence[Dict[str, Any]],
    *,
    ai_classifications: Optional[Dict[str, Dict[str, str]]] = None,
    primary_key_column: Optional[str] = None,
    target_columns: Sequence[str] = (),
    locale_number_format: str = "auto",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Apply Business Scars (highest precedence), then Mapping Rules, then optional AI outputs.

    Unclassified rows are marked `NEEDS_AI_OR_REVIEW` and returned in `review_queue`.
    """
    ai_map = ai_classifications or {}
    out_rows: List[Dict[str, Any]] = []
    review_queue: List[Dict[str, Any]] = []

    for row in rows:
        rec = dict(row)
        matched_by = ""

        # 1. Business Scars ALWAYS override generic mapping rules (never repeat past mistakes!)
        for scar in business_scars:
            if not scar.get("enabled", True):
                continue
            if _row_matches_condition(rec, scar.get("when") or {}, locale_number_format=locale_number_format):
                for k, v in (scar.get("set") or {}).items():
                    rec[k] = str(v)
                matched_by = f"SCAR:{scar.get('id', 'SCAR')}"
                break

        # 2. Deterministic Mapping Rules
        if not matched_by:
            for mrule in mapping_rules:
                if not mrule.get("enabled", True):
                    continue
                if _row_matches_condition(rec, mrule.get("when") or {}, locale_number_format=locale_number_format):
                    for k, v in (mrule.get("set") or {}).items():
                        rec[k] = str(v)
                    matched_by = f"RULE:{mrule.get('id', 'MAP')}"
                    break

        # 3. Optional AI classifications (keyed by primary key or _source_row)
        if not matched_by and ai_map:
            lookup_keys = []
            if primary_key_column and rec.get(primary_key_column):
                lookup_keys.append(str(rec[primary_key_column]).strip())
            if rec.get("_source_row"):
                lookup_keys.append(str(rec["_source_row"]).strip())
            for lk in lookup_keys:
                if lk in ai_map:
                    for k, v in ai_map[lk].items():
                        rec[k] = str(v)
                    matched_by = "AI_REVIEWED"
                    break

        if matched_by:
            rec["classified_by"] = matched_by
            rec.setdefault("review_status", "AUTO_VERIFIED")
        else:
            missing_targets = [c for c in target_columns if not str(rec.get(c, "")).strip()]
            if target_columns and missing_targets:
                rec["classified_by"] = "UNCLASSIFIED"
                rec["review_status"] = "NEEDS_AI_OR_REVIEW"
                review_queue.append(dict(rec))
            else:
                rec.setdefault("classified_by", "DIRECT")
                rec.setdefault("review_status", "AUTO_VERIFIED")
        out_rows.append(rec)

    return out_rows, review_queue


def project_to_template(
    rows: Sequence[Dict[str, Any]],
    template_contract: Dict[str, Any],
) -> Tuple[List[str], List[Dict[str, str]]]:
    """Map processed records onto exact locked output template columns."""
    out_headers = list(template_contract.get("headers") or [])
    col_map: Dict[str, str] = dict(template_contract.get("column_mapping") or {})
    defaults: Dict[str, str] = dict(template_contract.get("defaults") or {})
    if not out_headers and rows:
        out_headers = [k for k in rows[0].keys() if not k.startswith("_")]

    projected: List[Dict[str, str]] = []
    for rec in rows:
        out_r: Dict[str, str] = {}
        for h in out_headers:
            src_col = col_map.get(h, h)
            val = rec.get(src_col)
            if val is None or str(val) == "":
                val = defaults.get(h, "")
            out_r[h] = str(val)
        projected.append(out_r)
    return out_headers, projected


def run_truth_gate(
    *,
    source_rows: Sequence[Dict[str, Any]],
    output_rows: Sequence[Dict[str, str]],
    output_headers: Sequence[str],
    truth_config: Dict[str, Any],
    privacy_report: Optional[Dict[str, Any]] = None,
    locale_number_format: str = "auto",
    allow_blank_sum_columns: Sequence[str] = (),
    allow_precision_exceeding_excel_15_digits: bool = False,
) -> Dict[str, Any]:
    """Deterministic Accounting & Deliverable Truth Gate (fail-closed)."""
    checks: List[Dict[str, Any]] = []

    # 1. Privacy gate check
    if privacy_report is not None:
        leak_ok = privacy_report.get("leak_check") == "PASS_ZERO_LEAK"
        checks.append({
            "check": "ZERO_UNMASKED_LEAK",
            "passed": leak_ok,
            "detail": f"tokens_issued={privacy_report.get('tokens_issued', 0)}, money_scaled={privacy_report.get('money_scaled', False)}",
        })

    # 2. Zero hallucinated primary IDs
    pk_out = truth_config.get("output_key_column")
    pk_src = truth_config.get("source_key_column") or pk_out
    if pk_out and pk_src:
        src_ids: Set[str] = {str(r.get(pk_src, "") or "").strip() for r in source_rows if str(r.get(pk_src, "") or "").strip()}
        hallucinated = [
            str(r.get(pk_out, "")).strip()
            for r in output_rows
            if str(r.get(pk_out, "")).strip() and str(r.get(pk_out, "")).strip() not in src_ids
        ]
        checks.append({
            "check": "ZERO_HALLUCINATED_IDS",
            "passed": len(hallucinated) == 0,
            "detail": f"output_rows={len(output_rows)}, hallucinated={len(hallucinated)}",
            "hallucinated_ids": hallucinated[:10],
        })

    # 3. Template schema completeness
    req_cols = list(truth_config.get("required_output_columns") or [])
    if req_cols:
        header_set = set(output_headers)
        missing_cols = [c for c in req_cols if c not in header_set]
        checks.append({
            "check": "TEMPLATE_SCHEMA_MATCH",
            "passed": len(missing_cols) == 0,
            "detail": f"required={len(req_cols)}, missing={missing_cols}",
        })

    # 4. Exact Decimal grand totals reconciliation (strict blank-money & Excel 15-sig-digit contract)
    cfg_allow_blank = truth_config.get("allow_blank_sum_columns") or ()
    allow_blank_set: Set[str] = {str(c) for c in cfg_allow_blank} | {str(c) for c in allow_blank_sum_columns}
    allow_gt15 = bool(allow_precision_exceeding_excel_15_digits) or bool(
        truth_config.get("allow_precision_exceeding_excel_15_digits", False)
    )
    sum_cols = list(
        dict.fromkeys(
            [
                *(truth_config.get("sum_columns") or ()),
                *(truth_config.get("check_totals_columns") or ()),
            ]
        )
    )
    grand_totals: Dict[str, str] = {}
    blank_money_violations: List[str] = []
    invalid_money_violations: List[str] = []
    precision_violations: List[str] = []

    for col in sum_cols:
        total = Decimal("0")
        for row_idx, r in enumerate(output_rows, start=1):
            raw_val = r.get(col, None)
            raw_s = "" if raw_val is None else str(raw_val).strip()
            if not raw_s:
                if col not in allow_blank_set:
                    blank_money_violations.append(
                        f"BLANK_MANDATORY_MONEY_CELL: row {row_idx} col '{col}'"
                    )
                continue
            try:
                val = parse_decimal_strict(raw_val, locale=locale_number_format, blank_as_zero=False)
            except ValueError as exc:
                invalid_money_violations.append(
                    f"INVALID_MONEY_CELL: row {row_idx} col '{col}' ({exc})"
                )
                continue
            if not allow_gt15:
                sig = count_significant_digits(val)
                if sig > EXCEL_MAX_SIGNIFICANT_DIGITS:
                    precision_violations.append(
                        f"EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED: row {row_idx} col '{col}' (sig={sig} > {EXCEL_MAX_SIGNIFICANT_DIGITS})"
                    )
            total += val
        if not allow_gt15:
            tot_sig = count_significant_digits(total)
            if tot_sig > EXCEL_MAX_SIGNIFICANT_DIGITS:
                precision_violations.append(
                    f"EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED: SUM({col}) (sig={tot_sig} > {EXCEL_MAX_SIGNIFICANT_DIGITS})"
                )
        grand_totals[col] = _format_exact_decimal(total)

    if sum_cols:
        if blank_money_violations:
            checks.append({
                "check": "BLANK_MANDATORY_MONEY_CELL",
                "passed": False,
                "detail": "; ".join(blank_money_violations[:10]),
                "violations": blank_money_violations[:25],
            })
        if invalid_money_violations:
            checks.append({
                "check": "VALID_MONEY_CELLS",
                "passed": False,
                "detail": "; ".join(invalid_money_violations[:10]),
                "violations": invalid_money_violations[:25],
            })
        if precision_violations:
            checks.append({
                "check": "EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED",
                "passed": False,
                "detail": "; ".join(precision_violations[:10]),
                "violations": precision_violations[:25],
            })
        sum_ok = (
            (not blank_money_violations)
            and (not invalid_money_violations)
            and (not precision_violations)
        )
        checks.append({
            "check": "EXACT_SUM_RECONCILIATION",
            "passed": sum_ok,
            "detail": (
                f"MATCH_EXACT totals={grand_totals}"
                if sum_ok
                else (
                    f"FAIL_SUM_CONTRACT: blank={len(blank_money_violations)}, "
                    f"invalid={len(invalid_money_violations)}, precision_gt15={len(precision_violations)}"
                )
            ),
            "totals": grand_totals,
        })

    # 5. Optional Debit == Credit balance equation
    bal_cfg = truth_config.get("balance_equation")
    if isinstance(bal_cfg, dict) and bal_cfg.get("debit_column") and bal_cfg.get("credit_column"):
        d_col = str(bal_cfg["debit_column"])
        c_col = str(bal_cfg["credit_column"])
        d_sum = sum((parse_decimal_strict(r.get(d_col, "0"), locale=locale_number_format) for r in output_rows), Decimal("0"))
        c_sum = sum((parse_decimal_strict(r.get(c_col, "0"), locale=locale_number_format) for r in output_rows), Decimal("0"))
        checks.append({
            "check": "BALANCE_EQUATION",
            "passed": d_sum == c_sum,
            "detail": f"debit={d_sum}, credit={c_sum}, diff={d_sum - c_sum}",
        })

    # 6. Pending review rows check (strict mode fails if unclassified rows remain)
    pending_review = sum(
        1 for r in output_rows if str(r.get("review_status", "")).startswith("NEEDS_")
    )
    allow_pending = bool(truth_config.get("allow_pending_review", True))
    checks.append({
        "check": "REVIEW_QUEUE_STATUS",
        "passed": True if allow_pending else (pending_review == 0),
        "detail": f"pending_human_or_ai_review={pending_review}, allow_pending={allow_pending}",
    })

    all_passed = all(c["passed"] for c in checks)
    return {
        "ok": all_passed,
        "status": "PASS_TRUTH_GATE" if all_passed else "FAIL_TRUTH_GATE",
        "output_row_count": len(output_rows),
        "grand_totals": grand_totals,
        "checks": checks,
    }


def verify_against_gold(
    actual_rows: Sequence[Dict[str, Any]],
    expected_rows: Sequence[Dict[str, Any]],
    *,
    key_column: str,
    compare_columns: Optional[Sequence[str]] = None,
    numeric_columns: Sequence[str] = (),
    currency_column: Optional[str] = None,
    locale_number_format: str = "auto",
    actual_locale: Optional[str] = None,
    expected_locale: Optional[str] = None,
) -> Dict[str, Any]:
    """Compare actual workflow output cell-by-cell against user's hand-crafted Gold Output."""
    act_loc = actual_locale or locale_number_format
    exp_loc = expected_locale or locale_number_format
    num_set = set(numeric_columns)
    act_by_key: Dict[str, Dict[str, Any]] = {}
    exp_by_key: Dict[str, Dict[str, Any]] = {}
    dup_actual: List[str] = []
    dup_expected: List[str] = []
    empty_actual = 0
    empty_expected = 0

    for r in actual_rows:
        kv = str(r.get(key_column, "")).strip()
        if not kv:
            empty_actual += 1
        elif kv in act_by_key:
            dup_actual.append(kv)
        else:
            act_by_key[kv] = r
    for r in expected_rows:
        kv = str(r.get(key_column, "")).strip()
        if not kv:
            empty_expected += 1
        elif kv in exp_by_key:
            dup_expected.append(kv)
        else:
            exp_by_key[kv] = r

    missing_keys = sorted(set(exp_by_key) - set(act_by_key))
    extra_keys = sorted(set(act_by_key) - set(exp_by_key))
    shared_keys = sorted(set(exp_by_key) & set(act_by_key))

    cols = list(compare_columns) if compare_columns else [
        k for k in (expected_rows[0].keys() if expected_rows else []) if not k.startswith("_")
    ]
    mismatches: List[Dict[str, Any]] = []
    cells_checked = 0
    cells_matched = 0

    for key in shared_keys:
        ar = act_by_key[key]
        er = exp_by_key[key]
        for col in cols:
            cells_checked += 1
            av = str(ar.get(col, "") or "").strip()
            ev = str(er.get(col, "") or "").strip()
            equal = False
            if col in num_set:
                try:
                    equal = parse_decimal_strict(av, locale=act_loc) == parse_decimal_strict(ev, locale=exp_loc)
                except ValueError:
                    equal = av == ev
            else:
                equal = av == ev
            if equal:
                cells_matched += 1
            else:
                mismatches.append({"key": key, "column": col, "actual": av, "expected": ev})

    # Also verify exact Decimal column grand totals (overall + grouped by currency if present!)
    actual_totals: Dict[str, str] = {}
    expected_totals: Dict[str, str] = {}
    actual_by_currency: Dict[str, Dict[str, str]] = {}
    expected_by_currency: Dict[str, Dict[str, str]] = {}
    totals_match = True
    for col in numeric_columns:
        try:
            a_sum = sum((parse_decimal_strict(r.get(col, "0"), locale=act_loc) for r in actual_rows), Decimal("0"))
            e_sum = sum((parse_decimal_strict(r.get(col, "0"), locale=exp_loc) for r in expected_rows), Decimal("0"))
            actual_totals[col] = _format_exact_decimal(a_sum)
            expected_totals[col] = _format_exact_decimal(e_sum)
            if a_sum != e_sum:
                totals_match = False
        except ValueError:
            totals_match = False

    if currency_column and numeric_columns:
        currencies = sorted({
            str(r.get(currency_column, "") or "DEFAULT").strip().upper()
            for r in (*actual_rows, *expected_rows)
        })
        for cur in currencies:
            actual_by_currency[cur] = {}
            expected_by_currency[cur] = {}
            for col in numeric_columns:
                try:
                    ac = sum(
                        (
                            parse_decimal_strict(r.get(col, "0"), locale=act_loc)
                            for r in actual_rows
                            if str(r.get(currency_column, "") or "DEFAULT").strip().upper() == cur
                        ),
                        Decimal("0"),
                    )
                    ec = sum(
                        (
                            parse_decimal_strict(r.get(col, "0"), locale=exp_loc)
                            for r in expected_rows
                            if str(r.get(currency_column, "") or "DEFAULT").strip().upper() == cur
                        ),
                        Decimal("0"),
                    )
                    actual_by_currency[cur][col] = _format_exact_decimal(ac)
                    expected_by_currency[cur][col] = _format_exact_decimal(ec)
                    if ac != ec:
                        totals_match = False
                except ValueError:
                    totals_match = False

    exact_match = (
        (not missing_keys)
        and (not extra_keys)
        and (not mismatches)
        and (not dup_actual)
        and (not dup_expected)
        and empty_actual == 0
        and empty_expected == 0
        and totals_match
    )
    accuracy_pct = round((cells_matched / cells_checked * 100.0), 2) if cells_checked else (100.0 if exact_match else 0.0)
    return {
        "ok": exact_match,
        "status": "GOLD_MATCH_100" if exact_match else "GOLD_MISMATCH",
        "expected_rows": len(expected_rows),
        "actual_rows": len(actual_rows),
        "missing_keys": missing_keys,
        "extra_keys": extra_keys,
        "duplicate_actual_keys": sorted(set(dup_actual)),
        "duplicate_expected_keys": sorted(set(dup_expected)),
        "empty_key_rows": {"actual": empty_actual, "expected": empty_expected},
        "actual_totals": actual_totals,
        "expected_totals": expected_totals,
        "totals_by_currency": {"actual": actual_by_currency, "expected": expected_by_currency} if currency_column else {},
        "totals_match": totals_match,
        "cells_checked": cells_checked,
        "cells_matched": cells_matched,
        "cell_accuracy_pct": accuracy_pct,
        "mismatches": mismatches[:50],
    }
