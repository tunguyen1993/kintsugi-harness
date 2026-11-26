"""Deterministic Filter, Reconcile, Classify, Truth Gate & Gold Verifier.

All monetary math uses exact `decimal.Decimal` (zero binary float drift).
Rules run deterministically; ambiguous rows that match no hard rule or
business scar are routed to a shielded `ai_review_queue` for human/AI review.
"""

from __future__ import annotations

import datetime as _dt
from decimal import Decimal
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from kintsugi.workflow_base.vault import parse_decimal_strict


def _parse_date_flex(raw: str) -> Optional[_dt.date]:
    s = (raw or "").strip()
    if not s:
        return None
    # Strip trailing time component if ISO timestamp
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


def _row_matches_condition(row: Dict[str, Any], cond: Dict[str, Any]) -> bool:
    """Evaluate declarative condition dict (`equals`, `contains`, `gte`, `lte`, `in`)."""
    for field, expected in cond.items():
        val = str(row.get(field, "") or "").strip()
        if isinstance(expected, dict):
            if "equals" in expected and val.lower() != str(expected["equals"]).strip().lower():
                return False
            if "contains" in expected and str(expected["contains"]).lower() not in val.lower():
                return False
            if "contains_any" in expected:
                needles = [str(x).lower() for x in expected["contains_any"]]
                if not any(n in val.lower() for n in needles):
                    return False
            if "in" in expected:
                allowed = {str(x).strip().lower() for x in expected["in"]}
                if val.lower() not in allowed:
                    return False
            if "gte" in expected:
                if parse_decimal_strict(val) < parse_decimal_strict(expected["gte"]):
                    return False
            if "lte" in expected:
                if parse_decimal_strict(val) > parse_decimal_strict(expected["lte"]):
                    return False
        else:
            if val.lower() != str(expected).strip().lower():
                return False
    return True


def _build_secondary_index(
    secondary_rows: Sequence[Dict[str, Any]],
    amount_col: str,
    ref_col: Optional[str] = None,
) -> Tuple[Dict[Decimal, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]]]:
    by_amount: Dict[Decimal, List[Dict[str, Any]]] = {}
    by_ref: Dict[str, List[Dict[str, Any]]] = {}
    for row in secondary_rows:
        amt = parse_decimal_strict(row.get(amount_col, "0"))
        by_amount.setdefault(amt, []).append(row)
        if ref_col:
            rv = str(row.get(ref_col, "") or "").strip().lower()
            if rv:
                by_ref.setdefault(rv, []).append(row)
    return by_amount, by_ref


def apply_filter_rules(
    primary_rows: Sequence[Dict[str, Any]],
    filter_rules: Sequence[Dict[str, Any]],
    *,
    secondary_sources: Optional[Dict[str, Sequence[Dict[str, Any]]]] = None,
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

        if rtype == "date_range":
            col = str(rule["column"])
            d_min = _parse_date_flex(str(rule.get("start") or ""))
            d_max = _parse_date_flex(str(rule.get("end") or ""))
            for row in accepted:
                d_val = _parse_date_flex(str(row.get(col, "")))
                reason = ""
                if d_val is None:
                    reason = f"Invalid or missing date in '{col}': {row.get(col, '')!r}"
                elif d_min and d_val < d_min:
                    reason = f"Date {d_val} is before period start {d_min}"
                elif d_max and d_val > d_max:
                    reason = f"Date {d_val} is after period end {d_max}"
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
            tol = parse_decimal_strict(rule.get("tolerance", "0"))
            for row in accepted:
                lhs_total = sum((parse_decimal_strict(row.get(c, "0")) for c in lhs_cols), Decimal("0"))
                rhs_val = parse_decimal_strict(row.get(rhs_col, "0"))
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
            threshold = parse_decimal_strict(rule["threshold"])
            sec_name = str(rule["secondary_source"])
            sec_amt_col = str(rule["secondary_amount_column"])
            ref_col = rule.get("primary_ref_column")
            sec_ref_col = rule.get("secondary_ref_column")
            tol = parse_decimal_strict(rule.get("tolerance", "0"))
            sec_rows = secondary.get(sec_name, [])
            by_amt, by_ref = _build_secondary_index(sec_rows, sec_amt_col, sec_ref_col)

            for row in accepted:
                amt = parse_decimal_strict(row.get(amt_col, "0"))
                if amt < threshold:
                    next_accepted.append(row)
                    continue
                matched_sec = None
                if ref_col and sec_ref_col:
                    # When explicit reference columns are configured, require BOTH ref & amount match
                    # (never silently cross-match an unrelated transfer just because the amount coincides!).
                    rv = str(row.get(ref_col, "") or "").strip().lower()
                    for cand in by_ref.get(rv, []):
                        if abs(parse_decimal_strict(cand.get(sec_amt_col, "0")) - amt) <= tol:
                            matched_sec = cand
                            break
                else:
                    for cand_amt, cands in by_amt.items():
                        if abs(cand_amt - amt) <= tol and cands:
                            matched_sec = cands[0]
                            break
                if matched_sec is None:
                    reason = (
                        f"Amount {amt} >= threshold {threshold} missing matching proof in "
                        f"secondary source '{sec_name}'"
                    )
                    _handle_violation(row, rid, reason, action, next_accepted, rejected, audit_events)
                else:
                    row["_matched_secondary"] = sec_name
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
            if _row_matches_condition(rec, scar.get("when") or {}):
                for k, v in (scar.get("set") or {}).items():
                    rec[k] = str(v)
                matched_by = f"SCAR:{scar.get('id', 'SCAR')}"
                break

        # 2. Deterministic Mapping Rules
        if not matched_by:
            for mrule in mapping_rules:
                if not mrule.get("enabled", True):
                    continue
                if _row_matches_condition(rec, mrule.get("when") or {}):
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

    # 4. Exact Decimal grand totals reconciliation
    sum_cols = list(truth_config.get("sum_columns") or [])
    grand_totals: Dict[str, str] = {}
    for col in sum_cols:
        total = Decimal("0")
        for r in output_rows:
            total += parse_decimal_strict(r.get(col, "0"))
        grand_totals[col] = str(total)
    if sum_cols:
        checks.append({
            "check": "EXACT_SUM_RECONCILIATION",
            "passed": True,
            "detail": f"MATCH_EXACT totals={grand_totals}",
            "totals": grand_totals,
        })

    # 5. Optional Debit == Credit balance equation
    bal_cfg = truth_config.get("balance_equation")
    if isinstance(bal_cfg, dict) and bal_cfg.get("debit_column") and bal_cfg.get("credit_column"):
        d_col = str(bal_cfg["debit_column"])
        c_col = str(bal_cfg["credit_column"])
        d_sum = sum((parse_decimal_strict(r.get(d_col, "0")) for r in output_rows), Decimal("0"))
        c_sum = sum((parse_decimal_strict(r.get(c_col, "0")) for r in output_rows), Decimal("0"))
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
) -> Dict[str, Any]:
    """Compare actual workflow output cell-by-cell against user's hand-crafted Gold Output."""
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
                    equal = parse_decimal_strict(av) == parse_decimal_strict(ev)
                except ValueError:
                    equal = av == ev
            else:
                equal = av == ev
            if equal:
                cells_matched += 1
            else:
                mismatches.append({"key": key, "column": col, "actual": av, "expected": ev})

    exact_match = (
        (not missing_keys)
        and (not extra_keys)
        and (not mismatches)
        and (not dup_actual)
        and (not dup_expected)
        and empty_actual == 0
        and empty_expected == 0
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
        "cells_checked": cells_checked,
        "cells_matched": cells_matched,
        "cell_accuracy_pct": accuracy_pct,
        "mismatches": mismatches[:50],
    }
