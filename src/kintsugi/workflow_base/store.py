"""Named Workflow Registry, Step-by-Step Teacher, Clean Allowlist Packager & Blind Holdout Verifier.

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
    ├── vault/ (`0700` local-only: approvals.sqlite, .owner_approval.key, private rules — NEVER packaged!)
    └── .gitignore (excludes vault/, runs/, gold_samples/ by default!)
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import inspect
import json
import os
import re
import secrets
import shutil
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from kintsugi.workflow_base.approval_ledger import ApprovalLedger, _ensure_private_vault_dir
from kintsugi.workflow_base.engine import (
    _parse_date_flex,
    apply_classification_and_scars,
    apply_filter_rules,
    project_to_template,
    resolve_period_bounds,
    resolve_period_bounds_half_open,
    run_truth_gate,
    verify_against_gold,
)
from kintsugi.workflow_base.tabular_io import (
    _safe_read_bytes,
    inspect_template,
    read_records,
    read_records_with_sha256,
    verify_xlsx_sum_formulas,
    write_csv,
    write_xlsx,
)
from kintsugi.workflow_base.vault import (
    DocumentPrivacyVault,
    fold_vietnamese_ascii,
    infer_privacy_policy,
    scan_text_for_inline_pii,
)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_STEP_ID_RE = re.compile(r"[a-z0-9_]+")
_PRIVATE_DIRS = {"vault", "runs", "gold_samples"}
_SHAREABLE_ALLOWLIST_STATIC = (
    "workflow.json",
    "inputs_schema.json",
    "privacy_policy.json",
    "templates/template_contract.json",
    "rules/filter_rules.json",
    "rules/mapping_rules.json",
    "rules/business_scars.json",
    "checks/truth_gate.json",
    "WORKFLOW_SKILL.md",
)
# Strict schema-only public fields (NO free-text title/description/purpose/detail that can smuggle client names!)
_PUBLIC_WORKFLOW_META_KEYS = (
    "schema_version",
    "name",
    "domain",
    "version",
    "created_utc",
    "updated_utc",
    "approved_utc",
    "confirmed_blueprint_sha256",
    "export_mode",
    "verification_tier",
    "not_for_book_closing",
    "warning_banner",
    "locale_number_format",
    "timezone_offset_hours",
    "backtest_verified_exact",
    "holdout_verified_periods",
)
_PUBLIC_TEMPLATE_KEYS = (
    "schema_version",
    "sheet_name",
    "headers",
    "header_row",
    "data_start_row",
    "column_mapping",
    "sum_columns",
    "allow_blank_sum_columns",
    "allow_precision_exceeding_excel_15_digits",
)
_PUBLIC_RULE_KEYS = {
    "id", "type", "column", "key_columns", "lhs_sum", "rhs", "tolerance",
    "amount_column", "threshold", "secondary_source", "secondary_amount_column",
    "primary_ref_column", "secondary_ref_column", "currency_column",
    "secondary_currency_column", "granularity", "default_period",
    "fiscal_year_start_month", "timezone_offset_hours", "allow_one_to_many",
    "allow_many_to_one", "allow_shared_secondary_match", "allow_narrative_ref_match",
    "check_abs_amount", "valid_unpaid_status_column", "valid_unpaid_values",
    "enabled", "action", "when", "set", "values", "start", "end",
}


def validate_workflow_name(name: str) -> str:
    slug = (name or "").strip().lower()
    if not _SLUG_RE.fullmatch(slug):
        raise ValueError(
            f"INVALID_WORKFLOW_NAME: {name!r} (must match ^[a-z0-9][a-z0-9_-]{{1,63}}$)"
        )
    return slug


def sanitize_period_tag(period: str) -> str:
    """Normalize a period label into a safe filename suffix (`_<cleaned>` or empty string)."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", str(period or "").strip()).strip("_")
    return f"_{cleaned}" if cleaned else ""


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_json(path: Path, data: Any, *, mode_0600: bool = False) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if mode_0600:
        fd, tmp_str = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_str, p)
            if os.name == "posix":
                os.chmod(p, 0o600)
        except Exception:
            if os.path.exists(tmp_str):
                os.unlink(tmp_str)
            raise
    else:
        p.write_bytes(payload)


def _write_bytes_0600(path: Path, data: bytes) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.parent.is_symlink() or p.is_symlink():
        raise PermissionError(f"SYMLINK_OUTPUT_REJECTED: {p}")
    fd, tmp_str = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    fd_owned = True
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        fd_owned = False
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_str, p)
        if os.name == "posix":
            os.chmod(p, 0o600)
    except Exception:
        if fd_owned:
            os.close(fd)
        if os.path.exists(tmp_str):
            os.unlink(tmp_str)
        raise


def _read_json(path: Path, default: Any = None) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _find_draft_blueprint_path(wf_dir: Path) -> Optional[Path]:
    """Locate draft_blueprint.json inside private vault/ first (with legacy root fallback); reject symlinks."""
    for cand in (wf_dir / "vault" / "draft_blueprint.json", wf_dir / "draft_blueprint.json"):
        if cand.is_symlink():
            raise PermissionError(f"SYMLINK_DRAFT_BLUEPRINT_REJECTED: {cand}")
        if cand.is_file():
            return cand
    return None


def _sha256_file_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _chmod_0600_if_posix(path: Path) -> None:
    if os.name == "posix" and path.exists() and not path.is_symlink():
        os.chmod(path, 0o600)


def _resolve_workflow_dir(root: Path, name: str) -> Path:
    slug = validate_workflow_name(name)
    base = Path(root).resolve()
    wf_dir = (base / slug).resolve()
    if wf_dir.parent != base:
        raise ValueError(f"PATH_ESCAPE_REJECTED: {name!r}")
    return wf_dir


def _fsync_dir(dir_path: Path, *, strict: bool = False) -> None:
    """POSIX directory fsync to make atomic renames crash-safe; fails closed when strict=True."""
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(str(dir_path), flags)
    except OSError as exc:
        if strict:
            raise OSError(f"ARCHIVE_DIR_FSYNC_FAILED: open({Path(dir_path).name}): {exc}") from exc
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        if strict:
            raise OSError(f"ARCHIVE_DIR_FSYNC_FAILED: fsync({Path(dir_path).name}): {exc}") from exc
        return
    finally:
        os.close(fd)


def _read_config_no_symlink(path: Path, default: Any) -> Any:
    p = Path(path)
    if p.is_symlink():
        raise PermissionError(f"SYMLINK_CONFIG_REJECTED: {p}")
    return _read_json(p, default)


_ALLOWED_LOCALES = frozenset({"auto", "vn_eu", "us"})


def _resolve_effective_locale(locale_number_format: Optional[str], meta: Optional[Dict[str, Any]]) -> str:
    """Resolve and validate effective locale fail-closed (strip BEFORE fallback; reject invalid values)."""
    raw_override = str(locale_number_format if locale_number_format is not None else "").strip().lower()
    if raw_override:
        if raw_override not in _ALLOWED_LOCALES:
            raise ValueError(
                f"INVALID_LOCALE_NUMBER_FORMAT: {locale_number_format!r} (expected one of auto, vn_eu, us)"
            )
        return raw_override
    meta_loc = str((meta or {}).get("locale_number_format") or "").strip().lower()
    if meta_loc:
        if meta_loc not in _ALLOWED_LOCALES:
            raise ValueError(
                f"INVALID_LOCALE_NUMBER_FORMAT: {meta_loc!r} (expected one of auto, vn_eu, us)"
            )
        return meta_loc
    return "auto"


def compute_effective_rules_sha256(
    wf_dir: Path,
    *,
    overrides: Optional[Dict[str, Any]] = None,
    effective_locale: Optional[str] = None,
) -> str:
    """Compute canonical SHA-256 over the exact executed runtime configuration of `wf_dir`.

    Covers:
      - `inputs_schema.json`
      - `privacy_policy.json`
      - `templates/template_contract.json`
      - `rules/filter_rules.json`
      - `rules/mapping_rules.json`
      - `rules/business_scars.json`
      - `vault/private_mapping_rules.json`
      - `vault/private_business_scars.json`
      - `checks/truth_gate.json` (excluding ephemeral `allow_pending_review`)
      - resolved `locale_number_format` (honoring any runtime override) and `timezone_offset_hours`
    """
    wf_path = Path(wf_dir)
    ov = overrides or {}

    def _get(rel_key: str, disk_path: Path, default: Any) -> Any:
        if rel_key in ov and ov[rel_key] is not None:
            return ov[rel_key]
        return _read_config_no_symlink(disk_path, default)

    meta_raw = _get("workflow.json", wf_path / "workflow.json", {})
    meta = meta_raw if isinstance(meta_raw, dict) else {}
    raw_truth = _get("checks/truth_gate.json", wf_path / "checks" / "truth_gate.json", {})
    truth_clean = (
        {k: v for k, v in raw_truth.items() if k != "allow_pending_review"}
        if isinstance(raw_truth, dict)
        else {}
    )
    resolved_locale = _resolve_effective_locale(effective_locale, meta)
    canonical = {
        "schema_version": "1.0",
        "locale_number_format": resolved_locale,
        "timezone_offset_hours": int(meta.get("timezone_offset_hours", 7)),
        "inputs_schema": _get("inputs_schema.json", wf_path / "inputs_schema.json", {}),
        "privacy_policy": _get("privacy_policy.json", wf_path / "privacy_policy.json", {}),
        "template_contract": _get(
            "templates/template_contract.json",
            wf_path / "templates" / "template_contract.json",
            {},
        ),
        "filter_rules": _get("rules/filter_rules.json", wf_path / "rules" / "filter_rules.json", []),
        "mapping_rules": _get("rules/mapping_rules.json", wf_path / "rules" / "mapping_rules.json", []),
        "business_scars": _get("rules/business_scars.json", wf_path / "rules" / "business_scars.json", []),
        "private_mapping_rules": _get(
            "vault/private_mapping_rules.json",
            wf_path / "vault" / "private_mapping_rules.json",
            [],
        ),
        "private_business_scars": _get(
            "vault/private_business_scars.json",
            wf_path / "vault" / "private_business_scars.json",
            [],
        ),
        "truth_gate": truth_clean,
    }
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _open_verify_ledger(
    db_path: Path,
    *,
    owner_public_key_path: Optional[Path] = None,
    owner_public_key_hex: Optional[str] = None,
    owner_key_path: Optional[Path] = None,
) -> ApprovalLedger:
    """Open ApprovalLedger strictly in verify-only public-key mode."""
    eff_pub_path = owner_public_key_path if owner_public_key_path is not None else owner_key_path
    return ApprovalLedger(
        db_path,
        public_key_path=eff_pub_path,
        public_key_hex=owner_public_key_hex,
        verify_only=True,
    )


def _extract_xlsx_gate_options(
    tpl: Dict[str, Any],
    truth_cfg: Dict[str, Any],
) -> Tuple[Tuple[str, ...], bool]:
    """Extract allow_blank_sum_columns & allow_precision_exceeding_excel_15_digits from workflow config."""
    raw_blank = (
        tpl.get("allow_blank_sum_columns")
        if isinstance(tpl, dict) and tpl.get("allow_blank_sum_columns")
        else (truth_cfg.get("allow_blank_sum_columns") if isinstance(truth_cfg, dict) else None)
    )
    if isinstance(raw_blank, (list, tuple, set)):
        blank_cols = tuple(str(c).strip() for c in raw_blank if str(c).strip())
    else:
        blank_cols = ()
    allow_gt15 = bool(
        (tpl.get("allow_precision_exceeding_excel_15_digits") if isinstance(tpl, dict) else False)
        or (truth_cfg.get("allow_precision_exceeding_excel_15_digits") if isinstance(truth_cfg, dict) else False)
    )
    return blank_cols, allow_gt15


def _record_holdout_receipt(
    ledger: ApprovalLedger,
    *,
    workflow: str,
    blueprint_sha256: str,
    holdout_period: str,
    passed: bool,
    cells_matched: int,
    cells_checked: int,
    summary: Dict[str, Any],
    period_bounds: str,
    inputs_digest: str,
    oracle_digest: str,
    oracle_verified: bool,
    effective_rules_sha256: str,
    oracle_manifest_json: str,
) -> Dict[str, Any]:
    """Record a verified Holdout result into ApprovalLedger (supporting both record_holdout_result & record_holdout_verification)."""
    fn = getattr(ledger, "record_holdout_result", None) or getattr(ledger, "record_holdout_verification")
    params = inspect.signature(fn).parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs: Dict[str, Any] = {
        "workflow": workflow,
        "blueprint_sha256": blueprint_sha256,
        "passed": passed,
        "cells_matched": int(cells_matched),
        "cells_checked": int(cells_checked),
        "summary": summary,
        "period_bounds": period_bounds,
        "inputs_digest": inputs_digest,
        "oracle_digest": oracle_digest,
        "oracle_verified": bool(oracle_verified),
        "effective_rules_sha256": effective_rules_sha256,
        "oracle_manifest_json": oracle_manifest_json,
    }
    if "holdout_period" in params or has_var_kw:
        kwargs["holdout_period"] = holdout_period
    elif "period" in params:
        kwargs["period"] = holdout_period
    if not has_var_kw:
        kwargs = {k: v for k, v in kwargs.items() if k in params}
    return fn(**kwargs)


def _record_period_close_receipt(
    ledger: ApprovalLedger,
    *,
    close_id: str,
    workflow: str,
    blueprint_sha256: str,
    period: str,
    run_digest: str,
    inputs_digest: str,
    rules_digest: str,
    approved_by: str,
    challenge_id: str,
    report_xlsx_sha256: str,
    report_csv_sha256: str,
    bundle_dir: str,
    publication_manifest_sha256: str,
    bundle_files_json: str,
    audit_summary_sha256: str,
    metadata: Dict[str, Any],
    period_bounds: str,
    verify_challenge: Dict[str, Any],
) -> Dict[str, Any]:
    """Commit atomic period close receipt into ApprovalLedger (supporting record_period_close & record_or_get_period_close)."""
    fn_new = getattr(ledger, "record_period_close", None)
    fn_old = getattr(ledger, "record_or_get_period_close", None)
    fn = fn_new or fn_old
    if fn_old is not None and fn_new is not None:
        old_params = inspect.signature(fn_old).parameters
        if "publication_manifest_sha256" in old_params:
            fn = fn_old
    assert fn is not None
    params = inspect.signature(fn).parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    meta_full = dict(metadata)
    meta_full.setdefault("report_csv_sha256", report_csv_sha256)
    meta_full.setdefault("pre_close_id", close_id)
    kwargs: Dict[str, Any] = {
        "close_id": close_id,
        "workflow": workflow,
        "blueprint_sha256": blueprint_sha256,
        "period": period,
        "run_digest": run_digest,
        "inputs_digest": inputs_digest,
        "rules_digest": rules_digest,
        "approved_by": approved_by,
        "challenge_id": challenge_id,
        "report_xlsx_sha256": report_xlsx_sha256,
        "report_csv_sha256": report_csv_sha256,
        "bundle_dir": bundle_dir,
        "publication_manifest_sha256": publication_manifest_sha256,
        "bundle_files_json": bundle_files_json,
        "audit_summary_sha256": audit_summary_sha256,
        "metadata": meta_full,
        "period_bounds": period_bounds,
        "verify_challenge": verify_challenge,
    }
    if not has_var_kw:
        kwargs = {k: v for k, v in kwargs.items() if k in params}
    return fn(**kwargs)


def render_workflow_skill_md(
    wf_dir: Path,
    *,
    meta_override: Optional[Dict[str, Any]] = None,
    data_overrides: Optional[Dict[str, Any]] = None,
    write_disk: bool = True,
) -> str:
    """Compile schema-only workflow steps, rules, privacy & truth gate into WORKFLOW_SKILL.md (zero client free text)."""
    ov = data_overrides or {}

    def _get(rel_key: str, disk_path: Path, default: Any) -> Any:
        if rel_key in ov and ov[rel_key] is not None:
            return ov[rel_key]
        return _read_json(disk_path, default)

    meta = (
        meta_override
        if meta_override is not None
        else _get("workflow.json", wf_dir / "workflow.json", {})
    )
    privacy = _get("privacy_policy.json", wf_dir / "privacy_policy.json", {})
    inputs = _get("inputs_schema.json", wf_dir / "inputs_schema.json", {"sources": {}})
    tpl = _get("templates/template_contract.json", wf_dir / "templates" / "template_contract.json", {})
    filters = _get("rules/filter_rules.json", wf_dir / "rules" / "filter_rules.json", [])
    mappings = _get("rules/mapping_rules.json", wf_dir / "rules" / "mapping_rules.json", [])
    scars = _get("rules/business_scars.json", wf_dir / "rules" / "business_scars.json", [])
    truth = _get("checks/truth_gate.json", wf_dir / "checks" / "truth_gate.json", {})

    slug = meta.get("name", wf_dir.name)
    domain = meta.get("domain", "operations")

    src_lines = []
    for sname, sspec in (inputs.get("sources") or {}).items():
        cols = ", ".join((sspec.get("columns") or [])[:12])
        src_lines.append(f"- `{sname}` (role: `{sspec.get('role', 'primary')}`, key: `{sspec.get('key_column', '-')}`): {cols}")
    if not src_lines:
        src_lines.append("- *(Not configured yet)*")

    tok_cols = privacy.get("tokenize_columns") or {}
    priv_lines = [f"- `{c}` -> `[{cat}_NNN]`" for c, cat in tok_cols.items()] or ["- *(Auto-detected on intake)*"]

    tpl_headers = ", ".join(tpl.get("headers") or []) or "*(Not configured yet)*"
    tier = str(meta.get("verification_tier") or "DRAFT")
    updated_ts = str(meta.get("updated_utc") or _utc_now())
    banner_lines: List[str] = []
    if meta.get("not_for_book_closing") or tier in ("UNVERIFIED_TEMPLATE_ONLY", "STAGING_REPLAY_ONLY"):
        banner_lines = [
            "",
            f"> **WARNING — `{tier}`:** KHÔNG DÙNG ĐỂ CHỐT SỔ (NOT FOR BOOK CLOSING). "
            "Requires owner-sealed blind cross-period Holdout verification & Ed25519 owner confirmation before production release.",
        ]
    md = [
        f"# Kintsugi Workflow Skill: `{slug}`",
        "",
        f"> **Domain:** `{domain}` · **Version:** `{meta.get('version', '1.0.0')}` · **Verification Tier:** `{tier}` · **Updated:** `{updated_ts}`",
        *banner_lines,
        "",
        "## Mandatory 5-Step Execution Protocol (Fail-Closed)",
        "",
        "1. **Step 1 — Ingest & Local Data Privacy Vault (`100% Offline`):**",
        "   Never upload raw documents directly to a cloud LLM. Tokenize configured sensitive columns 1-to-1 into local `0600` vault (`0700` dir) and verify `PASS_ZERO_LEAK`.",
        "2. **Step 2 — Deterministic Filtering & Exact `Decimal` Validation:**",
        f"   Execute `{len(filters)}` hard filter rule(s) (dynamic `period_window`, deduplication, status exclusion, exact `Decimal` math, multi-source reconciliation).",
        "3. **Step 3 — Business Scars & Classification (AI Only on Shielded Ambiguous Rows):**",
        f"   Apply `{len(scars)}` learned business scar(s) first, then `{len(mappings)}` mapping rule(s).",
        "   Only rows marked `NEEDS_AI_OR_REVIEW` in the shielded queue may be sent to an LLM for semantic classification.",
        "4. **Step 4 — Fill Locked Output Template & Local Restore:**",
        "   Project accepted rows onto the exact locked template schema with live Excel `=SUM(...)` formulas and restore real identifiers offline.",
        "5. **Step 5 — Truth Gate, Period Preview & Owner Ed25519 Book-Closing Lock:**",
        f"   Verify `ZERO_HALLUCINATED_IDS`, `EXACT_SUM_RECONCILIATION` (`{truth.get('sum_columns', [])}`), and require external Ed25519 owner confirmation on `run_digest` before finalizing book-closing output.",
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
    ]
    text = "\n".join(md)
    if write_disk:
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
    _ensure_private_vault_dir(wf_dir / "vault")

    # Protect local sensitive artifacts from accidental git commits!
    (wf_dir / ".gitignore").write_text(
        "# Never commit local privacy vaults, real client runs, or private gold samples\n"
        "vault/\nruns/\ngold_samples/\ndraft_blueprint.json\nBLUEPRINT_REPORT.md\n"
        "*.vault.json\n*.0600.json\n*private_vault*\n*.lock\n*.sqlite*\n",
        encoding="utf-8",
    )

    now = _utc_now()
    workflow_meta = {
        "schema_version": "2.0",
        "name": slug,
        "title": title or slug.replace("-", " ").title(),
        "domain": domain,
        "description": description or f"Verified Kintsugi workflow for {slug}",
        "version": "1.0.0",
        "verification_tier": "DRAFT",
        "not_for_book_closing": True,
        "locale_number_format": "auto",
        "timezone_offset_hours": 7,
        "created_utc": now,
        "updated_utc": now,
        "steps": [
            {"id": "01_ingest_and_shield", "status": "pending"},
            {"id": "02_filter_and_validate", "status": "pending"},
            {"id": "03_reconcile_and_classify", "status": "pending"},
            {"id": "04_fill_template", "status": "pending"},
            {"id": "05_truth_gate_and_restore", "status": "pending"},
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
            st.pop("detail", None)
            _write_json(wf_dir / "steps" / f"{step_id}.json", {"id": step_id, "status": status})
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
        "required": role == "primary",
        "format": meta.get("format", ""),
        "columns": headers,
        "key_column": key_column or (headers[0] if headers else ""),
        "sample_rows_seen": len(rows),
    }
    _write_json(wf_dir / "inputs_schema.json", schema)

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

    _mark_step(wf_dir, "01_ingest_and_shield", "configured")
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

    _mark_step(wf_dir, "04_fill_template", "configured")
    _mark_step(wf_dir, "05_truth_gate_and_restore", "configured")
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
    _mark_step(wf_dir, step_id, "configured")
    render_workflow_skill_md(wf_dir)
    return {"ok": True, "workflow": wf_dir.name, "kind": kind, "rule_id": rid, "total_rules": len(rules)}


def _validate_source_required_columns(
    primary_name: str,
    raw_headers: Dict[str, Set[str]],
    schema: Dict[str, Any],
    filter_rules: Sequence[Dict[str, Any]],
) -> None:
    """Fail-closed schema/role guard: catch swapped files (e.g. bank statement passed as primary invoices)."""
    sources = schema.get("sources") or {}
    required_by_source: Dict[str, Set[str]] = {}
    for sname, smeta in sources.items():
        if sname not in raw_headers:
            continue
        kcol = str((smeta or {}).get("key_column") or "").strip()
        if kcol:
            required_by_source.setdefault(sname, set()).add(kcol)

    for rule in filter_rules:
        if not rule.get("enabled", True):
            continue
        rtype = str(rule.get("type") or "")
        if rtype in ("date_range", "period_window", "exclude_values") and rule.get("column"):
            required_by_source.setdefault(primary_name, set()).add(str(rule["column"]))
        elif rtype == "deduplicate":
            for c in rule.get("key_columns") or []:
                required_by_source.setdefault(primary_name, set()).add(str(c))
        elif rtype == "decimal_equation":
            for c in rule.get("lhs_sum") or []:
                required_by_source.setdefault(primary_name, set()).add(str(c))
            if rule.get("rhs"):
                required_by_source.setdefault(primary_name, set()).add(str(rule["rhs"]))
        elif rtype == "threshold_requires_match":
            if rule.get("amount_column"):
                required_by_source.setdefault(primary_name, set()).add(str(rule["amount_column"]))
            if rule.get("primary_ref_column"):
                required_by_source.setdefault(primary_name, set()).add(str(rule["primary_ref_column"]))
            sec_name = str(rule.get("secondary_source") or "")
            if sec_name and sec_name in raw_headers:
                if rule.get("secondary_amount_column"):
                    required_by_source.setdefault(sec_name, set()).add(str(rule["secondary_amount_column"]))
                if rule.get("secondary_ref_column"):
                    required_by_source.setdefault(sec_name, set()).add(str(rule["secondary_ref_column"]))

    for sname, req_cols in required_by_source.items():
        actual_cols = raw_headers.get(sname, set())
        missing = sorted(c for c in req_cols if c not in actual_cols)
        if missing:
            raise ValueError(
                f"INPUT_SCHEMA_ROLE_MISMATCH: source '{sname}' is missing required column(s) {missing} "
                f"(found columns: {sorted(actual_cols)[:12]})"
            )


def _validate_secondary_period_coverage(
    required_secondary: Sequence[str],
    raw_sources: Dict[str, List[Dict[str, str]]],
    raw_headers: Dict[str, Set[str]],
    period: Optional[str],
    filter_rules: Sequence[Dict[str, Any]],
    tz_offset_hours: int,
) -> None:
    """Fail-closed check: empty or wrong-period secondary bank statement MUST halt, never silently reject valid invoices!"""
    if not required_secondary:
        return
    # Determine effective fiscal calendar if period_window exists
    fy_start = None
    for r in filter_rules:
        if r.get("enabled", True) and r.get("type") == "period_window" and r.get("fiscal_year_start_month") is not None:
            fy_start = int(r["fiscal_year_start_month"])
            break
    d_start = d_end_excl = None
    if period and str(period).strip():
        d_start, d_end_excl = resolve_period_bounds_half_open(str(period).strip(), fiscal_year_start_month=fy_start)

    for sname in required_secondary:
        rows = raw_sources.get(sname) or []
        if not rows:
            raise ValueError(
                f"SECONDARY_SOURCE_EMPTY: required reconciliation source '{sname}' contains 0 rows; "
                "refusing to silently reject unverified invoices."
            )
        if d_start is not None and d_end_excl is not None:
            date_cols = [
                c for c in sorted(raw_headers.get(sname) or set())
                if any(h in c.lower() for h in ("date", "ngay", "time", "posted", "value_dt"))
            ]
            for dc in date_cols:
                parsed = [
                    _parse_date_flex(str(r.get(dc, "")), tz_offset_hours=tz_offset_hours)
                    for r in rows
                ]
                valid_dates = [d for d in parsed if d is not None]
                if not valid_dates:
                    continue
                in_window = [d for d in valid_dates if d_start <= d < d_end_excl]
                if not in_window:
                    raise ValueError(
                        f"SECONDARY_SOURCE_PERIOD_MISMATCH: required source '{sname}' has 0 records inside period "
                        f"'{period}' [{d_start}..{d_end_excl}) (observed dates: {min(valid_dates)}..{max(valid_dates)}); "
                        "verify you attached the right period's supporting statement."
                    )
                break


def _compute_run_digest(
    *,
    workflow: str,
    blueprint_sha256: str,
    rules_digest: str,
    period: str,
    locale: str,
    tz_offset_hours: int,
    inputs_digests: Dict[str, str],
    accepted_rows: int,
    rejected_rows: int,
    grand_totals: Dict[str, str],
    output_rows_digest: str = "",
) -> str:
    canonical = {
        "workflow": workflow,
        "blueprint_sha256": blueprint_sha256,
        "rules_digest": rules_digest,
        "period": period,
        "locale": locale,
        "tz_offset_hours": tz_offset_hours,
        "inputs_digests": inputs_digests,
        "accepted_rows": accepted_rows,
        "rejected_rows": rejected_rows,
        "grand_totals": grand_totals,
        "output_rows_digest": output_rows_digest,
    }
    raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _err_path(p: Any, sanitize: bool) -> str:
    s = str(p)
    return Path(s).name if sanitize else s


def run_workflow(
    root: Path,
    name: str,
    *,
    inputs: Dict[str, Path],
    out_dir: Path,
    period: Optional[str] = None,
    locale_number_format: Optional[str] = None,
    scale_money: Optional[bool] = None,
    ai_classifications_file: Optional[Path] = None,
    strict_truth_gate: bool = False,
    allow_unverified_template_run: bool = False,
    allow_default_period_fallback: bool = False,
    run_mode: str = "preview",
    expected_run_digest: str = "",
    challenge_id: str = "",
    approval_token: str = "",
    approved_by: str = "",
    allowed_approvers: Optional[Sequence[str]] = None,
    owner_public_key_path: Optional[Path] = None,
    owner_public_key_hex: Optional[str] = None,
    owner_key_path: Optional[Path] = None,
    sanitize_for_chat: bool = False,
) -> Dict[str, Any]:
    """Execute the full 5-step workflow offline with Privacy Vault, Decimal Rules, Truth Gate & Crash-Safe Period Close Lock."""
    wf_dir = _resolve_workflow_dir(root, name)
    if not (wf_dir / "workflow.json").exists():
        raise FileNotFoundError(f"WORKFLOW_NOT_FOUND: {_err_path(wf_dir, sanitize_for_chat)}")

    rmode = str(run_mode or "preview").strip().lower()
    if rmode not in ("preview", "finalize"):
        raise ValueError(f"INVALID_RUN_MODE: {run_mode!r} (expected 'preview' or 'finalize')")

    meta = _read_json(wf_dir / "workflow.json", {})
    conf_sha = str(meta.get("confirmed_blueprint_sha256") or "")
    eff_locale = _resolve_effective_locale(locale_number_format, meta)
    live_rules_sha = compute_effective_rules_sha256(wf_dir, effective_locale=eff_locale)

    # Fail-closed guard: discovery workflows MUST be confirmed AND backed by a valid SQLite approval receipt!
    draft_bp_path = _find_draft_blueprint_path(wf_dir)
    draft_bp = _read_json(draft_bp_path) if draft_bp_path is not None else None
    if isinstance(draft_bp, dict):
        if str(draft_bp.get("status") or "") not in ("STAGING_REPLAY_READY", "CONFIRMED", "CONFIRMED_AND_PACKAGED"):
            raise RuntimeError(
                f"WORKFLOW_NOT_CONFIRMED_YET: '{wf_dir.name}' is still in status '{draft_bp.get('status')}' — explicit human confirmation is required before execution"
            )
        ledger_chk = _open_verify_ledger(
            wf_dir / "vault" / "approvals.sqlite",
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )
        if not conf_sha or ledger_chk.find_approval(workflow=wf_dir.name, blueprint_sha256=conf_sha) is None:
            raise RuntimeError(
                f"MISSING_APPROVAL_LEDGER_RECEIPT: '{wf_dir.name}' lacks a valid SQLite approval receipt matching '{conf_sha[:12]}'"
            )

    tier = str(meta.get("verification_tier") or "DRAFT")
    is_unverified_tpl = bool(meta.get("not_for_book_closing")) or tier == "UNVERIFIED_TEMPLATE_ONLY"
    if tier == "UNVERIFIED_TEMPLATE_ONLY" and strict_truth_gate and not allow_unverified_template_run:
        raise RuntimeError(
            f"UNVERIFIED_TEMPLATE_NOT_FOR_BOOK_CLOSING: '{wf_dir.name}' is marked UNVERIFIED_TEMPLATE_ONLY "
            "(KHÔNG DÙNG ĐỂ CHỐT SỔ) and cannot run under strict book-closing verification."
        )
    if rmode == "finalize":
        if tier != "PRODUCTION_VERIFIED" or bool(meta.get("not_for_book_closing", False)):
            raise RuntimeError(
                f"HOLDOUT_VERIFICATION_REQUIRED_FOR_BOOK_CLOSING: '{wf_dir.name}' has tier '{tier}' — "
                "must pass blind cross-period Holdout and receive PRODUCTION_VERIFIED release before finalizing a period."
            )
        ledger_fin = _open_verify_ledger(
            wf_dir / "vault" / "approvals.sqlite",
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )
        prod_rec = (
            ledger_fin.find_approval(workflow=wf_dir.name, blueprint_sha256=conf_sha, export_mode="production")
            if conf_sha
            else None
        )
        if prod_rec is None or str(prod_rec.get("verification_tier") or "") != "PRODUCTION_VERIFIED":
            raise RuntimeError(
                f"MISSING_PRODUCTION_APPROVAL_OR_HOLDOUT_RECEIPT: '{wf_dir.name}' lacks a verified SQLite "
                "PRODUCTION_VERIFIED approval matching its confirmed blueprint."
            )
        holdout_rec = ledger_fin.has_passed_holdout(
            wf_dir.name,
            conf_sha,
            required_effective_rules_sha256=live_rules_sha,
            require_verified_oracle=True,
        )
        prod_eff_sha = str(prod_rec.get("effective_rules_sha256") or "").strip()
        prod_oracle_dig = str(prod_rec.get("holdout_oracle_digest") or "").strip()
        hld_oracle_dig = str((holdout_rec or {}).get("oracle_digest") or "").strip()
        if (
            holdout_rec is None
            or not prod_eff_sha
            or prod_eff_sha != live_rules_sha
            or not prod_oracle_dig
            or not hld_oracle_dig
            or prod_oracle_dig != hld_oracle_dig
        ):
            raise RuntimeError(
                f"EFFECTIVE_RULES_DRIFT_FROM_HOLDOUT: '{wf_dir.name}' live runtime rules digest "
                f"({live_rules_sha[:12]}) or sealed holdout oracle binding does not match verified "
                "PRODUCTION_VERIFIED approval and Holdout receipt; re-run owner-sealed Holdout and re-approve."
            )
        if not str(expected_run_digest or "").strip():
            raise ValueError("MISSING_RUN_DIGEST: `expected_run_digest` from preview is required to finalize book closing.")
        if not str(period or "").strip():
            raise ValueError(
                "PERIOD_REQUIRED_FOR_FINALIZE: an explicit period (e.g. '2026-11') is mandatory for period-close finalization."
            )

    tz_off = int(meta.get("timezone_offset_hours", 7))
    schema = _read_json(wf_dir / "inputs_schema.json", {})
    privacy = _read_json(wf_dir / "privacy_policy.json", infer_privacy_policy([]))
    tpl = _read_json(wf_dir / "templates" / "template_contract.json", {})
    filter_rules = _read_json(wf_dir / "rules" / "filter_rules.json", [])
    mapping_rules = list(_read_json(wf_dir / "rules" / "mapping_rules.json", []))
    private_mappings = _read_json(wf_dir / "vault" / "private_mapping_rules.json", [])
    if isinstance(private_mappings, list) and private_mappings:
        mapping_rules.extend(private_mappings)
    scars = list(_read_json(wf_dir / "rules" / "business_scars.json", []))
    private_scars = _read_json(wf_dir / "vault" / "private_business_scars.json", [])
    if isinstance(private_scars, list) and private_scars:
        scars.extend(private_scars)
    raw_truth_cfg = _read_json(wf_dir / "checks" / "truth_gate.json", {})
    if not isinstance(raw_truth_cfg, dict):
        raw_truth_cfg = {}
    truth_cfg_for_digest = {k: v for k, v in raw_truth_cfg.items() if k != "allow_pending_review"}
    truth_cfg = dict(raw_truth_cfg)
    if strict_truth_gate or rmode == "finalize":
        truth_cfg["allow_pending_review"] = False
    allow_blank_sum_cols, allow_prec_gt15 = _extract_xlsx_gate_options(tpl, raw_truth_cfg)

    out_path = Path(out_dir).resolve()
    vault_path = out_path / "private_vault.0600.json"
    shielded_csv_path = out_path / "step1_shielded_for_ai.csv"
    rq_path = out_path / "step3_ai_review_queue_shielded.json"
    summary_path = out_path / "audit_summary.json"
    manifest_path = out_path / "publication_manifest.json"
    if rmode != "finalize":
        out_path.mkdir(parents=True, exist_ok=True)

    primary_name = (
        schema.get("primary_source")
        or next(
            (
                sn
                for sn, sm in (schema.get("sources") or {}).items()
                if isinstance(sm, dict) and str(sm.get("role") or "").strip().lower() == "primary"
            ),
            None,
        )
        or next(iter(inputs.keys()))
    )
    resolved_inputs: Dict[str, Path] = dict(inputs)
    if primary_name not in resolved_inputs:
        src_meta = (schema.get("sources") or {}).get(primary_name) or {}
        orig_stem = Path(str(src_meta.get("original_sample_filename") or "")).stem
        for alias in ("primary", "primary_input", orig_stem):
            if alias and alias in resolved_inputs:
                resolved_inputs[primary_name] = resolved_inputs.pop(alias)
                break
        if primary_name not in resolved_inputs and len(resolved_inputs) == 1 and len(schema.get("sources") or {}) <= 1:
            sole_key = next(iter(resolved_inputs.keys()))
            resolved_inputs[primary_name] = resolved_inputs.pop(sole_key)
    for sname, smeta in (schema.get("sources") or {}).items():
        if sname == primary_name or sname in resolved_inputs:
            continue
        orig_stem = Path(str((smeta or {}).get("original_sample_filename") or "")).stem
        if orig_stem and orig_stem in resolved_inputs:
            resolved_inputs[sname] = resolved_inputs.pop(orig_stem)
    if primary_name not in resolved_inputs:
        raise ValueError(f"MISSING_PRIMARY_INPUT: expected source '{primary_name}', got {list(inputs.keys())}")

    # Strict multi-source completeness guard
    required_secondary: List[str] = []
    for rule in filter_rules:
        if rule.get("enabled", True) and rule.get("type") == "threshold_requires_match":
            sn = str(rule.get("secondary_source") or "").strip()
            if sn and sn not in required_secondary:
                required_secondary.append(sn)
    for sname, smeta in (schema.get("sources") or {}).items():
        if sname != primary_name and bool((smeta or {}).get("required", False)) and sname not in required_secondary:
            required_secondary.append(sname)
    missing_secondary = [sn for sn in required_secondary if sn not in resolved_inputs]
    if missing_secondary:
        raise ValueError(
            f"MISSING_REQUIRED_SECONDARY_SOURCE: missing required supporting input(s) {missing_secondary}; "
            "provide all required reconciliation sources before running (never silently rejecting unverified rows)."
        )

    # Resolve explicit vs default period (fail-closed if period_window exists & explicit period missing unless fallback enabled!)
    eff_period = str(period or "").strip()
    has_pw = any(r.get("enabled", True) and r.get("type") == "period_window" for r in filter_rules)
    if has_pw and not eff_period:
        if allow_default_period_fallback:
            for r in filter_rules:
                if r.get("enabled", True) and r.get("type") == "period_window" and r.get("default_period"):
                    eff_period = str(r["default_period"]).strip()
                    break
        else:
            raise ValueError(
                "PERIOD_REQUIRED_FOR_RULE: active `period_window` requires explicit `period` (e.g. '2026-11'); "
                "refusing to silently fall back to prior-period default."
            )

    fy_start_wf: Optional[int] = None
    for r in filter_rules:
        if isinstance(r, dict) and r.get("enabled", True) and r.get("type") == "period_window":
            if r.get("fiscal_year_start_month") is not None:
                fy_start_wf = int(r["fiscal_year_start_month"])
                break
    period_bounds = ""
    if eff_period:
        try:
            p_start, p_end = resolve_period_bounds(eff_period, fiscal_year_start_month=fy_start_wf)
            period_bounds = f"{p_start.isoformat()}..{p_end.isoformat()}"
        except ValueError:
            period_bounds = ""

    # Step 1: Single-read byte snapshot ingest for ALL sources (zero second open — eliminates P1-2 TOCTOU!)
    raw_sources: Dict[str, List[Dict[str, str]]] = {}
    raw_headers: Dict[str, Set[str]] = {}
    inputs_digests: Dict[str, str] = {}
    for sname, spath in sorted(resolved_inputs.items()):
        p_in = Path(spath)
        if p_in.is_symlink():
            raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(p_in, sanitize_for_chat)}")
        for anc in p_in.parents:
            if str(anc) in ("/", "/var", "/tmp", "/etc"):
                continue
            if anc.is_symlink():
                raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(p_in, sanitize_for_chat)}")
        if not p_in.is_file():
            raise FileNotFoundError(f"INPUT_FILE_NOT_FOUND: {_err_path(p_in, sanitize_for_chat)}")
        s_hdrs, srows, _, file_sha, _ = read_records_with_sha256(p_in)
        inputs_digests[sname] = file_sha
        raw_sources[sname] = srows
        raw_headers[sname] = set(s_hdrs)

    _validate_source_required_columns(primary_name, raw_headers, schema, filter_rules)
    _validate_secondary_period_coverage(
        required_secondary, raw_sources, raw_headers, eff_period or None, filter_rules, tz_off
    )

    # OpenXML .xlsx cells always emit canonical '.' decimal <v> strings ("us"), never vn_eu locale strings!
    primary_path = Path(resolved_inputs[primary_name])
    primary_locale = "us" if primary_path.suffix.lower() == ".xlsx" else eff_locale
    secondary_locales: Dict[str, str] = {
        sn: ("us" if Path(sp).suffix.lower() == ".xlsx" else eff_locale)
        for sn, sp in resolved_inputs.items()
        if sn != primary_name
    }

    period_tag = sanitize_period_tag(eff_period)
    final_csv = out_path / f"{wf_dir.name}{period_tag}_report.csv"
    final_xlsx = out_path / f"{wf_dir.name}{period_tag}_report.xlsx"

    def _guard_preview_over_closed_period_dir() -> None:
        if rmode != "preview" or not eff_period:
            return
        ledger_db = wf_dir / "vault" / "approvals.sqlite"
        if not ledger_db.is_file():
            return
        ledger_close_chk = _open_verify_ledger(
            ledger_db,
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )
        active_close = ledger_close_chk.get_active_period_close(
            wf_dir.name,
            eff_period,
            period_bounds=period_bounds,
        )
        if active_close is None:
            return
        active_tag = sanitize_period_tag(str(active_close.get("period") or ""))
        active_xlsx = out_path / f"{wf_dir.name}{active_tag}_report.xlsx"
        active_csv = out_path / f"{wf_dir.name}{active_tag}_report.csv"
        if (
            final_xlsx.is_file()
            or final_csv.is_file()
            or active_xlsx.is_file()
            or active_csv.is_file()
        ):
            raise PermissionError(
                f"CANNOT_PREVIEW_OVER_CLOSED_PERIOD_DIR: period '{eff_period}' is already finalized in "
                f"'{out_path.name}'; use a separate preview directory or reopen the period first."
            )

    _guard_preview_over_closed_period_dir()

    eff_scale_money: Optional[bool] = (
        scale_money
        if scale_money is not None
        else (
            bool(privacy["scale_money_enabled"])
            if "scale_money_enabled" in privacy
            else (bool(privacy["scale_money"]) if "scale_money" in privacy else None)
        )
    )

    # In `finalize` mode, stage vault & intermediate artifacts offline so ZERO files in `out_path`
    # are mutated before eligibility, workbook formula gate & atomic write-ahead bundle publish all succeed!
    finalize_tmp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
    publication_manifest_sha256 = ""
    audit_summary_sha256 = ""
    report_csv_sha = ""
    published_bundle_dir = ""
    summary: Dict[str, Any] = {}
    try:
        if rmode == "finalize":
            finalize_tmp_dir = tempfile.TemporaryDirectory(prefix="kintsugi_finalize_")
            stage_tmp_root = Path(finalize_tmp_dir.name)
            if os.name == "posix":
                os.chmod(stage_tmp_root, 0o700)
            work_vault_path = stage_tmp_root / "private_vault.0600.json"
            if vault_path.is_symlink():
                raise PermissionError(f"SYMLINK_OUTPUT_REJECTED: {_err_path(vault_path, sanitize_for_chat)}")
            if vault_path.is_file():
                _write_bytes_0600(work_vault_path, vault_path.read_bytes())
        else:
            stage_tmp_root = out_path
            work_vault_path = vault_path

        vault = DocumentPrivacyVault(vault_path=work_vault_path)
        shielded_primary, priv_report = vault.shield_records(
            raw_sources[primary_name], privacy, scale_money=eff_scale_money, locale_number_format=primary_locale
        )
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
                vault.shield_records(
                    srows,
                    sec_policy,
                    scale_money=eff_scale_money,
                    locale_number_format=secondary_locales.get(sname, eff_locale),
                )

        sh_headers = [k for k in (shielded_primary[0].keys() if shielded_primary else []) if not k.startswith("_")]
        if rmode != "finalize":
            shielded_csv_path = write_csv(
                shielded_csv_path, sh_headers, shielded_primary, mode_0600=True
            )
            _chmod_0600_if_posix(shielded_csv_path)

        # Step 2: Deterministic Filter & Exact Decimal Validation
        sec_real = {k: v for k, v in raw_sources.items() if k != primary_name}
        accepted, rejected, audit_events = apply_filter_rules(
            raw_sources[primary_name],
            filter_rules,
            secondary_sources=sec_real,
            run_period=eff_period or None,
            require_explicit_period=not allow_default_period_fallback,
            timezone_offset_hours=tz_off,
            locale_number_format=primary_locale,
            secondary_locales=secondary_locales,
        )

        # Step 3: Business Scars + Mapping Rules + optional AI classifications
        ai_map: Dict[str, Dict[str, str]] = {}
        if ai_classifications_file:
            ai_p = Path(ai_classifications_file)
            if ai_p.is_symlink():
                raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(ai_p, sanitize_for_chat)}")
            # Reject ancestor directory symlinks (excluding macOS root /var, /tmp, /etc aliases)
            for anc in ai_p.parents:
                if str(anc) in ("/", "/var", "/tmp", "/etc"):
                    continue
                if anc.is_symlink():
                    raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(ai_p, sanitize_for_chat)}")
            if not ai_p.exists() or not ai_p.is_file():
                raise FileNotFoundError(f"AI_CLASSIFICATIONS_NOT_FOUND: {_err_path(ai_p, sanitize_for_chat)}")
            ai_bytes = _safe_read_bytes(ai_p)
            inputs_digests["_ai_classifications_file"] = hashlib.sha256(ai_bytes).hexdigest()
            raw_ai = json.loads(ai_bytes.decode("utf-8"))
            if not isinstance(raw_ai, dict):
                raise ValueError("INVALID_AI_CLASSIFICATIONS_JSON: expected a JSON object mapping row keys to field dicts")
            for k, v in raw_ai.items():
                rk = vault.restore_text(str(k))
                if isinstance(v, dict):
                    ai_map[rk] = {str(ck): vault.restore_text(str(cv)) for ck, cv in v.items()}

        pk_col = (schema.get("sources") or {}).get(primary_name, {}).get("key_column") or truth_cfg.get("source_key_column")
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
            locale_number_format=primary_locale,
        )

        review_queue_shielded: List[Dict[str, str]] = []
        if review_queue_raw:
            sanitized_queue = [{k: v for k, v in rec.items() if k != "audit_flags"} for rec in review_queue_raw]
            review_queue_shielded, _ = vault.shield_records(
                sanitized_queue, privacy, scale_money=eff_scale_money, locale_number_format=primary_locale
            )
        if rmode != "finalize":
            _write_json(rq_path, review_queue_shielded, mode_0600=True)

        # Step 4: Project to Locked Template + Prepare CSV & Multi-Sheet XLSX (with locale-aware Decimal & =SUM!)
        out_headers, out_rows = project_to_template(classified, tpl)
        sum_cols = list(tpl.get("sum_columns") or truth_cfg.get("sum_columns") or [])

        # Step 5: Truth Gate & Run Digest Computation
        truth_result = run_truth_gate(
            source_rows=raw_sources[primary_name],
            output_rows=out_rows,
            output_headers=out_headers,
            truth_config=truth_cfg,
            privacy_report=priv_report,
            locale_number_format=primary_locale,
            allow_blank_sum_columns=allow_blank_sum_cols,
            allow_precision_exceeding_excel_15_digits=allow_prec_gt15,
        )
        rules_digest = hashlib.sha256(
            json.dumps(
                {"filters": filter_rules, "mappings": mapping_rules, "scars": scars, "template": tpl, "truth": truth_cfg_for_digest},
                sort_keys=True, ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        inputs_digest_all = hashlib.sha256(
            json.dumps(inputs_digests, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        output_rows_digest = hashlib.sha256(
            json.dumps(out_rows, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        run_digest = _compute_run_digest(
            workflow=wf_dir.name,
            blueprint_sha256=str(meta.get("confirmed_blueprint_sha256") or ""),
            rules_digest=rules_digest,
            period=eff_period,
            locale=eff_locale,
            tz_offset_hours=tz_off,
            inputs_digests=inputs_digests,
            accepted_rows=len(out_rows),
            rejected_rows=len(rejected),
            grand_totals=dict(truth_result.get("grand_totals") or {}),
            output_rows_digest=output_rows_digest,
        )

        # Track matched secondary pairs & rejection reasons cleanly BEFORE finalize commit!
        matched_secondary_pairs = {
            str(r.get(pk_col or "", "")).strip(): str(r.get("_matched_secondary_rows", "")).strip()
            for r in classified
            if pk_col and r.get("_matched_secondary") and str(r.get(pk_col, "")).strip()
        }
        rejected_details = [
            {
                "key": str(r.get(pk_col or "", "")).strip(),
                "rule_id": str(r.get("_reject_rule", "")).strip(),
                "reason": str(r.get("_reject_reason", "")).strip(),
            }
            for r in rejected
        ]
        run_utc = _utc_now()

        audit_sheet_headers = ["source_row", "rule_id", "action", "reason"]
        rejected_sheet_headers = [
            k for k in (rejected[0].keys() if rejected else ["_source_row", "_reject_rule", "_reject_reason"])
        ]
        report_sheet_name = str(tpl.get("sheet_name") or "Report")
        sheets = [
            (report_sheet_name, out_headers, out_rows, sum_cols),
            ("Audit_Trail", audit_sheet_headers, audit_events, []),
        ]
        if rejected:
            sheets.append(("Rejected_Rows", rejected_sheet_headers, rejected, []))

        ledger = _open_verify_ledger(
            wf_dir / "vault" / "approvals.sqlite",
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )
        period_close_challenge: Optional[Dict[str, Any]] = None
        period_close_receipt: Optional[Dict[str, Any]] = None
        xlsx_audit: Optional[Dict[str, Any]] = None

        if rmode == "finalize":
            if not truth_result["ok"]:
                raise RuntimeError("TRUTH_GATE_FAILED_CANNOT_FINALIZE_BOOK_CLOSING")
            if expected_run_digest.strip() != run_digest:
                raise RuntimeError(
                    f"RUN_DIGEST_MISMATCH: inputs, rules, or totals changed since preview "
                    f"(expected {expected_run_digest[:12]}, computed {run_digest[:12]}); re-preview and re-approve."
                )
            # Fail-closed period-close eligibility check BEFORE writing ANY file or burning the signature challenge!
            elig = ledger.check_period_close_eligibility(
                workflow=wf_dir.name,
                period=eff_period,
                run_digest=run_digest,
                period_bounds=period_bounds,
            )

            # Build & verify ALL output files inside private 0700 temp staging dir FIRST (zero mutation to out_path yet!)
            tmp_csv = stage_tmp_root / final_csv.name
            tmp_xlsx = stage_tmp_root / final_xlsx.name
            tmp_shielded_csv = stage_tmp_root / shielded_csv_path.name
            tmp_rq = stage_tmp_root / rq_path.name

            write_csv(tmp_csv, out_headers, out_rows, mode_0600=True)
            write_xlsx(
                tmp_xlsx,
                sheets,
                locale_number_format=primary_locale,
                mode_0600=True,
                allow_blank_sum_columns=allow_blank_sum_cols,
                allow_precision_exceeding_excel_15_digits=allow_prec_gt15,
            )
            # Mandatory Workbook Acceptance Gate BEFORE publishing bundle or burning challenge!
            xlsx_audit = verify_xlsx_sum_formulas(
                tmp_xlsx,
                sheet_name=report_sheet_name,
                expected_headers=out_headers,
                expected_sum_columns=sum_cols,
                expected_row_count=len(out_rows),
                expected_totals=truth_result.get("grand_totals") or {},
                locale_number_format="us",
                allow_blank_sum_columns=allow_blank_sum_cols,
                allow_precision_exceeding_excel_15_digits=allow_prec_gt15,
            )
            if not xlsx_audit["ok"]:
                raise RuntimeError(
                    f"FINALIZE_WORKBOOK_FORMULA_GATE_FAILED: {xlsx_audit['errors']}"
                )

            write_csv(tmp_shielded_csv, sh_headers, shielded_primary, mode_0600=True)
            _write_json(tmp_rq, review_queue_shielded, mode_0600=True)

            xlsx_bytes = tmp_xlsx.read_bytes()
            csv_bytes = tmp_csv.read_bytes()
            shielded_csv_bytes = tmp_shielded_csv.read_bytes()
            rq_bytes = tmp_rq.read_bytes()
            vault_bytes = work_vault_path.read_bytes() if work_vault_path.is_file() else b"{}\n"

            report_xlsx_sha = hashlib.sha256(xlsx_bytes).hexdigest()
            report_csv_sha = hashlib.sha256(csv_bytes).hexdigest()

            bundles_root = out_path / ".bundles"
            for target_p in (
                out_path,
                bundles_root,
                final_csv,
                final_xlsx,
                shielded_csv_path,
                rq_path,
                vault_path,
                summary_path,
                manifest_path,
            ):
                if target_p.is_symlink():
                    raise PermissionError(f"SYMLINK_OUTPUT_REJECTED: {_err_path(target_p, sanitize_for_chat)}")

            existing_replay = elig.get("existing") if elig.get("idempotent_replay") else None
            if isinstance(existing_replay, dict):
                # Idempotent replay: verify challenge in SQLite without mutating the already-committed bundle!
                ex_close_id = str(existing_replay.get("close_id") or "")
                ex_bundle_dir = str(existing_replay.get("bundle_dir") or "")
                ex_manifest_sha = str(existing_replay.get("publication_manifest_sha256") or "")
                ex_bundle_files_json = str(existing_replay.get("bundle_files_json") or "{}")
                ex_audit_sha = str(existing_replay.get("audit_summary_sha256") or "")
                ex_xlsx_sha = str(existing_replay.get("report_xlsx_sha256") or report_xlsx_sha)
                ex_csv_sha = str(existing_replay.get("report_csv_sha256") or report_csv_sha)

                period_close_receipt = _record_period_close_receipt(
                    ledger,
                    close_id=ex_close_id,
                    workflow=wf_dir.name,
                    blueprint_sha256=str(meta.get("confirmed_blueprint_sha256") or ""),
                    period=eff_period,
                    run_digest=run_digest,
                    inputs_digest=inputs_digest_all,
                    rules_digest=rules_digest,
                    approved_by=str(approved_by).strip(),
                    challenge_id=challenge_id,
                    report_xlsx_sha256=ex_xlsx_sha,
                    report_csv_sha256=ex_csv_sha,
                    bundle_dir=ex_bundle_dir,
                    publication_manifest_sha256=ex_manifest_sha,
                    bundle_files_json=ex_bundle_files_json,
                    audit_summary_sha256=ex_audit_sha,
                    metadata={"accepted_rows": len(out_rows), "rejected_rows": len(rejected)},
                    period_bounds=period_bounds,
                    verify_challenge={
                        "challenge_id": challenge_id,
                        "approval_token": approval_token,
                        "approved_by": approved_by,
                        "allowed_approvers": allowed_approvers,
                    },
                )
                publication_manifest_sha256 = str(
                    period_close_receipt.get("publication_manifest_sha256") or ex_manifest_sha
                )
                audit_summary_sha256 = str(
                    period_close_receipt.get("audit_summary_sha256") or ex_audit_sha
                )
                published_bundle_dir = str(
                    period_close_receipt.get("bundle_dir") or ex_bundle_dir
                )
                report_xlsx_sha = str(
                    period_close_receipt.get("report_xlsx_sha256") or ex_xlsx_sha
                )
                report_csv_sha = str(
                    period_close_receipt.get("report_csv_sha256") or ex_csv_sha
                )
                if publication_manifest_sha256 and period_close_receipt.get("bundle_files_json"):
                    b_check = verify_published_period_bundle(out_path, period_close_receipt)
                    if not b_check["ok"]:
                        rec_res = recover_published_period_bundle(out_path, period_close_receipt)
                        if not rec_res.get("ok"):
                            raise RuntimeError(
                                f"PERIOD_BUNDLE_RECOVERY_FAILED: {rec_res.get('errors') or rec_res.get('status')}"
                            )
                report_csv = final_csv
                report_xlsx = final_xlsx
                summary = {
                    "ok": truth_result["ok"],
                    "workflow": wf_dir.name,
                    "run_mode": rmode,
                    "release_status": "FINALIZED_FOR_BOOK_CLOSING",
                    "period": eff_period,
                    "period_bounds": period_bounds,
                    "close_id": str(period_close_receipt.get("close_id") or ex_close_id),
                    "effective_rules_sha256": live_rules_sha,
                    "locale_number_format": eff_locale,
                    "timezone_offset_hours": tz_off,
                    "verification_tier": tier,
                    "not_for_book_closing": False,
                    "run_digest": run_digest,
                    "inputs_digests": inputs_digests,
                    "rules_digest": rules_digest,
                    "period_close_challenge": None,
                    "period_close_receipt": period_close_receipt,
                    "publication_manifest_sha256": publication_manifest_sha256,
                    "audit_summary_sha256": audit_summary_sha256,
                    "bundle_dir": published_bundle_dir,
                    "run_utc": run_utc,
                    "inputs_count": {k: len(v) for k, v in raw_sources.items()},
                    "accepted_rows": len(out_rows),
                    "rejected_rows": len(rejected),
                    "rejected_keys": [d["key"] for d in rejected_details if d["key"]],
                    "rejected_details": rejected_details,
                    "matched_secondary_pairs": matched_secondary_pairs,
                    "ai_review_queue_count": len(review_queue_shielded),
                    "privacy_report": priv_report,
                    "truth_gate": truth_result,
                    "xlsx_formula_audit": xlsx_audit,
                    "artifacts": {
                        "report_xlsx": str(report_xlsx),
                        "report_xlsx_sha256": report_xlsx_sha,
                        "report_csv": str(report_csv),
                        "report_csv_sha256": report_csv_sha,
                        "shielded_for_ai_csv": str(shielded_csv_path),
                        "ai_review_queue_shielded_json": str(rq_path),
                        "private_vault_0600": str(vault_path),
                        "audit_summary_json": str(summary_path),
                        "audit_summary_sha256": audit_summary_sha256,
                        "publication_manifest_json": str(manifest_path),
                        "publication_manifest_sha256": publication_manifest_sha256,
                        "bundle_dir": published_bundle_dir,
                    },
                    "audit_events": audit_events,
                }
            else:
                # Fresh book-closing finalize: Write-Ahead Crash-Safe Bundle Publication!
                det_close_id = (
                    "CLS-"
                    + hashlib.sha256(f"{wf_dir.name}|{eff_period}|{run_digest}".encode("utf-8"))
                    .hexdigest()[:16]
                    .upper()
                )
                prior_close_ids = {
                    str(c.get("close_id") or "") for c in ledger.list_period_closes(wf_dir.name)
                }
                if det_close_id in prior_close_ids or (bundles_root / det_close_id).exists():
                    pre_close_id = "CLS-" + secrets.token_hex(8).upper()
                else:
                    pre_close_id = det_close_id
                bundle_dest = bundles_root / pre_close_id
                published_bundle_dir = str(bundle_dest)

                # Build audit_summary.json BEFORE SQLite commit so its exact SHA-256 is sealed in manifest & SQLite!
                summary_for_bundle: Dict[str, Any] = {
                    "ok": truth_result["ok"],
                    "workflow": wf_dir.name,
                    "run_mode": rmode,
                    "release_status": "FINALIZED_FOR_BOOK_CLOSING",
                    "period": eff_period,
                    "period_bounds": period_bounds,
                    "close_id": pre_close_id,
                    "effective_rules_sha256": live_rules_sha,
                    "locale_number_format": eff_locale,
                    "timezone_offset_hours": tz_off,
                    "verification_tier": tier,
                    "not_for_book_closing": False,
                    "run_digest": run_digest,
                    "inputs_digests": inputs_digests,
                    "rules_digest": rules_digest,
                    "approved_by": str(approved_by).strip(),
                    "challenge_id": str(challenge_id).strip(),
                    "run_utc": run_utc,
                    "inputs_count": {k: len(v) for k, v in raw_sources.items()},
                    "accepted_rows": len(out_rows),
                    "rejected_rows": len(rejected),
                    "rejected_keys": [d["key"] for d in rejected_details if d["key"]],
                    "rejected_details": rejected_details,
                    "matched_secondary_pairs": matched_secondary_pairs,
                    "ai_review_queue_count": len(review_queue_shielded),
                    "privacy_report": priv_report,
                    "truth_gate": truth_result,
                    "xlsx_formula_audit": xlsx_audit,
                    "artifacts": {
                        "report_xlsx": str(final_xlsx),
                        "report_xlsx_sha256": report_xlsx_sha,
                        "report_csv": str(final_csv),
                        "report_csv_sha256": report_csv_sha,
                        "shielded_for_ai_csv": str(shielded_csv_path),
                        "ai_review_queue_shielded_json": str(rq_path),
                        "private_vault_0600": str(vault_path),
                        "audit_summary_json": str(summary_path),
                        "publication_manifest_json": str(manifest_path),
                        "bundle_dir": str(bundle_dest),
                    },
                    "audit_events": audit_events,
                }
                audit_summary_bytes = (
                    json.dumps(summary_for_bundle, indent=2, ensure_ascii=False) + "\n"
                ).encode("utf-8")
                audit_summary_sha256 = hashlib.sha256(audit_summary_bytes).hexdigest()

                bundle_payloads: Dict[str, bytes] = {
                    final_xlsx.name: xlsx_bytes,
                    final_csv.name: csv_bytes,
                    "audit_summary.json": audit_summary_bytes,
                    "private_vault.0600.json": vault_bytes,
                    "step1_shielded_for_ai.csv": shielded_csv_bytes,
                    "step3_ai_review_queue_shielded.json": rq_bytes,
                }
                bundle_files: Dict[str, Dict[str, Any]] = {
                    fname: {
                        "filename": fname,
                        "sha256": hashlib.sha256(fbytes).hexdigest(),
                        "bytes": len(fbytes),
                    }
                    for fname, fbytes in sorted(bundle_payloads.items())
                }
                pub_manifest: Dict[str, Any] = {
                    "schema_version": "1.0",
                    "close_id": pre_close_id,
                    "workflow": wf_dir.name,
                    "period": eff_period,
                    "period_bounds": period_bounds,
                    "run_digest": run_digest,
                    "effective_rules_sha256": live_rules_sha,
                    "report_xlsx_sha256": report_xlsx_sha,
                    "report_csv_sha256": report_csv_sha,
                    "audit_summary_sha256": audit_summary_sha256,
                    "created_utc": run_utc,
                    "files": bundle_files,
                }
                pub_manifest_bytes = (
                    json.dumps(pub_manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
                ).encode("utf-8")
                publication_manifest_sha256 = hashlib.sha256(pub_manifest_bytes).hexdigest()
                bundle_files_json = json.dumps(bundle_files, sort_keys=True, ensure_ascii=False)

                # Capture every newly created directory from `.bundles` up to and including the first
                # pre-existing ancestor BEFORE mkdir, AND merge any `.pending_ancestor_sync.json` left
                # by a prior failed attempt so retries on an already-created tree NEVER skip syncing
                # failed parent/ancestor directories before committing the SQLite period_close receipt!
                pending_sync_marker = bundles_root / ".pending_ancestor_sync.json"
                archive_sync_chain: List[Path] = []
                cur_sync_dir = bundles_root
                while True:
                    archive_sync_chain.append(cur_sync_dir)
                    if cur_sync_dir.exists():
                        break
                    parent_sync_dir = cur_sync_dir.parent
                    if parent_sync_dir == cur_sync_dir:
                        break
                    cur_sync_dir = parent_sync_dir
                for must_dir in (out_path, out_path.parent):
                    if must_dir not in archive_sync_chain and must_dir != must_dir.parent:
                        archive_sync_chain.append(must_dir)
                if pending_sync_marker.is_file() and not pending_sync_marker.is_symlink():
                    try:
                        prior_sync_doc = json.loads(pending_sync_marker.read_text(encoding="utf-8"))
                        prior_dirs = prior_sync_doc.get("dirs") if isinstance(prior_sync_doc, dict) else []
                        if isinstance(prior_dirs, list):
                            for raw_d in prior_dirs:
                                pd = Path(str(raw_d))
                                if pd not in archive_sync_chain:
                                    archive_sync_chain.append(pd)
                    except (OSError, ValueError) as marker_exc:
                        raise OSError(f"ARCHIVE_DIR_FSYNC_FAILED: corrupted pending sync marker: {marker_exc}") from marker_exc
                # Deduplicate & sort strictly deepest-first (bottom-up from `.bundles` to pre-existing ancestor)
                seen_sync: Set[Path] = set()
                ordered_sync_chain: List[Path] = []
                for sd in sorted(archive_sync_chain, key=lambda p: len(p.parts), reverse=True):
                    if sd not in seen_sync:
                        seen_sync.add(sd)
                        ordered_sync_chain.append(sd)
                archive_sync_chain = ordered_sync_chain

                out_path.mkdir(parents=True, exist_ok=True)
                bundles_root.mkdir(parents=True, exist_ok=True)
                if os.name == "posix":
                    os.chmod(bundles_root, 0o700)
                _write_bytes_0600(
                    pending_sync_marker,
                    (json.dumps({"dirs": [str(p) for p in archive_sync_chain]}, indent=2) + "\n").encode("utf-8"),
                )

                stage_bundle_dir = bundles_root / f".stage_{pre_close_id}_{os.getpid()}_{secrets.token_hex(6)}"
                stage_bundle_dir.mkdir(mode=0o700)
                if os.name == "posix":
                    os.chmod(stage_bundle_dir, 0o700)

                committed_sqlite = False
                moved_bundle = False
                try:
                    # Write-Ahead Step 1: write + fsync every file in staged bundle dir, rename `.bundles/<close_id>`,
                    # and strictly fsync every directory bottom-up to the pre-existing ancestor BEFORE SQLite commit!
                    for fname, fbytes in sorted(bundle_payloads.items()):
                        _write_bytes_0600(stage_bundle_dir / fname, fbytes)
                    _write_bytes_0600(stage_bundle_dir / "publication_manifest.json", pub_manifest_bytes)
                    _fsync_dir(stage_bundle_dir, strict=True)
                    os.rename(stage_bundle_dir, bundle_dest)
                    moved_bundle = True
                    if os.name == "posix":
                        os.chmod(bundle_dest, 0o700)
                    for sync_dir in archive_sync_chain:
                        _fsync_dir(sync_dir, strict=True)
                    if pending_sync_marker.exists():
                        pending_sync_marker.unlink()
                        _fsync_dir(bundles_root, strict=True)

                    # Write-Ahead Step 2: Atomic single-transaction challenge verification/consumption + period_close SQLite commit!
                    period_close_receipt = _record_period_close_receipt(
                        ledger,
                        close_id=pre_close_id,
                        workflow=wf_dir.name,
                        blueprint_sha256=str(meta.get("confirmed_blueprint_sha256") or ""),
                        period=eff_period,
                        run_digest=run_digest,
                        inputs_digest=inputs_digest_all,
                        rules_digest=rules_digest,
                        approved_by=str(approved_by).strip(),
                        challenge_id=challenge_id,
                        report_xlsx_sha256=report_xlsx_sha,
                        report_csv_sha256=report_csv_sha,
                        bundle_dir=str(bundle_dest),
                        publication_manifest_sha256=publication_manifest_sha256,
                        bundle_files_json=bundle_files_json,
                        audit_summary_sha256=audit_summary_sha256,
                        metadata={
                            "accepted_rows": len(out_rows),
                            "rejected_rows": len(rejected),
                            "effective_rules_sha256": live_rules_sha,
                            "report_csv_sha256": report_csv_sha,
                        },
                        period_bounds=period_bounds,
                        verify_challenge={
                            "challenge_id": challenge_id,
                            "approval_token": approval_token,
                            "approved_by": approved_by,
                            "allowed_approvers": allowed_approvers,
                        },
                    )
                    committed_sqlite = True

                    # Write-Ahead Step 3: Atomically publish top-level convenience outputs from verified bundle bytes!
                    if bool(period_close_receipt.get("idempotent_replay")):
                        # Concurrent replay race won earlier -> discard our unused staged bundle if different & recover winner!
                        rec_bdir = str(period_close_receipt.get("bundle_dir") or "")
                        if rec_bdir and rec_bdir != str(bundle_dest) and bundle_dest.is_dir():
                            shutil.rmtree(bundle_dest, ignore_errors=True)
                        published_bundle_dir = rec_bdir or str(bundle_dest)
                        publication_manifest_sha256 = str(
                            period_close_receipt.get("publication_manifest_sha256") or publication_manifest_sha256
                        )
                        audit_summary_sha256 = str(
                            period_close_receipt.get("audit_summary_sha256") or audit_summary_sha256
                        )
                        report_xlsx_sha = str(
                            period_close_receipt.get("report_xlsx_sha256") or report_xlsx_sha
                        )
                        report_csv_sha = str(
                            period_close_receipt.get("report_csv_sha256") or report_csv_sha
                        )
                        b_check = verify_published_period_bundle(out_path, period_close_receipt)
                        if not b_check["ok"]:
                            rec_res = recover_published_period_bundle(out_path, period_close_receipt)
                            if not rec_res.get("ok"):
                                raise RuntimeError(
                                    f"PERIOD_BUNDLE_RECOVERY_FAILED: {rec_res.get('errors') or rec_res.get('status')}"
                                )
                    else:
                        for fname in (*sorted(bundle_payloads.keys()), "publication_manifest.json"):
                            src_b = (bundle_dest / fname).read_bytes()
                            _write_bytes_0600(out_path / fname, src_b)
                        _fsync_dir(out_path, strict=True)
                except Exception:
                    if stage_bundle_dir.exists():
                        shutil.rmtree(stage_bundle_dir, ignore_errors=True)
                    if moved_bundle and not committed_sqlite and bundle_dest.exists():
                        shutil.rmtree(bundle_dest, ignore_errors=True)
                    raise

                report_csv = final_csv
                report_xlsx = final_xlsx
                summary = copy.deepcopy(summary_for_bundle)
                summary["period_close_challenge"] = None
                summary["period_close_receipt"] = period_close_receipt
                summary["publication_manifest_sha256"] = publication_manifest_sha256
                summary["audit_summary_sha256"] = audit_summary_sha256
                summary["bundle_dir"] = published_bundle_dir
                summary["artifacts"]["report_xlsx_sha256"] = report_xlsx_sha
                summary["artifacts"]["report_csv_sha256"] = report_csv_sha
                summary["artifacts"]["audit_summary_sha256"] = audit_summary_sha256
                summary["artifacts"]["publication_manifest_sha256"] = publication_manifest_sha256
                summary["artifacts"]["bundle_dir"] = published_bundle_dir
        else:
            _guard_preview_over_closed_period_dir()
            report_csv = write_csv(final_csv, out_headers, out_rows, mode_0600=True)
            report_xlsx = write_xlsx(
                final_xlsx,
                sheets,
                locale_number_format=primary_locale,
                mode_0600=True,
                allow_blank_sum_columns=allow_blank_sum_cols,
                allow_precision_exceeding_excel_15_digits=allow_prec_gt15,
            )
            report_xlsx_sha = _sha256_file_bytes(report_xlsx)
            report_csv_sha = _sha256_file_bytes(report_csv)
            period_close_challenge = ledger.issue_challenge(
                workflow=wf_dir.name,
                scope="period_close",
                target_digest=run_digest,
                export_mode="finalize",
                period=eff_period,
            )
            summary = {
                "ok": truth_result["ok"],
                "workflow": wf_dir.name,
                "run_mode": rmode,
                "release_status": "PREVIEW_ONLY",
                "period": eff_period or None,
                "period_bounds": period_bounds,
                "effective_rules_sha256": live_rules_sha,
                "locale_number_format": eff_locale,
                "timezone_offset_hours": tz_off,
                "verification_tier": tier,
                "not_for_book_closing": True,
                "run_digest": run_digest,
                "inputs_digests": inputs_digests,
                "rules_digest": rules_digest,
                "period_close_challenge": period_close_challenge,
                "period_close_receipt": None,
                "run_utc": run_utc,
                "inputs_count": {k: len(v) for k, v in raw_sources.items()},
                "accepted_rows": len(out_rows),
                "rejected_rows": len(rejected),
                "rejected_keys": [d["key"] for d in rejected_details if d["key"]],
                "rejected_details": rejected_details,
                "matched_secondary_pairs": matched_secondary_pairs,
                "ai_review_queue_count": len(review_queue_shielded),
                "privacy_report": priv_report,
                "truth_gate": truth_result,
                "artifacts": {
                    "report_xlsx": str(report_xlsx),
                    "report_xlsx_sha256": report_xlsx_sha,
                    "report_csv": str(report_csv),
                    "report_csv_sha256": report_csv_sha,
                    "shielded_for_ai_csv": str(shielded_csv_path),
                    "ai_review_queue_shielded_json": str(rq_path),
                    "private_vault_0600": str(vault_path),
                },
                "audit_events": audit_events,
            }
            _write_json(summary_path, summary, mode_0600=True)
            for priv_art in (report_xlsx, report_csv, summary_path, vault_path, shielded_csv_path, rq_path):
                _chmod_0600_if_posix(priv_art)
    finally:
        if finalize_tmp_dir is not None:
            finalize_tmp_dir.cleanup()

    if sanitize_for_chat:
        return _build_chat_safe_run_summary(
            ok=bool(truth_result["ok"]),
            workflow=wf_dir.name,
            run_mode=rmode,
            release_status=summary["release_status"],
            period=eff_period or None,
            locale_number_format=eff_locale,
            timezone_offset_hours=tz_off,
            verification_tier=tier,
            not_for_book_closing=bool(summary["not_for_book_closing"]),
            run_digest=run_digest,
            inputs_digests=inputs_digests,
            rules_digest=rules_digest,
            effective_rules_sha256=live_rules_sha,
            period_close_challenge=period_close_challenge,
            period_close_receipt=period_close_receipt,
            run_utc=run_utc,
            inputs_count={str(k): len(v) for k, v in raw_sources.items()},
            accepted_rows=len(out_rows),
            rejected_rows=len(rejected),
            ai_review_queue_count=len(review_queue_shielded),
            privacy_report=priv_report,
            truth_gate=truth_result,
            audit_events=audit_events,
            report_xlsx=report_xlsx,
            report_xlsx_sha256=report_xlsx_sha,
            report_csv=report_csv,
            report_csv_sha256=report_csv_sha,
            shielded_csv=shielded_csv_path,
            review_queue_json=rq_path,
            xlsx_formula_audit=xlsx_audit,
            publication_manifest_sha256=publication_manifest_sha256,
            audit_summary_sha256=audit_summary_sha256,
        )
    return summary


def _build_chat_safe_run_summary(
    *,
    ok: bool,
    workflow: str,
    run_mode: str,
    release_status: str,
    period: Optional[str],
    locale_number_format: str,
    timezone_offset_hours: int,
    verification_tier: str,
    not_for_book_closing: bool,
    run_digest: str,
    inputs_digests: Dict[str, str],
    rules_digest: str,
    effective_rules_sha256: str = "",
    period_close_challenge: Optional[Dict[str, Any]],
    period_close_receipt: Optional[Dict[str, Any]],
    run_utc: str,
    inputs_count: Dict[str, int],
    accepted_rows: int,
    rejected_rows: int,
    ai_review_queue_count: int,
    privacy_report: Dict[str, Any],
    truth_gate: Dict[str, Any],
    audit_events: Sequence[Dict[str, Any]],
    report_xlsx: Path,
    report_xlsx_sha256: str,
    report_csv: Path,
    report_csv_sha256: str = "",
    shielded_csv: Path,
    review_queue_json: Path,
    xlsx_formula_audit: Optional[Dict[str, Any]] = None,
    publication_manifest_sha256: str = "",
    audit_summary_sha256: str = "",
) -> Dict[str, Any]:
    """Strict positive-allowlist chat summary builder (NEVER leaks raw IDs, scaled money, or vault paths)."""
    money_scaled = bool(privacy_report.get("money_scaled", False))

    safe_challenge: Optional[Dict[str, Any]] = None
    if isinstance(period_close_challenge, dict):
        safe_challenge = {
            k: period_close_challenge[k]
            for k in (
                "challenge_id",
                "workflow",
                "scope",
                "target_digest",
                "export_mode",
                "period",
                "issued_utc",
                "expires_utc",
            )
            if k in period_close_challenge
        }

    safe_receipt: Optional[Dict[str, Any]] = None
    if isinstance(period_close_receipt, dict):
        safe_receipt = {
            k: period_close_receipt[k]
            for k in (
                "idempotent_replay",
                "close_id",
                "workflow",
                "blueprint_sha256",
                "period",
                "period_bounds",
                "run_digest",
                "inputs_digest",
                "rules_digest",
                "approved_by",
                "challenge_id",
                "approved_utc",
                "report_xlsx_sha256",
                "report_csv_sha256",
                "publication_manifest_sha256",
                "audit_summary_sha256",
            )
            if k in period_close_receipt
        }

    safe_privacy_report: Dict[str, Any] = {
        "ok": bool(privacy_report.get("ok", False)),
        "records_shielded": int(privacy_report.get("records_shielded", 0)),
        "tokens_issued": int(privacy_report.get("tokens_issued", 0)),
        "categories": {
            str(k): int(v) for k, v in (privacy_report.get("categories") or {}).items()
        },
        "money_scaled": money_scaled,
        "scaled_columns": [str(c) for c in (privacy_report.get("scaled_columns") or [])],
        "leak_check": str(privacy_report.get("leak_check") or ""),
    }

    safe_checks: List[Dict[str, Any]] = []
    for chk in truth_gate.get("checks") or []:
        if not isinstance(chk, dict):
            continue
        cname = str(chk.get("check") or "")
        cpass = bool(chk.get("passed", False))
        if cname == "ZERO_HALLUCINATED_IDS":
            # Unconditionally strip hallucinated_ids raw values; keep only safe count detail!
            h_list = chk.get("hallucinated_ids")
            h_cnt = len(h_list) if isinstance(h_list, list) else (0 if cpass else 1)
            safe_detail = str(chk.get("detail") or f"output_rows={accepted_rows}, hallucinated={h_cnt}")
            safe_checks.append({
                "check": cname,
                "passed": cpass,
                "detail": safe_detail,
            })
        elif cname == "EXACT_SUM_RECONCILIATION":
            if money_scaled:
                safe_checks.append({
                    "check": cname,
                    "passed": cpass,
                    "detail": "MATCH_EXACT (redacted for chat; inspect local 0600 report)",
                    "totals": {str(k): "[SCALED_LOCAL_ONLY]" for k in (chk.get("totals") or {})},
                })
            else:
                safe_checks.append({
                    "check": cname,
                    "passed": cpass,
                    "detail": str(chk.get("detail") or ""),
                    "totals": {str(k): str(v) for k, v in (chk.get("totals") or {}).items()},
                })
        elif cname == "BALANCE_EQUATION":
            if money_scaled:
                safe_checks.append({
                    "check": cname,
                    "passed": cpass,
                    "detail": "BALANCE_CHECK_REDACTED_FOR_CHAT (inspect local 0600 report)",
                })
            else:
                safe_checks.append({
                    "check": cname,
                    "passed": cpass,
                    "detail": str(chk.get("detail") or ""),
                })
        else:
            safe_checks.append({
                "check": cname,
                "passed": cpass,
                "detail": str(chk.get("detail") or ""),
            })

    raw_gt = truth_gate.get("grand_totals") or {}
    safe_truth_gate: Dict[str, Any] = {
        "ok": bool(truth_gate.get("ok", False)),
        "status": str(truth_gate.get("status") or ""),
        "output_row_count": int(truth_gate.get("output_row_count", accepted_rows)),
        "grand_totals": (
            {str(k): "[SCALED_LOCAL_ONLY]" for k in raw_gt}
            if money_scaled
            else {str(k): str(v) for k, v in raw_gt.items()}
        ),
        "checks": safe_checks,
    }

    safe_audit_events = [
        {"rule_id": ev.get("rule_id"), "action": ev.get("action")}
        for ev in audit_events
        if isinstance(ev, dict)
    ]

    chat_summary: Dict[str, Any] = {
        "ok": ok,
        "workflow": workflow,
        "run_mode": run_mode,
        "release_status": release_status,
        "period": period,
        "locale_number_format": locale_number_format,
        "timezone_offset_hours": timezone_offset_hours,
        "verification_tier": verification_tier,
        "not_for_book_closing": not_for_book_closing,
        "run_digest": run_digest,
        "inputs_digests": {str(k): str(v) for k, v in inputs_digests.items()},
        "rules_digest": rules_digest,
        "effective_rules_sha256": effective_rules_sha256,
        "period_close_challenge": safe_challenge,
        "period_close_receipt": safe_receipt,
        "run_utc": run_utc,
        "inputs_count": {str(k): int(v) for k, v in inputs_count.items()},
        "accepted_rows": int(accepted_rows),
        "rejected_rows": int(rejected_rows),
        "ai_review_queue_count": int(ai_review_queue_count),
        "privacy_report": safe_privacy_report,
        "truth_gate": safe_truth_gate,
        "audit_events": safe_audit_events,
        "artifacts": {
            "report_xlsx": report_xlsx.name,
            "report_xlsx_sha256": report_xlsx_sha256,
            "report_csv": report_csv.name,
            "report_csv_sha256": report_csv_sha256,
            "shielded_for_ai_csv": shielded_csv.name,
            "ai_review_queue_shielded_json": review_queue_json.name,
        },
    }
    if publication_manifest_sha256:
        chat_summary["publication_manifest_sha256"] = publication_manifest_sha256
        chat_summary["artifacts"]["publication_manifest_json"] = "publication_manifest.json"
        chat_summary["artifacts"]["publication_manifest_sha256"] = publication_manifest_sha256
    if audit_summary_sha256:
        chat_summary["audit_summary_sha256"] = audit_summary_sha256
        chat_summary["artifacts"]["audit_summary_sha256"] = audit_summary_sha256
    if xlsx_formula_audit is not None:
        chat_summary["xlsx_formula_audit"] = {
            "ok": bool(xlsx_formula_audit.get("ok", False)),
            "error_count": len(xlsx_formula_audit.get("errors") or []),
        }
    return chat_summary


def _sanitize_rule_for_shareable(rule: Dict[str, Any]) -> Dict[str, Any]:
    return {k: copy.deepcopy(v) for k, v in rule.items() if k in _PUBLIC_RULE_KEYS}


def _sanitize_inputs_schema_for_shareable(raw_sc: Any) -> Dict[str, Any]:
    """Strict recursive allowlist for shareable inputs_schema.json (strips sample filenames, paths, raw examples)."""
    if not isinstance(raw_sc, dict):
        return {"schema_version": "1.0", "primary_source": "", "sources": {}}
    pub_sources: Dict[str, Any] = {}
    raw_sources = raw_sc.get("sources")
    if isinstance(raw_sources, dict):
        for sname, smeta in raw_sources.items():
            if not isinstance(sname, str) or not isinstance(smeta, dict):
                continue
            clean_src: Dict[str, Any] = {}
            for str_key in ("role", "format", "key_column", "sheet_name"):
                if str_key in smeta and smeta[str_key] is not None:
                    clean_src[str_key] = str(smeta[str_key])
            if "required" in smeta:
                clean_src["required"] = bool(smeta["required"])
            for list_key in ("columns", "required_columns"):
                if list_key in smeta and isinstance(smeta[list_key], list):
                    clean_src[list_key] = [str(c) for c in smeta[list_key] if isinstance(c, str)]
            pub_sources[sname] = clean_src
    out: Dict[str, Any] = {
        "schema_version": str(raw_sc.get("schema_version") or "1.0"),
        "sources": pub_sources,
    }
    if "primary_source" in raw_sc and raw_sc["primary_source"] is not None:
        out["primary_source"] = str(raw_sc["primary_source"])
    return out


def _sanitize_privacy_policy_for_shareable(raw_priv: Any) -> Dict[str, Any]:
    """Strict recursive allowlist for shareable privacy_policy.json."""
    if not isinstance(raw_priv, dict):
        return {
            "schema_version": "1.0",
            "scale_money_enabled": False,
            "scale_money": False,
            "tokenize_columns": {},
            "money_columns": [],
            "never_send_raw_files": True,
        }
    raw_tok = raw_priv.get("tokenize_columns")
    tok_cols = (
        {str(k): str(v) for k, v in raw_tok.items() if isinstance(k, str) and isinstance(v, str)}
        if isinstance(raw_tok, dict)
        else {}
    )
    raw_money = raw_priv.get("money_columns")
    money_cols = (
        [str(c) for c in raw_money if isinstance(c, str)]
        if isinstance(raw_money, list)
        else []
    )
    scaled_flag = (
        bool(raw_priv["scale_money_enabled"])
        if "scale_money_enabled" in raw_priv
        else bool(raw_priv.get("scale_money", False))
    )
    return {
        "schema_version": str(raw_priv.get("schema_version") or "1.0"),
        "scale_money_enabled": scaled_flag,
        "scale_money": scaled_flag,
        "tokenize_columns": tok_cols,
        "money_columns": money_cols,
        "never_send_raw_files": bool(raw_priv.get("never_send_raw_files", True)),
    }


def _sanitize_truth_gate_for_shareable(raw_tg: Any) -> Dict[str, Any]:
    """Strict recursive allowlist for shareable checks/truth_gate.json."""
    if not isinstance(raw_tg, dict):
        return {"schema_version": "1.0"}
    out: Dict[str, Any] = {
        "schema_version": str(raw_tg.get("schema_version") or "1.0"),
    }
    for list_key in ("required_output_columns", "sum_columns", "allow_blank_sum_columns"):
        if list_key in raw_tg and isinstance(raw_tg[list_key], list):
            out[list_key] = [str(c) for c in raw_tg[list_key] if isinstance(c, str)]
    for str_key in ("output_key_column", "source_key_column"):
        if str_key in raw_tg and raw_tg[str_key] is not None:
            out[str_key] = str(raw_tg[str_key])
    if "allow_pending_review" in raw_tg:
        out["allow_pending_review"] = bool(raw_tg["allow_pending_review"])
    if "allow_precision_exceeding_excel_15_digits" in raw_tg:
        out["allow_precision_exceeding_excel_15_digits"] = bool(
            raw_tg["allow_precision_exceeding_excel_15_digits"]
        )
    bal = raw_tg.get("balance_equation")
    if isinstance(bal, dict):
        clean_bal: Dict[str, str] = {}
        for bk in ("debit_column", "credit_column"):
            if bk in bal and bal[bk] is not None:
                clean_bal[bk] = str(bal[bk])
        if clean_bal:
            out["balance_equation"] = clean_bal
    return out


def _build_shareable_entries(
    wf_dir: Path,
    *,
    overrides: Optional[Dict[str, Any]] = None,
) -> List[Tuple[str, bytes]]:
    """Build strictly schema-allowlisted, zero-free-text byte entries for shareable workflow `.zip`."""
    ov = overrides or {}
    entries: List[Tuple[str, bytes]] = []

    raw_meta = copy.deepcopy(ov["workflow.json"]) if "workflow.json" in ov else _read_json(wf_dir / "workflow.json", {})
    pub_meta: Dict[str, Any] = {k: raw_meta[k] for k in _PUBLIC_WORKFLOW_META_KEYS if k in raw_meta}
    pub_steps: List[Dict[str, str]] = []
    for s in (raw_meta.get("steps") or []):
        if not isinstance(s, dict):
            raise ValueError(f"INVALID_STEP_ID: {s!r}")
        sid = str(s.get("id") or "")
        if not _STEP_ID_RE.fullmatch(sid):
            raise ValueError(f"INVALID_STEP_ID: {sid!r} (must match ^[a-z0-9_]+$)")
        pub_steps.append({"id": sid, "status": str(s.get("status", "pending"))})
    pub_meta["steps"] = pub_steps
    entries.append(("workflow.json", (json.dumps(pub_meta, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))

    raw_sc = ov["inputs_schema.json"] if "inputs_schema.json" in ov else _read_json(wf_dir / "inputs_schema.json", {})
    pub_sc = _sanitize_inputs_schema_for_shareable(raw_sc)
    entries.append(("inputs_schema.json", (json.dumps(pub_sc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))

    raw_priv = ov["privacy_policy.json"] if "privacy_policy.json" in ov else _read_json(wf_dir / "privacy_policy.json", {})
    pub_priv = _sanitize_privacy_policy_for_shareable(raw_priv)
    entries.append(("privacy_policy.json", (json.dumps(pub_priv, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))

    raw_tpl = ov["templates/template_contract.json"] if "templates/template_contract.json" in ov else _read_json(wf_dir / "templates" / "template_contract.json", {})
    pub_tpl = {k: raw_tpl[k] for k in _PUBLIC_TEMPLATE_KEYS if k in raw_tpl}
    entries.append(("templates/template_contract.json", (json.dumps(pub_tpl, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))

    pub_rules_map: Dict[str, List[Dict[str, Any]]] = {}
    for rel_r in ("rules/filter_rules.json", "rules/mapping_rules.json", "rules/business_scars.json"):
        raw_list = ov[rel_r] if rel_r in ov else _read_json(wf_dir / rel_r, [])
        pub_list = [_sanitize_rule_for_shareable(r) for r in (raw_list or []) if isinstance(r, dict)]
        pub_rules_map[rel_r] = pub_list
        entries.append((rel_r, (json.dumps(pub_list, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))

    raw_tg = ov["checks/truth_gate.json"] if "checks/truth_gate.json" in ov else _read_json(wf_dir / "checks" / "truth_gate.json", {})
    pub_tg = _sanitize_truth_gate_for_shareable(raw_tg)
    entries.append(("checks/truth_gate.json", (json.dumps(pub_tg, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))

    pub_overrides: Dict[str, Any] = {
        "workflow.json": pub_meta,
        "inputs_schema.json": pub_sc,
        "privacy_policy.json": pub_priv,
        "templates/template_contract.json": pub_tpl,
        "rules/filter_rules.json": pub_rules_map["rules/filter_rules.json"],
        "rules/mapping_rules.json": pub_rules_map["rules/mapping_rules.json"],
        "rules/business_scars.json": pub_rules_map["rules/business_scars.json"],
        "checks/truth_gate.json": pub_tg,
    }
    skill_txt = (
        ov["WORKFLOW_SKILL.md"]
        if "WORKFLOW_SKILL.md" in ov
        else render_workflow_skill_md(
            wf_dir,
            meta_override=pub_meta,
            data_overrides=pub_overrides,
            write_disk=False,
        )
    )
    entries.append(("WORKFLOW_SKILL.md", str(skill_txt).encode("utf-8")))

    for st in pub_meta["steps"]:
        sid = st["id"]
        if not _STEP_ID_RE.fullmatch(sid):
            raise ValueError(f"INVALID_STEP_ID: {sid!r} (must match ^[a-z0-9_]+$)")
        entries.append((f"steps/{sid}.json", (json.dumps(st, indent=2, ensure_ascii=False) + "\n").encode("utf-8")))
    return entries


def _is_allowlisted_zip_member(workflow_name: str, member_name: str) -> bool:
    prefix = f"{workflow_name}/"
    if not member_name.startswith(prefix):
        return False
    rel = member_name[len(prefix):]
    if rel == "manifest.json" or rel in _SHAREABLE_ALLOWLIST_STATIC:
        return True
    if rel.startswith("steps/") and rel.endswith(".json") and "/" not in rel[len("steps/"):]:
        return True
    return False


def verify_clean_shareable_zip(
    zip_path: Path,
    workflow_name: str,
    forbidden_substrings: Sequence[str] = (),
    known_sensitive_values: Sequence[str] = (),
) -> None:
    """Fail-closed content-aware DLP & strict schema-allowlist audit on every byte, name, comment & manifest hash."""
    forbidden_folded = [fold_vietnamese_ascii(s) for s in forbidden_substrings if s and len(s.strip()) >= 4]
    known_folded = [fold_vietnamese_ascii(s) for s in known_sensitive_values if s and len(s.strip()) >= 4]

    with zipfile.ZipFile(zip_path, "r") as zf:
        if zf.comment:
            c_txt = zf.comment.decode("utf-8", errors="replace")
            c_fold = fold_vietnamese_ascii(c_txt)
            if scan_text_for_inline_pii(c_txt) or any(sv in c_fold for sv in (*forbidden_folded, *known_folded)):
                raise RuntimeError("ZIP_HYGIENE_VIOLATION_ARCHIVE_COMMENT_LEAK")

        manifest_data: Optional[Dict[str, Any]] = None
        member_hashes: Dict[str, str] = {}
        seen_names: Set[str] = set()

        for info in zf.infolist():
            name = info.filename
            if name in seen_names:
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_DUPLICATE_ENTRY: {name}")
            seen_names.add(name)
            base = Path(name).name
            if info.comment:
                mc_txt = info.comment.decode("utf-8", errors="replace")
                mc_fold = fold_vietnamese_ascii(mc_txt)
                if scan_text_for_inline_pii(mc_txt) or any(sv in mc_fold for sv in (*forbidden_folded, *known_folded)):
                    raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_MEMBER_COMMENT_LEAK in {name}")

            if (
                any(seg in name.split("/") for seg in ("vault", "runs", "gold_samples"))
                or base in ("draft_blueprint.json", "BLUEPRINT_REPORT.md")
                or base.endswith((".vault.json", ".0600.json", ".lock", ".sqlite", ".sqlite-wal", ".sqlite-shm"))
                or "private_vault" in base
            ):
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_PRIVATE_ENTRY: {name}")

            if not _is_allowlisted_zip_member(workflow_name, name):
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_DISALLOWED_ENTRY: {name}")

            if not name.endswith((".json", ".md", ".txt")):
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_UNREADABLE_TYPE: {name}")

            name_fold = fold_vietnamese_ascii(name)
            for sv in (*forbidden_folded, *known_folded):
                if sv in name_fold:
                    raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_FILENAME_LEAK: {name}")

            raw_bytes = zf.read(info)
            try:
                body = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_NON_UTF8_BINARY in {name}") from exc

            if '"token_to_raw"' in body or "LOCAL PRIVATE VAULT ONLY" in body:
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_VAULT_CONTENT in {name}")

            pii_hits = scan_text_for_inline_pii(body)
            if pii_hits:
                cats = sorted({c for c, _ in pii_hits})
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_INLINE_PII ({cats}) in {name}")

            body_fold = fold_vietnamese_ascii(body)
            for bad in forbidden_folded:
                if bad in body_fold:
                    raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_LOCAL_PATH_LEAK in {name}")
            for sv in known_folded:
                if sv in body_fold:
                    raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_CLIENT_DATA_LEAK in {name}")

            rel = name[len(f"{workflow_name}/"):]
            if rel == "manifest.json":
                manifest_data = json.loads(body)
            else:
                member_hashes[rel] = hashlib.sha256(raw_bytes).hexdigest()

        if manifest_data is None:
            raise RuntimeError("ZIP_HYGIENE_VIOLATION_MISSING_MANIFEST")
        expected_files = manifest_data.get("files") or {}
        if set(expected_files.keys()) != set(member_hashes.keys()):
            raise RuntimeError("ZIP_HYGIENE_VIOLATION_MANIFEST_FILE_SET_MISMATCH")
        for rel_k, exp_sha in expected_files.items():
            if member_hashes.get(rel_k) != exp_sha:
                raise RuntimeError(f"ZIP_HYGIENE_VIOLATION_MANIFEST_SHA_MISMATCH: {rel_k}")


def stage_and_verify_shareable_zip(
    wf_dir: Path,
    *,
    out_zip: Path,
    overrides: Optional[Dict[str, Any]] = None,
    forbidden_substrings: Sequence[str] = (),
    known_sensitive_values: Sequence[str] = (),
) -> Tuple[Path, Dict[str, Any], bytes]:
    """Build staged schema-allowlisted `.zip` in temp file & run full DLP audit BEFORE mutating disk!"""
    zip_entries = _build_shareable_entries(wf_dir, overrides=overrides)
    manifest_files = {rel: hashlib.sha256(data).hexdigest() for rel, data in zip_entries}
    meta = (overrides or {}).get("workflow.json") or _read_json(wf_dir / "workflow.json", {})
    manifest = {
        "schema_version": "2.0",
        "workflow": wf_dir.name,
        "packaged_utc": _utc_now(),
        "allowlist_only": True,
        "verification_tier": meta.get("verification_tier", "UNVERIFIED"),
        "not_for_book_closing": bool(meta.get("not_for_book_closing", False)),
        "excluded_private_dirs": sorted(_PRIVATE_DIRS),
        "file_count": len(manifest_files),
        "files": manifest_files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_zip_str = tempfile.mkstemp(prefix=".wf_stage_", suffix=".zip", dir=str(out_zip.parent))
    os.close(fd)
    tmp_zip = Path(tmp_zip_str)
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel_str, data in zip_entries:
                zf.writestr(f"{wf_dir.name}/{rel_str}", data)
            zf.writestr(f"{wf_dir.name}/manifest.json", manifest_bytes)
        verify_clean_shareable_zip(tmp_zip, wf_dir.name, forbidden_substrings, known_sensitive_values)
        zip_sha = hashlib.sha256(tmp_zip.read_bytes()).hexdigest()
        pkg_info = {
            "ok": True,
            "workflow": wf_dir.name,
            "allowlist_only": True,
            "files_packaged": len(manifest_files) + 1,
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "zip_sha256": zip_sha,
            "zip_path": str(out_zip),
            "excluded_private_dirs": sorted(_PRIVATE_DIRS),
        }
        return tmp_zip, pkg_info, manifest_bytes
    except Exception:
        if tmp_zip.exists():
            tmp_zip.unlink()
        raise


def _collect_forbidden_paths_from_blueprint(bp: Dict[str, Any]) -> List[str]:
    """Collect absolute local paths and parent directories from a blueprint for fail-closed ZIP DLP."""
    forbidden_paths: Set[str] = set()
    raw_candidates: List[Any] = []
    df = bp.get("discovered_files")
    if isinstance(df, dict):
        raw_candidates.extend([
            df.get("source_folder"),
            df.get("primary_input"),
            df.get("historical_output"),
            *(df.get("secondary_inputs") or {}).values(),
        ])
    for extra_key in ("vault_samples", "source_files"):
        extra_val = bp.get(extra_key)
        if isinstance(extra_val, dict):
            raw_candidates.extend(extra_val.values())
        elif isinstance(extra_val, list):
            raw_candidates.extend(extra_val)
    for raw_p in raw_candidates:
        if not raw_p:
            continue
        p_obj = Path(str(raw_p).strip())
        if p_obj.is_absolute():
            forbidden_paths.add(str(p_obj))
            if p_obj.parent != p_obj:
                forbidden_paths.add(str(p_obj.parent))
    return sorted(forbidden_paths)


def package_workflow(
    root: Path,
    name: str,
    *,
    out_zip: Optional[Path] = None,
    owner_public_key_path: Optional[Path] = None,
    owner_public_key_hex: Optional[str] = None,
    owner_key_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Package clean schema-allowlisted shareable `.zip` with mandatory approval, stale-draft & DLP enforcement."""
    wf_dir = _resolve_workflow_dir(root, name)
    if not (wf_dir / "workflow.json").exists():
        raise FileNotFoundError(f"WORKFLOW_NOT_FOUND: {wf_dir}")

    meta = _read_json(wf_dir / "workflow.json", {})
    bp_path = _find_draft_blueprint_path(wf_dir)
    forbidden_paths: List[str] = []
    known_sensitive: List[str] = []
    ledger: Optional[ApprovalLedger] = None
    conf_sha = str(meta.get("confirmed_blueprint_sha256") or "")

    latest_ap: Optional[Dict[str, Any]] = None
    exp_mode_meta = str(meta.get("export_mode") or "").strip() or None

    # Fail-closed gate: discovery/intake workflows MUST hold a matching PRODUCTION or UNVERIFIED_TEMPLATE_ONLY
    # SQLite approval receipt for `confirmed_blueprint_sha256` AND have zero unconfirmed draft modifications!
    if bp_path is not None:
        tier = str(meta.get("verification_tier") or "DRAFT")
        ledger = _open_verify_ledger(
            wf_dir / "vault" / "approvals.sqlite",
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )
        rec = ledger.find_approval(workflow=wf_dir.name, blueprint_sha256=conf_sha) if conf_sha else None
        if conf_sha:
            latest_ap = (
                (
                    ledger.latest_approval_for_blueprint(wf_dir.name, conf_sha, export_mode=exp_mode_meta)
                    if exp_mode_meta
                    else None
                )
                or ledger.latest_approval_for_blueprint(wf_dir.name, conf_sha)
            )
        else:
            latest_ap = ledger.latest_approval(wf_dir.name)
        if (
            rec is None
            or latest_ap is None
            or str(latest_ap.get("blueprint_sha256") or "") != conf_sha
            or str(latest_ap.get("verification_tier") or "") not in ("PRODUCTION_VERIFIED", "UNVERIFIED_TEMPLATE_ONLY")
            or tier not in ("PRODUCTION_VERIFIED", "UNVERIFIED_TEMPLATE_ONLY")
        ):
            raise PermissionError(
                f"UNCONFIRMED_WORKFLOW_CANNOT_PACKAGE: '{wf_dir.name}' has tier '{tier}'; "
                "must complete Holdout + human owner confirmation before packaging shareable release."
            )

        from kintsugi.workflow_base.discovery import (
            _collect_known_sensitive_values,
            compute_blueprint_sha256,
        )

        bp = _read_json(bp_path)
        computed_bp_sha = compute_blueprint_sha256(bp) if isinstance(bp, dict) else ""
        if (
            not isinstance(bp, dict)
            or str(bp.get("status") or "") not in ("CONFIRMED", "CONFIRMED_AND_PACKAGED")
            or computed_bp_sha != conf_sha
        ):
            raise PermissionError(
                f"UNCONFIRMED_DRAFT_MODIFICATIONS_BLOCKED: '{wf_dir.name}' draft_blueprint status or digest "
                f"does not match confirmed digest '{conf_sha[:12]}'; re-confirm before packaging."
            )

        tok_cols = dict((bp.get("privacy_policy") or {}).get("tokenize_columns") or {})
        known_sensitive = sorted(_collect_known_sensitive_values(bp, tok_cols))
        forbidden_paths = _collect_forbidden_paths_from_blueprint(bp)

    render_workflow_skill_md(wf_dir)
    zip_dest = Path(out_zip) if out_zip else (wf_dir.parent / f"{wf_dir.name}.kintsugi-workflow.zip")
    tmp_zip, pkg_info, manifest_bytes = stage_and_verify_shareable_zip(
        wf_dir,
        out_zip=zip_dest,
        forbidden_substrings=forbidden_paths,
        known_sensitive_values=known_sensitive,
    )
    try:
        (wf_dir / "manifest.json").write_bytes(manifest_bytes)
        os.replace(tmp_zip, zip_dest)
    except Exception:
        if tmp_zip.exists():
            tmp_zip.unlink()
        raise

    if ledger is None and conf_sha and (wf_dir / "vault" / "approvals.sqlite").is_file():
        ledger = _open_verify_ledger(
            wf_dir / "vault" / "approvals.sqlite",
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )
    if ledger is not None and conf_sha:
        if latest_ap is None:
            latest_ap = (
                (
                    ledger.latest_approval_for_blueprint(wf_dir.name, conf_sha, export_mode=exp_mode_meta)
                    if exp_mode_meta
                    else None
                )
                or ledger.latest_approval_for_blueprint(wf_dir.name, conf_sha)
            )
        zip_sha = str(pkg_info.get("zip_sha256") or "")
        manifest_sha = str(pkg_info.get("manifest_sha256") or "")
        ledger.update_approval_zip_sha256(
            workflow=wf_dir.name,
            blueprint_sha256=conf_sha,
            zip_sha256=zip_sha,
            manifest_sha256=manifest_sha,
            export_mode=latest_ap.get("export_mode") if isinstance(latest_ap, dict) else None,
            approved_by=latest_ap.get("approved_by") if isinstance(latest_ap, dict) else None,
        )
    return pkg_info


def _parse_expected_bundle_files(raw_bf: Any) -> Tuple[Dict[str, Tuple[str, Optional[int]]], List[str]]:
    """Parse SQLite `bundle_files_json` into `{filename: (sha256, optional_bytes)}` with strict filename validation."""
    errors: List[str] = []
    out: Dict[str, Tuple[str, Optional[int]]] = {}
    parsed: Any = raw_bf
    if isinstance(raw_bf, str):
        raw_s = raw_bf.strip()
        if not raw_s:
            return {}, ["MISSING_OR_INVALID_BUNDLE_FILES_JSON"]
        try:
            parsed = json.loads(raw_s)
        except json.JSONDecodeError:
            return {}, ["INVALID_BUNDLE_FILES_JSON_SYNTAX"]
    if not isinstance(parsed, dict) or not parsed:
        return {}, ["MISSING_OR_INVALID_BUNDLE_FILES_JSON"]
    for raw_fname, entry in parsed.items():
        fname = str(raw_fname or "")
        if not fname or "/" in fname or "\\" in fname or fname in (".", "..") or Path(fname).name != fname:
            errors.append(f"INVALID_BUNDLE_FILENAME:{fname}")
            continue
        if isinstance(entry, dict):
            sha = str(entry.get("sha256") or "").strip().lower()
            raw_b = entry.get("bytes")
            size_b = int(raw_b) if raw_b is not None else None
        elif isinstance(entry, str):
            sha = entry.strip().lower()
            size_b = None
        else:
            sha = ""
            size_b = None
        if not sha:
            errors.append(f"MISSING_FILE_SHA256:{fname}")
            continue
        out[fname] = (sha, size_b)
    return out, errors


def _verify_bundle_directory(
    target_dir: Path,
    *,
    expected_manifest_sha: str,
    expected_files: Dict[str, Tuple[str, Optional[int]]],
    check_manifest_entries: bool = True,
) -> Tuple[List[str], List[str], List[str], List[str]]:
    """Verify `publication_manifest.json` + every expected file inside `target_dir` (rejecting symlinks)."""
    verified: List[str] = []
    missing: List[str] = []
    corrupted: List[str] = []
    errors: List[str] = []

    if target_dir.is_symlink():
        return [], [], [], [f"SYMLINK_DIR_REJECTED:{target_dir.name}"]
    if not target_dir.is_dir():
        return [], sorted([*expected_files.keys(), "publication_manifest.json"]), [], [f"BUNDLE_DIR_NOT_FOUND:{target_dir.name}"]

    man_p = target_dir / "publication_manifest.json"
    if man_p.is_symlink():
        corrupted.append("publication_manifest.json")
        errors.append("SYMLINK_FILE_REJECTED:publication_manifest.json")
    elif not man_p.is_file():
        missing.append("publication_manifest.json")
    else:
        try:
            man_bytes = _safe_read_bytes(man_p)
            man_sha = hashlib.sha256(man_bytes).hexdigest()
            if expected_manifest_sha and man_sha != expected_manifest_sha:
                corrupted.append("publication_manifest.json")
                errors.append("MANIFEST_SHA256_MISMATCH")
            else:
                verified.append("publication_manifest.json")
                if check_manifest_entries:
                    man_obj = json.loads(man_bytes.decode("utf-8"))
                    man_files = man_obj.get("files") if isinstance(man_obj, dict) else None
                    if not isinstance(man_files, dict) or set(man_files.keys()) != set(expected_files.keys()):
                        corrupted.append("publication_manifest.json")
                        errors.append("MANIFEST_FILE_SET_MISMATCH")
                    else:
                        for fn, (exp_sha, exp_sz) in expected_files.items():
                            me = man_files.get(fn)
                            m_sha = str(me.get("sha256") or "").strip().lower() if isinstance(me, dict) else str(me or "").strip().lower()
                            if m_sha != exp_sha:
                                corrupted.append("publication_manifest.json")
                                errors.append(f"MANIFEST_ENTRY_SHA_MISMATCH:{fn}")
                                break
                            if exp_sz is not None and isinstance(me, dict) and me.get("bytes") is not None and int(me["bytes"]) != exp_sz:
                                corrupted.append("publication_manifest.json")
                                errors.append(f"MANIFEST_ENTRY_SIZE_MISMATCH:{fn}")
                                break
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            corrupted.append("publication_manifest.json")
            errors.append(f"MANIFEST_READ_ERROR:{exc}")

    for fname, (exp_sha, exp_sz) in sorted(expected_files.items()):
        fp = target_dir / fname
        if fp.is_symlink():
            corrupted.append(fname)
            errors.append(f"SYMLINK_FILE_REJECTED:{fname}")
            continue
        if not fp.is_file():
            missing.append(fname)
            continue
        try:
            raw = _safe_read_bytes(fp)
        except (OSError, ValueError) as exc:
            corrupted.append(fname)
            errors.append(f"FILE_READ_ERROR:{fname}:{exc}")
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != exp_sha or (exp_sz is not None and len(raw) != exp_sz):
            corrupted.append(fname)
        else:
            verified.append(fname)
    return verified, missing, corrupted, errors


def verify_published_period_bundle(out_dir: Path, close_record: Dict[str, Any]) -> Dict[str, Any]:
    """Fail-closed verifier for finalized period-close outputs + immutable `.bundles/<close_id>` archive against SQLite."""
    out_path = Path(out_dir)
    if not isinstance(close_record, dict):
        return {
            "ok": False,
            "status": "BUNDLE_VERIFICATION_FAILED",
            "out_dir": str(out_path),
            "bundle_dir": "",
            "close_id": "",
            "publication_manifest_sha256": "",
            "verified_files": [],
            "missing_files": [],
            "corrupted_files": [],
            "bundle_missing_files": [],
            "bundle_corrupted_files": [],
            "errors": ["INVALID_CLOSE_RECORD"],
        }

    close_id = str(close_record.get("close_id") or "").strip()
    expected_manifest_sha = str(close_record.get("publication_manifest_sha256") or "").strip().lower()
    errors: List[str] = []
    if not expected_manifest_sha:
        errors.append("MISSING_EXPECTED_MANIFEST_SHA256")

    expected_files, bf_errors = _parse_expected_bundle_files(close_record.get("bundle_files_json"))
    errors.extend(bf_errors)

    # Cross-check top-level SHA columns from SQLite close_record against bundle_files_json entries
    audit_sha_col = str(close_record.get("audit_summary_sha256") or "").strip().lower()
    if audit_sha_col and "audit_summary.json" in expected_files:
        if expected_files["audit_summary.json"][0] != audit_sha_col:
            errors.append("SQLITE_AUDIT_SUMMARY_SHA_MISMATCH")
    xlsx_sha_col = str(close_record.get("report_xlsx_sha256") or "").strip().lower()
    if xlsx_sha_col:
        xlsx_entries = [sha for fn, (sha, _) in expected_files.items() if fn.endswith(".xlsx")]
        if xlsx_entries and xlsx_sha_col not in xlsx_entries:
            errors.append("SQLITE_REPORT_XLSX_SHA_MISMATCH")
    csv_sha_col = str(close_record.get("report_csv_sha256") or "").strip().lower()
    if csv_sha_col:
        csv_entries = [sha for fn, (sha, _) in expected_files.items() if fn.endswith("_report.csv")]
        if csv_entries and csv_sha_col not in csv_entries:
            errors.append("SQLITE_REPORT_CSV_SHA_MISMATCH")

    verified_top, missing_top, corrupted_top, top_errors = _verify_bundle_directory(
        out_path,
        expected_manifest_sha=expected_manifest_sha,
        expected_files=expected_files,
        check_manifest_entries=True,
    )
    errors.extend(top_errors)

    bundle_missing: List[str] = []
    bundle_corrupted: List[str] = []
    bundle_dir_str = str(close_record.get("bundle_dir") or "").strip()
    auth_archive_dir: Optional[Path] = None
    if bundle_dir_str:
        auth_archive_dir = Path(bundle_dir_str)
    elif close_id:
        auth_archive_dir = out_path / ".bundles" / close_id

    checked_bundle_dir = ""
    if auth_archive_dir is not None:
        if auth_archive_dir.exists() or auth_archive_dir.is_symlink():
            checked_bundle_dir = str(auth_archive_dir)
            _, b_miss, b_corr, b_errs = _verify_bundle_directory(
                auth_archive_dir,
                expected_manifest_sha=expected_manifest_sha,
                expected_files=expected_files,
                check_manifest_entries=True,
            )
            bundle_missing.extend(b_miss)
            bundle_corrupted.extend(b_corr)
            errors.extend(f"ARCHIVE:{e}" for e in b_errs)
        else:
            errors.append(f"ARCHIVE_MISSING_OR_DELETED:{auth_archive_dir.name}")
    else:
        errors.append("ARCHIVE_MISSING_OR_DELETED:UNSPECIFIED")

    ok = (
        not errors
        and not missing_top
        and not corrupted_top
        and not bundle_missing
        and not bundle_corrupted
        and bool(expected_files)
    )
    return {
        "ok": ok,
        "status": "BUNDLE_VERIFIED" if ok else "BUNDLE_VERIFICATION_FAILED",
        "out_dir": str(out_path),
        "bundle_dir": checked_bundle_dir or bundle_dir_str,
        "close_id": close_id,
        "publication_manifest_sha256": expected_manifest_sha,
        "verified_files": sorted(set(verified_top)),
        "missing_files": sorted(set(missing_top)),
        "corrupted_files": sorted(set(corrupted_top)),
        "bundle_missing_files": sorted(set(bundle_missing)),
        "bundle_corrupted_files": sorted(set(bundle_corrupted)),
        "errors": errors,
    }


def recover_published_period_bundle(out_dir: Path, close_record: Dict[str, Any]) -> Dict[str, Any]:
    """Verify immutable `.bundles/<close_id>` archive against SQLite and atomically restore missing/partial top-level outputs."""
    out_path = Path(out_dir)
    if not isinstance(close_record, dict):
        return {
            "ok": False,
            "status": "RECOVERY_FAILED_INVALID_CLOSE_RECORD",
            "out_dir": str(out_path),
            "recovered": False,
            "recovered_files": [],
            "errors": ["INVALID_CLOSE_RECORD"],
        }

    close_id = str(close_record.get("close_id") or "").strip()
    expected_manifest_sha = str(close_record.get("publication_manifest_sha256") or "").strip().lower()
    expected_files, bf_errors = _parse_expected_bundle_files(close_record.get("bundle_files_json"))
    if not expected_manifest_sha or bf_errors or not expected_files:
        return {
            "ok": False,
            "status": "RECOVERY_ABORTED_INVALID_METADATA",
            "out_dir": str(out_path),
            "close_id": close_id,
            "recovered": False,
            "recovered_files": [],
            "errors": bf_errors or ["MISSING_EXPECTED_MANIFEST_SHA256"],
        }

    bundle_dir_str = str(close_record.get("bundle_dir") or "").strip()
    b_dir: Optional[Path] = None
    for cand in (
        *( [Path(bundle_dir_str)] if bundle_dir_str else [] ),
        *( [out_path / ".bundles" / close_id] if close_id else [] ),
    ):
        if cand.is_symlink():
            return {
                "ok": False,
                "status": "RECOVERY_ABORTED_SYMLINK_ARCHIVE",
                "out_dir": str(out_path),
                "bundle_dir": str(cand),
                "close_id": close_id,
                "recovered": False,
                "recovered_files": [],
                "errors": ["SYMLINK_BUNDLE_DIR_REJECTED"],
            }
        if cand.is_dir():
            b_dir = cand
            break

    if b_dir is None:
        return {
            "ok": False,
            "status": "RECOVERY_FAILED_ARCHIVE_MISSING",
            "out_dir": str(out_path),
            "bundle_dir": bundle_dir_str,
            "close_id": close_id,
            "recovered": False,
            "recovered_files": [],
            "errors": ["IMMUTABLE_BUNDLE_ARCHIVE_MISSING"],
        }

    # Step 1: Cryptographically verify the immutable archive BEFORE touching any file in `out_path`!
    _, b_miss, b_corr, b_errs = _verify_bundle_directory(
        b_dir,
        expected_manifest_sha=expected_manifest_sha,
        expected_files=expected_files,
        check_manifest_entries=True,
    )
    if b_miss or b_corr or b_errs:
        return {
            "ok": False,
            "status": "RECOVERY_ABORTED_ARCHIVE_CORRUPTED",
            "out_dir": str(out_path),
            "bundle_dir": str(b_dir),
            "close_id": close_id,
            "recovered": False,
            "recovered_files": [],
            "bundle_missing_files": sorted(set(b_miss)),
            "bundle_corrupted_files": sorted(set(b_corr)),
            "errors": b_errs or ["ARCHIVE_INTEGRITY_FAILED"],
        }

    if out_path.is_symlink():
        raise PermissionError(f"SYMLINK_OUTPUT_REJECTED: {out_path}")
    out_path.mkdir(parents=True, exist_ok=True)

    # Step 2: Atomically restore every missing or mismatched top-level convenience file from verified archive bytes!
    recovered_files: List[str] = []
    restore_map: Dict[str, str] = {fn: sha for fn, (sha, _) in expected_files.items()}
    restore_map["publication_manifest.json"] = expected_manifest_sha
    for fname, exp_sha in sorted(restore_map.items()):
        dst = out_path / fname
        if dst.is_symlink():
            raise PermissionError(f"SYMLINK_OUTPUT_REJECTED: {dst}")
        needs_restore = True
        if dst.is_file():
            try:
                if hashlib.sha256(_safe_read_bytes(dst)).hexdigest() == exp_sha:
                    needs_restore = False
            except (OSError, ValueError):
                needs_restore = True
        if needs_restore:
            src_bytes = _safe_read_bytes(b_dir / fname)
            if hashlib.sha256(src_bytes).hexdigest() != exp_sha:
                raise RuntimeError(f"ARCHIVE_TOCTOU_SHA_MISMATCH: {fname}")
            _write_bytes_0600(dst, src_bytes)
            recovered_files.append(fname)
    if recovered_files:
        _fsync_dir(out_path)

    # Step 3: Full fail-closed post-recovery verification!
    ver = verify_published_period_bundle(out_path, close_record)
    ver["recovered"] = bool(ver["ok"])
    ver["recovered_files"] = sorted(recovered_files)
    return ver


def _load_holdout_oracle_envelope(
    oracle_envelope: Optional[Union[Dict[str, Any], Path, str]],
    *,
    sanitize_for_chat: bool = False,
) -> Dict[str, Any]:
    """Load owner-signed holdout oracle envelope from dict, JSON string, or file path (fail-closed)."""
    if oracle_envelope is None:
        raise PermissionError(
            "HOLDOUT_ORACLE_SEAL_REQUIRED: an owner-signed `holdout_oracle_envelope` is mandatory for blind Holdout verification."
        )
    if isinstance(oracle_envelope, dict):
        if not oracle_envelope:
            raise PermissionError("HOLDOUT_ORACLE_SEAL_REQUIRED: empty holdout oracle envelope.")
        return copy.deepcopy(oracle_envelope)
    if isinstance(oracle_envelope, str):
        raw_s = oracle_envelope.strip()
        if not raw_s:
            raise PermissionError("HOLDOUT_ORACLE_SEAL_REQUIRED: empty holdout oracle envelope.")
        if raw_s.startswith("{"):
            try:
                parsed = json.loads(raw_s)
            except json.JSONDecodeError as exc:
                raise PermissionError(f"HOLDOUT_ORACLE_SEAL_REQUIRED: invalid oracle JSON: {exc}") from exc
            if not isinstance(parsed, dict) or not parsed:
                raise PermissionError("HOLDOUT_ORACLE_SEAL_REQUIRED: oracle JSON must be a non-empty object.")
            return parsed
        p_env = Path(raw_s)
    elif isinstance(oracle_envelope, Path):
        p_env = oracle_envelope
    else:
        raise PermissionError("HOLDOUT_ORACLE_SEAL_REQUIRED: expected dict or Path for holdout_oracle_envelope.")

    if p_env.is_symlink():
        raise PermissionError(f"HOLDOUT_ORACLE_SEAL_REQUIRED: SYMLINK_REJECTED: {_err_path(p_env, sanitize_for_chat)}")
    for anc in p_env.parents:
        if str(anc) in ("/", "/var", "/tmp", "/etc"):
            continue
        if anc.is_symlink():
            raise PermissionError(f"HOLDOUT_ORACLE_SEAL_REQUIRED: SYMLINK_REJECTED: {_err_path(p_env, sanitize_for_chat)}")
    if not p_env.is_file():
        raise PermissionError(
            f"HOLDOUT_ORACLE_SEAL_REQUIRED: oracle envelope file not found: {_err_path(p_env, sanitize_for_chat)}"
        )
    try:
        parsed = json.loads(_safe_read_bytes(p_env).decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise PermissionError(f"HOLDOUT_ORACLE_SEAL_REQUIRED: unreadable oracle envelope: {exc}") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise PermissionError("HOLDOUT_ORACLE_SEAL_REQUIRED: oracle envelope must be a non-empty JSON object.")
    return parsed


def verify_holdout_period(
    root: Path,
    name: str,
    *,
    inputs: Dict[str, Path],
    expected_file: Path,
    out_dir: Path,
    period: str,
    locale_number_format: Optional[str] = None,
    holdout_oracle_envelope: Optional[Union[Dict[str, Any], Path, str]] = None,
    owner_public_key_path: Optional[Path] = None,
    owner_public_key_hex: Optional[str] = None,
    owner_key_path: Optional[Path] = None,
    expected_rejected_keys: Optional[Sequence[str]] = None,
    expected_rejection_reasons: Optional[Dict[str, str]] = None,
    expected_matched_secondary_pairs: Optional[Dict[str, str]] = None,
    currency_column: Optional[str] = None,
    sanitize_for_chat: bool = False,
) -> Dict[str, Any]:
    """Blind cross-period Holdout verifier: owner-sealed oracle, single-read byte snapshots, anti-training-replay, anti-contamination, XLSX formula audit, unconditional rejects/reasons/pairs & effective-rules binding!"""
    wf_dir = _resolve_workflow_dir(root, name)
    meta = _read_json(wf_dir / "workflow.json")
    if not meta:
        raise FileNotFoundError(f"WORKFLOW_NOT_FOUND: {_err_path(wf_dir, sanitize_for_chat)}")

    # Fail-closed: owner-signed Holdout oracle envelope is MANDATORY!
    oracle_env = _load_holdout_oracle_envelope(holdout_oracle_envelope, sanitize_for_chat=sanitize_for_chat)

    bp_sha = str(meta.get("confirmed_blueprint_sha256") or "")
    eff_locale = _resolve_effective_locale(locale_number_format, meta)
    eff_rules_sha = compute_effective_rules_sha256(wf_dir, effective_locale=eff_locale)
    ledger = _open_verify_ledger(
        wf_dir / "vault" / "approvals.sqlite",
        owner_public_key_path=owner_public_key_path,
        owner_public_key_hex=owner_public_key_hex,
        owner_key_path=owner_key_path,
    )

    filter_rules = _read_json(wf_dir / "rules" / "filter_rules.json", [])
    fy_start: Optional[int] = None
    for r in filter_rules:
        if isinstance(r, dict) and r.get("enabled", True) and r.get("type") == "period_window":
            if r.get("fiscal_year_start_month") is not None:
                fy_start = int(r["fiscal_year_start_month"])
                break

    period_clean = str(period).strip()
    d_start, d_end = resolve_period_bounds(period_clean, fiscal_year_start_month=fy_start)
    period_bounds = f"{d_start.isoformat()}..{d_end.isoformat()}"

    # Single-read byte snapshot of EVERY holdout input AND expected_file (caller's files opened EXACTLY ONCE!)
    holdout_input_digests: Dict[str, str] = {}
    input_snapshots: Dict[str, Tuple[str, bytes, str]] = {}
    for sname, spath in sorted(inputs.items()):
        p_in = Path(spath)
        if p_in.is_symlink():
            raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(p_in, sanitize_for_chat)}")
        for anc in p_in.parents:
            if str(anc) in ("/", "/var", "/tmp", "/etc"):
                continue
            if anc.is_symlink():
                raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(p_in, sanitize_for_chat)}")
        if not p_in.is_file():
            raise FileNotFoundError(f"INPUT_FILE_NOT_FOUND: {_err_path(p_in, sanitize_for_chat)}")
        _, _, _, file_sha, raw_bytes = read_records_with_sha256(p_in)
        if hashlib.sha256(raw_bytes).hexdigest() != file_sha:
            raise RuntimeError(f"SNAPSHOT_DIGEST_MISMATCH: {_err_path(p_in, sanitize_for_chat)}")
        holdout_input_digests[str(sname)] = file_sha
        input_snapshots[str(sname)] = (p_in.name, raw_bytes, file_sha)

    exp_path = Path(expected_file)
    if exp_path.is_symlink():
        raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(exp_path, sanitize_for_chat)}")
    for anc in exp_path.parents:
        if str(anc) in ("/", "/var", "/tmp", "/etc"):
            continue
        if anc.is_symlink():
            raise ValueError(f"SYMLINK_INPUT_REJECTED: {_err_path(exp_path, sanitize_for_chat)}")
    if not exp_path.is_file():
        raise FileNotFoundError(f"EXPECTED_FILE_NOT_FOUND: {_err_path(exp_path, sanitize_for_chat)}")
    _, exp_rows, _, exp_sha, exp_raw_bytes = read_records_with_sha256(exp_path)
    if hashlib.sha256(exp_raw_bytes).hexdigest() != exp_sha:
        raise RuntimeError(f"SNAPSHOT_DIGEST_MISMATCH: {_err_path(exp_path, sanitize_for_chat)}")

    # Cryptographically verify owner-sealed Holdout oracle envelope against exact expected_file & input SHA-256s!
    try:
        oracle_ver = ledger.verify_sealed_holdout_oracle(
            oracle_env,
            expected_workflow=wf_dir.name,
            expected_period=period_clean,
            expected_period_bounds=period_bounds,
            actual_expected_file_sha256=exp_sha,
            actual_inputs_sha256=holdout_input_digests,
        )
    except (PermissionError, ValueError) as exc:
        raise PermissionError(f"HOLDOUT_ORACLE_SEAL_REQUIRED: {exc}") from exc
    if not isinstance(oracle_ver, dict) or not oracle_ver.get("ok"):
        status_msg = str((oracle_ver or {}).get("status") or (oracle_ver or {}).get("error") or "INVALID_ORACLE")
        detail_msg = str((oracle_ver or {}).get("message") or "Owner-sealed holdout oracle verification failed.")
        raise PermissionError(f"HOLDOUT_ORACLE_SEAL_REQUIRED: {status_msg}: {detail_msg}")

    oracle_manifest = (
        oracle_ver.get("manifest")
        or oracle_ver.get("oracle_manifest")
        or (oracle_env.get("manifest") if isinstance(oracle_env.get("manifest"), dict) else None)
    )
    if not isinstance(oracle_manifest, dict):
        raise PermissionError("HOLDOUT_ORACLE_SEAL_REQUIRED: verified oracle missing canonical manifest object.")

    for req_field, req_type in (
        ("expected_rejected_keys", list),
        ("expected_rejection_reasons", dict),
        ("expected_matched_secondary_pairs", dict),
    ):
        if req_field not in oracle_manifest or not isinstance(oracle_manifest[req_field], req_type):
            raise PermissionError(
                f"HOLDOUT_ORACLE_SEAL_REQUIRED: sealed oracle manifest missing valid '{req_field}'."
            )

    oracle_rej_keys = [str(x).strip() for x in oracle_manifest["expected_rejected_keys"]]
    oracle_rej_reasons = {
        str(k).strip(): str(v).strip()
        for k, v in oracle_manifest["expected_rejection_reasons"].items()
    }
    oracle_matched_pairs = {
        str(k).strip(): str(v).strip()
        for k, v in oracle_manifest["expected_matched_secondary_pairs"].items()
    }

    # Reject any caller attempt to override expectations from the verified sealed oracle!
    if expected_rejected_keys is not None:
        caller_rej_keys = [str(x).strip() for x in expected_rejected_keys]
        if Counter(caller_rej_keys) != Counter(oracle_rej_keys):
            raise PermissionError(
                "HOLDOUT_ORACLE_OVERRIDE_REJECTED: caller expected_rejected_keys differs from owner-sealed oracle."
            )
    if expected_rejection_reasons is not None:
        caller_reasons = {
            str(k).strip(): str(v).strip().upper()
            for k, v in expected_rejection_reasons.items()
        }
        oracle_reasons_up = {k: v.upper() for k, v in oracle_rej_reasons.items()}
        if caller_reasons != oracle_reasons_up:
            raise PermissionError(
                "HOLDOUT_ORACLE_OVERRIDE_REJECTED: caller expected_rejection_reasons differs from owner-sealed oracle."
            )
    if expected_matched_secondary_pairs is not None:
        caller_pairs = {
            str(k).strip(): str(v).strip()
            for k, v in expected_matched_secondary_pairs.items()
        }
        if caller_pairs != oracle_matched_pairs:
            raise PermissionError(
                "HOLDOUT_ORACLE_OVERRIDE_REJECTED: caller expected_matched_secondary_pairs differs from owner-sealed oracle."
            )

    oracle_manifest_json = json.dumps(oracle_manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    oracle_digest = str(
        oracle_ver.get("oracle_digest")
        or hashlib.sha256(oracle_manifest_json.encode("utf-8")).hexdigest()
    ).strip()

    inputs_digest = hashlib.sha256(
        json.dumps(sorted(holdout_input_digests.values()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    # Anti-training-replay gate (P1-6): Holdout MUST NOT overlap training period bounds OR reuse training source bytes!
    bp_path = _find_draft_blueprint_path(wf_dir)
    draft_bp = _read_json(bp_path) if bp_path is not None else None
    if isinstance(draft_bp, dict):
        bp_filters = draft_bp.get("filter_rules") if isinstance(draft_bp.get("filter_rules"), list) else filter_rules
        train_default_period = ""
        train_fy = fy_start
        for r in bp_filters:
            if isinstance(r, dict) and r.get("enabled", True) and r.get("type") == "period_window":
                if r.get("fiscal_year_start_month") is not None and train_fy is None:
                    train_fy = int(r["fiscal_year_start_month"])
                if r.get("default_period"):
                    train_default_period = str(r["default_period"]).strip()
                    break
        if train_default_period:
            t_start, t_end = resolve_period_bounds(train_default_period, fiscal_year_start_month=train_fy)
            train_period_bounds = f"{t_start.isoformat()}..{t_end.isoformat()}"
            if d_start <= t_end and t_start <= d_end:
                return {
                    "ok": False,
                    "status": "HOLDOUT_SAME_AS_TRAINING_DATA",
                    "workflow": wf_dir.name,
                    "period": period_clean,
                    "period_bounds": period_bounds,
                    "blueprint_sha256": bp_sha,
                    "verification_tier": meta.get("verification_tier", "STAGING_REPLAY_ONLY"),
                    "message": (
                        f"Holdout period '{period_clean}' ({period_bounds}) overlaps training period "
                        f"'{train_default_period}' ({train_period_bounds}); supply an independent unseen period."
                    ),
                }
        train_digests = {
            str(v).strip().lower()
            for v in (draft_bp.get("source_file_digests") or {}).values()
            if str(v or "").strip()
        }
        if train_digests:
            if any(d.lower() in train_digests for d in holdout_input_digests.values()) or (
                exp_sha.lower() in train_digests
            ):
                return {
                    "ok": False,
                    "status": "HOLDOUT_SAME_AS_TRAINING_DATA",
                    "workflow": wf_dir.name,
                    "period": period_clean,
                    "period_bounds": period_bounds,
                    "blueprint_sha256": bp_sha,
                    "verification_tier": meta.get("verification_tier", "STAGING_REPLAY_ONLY"),
                    "message": (
                        "Holdout file SHA-256 matches training source file used during discovery; "
                        "blind Holdout requires independent unseen files."
                    ),
                }

    # Canonical Anti-contamination guard: refusing to re-verify on a period/bounds/inputs that FAILED a prior blueprint!
    if bp_sha and ledger.is_holdout_period_contaminated(
        wf_dir.name,
        period_clean,
        bp_sha,
        period_bounds=period_bounds,
        inputs_digest=inputs_digest,
    ):
        raise RuntimeError(
            f"HOLDOUT_PERIOD_CONTAMINATED: period '{period_clean}' ({period_bounds}) already failed on a prior blueprint revision; "
            "you must evaluate on a fresh, unseen holdout period (never tune rules on the same holdout set!)."
        )

    truth = _read_json(wf_dir / "checks" / "truth_gate.json", {})
    tpl = _read_json(wf_dir / "templates" / "template_contract.json", {})
    allow_blank_sum_cols, allow_prec_gt15 = _extract_xlsx_gate_options(tpl, truth)

    # Write immutable verified byte snapshots into private 0700 TemporaryDirectory and pass ONLY those snapshots inward!
    with tempfile.TemporaryDirectory(prefix="kintsugi_holdout_snap_") as snap_dir_str:
        snap_dir = Path(snap_dir_str)
        if os.name == "posix":
            os.chmod(snap_dir, 0o700)

        sealed_inputs: Dict[str, Path] = {}
        for idx, (sname, (orig_name, raw_bytes, file_sha)) in enumerate(sorted(input_snapshots.items())):
            sub_d = snap_dir / f"src_{idx:02d}"
            sub_d.mkdir(mode=0o700)
            if os.name == "posix":
                os.chmod(sub_d, 0o700)
            safe_fname = Path(orig_name).name or f"input_{idx}.dat"
            snap_p = sub_d / safe_fname
            _write_bytes_0600(snap_p, raw_bytes)
            if hashlib.sha256(snap_p.read_bytes()).hexdigest() != file_sha:
                raise RuntimeError(f"SNAPSHOT_WRITE_MISMATCH: {sname}")
            sealed_inputs[sname] = snap_p

        exp_snap_dir = snap_dir / "expected"
        exp_snap_dir.mkdir(mode=0o700)
        if os.name == "posix":
            os.chmod(exp_snap_dir, 0o700)
        exp_snap_path = exp_snap_dir / (exp_path.name or f"expected{exp_path.suffix.lower()}")
        _write_bytes_0600(exp_snap_path, exp_raw_bytes)
        if hashlib.sha256(exp_snap_path.read_bytes()).hexdigest() != exp_sha:
            raise RuntimeError("SNAPSHOT_WRITE_MISMATCH: expected_file")

        run_res = run_workflow(
            root,
            name,
            inputs=sealed_inputs,
            out_dir=out_dir,
            period=period_clean,
            locale_number_format=eff_locale,
            strict_truth_gate=True,
            run_mode="preview",
            owner_public_key_path=owner_public_key_path,
            owner_public_key_hex=owner_public_key_hex,
            owner_key_path=owner_key_path,
        )

        pk = truth.get("output_key_column") or truth.get("source_key_column") or "id"
        # Verify ACTUAL generated XLSX workbook against sealed expected snapshot using LOCKED template_contract headers!
        xlsx_path = Path(run_res["artifacts"]["report_xlsx"])
        act_headers, act_rows, _, _, _ = read_records_with_sha256(xlsx_path)
        _, exp_rows_snap, _, exp_snap_sha, _ = read_records_with_sha256(exp_snap_path)
        if exp_snap_sha != exp_sha:
            raise RuntimeError("SNAPSHOT_VERIFY_MISMATCH: expected_file")

        tpl_headers = list(tpl.get("headers") or truth.get("required_output_columns") or act_headers)
        sum_cols = list(tpl.get("sum_columns") or truth.get("sum_columns") or [])
        cur_col = currency_column or next((c for c in tpl_headers if c.lower() in ("currency", "ccy", "tien_te", "loai_tien")), None)

        gold = verify_against_gold(
            act_rows,
            exp_rows_snap,
            key_column=pk,
            compare_columns=tpl_headers,
            numeric_columns=sum_cols,
            currency_column=cur_col,
            locale_number_format=eff_locale,
            actual_locale="us" if xlsx_path.suffix.lower() == ".xlsx" else eff_locale,
            expected_locale="us" if exp_snap_path.suffix.lower() == ".xlsx" else eff_locale,
        )

    # Check 1 (UNCONDITIONAL): Exact multiset (Counter) rejected-keys verification + keyless reject check!
    actual_rej_details = list(run_res.get("rejected_details") or [])
    actual_rej_list = [str(x).strip() for x in (run_res.get("rejected_keys") or [])]
    expected_rej_counter = dict(Counter(oracle_rej_keys))
    rej_ok = (Counter(actual_rej_list) == Counter(oracle_rej_keys)) and (
        len(actual_rej_details) == len(oracle_rej_keys)
    )

    # Check 2 (UNCONDITIONAL): Exact full-map case-insensitive rule_id match per rejected key (even when `{}`!)
    actual_rule_ids_by_key: Dict[str, List[str]] = {}
    has_keyless_reject = False
    for d in actual_rej_details:
        k = str(d.get("key") or "").strip()
        if not k:
            has_keyless_reject = True
            continue
        actual_rule_ids_by_key.setdefault(k, []).append(str(d.get("rule_id") or "").strip())
    reasons_ok = (not has_keyless_reject) and (
        set(actual_rule_ids_by_key.keys()) == set(oracle_rej_reasons.keys())
    )
    if reasons_ok:
        for k, exp_reason in oracle_rej_reasons.items():
            exp_norm = str(exp_reason or "").strip().upper()
            got_ids = actual_rule_ids_by_key.get(k, [])
            if not exp_norm or not got_ids or not all(rid.strip().upper() == exp_norm for rid in got_ids):
                reasons_ok = False
                break

    # Check 3 (UNCONDITIONAL): Exact full dict equality on matched secondary reconciliation pairs (even when `{}`!)
    actual_pairs = {
        str(k).strip(): str(v).strip()
        for k, v in (run_res.get("matched_secondary_pairs") or {}).items()
    }
    pairs_ok = (oracle_matched_pairs == actual_pairs)

    # Workbook Acceptance Gate: audit exact XLSX sheet, headers, live =SUM(...) ranges & cached totals!
    xlsx_formula_audit = verify_xlsx_sum_formulas(
        xlsx_path,
        sheet_name=str(tpl.get("sheet_name") or ""),
        expected_headers=tpl_headers,
        expected_sum_columns=sum_cols,
        expected_row_count=len(act_rows),
        expected_totals=gold.get("expected_totals") or {},
        locale_number_format="us",
        allow_blank_sum_columns=allow_blank_sum_cols,
        allow_precision_exceeding_excel_15_digits=allow_prec_gt15,
    )
    formulas_ok = bool(xlsx_formula_audit["ok"])

    passed = bool(
        run_res.get("ok") is True
        and gold.get("ok") is True
        and gold.get("status") == "GOLD_MATCH_100"
        and int(gold.get("cells_checked", 0)) > 0
        and int(gold.get("cells_matched", -1)) == int(gold.get("cells_checked", 0))
        and gold.get("totals_match") is True
        and rej_ok
        and reasons_ok
        and pairs_ok
        and formulas_ok
    )

    rec = _record_holdout_receipt(
        ledger,
        workflow=wf_dir.name,
        blueprint_sha256=bp_sha,
        holdout_period=period_clean,
        passed=passed,
        cells_matched=int(gold.get("cells_matched", 0)),
        cells_checked=int(gold.get("cells_checked", 0)),
        summary={
            "truth_gate_ok": bool(run_res.get("ok")),
            "gold_status": gold.get("status"),
            "totals_match": bool(gold.get("totals_match", False)),
            "actual_totals": gold.get("actual_totals", {}),
            "expected_totals": gold.get("expected_totals", {}),
            "totals_by_currency": gold.get("totals_by_currency", {}),
            "rejected_keys_match": rej_ok,
            "rejection_reasons_match": reasons_ok,
            "matched_pairs_match": pairs_ok,
            "xlsx_formulas_verified": formulas_ok,
            "period_bounds": period_bounds,
            "inputs_digest": inputs_digest,
            "oracle_digest": oracle_digest,
            "oracle_verified": True,
            "effective_rules_sha256": eff_rules_sha,
        },
        period_bounds=period_bounds,
        inputs_digest=inputs_digest,
        oracle_digest=oracle_digest,
        oracle_verified=True,
        effective_rules_sha256=eff_rules_sha,
        oracle_manifest_json=oracle_manifest_json,
    )

    out_payload: Dict[str, Any] = {
        "ok": passed,
        "status": "HOLDOUT_PASSED_READY_FOR_PRODUCTION_APPROVAL" if passed else "HOLDOUT_MISMATCH",
        "workflow": wf_dir.name,
        "period": period_clean,
        "period_bounds": period_bounds,
        "blueprint_sha256": bp_sha,
        "effective_rules_sha256": eff_rules_sha,
        "oracle_digest": oracle_digest,
        "oracle_verified": True,
        "verification_tier": meta.get("verification_tier", "STAGING_REPLAY_ONLY"),
        "holdout_receipt": rec,
        "rejected_keys_match": rej_ok,
        "rejection_reasons_match": reasons_ok,
        "matched_pairs_match": pairs_ok,
        "xlsx_formulas_verified": formulas_ok,
        "xlsx_formula_audit": xlsx_formula_audit,
        "actual_rejected_counts": dict(Counter(actual_rej_list)),
        "expected_rejected_counts": expected_rej_counter,
        "gold_comparison": gold,
        "run_summary": run_res,
    }
    if sanitize_for_chat:
        out_payload.pop("actual_rejected_counts", None)
        out_payload.pop("expected_rejected_counts", None)
        out_payload["xlsx_formula_audit"] = {
            "ok": bool(xlsx_formula_audit["ok"]),
            "error_count": len(xlsx_formula_audit.get("errors") or []),
        }
        out_payload["run_summary"] = {
            "ok": run_res["ok"],
            "accepted_rows": run_res["accepted_rows"],
            "rejected_rows": run_res["rejected_rows"],
            "run_digest": run_res["run_digest"],
        }
        out_payload["gold_comparison"] = {
            "ok": gold["ok"],
            "status": gold["status"],
            "cells_matched": gold["cells_matched"],
            "cells_checked": gold["cells_checked"],
            "totals_match": gold["totals_match"],
        }
    return out_payload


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
                "verification_tier": meta.get("verification_tier", "DRAFT"),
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
    meta = _read_json(wf_dir / "workflow.json", {})
    truth = _read_json(wf_dir / "checks" / "truth_gate.json", {})
    tpl = _read_json(wf_dir / "templates" / "template_contract.json", {})
    pk = key_column or truth.get("output_key_column") or truth.get("source_key_column") or "id"
    _, act_rows, _ = read_records(Path(actual_file))
    exp_headers, exp_rows, _ = read_records(Path(expected_file))
    num_cols = list(tpl.get("sum_columns") or truth.get("sum_columns") or [])
    compare_cols = [c for c in exp_headers if not c.startswith("_")] or list(tpl.get("headers") or [])
    wf_locale = str(meta.get("locale_number_format") or "auto")
    return verify_against_gold(
        act_rows,
        exp_rows,
        key_column=pk,
        compare_columns=compare_cols,
        numeric_columns=num_cols,
        locale_number_format=wf_locale,
        actual_locale="us" if Path(actual_file).suffix.lower() == ".xlsx" else wf_locale,
        expected_locale="us" if Path(expected_file).suffix.lower() == ".xlsx" else wf_locale,
    )
