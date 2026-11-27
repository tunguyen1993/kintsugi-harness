"""Trusted Local Zero-CLI Companion Client (Strict Local Dropzone, Session Resume & HMAC Human Approval).

Provides a real, offline local client layer sitting between an end-user UI and Kintsugi's 5 MCP tools:
  1. Strict Local Dropzone Isolation: ONLY accepts regular local files inside `dropzone_root`
     (rejects remote URLs, symlinks, and path escapes — raw files NEVER touch cloud chat uploads!).
  2. Persistent Multi-Turn Session State (SQLite `0600`): remembers the active workflow, dropped files,
     and pending questions across turns (e.g. drop invoices -> halted asking for bank statement in
     Vietnamese -> user drops bank statement -> resumes the exact same session seamlessly!).
  3. Authenticated Human Approval Control: reads local `0600` `.owner_approval.key` ONLY when the
     local authenticated user triggers explicit `confirm_workflow_ui()` / `finalize_period_ui()`,
     minting the single-use HMAC token bound to `(challenge_id, digest, export_mode, period)`.
  4. Separate Authorized Download Channels:
       - `download_internal_report(...)`: requires authenticated owner role; returns local `0600` `.xlsx`.
       - `download_shareable_zip(...)`: returns clean allowlisted `.kintsugi-workflow.zip` (0 PII).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import re
import sqlite3
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kintsugi.workflow_base.approval_ledger import ApprovalLedger, _ensure_private_vault_dir
from kintsugi.workflow_base.discovery import confirm_and_package_blueprint, customize_blueprint
from kintsugi.workflow_base.engine import resolve_period_bounds
from kintsugi.workflow_base.intake import assess_workflow_intake, workflow_onboarding_guide
from kintsugi.workflow_base.media_bridge import (
    apply_ocr_human_edits,
    export_verified_ocr_csv,
    extract_document_local,
    ocr_result_to_staging_rows,
    stage_ocr_table,
)
from kintsugi.workflow_base.store import (
    _resolve_workflow_dir,
    run_workflow,
    verify_holdout_period,
)


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_period_tag(period: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", str(period or "").strip()).strip("_")
    return f"_{cleaned}" if cleaned else ""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_fiscal_year_start_month(wf_dir: Path) -> Optional[int]:
    for rules_path, is_list in (
        (wf_dir / "rules" / "filter_rules.json", True),
        (wf_dir / "rules.json", False),
    ):
        if not rules_path.is_file() or rules_path.is_symlink():
            continue
        try:
            rules_obj = json.loads(rules_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        rules_list = (
            rules_obj
            if is_list
            else (rules_obj.get("filter_rules") if isinstance(rules_obj, dict) else [])
        )
        if not isinstance(rules_list, list):
            continue
        for r in rules_list:
            if (
                isinstance(r, dict)
                and r.get("enabled", True)
                and r.get("type") == "period_window"
                and r.get("fiscal_year_start_month") is not None
            ):
                try:
                    return int(r["fiscal_year_start_month"])
                except (TypeError, ValueError):
                    return None
    return None


class LocalWorkflowCompanion:
    """Trusted local desktop/companion controller for zero-CLI end-users."""

    def __init__(
        self,
        *,
        workflows_root: Path,
        dropzone_root: Path,
        authenticated_user: str,
        allowed_approvers: Optional[Sequence[str]] = None,
        language: str = "vi",
        owner_key_path: Optional[Path] = None,
    ) -> None:
        self.workflows_root = Path(workflows_root).resolve()
        self.dropzone_root = Path(dropzone_root).resolve()
        self.workflows_root.mkdir(parents=True, exist_ok=True)
        self.dropzone_root.mkdir(parents=True, exist_ok=True)
        self.authenticated_user = str(authenticated_user or "").strip()
        if not self.authenticated_user:
            raise PermissionError("AUTHENTICATED_LOCAL_USER_REQUIRED")
        self.allowed_approvers = (
            [str(a).strip() for a in allowed_approvers if str(a).strip()]
            if allowed_approvers is not None
            else [self.authenticated_user]
        )
        self.language = "en" if str(language or "").lower().startswith("en") else "vi"
        if owner_key_path is not None:
            raw_kp = Path(owner_key_path)
            if raw_kp.is_symlink():
                raise PermissionError(f"SYMLINK_OWNER_KEY_REJECTED: {raw_kp.name}")
            self.owner_key_path: Optional[Path] = raw_kp.resolve()
        else:
            self.owner_key_path = None
        state_dir = self.workflows_root / ".companion_state"
        _ensure_private_vault_dir(state_dir)
        self._db_path = state_dir / "sessions.sqlite"
        self._init_sessions_db()

    def _init_sessions_db(self) -> None:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_sessions (
                    session_id TEXT PRIMARY KEY,
                    workflow_name TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    files_json TEXT NOT NULL,
                    last_status TEXT NOT NULL,
                    last_blueprint_sha256 TEXT NOT NULL DEFAULT '',
                    last_challenge_id TEXT NOT NULL DEFAULT '',
                    updated_utc TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()
        if os.name == "posix" and self._db_path.exists():
            os.chmod(self._db_path, 0o600)

    def _validate_local_dropzone_file(self, raw_path: Path | str) -> Path:
        s = str(raw_path or "").strip()
        if s.startswith(("http://", "https://", "s3://", "gs://", "ftp://")):
            raise PermissionError(f"CLOUD_UPLOAD_URL_REJECTED_USE_LOCAL_DROPZONE: {s}")
        p = Path(s)
        if p.is_symlink():
            raise PermissionError(f"SYMLINK_DROPZONE_FILE_REJECTED: {p.name}")
        rp = p.resolve()
        if not rp.is_relative_to(self.dropzone_root):
            raise PermissionError(f"PATH_OUTSIDE_LOCAL_DROPZONE: {p.name}")
        if not rp.is_file():
            raise FileNotFoundError(f"LOCAL_DROPZONE_FILE_NOT_FOUND: {p.name}")
        return rp

    def _save_session(
        self,
        session_id: str,
        workflow_name: str,
        domain: str,
        files: Sequence[Path],
        last_status: str,
        blueprint_sha: str = "",
        challenge_id: str = "",
    ) -> None:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        try:
            conn.execute(
                """
                INSERT INTO chat_sessions (
                    session_id, workflow_name, domain, files_json, last_status,
                    last_blueprint_sha256, last_challenge_id, updated_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    files_json = excluded.files_json,
                    last_status = excluded.last_status,
                    last_blueprint_sha256 = excluded.last_blueprint_sha256,
                    last_challenge_id = excluded.last_challenge_id,
                    updated_utc = excluded.updated_utc
                """,
                (
                    session_id,
                    workflow_name,
                    domain,
                    json.dumps([str(p) for p in files]),
                    last_status,
                    blueprint_sha,
                    challenge_id,
                    _utc_now(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _load_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute("SELECT * FROM chat_sessions WHERE session_id = ?", (session_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def ask_how_to_start(self, *, industry: str = "accounting") -> Dict[str, Any]:
        return workflow_onboarding_guide(industry=industry, language=self.language)

    def drop_files_and_check(
        self,
        *,
        session_id: str,
        workflow_name: str,
        dropped_files: Sequence[Path | str],
        domain: str = "accounting",
        scale_money: bool = True,
        locale_number_format: str = "auto",
        ignore_media_files: bool = False,
        ignore_aux_files: bool = False,
    ) -> Dict[str, Any]:
        """Add local dropzone files into persistent session and run fail-closed intake check."""
        prev = self._load_session(session_id)
        if prev and prev["workflow_name"] != workflow_name:
            raise PermissionError(
                f"SESSION_WORKFLOW_MISMATCH: session '{session_id}' belongs to '{prev['workflow_name']}', not '{workflow_name}'"
            )
        existing_paths: List[Path] = [Path(x) for x in json.loads(prev["files_json"])] if prev else []
        for raw_f in dropped_files:
            vp = self._validate_local_dropzone_file(raw_f)
            if vp not in existing_paths:
                existing_paths.append(vp)

        res = assess_workflow_intake(
            self.workflows_root,
            workflow_name,
            files=existing_paths,
            domain=domain,
            scale_money=scale_money,
            locale_number_format=locale_number_format,
            ignore_media_files=ignore_media_files,
            ignore_aux_files=ignore_aux_files,
            language=self.language,
        )
        bp_sha = str(res.get("blueprint_sha256") or "")
        self._save_session(
            session_id,
            workflow_name,
            domain,
            existing_paths,
            str(res.get("status") or ""),
            blueprint_sha=bp_sha,
        )
        return {
            "session_id": session_id,
            "local_dropzone_only": True,
            "files_in_session": [p.name for p in existing_paths],
            "intake_result": res,
        }

    def customize_workflow_ui(
        self,
        *,
        session_id: str,
        workflow_name: str,
        **customize_kwargs: Any,
    ) -> Dict[str, Any]:
        """Customize the draft blueprint inside a bound session and refresh `last_blueprint_sha256`."""
        sess = self._load_session(session_id)
        if sess and sess["workflow_name"] != workflow_name:
            raise PermissionError(
                f"SESSION_WORKFLOW_MISMATCH: session '{session_id}' belongs to '{sess['workflow_name']}', not '{workflow_name}'"
            )
        res = customize_blueprint(self.workflows_root, workflow_name, **customize_kwargs)
        bp_sha = str(res.get("blueprint_sha256") or "")
        existing_files = [Path(x) for x in json.loads(sess["files_json"])] if sess else []
        domain = str(sess["domain"]) if sess else "general"
        self._save_session(
            session_id,
            workflow_name,
            domain,
            existing_files,
            str(res.get("status") or "AWAITING_USER_CONFIRMATION"),
            blueprint_sha=bp_sha,
        )
        return res

    def confirm_workflow_ui(
        self,
        *,
        session_id: str,
        workflow_name: str,
        export_mode: str = "staging_replay",
        package: bool = False,
        out_zip: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Trusted local UI button ('Xác nhận bản này'): issues & HMAC-signs human approval token."""
        sess = self._load_session(session_id)
        if sess and sess["workflow_name"] != workflow_name:
            raise PermissionError(
                f"SESSION_WORKFLOW_MISMATCH: session '{session_id}' belongs to '{sess['workflow_name']}', not '{workflow_name}'"
            )
        if not sess or not sess.get("last_blueprint_sha256"):
            raise RuntimeError("NO_REVIEWED_DRAFT_IN_SESSION")
        bp_sha = str(sess["last_blueprint_sha256"])
        wf_dir = _resolve_workflow_dir(self.workflows_root, workflow_name)
        ledger = ApprovalLedger(wf_dir / "vault" / "approvals.sqlite", key_path=self.owner_key_path)
        chg = ledger.issue_challenge(
            workflow=wf_dir.name,
            scope="blueprint_confirm",
            target_digest=bp_sha,
            export_mode=export_mode,
        )
        tok = ledger.sign_human_approval(
            challenge_id=chg["challenge_id"],
            approved_by=self.authenticated_user,
        )
        res = confirm_and_package_blueprint(
            self.workflows_root,
            workflow_name,
            approved=True,
            expected_blueprint_sha256=bp_sha,
            export_mode=export_mode,
            approved_by=self.authenticated_user,
            allowed_approvers=self.allowed_approvers,
            challenge_id=chg["challenge_id"],
            approval_token=tok,
            package=package,
            out_zip=out_zip,
            owner_key_path=self.owner_key_path,
        )
        self._save_session(
            session_id,
            workflow_name,
            str(sess["domain"]),
            [Path(x) for x in json.loads(sess["files_json"])],
            str(res.get("status") or ""),
            blueprint_sha=bp_sha,
            challenge_id=chg["challenge_id"],
        )
        return res

    def run_holdout_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Path | str],
        expected_file: Path | str,
        out_dir: Path,
        period: str,
        expected_rejected_keys: Sequence[str],
        expected_rejection_reasons: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        safe_inputs = {k: self._validate_local_dropzone_file(v) for k, v in inputs.items()}
        safe_exp = self._validate_local_dropzone_file(expected_file)
        return verify_holdout_period(
            self.workflows_root,
            workflow_name,
            inputs=safe_inputs,
            expected_file=safe_exp,
            out_dir=out_dir,
            period=period,
            expected_rejected_keys=expected_rejected_keys,
            expected_rejection_reasons=expected_rejection_reasons,
        )

    def preview_period_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Path | str],
        out_dir: Path,
        period: str,
    ) -> Dict[str, Any]:
        """Phase 1 of period close: run local preview strictly from dropzone inputs and emit `run_digest` + challenge."""
        safe_inputs = {k: self._validate_local_dropzone_file(v) for k, v in inputs.items()}
        return run_workflow(
            self.workflows_root,
            workflow_name,
            inputs=safe_inputs,
            out_dir=out_dir,
            period=period,
            run_mode="preview",
            strict_truth_gate=True,
            owner_key_path=self.owner_key_path,
        )

    def finalize_period_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Path | str],
        out_dir: Path,
        period: str,
        preview_run_digest: str,
        challenge_id: str,
    ) -> Dict[str, Any]:
        """Phase 2 of period close: HMAC-sign human-reviewed `(challenge_id, preview_run_digest)` and run `finalize`."""
        safe_inputs = {k: self._validate_local_dropzone_file(v) for k, v in inputs.items()}
        chg_id = str(challenge_id or "").strip()
        run_digest = str(preview_run_digest or "").strip()
        if not chg_id or not run_digest:
            raise ValueError("PREVIEW_CHALLENGE_AND_DIGEST_REQUIRED")
        wf_dir = _resolve_workflow_dir(self.workflows_root, workflow_name)
        ledger = ApprovalLedger(wf_dir / "vault" / "approvals.sqlite", key_path=self.owner_key_path)
        tok = ledger.sign_human_approval(challenge_id=chg_id, approved_by=self.authenticated_user)
        return run_workflow(
            self.workflows_root,
            workflow_name,
            inputs=safe_inputs,
            out_dir=out_dir,
            period=period,
            run_mode="finalize",
            expected_run_digest=run_digest,
            challenge_id=chg_id,
            approval_token=tok,
            approved_by=self.authenticated_user,
            allowed_approvers=self.allowed_approvers,
            strict_truth_gate=True,
            owner_key_path=self.owner_key_path,
        )

    def preview_and_finalize_period_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Path | str],
        out_dir: Path,
        period: str,
        user_clicked_finalize: bool = True,
    ) -> Dict[str, Any]:
        """Two-phase period close: (1) local preview + run_digest, (2) human HMAC sign -> FINALIZED."""
        raw_period = str(period or "").strip()
        if user_clicked_finalize and raw_period:
            wf_dir = _resolve_workflow_dir(self.workflows_root, workflow_name)
            ledger_path = wf_dir / "vault" / "approvals.sqlite"
            if ledger_path.is_file():
                fy_start = _load_fiscal_year_start_month(wf_dir)
                p_bounds = ""
                try:
                    d_start, d_end = resolve_period_bounds(
                        raw_period, fiscal_year_start_month=fy_start
                    )
                    p_bounds = f"{d_start.isoformat()}..{d_end.isoformat()}"
                except ValueError:
                    p_bounds = ""
                ledger = ApprovalLedger(ledger_path, key_path=self.owner_key_path)
                active_close = ledger.get_active_period_close(
                    wf_dir.name,
                    raw_period,
                    period_bounds=p_bounds,
                )
                if active_close is not None:
                    out_root = Path(out_dir)
                    target_xlsx = out_root / f"{wf_dir.name}{_sanitize_period_tag(raw_period)}_report.xlsx"
                    active_tag = _sanitize_period_tag(str(active_close.get("period") or ""))
                    active_xlsx = out_root / f"{wf_dir.name}{active_tag}_report.xlsx"
                    if target_xlsx.is_file() or active_xlsx.is_file():
                        raise PermissionError(
                            "PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED: cannot overwrite already-finalized "
                            "period workbook in out_dir without reopening first."
                        )
        preview = self.preview_period_ui(
            workflow_name=workflow_name,
            inputs=inputs,
            out_dir=out_dir,
            period=period,
        )
        if not user_clicked_finalize:
            return {"stage": "PREVIEW_ONLY", "preview": preview}
        chg_id = str(preview["period_close_challenge"]["challenge_id"])
        run_digest = str(preview["run_digest"])
        final = self.finalize_period_ui(
            workflow_name=workflow_name,
            inputs=inputs,
            out_dir=out_dir,
            period=period,
            preview_run_digest=run_digest,
            challenge_id=chg_id,
        )
        return {"stage": "FINALIZED_FOR_BOOK_CLOSING", "preview_run_digest": run_digest, "final": final}

    def ingest_ocr_document_ui(
        self,
        *,
        file_path: Path | str,
        min_confidence: Decimal = Decimal("0.95"),
        field_min_confidences: Optional[Dict[str, Decimal]] = None,
        equation: Optional[Tuple[Sequence[str], str]] = (("subtotal", "vat"), "total"),
        required_fields: Sequence[str] = ("invoice_no", "subtotal", "vat", "total"),
        duplicate_key_column: Optional[str] = "invoice_no",
        locale_number_format: str = "auto",
        max_pages: int = 50,
    ) -> Dict[str, Any]:
        """Read a local dropzone PDF/image strictly offline and stage verifiable OCR rows."""
        vp = self._validate_local_dropzone_file(file_path)
        extracted = extract_document_local(vp, max_pages=max_pages)
        rows = ocr_result_to_staging_rows(extracted, required_fields=required_fields)
        staged = stage_ocr_table(
            rows,
            source_file=str(vp),
            engine=str(extracted.get("engine") or "local_ocr"),
            min_confidence=min_confidence,
            field_min_confidences=field_min_confidences,
            equation=equation,
            required_fields=required_fields,
            duplicate_key_column=duplicate_key_column,
            locale_number_format=locale_number_format,
        )
        return {
            "ok": bool(extracted.get("ok") and staged.get("ok")),
            "file": vp.name,
            "extraction": extracted,
            "staged": staged,
        }

    def apply_ocr_edits_and_export_ui(
        self,
        *,
        staged: Dict[str, Any],
        row_edits: Dict[str, Dict[str, Any]],
        out_csv: Path | str,
        confirm_unchanged_fields: Optional[Dict[str, Sequence[str]]] = None,
        mode_0600: bool = True,
    ) -> Dict[str, Any]:
        """Apply authenticated human OCR edits and export a verified `0600` CSV inside `dropzone_root`."""
        out_raw = Path(out_csv)
        if out_raw.is_symlink():
            raise PermissionError(f"SYMLINK_DROPZONE_FILE_REJECTED: {out_raw.name}")
        out_res = out_raw.resolve()
        if not out_res.is_relative_to(self.dropzone_root):
            raise PermissionError(f"PATH_OUTSIDE_LOCAL_DROPZONE: {out_raw.name}")
        if row_edits or confirm_unchanged_fields or not staged.get("can_export"):
            updated = apply_ocr_human_edits(
                staged,
                row_edits,
                edited_by=self.authenticated_user,
                confirm_unchanged_fields=confirm_unchanged_fields,
            )
        else:
            updated = staged
        if not updated.get("can_export"):
            return {
                "ok": False,
                "status": str(updated.get("status") or "NEEDS_OCR_HUMAN_CHECK"),
                "staged": updated,
                "export": None,
            }
        exp = export_verified_ocr_csv(updated, out_res, mode_0600=mode_0600)
        return {
            "ok": True,
            "status": "OCR_EDITED_AND_EXPORTED",
            "staged": updated,
            "export": exp,
        }

    def download_artifact(
        self,
        *,
        kind: str,
        workflow_name: str,
        run_out_dir: Optional[Path] = None,
        period: str = "",
        requester: Optional[str] = None,
        allow_preview: bool = False,
    ) -> Path:
        """Role-gated & SHA-256-verified download separating private internal report (`0600`) from shareable `.zip`."""
        req = str(self.authenticated_user if requester is None else requester).strip()
        wf_dir = _resolve_workflow_dir(self.workflows_root, workflow_name)
        ledger_path = wf_dir / "vault" / "approvals.sqlite"

        if kind == "shareable_zip":
            zp = wf_dir.parent / f"{wf_dir.name}.kintsugi-workflow.zip"
            if zp.is_symlink():
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: symlink rejected ({zp.name})")
            zp_res = zp.resolve()
            if not zp_res.is_relative_to(self.workflows_root):
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: {zp.name}")
            if not ledger_path.is_file():
                raise PermissionError(
                    f"SHAREABLE_ZIP_UNVERIFIED_OR_NO_RECEIPT: approval ledger missing for '{wf_dir.name}'"
                )
            ledger = ApprovalLedger(ledger_path, key_path=self.owner_key_path)
            wf_json_path = wf_dir / "workflow.json"
            wf_meta: Dict[str, Any] = {}
            if wf_json_path.is_file() and not wf_json_path.is_symlink():
                try:
                    loaded_meta = json.loads(wf_json_path.read_text(encoding="utf-8"))
                    if isinstance(loaded_meta, dict):
                        wf_meta = loaded_meta
                except (OSError, json.JSONDecodeError):
                    wf_meta = {}
            conf_sha = str(wf_meta.get("confirmed_blueprint_sha256") or "").strip()
            exp_mode_meta = str(wf_meta.get("export_mode") or "").strip() or None
            if conf_sha:
                latest = (
                    (
                        ledger.latest_approval_for_blueprint(wf_dir.name, conf_sha, export_mode=exp_mode_meta)
                        if exp_mode_meta
                        else None
                    )
                    or ledger.latest_approval_for_blueprint(wf_dir.name, conf_sha)
                )
            else:
                latest = ledger.latest_approval(wf_dir.name)
            tier = str((latest or {}).get("verification_tier") or "").strip()
            expected_zip_sha = str((latest or {}).get("zip_sha256") or "").strip()
            if (
                latest is None
                or tier not in ("PRODUCTION_VERIFIED", "UNVERIFIED_TEMPLATE_ONLY")
                or not expected_zip_sha
            ):
                raise PermissionError(
                    f"SHAREABLE_ZIP_UNVERIFIED_OR_NO_RECEIPT: workflow '{wf_dir.name}' lacks verified release receipt "
                    f"(tier={tier!r}, has_zip_sha={bool(expected_zip_sha)})"
                )
            if not zp_res.is_file():
                raise FileNotFoundError(f"SHAREABLE_ZIP_NOT_RELEASED: {zp.name}")
            actual_zip_sha = _sha256_file(zp_res)
            if not hmac.compare_digest(actual_zip_sha, expected_zip_sha):
                raise PermissionError(
                    f"ARTIFACT_DIGEST_MISMATCH: shareable zip '{zp.name}' failed SHA-256 check"
                )
            return zp_res

        if kind == "internal_report":
            allowed_set = {a.lower() for a in self.allowed_approvers}
            if (
                not req
                or req.lower() not in allowed_set
                or req.lower() != self.authenticated_user.lower()
            ):
                raise PermissionError(f"UNAUTHORIZED_INTERNAL_REPORT_DOWNLOAD: {requester!r}")
            if run_out_dir is None:
                raise ValueError("RUN_OUT_DIR_REQUIRED")
            raw_period = str(period or "").strip()
            if "/" in raw_period or "\\" in raw_period or "\x00" in raw_period:
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: unsafe period {period!r}")
            fy_start = _load_fiscal_year_start_month(wf_dir)
            p_bounds = ""
            if raw_period:
                try:
                    d_start, d_end = resolve_period_bounds(raw_period, fiscal_year_start_month=fy_start)
                    p_bounds = f"{d_start.isoformat()}..{d_end.isoformat()}"
                except ValueError as exc:
                    if ".." in raw_period:
                        raise PermissionError(
                            f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: unsafe period {period!r}"
                        ) from exc
            out_dir_raw = Path(run_out_dir)
            if out_dir_raw.is_symlink():
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: symlink dir rejected ({out_dir_raw.name})")
            out_root = out_dir_raw.resolve()
            tag = _sanitize_period_tag(raw_period)
            rp = out_root / f"{wf_dir.name}{tag}_report.xlsx"
            if rp.is_symlink():
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: symlink rejected ({rp.name})")
            rp_res = rp.resolve()
            if not rp_res.is_relative_to(out_root):
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: {rp.name}")

            receipt: Optional[Dict[str, Any]] = None
            if raw_period and ledger_path.is_file():
                ledger = ApprovalLedger(ledger_path, key_path=self.owner_key_path)
                receipt = ledger.get_active_period_close(wf_dir.name, raw_period, period_bounds=p_bounds)

            if not allow_preview:
                if (
                    not raw_period
                    or not ledger_path.is_file()
                    or receipt is None
                    or not str(receipt.get("report_xlsx_sha256") or "").strip()
                ):
                    raise PermissionError(
                        f"INTERNAL_REPORT_NOT_FINALIZED_OR_REOPENED: workflow '{wf_dir.name}' period={raw_period!r} "
                        "has no active finalized period-close receipt"
                    )

            if not rp_res.is_file():
                raise FileNotFoundError(f"INTERNAL_REPORT_NOT_FOUND: {rp.name}")

            if receipt is not None:
                expected_sha = str(receipt.get("report_xlsx_sha256") or "").strip()
                if expected_sha:
                    actual_sha = _sha256_file(rp_res)
                    if not hmac.compare_digest(actual_sha, expected_sha):
                        raise PermissionError(
                            f"ARTIFACT_DIGEST_MISMATCH: internal report '{rp.name}' failed SHA-256 check"
                        )
            return rp_res

        raise ValueError(f"UNKNOWN_DOWNLOAD_KIND: {kind!r} (expected 'internal_report' or 'shareable_zip')")
