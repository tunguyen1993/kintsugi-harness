"""Trusted Local Zero-CLI Companion Client (Strict Dropzone, Public-Key Verifier & Mandatory Human Pauses).

Provides a real, offline local client layer sitting between an end-user UI and Kintsugi's workflow engine:
  1. Strict Local Dropzone Isolation: ONLY accepts regular local files inside `dropzone_root`
     (rejects remote URLs, symlinks, and path escapes — raw files NEVER touch cloud chat uploads!).
  2. Separated Asymmetric Public-Key Verification (`OwnerApprovalSigner` vs public-key-only verifier):
     `LocalWorkflowCompanion` NEVER holds the owner's private signing key and NEVER signs challenges.
     Every approval (`confirm_workflow_ui`, `finalize_period_ui`, `apply_ocr_edits_and_export_ui`)
     requires an external Ed25519 signature produced out-of-band by `OwnerApprovalSigner`.
  3. Mandatory Preview-Before-Finalize Human Pause (`preview_presentations` SQLite `0600` table):
     `preview_and_finalize_period_ui` is permanently disabled (`AUTO_FINALIZE_FORBIDDEN_MUST_PREVIEW_AND_SIGN_SEPARATELY`);
     `finalize_period_ui` fails closed unless `(session_id, workflow, period, run_digest)` was first
     presented to the human via `preview_period_ui`.
  4. All-File Bundle Manifest Verification on `download_artifact`:
     Period-close downloads verify EVERY file in `publication_manifest.json` + SQLite `bundle_files_json`
     via `verify_published_period_bundle` before releasing any file.
  5. Server-Trusted OCR Staging & Ed25519 Reviewer Sign-Off (`ocr_stagings` SQLite `0600` table):
     Rejects raw caller-supplied pre-approved staging dicts; loads authoritative baseline only by
     `(staging_id, session_id, workflow)`, applies edits deterministically, and requires a verified
     Ed25519 owner review signature bound to `(session_id, staging_id, source_file_sha256,
     baseline_staging_digest, final_staging_digest, edits_audit_sha256, reviewed_by)` before CSV export.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import inspect
import json
import os
import re
import sqlite3
import uuid
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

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
    verify_published_period_bundle,
)

_PERIOD_BUNDLE_DOWNLOAD_KINDS = frozenset({
    "period_report_xlsx",
    "period_report_csv",
    "audit_summary",
    "publication_manifest",
})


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


def _normalize_ocr_edits_map(
    baseline_rows: Sequence[Dict[str, Any]],
    *,
    row_edits: Optional[Dict[Any, Dict[str, Any]]] = None,
    edits: Optional[Union[Dict[Any, Dict[str, Any]], Sequence[Dict[str, Any]]]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Normalize dict or list-of-entries OCR edits into `{_row_id: {field: value}}`."""
    if row_edits and edits:
        raise ValueError("PROVIDE_ONLY_ONE_OF_EDITS_OR_ROW_EDITS")
    raw = edits if edits is not None else row_edits
    if not raw:
        return {}

    index_to_rid: Dict[int, str] = {
        idx: str(r.get("_row_id") or f"OCR-R{idx + 1:03d}")
        for idx, r in enumerate(baseline_rows)
    }

    if isinstance(raw, dict):
        out: Dict[str, Dict[str, Any]] = {}
        for k, v in raw.items():
            if not isinstance(v, dict):
                raise ValueError(f"INVALID_OCR_HUMAN_EDIT: row {k!r} edits must be a dict")
            if isinstance(k, int) and k in index_to_rid:
                rid = index_to_rid[k]
            else:
                ks = str(k).strip()
                if ks.isdigit() and int(ks) in index_to_rid and not any(
                    str(r.get("_row_id") or "") == ks for r in baseline_rows
                ):
                    rid = index_to_rid[int(ks)]
                else:
                    rid = ks
            out.setdefault(rid, {}).update(v)
        return out

    if isinstance(raw, (list, tuple)):
        out = {}
        for item in raw:
            if not isinstance(item, dict):
                raise ValueError("INVALID_OCR_HUMAN_EDIT: edit entry must be a dict")
            if "row_id" in item and str(item["row_id"]).strip():
                rid = str(item["row_id"]).strip()
            elif "row_index" in item:
                try:
                    ridx = int(item["row_index"])
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"INVALID_OCR_ROW_INDEX: {item.get('row_index')!r}") from exc
                if ridx not in index_to_rid:
                    raise ValueError(f"UNKNOWN_OCR_ROW_INDEX: {ridx}")
                rid = index_to_rid[ridx]
            else:
                raise ValueError("INVALID_OCR_HUMAN_EDIT: entry requires 'row_index' or 'row_id'")
            field = str(item.get("field") or "").strip()
            if not field:
                raise ValueError("INVALID_OCR_HUMAN_EDIT: entry requires non-empty 'field'")
            if "new_value" in item:
                val = item["new_value"]
            elif "value" in item:
                val = item["value"]
            else:
                raise ValueError("INVALID_OCR_HUMAN_EDIT: entry requires 'new_value' or 'value'")
            out.setdefault(rid, {})[field] = val
        return out

    raise ValueError("INVALID_OCR_HUMAN_EDIT: edits must be a dict or list of edit dicts")


class LocalWorkflowCompanion:
    """Trusted local desktop/companion controller (public-key verifier only; never holds private signing key)."""

    def __init__(
        self,
        *,
        workflows_root: Path,
        dropzone_root: Path,
        authenticated_user: str,
        allowed_approvers: Optional[Sequence[str]] = None,
        language: str = "vi",
        owner_public_key_path: Optional[Path] = None,
        owner_public_key_hex: Optional[str] = None,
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

        resolved_pub: Optional[Path] = None
        for label, raw_opt in (
            ("owner_public_key_path", owner_public_key_path),
            ("owner_key_path", owner_key_path),
        ):
            if raw_opt is not None:
                raw_kp = Path(raw_opt)
                if raw_kp.is_symlink():
                    raise PermissionError(f"SYMLINK_OWNER_KEY_REJECTED: {raw_kp.name}")
                rp = raw_kp.resolve()
                if resolved_pub is not None and resolved_pub != rp:
                    raise ValueError(f"CONFLICTING_OWNER_PUBLIC_KEY_PATHS: {label}")
                resolved_pub = rp

        self.owner_public_key_path: Optional[Path] = resolved_pub
        self.owner_public_key_hex: Optional[str] = str(owner_public_key_hex or "").strip() or None
        # Backwards-compatible alias referencing the PUBLIC key path only (never a private key).
        self.owner_key_path: Optional[Path] = self.owner_public_key_path

        state_dir = self.workflows_root / ".companion_state"
        _ensure_private_vault_dir(state_dir)
        self._db_path = state_dir / "sessions.sqlite"
        self._init_sessions_db()

    def _chmod_0600_session_db(self) -> None:
        if os.name != "posix":
            return
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self._db_path}{suffix}")
            if p.exists() and not p.is_symlink():
                os.chmod(p, 0o600)

    def _init_sessions_db(self) -> None:
        if self._db_path.is_symlink():
            raise PermissionError(f"SYMLINK_SESSION_DB_REJECTED: {self._db_path.name}")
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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS preview_presentations (
                    session_id TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    period TEXT NOT NULL,
                    run_digest TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    presented_utc TEXT NOT NULL,
                    PRIMARY KEY (session_id, workflow, period, run_digest)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ocr_stagings (
                    staging_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    source_file_sha256 TEXT NOT NULL,
                    baseline_staging_digest TEXT NOT NULL,
                    baseline_payload_json TEXT NOT NULL,
                    created_utc TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()
        self._chmod_0600_session_db()

    def _open_ledger(self, wf_dir: Path) -> ApprovalLedger:
        """Open a public-key-only `ApprovalLedger` verifier (never holds private signing keys)."""
        return ApprovalLedger(
            wf_dir / "vault" / "approvals.sqlite",
            public_key_path=self.owner_public_key_path,
            public_key_hex=self.owner_public_key_hex,
            verify_only=True,
        )

    def _owner_pubkey_kwargs_for(self, fn: Any) -> Dict[str, Any]:
        """Forward only the owner public-key parameters accepted by the target function."""
        params = inspect.signature(fn).parameters
        out: Dict[str, Any] = {}
        if "owner_public_key_path" in params and self.owner_public_key_path is not None:
            out["owner_public_key_path"] = self.owner_public_key_path
        elif "owner_key_path" in params and self.owner_public_key_path is not None:
            out["owner_key_path"] = self.owner_public_key_path
        if "owner_public_key_hex" in params and self.owner_public_key_hex:
            out["owner_public_key_hex"] = self.owner_public_key_hex
        return out

    def _validate_local_dropzone_file(self, raw_path: Union[Path, str]) -> Path:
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
        self._chmod_0600_session_db()

    def _load_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        if not str(session_id or "").strip():
            return None
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute("SELECT * FROM chat_sessions WHERE session_id = ?", (session_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def _record_preview_presentation(
        self,
        *,
        session_id: str,
        workflow: str,
        period: str,
        run_digest: str,
        summary_json: str,
    ) -> str:
        presented_utc = _utc_now()
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        try:
            conn.execute(
                """
                INSERT INTO preview_presentations (
                    session_id, workflow, period, run_digest, summary_json, presented_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id, workflow, period, run_digest) DO UPDATE SET
                    summary_json = excluded.summary_json,
                    presented_utc = excluded.presented_utc
                """,
                (session_id, workflow, period, run_digest, summary_json, presented_utc),
            )
            conn.commit()
        finally:
            conn.close()
        self._chmod_0600_session_db()
        return presented_utc

    def _has_preview_presentation(
        self,
        *,
        session_id: str,
        workflow: str,
        period: str,
        run_digest: str,
    ) -> bool:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        try:
            row = conn.execute(
                """
                SELECT 1 FROM preview_presentations
                WHERE session_id = ? AND workflow = ? AND period = ? AND run_digest = ?
                """,
                (session_id, workflow, period, run_digest),
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    def _save_ocr_staging(
        self,
        *,
        staging_id: str,
        session_id: str,
        workflow: str,
        source_path: str,
        source_file_sha256: str,
        baseline_staging_digest: str,
        baseline_payload: Dict[str, Any],
    ) -> str:
        created_utc = _utc_now()
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        try:
            conn.execute(
                """
                INSERT INTO ocr_stagings (
                    staging_id, session_id, workflow, source_path, source_file_sha256,
                    baseline_staging_digest, baseline_payload_json, created_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    staging_id,
                    session_id,
                    workflow,
                    source_path,
                    source_file_sha256,
                    baseline_staging_digest,
                    json.dumps(baseline_payload, sort_keys=True, ensure_ascii=False),
                    created_utc,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        self._chmod_0600_session_db()
        return created_utc

    def _load_ocr_staging(
        self,
        *,
        staging_id: str,
        session_id: str,
        workflow: str,
    ) -> Optional[Dict[str, Any]]:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                """
                SELECT * FROM ocr_stagings
                WHERE staging_id = ? AND session_id = ? AND workflow = ?
                """,
                (staging_id, session_id, workflow),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def _resolve_session_workflow(self, *, session_id: str, workflow_name: str) -> Tuple[str, str]:
        eff_session = str(session_id or "").strip()
        raw_wf = str(workflow_name or "").strip()
        sess = self._load_session(eff_session) if eff_session else None
        if sess is not None:
            sess_wf = str(sess["workflow_name"])
            if raw_wf:
                norm_wf = _resolve_workflow_dir(self.workflows_root, raw_wf).name
                if norm_wf != sess_wf and raw_wf != sess_wf:
                    raise PermissionError(
                        f"SESSION_WORKFLOW_MISMATCH: session '{eff_session}' belongs to '{sess_wf}', not '{raw_wf}'"
                    )
                return eff_session, sess_wf
            return eff_session, sess_wf
        if raw_wf:
            return eff_session, _resolve_workflow_dir(self.workflows_root, raw_wf).name
        return eff_session, ""

    def ask_how_to_start(self, *, industry: str = "accounting") -> Dict[str, Any]:
        return workflow_onboarding_guide(industry=industry, language=self.language)

    def drop_files_and_check(
        self,
        *,
        session_id: str,
        workflow_name: str,
        dropped_files: Sequence[Union[Path, str]],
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

    def issue_blueprint_challenge_ui(
        self,
        *,
        session_id: str,
        workflow_name: str,
        export_mode: str = "staging_replay",
    ) -> Dict[str, Any]:
        """Issue a `blueprint_confirm` challenge via public-key-only `ApprovalLedger` for external Ed25519 signing."""
        sess = self._load_session(session_id)
        if sess and sess["workflow_name"] != workflow_name:
            raise PermissionError(
                f"SESSION_WORKFLOW_MISMATCH: session '{session_id}' belongs to '{sess['workflow_name']}', not '{workflow_name}'"
            )
        if not sess or not sess.get("last_blueprint_sha256"):
            raise RuntimeError("NO_REVIEWED_DRAFT_IN_SESSION")
        bp_sha = str(sess["last_blueprint_sha256"])
        wf_dir = _resolve_workflow_dir(self.workflows_root, workflow_name)
        ledger = self._open_ledger(wf_dir)
        chg = ledger.issue_challenge(
            workflow=wf_dir.name,
            scope="blueprint_confirm",
            target_digest=bp_sha,
            export_mode=export_mode,
        )
        self._save_session(
            session_id,
            workflow_name,
            str(sess["domain"]),
            [Path(x) for x in json.loads(sess["files_json"])],
            str(sess.get("last_status") or "AWAITING_USER_CONFIRMATION"),
            blueprint_sha=bp_sha,
            challenge_id=str(chg["challenge_id"]),
        )
        return {
            "ok": True,
            "session_id": session_id,
            "workflow": wf_dir.name,
            "blueprint_sha256": bp_sha,
            "export_mode": export_mode,
            "challenge": chg,
        }

    def confirm_workflow_ui(
        self,
        *,
        session_id: str,
        workflow_name: str,
        export_mode: str = "staging_replay",
        challenge_id: str = "",
        approval_token: str = "",
        approved_by: Optional[str] = None,
        package: bool = False,
        out_zip: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Confirm a reviewed blueprint using an externally Ed25519-signed `approval_token` (never self-signed)."""
        sess = self._load_session(session_id)
        if sess and sess["workflow_name"] != workflow_name:
            raise PermissionError(
                f"SESSION_WORKFLOW_MISMATCH: session '{session_id}' belongs to '{sess['workflow_name']}', not '{workflow_name}'"
            )
        if not sess or not sess.get("last_blueprint_sha256"):
            raise RuntimeError("NO_REVIEWED_DRAFT_IN_SESSION")
        chg_id = str(challenge_id or "").strip()
        tok = str(approval_token or "").strip()
        if not chg_id or not tok:
            raise PermissionError(
                "EXTERNAL_OWNER_SIGNATURE_REQUIRED: LocalWorkflowCompanion holds public key only; "
                "issue a challenge via issue_blueprint_challenge_ui and sign externally with "
                "OwnerApprovalSigner before calling confirm_workflow_ui."
            )
        actor = str(self.authenticated_user if approved_by is None else approved_by).strip()
        bp_sha = str(sess["last_blueprint_sha256"])
        res = confirm_and_package_blueprint(
            self.workflows_root,
            workflow_name,
            approved=True,
            expected_blueprint_sha256=bp_sha,
            export_mode=export_mode,
            approved_by=actor,
            allowed_approvers=self.allowed_approvers,
            challenge_id=chg_id,
            approval_token=tok,
            package=package,
            out_zip=out_zip,
            **self._owner_pubkey_kwargs_for(confirm_and_package_blueprint),
        )
        self._save_session(
            session_id,
            workflow_name,
            str(sess["domain"]),
            [Path(x) for x in json.loads(sess["files_json"])],
            str(res.get("status") or ""),
            blueprint_sha=bp_sha,
            challenge_id=chg_id,
        )
        return res

    def run_holdout_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Union[Path, str]],
        expected_file: Union[Path, str],
        out_dir: Path,
        period: str,
        expected_rejected_keys: Sequence[str],
        expected_rejection_reasons: Optional[Dict[str, str]] = None,
        **extra_kwargs: Any,
    ) -> Dict[str, Any]:
        """Run blind cross-period Holdout verification strictly from dropzone files (supports owner-sealed oracle)."""
        for forbidden_k in ("owner_public_key_path", "owner_public_key_hex", "owner_key_path"):
            if forbidden_k in extra_kwargs and extra_kwargs.get(forbidden_k) not in (None, ""):
                raise PermissionError(
                    "COMPANION_CALLER_CANNOT_OVERRIDE_OWNER_PUBLIC_KEY: Holdout verification must use the companion's pinned owner public key."
                )
        safe_inputs = {k: self._validate_local_dropzone_file(v) for k, v in inputs.items()}
        safe_exp = self._validate_local_dropzone_file(expected_file)
        merged_kwargs: Dict[str, Any] = dict(extra_kwargs)
        merged_kwargs.update(self._owner_pubkey_kwargs_for(verify_holdout_period))
        return verify_holdout_period(
            self.workflows_root,
            workflow_name,
            inputs=safe_inputs,
            expected_file=safe_exp,
            out_dir=out_dir,
            period=period,
            expected_rejected_keys=expected_rejected_keys,
            expected_rejection_reasons=expected_rejection_reasons,
            **merged_kwargs,
        )

    def preview_period_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Union[Path, str]],
        out_dir: Path,
        period: str,
        session_id: str = "",
        locale_number_format: Optional[str] = None,
        scale_money: Optional[bool] = None,
        ai_classifications_file: Optional[Union[Path, str]] = None,
    ) -> Dict[str, Any]:
        """Phase 1 of period close: run local preview, record human presentation, and return `run_digest` + challenge."""
        eff_session, wf_name = self._resolve_session_workflow(
            session_id=session_id,
            workflow_name=workflow_name,
        )
        wf_dir = _resolve_workflow_dir(self.workflows_root, wf_name or workflow_name)
        safe_inputs = {k: self._validate_local_dropzone_file(v) for k, v in inputs.items()}
        safe_ai = (
            self._validate_local_dropzone_file(ai_classifications_file)
            if ai_classifications_file is not None
            else None
        )
        norm_period = str(period or "").strip()
        preview = run_workflow(
            self.workflows_root,
            wf_dir.name,
            inputs=safe_inputs,
            out_dir=out_dir,
            period=period,
            locale_number_format=locale_number_format,
            scale_money=scale_money,
            ai_classifications_file=safe_ai,
            run_mode="preview",
            strict_truth_gate=True,
            **self._owner_pubkey_kwargs_for(run_workflow),
        )
        run_digest = str(preview.get("run_digest") or "").strip()
        if not run_digest:
            raise RuntimeError("PREVIEW_MISSING_RUN_DIGEST")

        existing_chg = preview.get("period_close_challenge")
        if (
            isinstance(existing_chg, dict)
            and str(existing_chg.get("challenge_id") or "").strip()
            and str(existing_chg.get("target_digest") or "").strip() == run_digest
        ):
            challenge = existing_chg
        else:
            ledger = self._open_ledger(wf_dir)
            challenge = ledger.issue_challenge(
                workflow=wf_dir.name,
                scope="period_close",
                target_digest=run_digest,
                export_mode="finalize",
                period=norm_period,
            )

        summary_snapshot = {
            "ok": bool(preview.get("ok")),
            "workflow": wf_dir.name,
            "period": norm_period,
            "run_digest": run_digest,
            "challenge_id": str(challenge.get("challenge_id") or ""),
            "accepted_rows": preview.get("accepted_rows"),
            "rejected_rows": preview.get("rejected_rows"),
            "inputs_digests": preview.get("inputs_digests"),
            "rules_digest": preview.get("rules_digest"),
            "release_status": preview.get("release_status", "PREVIEW_ONLY"),
        }
        presented_utc = self._record_preview_presentation(
            session_id=eff_session,
            workflow=wf_dir.name,
            period=norm_period,
            run_digest=run_digest,
            summary_json=json.dumps(summary_snapshot, sort_keys=True, ensure_ascii=False),
        )
        return {
            "ok": bool(preview.get("ok")),
            "stage": "PREVIEW_PRESENTED_AWAITING_OWNER_SIGNATURE",
            "session_id": eff_session,
            "workflow": wf_dir.name,
            "period": norm_period,
            "presented_utc": presented_utc,
            "run_digest": run_digest,
            "challenge": challenge,
            "period_close_challenge": challenge,
            "preview": preview,
            "release_status": preview.get("release_status", "PREVIEW_ONLY"),
            "accepted_rows": preview.get("accepted_rows"),
            "rejected_rows": preview.get("rejected_rows"),
            "truth_gate": preview.get("truth_gate"),
            "artifacts": preview.get("artifacts"),
        }

    def finalize_period_ui(
        self,
        *,
        workflow_name: str,
        inputs: Dict[str, Union[Path, str]],
        out_dir: Path,
        period: str,
        challenge_id: str,
        approval_token: str,
        approved_by: Optional[str] = None,
        expected_run_digest: str = "",
        preview_run_digest: str = "",
        session_id: str = "",
        locale_number_format: Optional[str] = None,
        scale_money: Optional[bool] = None,
        ai_classifications_file: Optional[Union[Path, str]] = None,
    ) -> Dict[str, Any]:
        """Phase 2 of period close: verify human preview presentation first, then finalize with external Ed25519 signature."""
        eff_session, wf_name = self._resolve_session_workflow(
            session_id=session_id,
            workflow_name=workflow_name,
        )
        wf_dir = _resolve_workflow_dir(self.workflows_root, wf_name or workflow_name)
        norm_period = str(period or "").strip()

        exp_d = str(expected_run_digest or "").strip()
        prev_d = str(preview_run_digest or "").strip()
        if exp_d and prev_d and exp_d != prev_d:
            raise ValueError("CONFLICTING_EXPECTED_RUN_DIGEST")
        run_digest = exp_d or prev_d

        if not run_digest or not self._has_preview_presentation(
            session_id=eff_session,
            workflow=wf_dir.name,
            period=norm_period,
            run_digest=run_digest,
        ):
            raise PermissionError(
                "PREVIEW_NOT_PRESENTED_TO_HUMAN: must run preview_period_ui and present exact "
                "run_digest before finalize_period_ui."
            )

        chg_id = str(challenge_id or "").strip()
        tok = str(approval_token or "").strip()
        actor = str(self.authenticated_user if approved_by is None else approved_by).strip()
        if not tok:
            raise PermissionError(
                "EXTERNAL_OWNER_SIGNATURE_REQUIRED: finalize_period_ui requires an external Ed25519 "
                "approval_token signed by OwnerApprovalSigner."
            )
        if not chg_id or not actor:
            raise ValueError("PREVIEW_CHALLENGE_AND_APPROVER_REQUIRED")

        safe_inputs = {k: self._validate_local_dropzone_file(v) for k, v in inputs.items()}
        safe_ai = (
            self._validate_local_dropzone_file(ai_classifications_file)
            if ai_classifications_file is not None
            else None
        )
        return run_workflow(
            self.workflows_root,
            wf_dir.name,
            inputs=safe_inputs,
            out_dir=out_dir,
            period=period,
            locale_number_format=locale_number_format,
            scale_money=scale_money,
            ai_classifications_file=safe_ai,
            run_mode="finalize",
            expected_run_digest=run_digest,
            challenge_id=chg_id,
            approval_token=tok,
            approved_by=actor,
            allowed_approvers=self.allowed_approvers,
            strict_truth_gate=True,
            **self._owner_pubkey_kwargs_for(run_workflow),
        )

    def preview_and_finalize_period_ui(
        self,
        *,
        workflow_name: str = "",
        inputs: Optional[Dict[str, Union[Path, str]]] = None,
        out_dir: Optional[Path] = None,
        period: str = "",
        user_clicked_finalize: bool = True,
        session_id: str = "",
    ) -> Dict[str, Any]:
        """Permanently disabled: period close MUST pause after preview for human review & external Ed25519 signature."""
        raise PermissionError(
            "AUTO_FINALIZE_FORBIDDEN_MUST_PREVIEW_AND_SIGN_SEPARATELY: "
            "period close must pause after preview_period_ui for human review "
            "and external Ed25519 signature before calling finalize_period_ui."
        )

    def ingest_ocr_document_ui(
        self,
        *,
        file_path: Union[Path, str],
        session_id: str = "",
        workflow_name: str = "",
        min_confidence: Decimal = Decimal("0.95"),
        field_min_confidences: Optional[Dict[str, Decimal]] = None,
        equation: Optional[Tuple[Sequence[str], str]] = (("subtotal", "vat"), "total"),
        required_fields: Sequence[str] = ("invoice_no", "subtotal", "vat", "total"),
        duplicate_key_column: Optional[str] = "invoice_no",
        locale_number_format: str = "auto",
        max_pages: int = 50,
    ) -> Dict[str, Any]:
        """Read a dropzone PDF/image offline, persist authoritative baseline in `ocr_stagings`, and return `staging_id`."""
        eff_session, eff_workflow = self._resolve_session_workflow(
            session_id=session_id,
            workflow_name=workflow_name,
        )
        vp = self._validate_local_dropzone_file(file_path)
        source_sha = _sha256_file(vp)
        extracted = extract_document_local(vp, max_pages=max_pages)
        rows = ocr_result_to_staging_rows(
            extracted,
            required_fields=required_fields,
            source_file_sha256=source_sha,
        )
        staged = stage_ocr_table(
            rows,
            source_file=str(vp),
            source_file_sha256=source_sha,
            engine=str(extracted.get("engine") or "local_ocr"),
            min_confidence=min_confidence,
            field_min_confidences=field_min_confidences,
            equation=equation,
            required_fields=required_fields,
            duplicate_key_column=duplicate_key_column,
            locale_number_format=locale_number_format,
        )
        staging_id = f"OCR-{uuid.uuid4().hex[:12]}"
        created_utc = self._save_ocr_staging(
            staging_id=staging_id,
            session_id=eff_session,
            workflow=eff_workflow,
            source_path=str(vp),
            source_file_sha256=str(staged["source_file_sha256"]),
            baseline_staging_digest=str(staged["baseline_staging_digest"]),
            baseline_payload=staged,
        )
        return {
            "ok": bool(extracted.get("ok") and staged.get("ok")),
            "staging_id": staging_id,
            "session_id": eff_session,
            "workflow": eff_workflow,
            "created_utc": created_utc,
            "file": vp.name,
            "source_file_sha256": staged["source_file_sha256"],
            "baseline_staging_digest": staged["baseline_staging_digest"],
            "staging_digest": staged["staging_digest"],
            "rows": staged["rows"],
            "staging_payload": staged,
            "staged": staged,
            "extraction": extracted,
        }

    def preview_ocr_edits_ui(
        self,
        *,
        staging_id: str,
        session_id: str = "",
        workflow_name: str = "",
        row_edits: Optional[Dict[Any, Dict[str, Any]]] = None,
        edits: Optional[Union[Dict[Any, Dict[str, Any]], Sequence[Dict[str, Any]]]] = None,
        confirm_unchanged_fields: Optional[Dict[str, Sequence[str]]] = None,
        reviewed_by: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute deterministic post-edit staging & audit digests from server-stored baseline for external signing."""
        sid = str(staging_id or "").strip()
        if not sid:
            raise PermissionError(
                "TRUSTED_SERVER_OCR_STAGING_ID_REQUIRED: server-issued staging_id is required."
            )
        eff_session, eff_workflow = self._resolve_session_workflow(
            session_id=session_id,
            workflow_name=workflow_name,
        )
        rec = self._load_ocr_staging(staging_id=sid, session_id=eff_session, workflow=eff_workflow)
        if rec is None:
            raise PermissionError(
                f"TRUSTED_SERVER_OCR_STAGING_NOT_FOUND: staging_id={sid!r} not found for "
                f"session_id={eff_session!r}, workflow={eff_workflow!r}"
            )
        baseline_payload = json.loads(rec["baseline_payload_json"])
        norm_edits = _normalize_ocr_edits_map(
            baseline_payload.get("rows") or [],
            row_edits=row_edits,
            edits=edits,
        )
        reviewer = str(self.authenticated_user if reviewed_by is None else reviewed_by).strip()
        if norm_edits or confirm_unchanged_fields:
            updated = apply_ocr_human_edits(
                baseline_payload,
                norm_edits,
                edited_by=reviewer,
                confirm_unchanged_fields=confirm_unchanged_fields,
            )
        else:
            updated = baseline_payload
        return {
            "ok": bool(updated.get("can_export")),
            "staging_id": sid,
            "session_id": eff_session,
            "workflow": eff_workflow,
            "source_file_sha256": str(rec["source_file_sha256"]),
            "baseline_staging_digest": str(rec["baseline_staging_digest"]),
            "final_staging_digest": str(updated["staging_digest"]),
            "edits_audit_sha256": str(updated["edits_audit_sha256"]),
            "edit_audit_log": list(updated.get("edit_audit_log") or []),
            "can_export": bool(updated.get("can_export")),
            "staged": updated,
        }

    def apply_ocr_edits_and_export_ui(
        self,
        *,
        out_csv: Union[Path, str],
        staging_id: str = "",
        session_id: str = "",
        workflow_name: str = "",
        row_edits: Optional[Dict[Any, Dict[str, Any]]] = None,
        edits: Optional[Union[Dict[Any, Dict[str, Any]], Sequence[Dict[str, Any]]]] = None,
        confirm_unchanged_fields: Optional[Dict[str, Sequence[str]]] = None,
        review_signature: Optional[Union[str, Dict[str, Any]]] = None,
        review_envelope: Optional[Dict[str, Any]] = None,
        reviewed_by: Optional[str] = None,
        mode_0600: bool = True,
        staged: Optional[Dict[str, Any]] = None,
        staging_payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Apply human edits onto server-trusted `ocr_stagings` baseline and export after Ed25519 signature check."""
        sid = str(staging_id or "").strip()
        if staged is not None or staging_payload is not None or not sid:
            raise PermissionError(
                "TRUSTED_SERVER_OCR_STAGING_ID_REQUIRED: raw caller-supplied staging payloads are "
                "rejected; pass a server-issued staging_id from ingest_ocr_document_ui."
            )

        out_raw = Path(out_csv)
        if out_raw.is_symlink():
            raise PermissionError(f"SYMLINK_DROPZONE_FILE_REJECTED: {out_raw.name}")
        out_res = out_raw.resolve()
        if not out_res.is_relative_to(self.dropzone_root):
            raise PermissionError(f"PATH_OUTSIDE_LOCAL_DROPZONE: {out_raw.name}")

        eff_session, eff_workflow = self._resolve_session_workflow(
            session_id=session_id,
            workflow_name=workflow_name,
        )
        stored = self._load_ocr_staging(staging_id=sid, session_id=eff_session, workflow=eff_workflow)
        if stored is None:
            raise PermissionError(
                f"TRUSTED_SERVER_OCR_STAGING_NOT_FOUND: staging_id={sid!r} not found for "
                f"session_id={eff_session!r}, workflow={eff_workflow!r}"
            )

        stored_source_sha = str(stored["source_file_sha256"])
        stored_baseline_digest = str(stored["baseline_staging_digest"])
        baseline_payload = json.loads(stored["baseline_payload_json"])
        if (
            not isinstance(baseline_payload, dict)
            or not hmac.compare_digest(
                str(baseline_payload.get("baseline_staging_digest") or ""),
                stored_baseline_digest,
            )
            or not hmac.compare_digest(
                str(baseline_payload.get("source_file_sha256") or ""),
                stored_source_sha,
            )
        ):
            raise PermissionError(
                "TRUSTED_SERVER_OCR_STAGING_CORRUPTED: stored baseline payload does not match authoritative digests."
            )

        norm_edits = _normalize_ocr_edits_map(
            baseline_payload.get("rows") or [],
            row_edits=row_edits,
            edits=edits,
        )
        reviewer = str(self.authenticated_user if reviewed_by is None else reviewed_by).strip()
        if norm_edits or confirm_unchanged_fields or not baseline_payload.get("can_export"):
            updated = apply_ocr_human_edits(
                baseline_payload,
                norm_edits,
                edited_by=reviewer,
                confirm_unchanged_fields=confirm_unchanged_fields,
            )
        else:
            updated = baseline_payload

        if not updated.get("can_export"):
            return {
                "ok": False,
                "status": str(updated.get("status") or "NEEDS_OCR_HUMAN_CHECK"),
                "staging_id": sid,
                "session_id": eff_session,
                "workflow": eff_workflow,
                "staged": updated,
                "export": None,
            }

        ledger_db_path: Optional[Path] = None
        if eff_workflow:
            wf_dir = _resolve_workflow_dir(self.workflows_root, eff_workflow)
            candidate_db = wf_dir / "vault" / "approvals.sqlite"
            if candidate_db.is_file() and not candidate_db.is_symlink():
                ledger_db_path = candidate_db

        exp = export_verified_ocr_csv(
            updated,
            out_res,
            mode_0600=mode_0600,
            require_signed_review=True,
            review_signature=review_signature,
            review_envelope=review_envelope,
            reviewed_by=reviewer,
            session_id=eff_session,
            staging_id=sid,
            expected_source_sha256=stored_source_sha,
            owner_public_key_path=self.owner_public_key_path,
            owner_public_key_hex=self.owner_public_key_hex,
            ledger_db_path=ledger_db_path,
            allowed_reviewers=self.allowed_approvers,
        )
        return {
            "ok": True,
            "status": "OCR_EDITED_AND_EXPORTED",
            "staging_id": sid,
            "session_id": eff_session,
            "workflow": eff_workflow,
            "source_file_sha256": stored_source_sha,
            "baseline_staging_digest": stored_baseline_digest,
            "final_staging_digest": str(updated["staging_digest"]),
            "edits_audit_sha256": str(updated["edits_audit_sha256"]),
            "staged": updated,
            "export": exp,
        }

    def download_artifact(
        self,
        *,
        kind: str,
        workflow_name: str,
        run_out_dir: Optional[Path] = None,
        out_dir: Optional[Path] = None,
        period: str = "",
        requester: Optional[str] = None,
        allow_preview: bool = False,
    ) -> Path:
        """Role-gated & full-bundle-verified download for period-close bundles and shareable `.zip`."""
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
            ledger = self._open_ledger(wf_dir)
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

        if kind == "internal_report" or kind in _PERIOD_BUNDLE_DOWNLOAD_KINDS:
            allowed_set = {a.lower() for a in self.allowed_approvers}
            if (
                not req
                or req.lower() not in allowed_set
                or req.lower() != self.authenticated_user.lower()
            ):
                raise PermissionError(f"UNAUTHORIZED_INTERNAL_REPORT_DOWNLOAD: {requester!r}")
            eff_out_dir = run_out_dir if run_out_dir is not None else out_dir
            if eff_out_dir is None:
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
            out_dir_raw = Path(eff_out_dir)
            if out_dir_raw.is_symlink():
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: symlink dir rejected ({out_dir_raw.name})")
            out_root = out_dir_raw.resolve()
            tag = _sanitize_period_tag(raw_period)

            if kind in ("internal_report", "period_report_xlsx"):
                rp = out_root / f"{wf_dir.name}{tag}_report.xlsx"
            elif kind == "period_report_csv":
                rp = out_root / f"{wf_dir.name}{tag}_report.csv"
            elif kind == "audit_summary":
                rp = out_root / "audit_summary.json"
            else:
                rp = out_root / "publication_manifest.json"

            if rp.is_symlink():
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: symlink rejected ({rp.name})")
            rp_res = rp.resolve()
            if not rp_res.is_relative_to(out_root):
                raise PermissionError(f"ARTIFACT_PATH_TRAVERSAL_BLOCKED: {rp.name}")

            receipt: Optional[Dict[str, Any]] = None
            if raw_period and ledger_path.is_file():
                ledger = self._open_ledger(wf_dir)
                receipt = ledger.get_active_period_close(wf_dir.name, raw_period, period_bounds=p_bounds)

            must_require_finalized = (kind in _PERIOD_BUNDLE_DOWNLOAD_KINDS) or (not allow_preview)
            if must_require_finalized:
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

            # All-file publication bundle manifest verification (P1-3): verify EVERY file in
            # `publication_manifest.json` + SQLite `bundle_files_json` before releasing ANY artifact!
            if receipt is not None:
                try:
                    bundle_res = verify_published_period_bundle(out_root, receipt)
                except PermissionError as exc:
                    msg = str(exc)
                    if "INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE" in msg:
                        raise
                    raise PermissionError(f"INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE: {msg}") from exc
                except (OSError, ValueError, RuntimeError) as exc:
                    raise PermissionError(f"INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE: {exc}") from exc
                if isinstance(bundle_res, dict) and not bundle_res.get("ok", False):
                    detail = (
                        bundle_res.get("errors")
                        or bundle_res.get("error")
                        or bundle_res.get("message")
                        or bundle_res
                    )
                    raise PermissionError(f"INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE: {detail}")

            if not rp_res.is_file():
                raise FileNotFoundError(f"INTERNAL_REPORT_NOT_FOUND: {rp.name}")

            if receipt is not None and kind in ("internal_report", "period_report_xlsx"):
                expected_sha = str(receipt.get("report_xlsx_sha256") or "").strip()
                if expected_sha:
                    actual_sha = _sha256_file(rp_res)
                    if not hmac.compare_digest(actual_sha, expected_sha):
                        raise PermissionError(
                            f"INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE: internal report '{rp.name}' failed SHA-256 check"
                        )
            return rp_res

        raise ValueError(
            f"UNKNOWN_DOWNLOAD_KIND: {kind!r} (expected 'shareable_zip', 'internal_report', "
            "'period_report_xlsx', 'period_report_csv', 'audit_summary', or 'publication_manifest')"
        )
