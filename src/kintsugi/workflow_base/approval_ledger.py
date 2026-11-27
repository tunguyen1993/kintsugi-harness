"""Local Transactional SQLite State, HMAC Human-Approval Challenges & Audit Ledger (`0600`).

Provides serialized atomic (`BEGIN IMMEDIATE`) state tracking for workflows inside `vault/` (`0700`):
  - Local `0600` 32-byte HMAC key (`vault/.owner_approval.key`): ONLY a trusted local owner UI/CLI
    holding OS-level file permissions can sign human approval tokens; an LLM calling MCP tools
    cannot self-approve (`approved=True` without a verified HMAC token is rejected fail-closed!).
  - Single-use short-lived approval challenges bound to `(workflow, scope, target_digest, export_mode, period)`.
  - Idempotent approval receipts (`APR-*`) with deterministic monotonic `seq` ordering.
  - Cross-period Holdout verification receipts (`HLD-*`) with anti-contamination tracking
    (a failed holdout period cannot be silently re-used after tuning rules on it!).
  - Per-period Book-Closing receipts (`CLS-*`) binding `(workflow, blueprint_sha256, period, run_digest, inputs_digest, rules_digest)`.
"""

from __future__ import annotations

import calendar
import datetime as _dt
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_FORBIDDEN_APPROVERS = {"", "ai", "llm", "model", "assistant", "bot", "agent", "auto", "system"}
_CHALLENGE_TTL_SECONDS = 1800  # 30 minutes
_OWNER_KEY_ENV_VAR = "KINTSUGI_OWNER_APPROVAL_KEY_FILE"
_BOUNDS_RANGE_RE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})\s*\.\.\s*(\d{4}-\d{2}-\d{2})\s*$")
_PERIOD_YM_RE = re.compile(r"^\s*(\d{4})-(\d{2})\s*$")
_PERIOD_YQ_RE = re.compile(r"^\s*(\d{4})-Q([1-4])\s*$", re.IGNORECASE)
_PERIOD_Y_RE = re.compile(r"^\s*(\d{4})\s*$")


def _parse_period_bounds_interval(bounds: str) -> Optional[Tuple[_dt.date, _dt.date]]:
    """Parse canonical 'YYYY-MM-DD..YYYY-MM-DD' bounds into inclusive `(start, end)` dates."""
    m = _BOUNDS_RANGE_RE.match(str(bounds or ""))
    if not m:
        return None
    try:
        start = _dt.date.fromisoformat(m.group(1))
        end = _dt.date.fromisoformat(m.group(2))
    except ValueError:
        return None
    return (start, end) if start <= end else None


def _try_canonicalize_period_bounds(period_str: str) -> str:
    """Best-effort canonical 'YYYY-MM-DD..YYYY-MM-DD' normalization for calendar period labels."""
    s = str(period_str or "").strip()
    if not s:
        return ""
    iv = _parse_period_bounds_interval(s)
    if iv is not None:
        return f"{iv[0].isoformat()}..{iv[1].isoformat()}"
    m_ym = _PERIOD_YM_RE.match(s)
    if m_ym:
        y, mo = int(m_ym.group(1)), int(m_ym.group(2))
        if 1 <= mo <= 12:
            last_day = calendar.monthrange(y, mo)[1]
            return f"{y:04d}-{mo:02d}-01..{y:04d}-{mo:02d}-{last_day:02d}"
    m_yq = _PERIOD_YQ_RE.match(s)
    if m_yq:
        y, q = int(m_yq.group(1)), int(m_yq.group(2))
        start_mo = (q - 1) * 3 + 1
        end_mo = start_mo + 2
        last_day = calendar.monthrange(y, end_mo)[1]
        return f"{y:04d}-{start_mo:02d}-01..{y:04d}-{end_mo:02d}-{last_day:02d}"
    m_y = _PERIOD_Y_RE.match(s)
    if m_y:
        y = int(m_y.group(1))
        return f"{y:04d}-01-01..{y:04d}-12-31"
    return ""


def _canonical_period_bounds(period: str, period_bounds: str = "") -> str:
    """Resolve canonical inclusive 'YYYY-MM-DD..YYYY-MM-DD' bounds from explicit bounds or period label."""
    raw_b = str(period_bounds or "").strip()
    if raw_b:
        return _try_canonicalize_period_bounds(raw_b) or raw_b
    return _try_canonicalize_period_bounds(str(period or "").strip())


def _intervals_overlap_inclusive(a: str, b: str) -> bool:
    """Return True iff two calendar period labels or 'YYYY-MM-DD..YYYY-MM-DD' intervals overlap inclusively."""
    ca = _try_canonicalize_period_bounds(a)
    cb = _try_canonicalize_period_bounds(b)
    if not ca or not cb:
        return False
    iv_a = _parse_period_bounds_interval(ca)
    iv_b = _parse_period_bounds_interval(cb)
    if iv_a is None or iv_b is None:
        return False
    return iv_a[0] <= iv_b[1] and iv_b[0] <= iv_a[1]


def _utc_now_dt() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _utc_now() -> str:
    return _utc_now_dt().strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_private_vault_dir(dir_path: Path) -> None:
    if dir_path.is_symlink():
        raise PermissionError(f"SYMLINK_VAULT_DIR_REJECTED: {dir_path}")
    dir_path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(dir_path, 0o700)


def _chmod_0600_sqlite_family(db_path: Path) -> None:
    if os.name != "posix":
        return
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists() and not p.is_symlink():
            os.chmod(p, 0o600)


def _resolve_owner_key_path(vault_dir: Path, explicit_key_path: Optional[Path] = None) -> Path:
    """Resolve owner HMAC key path: explicit arg > KINTSUGI_OWNER_APPROVAL_KEY_FILE env > vault/.owner_approval.key."""
    if explicit_key_path is not None:
        return Path(explicit_key_path)
    env_key = os.environ.get(_OWNER_KEY_ENV_VAR, "").strip()
    if env_key:
        return Path(env_key)
    return Path(vault_dir) / ".owner_approval.key"


def _load_owner_hmac_key(key_path: Path) -> bytes:
    """Fail-closed owner key reader enforcing O_NOFOLLOW, regular file, 0600 permissions, and >=32 bytes."""
    kp = Path(key_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(kp), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if kp.is_symlink() or exc.errno == getattr(errno, "ELOOP", -1):
            raise PermissionError(f"SYMLINK_KEY_REJECTED: {kp}") from exc
        raise PermissionError(f"UNREADABLE_OWNER_KEY: {kp}: {exc}") from exc

    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"NOT_REGULAR_OWNER_KEY: {kp}")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise PermissionError(f"INSECURE_OWNER_KEY_PERMISSIONS: {kp} must be 0600")
        raw_bytes = fh.read(4096)

    # Strip surrounding whitespace for ASCII hex/text keys while preserving raw binary keys intact.
    is_ascii_text = all(b in (9, 10, 13) or 32 <= b <= 126 for b in raw_bytes)
    key_bytes = raw_bytes.strip() if is_ascii_text else raw_bytes
    if len(key_bytes) < 32:
        raise PermissionError(f"INVALID_OWNER_APPROVAL_KEY_TOO_SHORT: {kp} requires >= 32 bytes")
    return key_bytes


def _load_or_create_owner_hmac_key(vault_dir: Path, key_path: Optional[Path] = None) -> bytes:
    """Load or generate local >=32-byte owner HMAC key (`0600`) with fail-closed validation."""
    kp = _resolve_owner_key_path(vault_dir, key_path)
    if kp.exists() or kp.is_symlink():
        return _load_owner_hmac_key(kp)
    if kp.parent == Path(vault_dir):
        _ensure_private_vault_dir(Path(vault_dir))
    else:
        if kp.parent.is_symlink():
            raise PermissionError(f"SYMLINK_KEY_DIR_REJECTED: {kp.parent}")
        kp.parent.mkdir(parents=True, exist_ok=True)
    key_bytes = secrets.token_hex(32).encode("ascii")
    try:
        fd = os.open(
            str(kp),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except FileExistsError:
        return _load_owner_hmac_key(kp)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        os.write(fd, key_bytes + b"\n")
    finally:
        os.close(fd)
    return _load_owner_hmac_key(kp)


def _compute_approval_hmac(
    key_bytes: bytes,
    *,
    challenge_id: str,
    workflow: str,
    scope: str,
    target_digest: str,
    export_mode: str,
    period: str,
    approved_by: str,
) -> str:
    msg = "|".join([
        "KINTSUGI-HUMAN-APPROVAL-V1",
        challenge_id,
        workflow,
        scope,
        target_digest,
        export_mode,
        period,
        approved_by,
    ]).encode("utf-8")
    return "HMAC-V1:" + hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


class ApprovalLedger:
    """SQLite-backed local approval, challenge, holdout & period-close ledger (`0600` in `0700` dir)."""

    def __init__(self, db_path: Path, key_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path)
        self._explicit_key_path: Optional[Path] = Path(key_path) if key_path is not None else None
        _ensure_private_vault_dir(self.db_path.parent)
        if self.db_path.is_symlink():
            raise PermissionError(f"SYMLINK_LEDGER_REJECTED: {self.db_path}")
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=20.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    workflow TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    target_digest TEXT NOT NULL,
                    export_mode TEXT NOT NULL DEFAULT '',
                    period TEXT NOT NULL DEFAULT '',
                    issued_utc TEXT NOT NULL,
                    expires_utc TEXT NOT NULL,
                    consumed_utc TEXT NOT NULL DEFAULT '',
                    consumed_by TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_id TEXT UNIQUE NOT NULL,
                    workflow TEXT NOT NULL,
                    blueprint_sha256 TEXT NOT NULL,
                    export_mode TEXT NOT NULL,
                    verification_tier TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    challenge_id TEXT NOT NULL DEFAULT '',
                    approved_utc TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL DEFAULT '',
                    zip_sha256 TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    UNIQUE(workflow, blueprint_sha256, export_mode, approved_by)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS holdout_verifications (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    verification_id TEXT UNIQUE NOT NULL,
                    workflow TEXT NOT NULL,
                    blueprint_sha256 TEXT NOT NULL,
                    holdout_period TEXT NOT NULL,
                    period_bounds TEXT NOT NULL DEFAULT '',
                    inputs_digest TEXT NOT NULL DEFAULT '',
                    passed INTEGER NOT NULL,
                    cells_matched INTEGER NOT NULL,
                    cells_checked INTEGER NOT NULL,
                    verified_utc TEXT NOT NULL,
                    summary_json TEXT NOT NULL
                )
                """
            )
            existing_hld_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(holdout_verifications)").fetchall()
            }
            if "period_bounds" not in existing_hld_cols:
                conn.execute("ALTER TABLE holdout_verifications ADD COLUMN period_bounds TEXT NOT NULL DEFAULT ''")
            if "inputs_digest" not in existing_hld_cols:
                conn.execute("ALTER TABLE holdout_verifications ADD COLUMN inputs_digest TEXT NOT NULL DEFAULT ''")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS period_close_receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    close_id TEXT UNIQUE NOT NULL,
                    workflow TEXT NOT NULL,
                    blueprint_sha256 TEXT NOT NULL,
                    period TEXT NOT NULL,
                    period_bounds TEXT NOT NULL DEFAULT '',
                    run_digest TEXT NOT NULL,
                    inputs_digest TEXT NOT NULL,
                    rules_digest TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    challenge_id TEXT NOT NULL,
                    approved_utc TEXT NOT NULL,
                    report_xlsx_sha256 TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    reopened INTEGER NOT NULL DEFAULT 0,
                    reopen_receipt_id TEXT NOT NULL DEFAULT ''
                )
                """
            )
            existing_pc_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(period_close_receipts)").fetchall()
            }
            if "period_bounds" not in existing_pc_cols:
                conn.execute("ALTER TABLE period_close_receipts ADD COLUMN period_bounds TEXT NOT NULL DEFAULT ''")
            if "reopened" not in existing_pc_cols:
                conn.execute("ALTER TABLE period_close_receipts ADD COLUMN reopened INTEGER NOT NULL DEFAULT 0")
            if "reopen_receipt_id" not in existing_pc_cols:
                conn.execute("ALTER TABLE period_close_receipts ADD COLUMN reopen_receipt_id TEXT NOT NULL DEFAULT ''")
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_active_period_close
                ON period_close_receipts(workflow, period)
                WHERE reopened = 0
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS period_reopen_receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    reopen_receipt_id TEXT UNIQUE NOT NULL,
                    close_id TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    period TEXT NOT NULL,
                    prior_run_digest TEXT NOT NULL,
                    reopened_by TEXT NOT NULL,
                    challenge_id TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    reopened_utc TEXT NOT NULL
                )
                """
            )
        finally:
            conn.close()
        _chmod_0600_sqlite_family(self.db_path)

    def issue_challenge(
        self,
        *,
        workflow: str,
        scope: str,
        target_digest: str,
        export_mode: str = "",
        period: str = "",
        ttl_seconds: int = _CHALLENGE_TTL_SECONDS,
    ) -> Dict[str, Any]:
        """Issue a single-use human approval challenge bound to exact digest, scope, mode & period."""
        if scope == "period_reopen" and not str(export_mode or "").strip():
            export_mode = "reopen"
        now_dt = _utc_now_dt()
        exp_dt = now_dt + _dt.timedelta(seconds=max(60, int(ttl_seconds)))
        cid = "CHG-" + secrets.token_hex(12).upper()
        issued_s = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        exp_s = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO approval_challenges (
                    challenge_id, workflow, scope, target_digest, export_mode, period, issued_utc, expires_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cid, workflow, scope, target_digest, export_mode, period, issued_s, exp_s),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        _chmod_0600_sqlite_family(self.db_path)
        return {
            "challenge_id": cid,
            "workflow": workflow,
            "scope": scope,
            "target_digest": target_digest,
            "export_mode": export_mode,
            "period": period,
            "issued_utc": issued_s,
            "expires_utc": exp_s,
        }

    def sign_human_approval(
        self,
        *,
        challenge_id: str,
        approved_by: str,
    ) -> str:
        """Trusted local owner client/CLI helper: signs a pending challenge using local `0600` HMAC key."""
        actor = str(approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_APPROVER: {approved_by!r}")
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM approval_challenges WHERE challenge_id = ?",
                (challenge_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            raise ValueError(f"UNKNOWN_APPROVAL_CHALLENGE: {challenge_id!r}")
        if row["consumed_utc"]:
            raise ValueError(f"APPROVAL_CHALLENGE_ALREADY_CONSUMED: {challenge_id!r}")
        key_bytes = _load_or_create_owner_hmac_key(self.db_path.parent, self._explicit_key_path)
        return _compute_approval_hmac(
            key_bytes,
            challenge_id=row["challenge_id"],
            workflow=row["workflow"],
            scope=row["scope"],
            target_digest=row["target_digest"],
            export_mode=row["export_mode"],
            period=row["period"],
            approved_by=actor,
        )

    def _verify_and_consume_challenge_tx(
        self,
        conn: sqlite3.Connection,
        *,
        key_bytes: bytes,
        cid: str,
        tok: str,
        actor: str,
        expected_workflow: str,
        expected_scope: str,
        expected_digest: str,
        expected_export_mode: str = "",
        expected_period: str = "",
        allow_already_consumed_for_idempotent_key: bool = False,
    ) -> Dict[str, Any]:
        """Verify HMAC signature and consume single-use challenge inside an active BEGIN IMMEDIATE tx."""
        now_dt = _utc_now_dt()
        now_s = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        row = conn.execute(
            "SELECT * FROM approval_challenges WHERE challenge_id = ?",
            (cid,),
        ).fetchone()
        if row is None:
            return {"ok": False, "status": "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN", "message": "Unknown approval challenge."}
        if (
            row["workflow"] != expected_workflow
            or row["scope"] != expected_scope
            or row["target_digest"] != expected_digest
            or row["export_mode"] != expected_export_mode
            or row["period"] != expected_period
        ):
            return {
                "ok": False,
                "status": "APPROVAL_CHALLENGE_BINDING_MISMATCH",
                "message": "Approval challenge does not match workflow/scope/digest/mode/period.",
            }
        exp_dt = _dt.datetime.strptime(row["expires_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
        if now_dt > exp_dt and not (allow_already_consumed_for_idempotent_key and row["consumed_utc"]):
            return {"ok": False, "status": "APPROVAL_CHALLENGE_EXPIRED", "message": "Approval challenge expired; re-review latest summary."}
        expected_sig = _compute_approval_hmac(
            key_bytes,
            challenge_id=cid,
            workflow=expected_workflow,
            scope=expected_scope,
            target_digest=expected_digest,
            export_mode=expected_export_mode,
            period=expected_period,
            approved_by=actor,
        )
        if not hmac.compare_digest(tok, expected_sig):
            return {"ok": False, "status": "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN", "message": "Invalid HMAC approval signature."}
        if row["consumed_utc"]:
            if allow_already_consumed_for_idempotent_key and row["consumed_by"] == actor:
                return {"ok": True, "status": "CHALLENGE_IDEMPOTENT_REPLAY", "challenge_id": cid, "approved_by": actor}
            return {"ok": False, "status": "APPROVAL_CHALLENGE_ALREADY_CONSUMED", "message": "Single-use approval challenge already consumed."}
        conn.execute(
            "UPDATE approval_challenges SET consumed_utc = ?, consumed_by = ? WHERE challenge_id = ?",
            (now_s, actor, cid),
        )
        return {"ok": True, "status": "CHALLENGE_VERIFIED", "challenge_id": cid, "approved_by": actor}

    def verify_and_consume_challenge(
        self,
        *,
        challenge_id: str,
        approval_token: str,
        approved_by: str,
        expected_workflow: str,
        expected_scope: str,
        expected_digest: str,
        expected_export_mode: str = "",
        expected_period: str = "",
        allowed_approvers: Optional[Sequence[str]] = None,
        allow_already_consumed_for_idempotent_key: bool = False,
    ) -> Dict[str, Any]:
        """Verify HMAC human-approval signature & atomically consume single-use challenge."""
        actor = str(approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            return {"ok": False, "status": "UNAUTHORIZED_APPROVER", "message": "Human approver identity required."}
        if allowed_approvers is not None:
            allowed_set = {str(a).strip().lower() for a in allowed_approvers if str(a).strip()}
            if actor.lower() not in allowed_set:
                return {
                    "ok": False,
                    "status": "UNAUTHORIZED_APPROVER",
                    "message": f"Approver '{actor}' is not in allowed_approvers.",
                }
        cid = str(challenge_id or "").strip()
        tok = str(approval_token or "").strip()
        if not cid or not tok:
            return {
                "ok": False,
                "status": "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN",
                "message": "Trusted local human confirmation token (`challenge_id` + `approval_token`) is required; LLM self-approval is forbidden.",
            }

        key_path = _resolve_owner_key_path(self.db_path.parent, self._explicit_key_path)
        try:
            key_bytes = _load_owner_hmac_key(key_path)
        except FileNotFoundError:
            return {
                "ok": False,
                "status": "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN",
                "message": "Local owner approval signing key not initialized.",
            }

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            ver = self._verify_and_consume_challenge_tx(
                conn,
                key_bytes=key_bytes,
                cid=cid,
                tok=tok,
                actor=actor,
                expected_workflow=expected_workflow,
                expected_scope=expected_scope,
                expected_digest=expected_digest,
                expected_export_mode=expected_export_mode,
                expected_period=expected_period,
                allow_already_consumed_for_idempotent_key=allow_already_consumed_for_idempotent_key,
            )
            if not ver["ok"]:
                conn.execute("ROLLBACK")
                return ver
            conn.execute("COMMIT")
            return ver
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def record_or_get_approval(
        self,
        *,
        workflow: str,
        blueprint_sha256: str,
        export_mode: str,
        verification_tier: str,
        approved_by: str,
        challenge_id: str = "",
        manifest_sha256: str = "",
        zip_sha256: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        promote_if_stale: bool = True,
    ) -> Dict[str, Any]:
        """Atomically record approval or return existing idempotent receipt for identical request."""
        actor = str(approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_APPROVER: {approved_by!r}")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                """
                SELECT * FROM approval_receipts
                WHERE workflow = ? AND blueprint_sha256 = ? AND export_mode = ? AND approved_by = ?
                """,
                (workflow, blueprint_sha256, export_mode, actor),
            ).fetchone()
            if existing is not None:
                max_row = conn.execute(
                    "SELECT MAX(seq) AS m FROM approval_receipts WHERE workflow = ?",
                    (workflow,),
                ).fetchone()
                if promote_if_stale and max_row is not None and int(max_row["m"] or 0) > int(existing["seq"]):
                    # Revert re-confirmation (H1 -> H2 -> H1): promote to a new highest monotonic seq
                    now = _utc_now()
                    receipt_id = str(existing["receipt_id"] or "")
                    if not receipt_id:
                        rid_raw = f"{workflow}|{blueprint_sha256}|{export_mode}|{actor}"
                        receipt_id = "APR-" + hashlib.sha256(rid_raw.encode("utf-8")).hexdigest()[:16].upper()
                    eff_verification_tier = verification_tier or str(existing["verification_tier"] or "")
                    eff_challenge_id = challenge_id or str(existing["challenge_id"] or "")
                    eff_manifest_sha = str(manifest_sha256 or "")
                    eff_zip_sha = str(zip_sha256 or "")
                    eff_meta_json = (
                        json.dumps(metadata, ensure_ascii=False, sort_keys=True)
                        if metadata is not None
                        else str(existing["metadata_json"] or "{}")
                    )
                    conn.execute(
                        "DELETE FROM approval_receipts WHERE seq = ?",
                        (existing["seq"],),
                    )
                    conn.execute(
                        """
                        INSERT INTO approval_receipts (
                            receipt_id, workflow, blueprint_sha256, export_mode, verification_tier,
                            approved_by, challenge_id, approved_utc, manifest_sha256, zip_sha256, metadata_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            receipt_id,
                            workflow,
                            blueprint_sha256,
                            export_mode,
                            eff_verification_tier,
                            actor,
                            eff_challenge_id,
                            now,
                            eff_manifest_sha,
                            eff_zip_sha,
                            eff_meta_json,
                        ),
                    )
                    conn.execute("COMMIT")
                    _chmod_0600_sqlite_family(self.db_path)
                    return {
                        "idempotent_replay": False,
                        "receipt_id": receipt_id,
                        "workflow": workflow,
                        "blueprint_sha256": blueprint_sha256,
                        "export_mode": export_mode,
                        "verification_tier": eff_verification_tier,
                        "approved_by": actor,
                        "challenge_id": eff_challenge_id,
                        "approved_utc": now,
                        "manifest_sha256": eff_manifest_sha,
                        "zip_sha256": eff_zip_sha,
                    }
                conn.execute("COMMIT")
                return {
                    "idempotent_replay": True,
                    "receipt_id": existing["receipt_id"],
                    "workflow": existing["workflow"],
                    "blueprint_sha256": existing["blueprint_sha256"],
                    "export_mode": existing["export_mode"],
                    "verification_tier": existing["verification_tier"],
                    "approved_by": existing["approved_by"],
                    "challenge_id": existing["challenge_id"],
                    "approved_utc": existing["approved_utc"],
                    "manifest_sha256": existing["manifest_sha256"],
                    "zip_sha256": existing["zip_sha256"],
                }
            now = _utc_now()
            rid_raw = f"{workflow}|{blueprint_sha256}|{export_mode}|{actor}"
            receipt_id = "APR-" + hashlib.sha256(rid_raw.encode("utf-8")).hexdigest()[:16].upper()
            conn.execute(
                """
                INSERT INTO approval_receipts (
                    receipt_id, workflow, blueprint_sha256, export_mode, verification_tier,
                    approved_by, challenge_id, approved_utc, manifest_sha256, zip_sha256, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_id,
                    workflow,
                    blueprint_sha256,
                    export_mode,
                    verification_tier,
                    actor,
                    challenge_id,
                    now,
                    manifest_sha256,
                    zip_sha256,
                    json.dumps(metadata or {}, ensure_ascii=False, sort_keys=True),
                ),
            )
            conn.execute("COMMIT")
            _chmod_0600_sqlite_family(self.db_path)
            return {
                "idempotent_replay": False,
                "receipt_id": receipt_id,
                "workflow": workflow,
                "blueprint_sha256": blueprint_sha256,
                "export_mode": export_mode,
                "verification_tier": verification_tier,
                "approved_by": actor,
                "challenge_id": challenge_id,
                "approved_utc": now,
                "manifest_sha256": manifest_sha256,
                "zip_sha256": zip_sha256,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def find_approval(
        self,
        *,
        workflow: str,
        blueprint_sha256: str,
        export_mode: Optional[str] = None,
        approved_by: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            q = "SELECT * FROM approval_receipts WHERE workflow = ? AND blueprint_sha256 = ?"
            params: List[Any] = [workflow, blueprint_sha256]
            if export_mode is not None:
                q += " AND export_mode = ?"
                params.append(export_mode)
            if approved_by is not None:
                q += " AND approved_by = ?"
                params.append(approved_by)
            q += " ORDER BY seq DESC LIMIT 1"
            row = conn.execute(q, params).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def update_approval_zip_sha256(
        self,
        *,
        workflow: str,
        blueprint_sha256: str,
        zip_sha256: str,
        manifest_sha256: str,
        export_mode: Optional[str] = None,
        approved_by: Optional[str] = None,
    ) -> bool:
        """Update `zip_sha256` and `manifest_sha256` on the matching latest approval receipt."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            q = "SELECT seq FROM approval_receipts WHERE workflow = ? AND blueprint_sha256 = ?"
            params: List[Any] = [workflow, blueprint_sha256]
            eff_mode = str(export_mode or "").strip() if export_mode is not None else ""
            if eff_mode:
                q += " AND export_mode = ?"
                params.append(eff_mode)
            eff_actor = str(approved_by or "").strip() if approved_by is not None else ""
            if eff_actor:
                q += " AND LOWER(approved_by) = LOWER(?)"
                params.append(eff_actor)
            if eff_mode:
                q += " ORDER BY seq DESC LIMIT 1"
            else:
                q += (
                    " ORDER BY CASE WHEN export_mode IN ('production', 'unverified_template_only')"
                    " THEN 0 ELSE 1 END, seq DESC LIMIT 1"
                )
            row = conn.execute(q, params).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                """
                UPDATE approval_receipts
                SET zip_sha256 = ?, manifest_sha256 = ?
                WHERE seq = ?
                """,
                (str(zip_sha256 or ""), str(manifest_sha256 or ""), row["seq"]),
            )
            conn.execute("COMMIT")
            _chmod_0600_sqlite_family(self.db_path)
            return True
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def record_holdout_verification(
        self,
        *,
        workflow: str,
        blueprint_sha256: str,
        holdout_period: str,
        passed: bool,
        cells_matched: int,
        cells_checked: int,
        summary: Dict[str, Any],
        period_bounds: str = "",
        inputs_digest: str = "",
    ) -> Dict[str, Any]:
        now = _utc_now()
        vid = "HLD-" + secrets.token_hex(8).upper()
        p_bounds = str(period_bounds or "").strip()
        in_dig = str(inputs_digest or "").strip()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO holdout_verifications (
                    verification_id, workflow, blueprint_sha256, holdout_period,
                    period_bounds, inputs_digest,
                    passed, cells_matched, cells_checked, verified_utc, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vid,
                    workflow,
                    blueprint_sha256,
                    holdout_period,
                    p_bounds,
                    in_dig,
                    1 if passed else 0,
                    int(cells_matched),
                    int(cells_checked),
                    now,
                    json.dumps(summary, ensure_ascii=False, sort_keys=True),
                ),
            )
            conn.execute("COMMIT")
            _chmod_0600_sqlite_family(self.db_path)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return {
            "verification_id": vid,
            "workflow": workflow,
            "blueprint_sha256": blueprint_sha256,
            "holdout_period": holdout_period,
            "period_bounds": p_bounds,
            "inputs_digest": in_dig,
            "passed": bool(passed),
            "verified_utc": now,
        }

    def has_passed_holdout(self, workflow: str, blueprint_sha256: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT * FROM holdout_verifications
                WHERE workflow = ? AND blueprint_sha256 = ? AND passed = 1
                ORDER BY seq DESC LIMIT 1
                """,
                (workflow, blueprint_sha256),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def is_holdout_period_contaminated(
        self,
        workflow: str,
        holdout_period: str,
        current_blueprint_sha256: str,
        period_bounds: str = "",
        inputs_digest: str = "",
    ) -> bool:
        """Return True if a prior FAILED holdout on a different blueprint matches period, bounds/overlap, or inputs_digest."""
        cur_period = str(holdout_period or "").strip()
        cur_bounds = str(period_bounds or "").strip() or _try_canonicalize_period_bounds(cur_period)
        cur_interval = _parse_period_bounds_interval(cur_bounds) if cur_bounds else None
        cur_inputs = str(inputs_digest or "").strip()

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT holdout_period, period_bounds, inputs_digest
                FROM holdout_verifications
                WHERE workflow = ? AND passed = 0 AND blueprint_sha256 != ?
                """,
                (workflow, current_blueprint_sha256),
            ).fetchall()
            for row in rows:
                if row["holdout_period"] == cur_period:
                    return True
                row_inputs = str(row["inputs_digest"] or "").strip()
                if cur_inputs and row_inputs and cur_inputs == row_inputs:
                    return True
                row_bounds = str(row["period_bounds"] or "").strip() or _try_canonicalize_period_bounds(
                    row["holdout_period"]
                )
                if cur_bounds and row_bounds:
                    if cur_bounds == row_bounds:
                        return True
                    if cur_interval is not None:
                        row_interval = _parse_period_bounds_interval(row_bounds)
                        if (
                            row_interval is not None
                            and cur_interval[0] <= row_interval[1]
                            and row_interval[0] <= cur_interval[1]
                        ):
                            return True
            return False
        finally:
            conn.close()

    def _check_period_close_eligibility_tx(
        self,
        conn: sqlite3.Connection,
        *,
        workflow: str,
        period: str,
        run_digest: str,
        period_bounds: str = "",
    ) -> Dict[str, Any]:
        """Check active (`reopened = 0`) period closes for overlap/idempotency inside an active DB connection."""
        cur_period = str(period or "").strip()
        cur_bounds = _canonical_period_bounds(cur_period, period_bounds)
        rows = conn.execute(
            """
            SELECT * FROM period_close_receipts
            WHERE workflow = ? AND reopened = 0
            ORDER BY seq DESC
            """,
            (workflow,),
        ).fetchall()
        idempotent_match: Optional[Dict[str, Any]] = None
        for row in rows:
            row_period = str(row["period"] or "").strip()
            row_bounds = _canonical_period_bounds(row_period, str(row["period_bounds"] or ""))
            same_period = row_period == cur_period
            same_bounds = bool(cur_bounds and row_bounds and cur_bounds == row_bounds)
            overlaps = bool(
                cur_bounds
                and row_bounds
                and (same_bounds or _intervals_overlap_inclusive(cur_bounds, row_bounds))
            )
            if same_period or overlaps:
                if row["run_digest"] == run_digest and (same_period or same_bounds):
                    if idempotent_match is None:
                        idempotent_match = dict(row)
                    continue
                raise PermissionError(
                    f"PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED: period '{cur_period}' overlaps already-closed "
                    f"period '{row_period}' with a different run_digest; reopen via signed human approval first."
                )
        if idempotent_match is not None:
            return {"eligible": True, "idempotent_replay": True, "existing": idempotent_match}
        return {"eligible": True, "idempotent_replay": False, "existing": None}

    def check_period_close_eligibility(
        self,
        *,
        workflow: str,
        period: str,
        run_digest: str,
        period_bounds: str = "",
    ) -> Dict[str, Any]:
        """Non-destructive pre-check verifying whether `(workflow, period, run_digest)` can close or idempotently replay."""
        conn = self._connect()
        try:
            return self._check_period_close_eligibility_tx(
                conn,
                workflow=workflow,
                period=period,
                run_digest=run_digest,
                period_bounds=period_bounds,
            )
        finally:
            conn.close()

    def get_active_period_close(
        self,
        workflow: str,
        period: str,
        *,
        period_bounds: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Return the currently active (`reopened = 0`) period-close receipt matching `period` or exact canonical `period_bounds`."""
        cur_period = str(period or "").strip()
        cur_bounds = _canonical_period_bounds(cur_period, period_bounds)
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT * FROM period_close_receipts
                WHERE workflow = ? AND reopened = 0
                ORDER BY seq DESC
                """,
                (workflow,),
            ).fetchall()
            for row in rows:
                row_period = str(row["period"] or "").strip()
                if row_period == cur_period:
                    return dict(row)
                if cur_bounds:
                    row_bounds = _canonical_period_bounds(row_period, str(row["period_bounds"] or ""))
                    if row_bounds and row_bounds == cur_bounds:
                        return dict(row)
            return None
        finally:
            conn.close()

    def reopen_closed_period(
        self,
        *,
        workflow: str,
        period: str,
        challenge_id: str,
        approval_token: str,
        approved_by: str,
        reason: str = "",
        allowed_approvers: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Atomically verify single-use HMAC challenge (`scope='period_reopen'`) and mark active close reopened."""
        actor = str(approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_APPROVER: {approved_by!r}")
        if allowed_approvers is not None:
            allowed_set = {str(a).strip().lower() for a in allowed_approvers if str(a).strip()}
            if actor.lower() not in allowed_set:
                raise PermissionError(f"UNAUTHORIZED_APPROVER: Approver '{actor}' is not in allowed_approvers.")
        cid = str(challenge_id or "").strip()
        tok = str(approval_token or "").strip()
        if not cid or not tok:
            raise PermissionError(
                "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN: Trusted local human confirmation token is required to reopen a closed period."
            )

        key_path = _resolve_owner_key_path(self.db_path.parent, self._explicit_key_path)
        try:
            key_bytes = _load_owner_hmac_key(key_path)
        except FileNotFoundError as exc:
            raise PermissionError(
                "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN: Local owner approval signing key not initialized."
            ) from exc

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            active = conn.execute(
                """
                SELECT * FROM period_close_receipts
                WHERE workflow = ? AND period = ? AND reopened = 0
                LIMIT 1
                """,
                (workflow, period),
            ).fetchone()
            if active is None:
                conn.execute("ROLLBACK")
                raise ValueError(f"NO_ACTIVE_PERIOD_CLOSE: {workflow}/{period}")

            ver = self._verify_and_consume_challenge_tx(
                conn,
                key_bytes=key_bytes,
                cid=cid,
                tok=tok,
                actor=actor,
                expected_workflow=workflow,
                expected_scope="period_reopen",
                expected_digest=active["run_digest"],
                expected_export_mode="reopen",
                expected_period=period,
                allow_already_consumed_for_idempotent_key=False,
            )
            if not ver["ok"]:
                conn.execute("ROLLBACK")
                raise PermissionError(f"{ver['status']}: {ver['message']}")

            now = _utc_now()
            reopen_id = "REO-" + secrets.token_hex(8).upper()
            clean_reason = str(reason or "").strip()
            conn.execute(
                """
                UPDATE period_close_receipts
                SET reopened = 1, reopen_receipt_id = ?
                WHERE close_id = ? AND reopened = 0
                """,
                (reopen_id, active["close_id"]),
            )
            conn.execute(
                """
                INSERT INTO period_reopen_receipts (
                    reopen_receipt_id, close_id, workflow, period, prior_run_digest,
                    reopened_by, challenge_id, reason, reopened_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    reopen_id,
                    active["close_id"],
                    workflow,
                    period,
                    active["run_digest"],
                    actor,
                    cid,
                    clean_reason,
                    now,
                ),
            )
            conn.execute("COMMIT")
            _chmod_0600_sqlite_family(self.db_path)
            return {
                "ok": True,
                "reopen_receipt_id": reopen_id,
                "close_id": active["close_id"],
                "workflow": workflow,
                "period": period,
                "prior_run_digest": active["run_digest"],
                "reopened_by": actor,
                "approved_by": actor,
                "challenge_id": cid,
                "reason": clean_reason,
                "reopened_utc": now,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _verify_challenge_dict_tx(
        self,
        conn: sqlite3.Connection,
        verify_challenge: Dict[str, Any],
        *,
        expected_workflow: str,
        expected_digest: str,
        expected_period: str,
        fallback_challenge_id: str = "",
        fallback_approved_by: str = "",
        allow_already_consumed_for_idempotent_key: bool = False,
    ) -> Tuple[str, str]:
        """Validate actor/token/HMAC and consume challenge inside an active BEGIN IMMEDIATE tx; raises PermissionError on failure."""
        actor = str(verify_challenge.get("approved_by") or fallback_approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError("UNAUTHORIZED_APPROVER: Human approver identity required.")
        allowed_approvers = verify_challenge.get("allowed_approvers")
        if allowed_approvers is not None:
            allowed_set = {str(a).strip().lower() for a in allowed_approvers if str(a).strip()}
            if actor.lower() not in allowed_set:
                raise PermissionError(
                    f"UNAUTHORIZED_APPROVER: Approver '{actor}' is not in allowed_approvers."
                )
        cid = str(verify_challenge.get("challenge_id") or fallback_challenge_id or "").strip()
        tok = str(verify_challenge.get("approval_token") or "").strip()
        if not cid or not tok:
            raise PermissionError(
                "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN: Trusted local human confirmation token "
                "(`challenge_id` + `approval_token`) is required; LLM self-approval is forbidden."
            )
        key_path = _resolve_owner_key_path(self.db_path.parent, self._explicit_key_path)
        try:
            key_bytes = _load_owner_hmac_key(key_path)
        except FileNotFoundError as exc:
            raise PermissionError(
                "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN: Local owner approval signing key not initialized."
            ) from exc

        expected_scope = str(verify_challenge.get("expected_scope") or "period_close")
        expected_export_mode = str(verify_challenge.get("expected_export_mode") or "finalize")
        ver = self._verify_and_consume_challenge_tx(
            conn,
            key_bytes=key_bytes,
            cid=cid,
            tok=tok,
            actor=actor,
            expected_workflow=expected_workflow,
            expected_scope=expected_scope,
            expected_digest=expected_digest,
            expected_export_mode=expected_export_mode,
            expected_period=expected_period,
            allow_already_consumed_for_idempotent_key=allow_already_consumed_for_idempotent_key,
        )
        if not ver.get("ok"):
            raise PermissionError(f"{ver.get('status')}: {ver.get('message')}")
        return cid, actor

    def record_or_get_period_close(
        self,
        *,
        workflow: str,
        blueprint_sha256: str,
        period: str,
        run_digest: str,
        inputs_digest: str,
        rules_digest: str,
        approved_by: str,
        challenge_id: str,
        report_xlsx_sha256: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        period_bounds: str = "",
        verify_challenge: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        cur_period = str(period or "").strip()
        cur_bounds = _canonical_period_bounds(cur_period, period_bounds)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            elig = self._check_period_close_eligibility_tx(
                conn,
                workflow=workflow,
                period=cur_period,
                run_digest=run_digest,
                period_bounds=cur_bounds,
            )
            if elig["idempotent_replay"]:
                if verify_challenge is not None:
                    self._verify_challenge_dict_tx(
                        conn,
                        verify_challenge,
                        expected_workflow=workflow,
                        expected_digest=run_digest,
                        expected_period=cur_period,
                        fallback_challenge_id=challenge_id,
                        fallback_approved_by=approved_by,
                        allow_already_consumed_for_idempotent_key=True,
                    )
                conn.execute("COMMIT")
                out = dict(elig["existing"])
                out["idempotent_replay"] = True
                return out

            eff_challenge_id = str(challenge_id or "").strip()
            eff_approved_by = str(approved_by or "").strip()
            if verify_challenge is not None:
                eff_challenge_id, eff_approved_by = self._verify_challenge_dict_tx(
                    conn,
                    verify_challenge,
                    expected_workflow=workflow,
                    expected_digest=run_digest,
                    expected_period=cur_period,
                    fallback_challenge_id=eff_challenge_id,
                    fallback_approved_by=eff_approved_by,
                    allow_already_consumed_for_idempotent_key=False,
                )

            now = _utc_now()
            cid = "CLS-" + hashlib.sha256(f"{workflow}|{cur_period}|{run_digest}".encode("utf-8")).hexdigest()[:16].upper()
            if conn.execute("SELECT 1 FROM period_close_receipts WHERE close_id = ?", (cid,)).fetchone() is not None:
                cid = "CLS-" + secrets.token_hex(8).upper()
            conn.execute(
                """
                INSERT INTO period_close_receipts (
                    close_id, workflow, blueprint_sha256, period, period_bounds, run_digest,
                    inputs_digest, rules_digest, approved_by, challenge_id, approved_utc,
                    report_xlsx_sha256, metadata_json, reopened, reopen_receipt_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '')
                """,
                (
                    cid, workflow, blueprint_sha256, cur_period, cur_bounds, run_digest,
                    inputs_digest, rules_digest, eff_approved_by, eff_challenge_id, now,
                    report_xlsx_sha256, json.dumps(metadata or {}, ensure_ascii=False, sort_keys=True),
                ),
            )
            conn.execute("COMMIT")
            _chmod_0600_sqlite_family(self.db_path)
            return {
                "idempotent_replay": False,
                "close_id": cid,
                "workflow": workflow,
                "blueprint_sha256": blueprint_sha256,
                "period": cur_period,
                "period_bounds": cur_bounds,
                "run_digest": run_digest,
                "inputs_digest": inputs_digest,
                "rules_digest": rules_digest,
                "approved_by": eff_approved_by,
                "challenge_id": eff_challenge_id,
                "approved_utc": now,
                "report_xlsx_sha256": report_xlsx_sha256,
                "reopened": 0,
                "reopen_receipt_id": "",
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def latest_approval(self, workflow: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM approval_receipts WHERE workflow = ? ORDER BY seq DESC LIMIT 1",
                (workflow,),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def latest_approval_for_blueprint(
        self,
        workflow: str,
        blueprint_sha256: str,
        *,
        export_mode: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            q = "SELECT * FROM approval_receipts WHERE workflow = ? AND blueprint_sha256 = ?"
            params: List[Any] = [workflow, blueprint_sha256]
            if export_mode is not None:
                q += " AND export_mode = ?"
                params.append(export_mode)
            q += " ORDER BY seq DESC LIMIT 1"
            row = conn.execute(q, params).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def list_holdouts(self, workflow: str) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM holdout_verifications WHERE workflow = ? ORDER BY seq DESC",
                (workflow,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def list_period_closes(self, workflow: str) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM period_close_receipts WHERE workflow = ? ORDER BY seq DESC",
                (workflow,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()
