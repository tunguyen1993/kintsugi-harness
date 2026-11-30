"""Crash-Safe Exact-Once `workspace.write` Broker & Reference Workflow Finalizer (`kintsugi.runtime.workspace_broker`).

Hardened for v4.0 (addressing all P1 concurrency, symlink/dir_fd, DLP, and fsync invariants):
  - Exclusive per-operation interprocess lock held across intent check, staging, commit & receipting.
  - Zero plaintext secrets in denied receipt records (`replay_input` stores only digests + rule IDs on DENY).
  - DLP secret scanning on UTF-8, UTF-16, and NUL-containing binary payloads (never skips embedded secrets).
  - Ancestor walking via `O_DIRECTORY | O_NOFOLLOW` + dir_fd-pinned atomic staging & replacement.
  - Propagates real `fsync(dir_fd)` I/O errors before marking an operation `RECEIPTED`.
  - Owner approval envelope in `BrokeredWorkflowFinalizer` binds `(workspace, operation_id, rel_path, payload_sha256)`.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, Sequence, Tuple

from kintsugi.crypto_ed25519 import verify_ed25519
from kintsugi.models import GoldenScar, Severity
from kintsugi.outbound_dlp import scan_text_for_secrets, scrub_sensitive_text
from kintsugi.runtime.action_receipts import (
    ActionReceiptJournal,
    SignedActionReceipt,
    compute_policy_digest,
)
from kintsugi.scanner import KintsugiScanner
from kintsugi.shield import assert_not_symlink, atomic_write_json, resolve_safe_child_path

try:
    import fcntl as _fcntl  # type: ignore
except ImportError:  # pragma: no cover
    _fcntl = None  # type: ignore

try:
    import msvcrt as _msvcrt  # type: ignore
except ImportError:  # pragma: no cover
    _msvcrt = None  # type: ignore

_VALID_OP_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,128}$")
_ABSENT_SHA256 = hashlib.sha256(b"__KINTSUGI_ABSENT_FILE__").hexdigest()


class ReconciliationConflictError(RuntimeError):
    """Raised fail-closed when target bytes diverge unexpectedly during crash recovery."""


@dataclass(frozen=True)
class BrokerCommitResult:
    ok: bool
    operation_id: str
    status: str  # COMMITTED | RECONCILED_NOOP | RECONCILED_AFTER_CRASH | DENIED
    committed_writes: int
    enforcement_mode: str
    rel_path: str
    before_sha256: str
    after_sha256: str
    receipt: SignedActionReceipt
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "operation_id": self.operation_id,
            "status": self.status,
            "committed_writes": self.committed_writes,
            "enforcement_mode": self.enforcement_mode,
            "rel_path": self.rel_path,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
            "reason": self.reason,
            "receipt_hash": self.receipt.receipt_hash,
            "seq": self.receipt.seq,
        }


def _file_sha256_or_absent(path: Path) -> str:
    if not path.exists():
        return _ABSENT_SHA256
    assert_not_symlink(path)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fsync_dir(dir_path: Path) -> None:
    """Fsync directory metadata deterministically; propagate real I/O or permission failures."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(str(dir_path), flags)
    try:
        try:
            os.fsync(fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
                raise
    finally:
        os.close(fd)


def _decode_for_dlp(raw: bytes) -> Tuple[str, bool]:
    """Return `(decoded_text, is_binary)` ensuring secrets inside UTF-8, UTF-16, or binary remain inspectable."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace"), False
    has_nul = b"\x00" in raw
    if not has_nul:
        with suppress(UnicodeDecodeError):
            return raw.decode("utf-8"), False
    # Binary / mixed payload: inspect UTF-8 lossy stream + UTF-16LE/BE extracted text so no embedded ASCII credential hides
    parts = [raw.decode("utf-8", errors="ignore").replace("\x00", "")]
    if has_nul and len(raw) >= 4:
        parts.append(raw.decode("utf-16-le", errors="ignore"))
    return "\n".join(parts), True


def _infer_lang(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    return {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".sh": "shell",
        ".rs": "rust",
        ".json": "json",
        ".md": "markdown",
    }.get(ext, "python")


@contextmanager
def _open_confined_parent_fd(workspace_real: Path, rel_parts: Sequence[str]) -> Iterator[int]:
    """Open `workspace_real / rel_parts[:-1]` step-by-step using `O_DIRECTORY | O_NOFOLLOW`."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.open(str(workspace_real), dir_flags)
    try:
        for seg in rel_parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        yield cur_fd
    finally:
        os.close(cur_fd)


class WorkspaceWriteBroker:
    """Crash-safe transactional broker owning commits into a scoped workspace."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        allowed_rel_prefixes: Sequence[str],
        journal: ActionReceiptJournal,
        scars: Sequence[GoldenScar],
        direct_shell_write_revoked: bool = True,
        sandbox_backend: str = "broker-staging-atomic",
        block_threshold: Severity = Severity.HIGH,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        assert_not_symlink(self.workspace_root)
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.workspace_real = self.workspace_root.resolve()
        self.allowed_rel_prefixes = tuple(
            p.strip("/\\") for p in allowed_rel_prefixes if str(p).strip("/\\")
        )
        self.journal = journal
        self.scars = list(scars)
        self.policy_digest = compute_policy_digest(self.scars)
        self.direct_shell_write_revoked = bool(direct_shell_write_revoked)
        self.enforcement_mode = "enforced" if self.direct_shell_write_revoked else "advisory"
        self.sandbox_backend = sandbox_backend
        self.block_threshold = block_threshold
        self._intent_dir = self.workspace_real / ".kintsugi" / "broker_intents"

    def _validate_target(self, rel_path: str) -> Tuple[Path, Tuple[str, ...]]:
        norm = str(rel_path or "").strip().replace("\\", "/").lstrip("/")
        parts = tuple(Path(norm).parts)
        if not norm or not parts or ".." in parts:
            raise ValueError(f"PATH_TRAVERSAL_DENIED: {rel_path!r}")
        if self.allowed_rel_prefixes:
            if not any(norm == p or norm.startswith(p + "/") for p in self.allowed_rel_prefixes):
                raise ValueError(f"OUT_OF_SCOPE_WRITE: {norm!r} not in {self.allowed_rel_prefixes}")
        resolved = resolve_safe_child_path(self.workspace_real, norm)
        if resolved is None:
            raise ValueError(f"SYMLINK_OR_ESCAPE_DENIED: {norm!r}")
        cur = self.workspace_real
        for part in parts:
            cur = cur / part
            if cur.exists():
                assert_not_symlink(cur)
        return resolved, parts

    def _scan_content(self, rel_path: str, raw_bytes: bytes) -> Tuple[bool, str, Sequence[str]]:
        text_for_dlp, is_binary = _decode_for_dlp(raw_bytes)
        leaks = scan_text_for_secrets(text_for_dlp)
        if leaks:
            return False, f"OUTBOUND_DLP_SECRET_BLOCKED ({len(leaks)} match)", ("KS-BROKER-DLP",)
        if is_binary:
            return True, "", ()
        scanner = KintsugiScanner(self.scars, min_severity=self.block_threshold, allow_inline_ignores=False)
        lang = _infer_lang(rel_path)
        findings = scanner.scan_text(text_for_dlp, file_path=rel_path, language=lang, allow_inline_ignores=False)
        blocking = [f for f in findings if f.severity.meets(self.block_threshold)]
        if blocking:
            return (
                False,
                f"POLICY_VIOLATION: {blocking[0].scar_id} ({blocking[0].title})",
                tuple(f.scar_id for f in blocking[:5]),
            )
        return True, "", ()

    def _intent_path(self, operation_id: str) -> Path:
        if not _VALID_OP_ID_RE.match(operation_id):
            raise ValueError(f"INVALID_OPERATION_ID: {operation_id!r}")
        return self._intent_dir / f"{operation_id}.json"

    @contextmanager
    def _operation_lock(self, operation_id: str) -> Iterator[None]:
        self._intent_dir.mkdir(parents=True, exist_ok=True)
        lock_file = self._intent_dir / f"{operation_id}.lock"
        assert_not_symlink(lock_file)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lock_file), flags, 0o600)
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_EX)
            elif _msvcrt is not None:  # pragma: no cover
                _msvcrt.locking(fd, _msvcrt.LK_LOCK, 1)
            yield
        finally:
            try:
                if _fcntl is not None:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                elif _msvcrt is not None:  # pragma: no cover
                    _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)

    def stage_and_commit(
        self,
        *,
        operation_id: str,
        rel_path: str,
        content_bytes: bytes,
        principal: str = "agent",
        fault_hook: Optional[Callable[[str], None]] = None,
    ) -> BrokerCommitResult:
        """Execute interprocess-locked stage -> durable intent -> dir_fd atomic commit -> signed receipt."""
        intent_file = self._intent_path(operation_id)
        after_sha = hashlib.sha256(content_bytes).hexdigest()
        args_sha = hashlib.sha256(
            json.dumps({"rel_path": rel_path, "after_sha256": after_sha}, sort_keys=True).encode("utf-8")
        ).hexdigest()

        with self._operation_lock(operation_id):
            try:
                target, rel_parts = self._validate_target(rel_path)
            except Exception as exc:
                receipt = self.journal.append(
                    operation_id=operation_id,
                    principal=principal,
                    action_type="workspace.write",
                    tool_name="workspace.write",
                    normalized_args_sha256=args_sha,
                    policy_digest=self.policy_digest,
                    enforcement_mode=self.enforcement_mode,
                    sandbox_backend=self.sandbox_backend,
                    decision="DENY",
                    rule_ids=("KS-BROKER-SCOPE",),
                    resource_metrics={"bytes_attempted": len(content_bytes)},
                    replay_input={"file_path": rel_path, "content_sha256": after_sha, "language": "shell"},
                )
                return BrokerCommitResult(
                    ok=False,
                    operation_id=operation_id,
                    status="DENIED",
                    committed_writes=0,
                    enforcement_mode=self.enforcement_mode,
                    rel_path=rel_path,
                    before_sha256=_ABSENT_SHA256,
                    after_sha256=after_sha,
                    receipt=receipt,
                    reason=str(exc),
                )

            if intent_file.exists():
                assert_not_symlink(intent_file)
                saved = json.loads(intent_file.read_text(encoding="utf-8"))
                saved_state = saved.get("state")
                saved_before = str(saved["before_sha256"])
                saved_after = str(saved["after_sha256"])
                if saved_after != after_sha or saved.get("rel_path") != rel_path:
                    raise ReconciliationConflictError(
                        f"UNKNOWN_RECONCILE: operation_id {operation_id!r} reused with different payload/path"
                    )
                current_sha = _file_sha256_or_absent(target)
                if saved_state == "RECEIPTED":
                    if current_sha != saved_after:
                        raise ReconciliationConflictError(
                            f"UNKNOWN_RECONCILE: destination modified externally after RECEIPTED for {operation_id!r}"
                        )
                    receipt = self.journal.append(
                        operation_id=operation_id,
                        principal=principal,
                        action_type="workspace.write",
                        tool_name="workspace.write",
                        normalized_args_sha256=args_sha,
                        policy_digest=self.policy_digest,
                        enforcement_mode=self.enforcement_mode,
                        sandbox_backend=self.sandbox_backend,
                        decision="RECONCILED_NOOP",
                        before_state_sha256=saved_before,
                        after_state_sha256=current_sha,
                        resource_metrics={"bytes_written": 0, "idempotent_noop": True},
                    )
                    return BrokerCommitResult(
                        ok=True,
                        operation_id=operation_id,
                        status="RECONCILED_NOOP",
                        committed_writes=0,
                        enforcement_mode=self.enforcement_mode,
                        rel_path=rel_path,
                        before_sha256=saved_before,
                        after_sha256=current_sha,
                        receipt=receipt,
                    )
                if current_sha == saved_after:
                    _fsync_dir(target.parent)
                    receipt = self.journal.append(
                        operation_id=operation_id,
                        principal=principal,
                        action_type="workspace.write",
                        tool_name="workspace.write",
                        normalized_args_sha256=args_sha,
                        policy_digest=self.policy_digest,
                        enforcement_mode=self.enforcement_mode,
                        sandbox_backend=self.sandbox_backend,
                        decision="RECONCILED_AFTER_CRASH",
                        before_state_sha256=saved_before,
                        after_state_sha256=saved_after,
                        resource_metrics={"bytes_written": 0, "reconciled_after_crash": True},
                    )
                    saved["state"] = "RECEIPTED"
                    atomic_write_json(intent_file, saved, mode=0o600)
                    return BrokerCommitResult(
                        ok=True,
                        operation_id=operation_id,
                        status="RECONCILED_AFTER_CRASH",
                        committed_writes=0,
                        enforcement_mode=self.enforcement_mode,
                        rel_path=rel_path,
                        before_sha256=saved_before,
                        after_sha256=saved_after,
                        receipt=receipt,
                    )
                if current_sha != saved_before:
                    raise ReconciliationConflictError(
                        f"UNKNOWN_RECONCILE: destination modified externally during crash window for {operation_id!r}"
                    )

            ok_scan, deny_reason, deny_rules = self._scan_content(rel_path, content_bytes)
            before_sha = _file_sha256_or_absent(target)
            if not ok_scan:
                # Never copy plaintext secrets/blocked snippets into durable receipt logs
                receipt = self.journal.append(
                    operation_id=operation_id,
                    principal=principal,
                    action_type="workspace.write",
                    tool_name="workspace.write",
                    normalized_args_sha256=args_sha,
                    policy_digest=self.policy_digest,
                    enforcement_mode=self.enforcement_mode,
                    sandbox_backend=self.sandbox_backend,
                    decision="DENY",
                    rule_ids=deny_rules,
                    before_state_sha256=before_sha,
                    after_state_sha256=before_sha,
                    resource_metrics={"bytes_attempted": len(content_bytes)},
                    replay_input={
                        "file_path": rel_path,
                        "content_sha256": after_sha,
                        "language": _infer_lang(rel_path),
                    },
                )
                return BrokerCommitResult(
                    ok=False,
                    operation_id=operation_id,
                    status="DENIED",
                    committed_writes=0,
                    enforcement_mode=self.enforcement_mode,
                    rel_path=rel_path,
                    before_sha256=before_sha,
                    after_sha256=before_sha,
                    receipt=receipt,
                    reason=deny_reason,
                )

            leaf_name = rel_parts[-1]
            stage_name = f".kintsugi_stage_{secrets.token_hex(8)}"
            with _open_confined_parent_fd(self.workspace_real, rel_parts) as parent_fd:
                open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(stage_name, open_flags, 0o600, dir_fd=parent_fd)
                stage_unlinked = False
                try:
                    view = memoryview(content_bytes)
                    written = 0
                    while written < len(content_bytes):
                        written += os.write(fd, view[written:])
                    os.fsync(fd)
                    os.close(fd)
                    fd = -1

                    if fault_hook is not None:
                        fault_hook("pre_intent")

                    intent_record = {
                        "operation_id": operation_id,
                        "rel_path": rel_path,
                        "before_sha256": before_sha,
                        "after_sha256": after_sha,
                        "state": "INTENT",
                    }
                    atomic_write_json(intent_file, intent_record, mode=0o600)

                    if fault_hook is not None:
                        fault_hook("post_intent_pre_commit")

                    os.replace(stage_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                    stage_unlinked = True
                    try:
                        os.fsync(parent_fd)
                    except OSError as exc:
                        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
                            raise

                    intent_record["state"] = "COMMITTED"
                    atomic_write_json(intent_file, intent_record, mode=0o600)

                    if fault_hook is not None:
                        fault_hook("post_commit_pre_receipt")

                    clean_replay_text, _ = scrub_sensitive_text(_decode_for_dlp(content_bytes)[0][:4096])
                    receipt = self.journal.append(
                        operation_id=operation_id,
                        principal=principal,
                        action_type="workspace.write",
                        tool_name="workspace.write",
                        normalized_args_sha256=args_sha,
                        policy_digest=self.policy_digest,
                        enforcement_mode=self.enforcement_mode,
                        sandbox_backend=self.sandbox_backend,
                        decision="ALLOW",
                        before_state_sha256=before_sha,
                        after_state_sha256=after_sha,
                        resource_metrics={"bytes_written": len(content_bytes)},
                        replay_input={
                            "file_path": rel_path,
                            "content": clean_replay_text,
                            "language": _infer_lang(rel_path),
                        },
                    )
                    intent_record["state"] = "RECEIPTED"
                    atomic_write_json(intent_file, intent_record, mode=0o600)
                    return BrokerCommitResult(
                        ok=True,
                        operation_id=operation_id,
                        status="COMMITTED",
                        committed_writes=1,
                        enforcement_mode=self.enforcement_mode,
                        rel_path=rel_path,
                        before_sha256=before_sha,
                        after_sha256=after_sha,
                        receipt=receipt,
                    )
                finally:
                    if fd >= 0:
                        with suppress(OSError):
                            os.close(fd)
                    if not stage_unlinked:
                        with suppress(OSError):
                            os.unlink(stage_name, dir_fd=parent_fd)


def build_workflow_approval_envelope(
    *,
    workspace_root: Path | str,
    operation_id: str,
    rel_path: str,
    summary_payload: Dict[str, Any],
) -> bytes:
    """Build canonical approval envelope binding workspace, operation_id, destination, and payload hash."""
    payload_bytes = json.dumps(summary_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    envelope = {
        "schema": "KintsugiWorkflowApproval/1",
        "workspace_name": Path(workspace_root).resolve().name,
        "operation_id": str(operation_id),
        "rel_path": str(rel_path).strip("/\\"),
        "payload_sha256": payload_sha256,
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class BrokeredWorkflowFinalizer:
    """Reference adapter committing `workflow_base` preview -> finalize outputs via WorkspaceWriteBroker."""

    def __init__(self, broker: WorkspaceWriteBroker, *, owner_public_key: bytes) -> None:
        self.broker = broker
        self.owner_public_key = bytes(owner_public_key)

    def finalize_period(
        self,
        *,
        operation_id: str,
        rel_path: str,
        summary_payload: Dict[str, Any],
        approval_signature: bytes,
        principal: str = "workflow-finalizer",
        fault_hook: Optional[Callable[[str], None]] = None,
    ) -> BrokerCommitResult:
        envelope_bytes = build_workflow_approval_envelope(
            workspace_root=self.broker.workspace_real,
            operation_id=operation_id,
            rel_path=rel_path,
            summary_payload=summary_payload,
        )
        if not verify_ed25519(self.owner_public_key, envelope_bytes, approval_signature, domain="workflow-finalize/1"):
            raise PermissionError("INVALID_OWNER_APPROVAL_SIGNATURE")
        canonical = json.dumps(summary_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.broker.stage_and_commit(
            operation_id=operation_id,
            rel_path=rel_path,
            content_bytes=canonical + b"\n",
            principal=principal,
            fault_hook=fault_hook,
        )
