"""Atomic cheap-lane edit planner with byte-exact rollback (`AtomicPatchPlan/1`) & CPU/step leases."""

from __future__ import annotations

import difflib
import hashlib
import os
import re
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence

from kintsugi.flow.guards import _validate_safe_rel_path, scan_bytes_leaks_chunked
from kintsugi.flow.types import flow_file_lock

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover - POSIX fallback
    _msvcrt = None

ATOMIC_PATCH_SCHEMA = "AtomicPatchPlan/1"
_SAFE_LEASE_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _count_line_delta(old_bytes: bytes, new_bytes: bytes) -> int:
    """Count changed lines using unified diff hunks (avoids counting unchanged interior lines)."""
    old_lines = old_bytes.decode("utf-8", errors="ignore").splitlines()
    new_lines = new_bytes.decode("utf-8", errors="ignore").splitlines()
    sm = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    changed = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            changed += max(i2 - i1, j2 - j1)
    return changed


def _validate_root(target_dir: Path | str) -> Path:
    root_p = Path(target_dir)
    if root_p.is_symlink() or not root_p.is_dir():
        raise PermissionError(f"INVALID_OR_SYMLINK_ROOT:{root_p}")
    return root_p.resolve(strict=True)


def _resolve_edit_target(tdir: Path, rel_raw: str) -> Path:
    rel = _validate_safe_rel_path(rel_raw)
    cur = tdir
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError(f"SYMLINK_EDIT_FORBIDDEN:{rel}")
    resolved_parent = cur.parent.resolve()
    try:
        resolved_parent.relative_to(tdir)
    except ValueError as exc:
        raise PermissionError(f"OUTSIDE_CONFINEMENT_ROOT:{rel}") from exc
    return cur


def _atomic_write_bytes(root: Path, rel_path: str, data: bytes, mode: int = 0o644) -> None:
    target = _resolve_edit_target(root, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise PermissionError(f"SYMLINK_WRITE_FORBIDDEN:{rel_path}")
    fd, tmp_name = tempfile.mkstemp(prefix=".patch-tmp-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp_name, mode & 0o777)
        os.replace(tmp_name, target)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _exclusive_create_bytes(root: Path, rel_path: str, data: bytes, mode: int = 0o644) -> None:
    target = _resolve_edit_target(root, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise PermissionError(f"SYMLINK_WRITE_FORBIDDEN:{rel_path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags, mode & 0o777)
    except FileExistsError as exc:
        raise RuntimeError(f"EDIT_CONFLICT_ALREADY_EXISTS:{rel_path}") from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except BaseException:
        if target.exists() and not target.is_symlink():
            target.unlink()
        raise


def validate_and_plan_edits(
    target_dir: Path | str,
    edits: Sequence[Mapping[str, Any]],
    *,
    max_files: int = 3,
    max_loc: int = 150,
    protected_scope: bool = False,
    public_external: bool = False,
) -> Dict[str, Any]:
    """Validate edit count, LOC delta, confinement, symlinks & leaks; snapshot pre-images and file modes."""
    if protected_scope:
        raise PermissionError("PROTECTED_SCOPE_EDIT_FORBIDDEN")
    if not isinstance(edits, Sequence) or isinstance(edits, (str, bytes)) or not edits:
        raise ValueError("NON_EMPTY_EDITS_REQUIRED")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError("INVALID_MAX_FILES")
    if isinstance(max_loc, bool) or not isinstance(max_loc, int) or max_loc < 1:
        raise ValueError("INVALID_MAX_LOC")

    tdir = _validate_root(target_dir)
    by_rel: Dict[str, bytes] = {}
    for item in edits:
        if not isinstance(item, Mapping):
            raise ValueError("EDIT_MUST_BE_MAPPING")
        rel = str(item.get("path") or "").strip().replace("\\", "/")
        content = item.get("content")
        if not rel or not isinstance(content, str):
            raise ValueError("EDIT_REQUIRES_PATH_AND_STR_CONTENT")
        by_rel[rel] = content.encode("utf-8")

    if len(by_rel) > max_files:
        raise PermissionError(f"EDIT_FILE_LIMIT_EXCEEDED:{len(by_rel)}>{max_files}")

    planned: List[Dict[str, Any]] = []
    total_delta = 0
    for rel in sorted(by_rel):
        abs_path = _resolve_edit_target(tdir, rel)
        new_bytes = by_rel[rel]
        leaks = scan_bytes_leaks_chunked(new_bytes, public_external=public_external)
        if leaks:
            raise PermissionError(f"EDIT_LEAK_BLOCKED:{rel}:{leaks}")

        existed = abs_path.exists()
        if existed and (abs_path.is_symlink() or not abs_path.is_file()):
            raise PermissionError(f"EDIT_TARGET_NOT_REGULAR_FILE:{rel}")
        pre_bytes = abs_path.read_bytes() if existed else b""
        pre_mode = stat.S_IMODE(os.lstat(abs_path).st_mode) if existed else 0o644
        delta = _count_line_delta(pre_bytes, new_bytes)
        total_delta += delta
        planned.append({
            "rel_path": rel,
            "existed": existed,
            "pre_bytes": pre_bytes,
            "pre_sha256": _sha256_bytes(pre_bytes) if existed else "",
            "pre_mode": pre_mode,
            "new_bytes": new_bytes,
            "new_sha256": _sha256_bytes(new_bytes),
            "line_delta": delta,
        })

    if total_delta > max_loc:
        raise PermissionError(f"EDIT_LOC_LIMIT_EXCEEDED:{total_delta}>{max_loc}")

    return {
        "schema": ATOMIC_PATCH_SCHEMA,
        "target_dir": str(tdir),
        "file_count": len(planned),
        "total_line_delta": total_delta,
        "items": planned,
    }


def _rollback_unlocked(root: Path, written_items: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    restored: List[str] = []
    deleted: List[str] = []
    conflicts: List[str] = []
    errors: List[str] = []
    for item in reversed(list(written_items)):
        rel = str(item["rel_path"])
        try:
            ap = _resolve_edit_target(root, rel)
            if ap.is_symlink() or not ap.exists():
                conflicts.append(f"MISSING_OR_SYMLINK:{rel}")
                continue
            cur_sha = _sha256_bytes(ap.read_bytes())
            if cur_sha != item["new_sha256"]:
                conflicts.append(f"POST_IMAGE_DRIFT:{rel}")
                continue
            if item["existed"]:
                _atomic_write_bytes(root, rel, item["pre_bytes"], mode=int(item.get("pre_mode", 0o644)))
                if _sha256_bytes(ap.read_bytes()) != item["pre_sha256"]:
                    errors.append(f"ROLLBACK_SHA_MISMATCH:{rel}")
                else:
                    restored.append(rel)
            else:
                ap.unlink()
                deleted.append(rel)
        except BaseException as exc:  # noqa: BLE001 - continue restoring independent files
            errors.append(f"ROLLBACK_ERROR:{rel}:{type(exc).__name__}")
    return {"ok": not conflicts and not errors, "restored": restored, "deleted": deleted, "conflicts": conflicts, "errors": errors}


def rollback_planned_writes(applied: Mapping[str, Any]) -> Dict[str, Any]:
    """Safely restore every applied file under lock if and only if current contents match post-image."""
    root = _validate_root(applied["target_dir"])
    with flow_file_lock(root / ".kintsugi_atomic_patch.lock"):
        res = _rollback_unlocked(root, applied.get("written_items", []))
    if not res["ok"]:
        raise RuntimeError(f"ROLLBACK_INCOMPLETE:{res}")
    return res


def apply_planned_writes(plan: Mapping[str, Any]) -> Dict[str, Any]:
    """Apply planned edits transactionally under lock; verify pre-images, preserve modes, rollback on BaseException."""
    root = _validate_root(plan["target_dir"])
    items = list(plan.get("items", []))
    with flow_file_lock(root / ".kintsugi_atomic_patch.lock"):
        # Pre-flight validation for all targets BEFORE mutating any file.
        for item in items:
            ap = _resolve_edit_target(root, item["rel_path"])
            if item["existed"]:
                if not ap.exists() or ap.is_symlink() or not ap.is_file():
                    raise RuntimeError(f"EDIT_CONFLICT_MISSING_OR_SYMLINK:{item['rel_path']}")
                if _sha256_bytes(ap.read_bytes()) != item["pre_sha256"]:
                    raise RuntimeError(f"EDIT_CONFLICT_STALE_PRE_IMAGE:{item['rel_path']}")
            else:
                if ap.exists() or ap.is_symlink():
                    raise RuntimeError(f"EDIT_CONFLICT_ALREADY_EXISTS:{item['rel_path']}")

        written: List[Dict[str, Any]] = []
        try:
            for item in items:
                rel = item["rel_path"]
                mode = int(item.get("pre_mode", 0o644))
                if item["existed"]:
                    _atomic_write_bytes(root, rel, item["new_bytes"], mode=mode)
                else:
                    _exclusive_create_bytes(root, rel, item["new_bytes"], mode=mode)
                written.append(dict(item))
        except BaseException as orig_exc:
            if written:
                rb_res = _rollback_unlocked(root, written)
                if not rb_res["ok"]:
                    raise RuntimeError(f"APPLY_AND_ROLLBACK_FAILED:{rb_res}") from orig_exc
            raise
    return {"ok": True, "target_dir": str(root), "written_count": len(written), "written_items": written}


def _try_acquire_nb(lock_path: Path) -> Optional[int]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            return fd
        if _msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
            return fd
        raise RuntimeError("FILE_LOCK_UNAVAILABLE")
    except OSError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise


def _release_fd(fd: int) -> None:
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        elif _msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


@contextmanager
def with_cpu_slot(locks_dir: Path | str, *, max_slots: int = 2, timeout_sec: float = 10.0) -> Iterator[int]:
    """Acquire one exclusive CPU slot among `0..max_slots-1` for safe multi-agent parallel builds."""
    if isinstance(max_slots, bool) or not isinstance(max_slots, int) or max_slots < 1:
        raise ValueError("INVALID_MAX_SLOTS")
    ldir = Path(locks_dir)
    deadline = time.monotonic() + max(0.05, float(timeout_sec))
    while True:
        for slot in range(max_slots):
            fd = _try_acquire_nb(ldir / f"cpu_slot_{slot}.lock")
            if fd is not None:
                try:
                    yield slot
                finally:
                    _release_fd(fd)
                return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"CPU_SLOT_TIMEOUT:max_slots={max_slots}")
        time.sleep(0.05)


@contextmanager
def with_step_lease(locks_dir: Path | str, lease_name: str) -> Iterator[Path]:
    """Acquire an exclusive named step lease across concurrent agents."""
    clean = _SAFE_LEASE_RE.sub("_", str(lease_name or "default").strip()).strip("_") or "default"
    lp = Path(locks_dir) / f"lease_{clean[:64]}.lock"
    with flow_file_lock(lp):
        yield lp
