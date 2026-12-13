"""Signed `VerificationBundle/1` & Independent Host Replay (`kintsugi.runtime.verification_bundle`).

Produces Ed25519-signed verification evidence (out-of-workspace signer; untrusted workspaces require
OS UID or container isolation per `isolation_note`):
  - Executes the verification command (`shell=False`, scrubbed environment) and hashes `git_head`,
    `diff_sha256` (no git exec + untracked file contents fail-closed), `stdout_sha256`,
    `stderr_sha256`, declared artifact digests, and `bypass_flags_used`.
  - Redacts secret/PII patterns from stdio tails before persistence (`outbound_dlp`).
  - Signs the canonical bundle using an out-of-workspace Ed25519 keypair (`trust_dir/verifier_ed25519.json`).
  - `verify_and_replay_bundle` checks signature, derived/verified pubkey, zero bypasses, diff/artifact
    parity, and optionally replays the command in a scrubbed environment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import select
import signal
import stat
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from kintsugi.crypto_ed25519 import Ed25519Keypair, verify_ed25519
from kintsugi.outbound_dlp import scrub_sensitive_text
from kintsugi.runtime.replay_command import replay_argv, signed_argv
from kintsugi.shield import assert_not_symlink, atomic_write_text, resolve_safe_child_path

VERIFICATION_BUNDLE_SCHEMA = "VerificationBundle/1"
VERIFICATION_SIG_DOMAIN = "verification-bundle/1"
MAX_OUTPUT_TAIL_CHARS = 2048
MAX_REPLAY_DECODE_BYTES = 262144
MAX_BUNDLE_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_HASH_BYTES = 64 * 1024 * 1024
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_ALLOWED_ARTIFACT_SUFFIXES = frozenset({".txt", ".log", ".sarif"})
_FORBIDDEN_ARTIFACT_EXACT = frozenset({"cmakelists.txt", "version.txt", "license.txt", "copying.txt", "readme.txt", "robots.txt", "humans.txt", "security.txt", "authors.txt", "notice.txt"})
_FORBIDDEN_ARTIFACT_PREFIXES = ("requirements", "constraints", "pip-requirements", "dev-requirements", "test-requirements")
DEFAULT_WORKTREE_EXCLUDE_DIRS: Tuple[str, ...] = (".venv", "venv", "target", "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache")

_ALLOW_CHILD_ENV_KEYS: Tuple[str, ...] = (
    "PATH", "PYTHONPATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "PATHEXT",
)


def _scrubbed_child_env() -> Dict[str, str]:
    cleaned: Dict[str, str] = {}
    for k in _ALLOW_CHILD_ENV_KEYS:
        if k not in os.environ:
            continue
        val = os.environ[k]
        if k in ("PATH", "PYTHONPATH"):
            parts = [p for p in val.split(os.pathsep) if p and p != "." and os.path.isabs(p)]
            if parts:
                cleaned[k] = os.pathsep.join(parts)
        else:
            cleaned[k] = val
    cleaned["PYTHONDONTWRITEBYTECODE"] = "1"
    cleaned["PYTHONNOUSERSITE"] = "1"
    return cleaned


def _drain_stream(stream: Any, hasher: "hashlib._Hash", tail_buf: bytearray, done_flag: Optional[List[bool]] = None) -> None:
    if stream is None:
        if done_flag is not None:
            done_flag[0] = True
        return
    keep_limit = MAX_REPLAY_DECODE_BYTES * 2
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                if done_flag is not None:
                    done_flag[0] = True
                break
            hasher.update(chunk)
            tail_buf.extend(chunk)
            if len(tail_buf) > keep_limit:
                del tail_buf[: len(tail_buf) - MAX_REPLAY_DECODE_BYTES]
    except OSError as exc:
        _ = str(exc)
    finally:
        try:
            stream.close()
        except OSError as exc:
            _ = str(exc)


def _run_cmd_process_group(argv: Sequence[str], cwd: Path, timeout_val: int) -> Tuple[int, bool, bool, str, str, bytes, bytes]:
    popen_kw: Dict[str, Any] = {
        "cwd": str(cwd),
        "env": _scrubbed_child_env(),
        "shell": False,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "posix":
        popen_kw["start_new_session"] = True
    proc = subprocess.Popen(list(argv), **popen_kw)
    out_h, err_h = hashlib.sha256(), hashlib.sha256()
    out_tail, err_tail = bytearray(), bytearray()
    out_eof, err_eof = [False], [False]
    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, out_h, out_tail, out_eof), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, err_h, err_tail, err_eof), daemon=True)
    t_out.start()
    t_err.start()
    timed_out, rc = False, 0
    deadline = time.monotonic() + timeout_val
    try:
        if os.name == "posix":
            if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
                while time.monotonic() < deadline:
                    try:
                        if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
                            break
                    except OSError:
                        break
                    time.sleep(0.01)
                else:
                    timed_out = True
            elif hasattr(select, "kqueue"):
                kq = select.kqueue()
                try:
                    ev = select.kevent(proc.pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
                    if not kq.control([ev], 1, max(0.0, deadline - time.monotonic())):
                        timed_out = True
                except OSError:
                    _ = "leader already exited before kqueue attach"
                finally:
                    kq.close()
            try:
                os.killpg(proc.pid, signal.SIGKILL)  # Leader still un-reaped: 0 PID/PGID reuse race
            except (ProcessLookupError, PermissionError):
                if timed_out and proc.poll() is None:
                    proc.kill()
            rc = 124 if timed_out else int(proc.wait(timeout=2))
        else:
            try:
                rc = int(proc.wait(timeout=timeout_val))
            except subprocess.TimeoutExpired:
                timed_out, rc = True, 124
                proc.kill()
                proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        timed_out, rc = True, 124
    finally:
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
    incomplete_output = t_out.is_alive() or t_err.is_alive() or (not out_eof[0]) or (not err_eof[0])
    return (rc, timed_out, incomplete_output, "sha256:" + out_h.hexdigest(), "sha256:" + err_h.hexdigest(), bytes(out_tail[-MAX_REPLAY_DECODE_BYTES:]), bytes(err_tail[-MAX_REPLAY_DECODE_BYTES:]))


def _assert_no_symlink_ancestors(path: Path) -> None:
    cur = path
    while True:
        assert_not_symlink(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_prefixed(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _read_regular_bytes_nofollow(path: Path, *, max_bytes: int = MAX_BUNDLE_BYTES) -> bytes:
    assert_not_symlink(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"REFUSING_NON_REGULAR_FILE: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"FILE_TOO_LARGE: {st.st_size} > {max_bytes} ({path})")
        chunks = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"FILE_TOO_LARGE: exceeded {max_bytes} bytes ({path})")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def ensure_trust_dir_outside_workspace(trust_dir: Path | str, workspace_root: Path | str) -> Path:
    """Enforce that `trust_dir` is not a symlink and resides strictly outside `workspace_root`."""
    td = Path(trust_dir)
    ws = Path(workspace_root)
    assert_not_symlink(td)
    real_trust = td.resolve()
    real_ws = ws.resolve()
    if real_trust == real_ws or real_trust.is_relative_to(real_ws) or real_ws.is_relative_to(real_trust):
        raise PermissionError(f"UNTRUSTED_TRUST_ROOT: trust_dir ({real_trust}) and workspace ({real_ws}) MUST be disjoint")
    return real_trust


def _check_private_mode(path: Path) -> None:
    if os.name == "posix":
        st = os.stat(path, follow_symlinks=False)
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise PermissionError(f"INSECURE_KEY_PERMISSIONS: {oct(mode)} on {path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"INSECURE_KEY_OWNER: uid={st.st_uid} on {path}")


def _check_trust_owner_nonwritable(path: Path) -> None:
    if os.name == "posix":
        st = os.stat(path, follow_symlinks=False)
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o022:
            raise PermissionError(f"INSECURE_TRUST_WRITABLE_PERMISSIONS: {oct(mode)} on {path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"INSECURE_TRUST_OWNER: uid={st.st_uid} on {path}")


def _load_or_create_verifier_keypair(trust_dir: Path, *, key_id: str = "host-verifier-ed25519") -> Ed25519Keypair:
    trust_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(trust_dir, 0o700)
    priv_path = trust_dir / "verifier_ed25519.json"
    pub_path = trust_dir / "verifier_ed25519.pub.json"
    assert_not_symlink(priv_path)
    assert_not_symlink(pub_path)
    if priv_path.exists():
        _check_private_mode(priv_path)
        doc = json.loads(_read_regular_bytes_nofollow(priv_path).decode("utf-8"))
        raw_seed = doc.get("seed_hex") if isinstance(doc, dict) else None
        if not isinstance(raw_seed, str) or not _HEX64_RE.fullmatch(raw_seed):
            raise ValueError(f"INVALID_SIGNER_KEY_JSON: {priv_path}")
        kp = Ed25519Keypair.from_seed(bytes.fromhex(raw_seed))
        raw_s_pub = doc.get("public_key_hex")
        if not isinstance(raw_s_pub, str) or not _HEX64_RE.fullmatch(raw_s_pub) or raw_s_pub != kp.public_key_hex:
            raise PermissionError(f"VERIFIER_PUBKEY_MISMATCH: {priv_path} disagrees with seed")
    else:
        kp = Ed25519Keypair.generate()
        atomic_write_text(
            priv_path,
            json.dumps({"schema": "KintsugiVerifierSigner/1", "key_id": key_id, "public_key_hex": kp.public_key_hex, "seed_hex": kp.seed.hex(), "created_utc": _utc_iso_now()}, indent=2) + "\n",
            mode=0o600,
        )
    if pub_path.exists():
        pdoc = json.loads(_read_regular_bytes_nofollow(pub_path).decode("utf-8"))
        raw_existing = pdoc.get("public_key_hex") if isinstance(pdoc, dict) else None
        existing_pub = raw_existing.lower() if isinstance(raw_existing, str) else ""
        if not _HEX64_RE.fullmatch(existing_pub) or existing_pub != kp.public_key_hex:
            raise PermissionError(f"VERIFIER_PUBKEY_MISMATCH: {pub_path} disagrees with signer keypair")
    else:
        atomic_write_text(
            pub_path,
            json.dumps({"schema": "KintsugiVerifierPubkey/1", "key_id": key_id, "public_key_hex": kp.public_key_hex}, indent=2) + "\n",
            mode=0o644,
        )
    return kp


def _load_trusted_verifier_pubkey_hex(trust_dir: Path) -> str:
    if trust_dir.exists():
        _check_trust_owner_nonwritable(trust_dir)
    pub_path = trust_dir / "verifier_ed25519.pub.json"
    if pub_path.exists():
        _check_trust_owner_nonwritable(pub_path)
        doc = json.loads(_read_regular_bytes_nofollow(pub_path).decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValueError(f"INVALID_VERIFIER_PUBKEY_JSON: {pub_path}")
        raw_phex = doc.get("public_key_hex")
        if not isinstance(raw_phex, str):
            raise ValueError(f"INVALID_VERIFIER_PUBKEY_HEX: {pub_path}")
        phex = raw_phex.lower()
        if not _HEX64_RE.fullmatch(phex):
            raise ValueError(f"INVALID_VERIFIER_PUBKEY_HEX: {pub_path}")
        return phex
    raise FileNotFoundError(f"MISSING_VERIFIER_PUBKEY: expected {pub_path}")


def _hash_git_control_tree(git_dir: Path, common_dir: Optional[Path]) -> str:
    h = hashlib.sha256()
    dirs = [git_dir] + ([common_dir] if common_dir is not None and common_dir.resolve() != git_dir.resolve() else [])
    for d_idx, base in enumerate(dirs):
        if base.is_symlink() or not base.is_dir():
            raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: invalid git control dir {base.name}")
        base_res = base.resolve()
        for dp_s, dnames, fnames in os.walk(base_res, topdown=True, followlinks=False, onerror=_raise_walk_err):
            dp = Path(dp_s)
            kept: List[str] = []
            for dn in sorted(dnames):
                cd = dp / dn
                st_d = os.lstat(cd)
                if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink/non-dir .git/{cd.relative_to(base_res).as_posix()}")
                rel_d = cd.relative_to(base_res).as_posix()
                if rel_d == "objects/pack" or (rel_d.startswith("objects/") and len(rel_d) == 10 and all(c in "0123456789abcdef" for c in rel_d[8:])):
                    continue
                kept.append(dn)
                h.update(f"D{d_idx}:{len(rel_d)}:{rel_d}:{stat.S_IMODE(st_d.st_mode):04o}\n".encode("utf-8"))
            dnames[:] = kept
            for fn in sorted(fnames):
                cf = dp / fn
                rel = cf.relative_to(base_res).as_posix()
                st_f = os.lstat(cf)
                if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: unsafe .git/{rel}")
                raw = _read_regular_bytes_nofollow(cf, max_bytes=MAX_ARTIFACT_HASH_BYTES)
                h.update(f"G{d_idx}:{len(rel)}:{rel}:{stat.S_IMODE(st_f.st_mode):03o}:{hashlib.sha256(raw).hexdigest()}\n".encode("utf-8"))
    return "sha256:" + h.hexdigest()


def _collect_git_state(ws: Path) -> Tuple[str, str]:
    git_entry = ws / ".git"
    if not os.path.lexists(git_entry):
        return "NO_GIT", "NO_GIT"
    assert_not_symlink(git_entry)
    if git_entry.is_file():
        raw_gd = _read_regular_bytes_nofollow(git_entry, max_bytes=4096).decode("utf-8", errors="replace").strip()
        if not raw_gd.startswith("gitdir:"):
            return "NO_GIT", "NO_GIT"
        rel_gd = raw_gd.split(":", 1)[1].strip()
        safe_gd = Path(rel_gd).resolve() if Path(rel_gd).is_absolute() else resolve_safe_child_path(ws, rel_gd)
        if safe_gd is None or safe_gd == ws or not safe_gd.is_relative_to(ws):
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: external gitdir outside workspace not attested")
        git_dir = safe_gd
    else:
        git_dir = git_entry
    common_dir: Optional[Path] = None
    cm_p = git_dir / "commondir"
    if os.path.lexists(cm_p):
        rel_cm = _read_regular_bytes_nofollow(cm_p, max_bytes=4096).decode("utf-8", errors="replace").strip()
        safe_cm = resolve_safe_child_path(git_dir, rel_cm)
        if safe_cm is None:
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: escaping .git/commondir")
        common_dir = safe_cm
    ctrl_sha = _hash_git_control_tree(git_dir, common_dir)
    head_p = git_dir / "HEAD"
    if not head_p.exists():
        return "UNBORN_HEAD", ctrl_sha
    head_txt = _read_regular_bytes_nofollow(head_p, max_bytes=4096).decode("utf-8", errors="replace").strip()
    if not head_txt.startswith("ref:"):
        return (head_txt or "UNBORN_HEAD"), ctrl_sha
    ref_rel = head_txt.split(":", 1)[1].strip()
    for base in (git_dir, *( [common_dir] if common_dir else [] )):
        ref_file = resolve_safe_child_path(base, ref_rel)
        if ref_file is not None and ref_file.is_file():
            return (_read_regular_bytes_nofollow(ref_file, max_bytes=256).decode("utf-8", errors="replace").strip() or "UNBORN_HEAD"), ctrl_sha
        packed = base / "packed-refs"
        if packed.is_file():
            for ln in _read_regular_bytes_nofollow(packed, max_bytes=MAX_BUNDLE_BYTES).decode("utf-8", errors="replace").splitlines():
                if not ln.startswith(("#", "^")) and " " in ln:
                    oid, name = ln.split(" ", 1)
                    if name.strip() == ref_rel:
                        return oid.strip(), ctrl_sha
    return "UNBORN_HEAD", ctrl_sha


def _raise_walk_err(exc: OSError) -> None:
    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: unreadable dir {exc}")


def _hash_worktree_strict(
    ws: Path,
    exclude_dirs: Sequence[str] = DEFAULT_WORKTREE_EXCLUDE_DIRS,
    skip_files: Sequence[str] = (),
) -> str:
    excl_set = {str(x).strip().strip("/") for x in exclude_dirs if str(x).strip()}
    skip_set = {str(x).strip().strip("/") for x in skip_files if str(x).strip()}
    skip_parents = {"/".join(Path(sf).parts[:k]) for sf in skip_set for k in range(1, len(Path(sf).parts))}
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(ws, topdown=True, followlinks=False, onerror=_raise_walk_err):
        dp = Path(dirpath)
        kept: List[str] = []
        for d in sorted(dirnames):
            cd = dp / d
            st_d = os.lstat(cd)
            if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink/non-dir {cd.relative_to(ws).as_posix()}")
            rel_d_str = cd.relative_to(ws).as_posix()
            if (dp == ws and (d == ".git" or d in excl_set)) or rel_d_str in excl_set:
                continue
            kept.append(d)
        dirnames[:] = kept
        for d in dirnames:
            rel_d_str = (dp / d).relative_to(ws).as_posix()
            if rel_d_str in skip_parents:
                continue
            rel_d = os.fsdecode(rel_d_str).encode("utf-8", errors="surrogateescape")
            h.update(b"D:" + f"{len(rel_d)}:".encode("ascii") + rel_d + b"\n")
        for fn in sorted(filenames):
            fp = dp / fn
            rel = os.fsdecode(fp.relative_to(ws).as_posix())
            if rel in skip_set:
                continue
            st_f = os.lstat(fp)
            if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink or non-regular file {rel}")
            raw_b = _read_regular_bytes_nofollow(fp, max_bytes=MAX_ARTIFACT_HASH_BYTES)
            file_sha = hashlib.sha256(raw_b).hexdigest()
            exec_bit = b"x" if (stat.S_IMODE(st_f.st_mode) & 0o111) else b"-"
            rel_b = rel.encode("utf-8", errors="surrogateescape")
            h.update(b"F:" + f"{len(rel_b)}:".encode("ascii") + rel_b + b"\x00" + exec_bit + b":" + file_sha.encode("ascii") + b"\n")
    return "sha256:" + h.hexdigest()


def compute_workspace_git_state(
    workspace_root: Path | str,
    *,
    exclude_dirs: Sequence[str] = DEFAULT_WORKTREE_EXCLUDE_DIRS,
    skip_files: Sequence[str] = (),
) -> Dict[str, Any]:
    """Compute canonical `git_head` (no git exec) and fail-closed strict worktree + `.git` `diff_sha256`."""
    ws = Path(workspace_root).resolve()
    excl = sorted({str(x).strip() for x in exclude_dirs if str(x).strip()})
    git_head, ctrl_sha = _collect_git_state(ws)
    wt_sha = _hash_worktree_strict(ws, excl, skip_files=skip_files)
    diff_sha = "sha256:" + hashlib.sha256(f"{wt_sha}|{ctrl_sha}".encode("ascii")).hexdigest()
    return {"git_head": git_head, "diff_sha256": diff_sha, "excluded_dirs": excl, "worktree_hashed": True}


def _validate_cmd_argv(cmd_argv: Sequence[str]) -> Tuple[str, ...]:
    if isinstance(cmd_argv, (str, bytes)) or not isinstance(cmd_argv, Sequence) or not cmd_argv:
        raise ValueError("INVALID_COMMAND_ARGV: expected non-empty list/tuple of strings")
    cleaned = []
    for item in cmd_argv:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise ValueError("INVALID_COMMAND_ARG: non-empty NUL-free strings required")
        cleaned.append(item)
    return tuple(cleaned)


def _hash_declared_artifacts(ws: Path, artifacts: Sequence[str | Path]) -> Dict[str, str]:
    hashes: Dict[str, str] = {}
    for raw in artifacts:
        rel_input = Path(raw)
        rel_str = rel_input.resolve().relative_to(ws).as_posix() if rel_input.is_absolute() else rel_input.as_posix()
        safe = resolve_safe_child_path(ws, rel_str)
        if safe is None or not safe.is_file():
            raise ValueError(f"MISSING_OR_UNSAFE_ARTIFACT: {raw}")
        raw_bytes = _read_regular_bytes_nofollow(safe, max_bytes=MAX_ARTIFACT_HASH_BYTES)
        hashes[safe.relative_to(ws).as_posix()] = _sha256_prefixed(raw_bytes)
    return {k: hashes[k] for k in sorted(hashes)}


def _read_policy_gen_digest(ws: Path, policy_generation_path: Optional[Path | str]) -> Tuple[Optional[str], Optional[str]]:
    if policy_generation_path is not None:
        raw_p = Path(policy_generation_path)
        cand = raw_p if raw_p.is_absolute() else (ws / raw_p)
        if cand.is_symlink():
            raise PermissionError(f"REFUSING_SYMLINK: {cand}")
        cand_res = cand.resolve()
        if cand_res == ws or not cand_res.is_relative_to(ws):
            raise PermissionError(f"UNTRUSTED_POLICY_GEN_PATH: {cand_res} must reside inside workspace ({ws})")
        relp = cand_res.relative_to(ws).as_posix()
    else:
        relp = ".kintsugi/policy_generation.json"
        cand = ws / relp
    if not cand.exists():
        return None, relp
    raw = _read_regular_bytes_nofollow(cand, max_bytes=MAX_BUNDLE_BYTES)
    return _sha256_prefixed(raw), relp


def _tail_redacted(raw_bytes: bytes) -> str:
    chunk = raw_bytes[-MAX_REPLAY_DECODE_BYTES:] if len(raw_bytes) > MAX_REPLAY_DECODE_BYTES else raw_bytes
    txt = chunk.decode("utf-8", errors="replace")
    scrubbed, _ = scrub_sensitive_text(txt)
    return scrubbed[-MAX_OUTPUT_TAIL_CHARS:]


def _normalize_artifact_rels(ws: Path, artifacts: Sequence[str | Path]) -> Tuple[str, ...]:
    rels: List[str] = []
    for raw in artifacts:
        if not isinstance(raw, (str, Path)):
            raise ValueError(f"MISSING_OR_UNSAFE_ARTIFACT: {raw}")
        s_raw = str(raw)
        if not s_raw or s_raw != s_raw.strip() or s_raw in (".", "./"):
            raise ValueError(f"MISSING_OR_UNSAFE_ARTIFACT: {raw}")
        rel_input = Path(s_raw)
        rel_str = rel_input.resolve().relative_to(ws).as_posix() if rel_input.is_absolute() else rel_input.as_posix()
        safe = resolve_safe_child_path(ws, rel_str)
        if safe is None or safe == ws:
            raise ValueError(f"MISSING_OR_UNSAFE_ARTIFACT: {raw}")
        rel_p = safe.relative_to(ws)
        fname_low = rel_p.name.lower()
        if any(part.lower() == ".git" or part.startswith(".") for part in rel_p.parts) or rel_p.suffix.lower() not in _ALLOWED_ARTIFACT_SUFFIXES or fname_low in _FORBIDDEN_ARTIFACT_EXACT or fname_low.startswith(_FORBIDDEN_ARTIFACT_PREFIXES):
            raise ValueError(f"FORBIDDEN_SOURCE_ARTIFACT: {rel_p.as_posix()}")
        if os.path.lexists(safe):
            raise ValueError(f"ARTIFACT_PREEXISTS: {rel_p.as_posix()}")
        rels.append(rel_p.as_posix())
    return tuple(sorted(set(rels)))


def run_and_sign_verification_bundle(
    workspace_root: Path | str,
    trust_dir: Path | str,
    cmd_argv: Sequence[str],
    *,
    artifacts: Sequence[str | Path] = (),
    timeout_sec: int = 120,
    bypass_flags: Sequence[str] = (),
    policy_generation_path: Optional[Path | str] = None,
    exclude_dirs: Sequence[str] = DEFAULT_WORKTREE_EXCLUDE_DIRS,
    out_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Execute `cmd_argv` (`shell=False`, allowlisted env, process group), then hash post-state and sign."""
    ws_raw = Path(workspace_root)
    _assert_no_symlink_ancestors(ws_raw)
    ws = ws_raw.resolve()
    ws_st_pre = os.lstat(ws)
    td = ensure_trust_dir_outside_workspace(trust_dir, ws)
    if out_path is not None:
        _assert_no_symlink_ancestors(Path(out_path))
        out_res = Path(out_path).resolve()
        if out_res == ws or out_res.is_relative_to(ws) or out_res == td or out_res.is_relative_to(td):
            raise PermissionError(f"UNTRUSTED_OUT_PATH: {out_res} must reside outside workspace ({ws}) and trust_dir ({td})")
    argv = list(_validate_cmd_argv(cmd_argv))
    recorded_argv = signed_argv(argv)
    timeout_val = max(1, int(timeout_sec))
    clean_bypass = sorted({str(f).strip() for f in bypass_flags if str(f).strip()})
    excl_clean = {str(x).strip().strip("/") for x in exclude_dirs if str(x).strip()}
    if not excl_clean.issubset(DEFAULT_WORKTREE_EXCLUDE_DIRS):
        raise ValueError(f"UNTRUSTED_EXCLUDED_DIRS: {sorted(excl_clean - set(DEFAULT_WORKTREE_EXCLUDE_DIRS))}")
    art_rels = _normalize_artifact_rels(ws, artifacts)
    pol_digest_pre, pol_relpath = _read_policy_gen_digest(ws, policy_generation_path)
    if pol_relpath and (pol_relpath in art_rels or any(part in excl_clean for part in Path(pol_relpath).parts)):
        raise PermissionError(f"UNTRUSTED_POLICY_GEN_PATH: {pol_relpath} cannot reside in excluded_dirs or artifacts")

    pre_src_state = compute_workspace_git_state(ws, exclude_dirs=exclude_dirs, skip_files=art_rels)
    t0 = time.perf_counter()
    exit_code, timed_out, incomplete_output, out_sha, err_sha, out_tail_b, err_tail_b = _run_cmd_process_group(argv, ws, timeout_val)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    ws_st_post = os.lstat(ws)
    if (ws_st_post.st_dev, ws_st_post.st_ino) != (ws_st_pre.st_dev, ws_st_pre.st_ino):
        raise RuntimeError("WORKSPACE_IDENTITY_CHANGED: root inode modified during execution")

    git_state = compute_workspace_git_state(ws, exclude_dirs=exclude_dirs)
    post_src_state = git_state if not art_rels else compute_workspace_git_state(ws, exclude_dirs=exclude_dirs, skip_files=art_rels)
    artifact_hashes = _hash_declared_artifacts(ws, art_rels)
    pol_digest, _ = _read_policy_gen_digest(ws, policy_generation_path)
    workspace_mutated = (
        git_state["git_head"] != pre_src_state["git_head"]
        or post_src_state["diff_sha256"] != pre_src_state["diff_sha256"]
        or pol_digest != pol_digest_pre
    )

    if timed_out:
        ok, verdict = False, "VERIFICATION_TIMEOUT"
    elif incomplete_output:
        ok, verdict = False, "OUTPUT_INCOMPLETE"
    elif exit_code != 0:
        ok, verdict = False, "VERIFICATION_FAILED"
    elif workspace_mutated:
        ok, verdict = False, "WORKSPACE_MUTATED_DURING_VERIFICATION"
    elif clean_bypass:
        ok, verdict = False, "UNVERIFIED_BYPASS_USED"
    else:
        ok, verdict = True, "VERIFIED_PASS"

    payload: Dict[str, Any] = {
        "schema": VERIFICATION_BUNDLE_SCHEMA,
        "verdict": verdict,
        "ok": ok,
        "created_utc": _utc_iso_now(),
        "command": recorded_argv,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "incomplete_output": incomplete_output,
        "elapsed_ms": elapsed_ms,
        "isolation_level": "SAME_UID_SUBPROCESS_SCRUBBED_ENV",
        "isolation_note": "Untrusted workspaces require separate OS UID/container with read-only verifier pubkey only; excluded dirs (.venv/node_modules/etc.) are not hashed and setsid() children can detach",
        "pre_git_head": pre_src_state["git_head"],
        "pre_diff_sha256": pre_src_state["diff_sha256"],
        "post_src_diff_sha256": post_src_state["diff_sha256"],
        "git_head": git_state["git_head"],
        "diff_sha256": git_state["diff_sha256"],
        "workspace_mutated": workspace_mutated,
        "excluded_dirs": git_state["excluded_dirs"],
        "stdout_sha256": out_sha,
        "stderr_sha256": err_sha,
        "stdout_tail": _tail_redacted(out_tail_b),
        "stderr_tail": _tail_redacted(err_tail_b),
        "artifact_hashes": artifact_hashes,
        "bypass_flags_used": clean_bypass,
        "policy_generation_digest": pol_digest,
        "policy_generation_relpath": pol_relpath,
        "signer_key_id": "host-verifier-ed25519",
    }
    canon = _canonical_bytes(payload)
    payload_digest = _sha256_prefixed(canon)
    kp = _load_or_create_verifier_keypair(td)
    sig_hex = kp.sign_hex(canon, domain=VERIFICATION_SIG_DOMAIN)

    bundle: Dict[str, Any] = {
        **payload,
        "payload_digest": payload_digest,
        "signer_public_key_hex": kp.public_key_hex,
        "signature_hex": sig_hex,
    }
    if out_path is not None:
        out_p = Path(out_path)
        _assert_no_symlink_ancestors(out_p)
        atomic_write_text(out_p, json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", mode=0o600)
    return bundle


def verify_and_replay_bundle(
    bundle_path: Path | str,
    *,
    workspace_root: Path | str,
    trust_dir: Path | str,
    re_execute: bool = True,
    require_exact_stdout: bool = False,
    timeout_sec: int = 120,
) -> Dict[str, Any]:
    """Verify Ed25519 signature, zero bypasses, diff/artifact hashes, and optionally replay the command."""
    ws_raw = Path(workspace_root)
    _assert_no_symlink_ancestors(ws_raw)
    ws = ws_raw.resolve()
    td = ensure_trust_dir_outside_workspace(trust_dir, ws)
    bp = Path(bundle_path)
    try:
        doc = json.loads(_read_regular_bytes_nofollow(bp, max_bytes=MAX_BUNDLE_BYTES).decode("utf-8"))
    except (OSError, PermissionError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"ok": False, "status": "INVALID_BUNDLE_READ_ERROR", "error": scrub_sensitive_text(str(exc))[0]}
    if not isinstance(doc, dict) or doc.get("schema") != VERIFICATION_BUNDLE_SCHEMA:
        return {"ok": False, "status": "INVALID_BUNDLE_SCHEMA"}

    sig_hex = str(doc.get("signature_hex") or "")
    claimed_digest = str(doc.get("payload_digest") or "")
    payload_keys = (
        "schema", "verdict", "ok", "created_utc", "command", "exit_code", "timed_out",
        "incomplete_output", "elapsed_ms", "isolation_level", "isolation_note",
        "pre_git_head", "pre_diff_sha256", "post_src_diff_sha256", "git_head", "diff_sha256", "workspace_mutated",
        "excluded_dirs", "stdout_sha256", "stderr_sha256",
        "stdout_tail", "stderr_tail", "artifact_hashes", "bypass_flags_used",
        "policy_generation_digest", "policy_generation_relpath", "signer_key_id",
    )
    payload = {k: doc.get(k) for k in payload_keys}
    canon = _canonical_bytes(payload)
    actual_digest = _sha256_prefixed(canon)
    if actual_digest != claimed_digest:
        return {"ok": False, "status": "PAYLOAD_DIGEST_MISMATCH", "expected": claimed_digest, "actual": actual_digest}

    try:
        pub_hex = _load_trusted_verifier_pubkey_hex(td)
        claimed_pub = str(doc.get("signer_public_key_hex") or "")
        if claimed_pub != pub_hex:
            return {"ok": False, "status": "SIGNER_PUBLIC_KEY_MISMATCH", "expected": pub_hex, "actual": claimed_pub}
        if not isinstance(sig_hex, str) or not _HEX128_RE.fullmatch(sig_hex):
            return {"ok": False, "status": "INVALID_SIGNER_OR_SIG: invalid 64-byte signature hex"}
        pub_bytes = bytes.fromhex(pub_hex)
        sig_bytes = bytes.fromhex(sig_hex)
        if not verify_ed25519(pub_bytes, canon, sig_bytes, domain=VERIFICATION_SIG_DOMAIN):
            return {"ok": False, "status": "SIGNATURE_INVALID"}
    except (FileNotFoundError, ValueError, KeyError, TypeError, PermissionError, json.JSONDecodeError, OSError, RuntimeError) as exc:
        return {"ok": False, "status": f"INVALID_SIGNER_OR_SIG: {scrub_sensitive_text(str(exc))[0]}"}

    if payload.get("bypass_flags_used"):
        return {"ok": False, "status": "BYPASS_FLAGS_PRESENT", "bypass_flags_used": payload["bypass_flags_used"]}

    if payload.get("workspace_mutated") or payload.get("pre_git_head") != payload.get("git_head") or payload.get("pre_diff_sha256") != payload.get("post_src_diff_sha256"):
        return {"ok": False, "status": "WORKSPACE_MUTATED_DURING_VERIFICATION"}

    if payload.get("incomplete_output") or not payload.get("ok") or payload.get("verdict") != "VERIFIED_PASS" or payload.get("exit_code") != 0:
        return {"ok": False, "status": "BUNDLE_RECORDED_FAILURE", "verdict": payload.get("verdict")}

    excl = payload.get("excluded_dirs") if isinstance(payload.get("excluded_dirs"), list) else ()
    excl_set = {str(x).strip().strip("/") for x in excl if str(x).strip()}
    if not excl_set.issubset(DEFAULT_WORKTREE_EXCLUDE_DIRS):
        return {"ok": False, "status": "UNTRUSTED_EXCLUDED_DIRS", "excluded_dirs": excl}
    pol_rel = payload.get("policy_generation_relpath")
    pol_rel_s = str(pol_rel) if pol_rel else ".kintsugi/policy_generation.json"
    if any(part in excl_set for part in Path(pol_rel_s).parts):
        return {"ok": False, "status": "POLICY_GENERATION_MISMATCH", "reason": "policy_path_in_excluded_dirs"}
    pol_cand_raw = ws / pol_rel_s
    pol_cand_safe = resolve_safe_child_path(ws, pol_rel_s)
    expected_pg = payload.get("policy_generation_digest")
    if expected_pg or os.path.lexists(pol_cand_raw) or (pol_cand_safe is not None and os.path.lexists(pol_cand_safe)):
        if pol_cand_safe is None or os.path.islink(pol_cand_raw):
            return {"ok": False, "status": "POLICY_GENERATION_MISMATCH", "expected": expected_pg, "actual": None}
        try:
            cur_pol, _ = _read_policy_gen_digest(ws, pol_rel_s)
        except (OSError, PermissionError, ValueError, RuntimeError) as exc:
            return {"ok": False, "status": "POLICY_GENERATION_MISMATCH", "error": scrub_sensitive_text(str(exc))[0]}
        if cur_pol != expected_pg:
            return {"ok": False, "status": "POLICY_GENERATION_MISMATCH", "expected": expected_pg, "actual": cur_pol}
    ws_st_r0 = os.lstat(ws)
    try:
        cur_git = compute_workspace_git_state(ws, exclude_dirs=excl)
    except (OSError, PermissionError, ValueError, RuntimeError) as exc:
        return {"ok": False, "status": "WORKSPACE_HASH_INCOMPLETE", "error": scrub_sensitive_text(str(exc))[0]}
    if cur_git["git_head"] != payload.get("git_head") or cur_git["diff_sha256"] != payload.get("diff_sha256"):
        return {"ok": False, "status": "WORKSPACE_DIFF_MISMATCH", "bundle_git": {"git_head": payload.get("git_head"), "diff_sha256": payload.get("diff_sha256")}, "current_git": cur_git}

    art_raw = payload.get("artifact_hashes")
    if art_raw is not None and not isinstance(art_raw, dict):
        return {"ok": False, "status": "ARTIFACT_HASH_MISMATCH", "reason": "invalid_artifact_map"}
    art_map = art_raw or {}
    for rel_path, expected_sha in art_map.items():
        safe = resolve_safe_child_path(ws, str(rel_path))
        if safe is None or not safe.is_file():
            return {"ok": False, "status": "ARTIFACT_HASH_MISMATCH", "artifact": rel_path, "reason": "missing"}
        try:
            cur_sha = _sha256_prefixed(_read_regular_bytes_nofollow(safe, max_bytes=MAX_ARTIFACT_HASH_BYTES))
        except (OSError, PermissionError, ValueError) as exc:
            return {"ok": False, "status": "ARTIFACT_HASH_MISMATCH", "artifact": rel_path, "reason": scrub_sensitive_text(str(exc))[0]}
        if cur_sha != expected_sha:
            return {"ok": False, "status": "ARTIFACT_HASH_MISMATCH", "artifact": rel_path, "expected": expected_sha, "actual": cur_sha}

    if not re_execute:
        return {"ok": True, "status": "SIGNATURE_AND_HASHES_VERIFIED", "re_executed": False, "payload_digest": actual_digest, "signer_public_key_hex": pub_hex}

    try:
        argv = replay_argv(_validate_cmd_argv(payload.get("command") or ()))
    except OSError:
        return {"ok": False, "status": "REPLAY_EXEC_ERROR"}
    except ValueError as exc:
        return {"ok": False, "status": "INVALID_COMMAND_ARGV", "error": scrub_sensitive_text(str(exc))[0]}
    if argv is None:
        return {"ok": False, "status": "REPLAY_COMMAND_REDACTED"}
    try:
        r_rc, r_to, r_inc, r_out_sha, _r_err_sha, _r_out_b, _r_err_b = _run_cmd_process_group(argv, ws, max(1, int(timeout_sec)))
    except OSError as exc:
        return {"ok": False, "status": "REPLAY_EXEC_ERROR", "error": scrub_sensitive_text(str(exc))[0]}
    if r_to:
        return {"ok": False, "status": "REPLAY_TIMEOUT", "timeout_sec": int(timeout_sec)}
    if r_inc:
        return {"ok": False, "status": "REPLAY_OUTPUT_INCOMPLETE"}
    if r_rc != 0 or r_rc != int(payload.get("exit_code", -1)):
        return {"ok": False, "status": "REPLAY_EXIT_MISMATCH", "expected_exit_code": payload.get("exit_code"), "replay_exit_code": r_rc}
    stdout_matched = r_out_sha == payload.get("stdout_sha256")
    if require_exact_stdout and not stdout_matched:
        return {"ok": False, "status": "REPLAY_STDOUT_MISMATCH", "expected": payload.get("stdout_sha256"), "actual": r_out_sha}
    try:
        post_git = compute_workspace_git_state(ws, exclude_dirs=excl)
        ws_st_r1 = os.lstat(ws)
    except (OSError, PermissionError, ValueError, RuntimeError) as exc:
        return {"ok": False, "status": "WORKSPACE_HASH_INCOMPLETE", "error": scrub_sensitive_text(str(exc))[0]}
    if (ws_st_r1.st_dev, ws_st_r1.st_ino) != (ws_st_r0.st_dev, ws_st_r0.st_ino):
        return {"ok": False, "status": "WORKSPACE_IDENTITY_CHANGED"}
    if post_git["git_head"] != payload.get("git_head") or post_git["diff_sha256"] != payload.get("diff_sha256"):
        return {"ok": False, "status": "REPLAY_WORKSPACE_MUTATED", "expected": payload.get("diff_sha256"), "actual": post_git["diff_sha256"]}
    for rel_path, expected_sha in art_map.items():
        safe = resolve_safe_child_path(ws, str(rel_path))
        try:
            cur_sha = _sha256_prefixed(_read_regular_bytes_nofollow(safe, max_bytes=MAX_ARTIFACT_HASH_BYTES)) if (safe is not None and safe.is_file()) else None
        except (OSError, PermissionError, ValueError) as exc:
            return {"ok": False, "status": "REPLAY_ARTIFACT_MUTATED", "artifact": rel_path, "reason": scrub_sensitive_text(str(exc))[0]}
        if cur_sha != expected_sha:
            return {"ok": False, "status": "REPLAY_ARTIFACT_MUTATED", "artifact": rel_path, "expected": expected_sha, "actual": cur_sha}
    return {"ok": True, "status": "REPLAY_VERIFIED_PASS", "re_executed": True, "replay_exit_code": r_rc, "replay_stdout_sha256": r_out_sha, "stdout_matched": stdout_matched, "payload_digest": actual_digest, "signer_public_key_hex": pub_hex}


def format_verification_summary(bundle: Mapping[str, Any]) -> str:
    """Render concise <=10-line human review summary focused on verification evidence."""
    cmd_str = " ".join(str(x) for x in (bundle.get("command") or ()))[:96]
    artifacts = list((bundle.get("artifact_hashes") or {}).keys())
    bypass = list(bundle.get("bypass_flags_used") or ())
    return "\n".join([
        f"VerificationBundle/1 verdict={bundle.get('verdict')} ok={bundle.get('ok')}",
        f"Command   : {cmd_str}",
        f"Exit/Time : exit={bundle.get('exit_code')} elapsed_ms={bundle.get('elapsed_ms')}",
        f"Git/Diff  : head={str(bundle.get('git_head', ''))[:16]} diff={str(bundle.get('diff_sha256', ''))[:24]}",
        f"Std/Art   : stdout={str(bundle.get('stdout_sha256', ''))[:24]} artifacts={len(artifacts)}",
        f"Bypass/Sig: bypass={bypass or 'none'} sig={str(bundle.get('signature_hex', ''))[:24]}...",
    ][:10])


def export_verification_intoto_v1(bundle: Mapping[str, Any], *, subject_name: str = "workspace") -> Dict[str, Any]:
    """Export an unsigned in-toto Statement v1 summary from a signed `VerificationBundle/1`."""
    diff_hex = str(bundle.get("diff_sha256") or "").removeprefix("sha256:")
    payload_hex = str(bundle.get("payload_digest") or "").removeprefix("sha256:")
    subjects = ([{"name": str(subject_name), "digest": {"sha256": diff_hex}}] if diff_hex else []) + (
        [{"name": "verification_bundle", "digest": {"sha256": payload_hex}}] if payload_hex else []
    )
    pred = {k: bundle.get(k) for k in ("verdict", "command", "exit_code", "git_head", "diff_sha256", "excluded_dirs", "stdout_sha256", "artifact_hashes", "bypass_flags_used", "payload_digest", "signer_public_key_hex", "signature_hex")}
    pred.update({"unsigned_statement": True, "bundle_schema": bundle.get("schema", VERIFICATION_BUNDLE_SCHEMA)})
    return {"_type": "https://in-toto.io/Statement/v1", "subject": subjects, "predicateType": "https://kintsugi.dev/attestation/verification-bundle/v4.2", "predicate": pred}
