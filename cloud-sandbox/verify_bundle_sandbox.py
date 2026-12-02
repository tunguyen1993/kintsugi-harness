#!/usr/bin/env python3
"""Cloud-Sandbox `VerificationBundle/1` Runner & Immutable Security Scar Guard (`verify_bundle_sandbox.py`).

Pure Python 3.9+ stdlib helper for `kintsugi_sandbox.py`. Executes verification commands (`shell=False`,
allowlisted env, process group), hashes worktree regular files and Git control metadata strictly (zero git
filter/config exec), binds pre/post directory identities, and protects immutable security scars.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import signal
import stat
import struct
import subprocess
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import security_io

VERIFICATION_BUNDLE_SCHEMA = "VerificationBundle/1"
IMMUTABLE_SECURITY_SCAR_PREFIXES: Tuple[str, ...] = (
    "LT-003", "LT-004", "LT-005", "LT-007", "LT-008", "LT-015", "LT-020", "LT-021",
    "LT-041", "LT-062", "LT-072", "LT-076", "CAP-SEC-", "KS-", "DLP-", "SEC-", "CM-",
)
# Note: `.venv` / `node_modules` are excluded by default for build speed and stay unverified when excluded.
DEFAULT_WORKTREE_EXCLUDE_DIRS: Tuple[str, ...] = (
    ".venv", "venv", "target", "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache",
)
_MAX_TAIL_CHARS = 1500
_MAX_DECODE_BYTES = 262144
_MAX_FILE_BYTES = 16 * 1024 * 1024
_ALLOW_CHILD_ENV_KEYS: Tuple[str, ...] = (
    "PATH", "PYTHONPATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "PATHEXT",
)
_GIT_HEAD_RE = re.compile(r"^(?:[0-9a-f]{40}(?:[0-9a-f]{24})?|UNBORN_HEAD|NO_GIT)$")
_UNSAFE_CTRL_CATS = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})

_SCAN_RULE_TO_SCAR_PREFIXES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("KS-001", ("LT-062",)), ("DLP-PEM-PRIVATE-KEY", ("LT-062",)), ("DLP-API-TOKEN", ("LT-062",)),
    ("DLP-JWT", ("LT-062",)), ("DLP-SECRET-ASSIGNMENT", ("LT-062",)), ("DLP-SECRET-KV-PAIR", ("LT-062",)),
    ("DLP-RFC1918-IP", ("LT-062",)), ("DLP-HOST-USER-PATH", ("LT-062",)), ("DLP-HEX-KEY-OR-WALLET", ("LT-062",)),
    ("DLP-BIDI-OR-NUL", ("CAP-SEC-RUNTIME-BIDI-MAC", "LT-015")), ("KS-003", ("CAP-SEC-SUBPROCESS-ARGV", "LT-005")),
    ("KS-004", ("LT-008",)), ("KS-005", ("LT-007",)), ("LT-007", ("LT-007",)),
    ("KS-007", ("LT-003", "LT-041")), ("SEC-SQL-", ("LT-003", "LT-041")),
    ("KS-013", ("CAP-SEC-SUBPROCESS-ARGV", "LT-005")), ("KS-016", ("LT-072",)),
    ("KS-017", ("CAP-SEC-SUBPROCESS-ARGV", "LT-005")), ("SEC-SHELL-", ("CAP-SEC-SUBPROCESS-ARGV", "LT-005")),
    ("KS-019", ("CAP-SEC-RUNTIME-BIDI-MAC", "LT-015")), ("SEC-BIDI-", ("CAP-SEC-RUNTIME-BIDI-MAC", "LT-015")),
    ("KS-020", ("LT-021",)), ("SYMLINK-", ("CAP-SEC-PATH-NOFOLLOW-0600", "LT-004", "LT-020", "LT-076")),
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


def attribute_findings_to_tracked(findings: Sequence[Dict[str, Any]], tracked: Sequence[str]) -> List[str]:
    tmap = {t.upper(): t for t in tracked}
    matched: Set[str] = set()
    for f in findings:
        ru = str(f.get("rule", "")).upper()
        for up, orig in tmap.items():
            if ru == up or ru.startswith(f"{up}-"):
                matched.add(orig)
        for rule_key, scar_prefs in _SCAN_RULE_TO_SCAR_PREFIXES:
            hit = ru.startswith(rule_key) if rule_key.endswith("-") else (ru == rule_key or ru.startswith(f"{rule_key}-"))
            if not hit:
                continue
            for pref in scar_prefs:
                for up, orig in tmap.items():
                    if up == pref or up.startswith(f"{pref}-"):
                        matched.add(orig)
    return sorted(matched)


def is_immutable_security_scar(scar_id: str) -> bool:
    """Return True if `scar_id` is a core security/DLP invariant that 2-strike must never silence."""
    up = str(scar_id or "").strip().upper()
    if not up:
        return False
    return any((up.startswith(p) if p.endswith("-") else (up == p or up.startswith(p + "-"))) for p in IMMUTABLE_SECURITY_SCAR_PREFIXES)


assert all(is_immutable_security_scar(p) for _, ps in _SCAN_RULE_TO_SCAR_PREFIXES for p in ps)
assert {p for _, ps in _SCAN_RULE_TO_SCAR_PREFIXES for p in ps if p.startswith("LT-")}.issubset(IMMUTABLE_SECURITY_SCAR_PREFIXES)


def _sha256_prefixed(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _has_unsafe_unicode(val: str) -> bool:
    return "\x00" in val or any(unicodedata.category(ch) in _UNSAFE_CTRL_CATS for ch in val)


def _lstat_mode(path: Path) -> Tuple[int, Tuple[int, int]]:
    st = os.lstat(path)
    return st.st_mode, (st.st_dev, st.st_ino)


def _walk_segments_no_symlink(base_dir: Path, raw_p: Path, label: str, *, anchor_root: Optional[Path] = None) -> Path:
    if raw_p.is_absolute():
        if raw_p.is_symlink():
            raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlinked {label} refused")
        if anchor_root is not None:
            try:
                rel_parts = raw_p.relative_to(anchor_root).parts
            except ValueError as exc:
                raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: external {label} refused") from exc
            cur = anchor_root
            for part in rel_parts:
                cur = cur / part
                if cur.is_symlink():
                    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink segment in {label} refused")
        return raw_p
    cur = base_dir
    for part in raw_p.parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            if anchor_root is not None and not (cur == anchor_root or cur.is_relative_to(anchor_root)):
                raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: external {label} traversal refused")
        else:
            cur = cur / part
            if cur.is_symlink():
                raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink segment in {label} refused")
    return cur


def _resolve_confined_git_dir(git_root: Path, base_dir: Path, raw_target: str, label: str) -> Path:
    if not raw_target or "\x00" in raw_target:
        raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: unsafe {label} refused")
    raw_p = Path(raw_target)
    cand = _walk_segments_no_symlink(base_dir, raw_p, label, anchor_root=git_root)
    res = cand.resolve()
    if label == "gitdir" and res == git_root:
        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: degenerate gitdir '.' refused")
    if not ((res == git_root or res.is_relative_to(git_root)) and res.is_dir()):
        raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: external or non-dir {label} refused")
    _walk_segments_no_symlink(git_root, res.relative_to(git_root), label, anchor_root=git_root)
    return res


def _read_git_reg_bytes(fp: Path, max_bytes: int = _MAX_FILE_BYTES) -> Tuple[int, bytes]:
    st = os.lstat(fp)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink/non-regular {fp.name}")
    return stat.S_IMODE(st.st_mode), security_io.read_regular_bytes_secure(fp, max_bytes=max_bytes)


def _find_repo_root_and_head(tp: Path) -> Tuple[Path, Optional[Path], Optional[Path], str]:
    base = tp if tp.is_dir() else tp.parent
    cur = base.resolve()
    git_root: Optional[Path] = None
    for cand in (cur, *cur.parents):
        if os.path.lexists(cand / ".git"):
            git_root = cand
            break
    if git_root is None:
        return cur, None, None, "NO_GIT"
    git_entry = git_root / ".git"
    st_g = os.lstat(git_entry)
    if stat.S_ISLNK(st_g.st_mode):
        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: .git symlink refused")
    git_dir = git_entry
    if stat.S_ISREG(st_g.st_mode):
        gd = security_io.read_regular_bytes_secure(git_entry, max_bytes=4096).decode("utf-8", errors="replace").strip()
        if not gd.startswith("gitdir:"):
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: malformed .git file refused")
        git_dir = _resolve_confined_git_dir(git_root, git_root, gd.split(":", 1)[1].strip(), "gitdir")
    elif not stat.S_ISDIR(st_g.st_mode):
        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: non-dir/non-regular .git entry")
    common_dir = git_dir
    cd_file = git_dir / "commondir"
    if os.path.lexists(cd_file):
        _, cd_raw = _read_git_reg_bytes(cd_file, max_bytes=1024)
        cd_txt = cd_raw.decode("utf-8", errors="replace").strip()
        if cd_txt:
            common_dir = _resolve_confined_git_dir(git_root, git_dir, cd_txt, "commondir")
    head_p = git_dir / "HEAD"
    if not os.path.lexists(head_p):
        return git_root, git_dir, common_dir, "UNBORN_HEAD"
    _, hraw = _read_git_reg_bytes(head_p, max_bytes=4096)
    htxt = hraw.decode("utf-8", errors="replace").strip()
    if not htxt.startswith("ref:"):
        head_val = (htxt or "UNBORN_HEAD").lower() if htxt else "UNBORN_HEAD"
        if not _GIT_HEAD_RE.match(head_val):
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: invalid HEAD oid")
        return git_root, git_dir, common_dir, head_val
    ref_rel = htxt.split(":", 1)[1].strip()
    if not ref_rel or "\x00" in ref_rel:
        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: invalid git ref name")
    ref_p_rel = Path(ref_rel)
    if ref_p_rel.is_absolute() or ".." in ref_p_rel.parts:
        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: unsafe git ref path")
    for base_d in (git_dir, common_dir):
        base_res = base_d.resolve()
        ref_raw = _walk_segments_no_symlink(base_res, ref_p_rel, "ref", anchor_root=base_res)
        ref_p = ref_raw.resolve()
        if not ref_p.is_relative_to(base_res):
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: unsafe git ref path")
        if os.path.lexists(ref_p):
            _, rraw = _read_git_reg_bytes(ref_p, max_bytes=256)
            rtxt = rraw.decode("utf-8", errors="replace").strip()
            if not rtxt:
                return git_root, git_dir, common_dir, "UNBORN_HEAD"
            oid_val = rtxt.lower()
            if not _GIT_HEAD_RE.match(oid_val):
                raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: invalid git ref oid")
            return git_root, git_dir, common_dir, oid_val
    for base_d in (git_dir, common_dir):
        packed = base_d / "packed-refs"
        if os.path.lexists(packed):
            _, praw = _read_git_reg_bytes(packed, max_bytes=4 * 1024 * 1024)
            for ln in praw.decode("utf-8", errors="replace").splitlines():
                if ln.startswith("#") or ln.startswith("^") or " " not in ln:
                    continue
                oid, name = ln.split(" ", 1)
                if name.strip() == ref_rel:
                    oid_val = oid.strip().lower()
                    if not _GIT_HEAD_RE.match(oid_val):
                        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: invalid packed-refs oid")
                    return git_root, git_dir, common_dir, oid_val
    return git_root, git_dir, common_dir, "UNBORN_HEAD"


def _detect_git_oid_len(git_dir: Path, common_dir: Optional[Path] = None) -> Optional[int]:
    for base in (git_dir, common_dir):
        if base is None:
            continue
        cfg = base / "config"
        if os.path.lexists(cfg):
            _, raw = _read_git_reg_bytes(cfg, max_bytes=1024 * 1024)
            txt = raw.decode("utf-8", errors="replace")
            if re.search(r"(?im)^\s*objectformat\s*=\s*sha256\b", txt):
                return 32
    return None


def _verify_index_trailer(raw_idx: bytes, expected_oid_len: Optional[int] = None) -> int:
    """Validate Git index SHA-1 (20B) or SHA-256 (32B) trailer checksum (or skipHash zero trailer)."""
    if expected_oid_len in (None, 20) and len(raw_idx) >= 32:
        if hashlib.sha1(raw_idx[:-20]).digest() == raw_idx[-20:] or raw_idx[-20:] == b"\x00" * 20:
            return 20
    if expected_oid_len in (None, 32) and len(raw_idx) >= 44:
        if hashlib.sha256(raw_idx[:-32]).digest() == raw_idx[-32:] or raw_idx[-32:] == b"\x00" * 32:
            return 32
    raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: corrupt git index checksum")


def _parse_git_index_canonical(raw_idx: bytes, *, expected_oid_len: Optional[int] = None) -> bytes:
    """Hash canonical Git index entries `(mode, flags, ext_flags, oid, path)` ignoring stat-cache bytes (v2/v3/v4, SHA-1/SHA-256).

    Extensions (`UNTR`/`FSMN` etc.) are hashed strictly byte-for-byte after rejecting mandatory extensions
    not starting with ASCII `A`..`Z`; the trailing checksum over stat-cache bytes is verified (or skipHash zero) and excluded from `out_h`.
    """
    if not raw_idx:
        return b"EMPTY"
    if len(raw_idx) < 12 or raw_idx[:4] != b"DIRC":
        raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: corrupt git index header")
    version, count = struct.unpack(">II", raw_idx[4:12])
    if version not in (2, 3, 4) or count > 2_000_000:
        raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: unsupported git index v{version}")
    oid_len = _verify_index_trailer(raw_idx, expected_oid_len=expected_oid_len)
    ext_end = len(raw_idx) - oid_len
    min_entry_hdr = 42 + oid_len
    out_h = hashlib.sha256()
    out_h.update(f"V:{version}:{oid_len}:{count}\n".encode("ascii"))
    off = 12
    prev_name = b""
    for _ in range(count):
        if off + min_entry_hdr > ext_end:
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated git index entry")
        mode = struct.unpack(">I", raw_idx[off + 24 : off + 28])[0] & 0o170777
        oid_hex = raw_idx[off + 40 : off + 40 + oid_len].hex()
        flags = struct.unpack(">H", raw_idx[off + 40 + oid_len : off + min_entry_hdr])[0]
        has_ext = version >= 3 and bool(flags & 0x4000)
        hdr_len = (min_entry_hdr + 2) if has_ext else min_entry_hdr
        name_off = off + hdr_len
        if name_off > ext_end:
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated git index v3 flags")
        ext_flags = struct.unpack(">H", raw_idx[off + min_entry_hdr : name_off])[0] if has_ext else 0
        if version == 4:
            strip_len, pos = 0, name_off
            if pos >= ext_end:
                raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated v4 varint")
            b = raw_idx[pos]
            pos += 1
            strip_len = b & 0x7F
            while b & 0x80:
                if pos >= ext_end:
                    raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated v4 varint")
                b = raw_idx[pos]
                pos += 1
                strip_len = ((strip_len + 1) << 7) | (b & 0x7F)
            nul = raw_idx.find(b"\x00", pos, ext_end)
            if nul < 0 or strip_len > len(prev_name):
                raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: corrupt v4 path")
            name_b = prev_name[: len(prev_name) - strip_len] + raw_idx[pos:nul]
            prev_name = name_b
            off = nul + 1
        else:
            nul = raw_idx.find(b"\x00", name_off, ext_end)
            if nul < 0:
                raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: unterminated git index path")
            name_b = raw_idx[name_off:nul]
            off = off + ((hdr_len + len(name_b) + 8) & ~7)
            if off > ext_end:
                raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated git index padding")
        rec = f"I:{mode:06o}:{flags & 0xF000:04x}:{ext_flags:04x}:{oid_hex}:{len(name_b)}:".encode("ascii") + name_b + b"\n"
        out_h.update(rec)
    while off < ext_end:
        if off + 8 > ext_end:
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated git index extension")
        ext_sig = raw_idx[off : off + 4]
        ext_len = struct.unpack(">I", raw_idx[off + 4 : off + 8])[0]
        if off + 8 + ext_len > ext_end:
            raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: truncated git index extension payload")
        if not (65 <= ext_sig[0] <= 90):
            raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: unsupported mandatory git index extension {ext_sig!r}")
        out_h.update(f"E:{ext_sig.hex()}:{ext_len}:".encode("ascii") + raw_idx[off + 8 : off + 8 + ext_len] + b"\n")
        off += 8 + ext_len
    return out_h.digest()


def _hash_git_record(h: "hashlib._Hash", tag: str, kind: str, rel: str, mode: int, digest_hex: str) -> None:
    rel_b = rel.encode("utf-8", errors="surrogateescape")
    h.update(
        f"{tag}:{kind}:{len(rel_b)}:".encode("ascii")
        + rel_b
        + f"\x00{mode:04o}:{digest_hex}\n".encode("ascii")
    )


def _is_skipped_git_obj_dir(rel_d: str) -> bool:
    """Exclude `objects/pack` and lowercase 2-hex loose object fanout directories (`objects/??/`)."""
    if rel_d == "objects/pack":
        return True
    if rel_d.startswith("objects/") and len(rel_d) == 10:
        hx = rel_d[8:]
        return all(ch in "0123456789abcdef" for ch in hx)
    return False


def _hash_single_git_dir(h: "hashlib._Hash", tag: str, gdir: Path, *, expected_oid_len: Optional[int] = None) -> None:
    gd_res = gdir.resolve()
    _hash_git_record(h, tag, "D", ".", stat.S_IMODE(os.lstat(gd_res).st_mode), "")
    for dp_s, dns, fns in os.walk(gd_res, topdown=True, followlinks=False, onerror=_raise_walk_err):
        dp = Path(dp_s)
        kept: List[str] = []
        for dn in sorted(dns):
            cd = dp / dn
            st_d = os.lstat(cd)
            if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                raise RuntimeError("WORKSPACE_HASH_INCOMPLETE: symlink/non-dir inside .git")
            rel_d = os.fsdecode(cd.relative_to(gd_res).as_posix())
            if _is_skipped_git_obj_dir(rel_d):
                continue
            kept.append(dn)
            _hash_git_record(h, tag, "D", rel_d, stat.S_IMODE(st_d.st_mode), "")
        dns[:] = kept
        for fn in sorted(fns):
            fp = dp / fn
            rel = os.fsdecode(fp.relative_to(gd_res).as_posix())
            if rel == "index" or rel.endswith("/index"):
                mode, raw_idx = _read_git_reg_bytes(fp, max_bytes=32 * 1024 * 1024)
                _hash_git_record(h, tag, "X", rel, mode, _parse_git_index_canonical(raw_idx, expected_oid_len=expected_oid_len).hex())
            else:
                mode, raw = _read_git_reg_bytes(fp)
                _hash_git_record(h, tag, "G", rel, mode, hashlib.sha256(raw).hexdigest())


def _hash_git_control_meta(git_dir: Optional[Path], common_dir: Optional[Path] = None) -> str:
    if git_dir is None or not git_dir.is_dir():
        return "NO_GIT_META"
    oid_hint = _detect_git_oid_len(git_dir, common_dir)
    h = hashlib.sha256()
    _hash_single_git_dir(h, "GD", git_dir, expected_oid_len=oid_hint)
    if common_dir is not None and common_dir.is_dir() and common_dir.resolve() != git_dir.resolve():
        _hash_single_git_dir(h, "CD", common_dir, expected_oid_len=oid_hint)
    return _sha256_prefixed(h.digest())


def _raise_walk_err(exc: OSError) -> None:
    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: unreadable dir {exc}")


def _validate_exclude_dirs(exclude_dirs: Sequence[str]) -> Tuple[List[str], Set[str]]:
    if isinstance(exclude_dirs, (str, bytes)) or not isinstance(exclude_dirs, Sequence):
        raise ValueError("INVALID_EXCLUDE_DIR: sequence of strings required")
    excl_list: List[str] = []
    for raw_x in exclude_dirs:
        if not isinstance(raw_x, str):
            raise ValueError(f"INVALID_EXCLUDE_DIR: {raw_x!r}")
        raw_s = raw_x.strip()
        if not raw_s:
            continue
        if _has_unsafe_unicode(raw_s) or raw_s.startswith(("/", "\\")):
            raise ValueError(f"INVALID_EXCLUDE_DIR: {raw_x!r}")
        norm_x = posixpath.normpath(raw_s.replace("\\", "/")).strip("/")
        if norm_x in ("", ".", "..") or norm_x.startswith("../"):
            raise ValueError(f"INVALID_EXCLUDE_DIR: {raw_x!r}")
        excl_list.append(norm_x)
    excl = sorted(set(excl_list))
    return excl, set(excl)


def _compute_target_git_state(
    tp: Path,
    exclude_dirs: Sequence[str] = DEFAULT_WORKTREE_EXCLUDE_DIRS,
) -> Dict[str, Any]:
    excl, excl_set = _validate_exclude_dirs(exclude_dirs)
    try:
        root, git_dir, common_dir, git_head = _find_repo_root_and_head(tp)
        root_res = root.resolve()
        root_mode, root_id = _lstat_mode(root_res)
        git_dir_id = _lstat_mode(git_dir)[1] if git_dir is not None else None
        common_dir_id = _lstat_mode(common_dir)[1] if common_dir is not None else None
        git_meta_sha = _hash_git_control_meta(git_dir, common_dir)
        h = hashlib.sha256()
        h.update(f"D:1:.\x00{root_mode:04o}\n".encode("ascii"))
        for dirpath, dirnames, filenames in os.walk(root_res, topdown=True, followlinks=False, onerror=_raise_walk_err):
            dp = Path(dirpath)
            kept: List[str] = []
            for d in sorted(dirnames):
                cd = dp / d
                st_d = os.lstat(cd)
                if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink/non-dir {os.fsdecode(cd.relative_to(root_res).as_posix())}")
                rel_d_str = os.fsdecode(cd.relative_to(root_res).as_posix())
                if (dp == root_res and (d == ".git" or d in excl_set)) or rel_d_str in excl_set:
                    continue
                kept.append(d)
                rel_d = rel_d_str.encode("utf-8", errors="surrogateescape")
                h.update(b"D:" + f"{len(rel_d)}:".encode("ascii") + rel_d + f"\x00{stat.S_IMODE(st_d.st_mode):04o}\n".encode("ascii"))
            dirnames[:] = kept
            for fn in sorted(filenames):
                fp = dp / fn
                rel = os.fsdecode(fp.relative_to(root_res).as_posix())
                st_f = os.lstat(fp)
                if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                    raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: symlink/non-regular {rel}")
                raw_b = security_io.read_regular_bytes_secure(fp, max_bytes=_MAX_FILE_BYTES)
                file_sha = hashlib.sha256(raw_b).hexdigest()
                rel_b = rel.encode("utf-8", errors="surrogateescape")
                h.update(
                    b"F:" + f"{len(rel_b)}:".encode("ascii") + rel_b
                    + f"\x00{stat.S_IMODE(st_f.st_mode):04o}:{file_sha}\n".encode("ascii")
                )
    except RuntimeError:
        raise
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"WORKSPACE_HASH_INCOMPLETE: {exc}") from exc
    return {
        "target_root": str(root_res),
        "root_id": root_id,
        "git_dir_id": git_dir_id,
        "common_dir_id": common_dir_id,
        "git_head": git_head,
        "git_meta_sha256": git_meta_sha,
        "diff_sha256": _sha256_prefixed(h.digest()),
        "excluded_dirs": excl,
    }


def _drain_stream(stream: Any, hasher: "hashlib._Hash", tail_buf: bytearray, done_flag: List[bool]) -> None:
    if stream is None:
        done_flag[0] = True
        return
    keep_limit = _MAX_DECODE_BYTES * 2
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                done_flag[0] = True
                break
            hasher.update(chunk)
            tail_buf.extend(chunk)
            if len(tail_buf) > keep_limit:
                del tail_buf[: len(tail_buf) - _MAX_DECODE_BYTES]
    except OSError as exc:
        _ = str(exc)
    finally:
        try:
            stream.close()
        except OSError as exc:
            _ = str(exc)


def _run_cmd_process_group(argv: Sequence[str], cwd: Path, timeout_val: int) -> Tuple[int, bool, bool, str, str, bytes, bytes]:
    popen_kw: Dict[str, Any] = {
        "cwd": str(cwd), "env": _scrubbed_child_env(), "shell": False,
        "stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
    }
    if os.name == "posix":
        popen_kw["start_new_session"] = True
    proc = subprocess.Popen(list(argv), **popen_kw)
    out_h, err_h = hashlib.sha256(), hashlib.sha256()
    out_tail, err_tail = bytearray(), bytearray()
    out_done, err_done = [False], [False]
    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, out_h, out_tail, out_done), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, err_h, err_tail, err_done), daemon=True)
    t_out.start()
    t_err.start()
    timed_out, rc = False, 0
    try:
        rc = int(proc.wait(timeout=timeout_val))
    except subprocess.TimeoutExpired:
        timed_out, rc = True, 124
    finally:
        # Limitation (N7): grandchildren calling setsid() escape process-group killpg; OS cgroup/container required for untrusted code.
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                if proc.poll() is None:
                    proc.kill()
        elif proc.poll() is None:
            proc.kill()
        if proc.poll() is None:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _ = "timed out"
        deadline = time.monotonic() + 2.0
        t_out.join(timeout=max(0.0, deadline - time.monotonic()))
        t_err.join(timeout=max(0.0, deadline - time.monotonic()))
    incomplete_output = t_out.is_alive() or t_err.is_alive() or (not out_done[0]) or (not err_done[0])
    return (
        rc, timed_out, incomplete_output, "sha256:" + out_h.hexdigest(),
        "sha256:" + err_h.hexdigest(), bytes(out_tail[-_MAX_DECODE_BYTES:]), bytes(err_tail[-_MAX_DECODE_BYTES:]),
    )


def _tail_redacted(raw_b: bytes) -> str:
    chunk = raw_b[-_MAX_DECODE_BYTES:] if len(raw_b) > _MAX_DECODE_BYTES else raw_b
    return security_io.dlp_redact_output(chunk.decode("utf-8", errors="replace"))[-_MAX_TAIL_CHARS:]


def run_sandbox_verification_bundle(
    target_path: Path,
    cmd_argv: Sequence[str],
    *,
    timeout_sec: int = 120,
    bypass_flags: Sequence[str] = (),
    exclude_dirs: Sequence[str] = DEFAULT_WORKTREE_EXCLUDE_DIRS,
) -> Dict[str, Any]:
    """Run real verification command (`shell=False`, allowlisted env, process group) and verify worktree immutability."""
    if isinstance(cmd_argv, (str, bytes)) or not isinstance(cmd_argv, Sequence) or not cmd_argv:
        raise ValueError("INVALID_COMMAND_ARGV: non-empty sequence of strings required")
    if not all(isinstance(x, str) and x and "\x00" not in x for x in cmd_argv):
        raise ValueError("INVALID_COMMAND_ARG: non-empty NUL-free strings required")
    argv = list(cmd_argv)
    if isinstance(bypass_flags, (str, bytes)) or not isinstance(bypass_flags, Sequence) or not all(isinstance(f, str) for f in bypass_flags):
        raise ValueError("INVALID_BYPASS_FLAGS: sequence of strings required")
    clean_bypass = sorted({f.strip() for f in bypass_flags if f.strip()})
    if any(_has_unsafe_unicode(f) for f in clean_bypass):
        raise ValueError("INVALID_BYPASS_FLAGS: control or bidi characters forbidden")

    tp = Path(target_path)
    security_io.reject_symlink(tp)
    cwd = (tp if tp.is_dir() else tp.parent).resolve()
    pre_state = _compute_target_git_state(tp.resolve(), exclude_dirs=exclude_dirs)

    t0 = time.perf_counter()
    exit_code, timed_out, incomplete_output, out_sha, err_sha, out_b, err_b = _run_cmd_process_group(argv, cwd, max(1, int(timeout_sec)))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    security_io.reject_symlink(tp)
    post_state = _compute_target_git_state(tp.resolve(), exclude_dirs=exclude_dirs)

    mutated = any(
        post_state[k] != pre_state[k]
        for k in ("target_root", "root_id", "git_dir_id", "common_dir_id", "diff_sha256", "git_head", "git_meta_sha256")
    )
    if timed_out:
        ok, verdict = False, "VERIFICATION_TIMEOUT"
    elif incomplete_output:
        ok, verdict = False, "OUTPUT_INCOMPLETE"
    elif exit_code != 0:
        ok, verdict = False, "VERIFICATION_FAILED"
    elif mutated:
        ok, verdict = False, "WORKSPACE_MUTATED_DURING_VERIFY"
    elif clean_bypass:
        ok, verdict = False, "UNVERIFIED_BYPASS_USED"
    else:
        ok, verdict = True, "VERIFIED_PASS"

    redacted_bypass = [security_io.dlp_redact_output(f) for f in clean_bypass]
    redacted_excl = [security_io.dlp_redact_output(d) for d in post_state["excluded_dirs"]]
    return {
        "schema": VERIFICATION_BUNDLE_SCHEMA,
        "signed": False,
        "verdict": verdict,
        "ok": ok,
        "command": [security_io.dlp_redact_output(x) for x in argv],
        "exit_code": exit_code,
        "timed_out": timed_out,
        "incomplete_output": incomplete_output,
        "elapsed_ms": elapsed_ms,
        "target_root": security_io.dlp_redact_output(post_state["target_root"]),
        "pre_git_head": pre_state["git_head"],
        "pre_git_meta_sha256": pre_state["git_meta_sha256"],
        "pre_diff_sha256": pre_state["diff_sha256"],
        "git_head": post_state["git_head"],
        "git_meta_sha256": post_state["git_meta_sha256"],
        "diff_sha256": post_state["diff_sha256"],
        "workspace_mutated": mutated,
        "excluded_dirs": redacted_excl,
        "isolation_note": "Excluded directories are not hashed and remain unverified" if redacted_excl else "Full worktree hashed",
        "stdout_sha256": out_sha,
        "stderr_sha256": err_sha,
        "stdout_tail": _tail_redacted(out_b),
        "stderr_tail": _tail_redacted(err_b),
        "bypass_flags_used": redacted_bypass,
    }


def write_sandbox_bundle(out_path: Path, bundle: Dict[str, Any]) -> None:
    security_io.reject_symlink(out_path)
    security_io.atomic_write_text_secure(out_path, json.dumps(bundle, indent=2, ensure_ascii=False) + "\n")
