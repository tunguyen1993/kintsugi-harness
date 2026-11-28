"""Local Transactional SQLite State, Ed25519 Human-Approval Challenges & Audit Ledger (`0600`).

Provides serialized atomic (`BEGIN IMMEDIATE`) state tracking for workflows inside `vault/` (`0700`)
with strict cryptographic privilege separation (100% pure-Python 3.9+ stdlib RFC 8032 Ed25519):
  - `provision_owner_keypair(...)`: generates an Ed25519 keypair and refuses to store the private
    signing key inside any `vault` directory or forbidden root.
  - `OwnerApprovalSigner`: isolated local owner-side signer holding the `0600` Ed25519 private seed
    strictly outside `vault/` to sign approval challenges, seal Holdout oracles, and sign OCR reviews.
  - `ApprovalLedger`: strictly public-key verification only (`verify_only=True`). NEVER holds or
    generates a private signing key; `sign_challenge` and `sign_human_approval` ALWAYS fail closed
    with `PermissionError("VERIFIER_CANNOT_SIGN: ...")`.
  - Single-use short-lived approval challenges bound to `(workflow, scope, target_digest, export_mode, period)`.
  - Idempotent approval receipts (`APR-*`) with deterministic monotonic `seq` ordering and effective-rules binding.
  - Cross-period Holdout verification receipts (`HLD-*`) with signed oracle enforcement and anti-contamination.
  - Per-period Book-Closing (`CLS-*`) & Reopen (`REO-*`) receipts with publication bundle manifest digests.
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
_OWNER_PRIVATE_KEY_ENV_VAR = "KINTSUGI_OWNER_PRIVATE_KEY_FILE"
_OWNER_PUBLIC_KEY_ENV_VAR = "KINTSUGI_OWNER_PUBLIC_KEY_FILE"
_OWNER_KEY_ENV_VAR = _OWNER_PUBLIC_KEY_ENV_VAR  # backwards-compatible alias (public key ONLY)

_BOUNDS_RANGE_RE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})\s*\.\.\s*(\d{4}-\d{2}-\d{2})\s*$")
_PERIOD_YM_RE = re.compile(r"^\s*(\d{4})-(\d{2})\s*$")
_PERIOD_YQ_RE = re.compile(r"^\s*(\d{4})-Q([1-4])\s*$", re.IGNORECASE)
_PERIOD_Y_RE = re.compile(r"^\s*(\d{4})\s*$")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_128_RE = re.compile(r"^[0-9a-fA-F]{128}$")


# ---------------------------------------------------------------------------
# Pure-Python Stdlib RFC 8032 Ed25519 (Curve25519 Twisted Edwards, zero deps)
# ---------------------------------------------------------------------------

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)  # sqrt(-1) mod p
_ED25519_IDENTITY = (0, 1, 1, 0)  # Extended Edwards coordinates (X, Y, Z, T)


def _ed25519_xrecover(y: int) -> int:
    """Recover canonical positive (even) x-coordinate from y on Ed25519 curve."""
    p = _ED25519_P
    u = (y * y - 1) % p
    v = (_ED25519_D * y * y + 1) % p
    # Candidate root: x = u * v^3 * (u * v^7)^((p-5)/8) mod p
    v3 = (v * v * v) % p
    v7 = (v3 * v3 * v) % p
    x = (u * v3 * pow((u * v7) % p, (p - 5) // 8, p)) % p
    vx2 = (v * x * x) % p
    if vx2 == u:
        pass
    elif vx2 == (-u) % p:
        x = (x * _ED25519_I) % p
    else:
        raise ValueError("ED25519_POINT_NOT_ON_CURVE")
    if (v * x * x) % p != u:
        raise ValueError("ED25519_POINT_NOT_ON_CURVE")
    if x & 1:
        x = p - x
    return x


def _ed25519_point_add(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> Tuple[int, int, int, int]:
    """Complete unified addition on Ed25519 (a = -1) in extended coordinates (X, Y, Z, T)."""
    p = _ED25519_P
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (t1 * 2 * _ED25519_D * t2) % p
    d = (z1 * 2 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed25519_point_double(pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """Dedicated point doubling on Ed25519 (a = -1) in extended coordinates."""
    p = _ED25519_P
    x1, y1, z1, _ = pt
    a = (x1 * x1) % p
    b = (y1 * y1) % p
    c = (2 * z1 * z1) % p
    h = (a + b) % p
    xy = (x1 + y1) % p
    e = (h - (xy * xy)) % p
    g = (a - b) % p
    f = (c + g) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed25519_point_equal(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> bool:
    p = _ED25519_P
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % p == 0) and ((y1 * z2 - y2 * z1) % p == 0)


def _ed25519_point_compress(pt: Tuple[int, int, int, int]) -> bytes:
    """Encode an extended Ed25519 point to canonical 32-byte little-endian RFC 8032 format."""
    p = _ED25519_P
    x1, y1, z1, _ = pt
    zinv = pow(z1, p - 2, p)
    x = (x1 * zinv) % p
    y = (y1 * zinv) % p
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _ed25519_point_decompress(data: bytes) -> Tuple[int, int, int, int]:
    """Strictly decode canonical 32-byte RFC 8032 Ed25519 point (enforcing y < p and non-trivial encoding)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        raise ValueError("ED25519_INVALID_POINT_LENGTH")
    raw = bytes(data)
    p = _ED25519_P
    sign_bit = (raw[31] >> 7) & 1
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= p:
        raise ValueError("ED25519_NON_CANONICAL_Y")
    u = (y * y - 1) % p
    v = (_ED25519_D * y * y + 1) % p
    if v == 0:
        raise ValueError("ED25519_POINT_NOT_ON_CURVE")
    v3 = (v * v * v) % p
    v7 = (v3 * v3 * v) % p
    x = (u * v3 * pow((u * v7) % p, (p - 5) // 8, p)) % p
    vx2 = (v * x * x) % p
    if vx2 == u:
        pass
    elif vx2 == (-u) % p:
        x = (x * _ED25519_I) % p
    else:
        raise ValueError("ED25519_NO_SQUARE_ROOT")
    if (v * x * x) % p != u:
        raise ValueError("ED25519_NO_SQUARE_ROOT")
    if x == 0 and sign_bit == 1:
        raise ValueError("ED25519_NON_CANONICAL_ZERO_X")
    if (x & 1) != sign_bit:
        x = p - x
    pt = (x, y, 1, (x * y) % p)
    # Verify exact canonical round-trip encoding
    if not hmac.compare_digest(_ed25519_point_compress(pt), raw):
        raise ValueError("ED25519_NON_CANONICAL_ENCODING")
    return pt


_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_xrecover(_ED25519_BY)
_ED25519_B: Tuple[int, int, int, int] = (
    _ED25519_BX,
    _ED25519_BY,
    1,
    (_ED25519_BX * _ED25519_BY) % _ED25519_P,
)


def _build_base_table() -> Tuple[Tuple[int, int, int, int], ...]:
    tbl: List[Tuple[int, int, int, int]] = []
    cur = _ED25519_B
    for _ in range(256):
        tbl.append(cur)
        cur = _ed25519_point_double(cur)
    return tuple(tbl)


_ED25519_BASE_TABLE = _build_base_table()


def _ed25519_scalarmult(pt: Tuple[int, int, int, int], scalar: int) -> Tuple[int, int, int, int]:
    """Compute [scalar] * pt on Ed25519."""
    if scalar < 0:
        raise ValueError("ED25519_NEGATIVE_SCALAR")
    q = _ED25519_IDENTITY
    addend = pt
    e = scalar
    while e > 0:
        if e & 1:
            q = _ed25519_point_add(q, addend)
        addend = _ed25519_point_double(addend)
        e >>= 1
    return q


def _ed25519_scalarmult_base(scalar: int) -> Tuple[int, int, int, int]:
    """Compute [scalar] * B using precomputed basepoint doublings."""
    if scalar < 0:
        raise ValueError("ED25519_NEGATIVE_SCALAR")
    q = _ED25519_IDENTITY
    e = scalar % _ED25519_L
    idx = 0
    while e > 0:
        if e & 1:
            q = _ed25519_point_add(q, _ED25519_BASE_TABLE[idx])
        e >>= 1
        idx += 1
    return q


def _ed25519_is_small_order(pt: Tuple[int, int, int, int]) -> bool:
    """Return True if pt is in the small cofactor-8 torsion subgroup (8 * pt == O)."""
    p2 = _ed25519_point_double(pt)
    p4 = _ed25519_point_double(p2)
    p8 = _ed25519_point_double(p4)
    return _ed25519_point_equal(p8, _ED25519_IDENTITY)


def _ed25519_expand_seed(seed: bytes) -> Tuple[int, bytes]:
    """Expand 32-byte Ed25519 seed into clamped secret scalar `a` and 32-byte nonce `prefix`."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("ED25519_SEED_MUST_BE_32_BYTES")
    digest = hashlib.sha512(bytes(seed)).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    return a, digest[32:]


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive canonical 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    a, _ = _ed25519_expand_seed(seed)
    return _ed25519_point_compress(_ed25519_scalarmult_base(a))


def ed25519_keygen(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Generate an RFC 8032 Ed25519 `(seed, public_key)` pair (32 bytes each)."""
    raw_seed = secrets.token_bytes(32) if seed is None else bytes(seed)
    if len(raw_seed) != 32:
        raise ValueError("ED25519_SEED_MUST_BE_32_BYTES")
    return raw_seed, ed25519_public_key_from_seed(raw_seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign `message` using RFC 8032 deterministic Ed25519, returning a 64-byte signature."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("ED25519_MESSAGE_MUST_BE_BYTES")
    msg = bytes(message)
    a, prefix = _ed25519_expand_seed(seed)
    pub = _ed25519_point_compress(_ed25519_scalarmult_base(a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED25519_L
    r_enc = _ed25519_point_compress(_ed25519_scalarmult_base(r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature strictly (canonical S < L, canonical points, non-small-order A).

    Always returns `bool` (`False` on any malformed input, never raises).
    """
    if (
        not isinstance(public_key, (bytes, bytearray))
        or not isinstance(message, (bytes, bytearray))
        or not isinstance(signature, (bytes, bytearray))
    ):
        return False
    pub = bytes(public_key)
    msg = bytes(message)
    sig = bytes(signature)
    if len(pub) != 32 or len(sig) != 64:
        return False
    r_bytes = sig[:32]
    s_bytes = sig[32:]
    s = int.from_bytes(s_bytes, "little")
    if s < 0 or s >= _ED25519_L:
        return False
    try:
        pt_a = _ed25519_point_decompress(pub)
        pt_r = _ed25519_point_decompress(r_bytes)
    except ValueError:
        return False
    if _ed25519_is_small_order(pt_a):
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % _ED25519_L
    lhs = _ed25519_scalarmult_base(s)
    rhs = _ed25519_point_add(pt_r, _ed25519_scalarmult(pt_a, k))
    lhs_enc = _ed25519_point_compress(lhs)
    rhs_enc = _ed25519_point_compress(rhs)
    return hmac.compare_digest(lhs_enc, rhs_enc)


# ---------------------------------------------------------------------------
# Period & Timestamp Helpers
# ---------------------------------------------------------------------------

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


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Path, Filesystem & Key Isolation Guards
# ---------------------------------------------------------------------------

def _reject_leaf_or_ancestor_symlinks(path: Path, *, label: str = "SYMLINK_KEY_REJECTED") -> None:
    """Fail closed if `path` or any ancestor (ignoring macOS /, /var, /tmp, /etc) is a symlink."""
    p = Path(path)
    if p.is_symlink():
        raise PermissionError(f"{label}: {p}")
    for anc in p.parents:
        if str(anc) in ("/", "/var", "/tmp", "/etc"):
            continue
        if anc.is_symlink():
            raise PermissionError(f"{label}: ancestor symlink rejected ({anc})")


def _path_has_vault_segment(path: Path) -> bool:
    """Return True if any path segment (raw or resolved parent) is named 'vault' (case-insensitive)."""
    p = Path(path)
    if any(seg.lower() == "vault" for seg in p.parts):
        return True
    try:
        resolved_parent = p.parent.resolve()
    except OSError:
        return False
    return any(seg.lower() == "vault" for seg in resolved_parent.parts)


def _is_path_inside_root(path: Path, root: Path) -> bool:
    """Return True iff `path` resolves equal to or inside `root`."""
    rp = Path(path).parent.resolve() / Path(path).name
    rr = Path(root).resolve()
    try:
        rp.relative_to(rr)
        return True
    except ValueError:
        return False


def _ensure_private_vault_dir(dir_path: Path) -> None:
    _reject_leaf_or_ancestor_symlinks(dir_path, label="SYMLINK_VAULT_DIR_REJECTED")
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


def _atomic_write_text(path: Path, text: str, *, mode: int) -> None:
    """Write a text file atomically with O_NOFOLLOW and exact POSIX mode."""
    p = Path(path)
    _reject_leaf_or_ancestor_symlinks(p, label="SYMLINK_KEY_REJECTED")
    if p.exists() and not p.is_file():
        raise PermissionError(f"NOT_REGULAR_KEY_TARGET: {p}")
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, mode)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("ascii"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
        if os.name == "posix":
            os.chmod(p, mode)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as unlink_exc:
                raise OSError(f"ATOMIC_KEY_TMP_CLEANUP_FAILED: {unlink_exc}") from unlink_exc
        raise


def _parse_ed25519_public_key_hex(raw_hex: str) -> bytes:
    """Parse and cryptographically validate a canonical 64-hex (32-byte) Ed25519 public key."""
    s = str(raw_hex or "").strip()
    if not _HEX_64_RE.fullmatch(s):
        raise PermissionError("INVALID_OWNER_PUBLIC_KEY: expected 64 hex characters (32-byte Ed25519 public key)")
    pub_bytes = bytes.fromhex(s)
    try:
        pt = _ed25519_point_decompress(pub_bytes)
    except ValueError as exc:
        raise PermissionError(f"INVALID_OWNER_PUBLIC_KEY: malformed Ed25519 curve point ({exc})") from exc
    if _ed25519_is_small_order(pt):
        raise PermissionError("INVALID_OWNER_PUBLIC_KEY: small-order Ed25519 public key rejected")
    return pub_bytes


def _load_ed25519_public_key_file(pub_path: Path) -> bytes:
    """Fail-closed reader for an Ed25519 public key file (64-hex)."""
    kp = Path(pub_path)
    _reject_leaf_or_ancestor_symlinks(kp, label="SYMLINK_KEY_REJECTED")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(kp), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if kp.is_symlink() or exc.errno == getattr(errno, "ELOOP", -1):
            raise PermissionError(f"SYMLINK_KEY_REJECTED: {kp}") from exc
        raise PermissionError(f"UNREADABLE_OWNER_PUBLIC_KEY: {kp}: {exc}") from exc

    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"NOT_REGULAR_OWNER_PUBLIC_KEY: {kp}")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o002) != 0:
            raise PermissionError(f"INSECURE_OWNER_PUBLIC_KEY_PERMISSIONS: {kp} must not be world-writable")
        raw_bytes = fh.read(4096)

    try:
        text = raw_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise PermissionError(f"INVALID_OWNER_PUBLIC_KEY: {kp} must contain 64-hex ASCII public key") from exc
    return _parse_ed25519_public_key_hex(text)


def _load_ed25519_private_seed_file(priv_path: Path) -> bytes:
    """Fail-closed reader for a `0600` Ed25519 private seed strictly outside `vault/`."""
    kp = Path(priv_path)
    _reject_leaf_or_ancestor_symlinks(kp, label="SYMLINK_KEY_REJECTED")
    if _path_has_vault_segment(kp):
        raise PermissionError(
            f"PRIVATE_KEY_MUST_BE_OUTSIDE_VAULT: private signing key cannot reside inside vault ({kp})"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(kp), flags)
    except FileNotFoundError as exc:
        raise PermissionError(f"MISSING_OWNER_PRIVATE_KEY: {kp}") from exc
    except OSError as exc:
        if kp.is_symlink() or exc.errno == getattr(errno, "ELOOP", -1):
            raise PermissionError(f"SYMLINK_KEY_REJECTED: {kp}") from exc
        raise PermissionError(f"UNREADABLE_OWNER_PRIVATE_KEY: {kp}: {exc}") from exc

    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"NOT_REGULAR_OWNER_KEY: {kp}")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise PermissionError(f"INSECURE_OWNER_KEY_PERMISSIONS: {kp} must be 0600")
        raw_bytes = fh.read(4096)

    try:
        text = raw_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise PermissionError(f"INVALID_OWNER_PRIVATE_KEY: {kp} must contain 64-hex Ed25519 seed") from exc
    if not _HEX_64_RE.fullmatch(text):
        raise PermissionError(
            f"INVALID_OWNER_PRIVATE_KEY: {kp} requires 64 hex characters (32-byte Ed25519 seed)"
        )
    return bytes.fromhex(text)


def _decode_ed25519_signature_hex(sig_hex: str) -> Optional[bytes]:
    s = str(sig_hex or "").strip()
    if not _HEX_128_RE.fullmatch(s):
        return None
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return None
    return raw if len(raw) == 64 else None


# ---------------------------------------------------------------------------
# Canonical Approval / Holdout Oracle / OCR Review Messages
# ---------------------------------------------------------------------------

def _canonical_challenge_message(challenge: Dict[str, Any], approved_by: str) -> bytes:
    """Build unambiguous domain-separated canonical bytes for an Ed25519 approval challenge."""
    payload = {
        "challenge_id": str(challenge.get("challenge_id") or "").strip(),
        "workflow": str(challenge.get("workflow") or "").strip(),
        "scope": str(challenge.get("scope") or "").strip(),
        "target_digest": str(challenge.get("target_digest") or "").strip(),
        "export_mode": str(challenge.get("export_mode") or "").strip(),
        "period": str(challenge.get("period") or "").strip(),
        "approved_by": str(approved_by or "").strip(),
    }
    return b"KINTSUGI_HUMAN_APPROVAL_ED25519_V1:" + _canonical_json_bytes(payload)


def _build_holdout_oracle_manifest(
    *,
    workflow: str,
    period: str,
    period_bounds: str,
    expected_file_sha256: str,
    expected_inputs_sha256: Dict[str, str],
    expected_rejected_keys: Sequence[str],
    expected_rejection_reasons: Dict[str, str],
    expected_matched_secondary_pairs: Dict[str, str],
    sealed_by: str,
) -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "workflow": str(workflow or "").strip(),
        "period": str(period or "").strip(),
        "period_bounds": str(period_bounds or "").strip(),
        "expected_file_sha256": str(expected_file_sha256 or "").strip().lower(),
        "expected_inputs_sha256": {
            str(k): str(v).strip().lower()
            for k, v in sorted((expected_inputs_sha256 or {}).items())
        },
        "expected_rejected_keys": [str(k) for k in (expected_rejected_keys or ())],
        "expected_rejection_reasons": {
            str(k): str(v)
            for k, v in sorted((expected_rejection_reasons or {}).items())
        },
        "expected_matched_secondary_pairs": {
            str(k): str(v)
            for k, v in sorted((expected_matched_secondary_pairs or {}).items())
        },
        "sealed_by": str(sealed_by or "").strip(),
    }


def _build_ocr_review_payload(
    *,
    session_id: str,
    staging_id: str,
    source_file_sha256: str,
    baseline_staging_digest: str,
    final_staging_digest: str,
    edits_audit_sha256: str,
    reviewed_by: str,
) -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "session_id": str(session_id or "").strip(),
        "staging_id": str(staging_id or "").strip(),
        "source_file_sha256": str(source_file_sha256 or "").strip().lower(),
        "baseline_staging_digest": str(baseline_staging_digest or "").strip().lower(),
        "final_staging_digest": str(final_staging_digest or "").strip().lower(),
        "edits_audit_sha256": str(edits_audit_sha256 or "").strip().lower(),
        "reviewed_by": str(reviewed_by or "").strip(),
    }


# ---------------------------------------------------------------------------
# Owner Key Provisioning & Isolated Signer (True Privilege Separation)
# ---------------------------------------------------------------------------

def provision_owner_keypair(
    private_key_path: Path,
    public_key_path: Path,
    *,
    forbidden_root: Optional[Path] = None,
) -> Dict[str, str]:
    """Generate and persist an Ed25519 owner keypair with strict vault isolation.

    - Refuses leaf and ancestor symlinks on both paths.
    - Refuses storing `private_key_path` inside any `vault` path segment or inside `forbidden_root`.
    - Writes `0600` hex seed in a `0700` directory and `0644` 64-hex public key.
    """
    priv = Path(private_key_path)
    pub = Path(public_key_path)

    _reject_leaf_or_ancestor_symlinks(priv, label="SYMLINK_KEY_REJECTED")
    _reject_leaf_or_ancestor_symlinks(pub, label="SYMLINK_KEY_REJECTED")

    if _path_has_vault_segment(priv):
        raise PermissionError(
            f"PRIVATE_KEY_MUST_BE_OUTSIDE_VAULT: refusing to place private key inside vault ({priv})"
        )
    if forbidden_root is not None and _is_path_inside_root(priv, Path(forbidden_root)):
        raise PermissionError(
            f"PRIVATE_KEY_MUST_BE_OUTSIDE_VAULT: private key cannot be inside forbidden root ({forbidden_root})"
        )
    if (priv.parent.resolve() / priv.name) == (pub.parent.resolve() / pub.name):
        raise ValueError("PRIVATE_AND_PUBLIC_KEY_PATHS_MUST_DIFFER")

    priv.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(priv.parent, 0o700)
    pub.parent.mkdir(parents=True, exist_ok=True)

    seed, pub_bytes = ed25519_keygen()
    seed_hex = seed.hex()
    pub_hex = pub_bytes.hex()

    _atomic_write_text(priv, seed_hex + "\n", mode=0o600)
    _atomic_write_text(pub, pub_hex + "\n", mode=0o644)

    return {
        "private_key_path": str(priv),
        "public_key_path": str(pub),
        "public_key_hex": pub_hex,
    }


class OwnerApprovalSigner:
    """Isolated local owner-side Ed25519 signer (private key strictly outside `vault/`)."""

    def __init__(
        self,
        private_key_path: Optional[Path] = None,
        *,
        private_key_hex: Optional[str] = None,
    ) -> None:
        if private_key_hex is not None:
            raw_hex = str(private_key_hex).strip()
            if not _HEX_64_RE.fullmatch(raw_hex):
                raise ValueError(
                    "INVALID_ED25519_PRIVATE_KEY_HEX: expected 64 hex characters (32-byte Ed25519 seed)"
                )
            self.private_key_path: Optional[Path] = None
            self._seed = bytes.fromhex(raw_hex)
        else:
            if private_key_path is not None:
                kp = Path(private_key_path)
            else:
                env_val = os.environ.get(_OWNER_PRIVATE_KEY_ENV_VAR, "").strip()
                if not env_val:
                    raise PermissionError(
                        f"MISSING_OWNER_PRIVATE_KEY: provide private_key_path or set {_OWNER_PRIVATE_KEY_ENV_VAR}"
                    )
                kp = Path(env_val)
            self.private_key_path = kp
            self._seed = _load_ed25519_private_seed_file(kp)

        self._public_key_bytes = ed25519_public_key_from_seed(self._seed)

    @property
    def public_key_hex(self) -> str:
        return self._public_key_bytes.hex()

    def sign_challenge(self, challenge: Dict[str, Any], *, approved_by: str) -> str:
        """Sign a single-use approval challenge dict with Ed25519, returning a 128-hex signature."""
        actor = str(approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_APPROVER: {approved_by!r}")
        if not isinstance(challenge, dict):
            raise ValueError("INVALID_APPROVAL_CHALLENGE: expected dict")
        if not str(challenge.get("challenge_id") or "").strip():
            raise ValueError("INVALID_APPROVAL_CHALLENGE: missing challenge_id")
        msg = _canonical_challenge_message(challenge, actor)
        return ed25519_sign(self._seed, msg).hex()

    def seal_holdout_oracle(
        self,
        *,
        workflow: str,
        period: str,
        period_bounds: str,
        expected_file_sha256: str,
        expected_inputs_sha256: Dict[str, str],
        expected_rejected_keys: Sequence[str],
        expected_rejection_reasons: Dict[str, str],
        expected_matched_secondary_pairs: Dict[str, str],
        sealed_by: str,
    ) -> Dict[str, Any]:
        """Cryptographically seal a blind Holdout oracle manifest with Ed25519."""
        actor = str(sealed_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_ORACLE_SEALER: {sealed_by!r}")
        manifest = _build_holdout_oracle_manifest(
            workflow=workflow,
            period=period,
            period_bounds=period_bounds,
            expected_file_sha256=expected_file_sha256,
            expected_inputs_sha256=expected_inputs_sha256,
            expected_rejected_keys=expected_rejected_keys,
            expected_rejection_reasons=expected_rejection_reasons,
            expected_matched_secondary_pairs=expected_matched_secondary_pairs,
            sealed_by=actor,
        )
        oracle_digest = hashlib.sha256(_canonical_json_bytes(manifest)).hexdigest()
        sig_hex = ed25519_sign(
            self._seed,
            b"KINTSUGI_HOLDOUT_ORACLE_V1:" + oracle_digest.encode("ascii"),
        ).hex()
        return {
            "algorithm": "ed25519",
            "manifest": manifest,
            "oracle_digest": oracle_digest,
            "signature": sig_hex,
            "public_key_hex": self.public_key_hex,
        }

    def sign_ocr_review(
        self,
        *,
        session_id: str,
        staging_id: str,
        source_file_sha256: str,
        baseline_staging_digest: str,
        final_staging_digest: str,
        edits_audit_sha256: str,
        reviewed_by: str,
    ) -> Dict[str, Any]:
        """Sign an authenticated human OCR review record with Ed25519."""
        actor = str(reviewed_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_OCR_REVIEWER: {reviewed_by!r}")
        payload = _build_ocr_review_payload(
            session_id=session_id,
            staging_id=staging_id,
            source_file_sha256=source_file_sha256,
            baseline_staging_digest=baseline_staging_digest,
            final_staging_digest=final_staging_digest,
            edits_audit_sha256=edits_audit_sha256,
            reviewed_by=actor,
        )
        review_digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        sig_hex = ed25519_sign(
            self._seed,
            b"KINTSUGI_OCR_REVIEW_V1:" + review_digest.encode("ascii"),
        ).hex()
        return {
            "algorithm": "ed25519",
            "review_digest": review_digest,
            "signature": sig_hex,
            "reviewed_by": actor,
            "public_key_hex": self.public_key_hex,
        }


# ---------------------------------------------------------------------------
# Public-Key-Only Verifier & Transactional SQLite Ledger
# ---------------------------------------------------------------------------

class ApprovalLedger:
    """SQLite-backed local approval, challenge, holdout & period-close ledger (`0600` in `0700` dir).

    Strictly public-key verification only: NEVER holds, loads, or generates a private signing key.
    """

    def __init__(
        self,
        db_path: Path,
        *,
        public_key_path: Optional[Path] = None,
        public_key_hex: Optional[str] = None,
        key_path: Optional[Path] = None,
        verify_only: bool = True,
    ) -> None:
        if not verify_only:
            raise PermissionError(
                "VERIFIER_CANNOT_SIGN: ApprovalLedger is public-key verification only; "
                "sign via isolated OwnerApprovalSigner outside MCP/vault."
            )
        self.db_path = Path(db_path)
        self.verify_only = True
        self._public_key_hex: Optional[str] = (
            str(public_key_hex).strip() if public_key_hex is not None and str(public_key_hex).strip() else None
        )
        self._public_key_path: Optional[Path] = Path(public_key_path) if public_key_path is not None else None
        self._legacy_key_path: Optional[Path] = Path(key_path) if key_path is not None else None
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
                    effective_rules_sha256 TEXT NOT NULL DEFAULT '',
                    holdout_oracle_digest TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    UNIQUE(workflow, blueprint_sha256, export_mode, approved_by)
                )
                """
            )
            existing_apr_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(approval_receipts)").fetchall()
            }
            if "effective_rules_sha256" not in existing_apr_cols:
                conn.execute(
                    "ALTER TABLE approval_receipts ADD COLUMN effective_rules_sha256 TEXT NOT NULL DEFAULT ''"
                )
            if "holdout_oracle_digest" not in existing_apr_cols:
                conn.execute(
                    "ALTER TABLE approval_receipts ADD COLUMN holdout_oracle_digest TEXT NOT NULL DEFAULT ''"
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
                    summary_json TEXT NOT NULL,
                    oracle_digest TEXT NOT NULL DEFAULT '',
                    oracle_verified INTEGER NOT NULL DEFAULT 0,
                    effective_rules_sha256 TEXT NOT NULL DEFAULT '',
                    oracle_manifest_json TEXT NOT NULL DEFAULT ''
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
            if "oracle_digest" not in existing_hld_cols:
                conn.execute("ALTER TABLE holdout_verifications ADD COLUMN oracle_digest TEXT NOT NULL DEFAULT ''")
            if "oracle_verified" not in existing_hld_cols:
                conn.execute("ALTER TABLE holdout_verifications ADD COLUMN oracle_verified INTEGER NOT NULL DEFAULT 0")
            if "effective_rules_sha256" not in existing_hld_cols:
                conn.execute(
                    "ALTER TABLE holdout_verifications ADD COLUMN effective_rules_sha256 TEXT NOT NULL DEFAULT ''"
                )
            if "oracle_manifest_json" not in existing_hld_cols:
                conn.execute(
                    "ALTER TABLE holdout_verifications ADD COLUMN oracle_manifest_json TEXT NOT NULL DEFAULT ''"
                )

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
                    bundle_dir TEXT NOT NULL DEFAULT '',
                    publication_manifest_sha256 TEXT NOT NULL DEFAULT '',
                    bundle_files_json TEXT NOT NULL DEFAULT '{}',
                    audit_summary_sha256 TEXT NOT NULL DEFAULT '',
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
            if "bundle_dir" not in existing_pc_cols:
                conn.execute("ALTER TABLE period_close_receipts ADD COLUMN bundle_dir TEXT NOT NULL DEFAULT ''")
            if "publication_manifest_sha256" not in existing_pc_cols:
                conn.execute(
                    "ALTER TABLE period_close_receipts ADD COLUMN publication_manifest_sha256 TEXT NOT NULL DEFAULT ''"
                )
            if "bundle_files_json" not in existing_pc_cols:
                conn.execute(
                    "ALTER TABLE period_close_receipts ADD COLUMN bundle_files_json TEXT NOT NULL DEFAULT '{}'"
                )
            if "audit_summary_sha256" not in existing_pc_cols:
                conn.execute(
                    "ALTER TABLE period_close_receipts ADD COLUMN audit_summary_sha256 TEXT NOT NULL DEFAULT ''"
                )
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

    # -----------------------------------------------------------------------
    # Public Key Provisioning & Resolution (NEVER holds/generates private key)
    # -----------------------------------------------------------------------

    def install_public_key(self, public_key_hex: str) -> Path:
        """Install a validated 64-hex Ed25519 public key into `db_path.parent / 'owner_approval.pub'`."""
        pub_bytes = _parse_ed25519_public_key_hex(public_key_hex)
        pub_path = self.db_path.parent / "owner_approval.pub"
        _atomic_write_text(pub_path, pub_bytes.hex() + "\n", mode=0o644)
        return pub_path

    def _load_public_key_bytes(self) -> bytes:
        """Resolve trusted 32-byte Ed25519 public key strictly fail-closed (NEVER generates a signing key)."""
        if self._public_key_hex is not None:
            return _parse_ed25519_public_key_hex(self._public_key_hex)

        if self._public_key_path is not None:
            try:
                return _load_ed25519_public_key_file(self._public_key_path)
            except FileNotFoundError as exc:
                raise PermissionError(
                    f"MISSING_OWNER_PUBLIC_KEY: public key file not found ({self._public_key_path})"
                ) from exc

        if self._legacy_key_path is not None:
            try:
                return _load_ed25519_public_key_file(self._legacy_key_path)
            except FileNotFoundError as exc:
                raise PermissionError(
                    f"MISSING_OWNER_PUBLIC_KEY: public key file not found ({self._legacy_key_path})"
                ) from exc

        env_pub = os.environ.get(_OWNER_PUBLIC_KEY_ENV_VAR, "").strip()
        if env_pub:
            try:
                return _load_ed25519_public_key_file(Path(env_pub))
            except FileNotFoundError as exc:
                raise PermissionError(
                    f"MISSING_OWNER_PUBLIC_KEY: public key from {_OWNER_PUBLIC_KEY_ENV_VAR} not found ({env_pub})"
                ) from exc

        default_pub = self.db_path.parent / "owner_approval.pub"
        if default_pub.is_symlink():
            raise PermissionError(f"SYMLINK_KEY_REJECTED: {default_pub}")
        if default_pub.exists():
            return _load_ed25519_public_key_file(default_pub)

        raise PermissionError(
            "MISSING_OWNER_PUBLIC_KEY: no Ed25519 owner public key provisioned for ApprovalLedger verification."
        )

    def sign_challenge(self, *args: Any, **kwargs: Any) -> str:
        """ALWAYS forbidden: ApprovalLedger is public-key verification only."""
        raise PermissionError(
            "VERIFIER_CANNOT_SIGN: ApprovalLedger is public-key verification only; "
            "sign via isolated OwnerApprovalSigner outside MCP/vault."
        )

    def sign_human_approval(self, *args: Any, **kwargs: Any) -> str:
        """ALWAYS forbidden: ApprovalLedger is public-key verification only."""
        raise PermissionError(
            "VERIFIER_CANNOT_SIGN: ApprovalLedger is public-key verification only; "
            "sign via isolated OwnerApprovalSigner outside MCP/vault."
        )

    # -----------------------------------------------------------------------
    # Challenges & Ed25519 Approval Token Verification
    # -----------------------------------------------------------------------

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
            if conn.in_transaction:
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

    def get_challenge(self, challenge_id: str) -> Optional[Dict[str, Any]]:
        """Read-only lookup for an issued approval challenge by ID."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM approval_challenges WHERE challenge_id = ?",
                (str(challenge_id or "").strip(),),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def _verify_and_consume_challenge_tx(
        self,
        conn: sqlite3.Connection,
        *,
        public_key_bytes: bytes,
        cid: str,
        tok: str,
        actor: str,
        expected_workflow: str,
        expected_scope: str,
        expected_digest: str,
        expected_export_mode: str = "",
        expected_period: str = "",
        allow_already_consumed_for_idempotent_key: bool = False,
        consume: bool = True,
    ) -> Dict[str, Any]:
        """Verify Ed25519 signature and optionally consume single-use challenge inside an active tx."""
        now_dt = _utc_now_dt()
        now_s = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        row = conn.execute(
            "SELECT * FROM approval_challenges WHERE challenge_id = ?",
            (cid,),
        ).fetchone()
        if row is None:
            return {
                "ok": False,
                "status": "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN",
                "message": "Unknown approval challenge.",
            }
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
            return {
                "ok": False,
                "status": "APPROVAL_CHALLENGE_EXPIRED",
                "message": "Approval challenge expired; re-review latest summary.",
            }

        sig_bytes = _decode_ed25519_signature_hex(tok)
        msg = _canonical_challenge_message(dict(row), actor)
        if sig_bytes is None or not ed25519_verify(public_key_bytes, msg, sig_bytes):
            return {
                "ok": False,
                "status": "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN",
                "message": "Invalid Ed25519 approval signature.",
            }
        if row["consumed_utc"]:
            if allow_already_consumed_for_idempotent_key and row["consumed_by"] == actor:
                return {"ok": True, "status": "CHALLENGE_IDEMPOTENT_REPLAY", "challenge_id": cid, "approved_by": actor}
            return {
                "ok": False,
                "status": "APPROVAL_CHALLENGE_ALREADY_CONSUMED",
                "message": "Single-use approval challenge already consumed.",
            }
        if consume:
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
        consume: bool = True,
    ) -> Dict[str, Any]:
        """Verify Ed25519 human-approval signature & atomically consume single-use challenge."""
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

        try:
            pub_bytes = self._load_public_key_bytes()
        except PermissionError as exc:
            err_msg = str(exc)
            if err_msg.startswith("MISSING_OWNER_PUBLIC_KEY"):
                return {
                    "ok": False,
                    "status": "MISSING_OWNER_PUBLIC_KEY",
                    "message": err_msg,
                }
            raise

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            ver = self._verify_and_consume_challenge_tx(
                conn,
                public_key_bytes=pub_bytes,
                cid=cid,
                tok=tok,
                actor=actor,
                expected_workflow=expected_workflow,
                expected_scope=expected_scope,
                expected_digest=expected_digest,
                expected_export_mode=expected_export_mode,
                expected_period=expected_period,
                allow_already_consumed_for_idempotent_key=allow_already_consumed_for_idempotent_key,
                consume=consume,
            )
            if not ver["ok"]:
                conn.execute("ROLLBACK")
                return ver
            conn.execute("COMMIT")
            return ver
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def verify_approval_token(
        self,
        *,
        challenge_id: str = "",
        approval_token: str = "",
        approved_by: str = "",
        expected_workflow: str = "",
        expected_scope: str = "",
        expected_digest: str = "",
        expected_export_mode: str = "",
        expected_period: str = "",
        allowed_approvers: Optional[Sequence[str]] = None,
        allow_already_consumed_for_idempotent_key: bool = False,
        consume: bool = True,
        challenge: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Verify an Ed25519 approval token against provisioned public key (fail-closed if unprovisioned)."""
        eff_cid = str(challenge_id or (challenge.get("challenge_id") if isinstance(challenge, dict) else "") or "").strip()
        eff_wf = str(expected_workflow or (challenge.get("workflow") if isinstance(challenge, dict) else "") or "")
        eff_scope = str(expected_scope or (challenge.get("scope") if isinstance(challenge, dict) else "") or "")
        eff_dig = str(expected_digest or (challenge.get("target_digest") if isinstance(challenge, dict) else "") or "")
        eff_mode = (
            str(expected_export_mode)
            if expected_export_mode
            else str((challenge.get("export_mode") if isinstance(challenge, dict) else "") or "")
        )
        eff_per = (
            str(expected_period)
            if expected_period
            else str((challenge.get("period") if isinstance(challenge, dict) else "") or "")
        )
        return self.verify_and_consume_challenge(
            challenge_id=eff_cid,
            approval_token=approval_token,
            approved_by=approved_by,
            expected_workflow=eff_wf,
            expected_scope=eff_scope,
            expected_digest=eff_dig,
            expected_export_mode=eff_mode,
            expected_period=eff_per,
            allowed_approvers=allowed_approvers,
            allow_already_consumed_for_idempotent_key=allow_already_consumed_for_idempotent_key,
            consume=consume,
        )

    # -----------------------------------------------------------------------
    # Signed Holdout Oracle & OCR Review Verifiers
    # -----------------------------------------------------------------------

    def verify_sealed_holdout_oracle(
        self,
        oracle_envelope: Dict[str, Any],
        *,
        expected_workflow: str,
        expected_period: str,
        expected_period_bounds: str,
        actual_expected_file_sha256: str,
        actual_inputs_sha256: Dict[str, str],
    ) -> Dict[str, Any]:
        """Verify an Ed25519-sealed Holdout oracle envelope fail-closed against actual inputs & expected file."""
        if not isinstance(oracle_envelope, dict):
            raise PermissionError("INVALID_HOLDOUT_ORACLE_ENVELOPE: expected dict")
        if str(oracle_envelope.get("algorithm") or "").strip().lower() != "ed25519":
            raise PermissionError("UNSUPPORTED_HOLDOUT_ORACLE_ALGORITHM: expected 'ed25519'")

        manifest = oracle_envelope.get("manifest")
        if not isinstance(manifest, dict):
            raise ValueError("INVALID_HOLDOUT_ORACLE_MANIFEST: missing manifest dict")

        rej_keys = manifest.get("expected_rejected_keys")
        rej_reasons = manifest.get("expected_rejection_reasons")
        matched_pairs = manifest.get("expected_matched_secondary_pairs")
        exp_inputs = manifest.get("expected_inputs_sha256")

        if not isinstance(rej_keys, list) or not all(isinstance(k, str) for k in rej_keys):
            raise ValueError("INVALID_HOLDOUT_ORACLE_MANIFEST: expected_rejected_keys must be list[str]")
        if not isinstance(rej_reasons, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in rej_reasons.items()
        ):
            raise ValueError("INVALID_HOLDOUT_ORACLE_MANIFEST: expected_rejection_reasons must be dict[str, str]")
        if not isinstance(matched_pairs, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in matched_pairs.items()
        ):
            raise ValueError(
                "INVALID_HOLDOUT_ORACLE_MANIFEST: expected_matched_secondary_pairs must be dict[str, str]"
            )
        if not isinstance(exp_inputs, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in exp_inputs.items()
        ):
            raise ValueError("INVALID_HOLDOUT_ORACLE_MANIFEST: expected_inputs_sha256 must be dict[str, str]")

        sealed_by = str(manifest.get("sealed_by") or "").strip()
        if sealed_by.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_ORACLE_SEALER: {sealed_by!r}")

        recomputed_digest = hashlib.sha256(_canonical_json_bytes(manifest)).hexdigest()
        env_digest = str(oracle_envelope.get("oracle_digest") or "").strip().lower()
        if not env_digest or not hmac.compare_digest(env_digest, recomputed_digest):
            raise PermissionError("HOLDOUT_ORACLE_DIGEST_MISMATCH: manifest digest does not match envelope")

        pub_bytes = self._load_public_key_bytes()
        env_pub_hex = str(oracle_envelope.get("public_key_hex") or "").strip().lower()
        if env_pub_hex and not hmac.compare_digest(env_pub_hex, pub_bytes.hex()):
            raise PermissionError("HOLDOUT_ORACLE_PUBLIC_KEY_MISMATCH: envelope public key does not match ledger")

        sig_bytes = _decode_ed25519_signature_hex(str(oracle_envelope.get("signature") or ""))
        if sig_bytes is None or not ed25519_verify(
            pub_bytes,
            b"KINTSUGI_HOLDOUT_ORACLE_V1:" + recomputed_digest.encode("ascii"),
            sig_bytes,
        ):
            raise PermissionError("INVALID_HOLDOUT_ORACLE_SIGNATURE: Ed25519 signature verification failed")

        if str(manifest.get("workflow") or "") != str(expected_workflow or ""):
            raise ValueError(
                f"HOLDOUT_ORACLE_WORKFLOW_MISMATCH: oracle={manifest.get('workflow')!r} != actual={expected_workflow!r}"
            )
        if str(manifest.get("period") or "") != str(expected_period or ""):
            raise ValueError(
                f"HOLDOUT_ORACLE_PERIOD_MISMATCH: oracle={manifest.get('period')!r} != actual={expected_period!r}"
            )
        if str(manifest.get("period_bounds") or "") != str(expected_period_bounds or ""):
            raise ValueError(
                f"HOLDOUT_ORACLE_PERIOD_BOUNDS_MISMATCH: oracle={manifest.get('period_bounds')!r} != actual={expected_period_bounds!r}"
            )
        if str(manifest.get("expected_file_sha256") or "").strip().lower() != str(actual_expected_file_sha256 or "").strip().lower():
            raise ValueError("HOLDOUT_ORACLE_EXPECTED_FILE_SHA256_MISMATCH")

        manifest_inputs_norm = {str(k): str(v).strip().lower() for k, v in exp_inputs.items()}
        actual_inputs_norm = {str(k): str(v).strip().lower() for k, v in dict(actual_inputs_sha256).items()}
        if manifest_inputs_norm != actual_inputs_norm:
            raise ValueError("HOLDOUT_ORACLE_INPUTS_SHA256_MISMATCH")

        return {
            "ok": True,
            "oracle_verified": True,
            "oracle_digest": recomputed_digest,
            "public_key_hex": pub_bytes.hex(),
            "sealed_by": sealed_by,
            "manifest": dict(manifest),
            "expected_rejected_keys": list(rej_keys),
            "expected_rejection_reasons": dict(rej_reasons),
            "expected_matched_secondary_pairs": dict(matched_pairs),
        }

    def verify_ocr_review_signature(
        self,
        review_envelope: Dict[str, Any],
        *,
        session_id: str,
        staging_id: str,
        source_file_sha256: str,
        baseline_staging_digest: str,
        final_staging_digest: str,
        edits_audit_sha256: str,
        expected_reviewed_by: Optional[str] = None,
        allowed_reviewers: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Verify an Ed25519-signed human OCR review envelope fail-closed."""
        if not isinstance(review_envelope, dict):
            raise PermissionError("INVALID_OCR_REVIEW_ENVELOPE: expected dict")
        if str(review_envelope.get("algorithm") or "").strip().lower() != "ed25519":
            raise PermissionError("UNSUPPORTED_OCR_REVIEW_ALGORITHM: expected 'ed25519'")

        reviewed_by = str(review_envelope.get("reviewed_by") or "").strip()
        if reviewed_by.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_OCR_REVIEWER: {reviewed_by!r}")
        if expected_reviewed_by is not None and reviewed_by.lower() != str(expected_reviewed_by).strip().lower():
            raise PermissionError(
                f"OCR_REVIEWER_MISMATCH: expected {expected_reviewed_by!r}, got {reviewed_by!r}"
            )
        if allowed_reviewers is not None:
            allowed_set = {str(a).strip().lower() for a in allowed_reviewers if str(a).strip()}
            if reviewed_by.lower() not in allowed_set:
                raise PermissionError(
                    f"UNAUTHORIZED_OCR_REVIEWER: '{reviewed_by}' is not in allowed_reviewers"
                )

        payload = _build_ocr_review_payload(
            session_id=session_id,
            staging_id=staging_id,
            source_file_sha256=source_file_sha256,
            baseline_staging_digest=baseline_staging_digest,
            final_staging_digest=final_staging_digest,
            edits_audit_sha256=edits_audit_sha256,
            reviewed_by=reviewed_by,
        )
        expected_digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        env_digest = str(review_envelope.get("review_digest") or "").strip().lower()
        if not env_digest or not hmac.compare_digest(env_digest, expected_digest):
            raise PermissionError("OCR_REVIEW_DIGEST_MISMATCH")

        pub_bytes = self._load_public_key_bytes()
        env_pub_hex = str(review_envelope.get("public_key_hex") or "").strip().lower()
        if env_pub_hex and not hmac.compare_digest(env_pub_hex, pub_bytes.hex()):
            raise PermissionError("OCR_REVIEW_PUBLIC_KEY_MISMATCH")

        sig_bytes = _decode_ed25519_signature_hex(str(review_envelope.get("signature") or ""))
        if sig_bytes is None or not ed25519_verify(
            pub_bytes,
            b"KINTSUGI_OCR_REVIEW_V1:" + expected_digest.encode("ascii"),
            sig_bytes,
        ):
            raise PermissionError("INVALID_OCR_REVIEW_SIGNATURE")

        return {
            "ok": True,
            "review_digest": expected_digest,
            "reviewed_by": reviewed_by,
            "public_key_hex": pub_bytes.hex(),
        }

    # -----------------------------------------------------------------------
    # Approval Receipts (`APR-*`)
    # -----------------------------------------------------------------------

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
        effective_rules_sha256: str = "",
        holdout_oracle_digest: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        promote_if_stale: bool = True,
    ) -> Dict[str, Any]:
        """Atomically record approval or return existing idempotent receipt for identical request."""
        actor = str(approved_by or "").strip()
        if actor.lower() in _FORBIDDEN_APPROVERS:
            raise PermissionError(f"UNAUTHORIZED_APPROVER: {approved_by!r}")
        eff_rules_in = str(effective_rules_sha256 or "").strip()
        eff_oracle_in = str(holdout_oracle_digest or "").strip()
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
                is_stale_seq = max_row is not None and int(max_row["m"] or 0) > int(existing["seq"])
                rules_changed = bool(eff_rules_in and str(existing["effective_rules_sha256"] or "") != eff_rules_in)
                oracle_changed = bool(eff_oracle_in and str(existing["holdout_oracle_digest"] or "") != eff_oracle_in)
                if promote_if_stale and (is_stale_seq or rules_changed or oracle_changed):
                    now = _utc_now()
                    receipt_id = str(existing["receipt_id"] or "")
                    if not receipt_id:
                        rid_raw = f"{workflow}|{blueprint_sha256}|{export_mode}|{actor}"
                        receipt_id = "APR-" + hashlib.sha256(rid_raw.encode("utf-8")).hexdigest()[:16].upper()
                    eff_verification_tier = verification_tier or str(existing["verification_tier"] or "")
                    eff_challenge_id = challenge_id or str(existing["challenge_id"] or "")
                    eff_manifest_sha = str(manifest_sha256 or "")
                    eff_zip_sha = str(zip_sha256 or "")
                    eff_rules_val = eff_rules_in or str(existing["effective_rules_sha256"] or "")
                    eff_oracle_val = eff_oracle_in or str(existing["holdout_oracle_digest"] or "")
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
                            approved_by, challenge_id, approved_utc, manifest_sha256, zip_sha256,
                            effective_rules_sha256, holdout_oracle_digest, metadata_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                            eff_rules_val,
                            eff_oracle_val,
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
                        "effective_rules_sha256": eff_rules_val,
                        "holdout_oracle_digest": eff_oracle_val,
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
                    "effective_rules_sha256": existing["effective_rules_sha256"],
                    "holdout_oracle_digest": existing["holdout_oracle_digest"],
                }
            now = _utc_now()
            rid_raw = f"{workflow}|{blueprint_sha256}|{export_mode}|{actor}"
            receipt_id = "APR-" + hashlib.sha256(rid_raw.encode("utf-8")).hexdigest()[:16].upper()
            conn.execute(
                """
                INSERT INTO approval_receipts (
                    receipt_id, workflow, blueprint_sha256, export_mode, verification_tier,
                    approved_by, challenge_id, approved_utc, manifest_sha256, zip_sha256,
                    effective_rules_sha256, holdout_oracle_digest, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    eff_rules_in,
                    eff_oracle_in,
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
                "effective_rules_sha256": eff_rules_in,
                "holdout_oracle_digest": eff_oracle_in,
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
        required_effective_rules_sha256: Optional[str] = None,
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
            if required_effective_rules_sha256 is not None:
                req = str(required_effective_rules_sha256).strip()
                if not req:
                    return None
                q += " AND effective_rules_sha256 = ?"
                params.append(req)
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

    # -----------------------------------------------------------------------
    # Holdout Verifications (`HLD-*`)
    # -----------------------------------------------------------------------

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
        oracle_digest: str = "",
        oracle_verified: bool = False,
        effective_rules_sha256: str = "",
        oracle_manifest: Optional[Dict[str, Any]] = None,
        oracle_manifest_json: str = "",
    ) -> Dict[str, Any]:
        now = _utc_now()
        vid = "HLD-" + secrets.token_hex(8).upper()
        p_bounds = str(period_bounds or "").strip()
        in_dig = str(inputs_digest or "").strip()
        o_dig = str(oracle_digest or "").strip()
        o_ver = 1 if oracle_verified else 0
        eff_rules = str(effective_rules_sha256 or "").strip()
        if oracle_manifest is not None:
            o_manifest_s = json.dumps(oracle_manifest, ensure_ascii=False, sort_keys=True)
        else:
            o_manifest_s = str(oracle_manifest_json or "")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO holdout_verifications (
                    verification_id, workflow, blueprint_sha256, holdout_period,
                    period_bounds, inputs_digest,
                    passed, cells_matched, cells_checked, verified_utc, summary_json,
                    oracle_digest, oracle_verified, effective_rules_sha256, oracle_manifest_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    o_dig,
                    o_ver,
                    eff_rules,
                    o_manifest_s,
                ),
            )
            conn.execute("COMMIT")
            _chmod_0600_sqlite_family(self.db_path)
        except Exception:
            if conn.in_transaction:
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
            "oracle_digest": o_dig,
            "oracle_verified": bool(oracle_verified),
            "effective_rules_sha256": eff_rules,
            "oracle_manifest_json": o_manifest_s,
        }

    # Alias matching Track 2 / Holdout Oracle callers
    record_holdout_result = record_holdout_verification

    def has_passed_holdout(
        self,
        workflow: str,
        blueprint_sha256: str,
        *,
        required_effective_rules_sha256: Optional[str] = None,
        require_verified_oracle: bool = True,
    ) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            q = (
                "SELECT * FROM holdout_verifications "
                "WHERE workflow = ? AND blueprint_sha256 = ? AND passed = 1"
            )
            params: List[Any] = [workflow, blueprint_sha256]
            if require_verified_oracle:
                q += " AND oracle_verified = 1 AND oracle_digest != ''"
            if required_effective_rules_sha256 is not None:
                req = str(required_effective_rules_sha256).strip()
                if not req:
                    return None
                q += " AND effective_rules_sha256 = ?"
                params.append(req)
            q += " ORDER BY seq DESC LIMIT 1"
            row = conn.execute(q, params).fetchone()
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

    # -----------------------------------------------------------------------
    # Period Close (`CLS-*`) & Reopen (`REO-*`)
    # -----------------------------------------------------------------------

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
        """Atomically verify single-use Ed25519 challenge (`scope='period_reopen'`) and mark active close reopened."""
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

        pub_bytes = self._load_public_key_bytes()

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
                public_key_bytes=pub_bytes,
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
        """Validate actor/token/Ed25519 and consume challenge inside an active BEGIN IMMEDIATE tx."""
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
        pub_bytes = self._load_public_key_bytes()

        expected_scope = str(verify_challenge.get("expected_scope") or "period_close")
        expected_export_mode = str(verify_challenge.get("expected_export_mode") or "finalize")
        ver = self._verify_and_consume_challenge_tx(
            conn,
            public_key_bytes=pub_bytes,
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
        close_id: str = "",
        report_xlsx_sha256: str = "",
        bundle_dir: str = "",
        publication_manifest_sha256: str = "",
        bundle_files: Optional[Dict[str, Any]] = None,
        bundle_files_json: str = "",
        audit_summary_sha256: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        period_bounds: str = "",
        verify_challenge: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        cur_period = str(period or "").strip()
        cur_bounds = _canonical_period_bounds(cur_period, period_bounds)
        eff_bundle_dir = str(bundle_dir or "").strip()
        eff_pub_manifest = str(publication_manifest_sha256 or "").strip()
        eff_audit_sha = str(audit_summary_sha256 or "").strip()
        if bundle_files is not None:
            eff_bundle_files_json = json.dumps(bundle_files, ensure_ascii=False, sort_keys=True)
        elif bundle_files_json:
            eff_bundle_files_json = str(bundle_files_json)
        else:
            eff_bundle_files_json = "{}"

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
            req_cid = str(close_id or "").strip()
            if req_cid:
                if conn.execute("SELECT 1 FROM period_close_receipts WHERE close_id = ?", (req_cid,)).fetchone() is not None:
                    raise PermissionError(f"DUPLICATE_CLOSE_ID_REJECTED: close_id '{req_cid}' already exists in ledger")
                cid = req_cid
            else:
                cid = "CLS-" + hashlib.sha256(f"{workflow}|{cur_period}|{run_digest}".encode("utf-8")).hexdigest()[:16].upper()
                if conn.execute("SELECT 1 FROM period_close_receipts WHERE close_id = ?", (cid,)).fetchone() is not None:
                    cid = "CLS-" + secrets.token_hex(8).upper()
            conn.execute(
                """
                INSERT INTO period_close_receipts (
                    close_id, workflow, blueprint_sha256, period, period_bounds, run_digest,
                    inputs_digest, rules_digest, approved_by, challenge_id, approved_utc,
                    report_xlsx_sha256, bundle_dir, publication_manifest_sha256,
                    bundle_files_json, audit_summary_sha256, metadata_json, reopened, reopen_receipt_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '')
                """,
                (
                    cid,
                    workflow,
                    blueprint_sha256,
                    cur_period,
                    cur_bounds,
                    run_digest,
                    inputs_digest,
                    rules_digest,
                    eff_approved_by,
                    eff_challenge_id,
                    now,
                    report_xlsx_sha256,
                    eff_bundle_dir,
                    eff_pub_manifest,
                    eff_bundle_files_json,
                    eff_audit_sha,
                    json.dumps(metadata or {}, ensure_ascii=False, sort_keys=True),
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
                "bundle_dir": eff_bundle_dir,
                "publication_manifest_sha256": eff_pub_manifest,
                "bundle_files_json": eff_bundle_files_json,
                "audit_summary_sha256": eff_audit_sha,
                "reopened": 0,
                "reopen_receipt_id": "",
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # Alias matching Track 2 / Period-Close Bundle callers
    record_period_close = record_or_get_period_close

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
