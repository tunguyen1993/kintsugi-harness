"""Zero-dependency RFC 8032 Ed25519 primitives for Kintsugi v4.0 Core (`kintsugi.crypto_ed25519`).

Strict fail-closed validation: canonical point decompression, S < L range check,
cofactor-8 small-order rejection, and explicit domain separation (`KINTSUGI-V4:<domain>:`).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional, Tuple

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_IDENTITY = (0, 1, 1, 0)
_DOMAIN_PREFIX = b"KINTSUGI-V4:"


def _xrecover(y: int) -> int:
    p = _ED25519_P
    u = (y * y - 1) % p
    v = (_ED25519_D * y * y + 1) % p
    v3 = (v * v * v) % p
    v7 = (v3 * v3 * v) % p
    x = (u * v3 * pow((u * v7) % p, (p - 5) // 8, p)) % p
    vx2 = (v * x * x) % p
    if vx2 == (-u) % p:
        x = (x * _ED25519_I) % p
    elif vx2 != u:
        raise ValueError("ED25519_POINT_NOT_ON_CURVE")
    if (v * x * x) % p != u:
        raise ValueError("ED25519_POINT_NOT_ON_CURVE")
    if x & 1:
        x = p - x
    return x


def _point_add(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> Tuple[int, int, int, int]:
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


def _point_double(pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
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


def _point_equal(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> bool:
    p = _ED25519_P
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % p == 0) and ((y1 * z2 - y2 * z1) % p == 0)


def _point_compress(pt: Tuple[int, int, int, int]) -> bytes:
    p = _ED25519_P
    x1, y1, z1, _ = pt
    zinv = pow(z1, p - 2, p)
    x = (x1 * zinv) % p
    y = (y1 * zinv) % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _point_decompress(data: bytes) -> Tuple[int, int, int, int]:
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
    if vx2 == (-u) % p:
        x = (x * _ED25519_I) % p
    elif vx2 != u:
        raise ValueError("ED25519_NO_SQUARE_ROOT")
    if (v * x * x) % p != u:
        raise ValueError("ED25519_NO_SQUARE_ROOT")
    if x == 0 and sign_bit == 1:
        raise ValueError("ED25519_NON_CANONICAL_ZERO_X")
    if (x & 1) != sign_bit:
        x = p - x
    pt = (x, y, 1, (x * y) % p)
    if not hmac.compare_digest(_point_compress(pt), raw):
        raise ValueError("ED25519_NON_CANONICAL_ENCODING")
    return pt


_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_BX = _xrecover(_BY)
_B: Tuple[int, int, int, int] = (_BX, _BY, 1, (_BX * _BY) % _ED25519_P)


def _build_base_table() -> Tuple[Tuple[int, int, int, int], ...]:
    tbl = []
    cur = _B
    for _ in range(256):
        tbl.append(cur)
        cur = _point_double(cur)
    return tuple(tbl)


_BASE_TABLE = _build_base_table()


def _scalarmult(pt: Tuple[int, int, int, int], scalar: int) -> Tuple[int, int, int, int]:
    q = _ED25519_IDENTITY
    addend = pt
    e = scalar
    while e > 0:
        if e & 1:
            q = _point_add(q, addend)
        addend = _point_double(addend)
        e >>= 1
    return q


def _scalarmult_base(scalar: int) -> Tuple[int, int, int, int]:
    q = _ED25519_IDENTITY
    e = scalar % _ED25519_L
    idx = 0
    while e > 0:
        if e & 1:
            q = _point_add(q, _BASE_TABLE[idx])
        e >>= 1
        idx += 1
    return q


@lru_cache(maxsize=16)
def _verified_pubkey_table(pub: bytes) -> Tuple[Tuple[int, int, int, int], ...]:
    """Validate and decompress public key once, returning its 256-entry `[2^i] * A` table."""
    pt_a = _point_decompress(pub)
    if _is_small_order(pt_a):
        raise ValueError("ED25519_SMALL_ORDER_PUBKEY")
    tbl = []
    cur = pt_a
    for _ in range(256):
        tbl.append(cur)
        cur = _point_double(cur)
    return tuple(tbl)


def _scalarmult_cached_pub(tbl: Tuple[Tuple[int, int, int, int], ...], scalar: int) -> Tuple[int, int, int, int]:
    q = _ED25519_IDENTITY
    e = scalar % _ED25519_L
    idx = 0
    while e > 0:
        if e & 1:
            q = _point_add(q, tbl[idx])
        e >>= 1
        idx += 1
    return q


def _is_small_order(pt: Tuple[int, int, int, int]) -> bool:
    p2 = _point_double(pt)
    p4 = _point_double(p2)
    p8 = _point_double(p4)
    return _point_equal(p8, _ED25519_IDENTITY)


def _expand_seed(seed: bytes) -> Tuple[int, bytes]:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("ED25519_SEED_MUST_BE_32_BYTES")
    digest = hashlib.sha512(bytes(seed)).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), digest[32:]


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    a, _ = _expand_seed(seed)
    return _point_compress(_scalarmult_base(a))


def ed25519_keygen(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Generate an RFC 8032 Ed25519 `(seed_32, public_key_32)` pair."""
    raw = secrets.token_bytes(32) if seed is None else bytes(seed)
    if len(raw) != 32:
        raise ValueError("ED25519_SEED_MUST_BE_32_BYTES")
    return raw, ed25519_public_key_from_seed(raw)


def _domain_message(payload: bytes, domain: Optional[str]) -> bytes:
    if not domain:
        return payload
    return _DOMAIN_PREFIX + domain.encode("utf-8") + b":" + payload


def sign_ed25519(seed: bytes, payload: bytes, *, domain: Optional[str] = None) -> bytes:
    """Sign `payload` with optional `domain` separation using RFC 8032 Ed25519."""
    msg = _domain_message(bytes(payload), domain)
    a, prefix = _expand_seed(seed)
    pub = _point_compress(_scalarmult_base(a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED25519_L
    r_enc = _point_compress(_scalarmult_base(r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return r_enc + s.to_bytes(32, "little")


def verify_ed25519(
    public_key: bytes,
    payload: bytes,
    signature: bytes,
    *,
    domain: Optional[str] = None,
) -> bool:
    """Verify an RFC 8032 Ed25519 signature strictly; returns `bool` (`False` on any invalid input)."""
    if (
        not isinstance(public_key, (bytes, bytearray))
        or not isinstance(payload, (bytes, bytearray))
        or not isinstance(signature, (bytes, bytearray))
    ):
        return False
    pub = bytes(public_key)
    sig = bytes(signature)
    if len(pub) != 32 or len(sig) != 64:
        return False
    r_bytes, s_bytes = sig[:32], sig[32:]
    s = int.from_bytes(s_bytes, "little")
    if s < 0 or s >= _ED25519_L:
        return False
    try:
        pub_table = _verified_pubkey_table(pub)
        pt_r = _point_decompress(r_bytes)
    except ValueError:
        return False
    msg = _domain_message(bytes(payload), domain)
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % _ED25519_L
    lhs = _scalarmult_base(s)
    rhs = _point_add(pt_r, _scalarmult_cached_pub(pub_table, k))
    if (lhs[2] % _ED25519_P) == 0 or (rhs[2] % _ED25519_P) == 0:
        return False
    return _point_equal(lhs, rhs)


@dataclass(frozen=True)
class Ed25519Keypair:
    """Out-of-vault Ed25519 keypair container with hex helpers."""

    seed: bytes
    public_key: bytes

    @classmethod
    def generate(cls) -> "Ed25519Keypair":
        seed, pub = ed25519_keygen()
        return cls(seed=seed, public_key=pub)

    @classmethod
    def from_seed(cls, seed: bytes) -> "Ed25519Keypair":
        seed, pub = ed25519_keygen(seed)
        return cls(seed=seed, public_key=pub)

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()

    def sign(self, payload: bytes, *, domain: Optional[str] = None) -> bytes:
        return sign_ed25519(self.seed, payload, domain=domain)

    def sign_hex(self, payload: bytes, *, domain: Optional[str] = None) -> str:
        return self.sign(payload, domain=domain).hex()
