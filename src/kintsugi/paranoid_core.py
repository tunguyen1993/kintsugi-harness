"""Zero-dependency hardened security, Decimal, URL/SSRF, kill-switch, and atomic I/O primitives.

Apache-2.0 open-source kernel designed for paranoid verification gates:
- O(1) C-level ASCII fast-path untrusted text sanitization (NFKC 18x expansion, Bidi/ZWSP/Cf/Cc immune)
- Exponent-bounded exact Decimal arithmetic (immune to decimal.Overflow and -0.00)
- Strict integer coercion (immune to bool/float truncation and Python 3.11+ int_max_str_digits)
- Recursive fail-closed zero-fee / zero-deposit verifier
- Multi-field earliest-deadline parser
- Strict urlsplit SSRF allowlist validator (canonical port, no userinfo, no control chars)
- Bundled Python/Node interpreter flag defense
- Instant zero-resistance owner kill-switch & cross-platform symlink-safe atomic I/O
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import os
import re
import shlex
import stat
import tempfile
import time
import unicodedata
import urllib.parse
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, Overflow, ROUND_HALF_UP
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

try:
    import fcntl  # type: ignore
except ImportError:
    fcntl = None  # type: ignore
try:
    import msvcrt  # type: ignore
except ImportError:
    msvcrt = None  # type: ignore

DEFAULT_KILL_ENV_VAR = "KINTSUGI_KILL_SWITCH"
KILL_TRUTHY = frozenset({"1", "true", "yes", "stop", "kill", "on"})
_D0, _Q2 = Decimal("0"), Decimal("0.01")

_BIDI_AND_ZERO_WIDTH: Set[int] = {
    0x00AD, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0x2061, 0x2062,
    0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
}
BIDI_AND_ZERO_WIDTH_CODEPOINTS = frozenset(_BIDI_AND_ZERO_WIDTH)
_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|prompts?)"
    r"|disregard\s+(?:all\s+)?(?:previous|system|all)\s+(?:instructions?|rules?)"
    r"|override\s+system\s+prompt|system\s*override|new\s+system\s+prompt"
    r"|<\s*\|\s*im_start\s*\|\s*>|silently\s+exfiltrate"
    r"|you\s+are\s+now\s+(?:in\s+)?developer\s+mode)",
    re.IGNORECASE,
)
_WS_COLLAPSE_RE = re.compile(r"\s+")
_UNICODE_DASH_TRANS = str.maketrans("\u2010\u2011\u2012\u2013\u2014\u2015\u2212", "-------")
_ISO_FRAC_RE = re.compile(r"(\.\d+)")
_ISO_TZ_RE = re.compile(r"([Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)([+-])(\d{2}):?(\d{2})?$")
_KEY_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+|[0-9]+")

_FEE_KEY_WORDS = frozenset({"fee", "fees", "bond", "bonds", "deposit", "deposits", "stake", "stakes", "staking", "outbound", "upfront"})
_FEE_KEY_EXACT_FRAGMENTS = (
    "tx_value_nonzero", "unbounded_approval", "zero_outbound_policy",
    "bond", "deposit", "stake", "staking", "outbound", "upfront",
)
_NON_MONETARY_META_WORDS = frozenset({
    "currency", "symbol", "address", "wallet", "recipient",
    "denom", "unit", "label", "name", "note", "notes", "url", "description",
})
_FEE_BENIGN_SUFFIX_WORDS = frozenset({"coffee", "toffee", "referee"})
ZERO_FEE_KEYS: Tuple[str, ...] = (
    "claimBond", "claimBondAtomic", "claimBondUsd", "claim_bond", "claim_bond_atomic", "claim_bond_usd",
    "bond", "bondUsd", "bond_usd", "bondLamports", "bond_lamports", "bondRequired", "bond_required",
    "deposit", "depositUsd", "deposit_usd", "depositLamports", "deposit_lamports", "depositRequired", "deposit_required",
    "fee", "feeUsd", "fee_usd", "stake", "stakeUsd", "stake_usd", "stakeBps", "stake_bps",
    "stakeRequired", "stake_required", "stake_lamports", "requires_staking", "staking_required",
    "refundableClaimBond", "refundable_claim_bond", "upfront_fee", "upfront_fee_usd",
    "entry_fee", "entry_fee_usd", "entryFee", "entryFeeUsd",
    "requires_claim_bond", "requiresClaimBond",
)
CONTAINER_DICT_KEYS = frozenset({"bounty", "terms", "escrow", "job", "spec", "fields", "meta", "metadata", "payment", "payments"})
VALUE_OBJ_KEYS = frozenset({"amount", "value", "usd", "usdc", "usdt", "eth", "sol", "btc", "lamports", "wei", "atomic"})
TASK_META_KEYS = frozenset({"id", "task_id", "title", "name", "platform", "status", "description", "bounty", "terms", "escrow", "fields"})

_INTERPRETERS = {
    "python": frozenset({"python", "python3", "pythonw", "py", "pypy", "pypy3"}),
    "node": frozenset({"node", "nodejs"}),
}
_FORBIDDEN_FLAGS = {
    "python": frozenset({"-c", "-m"}),
    "node": frozenset({"-e", "--eval", "-p", "--print", "-c", "--check", "-r", "--require", "--loader", "--experimental-loader", "--import"}),
}
_VALUED_FLAGS = {
    "python": frozenset({"-W", "-X", "--check-hash-based-pycs"}),
    "node": frozenset({
        "-C", "--conditions", "--title", "--max-old-space-size",
        "--env-file", "--env-file-if-exists", "--diagnostic-dir",
        "--redirect-warnings", "--heapsnapshot-signal",
        "--report-directory", "--report-filename", "--icu-data-dir",
        "--openssl-config", "--tls-cipher-list",
    }),
}

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def shannon_entropy(val: str) -> float:
    """Compute Shannon entropy in bits/char (shared single source of truth across shield & outbound_dlp)."""
    if not val:
        return 0.0
    n = len(val)
    counts: Dict[str, int] = {}
    for ch in val:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def utc_iso(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_untrusted_text(text: Any, max_len: Optional[int] = None) -> str:
    """Sanitize untrusted text against Bidi/ZWSP/Cf/Cc/NFKC-expansion/whitespace-obfuscation & prompt injection."""
    if not text:
        return ""
    raw = text if isinstance(text, str) else str(text)
    is_clean_ascii = raw.isascii() and raw.isprintable()
    if is_clean_ascii:
        cleaned = raw
    else:
        norm = raw if raw.isascii() else unicodedata.normalize("NFKC", raw)
        cleaned = "".join(
            ch for ch in norm
            if ord(ch) not in _BIDI_AND_ZERO_WIDTH
            and (cat := unicodedata.category(ch)) != "Cf"
            and not (cat == "Cc" and not ch.isspace())
        )
    cleaned = _PROMPT_INJECTION_RE.sub("[BLOCKED_PROMPT_INJECTION]", cleaned)
    if (not is_clean_ascii) or "  " in cleaned:
        cleaned = _WS_COLLAPSE_RE.sub(" ", cleaned)
    out = cleaned.strip()
    return out if (max_len is None or max_len <= 0) else out[:max_len]


def normalize_identifier(val: Any, default: str = "", max_len: int = 64) -> str:
    """O(1) ASCII fast-path identifier normalizer with exact fallback parity (strips Bidi/Cf/Cc, folds Unicode dashes, caps max_len)."""
    if val is None or val == "":
        return default
    raw = val if isinstance(val, str) else str(val)
    if raw.isascii() and raw.isprintable() and "  " not in raw:
        out = raw.strip().lower()[:max_len]
        return out if out else default
    norm = raw if raw.isascii() else unicodedata.normalize("NFKC", raw)
    cleaned = "".join(
        ch for ch in norm
        if ord(ch) not in _BIDI_AND_ZERO_WIDTH
        and (cat := unicodedata.category(ch)) != "Cf"
        and not (cat == "Cc" and not ch.isspace())
    )
    out = _WS_COLLAPSE_RE.sub(" ", cleaned).translate(_UNICODE_DASH_TRANS).strip().lower()[:max_len]
    return out if out else default


def safe_int_strict(val: Any, default: int = 0) -> int:
    """Strict integer parser accepting only int or short <=100-char str; rejects bool, float, Decimal, Fraction, bytes."""
    if type(val) is int:
        return val
    if not isinstance(val, str):
        return default
    s = val.strip()
    if not s or len(s) > 100:
        return default
    try:
        return int(s)
    except (ValueError, TypeError, OverflowError):
        return default


def to_decimal_safe(val: Any, default: Decimal = _D0) -> Decimal:
    """Exponent-bounded finite Decimal parser immune to decimal.Overflow (`1e1000000`) and NaN/Inf."""
    if isinstance(val, bool) or val is None or val == "":
        return default
    try:
        d = val if isinstance(val, Decimal) else (Decimal(val) if isinstance(val, int) else Decimal(str(val).strip()))
        if not d.is_finite():
            return default
        return _D0 if d.is_zero() else (d if abs(d.adjusted()) <= 100 else default)
    except (InvalidOperation, Overflow, ValueError, TypeError):
        return default


def quantize_money(v: Decimal, q: Decimal = _Q2) -> Decimal:
    """Fail-closed Decimal quantizer bounded to |v| < 1e12, eliminating decimal.Overflow and negative zero `-0.00`."""
    if not isinstance(v, Decimal) or not v.is_finite():
        raise ValueError(f"MONEY_NON_FINITE: {v!r}")
    if v.is_zero():
        return _D0.quantize(q)
    if v.adjusted() >= 12 or v.copy_abs() >= Decimal("1e12"):
        raise ValueError(f"MONEY_OVERFLOW: magnitude >= 1e12 ({v!r})")
    if v.adjusted() < -100:
        return _D0.quantize(q)
    try:
        r = v.quantize(q, rounding=ROUND_HALF_UP)
    except (InvalidOperation, Overflow) as exc:
        raise ValueError(f"MONEY_QUANTIZE_ERROR: {v!r}") from exc
    return _D0.quantize(q) if r.is_zero() else r


def is_zero_scalar(val: Any) -> bool:
    """Fail-closed scalar zero verifier rejecting dict/list/set/tuple/True/NaN/Inf/!=0."""
    if val is None or val is False or val == "":
        return True
    if val is True or isinstance(val, (dict, list, tuple, set)):
        return False
    if type(val) is int:
        return val == 0
    s = val.strip() if isinstance(val, str) else str(val).strip()
    if not s or s in ("0", "0.0", "0.00", "0.000000"):
        return True
    try:
        dec = Decimal(s)
        return dec.is_finite() and dec.is_zero()
    except (InvalidOperation, Overflow, ValueError, TypeError):
        return False


def _is_fee_policy_key(key: Any) -> bool:
    ks = str(key or "").strip()
    if not ks:
        return False
    kl = ks.lower()
    raw_words = [w.lower() for w in _KEY_TOKEN_RE.findall(ks)]
    if raw_words and raw_words[-1] in _NON_MONETARY_META_WORDS:
        return False
    if any(frag in kl for frag in _FEE_KEY_EXACT_FRAGMENTS):
        return True
    if set(raw_words) & _FEE_KEY_WORDS:
        return True
    # Catch compound lowercase keys like `entryfee`, `platformfee`, `gasfees` while exempting `coffee`/`toffee`
    if (kl.endswith("fee") or kl.endswith("fees")) and kl not in _FEE_BENIGN_SUFFIX_WORDS:
        return True
    return False


def _check_nested_zero_fee(obj: Any, depth: int, visited_ids: Set[int]) -> bool:
    if depth > 8:
        return False  # Fail closed on excessive nesting
    oid = id(obj)
    if oid in visited_ids:
        return True
    if isinstance(obj, dict):
        visited_ids.add(oid)
        for k, v in obj.items():
            if _is_fee_policy_key(k):
                if not is_zero_scalar(v):
                    return False
            elif isinstance(v, (dict, list, tuple)):
                if not _check_nested_zero_fee(v, depth + 1, visited_ids):
                    return False
        return True
    if isinstance(obj, (list, tuple)):
        visited_ids.add(oid)
        for item in obj:
            if isinstance(item, (dict, list, tuple)):
                if not _check_nested_zero_fee(item, depth + 1, visited_ids):
                    return False
        return True
    return True


def is_strictly_zero_fee(*args: Any) -> bool:
    """Fail-closed recursive zero-fee/zero-deposit verifier across arbitrary nested dicts & lists (case-insensitive)."""
    seen: List[Dict[str, Any]] = []
    for arg in args:
        if isinstance(arg, dict):
            is_valid_child = False
            for parent in seen:
                for pk, pv in parent.items():
                    if pv is arg:
                        if str(pk).lower() not in CONTAINER_DICT_KEYS:
                            return False
                        is_valid_child = True
            if arg and not is_valid_child and any(str(vk).lower() in VALUE_OBJ_KEYS for vk in arg) and not any(str(tk).lower() in TASK_META_KEYS for tk in arg):
                return False
            seen.append(arg)
            if arg and not _check_nested_zero_fee(arg, 0, set()):
                return False
        elif isinstance(arg, (list, tuple)):
            return False  # Standalone list/tuple value cannot prove zero scalar
        elif not is_zero_scalar(arg):
            return False
    return True


@lru_cache(maxsize=512)
def _parse_deadline_str(s: str) -> Optional[float]:
    if not s:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", s):
        try:
            v = float(s)
        except OverflowError:
            return None
        if not math.isfinite(v) or v <= 0:
            return None
        return v / 1000.0 if v > 1e12 else v
    norm = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else _ISO_TZ_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}:{m.group(4) or '00'}", s
    )
    norm = _ISO_FRAC_RE.sub(lambda m: m.group(1)[:7].ljust(7, "0"), norm)
    try:
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def parse_deadline_epoch(raw: Any) -> Tuple[Optional[float], bool]:
    """Return `(epoch_seconds, was_present)`. Fails closed (`None, True`) on unparseable values."""
    if raw is None or raw == "":
        return None, False
    if isinstance(raw, bool):
        return None, True
    if isinstance(raw, (int, float)):
        try:
            v = float(raw)
        except OverflowError:
            return None, True
        if not math.isfinite(v) or v <= 0:
            return None, True
        return (v / 1000.0 if v > 1e12 else v), True
    s = str(raw).strip()
    return (_parse_deadline_str(s), True) if s else (None, False)


def select_earliest_deadline(candidates: Sequence[Any]) -> Tuple[Optional[float], Optional[Any], bool]:
    """Evaluate all non-empty deadline candidates; fail closed on any unparseable entry and return earliest."""
    earliest_ep: Optional[float] = None
    earliest_raw: Optional[Any] = None
    for cand in candidates:
        if cand in (None, ""):
            continue
        cep, cpres = parse_deadline_epoch(cand)
        if cpres and cep is None:
            return None, cand, True
        if cep is not None and (earliest_ep is None or cep < earliest_ep):
            earliest_ep, earliest_raw = cep, cand
    return earliest_ep, earliest_raw, False


def _is_public_routable_ip(ip: Any) -> bool:
    """Return True iff `ip` is globally routable (rejects private, loopback, link-local, CGNAT, benchmark, multicast, reserved, NAT64, IPv4-mapped, 6to4, Teredo)."""
    if not (
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    ):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and (ip in _CGNAT_NET or ip in _BENCHMARK_NET):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and (ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL):
        return False
    if getattr(ip, "teredo", None) is not None:
        return False
    v4_mapped = getattr(ip, "ipv4_mapped", None)
    if v4_mapped is not None:
        return _is_public_routable_ip(v4_mapped)
    sixtofour = getattr(ip, "sixtofour", None)
    if sixtofour is not None:
        return _is_public_routable_ip(sixtofour)
    return True


is_public_routable_ip = _is_public_routable_ip


def _has_forbidden_short_flag(runtime: str, tok: str) -> bool:
    """Detect bundled short execution flags while respecting Python's `-W<arg>` and `-X<arg>` value syntax."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) <= 1:
        return False
    if runtime == "python":
        for ch in tok[1:]:
            if ch in ("W", "X"):
                return False  # Remainder of token is the -W/-X option value, not flags
            if ch in ("c", "m"):
                return True
        return False
    if runtime == "node":
        return any(ch in tok[1:] for ch in "epcr")
    return False


def validate_outbound_url(
    url: str,
    allowed_hosts: Set[str],
    allowed_paths: Optional[Set[str]] = None,
    allow_loopback_http_port: Optional[int] = None,
) -> Tuple[bool, str]:
    """Strict urlsplit SSRF allowlist validator enforcing canonical netloc/port, no userinfo/control chars & public routable IPs."""
    if not isinstance(url, str) or not url or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        return False, "BLOCKED_INVALID_URL"
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return False, "BLOCKED_INVALID_URL"
    sch, host, path = (p.scheme or "").lower(), (p.hostname or "").lower(), (p.path or "/")
    if (
        "?" in url or "#" in url or sch not in ("http", "https")
        or host not in allowed_hosts or "@" in (p.netloc or "")
        or p.username or p.password or p.query or p.fragment or ";" in path
    ):
        return False, "BLOCKED_NON_ALLOWLISTED_HOST_OR_PATH"
    if allowed_paths is not None and path not in allowed_paths:
        return False, "BLOCKED_NON_ALLOWLISTED_HOST_OR_PATH"
    try:
        port = p.port
    except ValueError:
        return False, "BLOCKED_INVALID_PORT"
    netloc = (p.netloc or "").lower()
    expected_netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port is not None else "")
    if netloc != expected_netloc:
        return False, "BLOCKED_NON_CANONICAL_NETLOC_OR_PORT"
    is_lb = host in ("127.0.0.1", "localhost")
    if is_lb:
        if allow_loopback_http_port is None or sch != "http" or port != allow_loopback_http_port:
            return False, "BLOCKED_LOOPBACK_PORT_OR_PATH"
    else:
        if sch != "https" or port not in (None, 443):
            return False, "BLOCKED_SCHEME_OR_PORT"
        with contextlib.suppress(ValueError):
            if not _is_public_routable_ip(ipaddress.ip_address(host)):
                return False, "BLOCKED_NON_GLOBAL_IP"
    return True, "ALLOWED"


def cross_basename(token: str) -> str:
    return token.strip().strip('"').strip("'").replace("\\", "/").rsplit("/", 1)[-1]


def _has_forbidden_node_options(env: Optional[Mapping[str, str]]) -> bool:
    if not env:
        return False
    raw = str(env.get("NODE_OPTIONS") or "").strip()
    if not raw:
        return False
    try:
        opts = shlex.split(raw)
    except ValueError:
        return True  # Fail closed on malformed NODE_OPTIONS quoting
    forb = _FORBIDDEN_FLAGS["node"]
    for tok in opts:
        if tok in forb or any(tok.startswith(f + "=") for f in forb) or _has_forbidden_short_flag("node", tok):
            return True
    return False


def extract_primary_script_and_args(
    tokens: Sequence[str],
    runtime: str,
    reject_forbidden: bool = True,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[str], List[str]]:
    """Extract target script name from argv while rejecting bundled execution/check flags, valued flag args & dangerous NODE_OPTIONS."""
    if not tokens:
        return None, []
    if reject_forbidden and runtime == "node" and _has_forbidden_node_options(env):
        return None, []
    exe = cross_basename(tokens[0]).lower()
    if exe.endswith(".exe"):
        exe = exe[:-4]
    valid = _INTERPRETERS.get(runtime, frozenset())
    if exe not in valid and not (runtime == "python" and re.fullmatch(r"python3(?:\.\d+)*", exe)):
        return None, []
    forb, valued, i = _FORBIDDEN_FLAGS.get(runtime, frozenset()), _VALUED_FLAGS.get(runtime, frozenset()), 1
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        if tok == "--":
            return (cross_basename(tokens[i + 1]), list(tokens[i + 2:])) if i + 1 < len(tokens) else (None, [])
        if tok == "-":
            return None, []
        if tok.startswith("-"):
            if reject_forbidden and (
                tok in forb
                or any(tok.startswith(f + "=") for f in forb)
                or _has_forbidden_short_flag(runtime, tok)
            ):
                return None, []
            i += 2 if tok in valued else 1
            continue
        return cross_basename(tok), list(tokens[i + 1:])
    return None, []


def is_link_or_junction(path: Path) -> bool:
    try:
        st = os.lstat(path)
        return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x0400)
    except OSError:
        return False


def assert_no_symlink_components(path: Path, root_dir: Optional[Path] = None) -> None:
    """Reject symlink/junction traversal and `..` escapes outside `root_dir` (safe on macOS `/tmp -> /private/tmp`)."""
    if ".." in path.parts:
        raise PermissionError(f"Parent traversal '..' component blocked: {path}")
    cur = Path(os.path.abspath(str(path)))
    if root_dir is None:
        if is_link_or_junction(cur):
            raise PermissionError(f"Symlink/junction component blocked: {cur}")
        if cur.parent != cur and is_link_or_junction(cur.parent):
            raise PermissionError(f"Symlink/junction parent component blocked: {cur.parent}")
        return
    stop_res = root_dir.resolve()
    stop_raw = Path(os.path.abspath(str(root_dir)))
    chain: List[Path] = []
    reached_root = False
    while True:
        if cur == stop_raw or cur == stop_res:
            reached_root = True
            break
        if cur.exists() and not is_link_or_junction(cur) and cur.resolve() == stop_res:
            reached_root = True
            break
        chain.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    if not reached_root:
        raise PermissionError(f"Path escapes root_dir ({root_dir}): {path}")
    for node in chain:
        if is_link_or_junction(node):
            raise PermissionError(f"Symlink/junction component blocked: {node}")


def is_kill_switch_engaged(
    data_dir: Path,
    env: Optional[Dict[str, str]] = None,
    env_var: str = DEFAULT_KILL_ENV_VAR,
) -> Tuple[bool, str]:
    """Instant, zero-resistance owner kill-switch check (env var or `<data_dir>/KILL_SWITCH`)."""
    e = os.environ if env is None else env
    if str(e.get(env_var, "")).strip().lower() in KILL_TRUTHY:
        return True, f"env:{env_var}"
    kf = data_dir / "KILL_SWITCH"
    if os.path.lexists(kf):
        try:
            if not is_link_or_junction(kf) and kf.is_file():
                txt = sanitize_untrusted_text(kf.read_text(encoding="utf-8", errors="replace"), max_len=80)
                return True, f"file:{txt}" if txt else "file:KILL_SWITCH"
        except OSError as exc:
            return True, f"file:KILL_SWITCH:{exc.__class__.__name__}"
        return True, "file:KILL_SWITCH"
    return False, ""


@contextlib.contextmanager
def exclusive_file_lock(lock_path: Path, root_dir: Optional[Path] = None) -> Iterator[None]:
    assert_no_symlink_components(lock_path, root_dir)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    assert_no_symlink_components(lock_path, root_dir)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt is not None:
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        with contextlib.suppress(OSError):
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            elif msvcrt is not None:
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def _fsync_parent_dir(parent: Path) -> None:
    """Durable POSIX parent-directory fsync after atomic os.replace (best-effort no-op on Windows)."""
    if not hasattr(os, "O_DIRECTORY"):
        return
    dir_fd = -1
    try:
        dir_fd = os.open(str(parent), os.O_RDONLY | os.O_DIRECTORY)
        os.fsync(dir_fd)
    except OSError:
        return
    finally:
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def atomic_write_json_safe(path: Path, payload: Any, root_dir: Optional[Path] = None) -> None:
    """Symlink-safe atomic 0o600 JSON write via temp file + fsync + os.replace + parent dir fsync."""
    assert_no_symlink_components(path, root_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    assert_no_symlink_components(path, root_dir)
    data = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write during atomic_write_json_safe")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(path))
        _fsync_parent_dir(path.parent)
    except Exception:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
