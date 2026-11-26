"""Offline Reversible Document Privacy Vault (`0600`, fail-closed leak gate).

Protects invoices, bank statements, payroll sheets, tax declarations, and contracts
before sending data to any LLM:
  1. 1-to-1 reversible tokenization (`[VENDOR_001]`, `[TAX_ID_001]`, `[BANK_ACCT_001]`,
     `[NAT_ID_001]`, `[PHONE_001]`, `[EMAIL_001]`, `[INV_001]`, ...).
  2. Optional exact `Decimal` Financial Scale Factor (`K`) stored ONLY in the local
     `0600` vault file so revenue/salary magnitudes remain hidden while preserving
     100% of accounting ratios, VAT equations, and bank reconciliation equality.
  3. Mandatory fail-closed leak check: scans every shielded cell/string against all
     vaulted raw values before returning; refuses egress if any sensitive value leaked.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import tempfile
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, localcontext
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None  # type: ignore[assignment]

_VAULT_DEC_PREC = 38


class PrivacyLeakError(RuntimeError):
    """Raised fail-closed when a raw sensitive value survives shielding."""


_INLINE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+84|0)(?:3|5|7|8|9)\d{8}(?!\d)|\+?\d{1,3}[\s.-]\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}")),
    ("TAX_ID", re.compile(r"(?<!\d)\d{10}(?:-\d{3})?(?!\d)")),
    ("NAT_ID", re.compile(r"(?<!\d)\d{12}(?!\d)")),
    ("BANK_ACCT", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b|(?<!\d)\d{13,19}(?!\d)")),
)

_SENSITIVE_COL_HINTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("TAX_ID", ("tax_id", "mst", "ma_so_thue", "vat_id", "ein", "tin")),
    ("BANK_ACCT", ("bank_account", "account_no", "stk", "so_tk", "so_tai_khoan", "iban", "card_no")),
    ("NAT_ID", ("cccd", "cmnd", "national_id", "ssn", "passport", "id_number")),
    ("EMAIL", ("email", "mail")),
    ("PHONE", ("phone", "tel", "mobile", "sdt", "dien_thoai")),
    ("VENDOR", ("vendor", "supplier", "partner", "company", "customer", "client", "nha_cung_cap", "ten_ncc", "ncc", "khach_hang", "don_vi", "ten_cong_ty")),
    ("PERSON", ("employee", "staff", "person", "full_name", "ho_ten", "nhan_vien", "nguoi_ban", "nguoi_mua")),
    ("INV", ("invoice_no", "so_hoa_don", "so_hd", "doc_no", "voucher_no", "so_chung_tu", "contract_no")),
    ("ADDR", ("address", "dia_chi")),
)

_MONEY_EXACT_TOKENS = {
    "amount", "subtotal", "total", "vat", "tax_amount", "net", "gross", "debit", "credit",
    "balance", "salary", "payroll", "wage", "bonus", "price", "revenue", "cost", "fee",
    "shipping", "discount", "commission", "so_tien", "thanh_tien", "tien_hang", "tien_thue",
    "tong_tien", "tong_thu", "tong_chi", "cong_no", "luong", "thuc_linh", "phi_ship",
    "phi_van_chuyen", "chiet_khau", "hoa_hong", "doanh_thu", "chi_phi", "gia_tri",
    "net_pay", "gross_pay", "net_salary", "gross_salary", "transfer_amount", "so_tien_ck",
}
_MONEY_NON_AMOUNT_SUFFIXES = (
    "address", "addr", "method", "mode", "carrier", "provider", "center", "centre",
    "code", "status", "note", "notes", "reason", "date", "time", "name", "type", "id",
)
_MONEY_PRIORITY_SUFFIXES = ("salary", "payroll", "wage", "bonus", "luong", "thuc_linh", "amount", "total", "cost", "fee", "price", "pay")


def _format_exact_decimal(d: Decimal) -> str:
    """Format an exact finite Decimal without scientific notation or trailing insignificant zeros."""
    if d == 0:
        return "0"
    s = format(d, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s or "0"


def parse_decimal_strict(raw: Any) -> Decimal:
    """Parse business/accounting currency strings to exact Decimal (fail-closed on NaN/Inf)."""
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            raise ValueError(f"NON_FINITE_DECIMAL: {raw}")
        return raw
    if isinstance(raw, int) and not isinstance(raw, bool):
        return Decimal(raw)
    if isinstance(raw, float):
        # Convert via str to avoid binary float garbage, still exact Decimal downstream
        d = Decimal(str(raw))
        if not d.is_finite():
            raise ValueError(f"NON_FINITE_DECIMAL: {raw}")
        return d
    s = str(raw or "").strip()
    if not s:
        return Decimal("0")
    s = re.sub(r"(?i)(?:^|\b)(?:VND|USD|EUR|GBP|VNĐ)(?:\b|$)", "", s)
    s = re.sub(r"[\s$€£¥₫]", "", s)
    # Handle accounting parentheses e.g. (1,200.50) -> -1200.50
    neg = False
    if s.startswith("(") and s.endswith(")"):
        neg = True
        s = s[1:-1].strip()
    # Handle European/Vietnamese thousands/decimal separators deterministically:
    # - Both ',' and '.' present: last separator is decimal mark.
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            s = f"{parts[0]}.{parts[1]}"
        else:
            s = "".join(parts)
    elif s.count(".") > 1:
        s = s.replace(".", "")
    try:
        d = Decimal(s)
    except InvalidOperation as exc:
        raise ValueError(f"INVALID_DECIMAL: {raw!r}") from exc
    if not d.is_finite():
        raise ValueError(f"NON_FINITE_DECIMAL: {raw!r}")
    return -d if neg else d


def _looks_like_money_header(hl: str) -> bool:
    tokens = [t for t in hl.split("_") if t]
    if not tokens:
        return False
    # Never treat text/metadata headers like shipping_address, shipping_method, cost_center, feedback as money!
    if tokens[-1] in _MONEY_NON_AMOUNT_SUFFIXES:
        return False
    if hl in _MONEY_EXACT_TOKENS:
        return True
    if hl.startswith("phi_") and tokens[-1] not in _MONEY_NON_AMOUNT_SUFFIXES:
        return True
    return any(t in _MONEY_EXACT_TOKENS for t in tokens)


def infer_privacy_policy(headers: Sequence[str]) -> Dict[str, Any]:
    """Suggest a safe default privacy policy from detected column headers (strictly disjoint tokenize vs money)."""
    tokenize_columns: Dict[str, str] = {}
    money_columns: List[str] = []
    for h in headers:
        hl = h.strip().lower().replace("-", "_").replace(" ", "_")
        tokens = [t for t in hl.split("_") if t]
        is_money = _looks_like_money_header(hl)
        # Salary/payroll/amount columns like `employee_salary` are monetary, NOT person-name strings!
        prefer_money = is_money and bool(tokens) and tokens[-1] in _MONEY_PRIORITY_SUFFIXES
        matched_cat = ""
        if not prefer_money:
            for cat, hints in _SENSITIVE_COL_HINTS:
                if any(hint in hl for hint in hints):
                    matched_cat = cat
                    break
        if matched_cat:
            tokenize_columns[h] = matched_cat
        elif is_money:
            money_columns.append(h)

    return {
        "schema_version": "1.0",
        "mode": "reversible_tokenization",
        "tokenize_columns": tokenize_columns,
        "scan_inline_pii": True,
        "inline_categories": ["EMAIL", "PHONE", "TAX_ID", "NAT_ID", "BANK_ACCT"],
        "money_columns": money_columns,
        "scale_money_enabled": False,
        "fail_closed_leak_check": True,
    }


def _write_json_0600(path: Path, payload: Dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.parent.is_symlink() or p.is_symlink():
        raise PrivacyLeakError(f"SYMLINK_VAULT_REJECTED: {p}")
    lock_path = p.with_name(f".{p.name}.lock")
    lock_fd = None
    try:
        if _fcntl is not None:
            if lock_path.is_symlink():
                raise PrivacyLeakError(f"SYMLINK_VAULT_REJECTED: {lock_path}")
            lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.chmod(lock_path, 0o600)
            _fcntl.flock(lock_fd, _fcntl.LOCK_EX)
        fd, tmp_name = tempfile.mkstemp(prefix=".vault_", suffix=".tmp", dir=str(p.parent))
        tmp = Path(tmp_name)
        try:
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        os.replace(tmp, p)
        os.chmod(p, 0o600)
    finally:
        if lock_fd is not None:
            try:
                if _fcntl is not None:
                    _fcntl.flock(lock_fd, _fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


class DocumentPrivacyVault:
    """Reversible offline tokenizer + optional exact Decimal money scaler."""

    def __init__(self, vault_path: Optional[Path] = None) -> None:
        self.vault_path = Path(vault_path) if vault_path else None
        self.raw_to_token: Dict[str, str] = {}
        self.token_to_raw: Dict[str, str] = {}
        self.counters: Dict[str, int] = {}
        self.scale_factor: Optional[Decimal] = None
        self.scaled_columns: List[str] = []
        if self.vault_path and self.vault_path.exists():
            self.load(self.vault_path)

    def _mint_token(self, category: str, raw_value: str) -> str:
        val = raw_value.strip()
        if not val:
            return val
        if val in self.raw_to_token:
            return self.raw_to_token[val]
        n = self.counters.get(category, 0) + 1
        self.counters[category] = n
        tok = f"[{category}_{n:03d}]"
        self.raw_to_token[val] = tok
        self.token_to_raw[tok] = val
        return tok

    def _shield_inline(self, text: str, enabled_cats: Sequence[str]) -> str:
        out = text
        cat_set = set(enabled_cats)
        for cat, rx in _INLINE_PATTERNS:
            if cat not in cat_set:
                continue
            def _repl(m: re.Match[str], _cat: str = cat) -> str:
                return self._mint_token(_cat, m.group(0))
            out = rx.sub(_repl, out)
        # Case-insensitive replacement for all vaulted raw identifiers (catches lowercase vendor names in memos!)
        if self.raw_to_token:
            for raw_val in sorted(self.raw_to_token.keys(), key=len, reverse=True):
                if len(raw_val) >= 4:
                    tok = self.raw_to_token[raw_val]
                    out = re.sub(re.escape(raw_val), lambda _m, _t=tok: _t, out, flags=re.IGNORECASE)
        return out

    def shield_records(
        self,
        records: Sequence[Dict[str, Any]],
        policy: Dict[str, Any],
        *,
        scale_money: Optional[bool] = None,
    ) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
        """Tokenize sensitive fields & inline PII, optionally scale money columns, and fail-closed verify."""
        tok_cols: Dict[str, str] = dict(policy.get("tokenize_columns") or {})
        inline_on = bool(policy.get("scan_inline_pii", True))
        inline_cats = list(policy.get("inline_categories") or ["EMAIL", "PHONE", "TAX_ID", "NAT_ID", "BANK_ACCT"])
        # Strictly exclude any tokenized column from money_columns so tokens are never parsed as Decimal!
        money_cols = [c for c in (policy.get("money_columns") or []) if c not in tok_cols]
        use_scale = bool(policy.get("scale_money_enabled", False)) if scale_money is None else bool(scale_money)

        if use_scale and money_cols:
            if self.scale_factor is None:
                # Cryptographically random scale factor in [1.1301, 2.8999] with 4 exact decimal places
                rand_bp = secrets.randbelow(17699) + 11301
                self.scale_factor = Decimal(rand_bp) / Decimal("10000")
            self.scaled_columns = sorted((set(self.scaled_columns) | set(money_cols)) - set(tok_cols))

        # Pass 1: register all explicit sensitive column values first so free-text memos also catch them!
        for rec in records:
            for col, cat in tok_cols.items():
                val = str(rec.get(col, "") or "").strip()
                if val:
                    self._mint_token(cat, val)

        shielded: List[Dict[str, str]] = []
        with localcontext() as ctx:
            ctx.prec = _VAULT_DEC_PREC
            for rec in records:
                out_row: Dict[str, str] = {}
                for k, v in rec.items():
                    s = "" if v is None else str(v).strip()
                    if k.startswith("_"):
                        out_row[k] = s
                        continue
                    if k in tok_cols and s:
                        out_row[k] = self._mint_token(tok_cols[k], s)
                    elif use_scale and k in money_cols and s and self.scale_factor is not None:
                        # Multiply with prec=38 WITHOUT premature rounding so a*K + b*K == (a+b)*K holds EXACTLY!
                        d_val = parse_decimal_strict(s)
                        out_row[k] = _format_exact_decimal(d_val * self.scale_factor)
                    elif inline_on and s:
                        out_row[k] = self._shield_inline(s, inline_cats)
                    else:
                        out_row[k] = s
                shielded.append(out_row)

        # Mandatory Fail-Closed Leak Audit (case-insensitive across ALL non-internal fields!)
        leak_audit_enabled = bool(policy.get("fail_closed_leak_check", True))
        if leak_audit_enabled:
            leaked: List[Tuple[int, str, str]] = []
            sensitive_pairs = [(rv, rv.lower()) for rv in self.raw_to_token if len(rv) >= 4]
            for r_idx, row in enumerate(shielded):
                for col, val in row.items():
                    if col.startswith("_") or not val:
                        continue
                    val_l = val.lower()
                    for rv, rv_l in sensitive_pairs:
                        if rv_l in val_l:
                            leaked.append((r_idx + 1, col, self.raw_to_token[rv]))
                            break
            if leaked:
                raise PrivacyLeakError(
                    f"FAIL_CLOSED_PRIVACY_LEAK: {len(leaked)} unmasked value(s) detected at {leaked[:5]}"
                )

        if self.vault_path:
            self.save(self.vault_path)

        return shielded, {
            "ok": True,
            "records_shielded": len(shielded),
            "tokens_issued": len(self.token_to_raw),
            "categories": dict(self.counters),
            "money_scaled": bool(use_scale and self.scale_factor is not None),
            "scaled_columns": list(self.scaled_columns),
            "leak_check": "PASS_ZERO_LEAK" if leak_audit_enabled else "SKIPPED_BY_POLICY",
        }

    def restore_text(self, text: str) -> str:
        """Restore all vaulted tokens back to original values in arbitrary text."""
        out = text
        for tok in sorted(self.token_to_raw.keys(), key=len, reverse=True):
            if tok in out:
                out = out.replace(tok, self.token_to_raw[tok])
        return out

    def restore_records(
        self,
        records: Sequence[Dict[str, Any]],
        *,
        money_quantize: str = "0.01",
    ) -> List[Dict[str, str]]:
        """Restore tokenized records (and unscale money columns if scaled) offline."""
        scaled_set = set(self.scaled_columns)
        q = Decimal(money_quantize)
        restored: List[Dict[str, str]] = []
        for rec in records:
            out_row: Dict[str, str] = {}
            for k, v in rec.items():
                s = "" if v is None else str(v)
                if k in scaled_set and self.scale_factor is not None and s.strip():
                    d_val = parse_decimal_strict(s)
                    unscaled = (d_val / self.scale_factor).quantize(q, rounding=ROUND_HALF_UP)
                    # Strip trailing .00 if exact integer
                    if unscaled == unscaled.to_integral_value():
                        out_row[k] = str(unscaled.to_integral_value())
                    else:
                        out_row[k] = str(unscaled)
                else:
                    out_row[k] = self.restore_text(s)
            restored.append(out_row)
        return restored

    def save(self, path: Path) -> None:
        payload = {
            "schema_version": "1.0",
            "warning": "LOCAL PRIVATE VAULT ONLY — NEVER COMMIT OR UPLOAD",
            "counters": self.counters,
            "token_to_raw": self.token_to_raw,
            "scale_factor": str(self.scale_factor) if self.scale_factor is not None else None,
            "scaled_columns": self.scaled_columns,
        }
        _write_json_0600(Path(path), payload)

    def load(self, path: Path) -> None:
        p = Path(path)
        if p.parent.is_symlink():
            raise PrivacyLeakError(f"SYMLINK_VAULT_REJECTED: {p.parent}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(p), flags)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise PrivacyLeakError(f"SYMLINK_VAULT_REJECTED: {p}") from exc
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise PrivacyLeakError(f"NOT_REGULAR_VAULT_FILE: {p}")
            if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                raise PrivacyLeakError(f"INSECURE_VAULT_PERMISSIONS: {p} must be 0600")
            data = json.loads(fh.read())
        self.counters = {str(k): int(v) for k, v in (data.get("counters") or {}).items()}
        self.token_to_raw = {str(k): str(v) for k, v in (data.get("token_to_raw") or {}).items()}
        self.raw_to_token = {v: k for k, v in self.token_to_raw.items()}
        sf = data.get("scale_factor")
        self.scale_factor = Decimal(str(sf)) if sf is not None else None
        self.scaled_columns = [str(c) for c in (data.get("scaled_columns") or [])]
