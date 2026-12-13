"""Deterministic guards for `kintsugi.flow`: scope confinement, multi-language weakening,
chunked leak scans, safe argv validation, and Ed25519/HMAC cross-family audit receipts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kintsugi.crypto_ed25519 import Ed25519Keypair, verify_ed25519
from kintsugi.outbound_dlp import REAL_PEM_PRIVATE_KEY_RE, scan_text_for_secrets
from kintsugi.flow.types import FLOW_RECEIPT_DOMAIN, FLOW_RECEIPT_SCHEMA, TestMetrics
from kintsugi.flow.review_io import (
    MAX_LEAK_SCAN_BYTES, _read_fd_bounded, detect_test_language, read_regular_file_bytes_verified,
)

LEAK_CHUNK_BYTES = 512 * 1024
LEAK_OVERLAP_BYTES = 8400

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FORBIDDEN_CLI_FLAGS = frozenset({"--no-verify", "--force"})
_FORBIDDEN_BINS = frozenset({"ssh", "scp", "sftp", "sshpass"})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_task_id(task_id: str) -> str:
    clean = str(task_id or "").strip()
    if not _TASK_ID_RE.match(clean) or ".." in clean:
        raise ValueError(f"INVALID_TASK_ID:{task_id!r}")
    return clean


def _validate_safe_rel_path(raw: str) -> str:
    norm = str(raw or "").strip().replace("\\", "/")
    if not norm:
        raise ValueError("EMPTY_RELATIVE_PATH")
    if Path(norm).is_absolute() or norm.startswith("/"):
        raise ValueError(f"ABSOLUTE_PATH_FORBIDDEN:{norm}")
    parts = PurePosixPath(norm).parts
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"PATH_TRAVERSAL_FORBIDDEN:{norm}")
    return "/".join(parts)


def safe_resolve_under_root(root: Path | str, rel_or_abs: str | Path) -> Path:
    root_p = Path(root)
    if root_p.is_symlink() or not root_p.is_dir():
        raise PermissionError(f"INVALID_CONFINEMENT_ROOT:{root_p}")
    canon_root = root_p.resolve(strict=True)
    cand = Path(rel_or_abs)
    if cand.is_absolute():
        rel_str: Optional[str] = None
        for base in (root_p.absolute(), canon_root):
            try:
                rel_str = cand.relative_to(base).as_posix()
                break
            except ValueError:
                continue
        if rel_str is None:
            raise PermissionError(f"OUTSIDE_CONFINEMENT_ROOT:{cand}")
        rel = _validate_safe_rel_path(rel_str)
    else:
        rel = _validate_safe_rel_path(str(rel_or_abs))
    cur = canon_root
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError(f"SYMLINK_FORBIDDEN:{rel}")
        if not cur.exists():
            raise FileNotFoundError(f"MISSING_SCOPED_FILE:{rel}")
    if not cur.is_file():
        raise PermissionError(f"NOT_REGULAR_FILE:{rel}")
    resolved = cur.resolve(strict=True)
    resolved.relative_to(canon_root)
    return resolved


def read_confined_regular_bytes(
    root: Path | str,
    rel_or_abs: str | Path,
    max_bytes: int = MAX_LEAK_SCAN_BYTES,
) -> Tuple[Path, bytes]:
    resolved = safe_resolve_under_root(root, rel_or_abs)
    canon_root = Path(root).resolve(strict=True)
    rel = resolved.relative_to(canon_root).as_posix()
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofol = getattr(os, "O_NOFOLLOW", 0)
    o_nonblk = getattr(os, "O_NONBLOCK", 0)
    if o_dir and o_nofol:
        parts = rel.split("/")
        dfd = os.open(str(canon_root), os.O_RDONLY | o_dir | o_nofol)
        try:
            for dpart in parts[:-1]:
                nfd = os.open(dpart, os.O_RDONLY | o_dir | o_nofol, dir_fd=dfd)
                os.close(dfd)
                dfd = nfd
            leaf_fd = os.open(parts[-1], os.O_RDONLY | o_nofol | o_nonblk, dir_fd=dfd)
            try:
                return resolved, _read_fd_bounded(leaf_fd, max_bytes, rel)
            finally:
                os.close(leaf_fd)
        finally:
            os.close(dfd)
    return resolved, read_regular_file_bytes_verified(resolved, max_bytes=max_bytes)


def compute_content_tree_hash(root: Path | str, rel_files: Sequence[str]) -> str:
    root_p = Path(root)
    unique = sorted({_validate_safe_rel_path(r) for r in rel_files})
    manifest = bytearray()
    for rel in unique:
        _, raw_bytes = read_confined_regular_bytes(root_p, rel)
        fsha = hashlib.sha256(raw_bytes).hexdigest()
        manifest.extend(f"{rel}\0{fsha}\n".encode("utf-8"))
    return hashlib.sha256(bytes(manifest)).hexdigest()


def _scan_source_tokens(lang: str, src: str, mask_strings: bool) -> str:
    out: List[str] = []
    i = 0
    n = len(src)
    hash_comments = lang == "python"
    slash_comments = lang in ("rust", "jsts", "solidity", "go")
    quote: Optional[Tuple[str, int]] = None
    while i < n:
        ch = src[i]
        if quote is not None:
            q, qlen = quote
            if qlen == 3 and src[i : i + 3] == q * 3:
                out.append(q * 3)
                quote = None
                i += 3
                continue
            if not (lang == "go" and q == "`") and ch == "\\" and i + 1 < n:
                if mask_strings:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                else:
                    out.extend((ch, src[i + 1]))
                i += 2
                continue
            if qlen == 1 and ch == q:
                out.append(ch)
                quote = None
            elif mask_strings:
                out.append("\n" if ch == "\n" else " ")
            else:
                out.append(ch)
            i += 1
            continue
        if slash_comments and ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if slash_comments and ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2 if i + 1 < n else 0
            continue
        if hash_comments and ch == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if lang == "rust" and ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - (i + 1)
                close_tok = '"' + ("#" * hashes)
                out.append(src[i : j + 1])
                i = j + 1
                while i < n:
                    if src.startswith(close_tok, i):
                        out.append(close_tok)
                        i += len(close_tok)
                        break
                    out.append("\n" if src[i] == "\n" else (" " if mask_strings else src[i]))
                    i += 1
                continue
        if ch in ('"', "'") or (lang in ("jsts", "go") and ch == "`"):
            if lang == "python" and src[i : i + 3] == ch * 3:
                out.append(ch * 3)
                quote = (ch, 3)
                i += 3
                continue
            is_lifetime = lang == "rust" and ch == "'" and (i + 2 >= n or src[i + 2] != "'") and (i + 1 >= n or src[i + 1] != "\\")
            if not is_lifetime:
                quote = (ch, 1)
        out.append(ch)
        i += 1
    return "".join(out)


def strip_comments(lang: str, src: str) -> str:
    return _scan_source_tokens(lang, src, mask_strings=False)


def strip_comments_and_strings(lang: str, src: str) -> str:
    return _scan_source_tokens(lang, src, mask_strings=True)


def analyze_test_source(rel_path: str, src: str) -> Optional[TestMetrics]:
    lang = detect_test_language(rel_path, src)
    if lang is None:
        return None
    stripped = strip_comments_and_strings(lang, src)
    compact = re.sub(r"\s+", "", stripped)
    low_compact = compact.lower()
    if lang == "python":
        tests = len(re.findall(r"\b(?:async\s+)?def\s+test_", stripped))
        asserts = len(re.findall(r"\bassert\b|self\.assert|pytest\.raises\(", stripped))
        skips = sum(stripped.count(k) for k in ("pytest.mark.skip", "unittest.skip", "@skip", ".skip("))
        taut = (
            len(re.findall(r"(?<!\.)\bassert[ \t]*(?:\([ \t]*)?true\b(?:[ \t]*\))?(?=[ \t]*(?:#|$|;|,|\n|\r))", stripped, flags=re.I))
            + sum(low_compact.count(k) for k in ("self.asserttrue(true)", "assert1==1", "assert0==0"))
        )
    elif lang == "rust":
        tests = sum(stripped.count(k) for k in ("#[test]", "#[tokio::test]", "#[async_test]"))
        asserts = sum(stripped.count(k) for k in ("assert!", "assert_eq!", "assert_ne!", "debug_assert!"))
        skips = stripped.count("#[ignore")
        taut = sum(compact.count(k) for k in ("assert!(true)", "assert_eq!(1,1)", "assert_eq!(true,true)"))
    elif lang == "jsts":
        tests = len(re.findall(r"\b(?:test|it)\s*\(", stripped))
        asserts = sum(stripped.count(k) for k in ("expect(", "assert.", "assert("))
        skips = sum(stripped.count(k) for k in ("test.skip(", "it.skip(", "describe.skip(", ".only(", "xit(", "xdescribe("))
        taut = sum(compact.count(k) for k in ("expect(true).toBe(true)", "expect(1).toBe(1)", "assert(true)"))
    elif lang == "solidity":
        tests = len(re.findall(r"\bfunction\s+(?:test|invariant_)", stripped))
        asserts = sum(stripped.count(k) for k in ("assertEq", "assertTrue", "assertFalse", "assertGt", "assertLt", "assertGe", "assertLe", "vm.expectRevert"))
        skips = sum(stripped.count(k) for k in ("vm.skip(", "vm.assume(false)"))
        taut = sum(compact.count(k) for k in ("assertTrue(true)", "assertEq(1,1)", "assertEq(true,true)"))
    else:
        tests = sum(stripped.count(k) for k in ("func Test", "t.Run("))
        asserts = sum(stripped.count(k) for k in ("t.Fatal", "t.Error", "require.", "assert."))
        skips = sum(stripped.count(k) for k in ("t.Skip(", "t.SkipNow(", "t.Skipf(", "sub.Skip("))
        taut = sum(compact.count(k) for k in ("assert.True(t,true)", "require.True(t,true)"))
    return TestMetrics(language=lang, test_count=tests, assertion_count=asserts, skip_count=skips, tautology_count=taut)


def compare_weakening(rel_path: str, base: Optional[TestMetrics], curr: Optional[TestMetrics]) -> List[str]:
    if base is None:
        return []
    if curr is None:
        return [f"test_weakening:test_case_deleted:{rel_path}"]
    issues: List[str] = []
    if curr.test_count < base.test_count:
        issues.append(f"test_weakening:test_case_deleted:{rel_path}")
    if curr.assertion_count < base.assertion_count:
        issues.append(f"test_weakening:assertion_count_dropped:{rel_path}")
    if curr.skip_count > base.skip_count:
        issues.append(f"test_weakening:skip_or_only_added:{rel_path}")
    if curr.tautology_count > base.tautology_count:
        issues.append(f"test_weakening:tautology_assertion_added:{rel_path}")
    return issues


def load_owner_weakening_ledger(run_dir: Path) -> Dict[str, str]:
    lp = run_dir / "weakening-ledger.json"
    if not lp.is_file() or lp.is_symlink():
        return {}
    doc = json.loads(lp.read_text(encoding="utf-8"))
    unlocks: Dict[str, str] = {}
    for item in doc.get("unlocks", []):
        if (
            isinstance(item, dict)
            and str(item.get("approved_by", "")).strip().lower() == "owner"
            and len(str(item.get("reason", "")).strip()) >= 10
            and str(item.get("file", "")).strip()
            and str(item.get("file_sha256", "")).strip()
        ):
            unlocks[str(item["file"]).strip()] = str(item["file_sha256"]).strip().lower()
    return unlocks


def parse_exec_argv_spec(raw: str) -> List[str]:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("EMPTY_EXEC_ARGV")
    if text.startswith("["):
        arr = json.loads(text)
        if not isinstance(arr, list) or not arr or not all(isinstance(x, str) and x.strip() for x in arr):
            raise ValueError("INVALID_JSON_EXEC_ARGV")
        return list(arr)
    parts = [p for p in text.split("::") if p != ""]
    if not parts:
        raise ValueError("INVALID_DELIMITED_EXEC_ARGV")
    return parts


def validate_exec_argv(argv: Sequence[str]) -> List[str]:
    clean = [str(x) for x in argv]
    if not clean or not clean[0].strip():
        raise ValueError("EMPTY_EXEC_ARGV")
    cmd0 = Path(clean[0]).name.lower()
    if cmd0 in _FORBIDDEN_BINS:
        raise PermissionError(f"FORBIDDEN_NETWORK_BIN:{cmd0}")
    for tok in clean:
        if tok in _FORBIDDEN_CLI_FLAGS:
            raise PermissionError(f"FORBIDDEN_BYPASS_FLAG:{tok}")
    joined = " ".join(clean).lower()
    if ("rm " in joined and " -rf" in joined) or "| sh" in joined or "| bash" in joined:
        raise PermissionError("FORBIDDEN_DESTRUCTIVE_CMD")
    return clean


LEAK_CATEGORY_MAP: Dict[str, str] = {
    "PRIVATE_KEY_PEM": "secret_leak:PEM_PRIVATE_KEY",
    "OPENAI_OR_ANTHROPIC_KEY": "secret_leak:OPENAI_OR_ANTHROPIC_KEY",
    "GITHUB_TOKEN": "secret_leak:GITHUB_TOKEN",
    "AWS_ACCESS_KEY": "secret_leak:AWS_ACCESS_KEY",
    "STRIPE_LIVE_KEY": "secret_leak:STRIPE_LIVE_KEY",
    "GOOGLE_OR_SLACK_TOKEN": "secret_leak:GOOGLE_OR_SLACK_TOKEN",
    "JWT_BEARER_TOKEN": "secret_leak:JWT_BEARER_TOKEN",
    "HIGH_ENTROPY_SECRET": "secret_leak:HIGH_ENTROPY_SECRET",
    "PRIVATE_RFC1918_IPV4": "network_leak:PRIVATE_RFC1918_IPV4",
    "LOCAL_USER_PATH": "local_path_leak:LOCAL_USER_PATH",
}


def _format_leak_tag(cat: str) -> str:
    for known_cat, label in LEAK_CATEGORY_MAP.items():
        if cat == known_cat:
            return label
    return "secret_leak:UNKNOWN_CATEGORY"


def _scan_text_window_leaks(text: str, public_external: bool, findings: set[str]) -> None:
    if REAL_PEM_PRIVATE_KEY_RE.search(text):
        findings.add("secret_leak:PEM_PRIVATE_KEY")
    for item in scan_text_for_secrets(text):
        cat = item.get("category", "SECRET")
        if cat == "LOCAL_USER_PATH" and not public_external:
            continue
        findings.add(_format_leak_tag(cat))


def scan_bytes_leaks_chunked(raw_bytes: bytes, public_external: bool = True) -> List[str]:
    if len(raw_bytes) > MAX_LEAK_SCAN_BYTES:
        raise ValueError(f"LEAK_SCAN_FILE_TOO_LARGE:{len(raw_bytes)}")
    findings: set[str] = set()
    overlap = b""
    mv = memoryview(raw_bytes)
    for pos in range(0, len(raw_bytes), LEAK_CHUNK_BYTES):
        chunk = bytes(mv[pos : pos + LEAK_CHUNK_BYTES])
        window = overlap + chunk
        _scan_text_window_leaks(window.decode("utf-8", errors="ignore"), public_external, findings)
        overlap = window[-LEAK_OVERLAP_BYTES:]
    return sorted(findings)


def scan_file_leaks_chunked(path: Path | str, public_external: bool = True) -> List[str]:
    p = Path(path)
    try:
        pre_st = os.lstat(str(p))
    except OSError as exc:
        raise PermissionError(f"LEAK_SCAN_SYMLINK_OR_MISSING:{p}") from exc
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise PermissionError(f"LEAK_SCAN_SYMLINK_OR_MISSING:{p}")
    if pre_st.st_size > MAX_LEAK_SCAN_BYTES:
        raise ValueError(f"LEAK_SCAN_FILE_TOO_LARGE:{pre_st.st_size}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(p), flags)
    try:
        f_st = os.fstat(fd)
        if not stat.S_ISREG(f_st.st_mode) or (pre_st.st_dev, pre_st.st_ino) != (f_st.st_dev, f_st.st_ino):
            raise PermissionError(f"LEAK_SCAN_TOCTOU_MISMATCH:{p}")
        if f_st.st_size > MAX_LEAK_SCAN_BYTES:
            raise ValueError(f"LEAK_SCAN_FILE_TOO_LARGE:{f_st.st_size}")
    except BaseException:
        os.close(fd)
        raise
    findings: set[str] = set()
    overlap = b""
    with os.fdopen(fd, "rb") as fh:
        while True:
            chunk = fh.read(LEAK_CHUNK_BYTES)
            if not chunk:
                break
            window = overlap + chunk
            _scan_text_window_leaks(window.decode("utf-8", errors="ignore"), public_external, findings)
            overlap = window[-LEAK_OVERLAP_BYTES:]
    return sorted(findings)


def classify_risk_tier(rel_files: Sequence[str], protected_scope: bool = False) -> str:
    is_code = False
    has_high = False
    has_crit = False
    for raw in rel_files:
        norm = str(raw).replace("\\", "/").lower()
        if norm.endswith((".py", ".rs", ".js", ".ts", ".jsx", ".tsx", ".go", ".sol", ".sh")):
            is_code = True
        if any(k in norm for k in ("auth", "crypto", "ed25519", "policy", "hook", "flow", "guard", "dlp", "security")):
            has_high = True
        if any(k in norm for k in ("keypair", "release-binaries", "publish-packages")):
            has_crit = True
    if has_crit or (protected_scope and has_high and len(rel_files) > 3):
        return "T4"
    if has_high or (protected_scope and len(rel_files) > 3):
        return "T3"
    if is_code or protected_scope or len(rel_files) > 3:
        return "T2"
    return "T1"


def _receipt_payload(task_id: str, tree_hash: str, impl_family: str, aud_family: str, verdict: str) -> bytes:
    body = {
        "schema": FLOW_RECEIPT_SCHEMA,
        "task_id": task_id,
        "tree_hash": tree_hash,
        "implementer_family": impl_family,
        "auditor_family": aud_family,
        "verdict": verdict,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_cross_family_receipt(
    task_id: str,
    tree_hash: str,
    implementer_family: str,
    auditor_family: str,
    verdict: str = "PASS",
    *,
    ed25519_keypair: Optional[Ed25519Keypair] = None,
    hmac_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    impl_c = str(implementer_family or "").strip()
    aud_c = str(auditor_family or "").strip()
    if not impl_c or not aud_c or impl_c.lower() == aud_c.lower():
        raise ValueError("SAME_OR_EMPTY_MODEL_FAMILY")
    if verdict != "PASS":
        raise ValueError("ONLY_PASS_RECEIPTS_CAN_BE_SIGNED")
    payload = _receipt_payload(task_id, tree_hash, impl_c, aud_c, verdict)
    doc: Dict[str, Any] = {
        "schema": FLOW_RECEIPT_SCHEMA,
        "task_id": task_id,
        "tree_hash": tree_hash,
        "implementer_family": impl_c,
        "auditor_family": aud_c,
        "verdict": verdict,
        "signed_at_utc": utc_now_iso(),
    }
    if ed25519_keypair is not None:
        doc["signature_alg"] = "Ed25519"
        doc["signer_pubkey_hex"] = ed25519_keypair.public_key_hex
        doc["signature_hex"] = ed25519_keypair.sign_hex(payload, domain=FLOW_RECEIPT_DOMAIN)
        return doc
    if hmac_key:
        doc["signature_alg"] = "HMAC-SHA256"
        doc["hmac_sha256"] = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
        return doc
    raise ValueError("ED25519_KEYPAIR_OR_HMAC_KEY_REQUIRED")


def verify_cross_family_receipt(
    receipt_doc: Any,
    expected_task_id: str,
    expected_tree_hash: str,
    *,
    pubkey_hex: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
) -> bool:
    """Signature-guarded Cross-Family receipt verifier (`bool` return; never raises)."""
    if not isinstance(receipt_doc, dict):
        return False
    if receipt_doc.get("schema") != FLOW_RECEIPT_SCHEMA:
        return False
    if receipt_doc.get("task_id") != expected_task_id or receipt_doc.get("tree_hash") != expected_tree_hash:
        return False
    if receipt_doc.get("verdict") != "PASS":
        return False
    impl_c = str(receipt_doc.get("implementer_family") or "").strip().lower()
    aud_c = str(receipt_doc.get("auditor_family") or "").strip().lower()
    if not impl_c or not aud_c or impl_c == aud_c:
        return False
    payload = _receipt_payload(
        expected_task_id,
        expected_tree_hash,
        str(receipt_doc.get("implementer_family", "")).strip(),
        str(receipt_doc.get("auditor_family", "")).strip(),
        "PASS",
    )
    alg = str(receipt_doc.get("signature_alg") or "").strip()
    if alg == "Ed25519":
        try:
            if not pubkey_hex or not str(pubkey_hex).strip():
                return False
            pub_expected = str(pubkey_hex).strip().lower()
            signer_pub = str(receipt_doc.get("signer_pubkey_hex") or "").strip().lower()
            if not signer_pub or signer_pub != pub_expected:
                return False
            pub = bytes.fromhex(pub_expected)
            sig = bytes.fromhex(str(receipt_doc.get("signature_hex") or "").strip())
            return verify_ed25519(pub, payload, sig, domain=FLOW_RECEIPT_DOMAIN)
        except ValueError:
            return False
    if alg == "HMAC-SHA256" and hmac_key:
        expected_mac = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
        got_mac = str(receipt_doc.get("hmac_sha256") or "").strip().lower()
        return hmac.compare_digest(expected_mac, got_mac)
    return False
