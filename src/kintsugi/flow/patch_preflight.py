"""Outbound patch hygiene auditor (`PatchAudit/1`) & stat-fingerprint cache (`CatalogStatCache/1`)."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from kintsugi.flow.guards import _validate_safe_rel_path, scan_bytes_leaks_chunked
from kintsugi.outbound_dlp import scrub_sensitive_text

PATCH_AUDIT_SCHEMA = "PatchAudit/1"


def _classify_dlp_tag(tag_name: str) -> str:
    norm = str(tag_name or "").upper()
    if norm in ("PRIVATE_KEY_PEM", "PRIVATE_KEY"):
        return "SECRET_DETECTED:PRIVATE_KEY"
    if norm in ("OPENAI_OR_ANTHROPIC_KEY", "API_KEY"):
        return "SECRET_DETECTED:API_KEY"
    if norm == "GITHUB_TOKEN":
        return "SECRET_DETECTED:GITHUB_TOKEN"
    if norm in ("AWS_ACCESS_KEY", "AWS_KEY"):
        return "SECRET_DETECTED:AWS_KEY"
    if norm == "STRIPE_LIVE_KEY":
        return "SECRET_DETECTED:STRIPE_KEY"
    if norm in ("GOOGLE_OR_SLACK_TOKEN", "TOKEN"):
        return "SECRET_DETECTED:TOKEN"
    if norm == "JWT_BEARER_TOKEN":
        return "SECRET_DETECTED:JWT"
    if norm == "PRIVATE_RFC1918_IPV4":
        return "PRIVATE_LAN_IP_LEAK"
    if norm == "LOCAL_USER_PATH":
        return "LOCAL_PATH_LEAK"
    if norm == "PASSWORD":
        return "SECRET_DETECTED:PASSWORD"
    return "SECRET_DETECTED:REDACTED"

_LOCAL_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+(?:/|$|[\"'`\s:,;])|/home/[A-Za-z0-9._-]+(?:/|$|[\"'`\s:,;])|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+(?:\\|$|[\"'`\s:,;])|/private/var/folders/)")
_LAN_IP_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
_BINARY_PATCH_RE = re.compile(r"(?:^GIT binary patch\b|^Binary files .+ differ$)", re.MULTILINE)


def audit_patch_bundle(patch_text: str, *, pr_body: str = "") -> Dict[str, Any]:
    """Verify exported `.patch` + PR description contain zero local paths, LAN IPs, binary markers, or secrets."""
    findings: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    def _add(kind: str, source: str) -> None:
        key = (kind, source)
        if key not in seen:
            seen.add(key)
            findings.append({"kind": kind, "source": source})

    for label, raw_text in (("patch", str(patch_text or "")), ("pr_body", str(pr_body or ""))):
        text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
        if not text:
            continue
        if _LOCAL_PATH_RE.search(text):
            _add("LOCAL_PATH_LEAK", label)
        if _LAN_IP_RE.search(text):
            _add("PRIVATE_LAN_IP_LEAK", label)
        if _BINARY_PATCH_RE.search(text):
            _add("BINARY_PATCH_FORBIDDEN", label)
        _, dlp_tags = scrub_sensitive_text(text)
        for tag_name in sorted(set(dlp_tags)):
            _add(_classify_dlp_tag(tag_name), label)
        for leak in scan_bytes_leaks_chunked(text.encode("utf-8", errors="ignore"), public_external=True):
            _add(f"OUTBOUND_LEAK:{leak}", label)
    return {
        "schema": PATCH_AUDIT_SCHEMA,
        "ok": not findings,
        "findings": findings,
    }


def _confined_catalog_path(root: Path, raw_rel: str) -> Path:
    rel = _validate_safe_rel_path(raw_rel)
    cur = root
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError(f"SYMLINK_CATALOG_FORBIDDEN:{rel}")
    return cur


def _stat_fp(root: Path, rel_paths: Sequence[str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(set(str(r).replace("\\", "/").strip() for r in rel_paths if str(r).strip())):
        fp = _confined_catalog_path(root, rel)
        try:
            if not fp.is_file():
                h.update(f"{rel}|MISSING\n".encode("utf-8"))
                continue
            st = os.lstat(fp)
            h.update(f"{rel}|{st.st_mtime_ns}|{st.st_ctime_ns}|{st.st_ino}|{st.st_size}\n".encode("utf-8"))
        except OSError:
            h.update(f"{rel}|ERR\n".encode("utf-8"))
    return h.hexdigest()


def _sha256_map(root: Path, rel_paths: Sequence[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for rel in sorted(set(str(r).replace("\\", "/").strip() for r in rel_paths if str(r).strip())):
        fp = _confined_catalog_path(root, rel)
        if not fp.is_file():
            out[rel] = ""
            continue
        out[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return out


class CatalogStatCache:
    """In-memory cache keyed by resolved rootDir with symlink rejection, stat hit & revalidated SHA reload."""

    def __init__(self) -> None:
        self._entries: Dict[Path, Dict[str, Any]] = {}
        self.stat_hits = 0
        self.sha_reuses = 0
        self.reloads = 0

    def get_or_load(
        self,
        root_dir: Path | str,
        rel_paths: Sequence[str],
        loader: Callable[[Path], Any],
    ) -> Any:
        root_p = Path(root_dir)
        if root_p.is_symlink() or not root_p.is_dir():
            raise PermissionError(f"INVALID_OR_SYMLINK_ROOT:{root_p}")
        root = root_p.resolve(strict=True)
        for _attempt in range(3):
            fp_before = _stat_fp(root, rel_paths)
            cached: Optional[Dict[str, Any]] = self._entries.get(root)
            if cached is not None and cached["stat_fp"] == fp_before:
                self.stat_hits += 1
                return cached["payload"]

            live_shas = _sha256_map(root, rel_paths)
            if cached is not None and cached["sha_map"] == live_shas:
                fp_after = _stat_fp(root, rel_paths)
                if fp_after == fp_before:
                    cached["stat_fp"] = fp_after
                    self.sha_reuses += 1
                    return cached["payload"]
                continue

            payload = loader(root)
            fp_after = _stat_fp(root, rel_paths)
            if fp_after == fp_before:
                self._entries[root] = {"stat_fp": fp_after, "sha_map": live_shas, "payload": payload}
                self.reloads += 1
                return payload
        raise RuntimeError("CATALOG_STAT_CACHE_CONCURRENT_MODIFICATION")

    def invalidate(self, root_dir: Optional[Path | str] = None) -> None:
        if root_dir is None:
            self._entries.clear()
        else:
            self._entries.pop(Path(root_dir).resolve(), None)
