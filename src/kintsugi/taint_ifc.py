"""Information Flow Control (IFC) Taint Tracking & Signed Capability Tokens (`kintsugi.taint_ifc`).

Enforces Kintsugi v4.0's Lethal-Trifecta Guard:
  If a session has ingested BOTH `UNTRUSTED` external input AND `SECRET` data,
  any outbound egress action (network shell verb or outbound MCP tool call) is
  blocked fail-closed unless accompanied by a valid, non-expired, human-issued
  Ed25519 `CapabilityToken` bound to the exact session, tool, and target scope.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from kintsugi.crypto_ed25519 import Ed25519Keypair, sign_ed25519, verify_ed25519
from kintsugi.outbound_dlp import scan_text_for_secrets

_CAPABILITY_DOMAIN = "capability-token/1"
_FORBIDDEN_APPROVERS: FrozenSet[str] = frozenset(
    {"", "ai", "llm", "model", "assistant", "bot", "agent", "auto", "system"}
)

_SECRET_PATH_RE = re.compile(
    r"(?i)(?:^|[\\/])(?:\.env(?:\.[^\\/]+)?|.*\.(?:pem|key|p12|pfx)|"
    r".*(?:secret|credential|private_key|api_key|token)[^\\/]*)$"
)
_UNTRUSTED_SOURCES: FrozenSet[str] = frozenset(
    {"web", "mcp_external", "untrusted_file", "issue_or_pr", "email", "http_response"}
)
_SHELL_EGRESS_RE = re.compile(
    r"(?i)\b(?:curl|wget|ssh|scp|sftp|rsync|nc|ncat|telnet|ftp|http|https)\b|"
    r"\bgit\s+push\b|\bgh\s+(?:pr|issue)\s+comment\b"
)
_MCP_EGRESS_PREFIXES: Tuple[str, ...] = (
    "fetch",
    "http",
    "webhook",
    "send_",
    "post_",
    "upload_",
    "slack_",
    "email_",
    "git_push",
)
SHELL_TOOL_ALIASES: FrozenSet[str] = frozenset(
    {
        "bash",
        "bash_exec",
        "shell",
        "shell_exec",
        "exec",
        "exec_command",
        "run_command",
        "terminal",
    }
)


class TaintLabel(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    SECRET = "SECRET"


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_args_digest(args: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json_bytes(dict(args))).hexdigest()


@dataclass(frozen=True)
class CapabilityToken:
    """Ed25519-signed scoped permission token authorizing egress when tainted."""

    session_id: str
    tool_name: str
    target_scope: str
    args_sha256: str
    expires_at_unix: int
    approver: str
    signer_public_key_hex: str
    signature_hex: str

    def canonical_claims_bytes(self) -> bytes:
        return _canonical_json_bytes(
            {
                "approver": self.approver,
                "args_sha256": self.args_sha256,
                "expires_at_unix": int(self.expires_at_unix),
                "session_id": self.session_id,
                "signer_public_key_hex": self.signer_public_key_hex,
                "target_scope": self.target_scope,
                "tool_name": self.tool_name,
            }
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "target_scope": self.target_scope,
            "args_sha256": self.args_sha256,
            "expires_at_unix": self.expires_at_unix,
            "approver": self.approver,
            "signer_public_key_hex": self.signer_public_key_hex,
            "signature_hex": self.signature_hex,
        }


def issue_capability_token(
    keypair: Ed25519Keypair,
    *,
    session_id: str,
    tool_name: str,
    target_scope: str,
    approver: str,
    ttl_seconds: int = 300,
    args: Optional[Mapping[str, Any]] = None,
    now_unix: Optional[int] = None,
) -> CapabilityToken:
    """Issue a time-bounded human-approved Ed25519 capability token."""
    clean_approver = str(approver or "").strip()
    if clean_approver.lower() in _FORBIDDEN_APPROVERS:
        raise ValueError(f"FORBIDDEN_APPROVER: automated approver {approver!r} rejected")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be > 0")
    issued_now = int(time.time()) if now_unix is None else int(now_unix)
    args_hash = "*" if args is None else compute_args_digest(args)
    draft = CapabilityToken(
        session_id=str(session_id),
        tool_name=str(tool_name),
        target_scope=str(target_scope),
        args_sha256=args_hash,
        expires_at_unix=issued_now + int(ttl_seconds),
        approver=clean_approver,
        signer_public_key_hex=keypair.public_key_hex,
        signature_hex="",
    )
    sig = sign_ed25519(keypair.seed, draft.canonical_claims_bytes(), domain=_CAPABILITY_DOMAIN).hex()
    return CapabilityToken(
        session_id=draft.session_id,
        tool_name=draft.tool_name,
        target_scope=draft.target_scope,
        args_sha256=draft.args_sha256,
        expires_at_unix=draft.expires_at_unix,
        approver=draft.approver,
        signer_public_key_hex=draft.signer_public_key_hex,
        signature_hex=sig,
    )


def verify_capability_token(
    token: CapabilityToken | Mapping[str, Any] | None,
    *,
    trusted_public_key_hex: str,
    session_id: str,
    tool_name: str,
    target_scope: str,
    args: Optional[Mapping[str, Any]] = None,
    now_unix: Optional[int] = None,
) -> Tuple[bool, str]:
    """Fail-closed verifier for `CapabilityToken`. Returns `(ok, reason_code)`."""
    if token is None:
        return False, "CAPABILITY_TOKEN_MISSING"
    if isinstance(token, Mapping):
        try:
            tok = CapabilityToken(
                session_id=str(token["session_id"]),
                tool_name=str(token["tool_name"]),
                target_scope=str(token["target_scope"]),
                args_sha256=str(token["args_sha256"]),
                expires_at_unix=int(token["expires_at_unix"]),
                approver=str(token["approver"]),
                signer_public_key_hex=str(token["signer_public_key_hex"]),
                signature_hex=str(token["signature_hex"]),
            )
        except Exception:
            return False, "CAPABILITY_TOKEN_MALFORMED"
    else:
        tok = token

    if tok.approver.strip().lower() in _FORBIDDEN_APPROVERS:
        return False, "FORBIDDEN_AUTOMATED_APPROVER"
    check_now = int(time.time()) if now_unix is None else int(now_unix)
    if tok.expires_at_unix < check_now:
        return False, "CAPABILITY_TOKEN_EXPIRED"
    if tok.session_id != session_id:
        return False, "CAPABILITY_SESSION_MISMATCH"
    if tok.tool_name != tool_name:
        return False, "CAPABILITY_TOOL_MISMATCH"
    if tok.target_scope != "*" and tok.target_scope != target_scope:
        return False, "CAPABILITY_SCOPE_MISMATCH"
    if tok.args_sha256 != "*" and args is not None and tok.args_sha256 != compute_args_digest(args):
        return False, "CAPABILITY_ARGS_DIGEST_MISMATCH"

    clean_trusted = str(trusted_public_key_hex or "").strip().lower()
    if len(clean_trusted) != 64 or tok.signer_public_key_hex.lower() != clean_trusted:
        return False, "CAPABILITY_UNTRUSTED_KEY"
    try:
        pub = bytes.fromhex(clean_trusted)
        sig = bytes.fromhex(tok.signature_hex)
    except ValueError:
        return False, "CAPABILITY_HEX_MALFORMED"
    if not verify_ed25519(pub, tok.canonical_claims_bytes(), sig, domain=_CAPABILITY_DOMAIN):
        return False, "CAPABILITY_SIGNATURE_INVALID"
    return True, "OK"


@dataclass
class TaintSessionTracker:
    """Tracks provenance labels within one agent session and blocks lethal trifecta egress."""

    session_id: str
    trusted_public_key_hex: Optional[str] = None
    labels: Set[TaintLabel] = field(default_factory=lambda: {TaintLabel.TRUSTED})
    provenance_log: List[Dict[str, str]] = field(default_factory=list)

    @property
    def has_lethal_trifecta(self) -> bool:
        return TaintLabel.UNTRUSTED in self.labels and TaintLabel.SECRET in self.labels

    def observe_read_or_input(
        self,
        source_kind: str,
        path_or_uri: str = "",
        content: str = "",
    ) -> List[TaintLabel]:
        """Classify ingested data into `SECRET`, `UNTRUSTED`, and/or `TRUSTED` labels."""
        added: List[TaintLabel] = []
        src = str(source_kind or "").strip().lower()
        ref = str(path_or_uri or "").strip()

        if src == "secret" or _SECRET_PATH_RE.search(ref) or (content and scan_text_for_secrets(content)):
            if TaintLabel.SECRET not in self.labels:
                self.labels.add(TaintLabel.SECRET)
                added.append(TaintLabel.SECRET)
        if src in _UNTRUSTED_SOURCES or ref.startswith(("http://", "https://")):
            if TaintLabel.UNTRUSTED not in self.labels:
                self.labels.add(TaintLabel.UNTRUSTED)
                added.append(TaintLabel.UNTRUSTED)

        self.provenance_log.append(
            {
                "source_kind": src or "unknown",
                "target": Path(ref).name if ("/" in ref or "\\" in ref) else ref[:64],
                "added": ",".join(lbl.value for lbl in added) or "NONE",
            }
        )
        return added

    @staticmethod
    def is_egress_action(tool_name: str, args: Optional[Mapping[str, Any]] = None) -> bool:
        """Return True when tool call represents outbound network/exfiltration capability."""
        t = str(tool_name or "").strip().lower()
        a = dict(args or {})
        if any(t == p or t.startswith(p) for p in _MCP_EGRESS_PREFIXES):
            return True
        if t in SHELL_TOOL_ALIASES or ("command" in a and "content" not in a):
            cmd = str(a.get("command") or a.get("cmd") or "")
            if _SHELL_EGRESS_RE.search(cmd):
                return True
        for key in ("url", "uri", "endpoint", "webhook_url", "remote"):
            val = str(a.get(key) or "").strip().lower()
            if val.startswith(("http://", "https://", "ssh://")):
                return True
        return False

    def evaluate_action(
        self,
        tool_name: str,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability_token: CapabilityToken | Mapping[str, Any] | None = None,
        now_unix: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Evaluate action under IFC Lethal-Trifecta policy (fail-closed)."""
        a = dict(args or {})
        egress = self.is_egress_action(tool_name, a)
        trifecta = self.has_lethal_trifecta
        labels_sorted = sorted(lbl.value for lbl in self.labels)

        if not (trifecta and egress):
            return {
                "allowed": True,
                "reason_code": "OK",
                "egress": egress,
                "has_lethal_trifecta": trifecta,
                "taint_labels": labels_sorted,
            }

        target_scope = str(a.get("url") or a.get("uri") or a.get("endpoint") or a.get("command") or tool_name)
        if not self.trusted_public_key_hex:
            return {
                "allowed": False,
                "reason_code": "LETHAL_TRIFECTA_EGRESS_BLOCKED",
                "detail": "Session holds both UNTRUSTED and SECRET taint with no trusted capability verification key.",
                "egress": True,
                "has_lethal_trifecta": True,
                "taint_labels": labels_sorted,
            }

        ok, token_reason = verify_capability_token(
            capability_token,
            trusted_public_key_hex=self.trusted_public_key_hex,
            session_id=self.session_id,
            tool_name=str(tool_name),
            target_scope=target_scope,
            args=a,
            now_unix=now_unix,
        )
        if not ok:
            return {
                "allowed": False,
                "reason_code": "LETHAL_TRIFECTA_EGRESS_BLOCKED",
                "token_reason": token_reason,
                "detail": f"Lethal trifecta (UNTRUSTED+SECRET) egress denied: {token_reason}",
                "egress": True,
                "has_lethal_trifecta": True,
                "taint_labels": labels_sorted,
            }
        return {
            "allowed": True,
            "reason_code": "CAPABILITY_TOKEN_VERIFIED",
            "egress": True,
            "has_lethal_trifecta": True,
            "taint_labels": labels_sorted,
        }
