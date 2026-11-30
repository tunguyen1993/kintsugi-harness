"""Kintsugi v4.0 JSON-RPC Stdio MCP Gate Proxy (`kintsugi.gate_mcp`).

Sits between an AI coding agent and any upstream/downstream MCP server, enforcing:
  1. Tool allowlist / denylist
  2. `evaluate_claude_pre_tool_payload` static + shell guardrails
  3. `TaintSessionTracker` Lethal-Trifecta egress blocking
  4. Outbound DLP scrubbing (`outbound_dlp`) on tool arguments & downstream tool responses
  5. Hash-chained Ed25519 `SignedActionReceipt` logging for every `tools/call`
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, Mapping, Optional, Sequence, Tuple

from kintsugi.hooks import evaluate_claude_pre_tool_payload
from kintsugi.models import GoldenScar, Severity
from kintsugi.outbound_dlp import scan_text_for_secrets, scrub_sensitive_text
from kintsugi.runtime.action_receipts import ActionReceiptJournal, compute_policy_digest
from kintsugi.taint_ifc import SHELL_TOOL_ALIASES, CapabilityToken, TaintSessionTracker

_MAX_MCP_FRAME_BYTES = 16 * 1024 * 1024


def _canonical_digest(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class McpStdioGateProxy:
    """In-memory and live stdio JSON-RPC proxy enforcing Kintsugi v4.0 Gate policy."""

    def __init__(
        self,
        scars: Sequence[GoldenScar],
        *,
        session_id: str = "mcp-gate-session",
        workspace_root: Optional[Path | str] = None,
        allowed_tools: Optional[Iterable[str]] = None,
        denied_tools: Optional[Iterable[str]] = None,
        block_threshold: Severity = Severity.HIGH,
        taint_tracker: Optional[TaintSessionTracker] = None,
        journal: Optional[ActionReceiptJournal] = None,
        enforcement_mode: str = "advisory",
    ) -> None:
        self.scars = list(scars)
        self.policy_digest = compute_policy_digest(self.scars)
        self.session_id = session_id
        self.workspace_root = Path(workspace_root) if workspace_root is not None else None
        self.allowed_tools: Optional[FrozenSet[str]] = (
            frozenset(str(t) for t in allowed_tools) if allowed_tools is not None else None
        )
        self.denied_tools: FrozenSet[str] = frozenset(str(t) for t in (denied_tools or ()))
        self.block_threshold = block_threshold
        self.taint_tracker = taint_tracker or TaintSessionTracker(session_id=session_id)
        self.journal = journal
        self.enforcement_mode = enforcement_mode
        self._op_counter = 0

    def _next_op_id(self) -> str:
        self._op_counter += 1
        return f"{self.session_id}-mcp-{self._op_counter:06d}"

    def _deny_rpc(self, msg_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": code,
                "message": message,
                "data": data or {},
            },
        }

    def _record_receipt(
        self,
        *,
        tool_name: str,
        args: Mapping[str, Any],
        decision: str,
        rule_ids: Sequence[str],
        replay_text: str,
    ) -> None:
        if self.journal is None:
            return
        scrubbed_text, _ = scrub_sensitive_text(replay_text or "")
        self.journal.append(
            operation_id=self._next_op_id(),
            principal=f"mcp:{self.session_id}",
            action_type="mcp.tools.call",
            tool_name=tool_name,
            normalized_args_sha256=_canonical_digest(dict(args)),
            policy_digest=self.policy_digest,
            enforcement_mode=self.enforcement_mode,
            sandbox_backend="mcp-stdio-gate",
            decision=decision,
            rule_ids=rule_ids,
            taint_labels=sorted(lbl.value for lbl in self.taint_tracker.labels),
            replay_input={
                "command": scrubbed_text[:4096],
                "language": "shell",
                "file_path": f"<mcp:{tool_name}>",
            },
        )

    def evaluate_jsonrpc_request(
        self,
        message: Mapping[str, Any],
        *,
        capability_token: CapabilityToken | Mapping[str, Any] | None = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Evaluate an outbound client -> MCP server JSON-RPC request.

        Returns `(True, None)` to forward upstream, or `(False, jsonrpc_error_response)` on deny.
        """
        method = str(message.get("method") or "")
        msg_id = message.get("id")
        if method != "tools/call":
            return True, None

        params = message.get("params")
        if not isinstance(params, Mapping):
            self._record_receipt(
                tool_name="<invalid>",
                args={},
                decision="DENY",
                rule_ids=("KS-MCP-MALFORMED",),
                replay_text="",
            )
            return False, self._deny_rpc(msg_id, -32602, "Kintsugi MCP Gate: tools/call params must be an object.")

        tool_name = str(params.get("name") or "").strip()
        raw_args = params.get("arguments")
        args: Dict[str, Any] = dict(raw_args) if isinstance(raw_args, Mapping) else {}

        if tool_name in self.denied_tools or (
            self.allowed_tools is not None and tool_name not in self.allowed_tools
        ):
            self._record_receipt(
                tool_name=tool_name,
                args=args,
                decision="DENY",
                rule_ids=("KS-MCP-ALLOWLIST",),
                replay_text=json.dumps(args, sort_keys=True),
            )
            return False, self._deny_rpc(
                msg_id,
                -32003,
                f"Kintsugi MCP Gate denied tool {tool_name!r}: not permitted by allowlist/denylist.",
                {"rule": "KS-MCP-ALLOWLIST", "tool_name": tool_name},
            )

        # Observe file reads / web inputs before evaluating egress
        target_ref = str(args.get("path") or args.get("file_path") or args.get("url") or args.get("uri") or "")
        if target_ref:
            src_kind = "web" if target_ref.startswith(("http://", "https://")) else "tool_arg"
            self.taint_tracker.observe_read_or_input(src_kind, target_ref)

        # DLP scan on outbound arguments
        args_blob = json.dumps(args, ensure_ascii=False, sort_keys=True)
        arg_leaks = scan_text_for_secrets(args_blob)
        if arg_leaks:
            self._record_receipt(
                tool_name=tool_name,
                args=args,
                decision="DENY",
                rule_ids=("KS-MCP-DLP-EGRESS",),
                replay_text=args_blob,
            )
            return False, self._deny_rpc(
                msg_id,
                -32003,
                "Kintsugi MCP Gate blocked secret material in tools/call arguments.",
                {"rule": "KS-MCP-DLP-EGRESS", "leaks": len(arg_leaks)},
            )

        # Static + Shell AST guardrail check (normalize MCP shell aliases & command args consistently with IFC)
        norm_tool = "Bash" if (tool_name.lower() in SHELL_TOOL_ALIASES or ("command" in args and "content" not in args)) else tool_name
        hook_payload = {"tool_name": norm_tool, "tool_input": args}
        hook_res = evaluate_claude_pre_tool_payload(
            hook_payload,
            self.scars,
            block_threshold=self.block_threshold,
            trusted_workspace_root=self.workspace_root,
        )
        hook_out = hook_res.get("hookSpecificOutput", {})
        if hook_out.get("permissionDecision") == "deny":
            reason = str(hook_out.get("permissionDecisionReason") or "Blocked by Kintsugi PreToolUse policy")
            self._record_receipt(
                tool_name=tool_name,
                args=args,
                decision="DENY",
                rule_ids=("KS-MCP-PRETOOL",),
                replay_text=str(args.get("command") or args.get("content") or args_blob),
            )
            return False, self._deny_rpc(
                msg_id,
                -32003,
                reason,
                {"rule": "KS-MCP-PRETOOL"},
            )

        # IFC Lethal Trifecta check
        ifc_res = self.taint_tracker.evaluate_action(
            tool_name,
            args,
            capability_token=capability_token,
        )
        if not ifc_res["allowed"]:
            self._record_receipt(
                tool_name=tool_name,
                args=args,
                decision="DENY",
                rule_ids=("KS-IFC-TRIFECTA",),
                replay_text=args_blob,
            )
            return False, self._deny_rpc(
                msg_id,
                -32003,
                ifc_res.get("detail", "Blocked by IFC Lethal-Trifecta guard"),
                {"rule": "KS-IFC-TRIFECTA", "reason_code": ifc_res["reason_code"]},
            )

        self._record_receipt(
            tool_name=tool_name,
            args=args,
            decision="ALLOW",
            rule_ids=(),
            replay_text=str(args.get("command") or args.get("content") or ""),
        )
        return True, None

    def sanitize_jsonrpc_response(
        self,
        response: Dict[str, Any],
        *,
        source_kind: str = "mcp_external",
        source_name: str = "mcp_server",
    ) -> Dict[str, Any]:
        """Mark downstream MCP tool outputs with IFC taint and scrub leaked secrets via DLP."""
        raw_text = json.dumps(response, ensure_ascii=False)
        self.taint_tracker.observe_read_or_input(source_kind, source_name, raw_text)
        scrubbed = _scrub_json_value(response)
        return scrubbed  # type: ignore[return-value]

    def run_stdio_proxy(self, server_cmd: Sequence[str], *, cwd: Optional[Path | str] = None) -> int:
        """Run blocking stdio JSON-RPC proxy wrapping `server_cmd` (supports Content-Length & NDJSON)."""
        if not server_cmd:
            raise ValueError("server_cmd must be non-empty")
        proc = subprocess.Popen(
            list(server_cmd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            cwd=str(cwd) if cwd else None,
            bufsize=0,
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            while True:
                msg, framed, parse_err = _read_mcp_message(sys.stdin.buffer)
                if parse_err:
                    err_resp = self._deny_rpc(None, -32700, "Kintsugi MCP Gate: Invalid JSON")
                    _write_mcp_message(sys.stdout.buffer, err_resp, framed=framed)
                    continue
                if msg is None:
                    break
                allowed, deny_resp = self.evaluate_jsonrpc_request(msg)
                if not allowed and deny_resp is not None:
                    _write_mcp_message(sys.stdout.buffer, deny_resp, framed=framed)
                    continue
                _write_mcp_message(proc.stdin, msg, framed=framed)
                req_id = msg.get("id")
                if req_id is not None:
                    while True:
                        resp_obj, _, resp_err = _read_mcp_message(proc.stdout)
                        if resp_err:
                            _write_mcp_message(
                                sys.stdout.buffer,
                                self._deny_rpc(req_id, -32603, "Kintsugi MCP Gate: Upstream invalid JSON"),
                                framed=framed,
                            )
                            break
                        if resp_obj is None:
                            return int(proc.returncode or 0)
                        clean_resp = self.sanitize_jsonrpc_response(resp_obj)
                        _write_mcp_message(sys.stdout.buffer, clean_resp, framed=framed)
                        if resp_obj.get("id") == req_id:
                            break
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
        return int(proc.returncode or 0)


def _read_exact(stream: Any, length: int) -> Optional[bytes]:
    """Read exactly `length` bytes from unbuffered or pipe stream, tolerating short reads."""
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_mcp_message(stream: Any) -> Tuple[Optional[Dict[str, Any]], bool, bool]:
    """Read one JSON-RPC message (either `Content-Length` framed or NDJSON).

    Returns `(message_dict_or_None, was_content_length_framed, had_parse_error)`.
    """
    while True:
        line = stream.readline()
        if not line:
            return None, False, False
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return None, True, True
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            if length <= 0 or length > _MAX_MCP_FRAME_BYTES:
                return None, True, True
            body = _read_exact(stream, length)
            if body is None or len(body) != length:
                return None, True, True
            try:
                obj = json.loads(body.decode("utf-8", errors="replace"))
            except Exception:
                return None, True, True
            return (obj if isinstance(obj, dict) else None), True, not isinstance(obj, dict)
        try:
            obj = json.loads(stripped.decode("utf-8", errors="replace"))
        except Exception:
            return None, False, True
        return (obj if isinstance(obj, dict) else None), False, not isinstance(obj, dict)


def _write_mcp_message(stream: Any, payload: Mapping[str, Any], *, framed: bool) -> None:
    raw = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
    if framed:
        hdr = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(hdr + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def _scrub_json_value(val: Any) -> Any:
    if isinstance(val, str):
        clean, _ = scrub_sensitive_text(val)
        return clean
    if isinstance(val, list):
        return [_scrub_json_value(v) for v in val]
    if isinstance(val, dict):
        return {k: _scrub_json_value(v) for k, v in val.items()}
    return val
