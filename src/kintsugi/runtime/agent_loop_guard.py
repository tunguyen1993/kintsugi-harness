"""Deterministic long-horizon agent-loop runtime guards (`kintsugi.runtime.agent_loop_guard`).

Battle-tested primitives extracted from long-horizon physical-engineering evaluations
(Kintsugi-PLE v2.8) for reuse across any multi-turn LLM tool-calling harness:

  1. Strictly converging middle truncation & cache-preserving compaction hysteresis
     (`compact_text_middle`, `CompactionHysteresis`, `compact_anthropic_history`,
     `compact_openai_history`) — guarantees `len(out) <= keep_chars` and 1-pass
     convergence (preventing unbounded HTTP-400 reactive compaction loops) while
     maintaining an 8-turn cooldown to preserve provider prompt caches.
  2. Open-weight leaked `<tool_call>` markup & premature-exit recovery
     (`has_leaked_tool_call`, `is_premature_exit`, `build_leaked_tool_recovery_prompt`).
  3. Read/write tool execution-order barrier (`partition_tool_execution_batches`) —
     runs contiguous read-only calls concurrently while strictly serializing mutating,
     shell, and external MCP calls in emission order.
  4. Monotonic session failure scar ledger & 2-Strike Pivot detection
     (`RuntimeScar`, `SessionRuntimeScarLedger`) — handles negative exit codes,
     timeouts, explicit `is_error` signals, and eviction without ID collisions.
  5. Explicit verifier outcome classification (`VerifierStatus`, `classify_verifier_verdict`)
     and strict UTF-8 text replacement (`strict_utf8_replace`) to prevent silent binary
     or legacy-encoding corruption.
"""

from __future__ import annotations

import dataclasses
from enum import Enum
import hashlib
import json
import re
from typing import Any, Callable, FrozenSet, List, Optional, Sequence, Tuple, TypeVar

from kintsugi.compressor import estimate_tokens as _estimate_tokens
from kintsugi.paranoid_core import sanitize_untrusted_text as _sanitize_text

T = TypeVar("T")

ERROR_PATTERNS = re.compile(
    r"(?:exit code -?[1-9]\d*|traceback \(most recent call last\)|"
    r"\berror:|filenotfounderror|modulenotfounderror|syntaxerror|"
    r"assertionerror|valueerror|keyerror|timed[_\s]out|permission denied)",
    re.IGNORECASE,
)

PREMATURE_EXIT_RE = re.compile(
    r"\b(now i will|let me|next i(?:'ll| will)|i(?:'ll| will) now|going to fix|"
    r"let's fix|proceeding to|building now|re-running)\b",
    re.IGNORECASE,
)

LEAKED_TOOL_CALL_RE = re.compile(
    r"<tool_call\b|</tool_call>|<arg_key>|<arg_value>|<function=",
    re.IGNORECASE,
)

DEFAULT_READ_ONLY_TOOLS: FrozenSet[str] = frozenset(
    {"read_file", "inspect_image", "list_dir", "grep_search", "find_by_name"}
)


class VerifierStatus(str, Enum):
    """Explicit classification of an independent verifier stage reply."""

    PASS = "PASS"
    DEFECTS = "DEFECTS"
    INCOMPLETE_EMPTY = "INCOMPLETE_EMPTY"
    DEFECTS_SKIPPED_BUDGET = "DEFECTS_SKIPPED_BUDGET"


def classify_verifier_verdict(verdict: str, *, has_remediation_budget: bool) -> VerifierStatus:
    """Distinguishes PASS from empty/transport failures and budget-capped defects."""
    cleaned = (verdict or "").strip("*_`# \r\n\t.").upper()
    if cleaned == "PASS":
        return VerifierStatus.PASS
    if not cleaned:
        return VerifierStatus.INCOMPLETE_EMPTY
    if not has_remediation_budget:
        return VerifierStatus.DEFECTS_SKIPPED_BUDGET
    return VerifierStatus.DEFECTS


def has_leaked_tool_call(text: str) -> bool:
    """Detects raw XML/text tool-call markup leaked into assistant message content."""
    return bool(text and LEAKED_TOOL_CALL_RE.search(text))


def is_premature_exit(
    text: str,
    *,
    set_final: bool,
    wrapping_up: bool,
    turn: int,
    short_budget: bool,
) -> bool:
    """Detects leaked tool markup or incomplete mid-task progress notes emitted without tool calls."""
    if has_leaked_tool_call(text) and not wrapping_up:
        return True
    if wrapping_up or not set_final or short_budget:
        return False
    stripped = (text or "").strip()
    if not stripped:
        return True
    if len(stripped) < 280 and PREMATURE_EXIT_RE.search(stripped):
        return True
    if turn > 0 and len(stripped) < 180 and not stripped.lower().startswith("done"):
        return True
    return False


def build_leaked_tool_recovery_prompt() -> str:
    """Deterministic recovery nudge when an open-weight model leaks `<tool_call>` text."""
    return (
        "PROTOCOL ERROR: Your previous reply emitted raw text `<tool_call>` markup instead of "
        "a structured function call, so NOTHING was executed on disk. Do NOT emit XML/text "
        "`<tool_call>` tags and do NOT embed huge scripts in a single bash heredoc. Write "
        "modular files (<= 8 KB each) via structured file-write tool calls, then execute them "
        "via concise shell commands."
    )


def build_packaging_countdown_prompt(remaining_turns: int) -> str:
    """Early packaging countdown injected before a stage reaches its turn ceiling."""
    return (
        f"[TURN BUDGET WARNING] You have {int(remaining_turns)} turns remaining before this stage "
        "forces a final wrap-up. Stop exploratory reading/tweaking NOW and IMMEDIATELY write, "
        "build, package, and verify every required deliverable file on disk at its exact path."
    )


def partition_tool_execution_batches(
    calls: Sequence[T],
    name_fn: Callable[[T], str],
    *,
    read_only_tools: FrozenSet[str] = DEFAULT_READ_ONLY_TOOLS,
) -> List[Tuple[bool, List[T]]]:
    """Partitions ordered tool calls into `(is_parallel_batch, items)` barrier slices.

    Contiguous pure read-only calls are grouped into `(True, [...])` for safe concurrent
    execution. Any mutating, shell, or unknown/MCP call forms an individual `(False, [item])`
    sequential barrier preserving exact emission order (preventing `write_file` + `bash` races).
    """
    batches: List[Tuple[bool, List[T]]] = []
    idx = 0
    total = len(calls)
    while idx < total:
        if name_fn(calls[idx]) in read_only_tools:
            group: List[T] = []
            while idx < total and name_fn(calls[idx]) in read_only_tools:
                group.append(calls[idx])
                idx += 1
            batches.append((True, group))
        else:
            batches.append((False, [calls[idx]]))
            idx += 1
    return batches


def strict_utf8_replace(
    raw_bytes: bytes,
    old_text: str,
    new_text: str,
    *,
    replace_all: bool = False,
) -> Tuple[bytes, int]:
    """Performs an exact UTF-8 string replacement, refusing non-UTF-8/binary inputs cleanly."""
    if not old_text:
        raise ValueError("old_text must not be empty")
    try:
        current = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"file is not valid UTF-8 ({exc}); refusing text edit to prevent byte corruption"
        ) from exc
    count = current.count(old_text)
    if count == 0:
        raise KeyError("old_text not found")
    if count > 1 and not replace_all:
        raise ValueError(
            f"old_text appears {count} times; provide more surrounding context or set replace_all=True"
        )
    updated = current.replace(old_text, new_text) if replace_all else current.replace(old_text, new_text, 1)
    return updated.encode("utf-8"), (count if replace_all else 1)


@dataclasses.dataclass
class RuntimeScar:
    """A structured failure scar recorded during a live agent session."""

    scar_id: str
    tool_name: str
    signature: str
    summary: str
    occurrences: int = 1

    def to_kml_line(self) -> str:
        return (
            f"@SCAR[{self.scar_id}|tool={self.tool_name}|n={self.occurrences}] "
            f"{self.summary}"
        )


class SessionRuntimeScarLedger:
    """Tracks monotonic session failure scars and triggers deterministic 2-Strike Pivot guidance."""

    def __init__(self, max_scars: int = 24) -> None:
        self._max_scars = max(1, int(max_scars))
        self._scars: dict[str, RuntimeScar] = {}
        self._order: list[str] = []
        self._next_id: int = 0
        self._consecutive_sig: str = ""
        self._consecutive_count: int = 0
        self.total_tool_calls: int = 0
        self.total_tool_errors: int = 0
        self.pivots_triggered: int = 0

    @staticmethod
    def _extract_error_line(result_text: str) -> str:
        lines = [ln.strip() for ln in result_text.splitlines() if ln.strip()]
        for ln in reversed(lines[-20:]):
            if ERROR_PATTERNS.search(ln):
                return _sanitize_text(ln, max_len=160)
        return _sanitize_text(lines[0] if lines else "unknown failure", max_len=160)

    def _signature(self, tool_name: str, args: dict[str, Any], result_text: str) -> str:
        if tool_name == "bash":
            cmd = str(args.get("command", "")).strip()
            target = (cmd.splitlines()[0] if cmd else "")[:80]
        elif "path" in args:
            target = str(args.get("path", ""))[:120]
        else:
            target = json.dumps(args, sort_keys=True, default=str)[:80]
        err_line = self._extract_error_line(result_text)
        raw = f"{tool_name}|{target}|{err_line}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12]

    @staticmethod
    def is_failure(tool_name: str, result_text: str) -> bool:
        if result_text.startswith("error:"):
            return True
        if tool_name == "bash":
            first = result_text.splitlines()[0] if result_text else ""
            if "(TIMED OUT)" in first:
                return True
            m = re.match(r"exit code (-?\d+)", first)
            if m and int(m.group(1)) != 0:
                return True
        return False

    def observe(
        self,
        tool_name: str,
        args: dict[str, Any],
        result_text: str,
        *,
        is_error: Optional[bool] = None,
    ) -> Optional[str]:
        """Records one tool execution and returns a 2-Strike Pivot directive if triggered."""
        self.total_tool_calls += 1
        failed = bool(is_error) if is_error is not None else self.is_failure(tool_name, result_text)
        if not failed:
            self._consecutive_sig = ""
            self._consecutive_count = 0
            return None

        self.total_tool_errors += 1
        sig = self._signature(tool_name, args, result_text)
        err_summary = self._extract_error_line(result_text)

        if sig in self._scars:
            self._scars[sig].occurrences += 1
            self._scars[sig].summary = err_summary
        else:
            self._next_id += 1
            scar_id = f"RS-{self._next_id:02d}"
            self._scars[sig] = RuntimeScar(
                scar_id=scar_id,
                tool_name=tool_name,
                signature=sig,
                summary=err_summary,
                occurrences=1,
            )
            self._order.append(sig)
            if len(self._order) > self._max_scars:
                evicted = self._order.pop(0)
                self._scars.pop(evicted, None)

        if sig == self._consecutive_sig:
            self._consecutive_count += 1
        else:
            self._consecutive_sig = sig
            self._consecutive_count = 1

        scar = self._scars[sig]
        if self._consecutive_count >= 2 or scar.occurrences >= 3:
            self.pivots_triggered += 1
            return (
                f"\n\n[KINTSUGI_2STRIKE_PIVOT | {scar.scar_id} | repeat={scar.occurrences}] "
                f"This exact failure pattern ({tool_name}: {err_summary}) has occurred "
                f"{scar.occurrences} times. Do NOT repeat the same command or assumption. "
                "Diagnose the root cause and pivot to a different approach."
            )
        return None

    def render_brief(self, max_items: int = 8) -> str:
        if not self._order:
            return ""
        recent = [self._scars[s].to_kml_line() for s in self._order[-max_items:]]
        return "## Kintsugi Runtime Scars (Avoid Repeating)\n" + "\n".join(recent)


class CompactionHysteresis:
    """Cache-preserving cooldown controller for proactive & bounded reactive context compaction."""

    def __init__(
        self,
        *,
        token_threshold: int = 85_000,
        cooldown_turns: int = 8,
        max_reactive_per_request: int = 2,
    ) -> None:
        self.token_threshold = max(1_000, int(token_threshold))
        self.cooldown_turns = max(1, int(cooldown_turns))
        self.max_reactive_per_request = max(1, int(max_reactive_per_request))
        self._last_compact_turn: int = -self.cooldown_turns

    def should_proactive_compact(self, turn: int, estimated_tokens: int) -> bool:
        return (
            turn - self._last_compact_turn >= self.cooldown_turns
            and estimated_tokens > self.token_threshold
        )

    def record_compaction(self, turn: int) -> None:
        self._last_compact_turn = turn


def estimate_message_tokens(messages: Sequence[dict[str, Any]]) -> int:
    """Fast deterministic token estimate across Anthropic or OpenAI message lists (incl. reasoning_content)."""
    total = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total += _estimate_tokens(content)
        elif isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    total += _estimate_tokens(str(block))
                    continue
                btype = block.get("type", "")
                if btype in ("image", "image_url"):
                    total += 1600
                elif btype == "tool_result":
                    sub = block.get("content")
                    if isinstance(sub, str):
                        total += _estimate_tokens(sub)
                    elif isinstance(sub, list):
                        for sb in sub:
                            if isinstance(sb, dict) and sb.get("type") == "image":
                                total += 1600
                            else:
                                total += _estimate_tokens(str(sb))
                elif btype in ("text", "thinking"):
                    total += _estimate_tokens(str(block.get("text") or block.get("thinking") or ""))
                else:
                    total += _estimate_tokens(json.dumps(block, default=str))
        if msg.get("reasoning_content"):
            total += _estimate_tokens(str(msg["reasoning_content"]))
        if msg.get("tool_calls"):
            total += _estimate_tokens(json.dumps(msg["tool_calls"], default=str))
    return total


def compact_text_middle(text: str, keep_chars: int) -> str:
    """Middle-truncates verbose text with strict `len(out) <= keep_chars` and 1-pass convergence."""
    if len(text) <= keep_chars:
        return text
    if keep_chars < 120:
        return text[:keep_chars]
    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:8]
    probe_marker = f"\n[... Kintsugi compacted {len(text)} chars (sha256:{digest}) ...]\n"
    usable = keep_chars - len(probe_marker)
    if usable < 24:
        return text[:keep_chars]
    head = usable // 2
    tail = usable - head
    omitted = len(text) - (head + tail)
    marker = f"\n[... Kintsugi compacted {omitted} chars (sha256:{digest}) ...]\n"
    return f"{text[:head]}{marker}{text[-tail:]}"[:keep_chars]


def compact_anthropic_history(
    messages: list[dict[str, Any]],
    keep_recent_messages: int = 12,
    target_tool_chars: int = 1200,
    aggressive: bool = False,
) -> bool:
    """Compacts older Anthropic `tool_result` blocks while preserving strict `tool_use` pairing."""
    cutoff = max(1, len(messages) - keep_recent_messages)
    changed = False
    limit = 400 if aggressive else target_tool_chars

    for idx in range(1, cutoff):
        msg = messages[idx]
        if msg.get("role") != "user":
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict) or block.get("type") != "tool_result":
                continue
            sub = block.get("content")
            if isinstance(sub, str) and len(sub) > limit:
                block["content"] = compact_text_middle(sub, limit)
                changed = True
            elif isinstance(sub, list):
                new_sub = []
                sub_changed = False
                for sb in sub:
                    if isinstance(sb, dict) and sb.get("type") == "image":
                        new_sub.append(
                            {"type": "text", "text": "[Kintsugi compacted earlier inspected image]"}
                        )
                        sub_changed = True
                    elif isinstance(sb, dict) and sb.get("type") == "text" and len(str(sb.get("text", ""))) > limit:
                        new_sub.append(
                            {"type": "text", "text": compact_text_middle(str(sb["text"]), limit)}
                        )
                        sub_changed = True
                    else:
                        new_sub.append(sb)
                if sub_changed:
                    block["content"] = new_sub
                    changed = True
    return changed


def compact_openai_history(
    messages: list[dict[str, Any]],
    keep_recent_messages: int = 12,
    target_tool_chars: int = 1200,
    aggressive: bool = False,
) -> bool:
    """Compacts older OpenAI-compatible tool outputs & stale `reasoning_content` while keeping thought signatures."""
    cutoff = max(2, len(messages) - keep_recent_messages)
    changed = False
    limit = 400 if aggressive else target_tool_chars

    for idx in range(2, cutoff):
        msg = messages[idx]
        if msg.get("role") == "assistant" and msg.get("reasoning_content"):
            msg.pop("reasoning_content", None)
            changed = True
        if msg.get("role") == "tool":
            content = msg.get("content")
            if isinstance(content, str) and len(content) > limit:
                msg["content"] = compact_text_middle(content, limit)
                changed = True
        elif msg.get("role") == "user" and isinstance(msg.get("content"), list):
            new_parts = []
            part_changed = False
            for part in msg["content"]:
                if isinstance(part, dict) and part.get("type") == "image_url":
                    new_parts.append(
                        {"type": "text", "text": "[Kintsugi compacted earlier inspected image]"}
                    )
                    part_changed = True
                else:
                    new_parts.append(part)
            if part_changed:
                msg["content"] = new_parts
                changed = True
    return changed
