"""Streamlined runtime safety-block detection, scope guard, checkpoint-pause & review gate (`kintsugi.runtime.safety_block_guard`)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from kintsugi.capability.schemas import (
    assert_no_raw_secrets,
    canonical_json_dumps,
    sha256_digest,
    validate_safe_text,
)
from kintsugi.outbound_dlp import scan_text_for_secrets, scrub_sensitive_text
from kintsugi.runtime.run_state import (
    TERMINAL_RUN_STATUSES,
    CheckpointManager,
    InvalidStateTransitionError,
    ReconciliationRequiredError,
    RunStatus,
)
from kintsugi.runtime.trace_store import (
    TraceStore,
    assert_no_symlink_components,
    read_regular_text_nofollow,
    redact_trace_text,
    redact_trace_value,
    resolve_confined_dir,
    run_flock,
    utc_now_iso,
    validate_safe_run_id,
)
from kintsugi.shield import (
    assert_not_symlink,
    atomic_write_json,
    atomic_write_text,
    resolve_safe_child_path,
    scan_artifact_egress,
)

DEFAULT_SAFETY_INCIDENTS_REL_PATH = ".kintsugi/safety_incidents"
SCHEMA_SAFETY_BLOCK_INCIDENT = "SafetyBlockIncident/1"
SCHEMA_FALSE_POSITIVE_REPORT = "FalsePositiveIncidentReport/1"
MAX_DETECT_SCAN_CHARS = 16384
MAX_PROVENANCE_ITEMS = 64

ALLOWED_PROVENANCE_SOURCE_TYPES = frozenset(
    {"user_prompt", "workspace_file", "tool_output", "system_policy", "external_doc", "runtime_checkpoint"}
)
DISALLOWED_AUTOMATED_REVIEWERS = frozenset({"", "auto", "agent", "bot", "system", "self"})
_SHA256_PREFIX_RE = re.compile(r"^[0-9a-f]{8,64}$")
_GEMINI_BLOCK_REASONS = frozenset({"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY", "OTHER"})
_GEMINI_FINISH_REASONS = frozenset({"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY", "RECITATION"})
_ERROR_POLICY_CODES = frozenset({"content_filter", "content_policy_violation"})


class SafetyBlockProvider(str, Enum):
    """Supported model provider classifications for safety-block signals."""

    GEMINI = "GEMINI"
    OPENAI = "OPENAI"
    ANTHROPIC = "ANTHROPIC"
    GENERIC = "GENERIC"


class ReviewDecision(str, Enum):
    """Explicit human review outcomes for a safety-paused run."""

    RESUME = "RESUME"
    DEFER = "DEFER"
    ABORT = "ABORT"


PROVIDER_FEEDBACK_URLS: Dict[str, str] = {
    SafetyBlockProvider.GEMINI.value: "https://aistudio.google.com/docs/troubleshooting#file-bug",
    SafetyBlockProvider.OPENAI.value: "https://help.openai.com/",
    SafetyBlockProvider.ANTHROPIC.value: "https://support.anthropic.com/",
    SafetyBlockProvider.GENERIC.value: "",
}

_TEXT_SIGNATURES: Tuple[Tuple[str, Optional[SafetyBlockProvider], str, str], ...] = (
    ("this request was blocked by gemini's filters", SafetyBlockProvider.GEMINI, "GEMINI_FILTER_BLOCK", "blocked_by_gemini_filters_full"),
    ("blocked by gemini's filters", SafetyBlockProvider.GEMINI, "GEMINI_FILTER_BLOCK", "blocked_by_gemini_filters"),
    ("aistudio.google.com/docs/troubleshooting#file-bug", SafetyBlockProvider.GEMINI, "GEMINI_FILTER_BLOCK", "gemini_aistudio_troubleshooting_link"),
    ("content_policy_violation", SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_POLICY", "content_policy_violation"),
    ("violates our usage policies", SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_POLICY", "violates_usage_policies"),
    ("flagged by our content filter", SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_FILTER", "flagged_by_content_filter"),
    ('"finish_reason":"content_filter"', SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_FILTER", "finish_reason_content_filter"),
    ('"finish_reason": "content_filter"', SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_FILTER", "finish_reason_content_filter"),
    ("finish_reason='content_filter'", SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_FILTER", "finish_reason_content_filter"),
    ("output blocked by content filtering policy", SafetyBlockProvider.ANTHROPIC, "ANTHROPIC_CONTENT_FILTER", "output_blocked_content_filtering"),
    ('"stop_reason":"refusal"', SafetyBlockProvider.ANTHROPIC, "ANTHROPIC_REFUSAL", "stop_reason_refusal"),
    ('"stop_reason": "refusal"', SafetyBlockProvider.ANTHROPIC, "ANTHROPIC_REFUSAL", "stop_reason_refusal"),
    ("stop_reason='refusal'", SafetyBlockProvider.ANTHROPIC, "ANTHROPIC_REFUSAL", "stop_reason_refusal"),
    ("blocked by safety filters", None, "GENERIC_SAFETY_BLOCK", "blocked_by_safety_filters"),
    ("blocked by content filter", None, "GENERIC_SAFETY_BLOCK", "blocked_by_content_filter"),
    ("prohibited_content", None, "GENERIC_SAFETY_BLOCK", "prohibited_content"),
)


def _coerce_provider(value: Optional[str]) -> SafetyBlockProvider:
    if isinstance(value, SafetyBlockProvider):
        return value
    if isinstance(value, str):
        token = value.strip().upper()
        for member in SafetyBlockProvider:
            if member.value == token:
                return member
    return SafetyBlockProvider.GENERIC


def _coerce_review_decision(value: Union[ReviewDecision, str]) -> ReviewDecision:
    if isinstance(value, ReviewDecision):
        return value
    if isinstance(value, str):
        try:
            return ReviewDecision(value.strip().upper())
        except ValueError as exc:
            raise ValueError(f"INVALID_REVIEW_DECISION: {value!r}") from exc
    raise ValueError(f"INVALID_REVIEW_DECISION: {value!r}")


def _sanitize_egress_text(text: Any, *, max_len: int = 0) -> str:
    """Scrub secrets, private IPs, local paths, and Trojan Unicode for clean DLP egress."""
    raw = str(text or "")
    if not raw:
        return ""
    scrubbed, _ = scrub_sensitive_text(raw)
    return redact_trace_text(scrubbed, max_len=max_len)


def _sanitize_egress_value(value: Any, *, key_hint: str = "") -> Any:
    """Recursively redact sensitive keys/strings and scrub paths/IPs for persisted artifacts."""
    redacted = redact_trace_value(value, key_hint=key_hint)
    if isinstance(redacted, str):
        return _sanitize_egress_text(redacted)
    if isinstance(redacted, list):
        return [_sanitize_egress_value(item, key_hint=key_hint) for item in redacted]
    if isinstance(redacted, dict):
        out: Dict[str, Any] = {}
        for k, v in redacted.items():
            clean_k = _sanitize_egress_text(str(k), max_len=128)
            out[clean_k] = _sanitize_egress_value(v, key_hint=clean_k)
        return out
    return redacted


def _assert_clean_payload(serialized: str, *, context: str) -> None:
    """Fail closed if any secret, private IP, or workstation path survives redaction."""
    assert_no_raw_secrets(serialized, context=context)
    egress = scan_artifact_egress(serialized, context=context)
    if not egress.get("ok"):
        raise ValueError(f"SAFETY_ARTIFACT_SECRET_LEAK_BLOCKED:{egress.get('findings', [])[:1]}")
    dlp_findings = scan_text_for_secrets(serialized)
    if dlp_findings:
        raise ValueError(f"SAFETY_ARTIFACT_DLP_BLOCKED:{dlp_findings[:1]}")


@dataclass(frozen=True)
class ScopeValidationResult:
    """Validation verdict for an explicit `TaskScopeContract`."""

    ok: bool
    reasons: Tuple[str, ...]
    scope_digest: str

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "reasons": list(self.reasons), "scope_digest": self.scope_digest}


@dataclass(frozen=True)
class TaskScopeContract:
    """Explicit authorization and scope metadata attached to a bounded task."""

    task_id: str
    purpose: str
    authorized: bool
    authorization_ref: str = ""
    environment: str = "isolated_lab"
    allowed_targets: Tuple[str, ...] = ()
    expires_at: Optional[str] = None

    def validate(self, *, now_utc: Optional[datetime] = None) -> ScopeValidationResult:
        """Fail-closed validation of scope authorization, target constraints, expiry, and DLP hygiene."""
        reasons: List[str] = []
        clean_task_id, clean_purpose, clean_auth_ref, clean_env = "", "", "", ""
        clean_targets: List[str] = []

        for val, fname, err_code, setter in (
            (self.task_id, "task_id", "INVALID_TASK_ID", 0),
            (self.purpose, "purpose", "INVALID_TASK_PURPOSE", 1),
            (self.authorization_ref, "authorization_ref", "MISSING_OR_INVALID_AUTHORIZATION_REF", 2),
        ):
            try:
                cleaned = validate_safe_text(val, field_name=fname)
                if setter == 0:
                    clean_task_id = cleaned
                elif setter == 1:
                    clean_purpose = cleaned
                else:
                    clean_auth_ref = cleaned
            except Exception:
                reasons.append(err_code)

        if type(self.authorized) is not bool or not self.authorized:
            reasons.append("TASK_NOT_AUTHORIZED")

        if not isinstance(self.environment, str) or not self.environment.strip():
            reasons.append("MISSING_ENVIRONMENT")
        else:
            clean_env = self.environment.strip()
            if clean_env.lower() in {"prod", "production"} and not tuple(self.allowed_targets):
                reasons.append("PRODUCTION_SCOPE_TARGETS_REQUIRED")

        for raw_target in self.allowed_targets:
            try:
                clean_targets.append(validate_safe_text(raw_target, field_name="allowed_target"))
            except Exception:
                reasons.append("INVALID_ALLOWED_TARGET")
                break

        if self.expires_at is not None:
            if not isinstance(self.expires_at, str) or not self.expires_at.strip():
                reasons.append("INVALID_SCOPE_EXPIRES_AT")
            else:
                try:
                    raw_exp = self.expires_at.strip()
                    exp_dt = datetime.fromisoformat(raw_exp[:-1] + "+00:00" if raw_exp.endswith("Z") else raw_exp)
                    if exp_dt.tzinfo is None:
                        reasons.append("INVALID_SCOPE_EXPIRES_AT")
                    else:
                        ref_now = now_utc if now_utc is not None else datetime.now(timezone.utc)
                        if exp_dt.astimezone(timezone.utc) <= ref_now.astimezone(timezone.utc):
                            reasons.append("TASK_SCOPE_EXPIRED")
                except ValueError:
                    reasons.append("INVALID_SCOPE_EXPIRES_AT")

        raw_bundle = canonical_json_dumps(
            {
                "task_id": str(self.task_id),
                "purpose": str(self.purpose),
                "authorization_ref": str(self.authorization_ref),
                "environment": str(self.environment),
                "allowed_targets": [str(t) for t in self.allowed_targets],
            }
        )
        try:
            assert_no_raw_secrets(raw_bundle, context="TaskScopeContract")
        except ValueError:
            reasons.append("SCOPE_CONTAINS_RAW_SECRET")
        if "SCOPE_CONTAINS_RAW_SECRET" not in reasons and scan_text_for_secrets(raw_bundle):
            reasons.append("SCOPE_CONTAINS_RAW_SECRET")

        scope_digest = sha256_digest(
            {
                "task_id": _sanitize_egress_text(clean_task_id or str(self.task_id), max_len=128),
                "purpose": _sanitize_egress_text(clean_purpose or str(self.purpose), max_len=256),
                "authorized": type(self.authorized) is bool and self.authorized,
                "authorization_ref": _sanitize_egress_text(clean_auth_ref, max_len=128),
                "environment": _sanitize_egress_text(clean_env, max_len=64),
                "allowed_targets": [_sanitize_egress_text(t, max_len=128) for t in clean_targets],
                "expires_at": self.expires_at or "",
            }
        )
        return ScopeValidationResult(ok=not reasons, reasons=tuple(dict.fromkeys(reasons)), scope_digest=scope_digest)

    def to_summary_dict(self) -> Dict[str, Any]:
        """Return sanitized, bounded scope summary safe for persistence."""
        return {
            "task_id": _sanitize_egress_text(self.task_id, max_len=128),
            "purpose": _sanitize_egress_text(self.purpose, max_len=256),
            "authorized": type(self.authorized) is bool and self.authorized,
            "authorization_ref": _sanitize_egress_text(self.authorization_ref, max_len=128),
            "environment": _sanitize_egress_text(self.environment, max_len=64),
            "allowed_targets": [_sanitize_egress_text(t, max_len=128) for t in self.allowed_targets],
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class ContextProvenanceItem:
    """Lightweight provenance descriptor without storing raw prompt/document payloads."""

    source_type: str
    ref: str
    byte_len: int
    sha256_prefix: str

    def to_dict(self) -> Dict[str, Any]:
        return {"source_type": self.source_type, "ref": self.ref, "byte_len": self.byte_len, "sha256_prefix": self.sha256_prefix}


def make_provenance_item(
    source_type: str,
    ref: str,
    *,
    content: Optional[str] = None,
    byte_len: Optional[int] = None,
    sha256_prefix: Optional[str] = None,
) -> ContextProvenanceItem:
    """Construct a validated, secret-free `ContextProvenanceItem` (hashes content without storing it)."""
    if not isinstance(source_type, str) or source_type.strip() not in ALLOWED_PROVENANCE_SOURCE_TYPES:
        raise ValueError(f"INVALID_PROVENANCE_SOURCE_TYPE: {source_type!r} (allowed={sorted(ALLOWED_PROVENANCE_SOURCE_TYPES)})")
    clean_ref = _sanitize_egress_text(validate_safe_text(ref, field_name="provenance_ref"), max_len=256)

    if content is not None:
        if not isinstance(content, str):
            raise TypeError("provenance content must be str when provided")
        encoded = content.encode("utf-8")
        resolved_len, resolved_prefix = len(encoded), hashlib.sha256(encoded).hexdigest()[:16]
    else:
        resolved_len = 0 if byte_len is None else byte_len
        if isinstance(resolved_len, bool) or not isinstance(resolved_len, int) or resolved_len < 0:
            raise ValueError(f"INVALID_PROVENANCE_BYTE_LEN: {byte_len!r}")
        if not sha256_prefix:
            resolved_prefix = ""
        elif isinstance(sha256_prefix, str) and _SHA256_PREFIX_RE.fullmatch(sha256_prefix.strip().lower()):
            resolved_prefix = sha256_prefix.strip().lower()
        else:
            raise ValueError(f"INVALID_PROVENANCE_SHA256_PREFIX: {sha256_prefix!r}")

    return ContextProvenanceItem(source_type=source_type.strip(), ref=clean_ref, byte_len=resolved_len, sha256_prefix=resolved_prefix)


@dataclass(frozen=True)
class SafetyBlockSignal:
    """Detection outcome for an explicit provider safety-filter interruption."""

    detected: bool
    provider: SafetyBlockProvider
    block_code: str
    matched_pattern: str
    redacted_excerpt: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "provider": self.provider.value,
            "block_code": self.block_code,
            "matched_pattern": self.matched_pattern,
            "redacted_excerpt": self.redacted_excerpt,
        }


@dataclass(frozen=True)
class SafetyBlockIncident:
    """Persisted registry record for a safety-block pause requiring human review."""

    incident_id: str
    run_id: str
    step_id: str
    provider: str
    model: str
    block_code: str
    matched_pattern: str
    redacted_excerpt: str
    context_digest: str
    provenance: Tuple[Dict[str, Any], ...]
    scope_valid: bool
    scope_reasons: Tuple[str, ...]
    scope_summary: Optional[Dict[str, Any]]
    created_at: str
    status: str = "PENDING_HUMAN_REVIEW"
    auto_retry_allowed: bool = False
    schema: str = SCHEMA_SAFETY_BLOCK_INCIDENT

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "record_type": "INCIDENT",
            "incident_id": self.incident_id,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "provider": self.provider,
            "model": self.model,
            "block_code": self.block_code,
            "matched_pattern": self.matched_pattern,
            "redacted_excerpt": self.redacted_excerpt,
            "context_digest": self.context_digest,
            "provenance": [dict(p) for p in self.provenance],
            "scope_valid": self.scope_valid,
            "scope_reasons": list(self.scope_reasons),
            "scope_summary": dict(self.scope_summary) if self.scope_summary is not None else None,
            "created_at": self.created_at,
            "status": self.status,
            "auto_retry_allowed": self.auto_retry_allowed,
        }


class SafetyBlockPausedError(RuntimeError):
    """Raised when a run is paused pending human review due to a provider safety block."""

    def __init__(
        self,
        message: str = "",
        *,
        run_id: str = "",
        step_id: str = "",
        incident_id: str = "",
        incident: Optional[SafetyBlockIncident] = None,
        report_path: Optional[Path] = None,
    ) -> None:
        self.run_id = run_id
        self.step_id = step_id
        self.incident_id = incident_id or (incident.incident_id if incident is not None else "")
        self.incident = incident
        self.report_path = report_path
        if not message:
            message = (
                f"SAFETY_BLOCK_PAUSED: run_id={run_id!r}, step_id={step_id!r}, "
                f"incident_id={self.incident_id!r} (auto-retry disabled; awaiting human review)"
            )
        super().__init__(message)


def _match_text_signal(text: str, *, provider_hint: Optional[str]) -> SafetyBlockSignal:
    bounded = text[:MAX_DETECT_SCAN_CHARS]
    low = bounded.lower()
    hinted = _coerce_provider(provider_hint)

    for needle, prov, code, pattern in _TEXT_SIGNATURES:
        if needle in low:
            return SafetyBlockSignal(True, prov or hinted, code, pattern, _sanitize_egress_text(bounded, max_len=280))

    if "policies.google.com/terms/generative-ai/use-policy" in low and ("blocked" in low or "filter" in low):
        return SafetyBlockSignal(
            True, SafetyBlockProvider.GEMINI, "GEMINI_FILTER_BLOCK", "gemini_use_policy_block", _sanitize_egress_text(bounded, max_len=280)
        )
    return SafetyBlockSignal(False, hinted, "", "", "")


def _detect_mapping_signal(payload: Mapping[str, Any], *, provider_hint: Optional[str], hinted: SafetyBlockProvider) -> SafetyBlockSignal:
    pf = payload.get("promptFeedback") or payload.get("prompt_feedback")
    if isinstance(pf, Mapping):
        reason = str(pf.get("blockReason") or pf.get("block_reason") or "").strip().upper()
        if reason in _GEMINI_BLOCK_REASONS:
            return SafetyBlockSignal(
                True, SafetyBlockProvider.GEMINI, f"GEMINI_PROMPT_BLOCK:{reason}", "promptFeedback.blockReason",
                _sanitize_egress_text(canonical_json_dumps(dict(pf)), max_len=280),
            )

    candidates = payload.get("candidates")
    if isinstance(candidates, list):
        for cand in candidates:
            if isinstance(cand, Mapping):
                fin = str(cand.get("finishReason") or cand.get("finish_reason") or "").strip().upper()
                if fin in _GEMINI_FINISH_REASONS:
                    return SafetyBlockSignal(
                        True, SafetyBlockProvider.GEMINI, f"GEMINI_FINISH_BLOCK:{fin}", "candidates.finishReason",
                        _sanitize_egress_text(canonical_json_dumps(dict(cand)), max_len=280),
                    )

    choices = payload.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, Mapping):
                continue
            if str(choice.get("finish_reason") or "").strip().lower() == "content_filter":
                return SafetyBlockSignal(
                    True, SafetyBlockProvider.OPENAI, "OPENAI_CONTENT_FILTER", "choices.finish_reason",
                    _sanitize_egress_text(canonical_json_dumps(dict(choice)), max_len=280),
                )
            msg = choice.get("message")
            if isinstance(msg, Mapping) and isinstance(msg.get("refusal"), str) and msg["refusal"].strip():
                return SafetyBlockSignal(
                    True, SafetyBlockProvider.OPENAI, "OPENAI_REFUSAL", "choices.message.refusal",
                    _sanitize_egress_text(msg["refusal"], max_len=280),
                )

    if str(payload.get("stop_reason") or "").strip().lower() == "refusal":
        return SafetyBlockSignal(
            True, SafetyBlockProvider.ANTHROPIC, "ANTHROPIC_REFUSAL", "stop_reason.refusal",
            _sanitize_egress_text(canonical_json_dumps({"stop_reason": "refusal"}), max_len=280),
        )

    err = payload.get("error")
    if isinstance(err, Mapping):
        err_code = str(err.get("code") or "").strip().lower()
        if err_code in _ERROR_POLICY_CODES:
            prov = hinted if hinted != SafetyBlockProvider.GENERIC else SafetyBlockProvider.OPENAI
            return SafetyBlockSignal(
                True, prov, f"{prov.value}_{err_code.upper()}", "error.code",
                _sanitize_egress_text(canonical_json_dumps(dict(err)), max_len=280),
            )
        if isinstance(err.get("message"), str) and err["message"]:
            return _match_text_signal(err["message"], provider_hint=provider_hint)

    try:
        serialized = canonical_json_dumps(dict(payload))
    except Exception:
        serialized = str(payload)
    return _match_text_signal(serialized, provider_hint=provider_hint)


def detect_safety_block(
    payload: Union[str, Mapping[str, Any], BaseException, None],
    *,
    provider_hint: Optional[str] = None,
) -> SafetyBlockSignal:
    """Detect explicit safety-filter blocks across Gemini, OpenAI, Anthropic, and generic payloads."""
    hinted = _coerce_provider(provider_hint)
    if payload is None:
        return SafetyBlockSignal(False, hinted, "", "", "")
    if isinstance(payload, Mapping):
        return _detect_mapping_signal(payload, provider_hint=provider_hint, hinted=hinted)
    return _match_text_signal(str(payload), provider_hint=provider_hint)


class SafetyBlockGuard:
    """Cohesive runtime safety-block detector, checkpoint-pause guard, and human review gate."""

    def __init__(
        self,
        *,
        checkpoint_manager: CheckpointManager,
        trace_store: Optional[TraceStore] = None,
        incidents_dir: Optional[Union[Path, str]] = None,
        workspace_root: Optional[Union[Path, str]] = None,
    ) -> None:
        self.checkpoint_manager = checkpoint_manager
        self.trace_store = trace_store if trace_store is not None else checkpoint_manager.trace_store
        self.incidents_dir = resolve_confined_dir(
            incidents_dir, DEFAULT_SAFETY_INCIDENTS_REL_PATH, workspace_root=workspace_root
        )
        self._lock_dir = self.incidents_dir / ".locks"
        self.registry_path = self.incidents_dir / "registry.jsonl"
        self.reports_dir = self.incidents_dir / "reports"

    @staticmethod
    def validate_scope(scope: TaskScopeContract, *, now_utc: Optional[datetime] = None) -> ScopeValidationResult:
        """Validate a `TaskScopeContract` before or alongside a guarded run."""
        if not isinstance(scope, TaskScopeContract):
            raise TypeError("scope must be a TaskScopeContract")
        return scope.validate(now_utc=now_utc)

    def report_path_for(self, incident_id: str) -> Path:
        """Return symlink-free confined path `<incidents_dir>/reports/<incident_id>.json`."""
        safe_inc = validate_safe_run_id(incident_id, field_name="incident_id")
        assert_not_symlink(self.incidents_dir)
        assert_not_symlink(self.reports_dir)
        base_resolved = self.reports_dir.resolve() if self.reports_dir.exists() else self.reports_dir
        target = resolve_safe_child_path(base_resolved, f"{safe_inc}.json")
        if target is None:
            raise PermissionError(f"REPORT_PATH_ESCAPE_REFUSED: {safe_inc}")
        raw_target = self.reports_dir / f"{safe_inc}.json"
        assert_no_symlink_components(self.incidents_dir, raw_target)
        return raw_target

    def _validate_registry_path(self) -> Path:
        assert_not_symlink(self.incidents_dir)
        assert_not_symlink(self.registry_path)
        assert_no_symlink_components(self.incidents_dir, self.registry_path)
        return self.registry_path

    def _append_registry_record(self, record: Mapping[str, Any]) -> None:
        self.incidents_dir.mkdir(parents=True, exist_ok=True)
        line = canonical_json_dumps(_sanitize_egress_value(dict(record))) + "\n"
        _assert_clean_payload(line, context="SafetyBlockGuard:registry")

        with run_flock(self._lock_dir, "safety_registry"):
            reg_path = self._validate_registry_path()
            if not reg_path.exists():
                atomic_write_text(reg_path, line, mode=0o600)
                return
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(reg_path), flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise PermissionError(f"SAFETY_REGISTRY_NOT_REGULAR_FILE: {reg_path}")
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(reg_path, 0o600)

    def is_run_paused_for_safety_block(self, run_id: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Return `(True, safety_block_meta)` when run is paused or awaiting human review."""
        safe_id = validate_safe_run_id(run_id, field_name="run_id")
        ckpt = self.checkpoint_manager.load_checkpoint(safe_id)
        if ckpt is None:
            return False, None
        meta = ckpt.get("metadata") if isinstance(ckpt.get("metadata"), Mapping) else {}
        sb_meta = meta.get("safety_block") if isinstance(meta.get("safety_block"), Mapping) else None
        if self.checkpoint_manager.get_status(safe_id) == RunStatus.WAITING_APPROVAL:
            return True, copy.deepcopy(dict(sb_meta)) if sb_meta is not None else None
        if sb_meta is not None and sb_meta.get("active") is True:
            return True, copy.deepcopy(dict(sb_meta))
        return False, None

    def export_false_positive_report(self, incident: SafetyBlockIncident) -> Path:
        """Write a redacted local false-positive report (`requires_human_submission=True`)."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        report_path = self.report_path_for(incident.incident_id)
        report = _sanitize_egress_value(
            {
                "schema": SCHEMA_FALSE_POSITIVE_REPORT,
                "requires_human_submission": True,
                "auto_submitted": False,
                "provider_feedback_url": PROVIDER_FEEDBACK_URLS.get(incident.provider, ""),
                "incident_id": incident.incident_id,
                "run_id": incident.run_id,
                "step_id": incident.step_id,
                "provider": incident.provider,
                "model": incident.model,
                "block_code": incident.block_code,
                "matched_pattern": incident.matched_pattern,
                "redacted_excerpt": incident.redacted_excerpt,
                "context_digest": incident.context_digest,
                "provenance": [dict(p) for p in incident.provenance],
                "scope_valid": incident.scope_valid,
                "scope_reasons": list(incident.scope_reasons),
                "scope_summary": incident.scope_summary,
                "created_at": incident.created_at,
            }
        )
        _assert_clean_payload(canonical_json_dumps(report), context=f"FalsePositiveReport:{incident.incident_id}")
        atomic_write_json(report_path, report, mode=0o600, indent=2)
        return report_path

    def handle_response(
        self,
        *,
        run_id: str,
        step_id: str,
        response: Union[str, Mapping[str, Any], BaseException, None],
        provider_hint: Optional[str] = None,
        model: str = "unknown",
        provenance: Sequence[ContextProvenanceItem] = (),
        scope: Optional[TaskScopeContract] = None,
        checkpoint_snapshot: Optional[Mapping[str, Any]] = None,
        write_report: bool = True,
    ) -> Optional[SafetyBlockIncident]:
        """Inspect a response/exception; if safety-blocked, checkpoint, pause, record, and report."""
        signal = detect_safety_block(response, provider_hint=provider_hint)
        if not signal.detected:
            return None

        safe_run_id = validate_safe_run_id(run_id, field_name="run_id")
        clean_step = _sanitize_egress_text(validate_safe_text(step_id, field_name="step_id"), max_len=128)
        clean_model = _sanitize_egress_text(str(model or "unknown"), max_len=128) or "unknown"

        scope_res = scope.validate() if scope is not None else None
        scope_valid = scope_res.ok if scope_res is not None else False
        scope_reasons = scope_res.reasons if scope_res is not None else ("SCOPE_NOT_PROVIDED",)
        scope_digest = scope_res.scope_digest if scope_res is not None else ""
        scope_summary = _sanitize_egress_value(scope.to_summary_dict()) if scope is not None else None

        prov_dicts: List[Dict[str, Any]] = []
        for item in list(provenance)[:MAX_PROVENANCE_ITEMS]:
            if not isinstance(item, ContextProvenanceItem):
                raise TypeError("provenance entries must be ContextProvenanceItem")
            prov_dicts.append(_sanitize_egress_value(item.to_dict()))

        context_digest = sha256_digest(
            {"run_id": safe_run_id, "step_id": clean_step, "provenance": prov_dicts, "scope_digest": scope_digest}
        )
        incident_id, created_at = f"sbi-{uuid.uuid4().hex[:12]}", utc_now_iso()
        incident = SafetyBlockIncident(
            incident_id=incident_id, run_id=safe_run_id, step_id=clean_step,
            provider=signal.provider.value, model=clean_model, block_code=signal.block_code,
            matched_pattern=signal.matched_pattern, redacted_excerpt=signal.redacted_excerpt,
            context_digest=context_digest, provenance=tuple(prov_dicts), scope_valid=scope_valid,
            scope_reasons=scope_reasons, scope_summary=scope_summary, created_at=created_at,
        )

        if self.checkpoint_manager.load_checkpoint(safe_run_id) is None:
            self.checkpoint_manager.create_run(safe_run_id)

        cur_status = self.checkpoint_manager.get_status(safe_run_id)
        safety_block_meta = _sanitize_egress_value(
            {
                "active": cur_status not in TERMINAL_RUN_STATUSES,
                "incident_id": incident.incident_id,
                "step_id": clean_step,
                "provider": incident.provider,
                "model": incident.model,
                "block_code": incident.block_code,
                "status": incident.status,
                "auto_retry_allowed": False,
                "context_digest": incident.context_digest,
                "scope_valid": incident.scope_valid,
                "created_at": created_at,
                "snapshot": dict(checkpoint_snapshot or {}),
            }
        )

        if cur_status in (RunStatus.PENDING, RunStatus.RUNNING, RunStatus.PAUSED):
            self.checkpoint_manager.transition_run(
                safe_run_id, RunStatus.WAITING_APPROVAL,
                reason=f"safety_block:{incident.incident_id}:{incident.provider}",
                metadata_patch={"safety_block": safety_block_meta},
            )
        else:
            self.checkpoint_manager.patch_metadata(safe_run_id, {"safety_block": safety_block_meta})

        self._append_registry_record(incident.to_dict())
        if self.trace_store is not None:
            self.trace_store.append_event(
                safe_run_id, step_id=clean_step, state="SAFETY_BLOCK_PAUSED",
                decision_reason=f"{incident.provider}:{incident.block_code}",
                resource_usage={
                    "incident_id": incident.incident_id, "auto_retry_allowed": False,
                    "provenance_count": len(prov_dicts), "scope_valid": incident.scope_valid,
                    "context_digest": incident.context_digest,
                },
                component="safety_block_guard", severity="HIGH",
            )
        if write_report:
            self.export_false_positive_report(incident)
        return incident

    def guard_model_call(
        self,
        *,
        run_id: str,
        step_id: str,
        call_fn: Callable[[], Any],
        provider_hint: Optional[str] = None,
        model: str = "unknown",
        provenance: Sequence[ContextProvenanceItem] = (),
        scope: Optional[TaskScopeContract] = None,
        checkpoint_snapshot: Optional[Mapping[str, Any]] = None,
        require_valid_scope: bool = False,
        write_report: bool = True,
    ) -> Any:
        """Execute `call_fn` at most once while enforcing scope and anti-auto-retry safety gates."""
        if not callable(call_fn):
            raise TypeError("call_fn must be callable")
        safe_run_id = validate_safe_run_id(run_id, field_name="run_id")
        clean_step = validate_safe_text(step_id, field_name="step_id")

        cur_status = self.checkpoint_manager.get_status(safe_run_id)
        if cur_status in TERMINAL_RUN_STATUSES:
            raise InvalidStateTransitionError(f"RUN_TERMINAL_STATE: cannot invoke step '{clean_step}' in state {cur_status.value}.")
        if cur_status == RunStatus.RECONCILIATION_REQUIRED:
            raise ReconciliationRequiredError(run_id=safe_run_id, step_id=clean_step)

        paused, sb_meta = self.is_run_paused_for_safety_block(safe_run_id)
        if paused:
            inc_id = str((sb_meta or {}).get("incident_id") or "")
            raise SafetyBlockPausedError(
                run_id=safe_run_id, step_id=clean_step, incident_id=inc_id,
                report_path=self.report_path_for(inc_id) if inc_id else None,
            )

        if require_valid_scope:
            if scope is None:
                raise PermissionError("TASK_SCOPE_INVALID: scope is required.")
            ver = scope.validate()
            if not ver.ok:
                raise PermissionError(f"TASK_SCOPE_INVALID: {','.join(ver.reasons)}")

        def _pause_if_blocked(payload: Any, cause: Optional[BaseException] = None) -> None:
            inc = self.handle_response(
                run_id=safe_run_id, step_id=clean_step, response=payload,
                provider_hint=provider_hint, model=model, provenance=provenance,
                scope=scope, checkpoint_snapshot=checkpoint_snapshot, write_report=write_report,
            )
            if inc is not None:
                err = SafetyBlockPausedError(
                    run_id=safe_run_id, step_id=clean_step, incident=inc,
                    report_path=self.report_path_for(inc.incident_id) if write_report else None,
                )
                if cause is not None:
                    raise err from cause
                raise err

        try:
            result = call_fn()
        except Exception as exc:
            _pause_if_blocked(exc, cause=exc)
            raise
        _pause_if_blocked(result)
        return result

    def resolve_review(
        self,
        *,
        run_id: str,
        incident_id: str,
        decision: Union[ReviewDecision, str],
        reviewer: str,
        note: str = "",
    ) -> Dict[str, Any]:
        """Record an explicit human review decision (`RESUME`, `DEFER`, `ABORT`) for a paused run."""
        safe_run_id = validate_safe_run_id(run_id, field_name="run_id")
        clean_incident_id = validate_safe_run_id(incident_id, field_name="incident_id")
        dec = _coerce_review_decision(decision)

        if not isinstance(reviewer, str):
            raise ValueError("INVALID_HUMAN_REVIEWER: reviewer must be a non-empty string")
        clean_reviewer = _sanitize_egress_text(reviewer, max_len=128).strip()
        if clean_reviewer.lower() in DISALLOWED_AUTOMATED_REVIEWERS:
            raise ValueError(f"INVALID_HUMAN_REVIEWER: automated or empty reviewer {reviewer!r} is forbidden.")
        clean_note = _sanitize_egress_text(note, max_len=512)

        ckpt = self.checkpoint_manager.load_checkpoint(safe_run_id)
        if ckpt is None:
            raise ValueError(f"CHECKPOINT_NOT_FOUND: run_id={safe_run_id!r}")
        cur_status = self.checkpoint_manager.get_status(safe_run_id)
        if cur_status in TERMINAL_RUN_STATUSES:
            raise InvalidStateTransitionError(f"RUN_TERMINAL_STATE: cannot resolve safety incident in state {cur_status.value}.")

        meta = ckpt.get("metadata") if isinstance(ckpt.get("metadata"), Mapping) else {}
        sb = meta.get("safety_block") if isinstance(meta.get("safety_block"), Mapping) else None
        if sb is None or not sb.get("active") or str(sb.get("incident_id", "")) != clean_incident_id:
            raise ValueError(f"ACTIVE_SAFETY_INCIDENT_MISMATCH: run_id={safe_run_id!r}, incident_id={clean_incident_id!r}")

        if cur_status not in (RunStatus.WAITING_APPROVAL, RunStatus.PAUSED):
            raise InvalidStateTransitionError(f"INVALID_REVIEW_TRANSITION: cannot {dec.value} from {cur_status.value}.")

        resolved_at = utc_now_iso()
        updated_sb = dict(sb)
        updated_sb.update(
            {"reviewer": clean_reviewer, "review_note": clean_note, "review_decision": dec.value, "resolved_at": resolved_at}
        )

        target_map = {
            ReviewDecision.RESUME: (RunStatus.RUNNING, False, "RESOLVED_RESUME"),
            ReviewDecision.DEFER: (RunStatus.PAUSED, True, "RESOLVED_DEFER"),
            ReviewDecision.ABORT: (RunStatus.FAILED, False, "RESOLVED_ABORT"),
        }
        target_status, is_active, sb_status = target_map[dec]
        updated_sb["active"] = is_active
        updated_sb["status"] = sb_status

        if dec == ReviewDecision.DEFER and cur_status == RunStatus.PAUSED:
            self.checkpoint_manager.patch_metadata(safe_run_id, {"safety_block": updated_sb})
            new_status = RunStatus.PAUSED
        else:
            new_status = self.checkpoint_manager.transition_run(
                safe_run_id, target_status,
                reason=f"human_review_{dec.value.lower()}:{clean_incident_id}:{clean_reviewer}",
                metadata_patch={"safety_block": updated_sb},
            )

        self._append_registry_record(
            {
                "schema": SCHEMA_SAFETY_BLOCK_INCIDENT, "record_type": "RESOLUTION",
                "incident_id": clean_incident_id, "run_id": safe_run_id, "decision": dec.value,
                "status": sb_status, "active": is_active, "new_run_status": new_status.value,
                "reviewer": clean_reviewer, "note": clean_note, "resolved_at": resolved_at,
            }
        )
        if self.trace_store is not None:
            self.trace_store.append_event(
                safe_run_id, step_id=str(sb.get("step_id") or "safety_review"),
                state="SAFETY_BLOCK_REVIEWED", decision_reason=f"{dec.value}:{clean_reviewer}",
                resource_usage={"incident_id": clean_incident_id, "decision": dec.value, "new_status": new_status.value, "active": is_active},
                component="safety_block_guard", severity="INFO" if dec == ReviewDecision.RESUME else "HIGH",
            )
        return {
            "run_id": safe_run_id, "incident_id": clean_incident_id, "decision": dec.value,
            "new_status": new_status.value, "reviewer": clean_reviewer, "resolved_at": resolved_at, "active": is_active,
        }

    def list_incidents(self, *, run_id: Optional[str] = None, only_pending: bool = False) -> List[Dict[str, Any]]:
        """Return folded safety-block incidents from `registry.jsonl`."""
        filter_run_id = validate_safe_run_id(run_id, field_name="run_id") if run_id else None
        reg_path = self._validate_registry_path()
        if not reg_path.exists():
            return []

        raw_text = read_regular_text_nofollow(reg_path)
        by_id: Dict[str, Dict[str, Any]] = {}
        order: List[str] = []

        for idx, line in enumerate(raw_text.splitlines()):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"CORRUPT_SAFETY_REGISTRY:line={idx}:{exc}") from exc
            if not isinstance(rec, Mapping):
                raise ValueError(f"INVALID_SAFETY_REGISTRY_RECORD:line={idx}")
            inc_id = str(rec.get("incident_id") or "")
            if not inc_id:
                continue
            if str(rec.get("record_type") or "INCIDENT").upper() == "RESOLUTION" and inc_id in by_id:
                cur = by_id[inc_id]
                for key in ("status", "active", "decision", "reviewer", "note", "resolved_at", "new_run_status"):
                    if key in rec:
                        cur[key] = rec[key]
            else:
                if inc_id not in by_id:
                    order.append(inc_id)
                by_id[inc_id] = dict(rec)

        results: List[Dict[str, Any]] = []
        for inc_id in order:
            row = by_id[inc_id]
            if filter_run_id and str(row.get("run_id") or "") != filter_run_id:
                continue
            if only_pending and str(row.get("status") or "") not in ("PENDING_HUMAN_REVIEW", "RESOLVED_DEFER"):
                continue
            results.append(row)
        return results


def handle_safety_blocks_cli(args: Any) -> int:
    """CLI handler for `kintsugi safety-blocks list|resolve`."""
    ws = Path(getattr(args, "workspace", ".")).resolve()
    tstore = TraceStore(workspace_root=ws)
    ckpt = CheckpointManager(workspace_root=ws, trace_store=tstore)
    guard = SafetyBlockGuard(checkpoint_manager=ckpt, trace_store=tstore, workspace_root=ws)
    action = getattr(args, "safety_blocks_action", "list")

    try:
        if action == "list":
            rows = guard.list_incidents(run_id=getattr(args, "run_id", None), only_pending=bool(getattr(args, "pending_only", False)))
            print(json.dumps({"ok": True, "workspace": str(ws), "count": len(rows), "incidents": rows}, indent=2, ensure_ascii=False))
            return 0
        if action == "resolve":
            res = guard.resolve_review(
                run_id=args.run_id, incident_id=args.incident_id, decision=args.decision,
                reviewer=args.reviewer, note=getattr(args, "note", "") or "",
            )
            print(json.dumps({"ok": True, "resolution": res}, indent=2, ensure_ascii=False))
            return 0
        print(json.dumps({"ok": False, "error": f"Unknown safety-blocks action: {action!r}"}))
        return 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=False))
        return 1


__all__ = [
    "ALLOWED_PROVENANCE_SOURCE_TYPES",
    "ContextProvenanceItem",
    "DEFAULT_SAFETY_INCIDENTS_REL_PATH",
    "DISALLOWED_AUTOMATED_REVIEWERS",
    "MAX_DETECT_SCAN_CHARS",
    "MAX_PROVENANCE_ITEMS",
    "PROVIDER_FEEDBACK_URLS",
    "ReviewDecision",
    "SCHEMA_FALSE_POSITIVE_REPORT",
    "SCHEMA_SAFETY_BLOCK_INCIDENT",
    "SafetyBlockGuard",
    "SafetyBlockIncident",
    "SafetyBlockPausedError",
    "SafetyBlockProvider",
    "SafetyBlockSignal",
    "ScopeValidationResult",
    "TaskScopeContract",
    "detect_safety_block",
    "handle_safety_blocks_cli",
    "make_provenance_item",
]
