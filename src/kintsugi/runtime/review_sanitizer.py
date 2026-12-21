"""Control-token defanging, pointer-only review-bundle sanitization, and measurement provenance (`kintsugi.runtime.review_sanitizer`)."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Mapping

from kintsugi.outbound_dlp import scrub_sensitive_text
from kintsugi.paranoid_core import sanitize_untrusted_text

MEASUREMENT_PROVENANCE_SCHEMA = "KintsugiMeasurementProvenance/1"

_CONTROL_TOKEN_RE = re.compile(
    r"<\|(?:endoftext|im_start|im_end|eot_id|start_header_id|end_header_id|begin_of_text|end_of_text)\|>"
    r"|</?tool_call\b[^>]*>"
    r"|</?arg_key\b[^>]*>"
    r"|</?arg_value\b[^>]*>"
    r"|<function\s*=",
    re.IGNORECASE,
)

_FORBIDDEN_KEY_SUBSTRINGS = (
    "body",
    "target",
    "credential",
    "receipt",
    "secret",
    "token",
    "passwd",
    "password",
    "api_key",
    "private_key",
    "permission",
    "authority",
    "elevated",
    "role",
    "allow_all",
    "bypass",
)

_SAFE_KEY_EXCEPTIONS = frozenset({"body_sha256", "target_sha256", "receipt_sha256", "authority_source", "token_budget", "mandatory_tokens", "estimated_tokens"})
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{16,64}$")


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _replace_control_token(match: re.Match[str]) -> str:
    raw = match.group(0)
    return raw.replace("<", "[").replace(">", "]").replace("|", ":")


def _is_forbidden_export_key(key_str: str) -> bool:
    low = key_str.strip().lower()
    if low in _SAFE_KEY_EXCEPTIONS:
        return False
    return any(sub in low for sub in _FORBIDDEN_KEY_SUBSTRINGS)


def defang_control_tokens(text: str) -> str:
    """Idempotently neutralize LLM special delimiters, bidi/zero-width chars, and secrets."""
    if not text:
        return ""
    cleaned = sanitize_untrusted_text(str(text))
    cleaned, _ = scrub_sensitive_text(cleaned)
    return _CONTROL_TOKEN_RE.sub(_replace_control_token, cleaned)


def _is_valid_safe_exception_value(key_low: str, value: Any) -> bool:
    if key_low.endswith("_sha256"):
        return isinstance(value, str) and (value == "" or bool(_HEX_SHA_RE.fullmatch(value)))
    if key_low == "authority_source":
        return isinstance(value, str) and value == "runtime_only"
    if key_low.endswith("_budget") or key_low.endswith("_tokens"):
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0
    return False


def _sanitize_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 16:
        return "[TRUNCATED_DEPTH]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return defang_control_tokens(value)
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            clean_key = defang_control_tokens(str(k))
            if _is_forbidden_export_key(clean_key):
                continue
            low = clean_key.strip().lower()
            if (low.endswith("_budget") or low.endswith("_tokens")) and not (isinstance(v, int) and not isinstance(v, bool) and v >= 0):
                continue
            if low in _SAFE_KEY_EXCEPTIONS and not _is_valid_safe_exception_value(low, v):
                continue
            out[clean_key] = _sanitize_value(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, depth=depth + 1) for item in value]
    return defang_control_tokens(str(value))


def sanitize_review_bundle(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a sanitized deep copy with verbatim outbound fields and embedded permissions stripped."""
    if not isinstance(payload, Mapping):
        raise TypeError("sanitize_review_bundle expects a mapping")
    sanitized = _sanitize_value(payload, depth=0)
    return dict(sanitized) if isinstance(sanitized, Mapping) else {}


def build_measurement_provenance(
    *,
    scope: str,
    base_tree: str = "",
    head_tree: str = "",
    interpreter_sha256: str = "",
    python_version: str = "",
    pytest_version: str = "",
    plugins_sha256: str = "",
    runner_image_sha256: str = "",
    base_selection_sha256: str = "",
    head_selection_sha256: str = "",
    collector_version: str = "1",
) -> Dict[str, Any]:
    """Build a canonical measurement provenance object and its SHA-256 digest."""
    measurement: Dict[str, str] = {
        "schema": MEASUREMENT_PROVENANCE_SCHEMA,
        "scope": str(scope or "").strip(),
        "base_tree": str(base_tree or ""),
        "head_tree": str(head_tree or ""),
        "interpreter_sha256": str(interpreter_sha256 or ""),
        "python_version": str(python_version or ""),
        "pytest_version": str(pytest_version or ""),
        "plugins_sha256": str(plugins_sha256 or ""),
        "runner_image_sha256": str(runner_image_sha256 or ""),
        "base_selection_sha256": str(base_selection_sha256 or ""),
        "head_selection_sha256": str(head_selection_sha256 or ""),
        "collector_version": str(collector_version or "1"),
    }
    digest = hashlib.sha256(_canonical_json_bytes(measurement)).hexdigest()
    return {"measurement": measurement, "measurement_sha256": digest}
