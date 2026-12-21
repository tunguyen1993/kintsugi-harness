"""Failure-first `ManifestSummary/1` root-cause phase diagnosis (`kintsugi.flow.manifest_summary`)."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Sequence

from kintsugi.runtime.review_sanitizer import build_measurement_provenance, defang_control_tokens

MANIFEST_SUMMARY_SCHEMA = "KintsugiManifestSummary/1"
MAX_DIAGNOSTIC_UTF8_BYTES = 2048

_PHASE_NEXT_ACTIONS: Dict[str, str] = {
    "criteria": "Complete authored criteria, resolve open questions, and bind required test IDs.",
    "exec_cmd": "Inspect the failing runtime command and fix the underlying error.",
    "criteria_binding": "Bind each required criterion to a freshly executed passing test ID.",
    "collection": "Restore removed or changed collected test node IDs, or verify the selection change explicitly.",
    "weakening_guard": "Restore weakened or deleted test assertions before proceeding.",
    "leak_scan": "Remove detected secrets or private paths from scoped files.",
    "tree_drift": "Re-run gate and verify on the unchanged current tree.",
    "audit_cache": "Run a fresh independent cross-family audit on the current evidence.",
    "deliver": "Resolve failed closure gates before attempting delivery.",
}


def cap_utf8_bytes(text: str, max_bytes: int = MAX_DIAGNOSTIC_UTF8_BYTES) -> str:
    """Truncate text strictly at a UTF-8 codepoint boundary so encoded length <= `max_bytes`."""
    if max_bytes <= 0:
        return ""
    raw = str(text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return str(text or "")
    cut = raw[:max_bytes]
    while cut:
        try:
            return cut.decode("utf-8")
        except UnicodeDecodeError:
            cut = cut[:-1]
    return ""


def record_failure(manifest: Dict[str, Any], phase: str, code: str, diagnostic: str = "") -> None:
    """Record only the earliest causal failure immutably on a run manifest."""
    if manifest.get("failed_phase"):
        return
    clean_phase = str(phase or "verify").strip()
    clean_code = str(code or f"{clean_phase.upper()}_FAILED").strip()
    manifest["failed_phase"] = clean_phase
    manifest["root_failure"] = clean_code
    manifest["status"] = "FAIL"
    phases = manifest.setdefault("phases", {})
    if isinstance(phases, dict):
        phases[clean_phase] = {"status": "FAIL", "reason": clean_code}
    if diagnostic:
        manifest["diagnostic"] = cap_utf8_bytes(defang_control_tokens(diagnostic), MAX_DIAGNOSTIC_UTF8_BYTES)


def skip_dependents(manifest: Dict[str, Any], dependent_phases: Sequence[str]) -> None:
    """Mark downstream phases `SKIPPED_DEPENDENCY` citing the preserved `root_failure`."""
    reason = str(manifest.get("root_failure") or "UPSTREAM_FAILED")
    phases = manifest.setdefault("phases", {})
    if not isinstance(phases, dict):
        return
    for name in dependent_phases:
        if name not in phases:
            phases[name] = {"status": "SKIPPED_DEPENDENCY", "reason": reason}


def build_manifest_summary(
    manifest: Mapping[str, Any],
    *,
    measurement: Optional[Mapping[str, Any]] = None,
    raw_diagnostic: str = "",
) -> Dict[str, Any]:
    """Build compact failure-first summary with bounded sanitized diagnostics (<= 2048 UTF-8 bytes)."""
    failed_phase = str(manifest.get("failed_phase") or "")
    root_failure = str(manifest.get("root_failure") or "")
    status = str(manifest.get("status") or ("FAIL" if failed_phase else "PASS"))
    diag_src = raw_diagnostic or str(manifest.get("diagnostic") or "")
    diag = cap_utf8_bytes(defang_control_tokens(diag_src), MAX_DIAGNOSTIC_UTF8_BYTES)

    if isinstance(measurement, Mapping) and "measurement_sha256" in measurement:
        meas_block = dict(measurement.get("measurement") or {})
        meas_sha = str(measurement.get("measurement_sha256") or "")
    elif isinstance(measurement, Mapping):
        prov = build_measurement_provenance(scope="flow_verify", head_tree=str(manifest.get("tree_hash") or ""))
        meas_block = dict(measurement)
        meas_sha = prov["measurement_sha256"]
    else:
        prov = build_measurement_provenance(scope="flow_verify", head_tree=str(manifest.get("tree_hash") or ""))
        meas_block = prov["measurement"]
        meas_sha = prov["measurement_sha256"]

    phases = manifest.get("phases") if isinstance(manifest.get("phases"), Mapping) else {}
    skipped = sorted(k for k, v in phases.items() if isinstance(v, Mapping) and v.get("status") == "SKIPPED_DEPENDENCY")
    next_action = _PHASE_NEXT_ACTIONS.get(failed_phase, "Inspect the failed phase log and re-run verify.") if failed_phase else "Ready for next gate or delivery."

    return {
        "schema": MANIFEST_SUMMARY_SCHEMA,
        "attempt": str(manifest.get("attempt") or ""),
        "status": status,
        "tree_hash": str(manifest.get("tree_hash") or ""),
        "failed_phase": failed_phase,
        "root_failure": root_failure,
        "skipped_phases": skipped,
        "next_action": next_action,
        "diagnostic": diag,
        "diagnostic_utf8_bytes": len(diag.encode("utf-8")),
        "phases": {str(k): dict(v) for k, v in phases.items() if isinstance(v, Mapping)},
        "measurement": meas_block,
        "measurement_sha256": meas_sha,
    }
