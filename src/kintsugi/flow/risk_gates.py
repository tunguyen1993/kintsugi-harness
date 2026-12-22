"""Zero-LLM diff risk gates: `BlindSpotScore/1`, `CybersecurityDiffGate/1`, and `LogHygieneGate/1`."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

BLINDSPOT_SCHEMA = "BlindSpotScore/1"
CYBERSECURITY_DIFF_SCHEMA = "CybersecurityDiffGate/1"
LOG_HYGIENE_SCHEMA = "LogHygieneGate/1"

_PLACEHOLDER_REASON_RE = re.compile(
    r"^(?:n/?a|none|null|nil|nope|todo|tbd|tba|fixme|placeholder|same|ok|okay|done|pass|yes|no|skip|unchanged|not\s+applicable|-+|\.+|\?+)$",
    re.IGNORECASE,
)
_FORBID_NA_SURFACES = frozenset({"auth_rbac_guard", "supply_chain_infra"})

_SECURITY_SURFACES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("auth_rbac_guard", re.compile(r"(auth|login|jwt|guard|rbac|role|permission|cookie|session|cors|csrf|oauth|token)", re.IGNORECASE)),
    ("pii_sensitive_data", re.compile(r"(pii|phone|email|address|customer|reveal|export|mask|encrypt|decrypt|secret|credential|ssn|passport|tax_id)", re.IGNORECASE)),
    ("money_business_logic", re.compile(r"(price|pricing|discount|voucher|payment|refund|invoice|wallet|ledger|tax|rounding|balance)", re.IGNORECASE)),
    ("external_input_webhook_upload", re.compile(r"(webhook|callback|upload|import|csv|xlsx|html|markdown|redirect|proxy)", re.IGNORECASE)),
    ("supply_chain_infra", re.compile(r"(?:^|/)(?:package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.toml|Cargo\.lock|pyproject\.toml|requirements[^/]*\.txt|poetry\.lock|uv\.lock|go\.mod|go\.sum|Gemfile(?:\.lock)?|Dockerfile|docker-compose[^/]*\.ya?ml|\.github/workflows/|\.gitlab-ci\.ya?ml)", re.IGNORECASE)),
)

_DANGEROUS_SINKS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("dynamic_eval", re.compile(r"\beval\s*\(")),
    ("dynamic_exec", re.compile(r"\bexec\s*\(")),
    ("shell_true", re.compile(r"shell\s*=\s*True")),
    ("tls_verify_disabled", re.compile(r"verify\s*=\s*False")),
    ("dom_xss_sink", re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=)")),
    ("raw_sql_format", re.compile(r"(?:execute\s*\(\s*f[\"']|SELECT\s+.+\s+FROM\s+.+\+\s*)", re.IGNORECASE)),
)

_SECURITY_CHECK_RE = re.compile(r"\b(?:is_admin|has_permission|require_auth|verify_signature|check_auth|can_access|authorize|hmac\.compare_digest|if\s+not\s+user)\b", re.IGNORECASE)
_DELETED_ASSERT_RE = re.compile(r"\b(?:assert|assertEqual|assertTrue|assertFalse|assertRaises|expect\s*\(|require\.)", re.IGNORECASE)

_OPERATIONAL_BOUNDARIES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("job_queue_cron_outbox", re.compile(r"(cron|queue|worker|consumer|processor|outbox|scheduler|bull|rabbit|kafka|sqs)", re.IGNORECASE)),
    ("webhook_trigger_callback", re.compile(r"(webhook|callback|listener|trigger|subscriber|event[-_]?handler)", re.IGNORECASE)),
    ("third_party_integration", re.compile(r"(external[-_]?api|integration|sms|smtp|oauth|stripe|webhook|client)", re.IGNORECASE)),
    ("state_transition_or_finance_io", re.compile(r"(transition|payment|refund|invoice|ledger|settlement|payout|reconcile)", re.IGNORECASE)),
)

_LOGGER_START_RE = re.compile(r"\b(?:logger|logging|log|console)\.(?:debug|info|warn|warning|error|critical|log|fatal)\s*\(", re.IGNORECASE)
_FORBIDDEN_LOG_TOKEN_RE = re.compile(
    r"\b(?:authorization|access_?token|refresh_?token|auth_?token|password|passwd|cookie|cookies|api_?key|private_?key|secret|bearer|phone|email|customer_email|customer_phone|address|ssn|passport|tax_id|credit_card|card_number|bank_account|id_card)\b",
    re.IGNORECASE,
)
_DB_QUERY_LOGGING_TRUE_RE = re.compile(r"\bDB_QUERY_LOGGING\s*[:=]\s*['\"]?true['\"]?", re.IGNORECASE)


def _strip_diff_path_prefix(raw: str) -> str:
    s = raw.strip().split("\t", 1)[0]
    if s.startswith("a/") or s.startswith("b/"):
        s = s[2:]
    return s.replace("\\", "/")


def _strip_inline_comment(line: str) -> str:
    s = line.lstrip()
    if s.startswith(("#", "//", "/*", "*")):
        return ""
    return re.sub(r"\s(?:#|//).*$", "", line)


def parse_unified_diff(diff_text: str) -> Dict[str, Any]:
    """Parse unified git diff text (with or without `diff --git`) preserving deletions & hunk context."""
    files: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    in_hunk = False
    old_line = 0
    new_line = 0
    for raw in str(diff_text or "").splitlines():
        if raw.startswith("diff --git "):
            if cur is not None:
                files.append(cur)
            parts = raw.split()
            old_p = _strip_diff_path_prefix(parts[2]) if len(parts) >= 4 else ""
            cur = {"path": old_p, "old_path": old_p, "deleted": False, "added_lines": [], "removed_lines": [], "hunk_lines": []}
            in_hunk = False
        elif raw.startswith("deleted file mode ") and cur is not None:
            cur["deleted"] = True
        elif raw.startswith("--- ") and (cur is None or in_hunk):
            if cur is not None:
                files.append(cur)
            val = raw[4:].strip()
            old_p = "" if val == "/dev/null" else _strip_diff_path_prefix(val)
            cur = {"path": old_p, "old_path": old_p, "deleted": False, "added_lines": [], "removed_lines": [], "hunk_lines": []}
            in_hunk = False
        elif raw.startswith("--- ") and cur is not None and not in_hunk:
            val = raw[4:].strip()
            if val != "/dev/null":
                cur["old_path"] = _strip_diff_path_prefix(val)
                if not cur["path"]:
                    cur["path"] = cur["old_path"]
        elif raw.startswith("+++ ") and cur is not None and not in_hunk:
            val = raw[4:].strip()
            if val == "/dev/null":
                cur["deleted"] = True
                cur["path"] = cur["old_path"] or cur["path"]
            else:
                cur["path"] = _strip_diff_path_prefix(val)
        elif raw.startswith("@@ ") and cur is not None:
            m = re.match(r"@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@", raw)
            if m:
                old_line = int(m.group(1))
                new_line = int(m.group(2))
                in_hunk = True
        elif cur is not None and in_hunk and raw.startswith("+"):
            cur["added_lines"].append((new_line, raw[1:]))
            cur["hunk_lines"].append(("+", new_line, raw[1:]))
            new_line += 1
        elif cur is not None and in_hunk and raw.startswith("-"):
            cur["removed_lines"].append((old_line, raw[1:]))
            cur["hunk_lines"].append(("-", old_line, raw[1:]))
            old_line += 1
        elif cur is not None and in_hunk and raw.startswith(" "):
            cur["hunk_lines"].append((" ", new_line, raw[1:]))
            old_line += 1
            new_line += 1
    if cur is not None:
        files.append(cur)
    return {"files": [f for f in files if f["path"]]}


def _matches_guard_path(fp: str, guards: Sequence[str]) -> bool:
    norm = fp.replace("\\", "/")
    return any(norm == g or norm.endswith("/" + g) or norm.startswith(g.rstrip("/") + "/") for g in guards)


def _iter_multiline_logger_calls(hunk_lines: Sequence[Tuple[str, int, str]]) -> List[Tuple[int, str]]:
    """Collect logger calls (including context-opened existing calls) containing at least one added line."""
    calls: List[Tuple[int, str]] = []
    n = len(hunk_lines)
    i = 0
    while i < n:
        kind, ln, txt = hunk_lines[i]
        if kind == "-":
            i += 1
            continue
        m = _LOGGER_START_RE.search(txt)
        if not m:
            i += 1
            continue
        buf = [txt[m.start():]]
        has_added = kind == "+"
        depth = txt[m.start():].count("(") - txt[m.start():].count(")")
        j = i + 1
        while depth > 0 and j < n and (j - i) < 12:
            nk, _nln, ntxt = hunk_lines[j]
            if nk == "-":
                j += 1
                continue
            buf.append(ntxt)
            if nk == "+":
                has_added = True
            depth += ntxt.count("(") - ntxt.count(")")
            j += 1
        if has_added:
            calls.append((ln, " ".join(buf)))
        i = j
    return calls


def evaluate_blindspot_score(diff_text: str, *, guard_paths: Sequence[str] = ()) -> Dict[str, Any]:
    """Compute deterministic 0..100 `BlindSpotScore/1` and review route (`NONE|L2|L3|L3_DUAL`)."""
    parsed = parse_unified_diff(diff_text)
    guards = tuple(str(g).strip().replace("\\", "/") for g in guard_paths if str(g).strip())
    score = 0
    reasons: List[str] = []
    guard_touched = False
    surfaces_hit: set[str] = set()
    deleted_asserts = 0
    removed_sec_checks = 0
    total_added = 0
    sinks_hit = 0

    for fobj in parsed["files"]:
        fp = str(fobj["path"]).replace("\\", "/")
        added = fobj["added_lines"]
        removed = fobj["removed_lines"]
        total_added += len(added)

        if _matches_guard_path(fp, guards):
            guard_touched = True
            score += 45
            reasons.append(f"guard_module_deleted:{fp}" if fobj["deleted"] else f"guard_module_modified:{fp}")

        for sname, pat in _SECURITY_SURFACES:
            if pat.search(fp) or any(pat.search(txt) for _, txt in added + removed):
                surfaces_hit.add(sname)

        rem_a = sum(1 for _, txt in removed if _DELETED_ASSERT_RE.search(_strip_inline_comment(txt)))
        add_a = sum(1 for _, txt in added if _DELETED_ASSERT_RE.search(_strip_inline_comment(txt)))
        if rem_a > add_a:
            deleted_asserts += rem_a - add_a

        rem_c = sum(1 for _, txt in removed if _SECURITY_CHECK_RE.search(_strip_inline_comment(txt)))
        add_c = sum(1 for _, txt in added if _SECURITY_CHECK_RE.search(_strip_inline_comment(txt)))
        if rem_c > add_c:
            removed_sec_checks += rem_c - add_c

        for _, txt in added:
            for sink_name, spat in _DANGEROUS_SINKS:
                if spat.search(txt):
                    sinks_hit += 1
                    reasons.append(f"dangerous_sink:{sink_name}:{fp}")

    if deleted_asserts > 0:
        score += 35
        reasons.append(f"assertions_deleted:{deleted_asserts}")
    if removed_sec_checks > 0:
        score += 35
        reasons.append(f"security_checks_removed:{removed_sec_checks}")
    if surfaces_hit:
        score += min(40, len(surfaces_hit) * 15)
        reasons.extend(f"surface:{s}" for s in sorted(surfaces_hit))
    if sinks_hit:
        score += min(40, sinks_hit * 20)
    file_count = len(parsed["files"])
    if file_count > 3 or total_added > 150:
        score += 15
        reasons.append(f"large_diff:{file_count}f/{total_added}loc")

    score = min(100, score)
    if score >= 75 or (guard_touched and (deleted_asserts > 0 or removed_sec_checks > 0 or sinks_hit > 0 or len(surfaces_hit) >= 2)):
        route = "L3_DUAL"
    elif score >= 45 or guard_touched or removed_sec_checks > 0:
        route = "L3"
    elif score >= 15:
        route = "L2"
    else:
        route = "NONE"

    return {
        "schema": BLINDSPOT_SCHEMA,
        "score": score,
        "route": route,
        "file_count": file_count,
        "added_loc": total_added,
        "guard_touched": guard_touched,
        "surfaces": sorted(surfaces_hit),
        "reasons": reasons,
    }


def scan_diff_cybersecurity(diff_text: str, *, justifications: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Scan unified diff across 5 security surfaces (added + removed + deleted files)."""
    parsed = parse_unified_diff(diff_text)
    just = {str(k): str(v or "").strip() for k, v in (justifications or {}).items()}
    surfaces_hit: set[str] = set()
    findings: List[Dict[str, Any]] = []

    for fobj in parsed["files"]:
        fp = str(fobj["path"])
        all_lines = list(fobj["added_lines"]) + list(fobj["removed_lines"])
        for sname, pat in _SECURITY_SURFACES:
            if pat.search(fp) or any(pat.search(txt) for _, txt in all_lines):
                surfaces_hit.add(sname)
        if fobj["deleted"] and any(pat.search(fp) for _, pat in _SECURITY_SURFACES):
            findings.append({"kind": "SECURITY_FILE_DELETED", "path": fp})
        rem_c = sum(1 for _, txt in fobj["removed_lines"] if _SECURITY_CHECK_RE.search(_strip_inline_comment(txt)))
        add_c = sum(1 for _, txt in fobj["added_lines"] if _SECURITY_CHECK_RE.search(_strip_inline_comment(txt)))
        if rem_c > add_c:
            findings.append({"kind": "SECURITY_CHECK_REMOVED", "path": fp, "count": rem_c - add_c})
        for lineno, txt in fobj["added_lines"]:
            for sink_name, spat in _DANGEROUS_SINKS:
                if spat.search(txt):
                    findings.append({"kind": "DANGEROUS_SINK", "sink": sink_name, "path": fp, "line": lineno})

    blocked_surfaces: List[str] = []
    for sname in sorted(surfaces_hit):
        reason = just.get(sname, "")
        if sname in _FORBID_NA_SURFACES and (len(reason) < 8 or _PLACEHOLDER_REASON_RE.match(reason)):
            blocked_surfaces.append(sname)
            findings.append({"kind": "MISSING_OR_PLACEHOLDER_JUSTIFICATION", "surface": sname})

    return {
        "schema": CYBERSECURITY_DIFF_SCHEMA,
        "ok": not findings,
        "surfaces": sorted(surfaces_hit),
        "blocked_surfaces": blocked_surfaces,
        "findings": findings,
    }


def scan_diff_log_hygiene(diff_text: str) -> Dict[str, Any]:
    """Detect operational boundaries & block single/multiline logger calls exposing secrets or PII."""
    parsed = parse_unified_diff(diff_text)
    boundaries: set[str] = set()
    findings: List[Dict[str, Any]] = []

    for fobj in parsed["files"]:
        fp = str(fobj["path"])
        all_lines = list(fobj["added_lines"]) + list(fobj["removed_lines"])
        for bname, pat in _OPERATIONAL_BOUNDARIES:
            if pat.search(fp) or any(pat.search(txt) for _, txt in all_lines):
                boundaries.add(bname)
        for lineno, txt in fobj["added_lines"]:
            if _DB_QUERY_LOGGING_TRUE_RE.search(txt):
                findings.append({"kind": "DB_QUERY_LOGGING_ENABLED", "path": fp, "line": lineno})
        for lineno, call_txt in _iter_multiline_logger_calls(fobj["hunk_lines"]):
            if _FORBIDDEN_LOG_TOKEN_RE.search(call_txt):
                findings.append({"kind": "SENSITIVE_LOG_FIELD", "path": fp, "line": lineno})

    return {
        "schema": LOG_HYGIENE_SCHEMA,
        "ok": not findings,
        "operational_boundaries": sorted(boundaries),
        "findings": findings,
    }
