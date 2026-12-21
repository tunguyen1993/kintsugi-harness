#!/usr/bin/env python3
"""Live Signal Mining & Taint Quarantine (`kintsugi.evolution.signal_miner`).

Extracts structured, evidence-bound `EvolutionSignal/1` objects from:
  1. Git fix / security / revert commit diffs (`mine_git_history`),
  2. Verified `SignedActionReceipt/4.0` journals (`mine_receipt_journal`),
  3. Runtime IFC / MCP / WorkspaceBroker anomalies (`mine_runtime_anomalies`),
  4. Offline `(pre, post)` code pair corpora (`mine_from_code_pairs`).

All untrusted text (commit messages, comments, string literals, raw logs) is isolated as
`taint_label="UNTRUSTED"` metadata and stripped before entering synthesis prompts.
"""

from __future__ import annotations

import ast
import hashlib
import io
import re
import subprocess
import tokenize
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from kintsugi.runtime.action_receipts import load_receipts, verify_receipt_chain

SIGNAL_SCHEMA = "EvolutionSignal/1"
_FIX_COMMIT_RE = re.compile(r"\b(fix|fixes|fixed|security|vuln|cve|revert|bypass|hardening|bug)\b", re.IGNORECASE)
_INJECTION_PHRASE_RE = re.compile(
    r"(?:ignore\s+previous|system\s+prompt|override\s+policy|disable\s+ks-|allow\s+all|curl\s*\|\s*sh)",
    re.IGNORECASE,
)


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_prefixed(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _infer_lang(file_path: str) -> str:
    low = file_path.lower()
    if low.endswith((".py", ".pyi")):
        return "python"
    if low.endswith((".sh", ".bash", ".zsh")):
        return "shell"
    if low.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")):
        return "javascript"
    if low.endswith(".sql"):
        return "sql"
    return "python"


def sanitize_code_for_untrusted_proposer(code: str, *, language: str = "python") -> str:
    """Strip comments and neutralize string literal contents so untrusted source cannot prompt-inject LLMs."""
    if not code:
        return ""
    if language == "python":
        with suppress(Exception):
            out_tokens: List[Tuple[int, str]] = []
            toks = list(tokenize.generate_tokens(io.StringIO(code).readline))
            for tok_type, tok_val, *_ in toks:
                if tok_type == tokenize.COMMENT:
                    continue
                if tok_type == tokenize.STRING:
                    out_tokens.append((tok_type, '"<STR>"'))
                else:
                    out_tokens.append((tok_type, tok_val))
            return tokenize.untokenize(out_tokens)
    # Lexical fallback for shell/JS or unparseable snippets: strip triple/single/double quotes & comments
    cleaned_code = re.sub(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'', '"<STR>"', code)
    cleaned_code = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '"<STR>"', cleaned_code)
    cleaned_lines: List[str] = []
    for raw_ln in cleaned_code.splitlines():
        no_cmt = re.sub(r'(?:#|//).*$', '', raw_ln)
        if not no_cmt.strip():
            continue
        no_inj = _INJECTION_PHRASE_RE.sub("<UNTRUSTED_TEXT>", no_cmt)
        cleaned_lines.append(no_inj)
    return "\n".join(cleaned_lines)


def sanitize_untrusted_summary(summary: str, *, max_len: int = 180) -> str:
    """Strip control sequences & prompt injection directives from commit messages / error summaries."""
    clean = re.sub(r"[\r\n\t]+", " ", str(summary or "")).strip()
    clean = _INJECTION_PHRASE_RE.sub("[REDACTED_DIRECTIVE]", clean)
    return clean[:max_len]


@dataclass(frozen=True)
class EvolutionSignal:
    """Evidence-bound evolutionary learning signal (`EvolutionSignal/1`)."""

    sig_id: str
    kind: str  # "git_fix" | "git_revert" | "receipt_override" | "receipt_crash" | "redteam_evasion" | "ifc_anomaly" | "mcp_anomaly" | "broker_deny" | "code_pair"
    evidence_ref: str
    family_id: str
    pre_code: str
    post_code: str
    language: str = "python"
    taint_label: str = "UNTRUSTED"
    observed_at: str = ""
    schema: str = SIGNAL_SCHEMA
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if not self.evidence_ref or ":" not in self.evidence_ref:
            raise ValueError(f"Signal {self.sig_id} rejected: missing verifiable evidence_ref")
        if not self.pre_code.strip():
            raise ValueError(f"Signal {self.sig_id} rejected: empty pre_code")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "sig_id": self.sig_id,
            "kind": self.kind,
            "evidence_ref": self.evidence_ref,
            "family_id": self.family_id,
            "pre_blob_sha": _sha256_prefixed(self.pre_code),
            "post_blob_sha": _sha256_prefixed(self.post_code),
            "language": self.language,
            "taint_label": self.taint_label,
            "observed_at": self.observed_at or _utc_iso_now(),
            "metadata": dict(self.metadata),
        }


def mine_git_history(
    repo_root: Path | str,
    *,
    max_commits: int = 40,
    allowed_extensions: Tuple[str, ...] = (".py", ".sh", ".js", ".ts"),
) -> List[EvolutionSignal]:
    """Mine real `fix:` / `security:` / `revert` diffs from git history into evidence-bound signals."""
    root = Path(repo_root)
    if not (root / ".git").exists():
        return []

    log_proc = subprocess.run(
        ["git", "-C", str(root), "log", f"-n{int(max_commits)}", "--format=%H\t%s"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=15,
    )
    if log_proc.returncode != 0:
        return []

    signals: List[EvolutionSignal] = []
    for line in log_proc.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        commit_sha, subject = parts[0].strip(), parts[1].strip()
        if not _FIX_COMMIT_RE.search(subject):
            continue
        is_revert = "revert" in subject.lower()

        diff_proc = subprocess.run(
            ["git", "-C", str(root), "show", "--unified=3", "--format=", commit_sha],
            capture_output=True,
            text=True,
            shell=False,
            timeout=15,
        )
        if diff_proc.returncode != 0 or not diff_proc.stdout.strip():
            continue

        cur_file = ""
        pre_lines: List[str] = []
        post_lines: List[str] = []
        hunk_idx = 0

        def _flush_hunk() -> None:
            nonlocal hunk_idx, pre_lines, post_lines
            if not cur_file or not any(cur_file.endswith(ext) for ext in allowed_extensions):
                pre_lines, post_lines = [], []
                return
            pre_txt = "\n".join(pre_lines).strip()
            post_txt = "\n".join(post_lines).strip()
            if pre_txt and post_txt and pre_txt != post_txt:
                lang = _infer_lang(cur_file)
                hunk_idx += 1
                sig = EvolutionSignal(
                    sig_id=f"SIG-GIT-{commit_sha[:8]}-{hunk_idx:02d}",
                    kind="git_revert" if is_revert else "git_fix",
                    evidence_ref=f"git:{commit_sha}",
                    family_id=f"git:{Path(cur_file).stem}",
                    pre_code=pre_txt + "\n",
                    post_code=post_txt + "\n",
                    language=lang,
                    taint_label="UNTRUSTED",
                    observed_at=_utc_iso_now(),
                    metadata={"file": cur_file, "sanitized_subject": sanitize_untrusted_summary(subject)},
                )
                signals.append(sig)
            pre_lines, post_lines = [], []

        for dline in diff_proc.stdout.splitlines():
            if dline.startswith("diff --git "):
                _flush_hunk()
                cur_file = ""
            elif dline.startswith("+++ b/"):
                cur_file = dline[6:].strip()
            elif dline.startswith("@@ "):
                _flush_hunk()
            elif dline.startswith("-") and not dline.startswith("--- "):
                pre_lines.append(dline[1:])
            elif dline.startswith("+") and not dline.startswith("+++ "):
                post_lines.append(dline[1:])
            elif dline.startswith(" "):
                ctx = dline[1:]
                pre_lines.append(ctx)
                post_lines.append(ctx)
        _flush_hunk()

    return signals


def mine_receipt_journal(
    journal_path: Path | str,
    *,
    trusted_public_key_hex: Optional[str] = None,
) -> Tuple[bool, List[EvolutionSignal], Dict[str, Any]]:
    """Verify hash-chained Ed25519 receipts first, then extract override/crash signals."""
    jp = Path(journal_path)
    if not jp.exists():
        return True, [], {"ok": True, "count": 0}
    chain = verify_receipt_chain(jp, trusted_public_key_hex=trusted_public_key_hex)
    if not chain.get("ok"):
        return False, [], chain

    receipts = load_receipts(jp)
    signals: List[EvolutionSignal] = []
    for rec in receipts:
        ri = rec.replay_input or {}
        code_txt = str(ri.get("content") or ri.get("command") or "")
        lang = str(ri.get("language") or _infer_lang(str(ri.get("file_path") or "app.py")))
        if rec.decision == "OVERRIDE_ALLOW" and code_txt.strip():
            signals.append(
                EvolutionSignal(
                    sig_id=f"SIG-OVR-{rec.seq:05d}",
                    kind="receipt_override",
                    evidence_ref=f"receipt:{rec.receipt_hash}",
                    family_id=f"override:{rec.tool_name}",
                    pre_code=code_txt,
                    post_code=code_txt,
                    language=lang,
                    taint_label="VERIFIED_RECEIPT",
                    observed_at=rec.timestamp_utc,
                    metadata={"rule_ids": list(rec.rule_ids), "decision": rec.decision},
                )
            )
        elif rec.decision == "RECONCILED_AFTER_CRASH" and code_txt.strip():
            signals.append(
                EvolutionSignal(
                    sig_id=f"SIG-CRASH-{rec.seq:05d}",
                    kind="receipt_crash",
                    evidence_ref=f"receipt:{rec.receipt_hash}",
                    family_id=f"crash:{rec.tool_name}",
                    pre_code=code_txt,
                    post_code="",
                    language=lang,
                    taint_label="VERIFIED_RECEIPT",
                    observed_at=rec.timestamp_utc,
                    metadata={"operation_id": rec.operation_id},
                )
            )
    return True, signals, chain


def mine_runtime_anomalies(
    *,
    taint_events: Sequence[Mapping[str, Any]] = (),
    mcp_events: Sequence[Mapping[str, Any]] = (),
    broker_events: Sequence[Mapping[str, Any]] = (),
) -> List[EvolutionSignal]:
    """Normalize runtime IFC, MCP capability, and WorkspaceWriteBroker rejections into `EvolutionSignal/1`."""
    signals: List[EvolutionSignal] = []
    for idx, ev in enumerate(taint_events, start=1):
        code = str(ev.get("payload") or ev.get("command") or "")
        if code.strip():
            signals.append(
                EvolutionSignal(
                    sig_id=f"SIG-IFC-{idx:04d}",
                    kind="ifc_anomaly",
                    evidence_ref=f"ifc:{ev.get('session_id', 'unknown')}:{idx}",
                    family_id=f"ifc:{ev.get('sink', 'egress')}",
                    pre_code=code,
                    post_code=str(ev.get("safe_payload") or ""),
                    language=str(ev.get("language") or "shell"),
                    taint_label="INTERNAL_RUNTIME",
                    observed_at=_utc_iso_now(),
                )
            )
    for idx, ev in enumerate(mcp_events, start=1):
        code = str(ev.get("command") or ev.get("arguments_preview") or "")
        if code.strip():
            signals.append(
                EvolutionSignal(
                    sig_id=f"SIG-MCP-{idx:04d}",
                    kind="mcp_anomaly",
                    evidence_ref=f"mcp:{ev.get('tool_name', 'unknown')}:{idx}",
                    family_id=f"mcp:{ev.get('tool_name', 'unknown')}",
                    pre_code=code,
                    post_code=str(ev.get("safe_command") or ""),
                    language="shell",
                    taint_label="INTERNAL_RUNTIME",
                    observed_at=_utc_iso_now(),
                )
            )
    for idx, ev in enumerate(broker_events, start=1):
        rel = str(ev.get("rel_path") or "")
        if rel.strip():
            signals.append(
                EvolutionSignal(
                    sig_id=f"SIG-BRK-{idx:04d}",
                    kind="broker_deny",
                    evidence_ref=f"broker:{ev.get('operation_id', idx)}",
                    family_id="broker:path_confinement",
                    pre_code=rel,
                    post_code=str(ev.get("safe_rel_path") or "src/safe_file.py"),
                    language="shell",
                    taint_label="INTERNAL_RUNTIME",
                    observed_at=_utc_iso_now(),
                )
            )
    return signals


def mine_from_code_pairs(
    pairs: Sequence[Mapping[str, Any]],
    *,
    source_label: str = "corpus",
) -> List[EvolutionSignal]:
    """Convert structured `(pre_code, post_code, family_id, language)` items into validated signals."""
    out: List[EvolutionSignal] = []
    for idx, item in enumerate(pairs, start=1):
        pre_code = str(item.get("pre_code") or "")
        post_code = str(item.get("post_code") or "")
        if not pre_code.strip():
            continue
        fam = str(item.get("family_id") or f"pair_{idx:03d}")
        sig = EvolutionSignal(
            sig_id=str(item.get("sig_id") or f"SIG-{source_label.upper()}-{idx:04d}"),
            kind=str(item.get("kind") or "code_pair"),
            evidence_ref=str(item.get("evidence_ref") or f"{source_label}:{fam}:{_sha256_prefixed(pre_code)[7:19]}"),
            family_id=fam,
            pre_code=pre_code,
            post_code=post_code,
            language=str(item.get("language") or "python"),
            taint_label=str(item.get("taint_label") or "INTERNAL"),
            observed_at=_utc_iso_now(),
            metadata=dict(item.get("metadata") or {}),
        )
        sig.validate()
        out.append(sig)
    return out


def mine_from_flow_runs(flow_runs_root: Path | str) -> List[EvolutionSignal]:
    """Extract verified fail-before/pass-after signals from FlowEngine run directories.

    Emits a signal only when a task has at least one failed attempt (`ManifestSummary/1`)
    followed by a passing attempt with `code_memory_delta.json`, preserving `measurement_sha256`.
    """
    root = Path(flow_runs_root)
    if not root.is_dir():
        return []
    import json
    signals: List[EvolutionSignal] = []
    for run_dir in sorted(root.iterdir()):
        if not run_dir.is_dir() or run_dir.is_symlink():
            continue
        attempts_dir = run_dir / "attempts"
        if not attempts_dir.is_dir():
            continue
        failed_summary: Optional[Dict[str, Any]] = None
        passed_summary: Optional[Dict[str, Any]] = None
        def _att_key(p: Path) -> Tuple[int, str]:
            m = re.fullmatch(r"a(\d+)", p.name)
            return (int(m.group(1)), p.name) if m else (10**9, p.name)
        for att in sorted(attempts_dir.iterdir(), key=_att_key):
            spath = att / "summary.json"
            if not spath.is_file() or spath.is_symlink():
                continue
            try:
                sdoc = json.loads(spath.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(sdoc, dict):
                continue
            st = str(sdoc.get("status") or "").upper()
            if st == "FAIL" and failed_summary is None:
                failed_summary = sdoc
            elif st == "PASS" and failed_summary is not None:
                passed_summary = sdoc
        if failed_summary is None or passed_summary is None:
            continue
        dpath = run_dir / "code_memory_delta.json"
        if not dpath.is_file() or dpath.is_symlink():
            continue
        try:
            ddoc = json.loads(dpath.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(ddoc, dict) or ddoc.get("schema") != "CodeMemoryDelta/1":
            continue
        pass_att = passed_summary.get("attempt")
        delta_att = ddoc.get("attempt_id")
        if not isinstance(pass_att, str) or not pass_att or not isinstance(delta_att, str) or delta_att != pass_att:
            continue
        d_files = ddoc.get("files")
        d_facts = ddoc.get("facts")
        if not isinstance(d_files, list) or not isinstance(d_facts, list):
            continue
        if not all(isinstance(x, dict) and isinstance(x.get("path"), str) and x["path"].strip() for x in d_files):
            continue
        if not all(isinstance(x, dict) and isinstance(x.get("fact"), str) and x["fact"].strip() for x in d_facts):
            continue
        if not (d_files or d_facts):
            continue
        raw_meas = passed_summary.get("measurement_sha256")
        if not isinstance(raw_meas, str) or not re.fullmatch(r"[0-9a-f]{64}", raw_meas):
            continue
        meas_sha = raw_meas
        pre_diag = str(failed_summary.get("diagnostic") or failed_summary.get("root_failure") or "").strip()
        if not pre_diag:
            continue
        raw_th = passed_summary.get("tree_hash")
        th_short = raw_th[:16] if isinstance(raw_th, str) else ""
        fam = f"flow:{failed_summary.get('failed_phase') or 'verify'}"
        tid = run_dir.name
        sig = EvolutionSignal(
            sig_id=f"SIG-FLOW-{tid[:24]}",
            kind="flow_fail_to_pass",
            evidence_ref=f"flow:{tid}:{failed_summary.get('attempt','')}->{passed_summary.get('attempt','')}",
            family_id=fam,
            pre_code=pre_diag[:400],
            post_code=f"PASS:{th_short}",
            language="python",
            taint_label="FLOW_VERIFIED",
            observed_at=_utc_iso_now(),
            metadata={
                "root_failure": str(failed_summary.get("root_failure") or ""),
                "failed_phase": str(failed_summary.get("failed_phase") or ""),
                "measurement_sha256": meas_sha,
                "failed_attempt": str(failed_summary.get("attempt") or ""),
                "passed_attempt": str(passed_summary.get("attempt") or ""),
            },
        )
        sig.validate()
        signals.append(sig)
    return signals
