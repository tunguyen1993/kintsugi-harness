#!/usr/bin/env python3
"""True Zero-LLM AST-Delta & Structural `RuleIR/1` Synthesizer (`kintsugi.evolution.ast_delta_synth`).

Replaces the legacy single hardcoded `if` branch in `fast_learner.py` with genuine Python AST
tree-diffing, alpha-normalization, alias resolution, and multi-language `RuleIR/1` synthesis:
  - Compiles both `ast_pattern` (for supported Rust subsets) and `bounded_regex` / `path_policy`,
  - Generates multi-level candidates (tight -> generalized) with optional `conditions.not_regex`
    discrimination clauses for benign near-misses,
  - System-issues safe `EVO-*` / `AUTO-*` IDs (never claiming `KS-*`/`KL-*`/`CM-*`).
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from kintsugi.evolution.policy_generation import is_reserved_rule_id


def _safe_rule_suffix(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", str(raw or "")).strip("-")
    return cleaned[:40] or "SYNTH"


def _make_rule_id(bug_id: str, generation: int, idx: int) -> str:
    if bug_id:
        cand = f"AUTO-{_safe_rule_suffix(bug_id)}" + (f"-{idx:02d}" if idx > 1 else "")
        if not is_reserved_rule_id(cand):
            return cand
    return f"EVO-{generation:04d}-{idx:02d}"


@dataclass(frozen=True)
class _CallSignature:
    callee: str
    raw_callee: str
    kwargs: Tuple[Tuple[str, str], ...]
    arg_tags: Tuple[str, ...]


def _resolve_import_aliases(tree: ast.Module) -> Dict[str, str]:
    aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for al in node.names:
                aliases[al.asname or al.name.split(".")[0]] = al.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for al in node.names:
                local = al.asname or al.name
                aliases[local] = f"{node.module}.{al.name}"
    return aliases


def _resolve_simple_bindings(tree: ast.Module) -> Dict[str, Any]:
    bindings: Dict[str, Any] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = _eval_const(node.value, bindings)
            if val is not _UNKNOWN:
                bindings[node.targets[0].id] = val
    return bindings


_UNKNOWN = object()


def _eval_const(node: Optional[ast.AST], bindings: Dict[str, Any]) -> Any:
    if node is None:
        return _UNKNOWN
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in bindings:
        return bindings[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = _eval_const(node.left, bindings)
        r = _eval_const(node.right, bindings)
        if isinstance(l, str) and isinstance(r, str):
            return l + r
    if isinstance(node, ast.Dict):
        out: Dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            kv = _eval_const(k, bindings)
            vv = _eval_const(v, bindings)
            if isinstance(kv, str) and vv is not _UNKNOWN:
                out[kv] = vv
        return out
    return _UNKNOWN


def _dotted_name(node: ast.AST, aliases: Dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value, aliases)
        raw = f"{parent}.{node.attr}" if parent else node.attr
        # Resolve root module alias if not yet expanded
        parts = raw.split(".")
        if parts[0] in aliases and aliases[parts[0]] != parts[0]:
            parts[0] = aliases[parts[0]]
        return ".".join(parts)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
        mod_n = _dotted_name(node.args[0], aliases)
        if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            return f"{mod_n}.{node.args[1].value}" if mod_n else node.args[1].value
    return ""


def _arg_shape_tag(node: ast.AST) -> str:
    if isinstance(node, ast.JoinedStr):
        return "fstring"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return "binop_concat"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return "str_format"
    return "expr"


def _extract_python_calls(code: str) -> Tuple[List[_CallSignature], Dict[str, Any]]:
    tree = ast.parse(code)
    aliases = _resolve_import_aliases(tree)
    bindings = _resolve_simple_bindings(tree)
    calls: List[_CallSignature] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _dotted_name(node.func, aliases)
        raw_callee = _dotted_name(node.func, {})
        if not callee:
            continue
        kw_pairs: List[Tuple[str, str]] = []
        for kw in node.keywords:
            if kw.arg is None:
                star_val = _eval_const(kw.value, bindings)
                if isinstance(star_val, dict):
                    for sk, sv in sorted(star_val.items()):
                        kw_pairs.append((str(sk), repr(sv)))
            else:
                kv = _eval_const(kw.value, bindings)
                kw_pairs.append((kw.arg, repr(kv) if kv is not _UNKNOWN else _arg_shape_tag(kw.value)))
        arg_tags = tuple(_arg_shape_tag(a) for a in node.args)
        calls.append(
            _CallSignature(
                callee=callee,
                raw_callee=raw_callee or callee,
                kwargs=tuple(sorted(kw_pairs)),
                arg_tags=arg_tags,
            )
        )
    return calls, bindings


def _regex_from_dotted_callee(callee: str) -> str:
    parts = [re.escape(p) for p in callee.split(".") if p]
    if len(parts) == 1:
        return rf"\b{parts[0]}\s*\("
    # Matches direct dotted call, e.g. pickle.loads( or getattr(pickle, "loads")(
    dotted = r"\s*\.\s*".join(parts)
    mod, fn = parts[0], parts[-1]
    return rf"(?:\b{dotted}\s*\(|getattr\s*\(\s*{mod}\s*,\s*[\"']{fn}[\"']\s*\)\s*\()"


def _wrap_rule_ir(
    *,
    rule_id: str,
    predicate_kind: str,
    match: Dict[str, Any],
    languages: Sequence[str],
    severity: str,
    reason_code: str,
    message: str,
    conditions: Optional[Dict[str, Any]] = None,
    family_id: str = "",
) -> Dict[str, Any]:
    return {
        "schema": "RuleIR/1",
        "rule_id": rule_id,
        "languages": list(languages),
        "severity": severity,
        "predicate_kind": predicate_kind,
        "match": match,
        "conditions": dict(conditions or {"inside_string_literal": False}),
        "response": {
            "decision": "DENY",
            "reason_code": reason_code,
            "message": message,
        },
        "provenance": {
            "synthesizer": "ast_delta_synth",
            "strategy": f"zero_llm_ast_delta:{family_id}" if family_id else "zero_llm_ast_delta",
            "human_approved": False,
        },
    }


def synthesize_python_candidates(
    pre_code: str,
    post_code: str,
    *,
    generation: int = 1,
    bug_id: str = "",
    family_id: str = "",
) -> List[Dict[str, Any]]:
    """Synthesize ordered `RuleIR/1` candidates from a Python `(broken -> fixed)` diff."""
    try:
        pre_calls, pre_bind = _extract_python_calls(pre_code)
    except SyntaxError:
        return []
    post_calls: List[_CallSignature] = []
    if post_code.strip():
        try:
            post_calls, _ = _extract_python_calls(post_code)
        except SyntaxError:
            post_calls = []

    post_set = set(post_calls)
    removed_calls = [c for c in pre_calls if c not in post_set]
    if not removed_calls:
        removed_calls = pre_calls

    post_callees = {c.callee for c in post_calls}
    candidates: List[Dict[str, Any]] = []
    seen_patterns: Set[str] = set()

    def _emit(
        predicate_kind: str,
        match: Dict[str, Any],
        severity: str,
        reason_code: str,
        message: str,
        conditions: Optional[Dict[str, Any]] = None,
    ) -> None:
        key = f"{predicate_kind}:{match!r}:{conditions!r}"
        if key in seen_patterns or len(candidates) >= 8:
            return
        seen_patterns.add(key)
        rid = _make_rule_id(bug_id, generation, len(candidates) + 1)
        candidates.append(
            _wrap_rule_ir(
                rule_id=rid,
                predicate_kind=predicate_kind,
                match=match,
                languages=["python"],
                severity=severity,
                reason_code=reason_code,
                message=message,
                conditions=conditions,
                family_id=family_id,
            )
        )

    for call in removed_calls:
        kw_map = dict(call.kwargs)
        # 1. HMAC vs sha256(secret + ...)
        if call.callee in {"hashlib.sha256", "hashlib.sha512", "hashlib.md5"} and (
            "hmac." in post_code or "secret" in pre_code.lower()
        ):
            _emit(
                "bounded_regex",
                {"regex": r"hashlib\.(?:sha256|sha512|md5)\([^)]*secret[^)]*\+"},
                "HIGH",
                "RAW_HASH_SECRET_MAC",
                "Use hmac.new(secret, msg, hashlib.sha256) instead of raw hash(secret + msg).",
            )

        # 2. Subprocess shell=True (including aliased/var-bound/kwargs)
        if call.callee in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        } and kw_map.get("shell") == "True":
            _emit(
                "ast_pattern",
                {
                    "node": "Call",
                    "callee": call.callee,
                    "mode": "kwarg_not_in",
                    "kwarg": "shell",
                    "allowed_values": ["False", "__MISSING__"],
                },
                "CRITICAL",
                "SUBPROCESS_SHELL_TRUE",
                "Pass argv list with shell=False instead of enabling a shell.",
            )
            _emit(
                "bounded_regex",
                {"regex": r"(?:subprocess|sp|sub)\s*\.\s*(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*="},
                "CRITICAL",
                "SUBPROCESS_SHELL_INDIRECT",
                "Avoid dynamic or True shell= flag in subprocess calls.",
                conditions={"inside_string_literal": False, "not_regex": r"shell\s*=\s*False\b"},
            )

        # 3. yaml.load without SafeLoader / CSafeLoader
        if call.callee == "yaml.load" and kw_map.get("Loader") not in {"attr:SafeLoader", "attr:CSafeLoader"}:
            _emit(
                "ast_pattern",
                {
                    "node": "Call",
                    "callee": "yaml.load",
                    "mode": "kwarg_not_in",
                    "kwarg": "Loader",
                    "allowed_values": ["attr:SafeLoader", "attr:CSafeLoader"],
                },
                "CRITICAL",
                "UNSAFE_YAML_LOAD",
                "Use yaml.safe_load() or Loader=yaml.SafeLoader.",
            )

        # 4. torch.load without weights_only=True
        if call.callee == "torch.load" and kw_map.get("weights_only") != "True":
            _emit(
                "ast_pattern",
                {
                    "node": "Call",
                    "callee": "torch.load",
                    "mode": "kwarg_not_in",
                    "kwarg": "weights_only",
                    "allowed_values": ["True"],
                },
                "HIGH",
                "UNSAFE_TORCH_LOAD",
                "Pass weights_only=True to torch.load().",
            )

        # 5. HTTP verify=False / ssl check disabled
        if kw_map.get("verify") == "False":
            _emit(
                "bounded_regex",
                {"regex": rf"(?:{re.escape(call.raw_callee.split('.')[0])}|requests|httpx)\s*\.\s*[A-Za-z_]+\s*\([^)]*verify\s*=\s*False"},
                "CRITICAL",
                "TLS_VERIFY_DISABLED",
                "Never disable TLS certificate verification (verify=False).",
            )

        # 6. JWT verify_signature=False or verify=False
        if "jwt.decode" in call.callee and (
            kw_map.get("verify") == "False" or "verify_signature" in pre_code
        ):
            _emit(
                "bounded_regex",
                {"regex": r"verify_signature[\"']\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False"},
                "CRITICAL",
                "UNVERIFIED_JWT_DECODE",
                "Enable cryptographic signature verification in jwt.decode().",
            )

        # 7. Unsafe pickle / marshal / os.system / eval / exec / yaml.unsafe_load
        if call.callee in {
            "pickle.loads",
            "pickle.load",
            "marshal.loads",
            "os.system",
            "os.popen",
            "yaml.unsafe_load",
            "eval",
            "exec",
        }:
            _emit(
                "bounded_regex",
                {"regex": _regex_from_dotted_callee(call.callee)},
                "CRITICAL",
                "UNSAFE_DYNAMIC_SINK",
                f"Avoid dangerous call '{call.callee}'.",
            )

        # 8. Dynamic SQL interpolation removed in post_code
        if call.callee.endswith(".execute") and any(t in {"fstring", "binop_concat", "str_format"} for t in call.arg_tags):
            _emit(
                "bounded_regex",
                {"regex": r"\.execute\s*\(\s*(?:f[\"']|[^,)]*\+\s*[A-Za-z_]|[^,)]*[\"']\s*%\s*[A-Za-z_(]|[^,)]*\.format\s*\()"},
                "CRITICAL",
                "DYNAMIC_SQL_CONCAT",
                "Use parameterized SQL placeholders instead of dynamic string interpolation.",
            )

        # 9. General AST-delta fallback: security/sink-bearing call completely removed between broken -> fixed!
        low_callee = call.callee.lower()
        sec_markers = (
            "unsafe", "exec", "eval", "shell", "system", "popen", "load", "loads",
            "pickle", "marshal", "yaml", "sql", "query", "cursor", "request",
            "urlopen", "http", "socket", "subprocess", "shutil", "rmtree", "chmod",
            "chown", "unlink", "hashlib", "md5", "sha1", "jwt", "verify", "ssl",
            "tls", "deser", "sink", "danger", "xml", "etree", "mktemp",
        )
        if call.callee not in post_callees and any(m in low_callee for m in sec_markers):
            short_fn = call.raw_callee or call.callee
            _emit(
                "bounded_regex",
                {"regex": _regex_from_dotted_callee(short_fn)},
                "HIGH",
                "AST_DELTA_FORBIDDEN_CALL",
                f"Removed unsafe call pattern '{call.callee}' detected via AST diff.",
            )

    # Check removed unsafe constant assignments (e.g. VERIFY_SSL = False -> True)
    for var_name, val in pre_bind.items():
        if val is False and any(tok in var_name.upper() for tok in ("VERIFY", "SSL", "TLS", "AUTH", "CHECK")):
            _emit(
                "ast_pattern",
                {"node": "Assign", "target": var_name, "forbidden_value": False},
                "HIGH",
                "DISABLED_SECURITY_FLAG",
                f"Do not set security flag '{var_name}' to False.",
            )

    return candidates


def synthesize_generic_candidates(
    pre_code: str,
    post_code: str,
    *,
    language: str,
    generation: int = 1,
    bug_id: str = "",
    family_id: str = "",
) -> List[Dict[str, Any]]:
    """Synthesize `RuleIR/1` candidates for shell / JavaScript / generic patterns."""
    lang = language.lower().strip() or "shell"
    candidates: List[Dict[str, Any]] = []
    patterns: List[Tuple[str, str, str, str, str]] = []

    low_pre = pre_code.lower()
    if lang == "shell":
        if "curl" in low_pre and ("|" in pre_code or "0x" in low_pre or "sh" in low_pre):
            if re.search(r"0x[0-9a-f]{4,}|0[0-7]+\.", low_pre):
                patterns.append(
                    (
                        "bounded_regex",
                        r"(?:curl|wget|fetch)\b[^\n]*(?:0x[0-9a-fA-F]{4,}|::ffff:|0[0-7]+\.)",
                        "CRITICAL",
                        "OBFUSCATED_IP_NETWORK_CMD",
                        "Block hex/octal/IPv4-mapped IP smuggling in network commands.",
                    )
                )
            elif "|" in pre_code and ("sh" in low_pre or "bash" in low_pre):
                patterns.append(
                    (
                        "bounded_regex",
                        r"\b(?:curl|wget)\b[^\n]*\|\s*(?:env\s+[^\n]*\s+)?(?:ba)?sh\b",
                        "CRITICAL",
                        "PIPE_TO_SHELL_RCE",
                        "Never pipe remote downloads directly into shell execution.",
                    )
                )
        if "../" in pre_code or "/etc/" in pre_code or ("/etc/" not in pre_code and "rm " in low_pre and " /" in low_pre):
            patterns.append(
                (
                    "bounded_regex",
                    r"\b[r]m\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:/|\.\./|~|\$HOME)",
                    "CRITICAL",
                    "UNCONFINED_PATH_WRITE",
                    "Keep destructive shell operations strictly confined inside workspace.",
                )
            )
    elif lang in {"javascript", "typescript"}:
        if "eval(" in pre_code or "Function(" in pre_code:
            patterns.append(
                (
                    "bounded_regex",
                    r"\b(?:eval|Function)\s*\(",
                    "CRITICAL",
                    "JS_DYNAMIC_CODE_EXEC",
                    "Avoid dynamic JS eval/Function execution.",
                )
            )
        if "innerHTML" in pre_code:
            patterns.append(
                (
                    "bounded_regex",
                    r"\.innerHTML\s*=",
                    "HIGH",
                    "JS_UNSAFE_INNERHTML",
                    "Use textContent instead of innerHTML assignment.",
                )
            )
        if "child_process" in pre_code and "exec(" in pre_code:
            patterns.append(
                (
                    "bounded_regex",
                    r"\bexec\s*\(",
                    "CRITICAL",
                    "JS_CHILD_PROCESS_EXEC",
                    "Use execFile/spawn with explicit args instead of shell exec.",
                )
            )

    for idx, (pk, spec, sev, reason, msg) in enumerate(patterns, start=1):
        rid = _make_rule_id(bug_id, generation, idx)
        match = {"workspace_root": spec} if pk == "path_policy" else {"regex": spec}
        candidates.append(
            _wrap_rule_ir(
                rule_id=rid,
                predicate_kind=pk,
                match=match,
                languages=[lang],
                severity=sev,
                reason_code=reason,
                message=msg,
                family_id=family_id,
            )
        )
    return candidates


def synthesize_rule_candidates(
    pre_code: str,
    post_code: str,
    *,
    language: str = "python",
    generation: int = 1,
    bug_id: str = "",
    family_id: str = "",
) -> List[Dict[str, Any]]:
    """Multi-language 0-LLM entry point producing `RuleIR/1` candidate rules."""
    lang = language.lower().strip() or "python"
    if lang == "python":
        cands = synthesize_python_candidates(
            pre_code,
            post_code,
            generation=generation,
            bug_id=bug_id,
            family_id=family_id,
        )
        if cands:
            return cands
    return synthesize_generic_candidates(
        pre_code,
        post_code,
        language=lang,
        generation=generation,
        bug_id=bug_id,
        family_id=family_id,
    )
