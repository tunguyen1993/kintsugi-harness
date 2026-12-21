"""Criteria-to-executed-test binding and 3-channel collection diff (`kintsugi.flow.criteria_binding`)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from collections import Counter
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from kintsugi.runtime.review_sanitizer import build_measurement_provenance

CRITERIA_BINDING_SCHEMA = "KintsugiCriteriaBinding/1"

_PYTEST_NODEID_RE = re.compile(r"^([A-Za-z0-9_./\\-]+\.py)::(.+)$")
_TEST_FILE_RE = re.compile(r"(?:^|/)(?:test_[^/]*\.py|[^/]*_test\.py)$")
_ADVERSE_AST_VERDICTS = frozenset({"CHANGED_OR_WEAKENED", "PARSE_OR_IO_ERROR"})

_NODEID_PLUGIN_SOURCE = (
    "import json, os\n"
    "def pytest_collection_finish(session):\n"
    "    out = os.environ.get('KINTSUGI_COLLECT_OUT', '')\n"
    "    if not out:\n"
    "        return\n"
    "    ids = [str(it.nodeid).replace('\\\\', '/') for it in session.items]\n"
    "    with open(out, 'w', encoding='utf-8') as fh:\n"
    "        json.dump({'nodeids': ids, 'count': len(ids)}, fh)\n"
)


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse_test_specifier(spec: str) -> Dict[str, str]:
    """Parse a pytest node ID (`path.py::Class::test[param]`) or bare file specifier."""
    raw = str(spec or "").strip()
    if not raw:
        return {"raw": "", "file": "", "selector": "", "kind": "empty"}
    m = _PYTEST_NODEID_RE.match(raw)
    if m:
        file_part = m.group(1).replace("\\", "/")
        selector = m.group(2).strip()
        if not selector:
            return {"raw": raw, "file": file_part, "selector": "", "kind": "bare_file"}
        return {"raw": f"{file_part}::{selector}", "file": file_part, "selector": selector, "kind": "nodeid"}
    norm = raw.replace("\\", "/")
    if norm.endswith(".py") or _TEST_FILE_RE.search(norm):
        return {"raw": norm, "file": norm, "selector": "", "kind": "bare_file"}
    return {"raw": raw, "file": "", "selector": raw, "kind": "symbol"}


def is_bare_test_file_specifier(spec: str) -> bool:
    """Return True when a specifier names only a file without a specific test selector."""
    return parse_test_specifier(spec)["kind"] == "bare_file"


def _norm_nodeid_list(ids: Sequence[str]) -> List[str]:
    return sorted(str(raw).strip().replace("\\", "/") for raw in ids if str(raw or "").strip())


def _env_key(env: Mapping[str, Any]) -> Tuple[str, str, str]:
    return (
        str(env.get("interpreter_sha256") or env.get("python_version") or "").strip(),
        str(env.get("pytest_version") or "").strip(),
        str(env.get("plugins_sha256") or "").strip(),
    )


def compare_collected_nodeids(
    base_ids: Sequence[str],
    head_ids: Sequence[str],
    *,
    base_env: Optional[Mapping[str, Any]] = None,
    head_env: Optional[Mapping[str, Any]] = None,
    include_ids: bool = False,
) -> Dict[str, Any]:
    """Compare selected test node-ID multisets between base and head revisions.

    Emits aggregate counts and SHA-256 digests by default. Equal counts with swapped
    test IDs emit `CHANGED`; incomplete or mismatched provenance emits `INCOMPARABLE`.
    """
    b_env = dict(base_env or {})
    h_env = dict(head_env or {})
    b_norm = _norm_nodeid_list(base_ids)
    h_norm = _norm_nodeid_list(head_ids)
    b_sha = _canonical_sha256(b_norm)
    h_sha = _canonical_sha256(h_norm)

    b_key = _env_key(b_env)
    h_key = _env_key(h_env)
    if (b_key != h_key) and (any(b_key) or any(h_key)):
        return {
            "verdict": "INCOMPARABLE",
            "reason": "ENVIRONMENT_MISMATCH",
            "base_count": len(b_norm),
            "head_count": len(h_norm),
            "removed": 0,
            "added": 0,
            "base_ids_sha256": b_sha,
            "head_ids_sha256": h_sha,
        }

    b_ctr = Counter(b_norm)
    h_ctr = Counter(h_norm)
    removed_ctr = b_ctr - h_ctr
    added_ctr = h_ctr - b_ctr
    removed_n = sum(removed_ctr.values())
    added_n = sum(added_ctr.values())

    if removed_n == 0 and added_n == 0:
        verdict = "UNCHANGED"
    elif removed_n == 0 and added_n > 0:
        verdict = "EXPANDED"
    elif removed_n > 0 and added_n == 0:
        verdict = "REDUCED"
    else:
        verdict = "CHANGED"

    res: Dict[str, Any] = {
        "verdict": verdict,
        "base_count": len(b_norm),
        "head_count": len(h_norm),
        "removed": removed_n,
        "added": added_n,
        "base_ids_sha256": b_sha,
        "head_ids_sha256": h_sha,
    }
    if include_ids:
        res["removed_ids"] = sorted(removed_ctr.elements())
        res["added_ids"] = sorted(added_ctr.elements())
    return res


def _hash_file_sha256(path_str: str) -> str:
    try:
        p = Path(path_str)
        if not p.is_file():
            return ""
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _minimal_collect_env(tmp_dir: str, out_json: str) -> Dict[str, str]:
    import site

    env: Dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": tmp_dir,
        "TMPDIR": tmp_dir,
        "PYTHONDONTWRITEBYTECODE": "1",
        "KINTSUGI_COLLECT_OUT": out_json,
    }
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    py_paths = [tmp_dir]
    try:
        user_sp = site.getusersitepackages()
        if user_sp and Path(user_sp).is_dir():
            py_paths.append(user_sp)
    except Exception as exc:
        env["KINTSUGI_COLLECT_NOTE"] = type(exc).__name__
    env["PYTHONPATH"] = os.pathsep.join(py_paths)
    return env


def _probe_pytest_env(python_exe: str, cwd: Path, env: Dict[str, str], timeout: int = 15) -> Tuple[Optional[Dict[str, str]], str]:
    probe_code = (
        "import importlib.metadata, json, platform\n"
        "import pytest\n"
        "plugs = []\n"
        "for d in importlib.metadata.distributions():\n"
        "    if any(getattr(ep, 'group', '') == 'pytest11' for ep in d.entry_points):\n"
        "        plugs.append(f\"{d.metadata.get('Name','')}=={d.version}\")\n"
        "print(json.dumps({'python_version': platform.python_version(), 'pytest_version': pytest.__version__, 'plugins': sorted(plugs)}))\n"
    )
    try:
        proc = subprocess.run([python_exe, "-c", probe_code], cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout, check=False)
        if proc.returncode != 0:
            return None, "PROVENANCE_PROBE_FAILED"
        doc = json.loads(proc.stdout.strip() or "{}")
        py_v = str(doc.get("python_version") or "").strip()
        pt_v = str(doc.get("pytest_version") or "").strip()
        interp_sha = _hash_file_sha256(python_exe)
        if not py_v or not pt_v or not interp_sha:
            return None, "INCOMPLETE_PROVENANCE"
        plugs = sorted(str(x) for x in doc.get("plugins", []))
        return {
            "interpreter_sha256": interp_sha,
            "python_version": py_v,
            "pytest_version": pt_v,
            "plugins_sha256": _canonical_sha256(plugs),
        }, ""
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, "PROVENANCE_PROBE_ERROR"


def collect_pytest_nodeids_isolated(
    repo_dir: Path | str,
    *,
    extra_args: Sequence[str] = (),
    python_exe: Optional[str] = None,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Explicit opt-in pytest collector using a hook plugin immune to `-q` / `addopts` formatting.

    Runs with a minimal sanitized environment (no host secrets inherited).
    """
    rdir = Path(repo_dir).resolve()
    py = python_exe or sys.executable
    sel_sha = _canonical_sha256({"argv": list(extra_args), "cwd_name": rdir.name})
    with tempfile.TemporaryDirectory(prefix="kg-col-") as tmp:
        plugin_path = Path(tmp) / "_kg_nodeid_collector.py"
        out_path = Path(tmp) / "nodeids.json"
        plugin_path.write_text(_NODEID_PLUGIN_SOURCE, encoding="utf-8")
        env = _minimal_collect_env(tmp, str(out_path))
        env_info, probe_err = _probe_pytest_env(py, rdir, env, timeout=min(timeout, 15))
        if probe_err or env_info is None:
            return {"status": "INCOMPARABLE", "reason": probe_err or "PROBE_FAILED", "nodeids": [], "env": {}, "selection_sha256": sel_sha}
        cmd = [py, "-m", "pytest", "--collect-only", "-p", "_kg_nodeid_collector", *list(extra_args)]
        try:
            proc = subprocess.run(cmd, cwd=str(rdir), env=env, capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "ERROR", "reason": "COLLECT_TIMEOUT", "nodeids": [], "env": env_info, "selection_sha256": sel_sha}
        except OSError as exc:
            return {"status": "ERROR", "reason": f"COLLECT_OS_ERROR:{type(exc).__name__}", "nodeids": [], "env": env_info, "selection_sha256": sel_sha}
        if proc.returncode not in (0, 5):
            return {"status": "ERROR", "reason": f"COLLECT_EXIT_{proc.returncode}", "nodeids": [], "env": env_info, "selection_sha256": sel_sha}
        if not out_path.is_file():
            return {"status": "ERROR", "reason": "COLLECT_PLUGIN_OUTPUT_MISSING", "nodeids": [], "env": env_info, "selection_sha256": sel_sha}
        try:
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            raw_ids = doc.get("nodeids")
            if not isinstance(raw_ids, list):
                return {"status": "ERROR", "reason": "INVALID_COLLECT_OUTPUT", "nodeids": [], "env": env_info, "selection_sha256": sel_sha}
            nodeids = _norm_nodeid_list(raw_ids)
        except (OSError, ValueError, json.JSONDecodeError):
            return {"status": "ERROR", "reason": "CORRUPT_COLLECT_OUTPUT", "nodeids": [], "env": env_info, "selection_sha256": sel_sha}
    return {
        "status": "OK",
        "nodeids": nodeids,
        "count": len(nodeids),
        "ids_sha256": _canonical_sha256(nodeids),
        "env": env_info,
        "selection_sha256": sel_sha,
    }


def _match_executed_test(spec: Dict[str, str], tests: Sequence[Mapping[str, Any]]) -> Tuple[bool, str]:
    if spec["kind"] == "bare_file":
        return False, "BARE_FILENAME_NOT_SUFFICIENT"
    if spec["kind"] == "empty":
        return False, "EMPTY_TEST_SPECIFIER"
    matches: List[Mapping[str, Any]] = []
    for item in tests:
        tid = str(item.get("id") or "").strip().replace("\\", "/")
        if not tid:
            continue
        if spec["kind"] == "nodeid" and (tid == spec["raw"] or tid.startswith(spec["raw"] + "[")):
            matches.append(item)
        elif spec["kind"] == "symbol" and (tid.endswith("::" + spec["selector"]) or tid == spec["selector"]):
            matches.append(item)
    if not matches:
        return False, "TEST_NOT_EXECUTED"
    if spec["kind"] == "symbol" and len(matches) > 1:
        return False, "AMBIGUOUS_TEST_SPECIFIER"
    for m in matches:
        st = str(m.get("status") or "").strip().lower()
        if st != "passed":
            return False, f"TEST_STATUS_{st.upper() or 'UNKNOWN'}"
    return True, "BOUND_PASSED"


def bind_criteria_to_execution(
    criteria_items: Sequence[Mapping[str, Any]],
    execution_evidence: Optional[Mapping[str, Any]],
    *,
    ast_verdict: str = "NO_TEST_CHANGES",
    collection_result: Optional[Mapping[str, Any]] = None,
    expected_tree_hash: str = "",
    expected_attempt_id: str = "",
    expected_command_digest: str = "",
    measurement_sha256: str = "",
    execution_evidence_provided: bool = False,
) -> Dict[str, Any]:
    """Bind required criteria to freshly executed test IDs across 3 independent verdict channels."""
    coll_verdict = str((collection_result or {}).get("verdict") or "NOT_RUN")
    coll_ok = coll_verdict in ("UNCHANGED", "EXPANDED", "NOT_RUN")
    coll_block = dict(collection_result) if collection_result else {"verdict": "NOT_RUN", "base_count": 0, "head_count": 0, "removed": 0, "added": 0}
    ast_ok = str(ast_verdict or "") not in _ADVERSE_AST_VERDICTS

    ev: Optional[Mapping[str, Any]] = None
    ev_error = ""
    tests_list: List[Mapping[str, Any]] = []
    if execution_evidence is None and not execution_evidence_provided:
        exec_verdict = "NOT_RUN"
    elif not isinstance(execution_evidence, Mapping):
        exec_verdict = "ERROR"
        ev_error = "INVALID_EVIDENCE_SCHEMA"
    else:
        ev = execution_evidence
        ev_tree = str(ev.get("tree_hash") or "")
        ev_att = str(ev.get("attempt_id") or "")
        ev_cmd = str(ev.get("command_digest") or "")
        raw_tests = ev.get("tests")
        if expected_tree_hash and ev_tree != expected_tree_hash:
            ev_error = "STALE_TREE_HASH"
        elif expected_attempt_id and ev_att != expected_attempt_id:
            ev_error = "STALE_ATTEMPT_ID"
        elif expected_command_digest and ev_cmd != expected_command_digest:
            ev_error = "COMMAND_DIGEST_MISMATCH"
        elif not ev_cmd:
            ev_error = "MISSING_COMMAND_DIGEST"
        elif not isinstance(raw_tests, list):
            ev_error = "INVALID_TESTS_SCHEMA"
        else:
            tests_list = [t for t in raw_tests if isinstance(t, Mapping)]
        if ev_error:
            exec_verdict = "ERROR"
        elif not tests_list:
            exec_verdict = "ERROR"
            ev_error = "NO_TESTS_IN_EVIDENCE"
        else:
            statuses = [str(t.get("status") or "").strip().lower() for t in tests_list]
            if any(s in ("failed", "error", "xpass") for s in statuses):
                exec_verdict = "FAIL"
            elif all(s in ("passed", "skipped", "xfail") for s in statuses):
                exec_verdict = "PASS" if any(s == "passed" for s in statuses) else "ERROR"
            else:
                exec_verdict = "ERROR"
                ev_error = "UNKNOWN_TEST_STATUS"

    passed_cnt = sum(1 for t in tests_list if str(t.get("status") or "").lower() == "passed")
    failed_cnt = sum(1 for t in tests_list if str(t.get("status") or "").lower() in ("failed", "error"))
    skipped_cnt = sum(1 for t in tests_list if str(t.get("status") or "").lower() in ("skipped", "xfail"))

    bindings: List[Dict[str, Any]] = []
    all_bound_ok = ast_ok and coll_ok
    for crit in criteria_items:
        cid = str(crit.get("id") or "")
        required = bool(crit.get("required", True))
        vkind = str(crit.get("verification_kind") or "runtime_cmd")
        specs = crit.get("test_ids") or ([crit.get("test_id")] if crit.get("test_id") else [])
        if not required:
            bindings.append({"criterion_id": cid, "required": False, "passed": True, "reason": "OPTIONAL"})
            continue
        if vkind == "test_id" or specs:
            if exec_verdict == "NOT_RUN" or ev_error:
                bindings.append({"criterion_id": cid, "required": True, "passed": False, "reason": ev_error or "EXECUTION_NOT_RUN"})
                all_bound_ok = False
                continue
            spec_list = [parse_test_specifier(str(s)) for s in specs if str(s or "").strip()]
            if not spec_list:
                bindings.append({"criterion_id": cid, "required": True, "passed": False, "reason": "MISSING_TEST_SPECIFIER"})
                all_bound_ok = False
                continue
            reasons = [_match_executed_test(sp, tests_list) for sp in spec_list]
            crit_ok = all(ok for ok, _ in reasons)
            bindings.append({"criterion_id": cid, "required": True, "passed": crit_ok, "reason": "BOUND_PASSED" if crit_ok else ";".join(r for ok, r in reasons if not ok)})
            if not crit_ok:
                all_bound_ok = False
        else:
            bindings.append({"criterion_id": cid, "required": True, "passed": True, "reason": "NON_TEST_ID_CRITERION"})

    if exec_verdict in ("FAIL", "ERROR") or (ev is not None and ev_error):
        all_bound_ok = False

    if not measurement_sha256:
        prov = build_measurement_provenance(
            scope="criteria_binding",
            head_tree=expected_tree_hash,
            base_selection_sha256=str(coll_block.get("base_ids_sha256") or ""),
            head_selection_sha256=str(coll_block.get("head_ids_sha256") or ""),
        )
        measurement_sha256 = prov["measurement_sha256"]

    return {
        "schema": CRITERIA_BINDING_SCHEMA,
        "ast_verdict": ast_verdict,
        "collection": coll_block,
        "execution": {
            "verdict": exec_verdict,
            "error": ev_error,
            "passed": passed_cnt,
            "failed": failed_cnt,
            "skipped": skipped_cnt,
        },
        "measurement_ref": f"sha256:{measurement_sha256}",
        "measurement_sha256": measurement_sha256,
        "required_channels": ["ast_verdict", "collection", "execution"],
        "bindings": bindings,
        "passed": all_bound_ok,
    }
