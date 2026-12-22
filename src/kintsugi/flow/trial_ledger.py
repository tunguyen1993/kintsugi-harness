"""Two-layer trial accounting ledger (`HarnessTrialLedger/1`): logical nodes vs physical attempts."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping

from kintsugi.flow.guards import scan_bytes_leaks_chunked
from kintsugi.flow.trial_plan import TrialSpec, validate_trial_plan
from kintsugi.runtime.review_sanitizer import defang_control_tokens

TRIAL_LEDGER_SCHEMA = "HarnessTrialLedger/1"
TERMINAL_OUTCOMES = frozenset({"passed", "failed", "skipped", "cancelled"})
FAILURE_KINDS = frozenset({"", "kept_base", "invalid_candidate", "execution_failed", "budget_exceeded", "timeout"})


def _scrub_error(error: Any) -> str:
    raw = str(error or "")[:300]
    if not raw:
        return ""
    if scan_bytes_leaks_chunked(raw.encode("utf-8"), public_external=True):
        return "[REDACTED_DLP]"
    return defang_control_tokens(raw)[:300]


def _nonneg_int(value: Any, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"INVALID_NONNEG_INT:{name}:{value!r}")
    return value


class TrialLedger:
    """Tracks logical DAG completion separately from physical retries, cache hits, tokens, and latency."""

    def __init__(self, plan: Mapping[str, Any]) -> None:
        check = validate_trial_plan(plan)
        if not check["ok"]:
            raise ValueError(f"INVALID_TRIAL_PLAN:{','.join(check['errors'])}")
        self._plan_sha256: str = str(plan["plan_sha256"])
        self._task_id: str = str(plan["task_id"])
        self._spec: Dict[str, Any] = TrialSpec.from_mapping(plan["spec"]).to_dict()
        self._nodes: Dict[str, Dict[str, Any]] = {str(n["node_id"]): dict(n) for n in plan["nodes"]}
        self._terminal: Dict[str, Dict[str, Any]] = {}
        self._attempts: List[Dict[str, Any]] = []
        self._violations: List[str] = []

    def record_attempt(
        self,
        node_id: str,
        *,
        outcome: str,
        execution_status: str = "completed",
        delivery_status: str = "delivered",
        verification_status: str = "pending",
        input_tokens: int = 0,
        output_tokens: int = 0,
        latency_ms: int = 0,
        cached: bool = False,
        kept_base: bool = False,
        is_llm_session: bool = False,
        failure_kind: str = "",
        is_retry: bool = False,
        finalize: bool = True,
        error: str = "",
    ) -> Dict[str, Any]:
        """Record one physical attempt for `node_id` and optionally seal its unique logical terminal state."""
        nid = str(node_id or "").strip()
        if nid not in self._nodes:
            self._violations.append(f"UNKNOWN_NODE_ID:{nid}")
            raise ValueError(f"UNKNOWN_NODE_ID:{nid}")
        if outcome not in TERMINAL_OUTCOMES:
            raise ValueError(f"INVALID_OUTCOME:{outcome!r}")
        if failure_kind not in FAILURE_KINDS:
            raise ValueError(f"INVALID_FAILURE_KIND:{failure_kind!r}")
        in_tok = _nonneg_int(input_tokens, "input_tokens")
        out_tok = _nonneg_int(output_tokens, "output_tokens")
        lat_ms = _nonneg_int(latency_ms, "latency_ms")
        for bname, bval in (("cached", cached), ("kept_base", kept_base), ("is_llm_session", is_llm_session), ("is_retry", is_retry), ("finalize", finalize)):
            if type(bval) is not bool:
                raise ValueError(f"INVALID_BOOL:{bname}")

        if outcome == "passed" and str(execution_status) in ("cancelled", "failed", "timeout", "error"):
            self._violations.append(f"CONTRADICTORY_OUTCOME_STATUS:{nid}")
            raise ValueError(f"CONTRADICTORY_OUTCOME_STATUS:{outcome}:{execution_status}")
        if nid in self._terminal:
            self._violations.append(f"DUPLICATE_TERMINAL_NODE:{nid}")
            raise ValueError(f"DUPLICATE_TERMINAL_NODE:{nid}")

        role = str(self._nodes[nid]["role"])
        attempt = {
            "attempt_index": len(self._attempts) + 1,
            "node_id": nid,
            "role": role,
            "outcome": outcome,
            "execution_status": str(execution_status),
            "delivery_status": str(delivery_status),
            "verification_status": str(verification_status),
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "latency_ms": lat_ms,
            "cached": cached,
            "kept_base": kept_base,
            "is_llm_session": is_llm_session,
            "failure_kind": failure_kind,
            "is_retry": is_retry,
            "finalized": finalize,
            "error": _scrub_error(error),
        }
        self._attempts.append(attempt)
        if finalize:
            self._terminal[nid] = {
                "node_id": nid,
                "role": role,
                "outcome": outcome,
                "execution_status": str(execution_status),
                "delivery_status": str(delivery_status),
                "verification_status": str(verification_status),
                "cached": cached,
                "kept_base": kept_base,
                "failure_kind": failure_kind,
            }
        return dict(attempt)

    def reconcile_costs(self) -> Dict[str, Any]:
        """Aggregate baseline and candidate physical costs separately plus budget ceiling checks."""
        base_in = base_out = base_lat = 0
        cand_in = cand_out = cand_lat = 0
        actual_rollouts = actual_llm = cache_hits = retries = 0

        for att in self._attempts:
            if att["cached"]:
                cache_hits += 1
            elif att["outcome"] == "skipped" or (att["outcome"] == "cancelled" and att["failure_kind"] == "budget_exceeded"):
                pass
            else:
                actual_rollouts += 1
            if att["is_llm_session"]:
                actual_llm += 1
            if att["is_retry"]:
                retries += 1
            if att["role"] == "baseline":
                base_in += att["input_tokens"]
                base_out += att["output_tokens"]
                base_lat += att["latency_ms"]
            else:
                cand_in += att["input_tokens"]
                cand_out += att["output_tokens"]
                cand_lat += att["latency_ms"]

        total_in = base_in + cand_in
        total_out = base_out + cand_out
        total_lat = base_lat + cand_lat

        exceeded: List[str] = []
        if actual_llm > int(self._spec["max_llm_sessions"]):
            exceeded.append("max_llm_sessions")
        if actual_rollouts > int(self._spec["max_rollouts"]):
            exceeded.append("max_rollouts")
        if total_in > int(self._spec["max_input_tokens"]):
            exceeded.append("max_input_tokens")
        if total_out > int(self._spec["max_output_tokens"]):
            exceeded.append("max_output_tokens")
        if total_lat > int(self._spec["max_latency_ms"]):
            exceeded.append("max_latency_ms")

        return {
            "actual_attempts": len(self._attempts),
            "actual_rollouts": actual_rollouts,
            "actual_llm_sessions": actual_llm,
            "cache_hits": cache_hits,
            "retries": retries,
            "baseline_input_tokens": base_in,
            "baseline_output_tokens": base_out,
            "baseline_latency_ms": base_lat,
            "candidate_input_tokens": cand_in,
            "candidate_output_tokens": cand_out,
            "candidate_latency_ms": cand_lat,
            "total_input_tokens": total_in,
            "total_output_tokens": total_out,
            "total_latency_ms": total_lat,
            "budget_exceeded": exceeded,
        }

    def assert_complete(self) -> Dict[str, Any]:
        """Verify strict accounting identity `planned == passed + failed + skipped + cancelled`."""
        counts = {"passed": 0, "failed": 0, "skipped": 0, "cancelled": 0}
        kept_base_nodes: List[str] = []
        invalid_nodes: List[str] = []
        exec_failed_nodes: List[str] = []
        for nid, term in self._terminal.items():
            counts[term["outcome"]] += 1
            if term["kept_base"]:
                kept_base_nodes.append(nid)
            if term["failure_kind"] == "invalid_candidate":
                invalid_nodes.append(nid)
            if term["failure_kind"] == "execution_failed":
                exec_failed_nodes.append(nid)

        missing = sorted(nid for nid in self._nodes if nid not in self._terminal)
        planned = len(self._nodes)
        terminal_sum = sum(counts.values())
        costs = self.reconcile_costs()
        errors: List[str] = list(self._violations)
        if missing:
            errors.append(f"MISSING_NODES:{','.join(missing)}")
        if planned != terminal_sum:
            errors.append(f"IDENTITY_MISMATCH:{planned}!={terminal_sum}")
        if costs["budget_exceeded"]:
            errors.append(f"BUDGET_EXCEEDED:{','.join(costs['budget_exceeded'])}")

        return {
            "ok": not errors,
            "planned": planned,
            "terminal_total": terminal_sum,
            "counts": counts,
            "missing_nodes": missing,
            "kept_base_nodes": sorted(kept_base_nodes),
            "invalid_candidate_nodes": sorted(invalid_nodes),
            "execution_failed_nodes": sorted(exec_failed_nodes),
            "costs": costs,
            "errors": errors,
        }

    def to_dict(self) -> Dict[str, Any]:
        comp = self.assert_complete()
        return {
            "schema": TRIAL_LEDGER_SCHEMA,
            "task_id": self._task_id,
            "plan_sha256": self._plan_sha256,
            "terminal_nodes": {k: dict(v) for k, v in sorted(self._terminal.items())},
            "attempts": [dict(a) for a in self._attempts],
            "violations": list(self._violations),
            "summary": comp,
        }


def verify_trial_ledger(plan: Mapping[str, Any], ledger_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Re-verify a serialized `HarnessTrialLedger/1` document against its locked `HarnessTrialPlan/1`."""
    plan_check = validate_trial_plan(plan)
    if not plan_check["ok"]:
        return {"ok": False, "errors": [f"INVALID_PLAN:{e}" for e in plan_check["errors"]]}
    if not isinstance(ledger_doc, Mapping) or ledger_doc.get("schema") != TRIAL_LEDGER_SCHEMA:
        return {"ok": False, "errors": ["INVALID_LEDGER_SCHEMA"]}
    if str(ledger_doc.get("plan_sha256") or "") != str(plan["plan_sha256"]):
        return {"ok": False, "errors": ["PLAN_SHA256_MISMATCH"]}
    if ledger_doc.get("task_id") != plan["task_id"]:
        return {"ok": False, "errors": ["TASK_ID_MISMATCH"]}
    raw_attempts = ledger_doc.get("attempts")
    if not isinstance(raw_attempts, list):
        return {"ok": False, "errors": ["INVALID_ATTEMPTS_LIST"]}
    raw_violations = ledger_doc.get("violations", [])
    if not isinstance(raw_violations, list):
        return {"ok": False, "errors": ["INVALID_VIOLATIONS_LIST"]}

    replayed = TrialLedger(plan)
    violations: List[str] = [str(v) for v in raw_violations]
    bool_defaults = (
        ("cached", False),
        ("kept_base", False),
        ("is_llm_session", False),
        ("is_retry", False),
        ("finalized", True),
    )
    for idx, att in enumerate(raw_attempts, start=1):
        if not isinstance(att, Mapping):
            return {"ok": False, "errors": ["ATTEMPT_NOT_MAPPING"]}
        nid = str(att.get("node_id", ""))
        if "attempt_index" in att and (type(att["attempt_index"]) is not int or att["attempt_index"] != idx):
            return {"ok": False, "errors": [f"ATTEMPT_INDEX_MISMATCH:{idx}"]}
        if "role" in att and att["role"] != replayed._nodes.get(nid, {}).get("role"):
            return {"ok": False, "errors": [f"ATTEMPT_ROLE_MISMATCH:{nid}"]}
        strict_bools: Dict[str, bool] = {}
        for bname, bdef in bool_defaults:
            bval = att.get(bname, bdef)
            if type(bval) is not bool:
                return {"ok": False, "errors": [f"INVALID_BOOL:{bname}"]}
            strict_bools[bname] = bval
        try:
            replayed.record_attempt(
                str(att.get("node_id", "")),
                outcome=str(att.get("outcome", "")),
                execution_status=str(att.get("execution_status", "completed")),
                delivery_status=str(att.get("delivery_status", "delivered")),
                verification_status=str(att.get("verification_status", "pending")),
                input_tokens=att.get("input_tokens", 0),
                output_tokens=att.get("output_tokens", 0),
                latency_ms=att.get("latency_ms", 0),
                cached=strict_bools["cached"],
                kept_base=strict_bools["kept_base"],
                is_llm_session=strict_bools["is_llm_session"],
                failure_kind=str(att.get("failure_kind", "")),
                is_retry=strict_bools["is_retry"],
                finalize=strict_bools["finalized"],
                error=str(att.get("error", "")),
            )
        except ValueError as exc:
            return {"ok": False, "errors": [str(exc)]}

    replayed_doc = replayed.to_dict()
    summary = replayed_doc["summary"]
    if "terminal_nodes" in ledger_doc:
        given_term = json.dumps(ledger_doc.get("terminal_nodes"), sort_keys=True, separators=(",", ":"))
        expect_term = json.dumps(replayed_doc["terminal_nodes"], sort_keys=True, separators=(",", ":"))
        if given_term != expect_term:
            summary["ok"] = False
            summary["errors"] = list(summary["errors"]) + ["TERMINAL_NODES_MISMATCH"]
    if "summary" in ledger_doc:
        given_canon = json.dumps(ledger_doc.get("summary"), sort_keys=True, separators=(",", ":"))
        expect_canon = json.dumps(replayed_doc["summary"], sort_keys=True, separators=(",", ":"))
        if given_canon != expect_canon:
            summary["ok"] = False
            summary["errors"] = list(summary["errors"]) + ["SUMMARY_MISMATCH"]
    if violations:
        summary["ok"] = False
        summary["errors"] = list(summary["errors"]) + violations
    return summary
