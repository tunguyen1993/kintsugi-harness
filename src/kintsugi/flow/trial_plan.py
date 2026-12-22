"""Deterministic trial DAG planner (`HarnessTrialPlan/1`) for bounded harness adaptation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Mapping, Sequence, Tuple, Union

from kintsugi.flow.guards import validate_task_id

TRIAL_PLAN_SCHEMA = "HarnessTrialPlan/1"
VALID_TRIAL_MODES = frozenset({"parallel", "sequential"})
VALID_NODE_ROLES = frozenset({"baseline", "inv", "dom", "compose"})
MIN_K = 1
MAX_K = 8

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$")


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sha256_hex(payload: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _strict_hex64(value: Any, field_name: str) -> str:
    clean = str(value or "").strip().lower()
    if not _HEX64_RE.match(clean):
        raise ValueError(f"INVALID_SHA256:{field_name}")
    return clean


def _strict_pos_int(value: Any, field_name: str, *, max_val: int = 10_000_000) -> int:
    if type(value) is not int or value < 1 or value > max_val:
        raise ValueError(f"INVALID_POSITIVE_INT:{field_name}:{value!r}")
    return value


def _strict_nonneg_int(value: Any, field_name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"INVALID_NONNEG_INT:{field_name}:{value!r}")
    return value


def _validate_node_id(raw: Any) -> str:
    clean = str(raw or "").strip()
    if not _NODE_ID_RE.match(clean) or ".." in clean:
        raise ValueError(f"INVALID_NODE_ID:{raw!r}")
    return clean


def compute_config_sha256(config: Mapping[str, Any]) -> str:
    """Return canonical SHA-256 hex digest of an effective harness config mapping."""
    if not isinstance(config, Mapping):
        raise ValueError("INVALID_CONFIG_MAPPING")
    return _sha256_hex(dict(config))


def compute_trial_cache_key(
    *,
    task_id: str,
    effective_config_sha256: str,
    baseline_sha256: str,
    criteria_sha256: str,
    policy_sha256: str,
    evaluator_version: str,
) -> str:
    """Compute cache key binding task, effective config, baseline, criteria, policy, and evaluator."""
    clean_tid = validate_task_id(task_id)
    ev = str(evaluator_version or "").strip()
    if not ev:
        raise ValueError("EMPTY_EVALUATOR_VERSION")
    return _sha256_hex({
        "task_id": clean_tid,
        "effective_config_sha256": _strict_hex64(effective_config_sha256, "effective_config_sha256"),
        "baseline_sha256": _strict_hex64(baseline_sha256, "baseline_sha256"),
        "criteria_sha256": _strict_hex64(criteria_sha256, "criteria_sha256"),
        "policy_sha256": _strict_hex64(policy_sha256, "policy_sha256"),
        "evaluator_version": ev,
    })


@dataclass(frozen=True)
class TrialNode:
    """Single node inside a `HarnessTrialPlan/1` DAG."""

    node_id: str
    role: str
    parent_id: str
    round_index: int
    variant_id: str
    config_patch: Dict[str, Any] = field(default_factory=dict)
    depends_on: Tuple[str, ...] = ()
    cache_key: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "role": self.role,
            "parent_id": self.parent_id,
            "round_index": self.round_index,
            "variant_id": self.variant_id,
            "config_patch": dict(self.config_patch),
            "depends_on": list(self.depends_on),
            "cache_key": self.cache_key,
        }


@dataclass(frozen=True)
class TrialSpec:
    """Input specification for `build_trial_plan()`."""

    task_id: str
    domain: str
    mode: str = "parallel"
    k: int = 1
    baseline_sha256: str = ""
    criteria_sha256: str = ""
    policy_sha256: str = ""
    evaluator_version: str = "4.6.0"
    max_llm_sessions: int = 0
    max_rollouts: int = 4
    max_input_tokens: int = 16_000
    max_output_tokens: int = 4_000
    max_latency_ms: int = 60_000
    sandbox_required: bool = True
    base_config: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_task_id(self.task_id)
        if not str(self.domain or "").strip():
            raise ValueError("EMPTY_DOMAIN")
        if self.mode not in VALID_TRIAL_MODES:
            raise ValueError(f"INVALID_TRIAL_MODE:{self.mode!r}")
        _strict_pos_int(self.k, "k", max_val=MAX_K)
        _strict_hex64(self.baseline_sha256, "baseline_sha256")
        _strict_hex64(self.criteria_sha256, "criteria_sha256")
        _strict_hex64(self.policy_sha256, "policy_sha256")
        if not str(self.evaluator_version or "").strip():
            raise ValueError("EMPTY_EVALUATOR_VERSION")
        _strict_nonneg_int(self.max_llm_sessions, "max_llm_sessions")
        _strict_pos_int(self.max_rollouts, "max_rollouts")
        _strict_pos_int(self.max_input_tokens, "max_input_tokens")
        _strict_pos_int(self.max_output_tokens, "max_output_tokens")
        _strict_pos_int(self.max_latency_ms, "max_latency_ms")
        if type(self.sandbox_required) is not bool:
            raise ValueError("INVALID_SANDBOX_REQUIRED_BOOL")
        if not isinstance(self.base_config, Mapping):
            raise ValueError("INVALID_BASE_CONFIG")

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["base_config"] = dict(self.base_config)
        return d

    @classmethod
    def from_mapping(cls, raw: Union["TrialSpec", Mapping[str, Any]]) -> "TrialSpec":
        if isinstance(raw, TrialSpec):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("INVALID_TRIAL_SPEC")
        return cls(
            task_id=str(raw.get("task_id", "")),
            domain=str(raw.get("domain", "")),
            mode=str(raw.get("mode", "parallel")),
            k=raw.get("k", 1),
            baseline_sha256=str(raw.get("baseline_sha256", "")),
            criteria_sha256=str(raw.get("criteria_sha256", "")),
            policy_sha256=str(raw.get("policy_sha256", "")),
            evaluator_version=str(raw.get("evaluator_version", "4.6.0")),
            max_llm_sessions=raw.get("max_llm_sessions", 0),
            max_rollouts=raw.get("max_rollouts", 4),
            max_input_tokens=raw.get("max_input_tokens", 16_000),
            max_output_tokens=raw.get("max_output_tokens", 4_000),
            max_latency_ms=raw.get("max_latency_ms", 60_000),
            sandbox_required=raw.get("sandbox_required", True),
            base_config=dict(raw.get("base_config") or {}),
        )


def resolve_plan_effective_configs(
    nodes: Sequence[Mapping[str, Any]],
    base_config: Mapping[str, Any],
) -> Dict[str, Dict[str, Any]]:
    """Resolve effective config per node, inheriting parent config in sequential mode."""
    by_id: Dict[str, Mapping[str, Any]] = {}
    for entry in nodes:
        if isinstance(entry, Mapping) and entry.get("node_id"):
            by_id[str(entry["node_id"])] = entry
    memo: Dict[str, Dict[str, Any]] = {}
    visiting: set = set()

    def _resolve(nid: str) -> Dict[str, Any]:
        if nid in memo:
            return dict(memo[nid])
        if nid in visiting:
            raise ValueError(f"DAG_CYCLE_DETECTED:{nid}")
        visiting.add(nid)
        entry = by_id[nid]
        pid = str(entry.get("parent_id") or "")
        parent_cfg = _resolve(pid) if (pid and pid in by_id) else dict(base_config)
        patch = entry.get("config_patch")
        if isinstance(patch, Mapping):
            parent_cfg.update(patch)
        visiting.remove(nid)
        memo[nid] = parent_cfg
        return dict(parent_cfg)

    return {nid: _resolve(nid) for nid in by_id}


def _node_cache_key(spec: TrialSpec, eff_config: Mapping[str, Any]) -> str:
    return compute_trial_cache_key(
        task_id=spec.task_id,
        effective_config_sha256=compute_config_sha256(eff_config),
        baseline_sha256=spec.baseline_sha256,
        criteria_sha256=spec.criteria_sha256,
        policy_sha256=spec.policy_sha256,
        evaluator_version=spec.evaluator_version,
    )


def _compute_plan_sha256(spec_dict: Mapping[str, Any], nodes: Sequence[Mapping[str, Any]]) -> str:
    return _sha256_hex({
        "schema": TRIAL_PLAN_SCHEMA,
        "spec": dict(spec_dict),
        "nodes": [dict(n) for n in nodes],
    })


def _build_canonical_nodes(
    spec: TrialSpec,
    *,
    inv_patches: Sequence[Mapping[str, Any]] = (),
    dom_patches: Sequence[Mapping[str, Any]] = (),
    compose_patches: Sequence[Mapping[str, Any]] = (),
) -> List[TrialNode]:
    base_cfg = dict(spec.base_config)
    eff_by_id: Dict[str, Dict[str, Any]] = {"base": base_cfg}
    nodes: List[TrialNode] = [
        TrialNode("base", "baseline", "", 0, "baseline", {}, (), _node_cache_key(spec, base_cfg))
    ]
    if spec.mode == "parallel":
        inv_ids: List[str] = []
        dom_ids: List[str] = []
        for idx in range(1, spec.k + 1):
            ip = dict(inv_patches[idx - 1]) if idx - 1 < len(inv_patches) else {}
            dp = dict(dom_patches[idx - 1]) if idx - 1 < len(dom_patches) else {}
            nid_i, nid_d = f"inv_{idx}", f"dom_{idx}"
            inv_ids.append(nid_i)
            dom_ids.append(nid_d)
            eff_i, eff_d = {**base_cfg, **ip}, {**base_cfg, **dp}
            eff_by_id[nid_i], eff_by_id[nid_d] = eff_i, eff_d
            nodes.append(TrialNode(nid_i, "inv", "base", 1, f"inv-{idx}", ip, ("base",), _node_cache_key(spec, eff_i)))
            nodes.append(TrialNode(nid_d, "dom", "base", 1, f"dom-{idx}", dp, ("base",), _node_cache_key(spec, eff_d)))
        comp_deps = tuple(inv_ids + dom_ids)
        for idx in range(1, spec.k + 1):
            cp = dict(compose_patches[idx - 1]) if idx - 1 < len(compose_patches) else {}
            nid_c = f"compose_{idx}"
            eff_c = {**base_cfg, **cp}
            eff_by_id[nid_c] = eff_c
            nodes.append(TrialNode(nid_c, "compose", "base", 2, f"compose-{idx}", cp, comp_deps, _node_cache_key(spec, eff_c)))
    else:
        parent_id = "base"
        for r in range(1, spec.k + 1):
            p_cfg = eff_by_id[parent_id]
            ip = dict(inv_patches[r - 1]) if r - 1 < len(inv_patches) else {}
            dp = dict(dom_patches[r - 1]) if r - 1 < len(dom_patches) else {}
            cp = dict(compose_patches[r - 1]) if r - 1 < len(compose_patches) else {}
            nid_i, nid_d, nid_c = f"r{r}_inv", f"r{r}_dom", f"r{r}_compose"
            eff_i, eff_d, eff_c = {**p_cfg, **ip}, {**p_cfg, **dp}, {**p_cfg, **cp}
            eff_by_id[nid_i], eff_by_id[nid_d], eff_by_id[nid_c] = eff_i, eff_d, eff_c
            nodes.append(TrialNode(nid_i, "inv", parent_id, r, f"r{r}-inv", ip, (parent_id,), _node_cache_key(spec, eff_i)))
            nodes.append(TrialNode(nid_d, "dom", parent_id, r, f"r{r}-dom", dp, (parent_id,), _node_cache_key(spec, eff_d)))
            nodes.append(TrialNode(nid_c, "compose", parent_id, r, f"r{r}-compose", cp, (nid_i, nid_d), _node_cache_key(spec, eff_c)))
            parent_id = nid_c
    return nodes


def build_trial_plan(
    spec_or_dict: Union[TrialSpec, Mapping[str, Any]],
    *,
    inv_patches: Sequence[Mapping[str, Any]] = (),
    dom_patches: Sequence[Mapping[str, Any]] = (),
    compose_patches: Sequence[Mapping[str, Any]] = (),
) -> Dict[str, Any]:
    """Build a canonical, SHA-256-locked `HarnessTrialPlan/1` DAG."""
    spec = TrialSpec.from_mapping(spec_or_dict)
    node_dicts = [n.to_dict() for n in _build_canonical_nodes(spec, inv_patches=inv_patches, dom_patches=dom_patches, compose_patches=compose_patches)]
    spec_dict = spec.to_dict()
    return {
        "schema": TRIAL_PLAN_SCHEMA, "task_id": spec.task_id, "domain": spec.domain,
        "mode": spec.mode, "k": spec.k, "spec": spec_dict, "nodes": node_dicts,
        "planned_count": len(node_dicts), "plan_sha256": _compute_plan_sha256(spec_dict, node_dicts),
    }


def _check_node_types(entry: Mapping[str, Any]) -> Optional[str]:
    if not isinstance(entry.get("config_patch"), Mapping):
        return "INVALID_CONFIG_PATCH"
    if not isinstance(entry.get("depends_on"), list) or not all(type(d) is str for d in entry["depends_on"]):
        return "INVALID_DEPENDS_ON"
    for sf in ("node_id", "role", "parent_id", "variant_id", "cache_key"):
        if type(entry.get(sf)) is not str:
            return f"INVALID_NODE_FIELD_TYPE:{sf}"
    if type(entry.get("round_index")) is not int:
        return "INVALID_NODE_FIELD_TYPE:round_index"
    return None


def validate_trial_plan(plan: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate structure, canonical DAG graph, bounds, and SHA-256 integrity."""
    errors: List[str] = []
    if not isinstance(plan, Mapping):
        return {"ok": False, "errors": ["PLAN_NOT_MAPPING"]}
    if plan.get("schema") != TRIAL_PLAN_SCHEMA:
        errors.append("INVALID_SCHEMA")
    raw_spec = plan.get("spec")
    if not isinstance(raw_spec, Mapping):
        return {"ok": False, "errors": ["INVALID_SPEC:NOT_MAPPING"]}
    try:
        spec = TrialSpec.from_mapping(raw_spec)
    except (ValueError, TypeError) as exc:
        return {"ok": False, "errors": [f"INVALID_SPEC:{exc}"]}
    spec_dict = spec.to_dict()
    try:
        if _canonical_json_bytes(dict(raw_spec)) != _canonical_json_bytes(spec_dict):
            errors.append("SPEC_FIELDS_MISMATCH")
    except (TypeError, ValueError):
        return {"ok": False, "errors": ["INVALID_SPEC:NON_CANONICAL"]}
    for tk, tv in (("task_id", spec.task_id), ("domain", spec.domain), ("mode", spec.mode)):
        if plan.get(tk) != tv:
            errors.append(f"TOP_LEVEL_{tk.upper()}_MISMATCH")
    if type(plan.get("k")) is not int or plan.get("k") != spec.k:
        errors.append("TOP_LEVEL_K_MISMATCH")
    raw_nodes = plan.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        return {"ok": False, "errors": ["EMPTY_OR_INVALID_NODES"]}
    expected_len = 1 + 3 * spec.k
    if len(raw_nodes) != expected_len:
        errors.append(f"NON_CANONICAL_NODE_COUNT:{len(raw_nodes)}!={expected_len}")
    seen_ids: set = set()
    by_id: Dict[str, Mapping[str, Any]] = {}
    for entry in raw_nodes:
        if not isinstance(entry, Mapping):
            errors.append("NODE_NOT_MAPPING")
            continue
        type_err = _check_node_types(entry)
        if type_err:
            errors.append(type_err)
            continue
        try:
            nid = _validate_node_id(entry["node_id"])
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if nid in seen_ids:
            errors.append(f"DUPLICATE_NODE_ID:{nid}")
            continue
        seen_ids.add(nid)
        by_id[nid] = entry
        if entry["role"] not in VALID_NODE_ROLES:
            errors.append(f"INVALID_NODE_ROLE:{nid}")
    if "base" not in by_id:
        errors.append("MISSING_BASELINE_NODE")
    elif by_id["base"]["role"] != "baseline":
        errors.append("BASELINE_NODE_ROLE_MISMATCH")
    elif by_id["base"]["config_patch"]:
        errors.append("BASELINE_PATCH_NOT_EMPTY")
    if not errors and len(raw_nodes) == expected_len:
        if spec.mode == "parallel":
            invs = [raw_nodes[2 * i - 1]["config_patch"] for i in range(1, spec.k + 1)]
            doms = [raw_nodes[2 * i]["config_patch"] for i in range(1, spec.k + 1)]
            comps = [raw_nodes[1 + 2 * spec.k + i - 1]["config_patch"] for i in range(1, spec.k + 1)]
        else:
            invs = [raw_nodes[1 + 3 * (r - 1)]["config_patch"] for r in range(1, spec.k + 1)]
            doms = [raw_nodes[2 + 3 * (r - 1)]["config_patch"] for r in range(1, spec.k + 1)]
            comps = [raw_nodes[3 + 3 * (r - 1)]["config_patch"] for r in range(1, spec.k + 1)]
        expected_nodes = [n.to_dict() for n in _build_canonical_nodes(spec, inv_patches=invs, dom_patches=doms, compose_patches=comps)]
        try:
            if _canonical_json_bytes(raw_nodes) != _canonical_json_bytes(expected_nodes):
                errors.append("CANONICAL_GRAPH_MISMATCH")
        except (TypeError, ValueError):
            errors.append("NODES_NOT_CANONICAL_JSON")
    try:
        expected_sha = _compute_plan_sha256(spec_dict, raw_nodes)
    except (TypeError, ValueError):
        return {"ok": False, "errors": errors + ["PLAN_HASH_ERROR"]}
    actual_sha = str(plan.get("plan_sha256") or "").strip().lower()
    if actual_sha != expected_sha:
        errors.append("PLAN_SHA256_MISMATCH")
    if plan.get("planned_count") != len(raw_nodes):
        errors.append("PLANNED_COUNT_MISMATCH")
    return {"ok": not errors, "errors": errors, "plan_sha256": actual_sha, "planned_count": len(raw_nodes)}
