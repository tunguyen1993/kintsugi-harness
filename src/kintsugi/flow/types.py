"""Typed schemas and Two-Track / Monotonic Escalation types for `kintsugi.flow` (`4.3`)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

FLOW_ENGINE_VERSION = "4.3"
FLOW_STATE_SCHEMA = "KintsugiFlowState/1"
FLOW_HANDOFF_SCHEMA = "KintsugiFlowHandoff/1"
FLOW_RECEIPT_SCHEMA = "KintsugiCrossFamilyReceipt/1"
FLOW_METRICS_SCHEMA = "KintsugiFlowMetrics/1"
FLOW_RECEIPT_DOMAIN = "kintsugi-flow-cross-family-receipt-v1"

SMALL_TASK_MAX_FILES = 3
SMALL_TASK_MAX_LOC = 150
MAX_CONSECUTIVE_FAILURES = 2


class TwoTrackScope:
    """Two-track operational boundary separating Code/PR tasks from Speed-Race fast claims."""

    CODE_AND_PR_TASKS_ONLY = "CODE_AND_PR_TASKS_ONLY"
    SPEED_RACE_FAST_LANE = "SPEED_RACE_FAST_LANE"


class EscalationLane:
    """Monotonic execution lane progression (`0..3`)."""

    CHEAP_FAST = "cheap_fast"
    MID_STANDARD = "mid_standard"
    HIGH_FRONTIER = "high_frontier"
    APEX_COUNCIL = "apex_council"


_LANE_RANKS: Dict[str, int] = {
    EscalationLane.CHEAP_FAST: 0,
    "cheap_deepseek": 0,
    EscalationLane.MID_STANDARD: 1,
    "cheap_neon_carbon": 1,
    EscalationLane.HIGH_FRONTIER: 2,
    "large_hydrogen_high": 2,
    EscalationLane.APEX_COUNCIL: 3,
    "apex_codex_opus": 3,
}

_RANK_CANON: Dict[int, str] = {
    0: EscalationLane.CHEAP_FAST,
    1: EscalationLane.MID_STANDARD,
    2: EscalationLane.HIGH_FRONTIER,
    3: EscalationLane.APEX_COUNCIL,
}


def lane_rank(lane: str) -> int:
    return _LANE_RANKS.get(str(lane or "").strip(), 2)


def canonical_lane(lane: str) -> str:
    return _RANK_CANON.get(lane_rank(lane), EscalationLane.HIGH_FRONTIER)


@dataclass
class TestMetrics:
    language: str
    test_count: int
    assertion_count: int
    skip_count: int
    tautology_count: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionModelState:
    lane: str
    rank: int
    escalated: bool = False
    escalation_reasons: List[str] = field(default_factory=list)
    consecutive_failures: int = 0
    last_failure_kind: Optional[str] = None
    updated_at_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ExecutionModelState":
        return cls(
            lane=str(raw.get("lane", EscalationLane.HIGH_FRONTIER)),
            rank=int(raw.get("rank", 2)),
            escalated=bool(raw.get("escalated", False)),
            escalation_reasons=[str(x) for x in raw.get("escalation_reasons", [])],
            consecutive_failures=int(raw.get("consecutive_failures", 0)),
            last_failure_kind=raw.get("last_failure_kind"),
            updated_at_utc=str(raw.get("updated_at_utc", "")),
        )


@dataclass
class CriterionItem:
    id: str
    summary: str
    verification_kind: str = "runtime_cmd"
    required: bool = True
    evidence: str = ""
    passed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FlowState:
    schema: str
    task_id: str
    title: str
    platform: str
    track_scope: str
    target_dir: str
    workspace: str
    scope_files: List[str]
    deliverables: List[str]
    risk_tier: str
    protected_scope: bool
    stage: str
    spec_hash: str
    init_tree_hash: str
    verified_tree_hash: str = ""
    cross_family_required: bool = True
    started_lane: str = EscalationLane.HIGH_FRONTIER
    execution_model: Optional[ExecutionModelState] = None
    deliverable_hashes: Dict[str, str] = field(default_factory=dict)
    attempts: List[str] = field(default_factory=list)
    gate_passed: bool = False
    created_at_utc: str = ""
    updated_at_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        if self.execution_model is not None:
            data["execution_model"] = self.execution_model.to_dict()
        return data

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "FlowState":
        em_raw = raw.get("execution_model")
        em = ExecutionModelState.from_dict(em_raw) if isinstance(em_raw, dict) else None
        return cls(
            schema=str(raw.get("schema", FLOW_STATE_SCHEMA)),
            task_id=str(raw["task_id"]),
            title=str(raw.get("title", "")),
            platform=str(raw.get("platform", "general")),
            track_scope=str(raw.get("track_scope", TwoTrackScope.CODE_AND_PR_TASKS_ONLY)),
            target_dir=str(raw.get("target_dir", "")),
            workspace=str(raw.get("workspace", "")),
            scope_files=[str(x) for x in raw.get("scope_files", [])],
            deliverables=[str(x) for x in raw.get("deliverables", [])],
            risk_tier=str(raw.get("risk_tier", "T2")),
            protected_scope=bool(raw.get("protected_scope", False)),
            stage=str(raw.get("stage", "INIT")),
            spec_hash=str(raw.get("spec_hash", "")),
            init_tree_hash=str(raw.get("init_tree_hash", "")),
            verified_tree_hash=str(raw.get("verified_tree_hash", "")),
            cross_family_required=bool(raw.get("cross_family_required", True)),
            started_lane=str(raw.get("started_lane", EscalationLane.HIGH_FRONTIER)),
            execution_model=em,
            deliverable_hashes={str(k): str(v) for k, v in dict(raw.get("deliverable_hashes", {})).items()},
            attempts=[str(x) for x in raw.get("attempts", [])],
            gate_passed=bool(raw.get("gate_passed", False)),
            created_at_utc=str(raw.get("created_at_utc", "")),
            updated_at_utc=str(raw.get("updated_at_utc", "")),
        )


@dataclass
class HandoffManifest:
    schema: str
    task_id: str
    platform: str
    stage: str
    risk_tier: str
    verified_tree_hash: str
    deliverable_hashes: Dict[str, str]
    gates: Dict[str, bool]
    cross_family_receipt: str
    cross_family_verified: bool
    summary: str
    delivered_at_utc: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
