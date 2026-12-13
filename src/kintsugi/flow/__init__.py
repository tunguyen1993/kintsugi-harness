"""Kintsugi FlowEngine 4.3 — Deterministic Two-Track Execution & Verification Package."""

from __future__ import annotations

from kintsugi.flow.engine import FlowEngine
from kintsugi.flow.guards import (
    analyze_test_source,
    classify_risk_tier,
    compare_weakening,
    compute_content_tree_hash,
    detect_test_language,
    parse_exec_argv_spec,
    scan_file_leaks_chunked,
    sign_cross_family_receipt,
    strip_comments,
    validate_exec_argv,
    validate_task_id,
    verify_cross_family_receipt,
)
from kintsugi.flow.types import (
    FLOW_ENGINE_VERSION,
    SMALL_TASK_MAX_FILES,
    SMALL_TASK_MAX_LOC,
    CriterionItem,
    EscalationLane,
    ExecutionModelState,
    FlowState,
    HandoffManifest,
    TestMetrics,
    TwoTrackScope,
    canonical_lane,
    lane_rank,
)

__all__ = [
    "FLOW_ENGINE_VERSION",
    "SMALL_TASK_MAX_FILES",
    "SMALL_TASK_MAX_LOC",
    "CriterionItem",
    "EscalationLane",
    "ExecutionModelState",
    "FlowEngine",
    "FlowState",
    "HandoffManifest",
    "TestMetrics",
    "TwoTrackScope",
    "analyze_test_source",
    "canonical_lane",
    "classify_risk_tier",
    "compare_weakening",
    "compute_content_tree_hash",
    "detect_test_language",
    "lane_rank",
    "parse_exec_argv_spec",
    "scan_file_leaks_chunked",
    "sign_cross_family_receipt",
    "strip_comments",
    "validate_exec_argv",
    "validate_task_id",
    "verify_cross_family_receipt",
]
