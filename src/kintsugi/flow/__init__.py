"""Kintsugi FlowEngine 4.5 — Verifiable Execution, Token-Safe Context RAG & Zero-LLM Risk Gates."""

from __future__ import annotations

from kintsugi.flow.atomic_patch import (
    ATOMIC_PATCH_SCHEMA,
    apply_planned_writes,
    rollback_planned_writes,
    validate_and_plan_edits,
    with_cpu_slot,
    with_step_lease,
)
from kintsugi.flow.audit_cache import (
    FLOW_RECEIPT_V2_DOMAIN,
    FLOW_RECEIPT_V2_SCHEMA,
    begin_audit,
    build_audit_key,
    get_audit_cache_status,
    lookup_latest_reusable,
    record_audit,
    sign_cross_family_receipt_v2,
    verify_cross_family_receipt_v2,
)
from kintsugi.flow.code_memory_delta import (
    CODE_MEMORY_DELTA_SCHEMA,
    build_code_memory_delta,
    filter_valid_facts,
)
from kintsugi.flow.context_pack import (
    CONTEXT_PACK_BUDGETS,
    TASK_CONTEXT_PACK_SCHEMA,
    ContextBudgetOverflowError,
    build_task_context_pack,
    confirm_external_action,
    export_action_pointers,
    focus_python_symbols,
    record_pack_read_audit,
    register_external_action,
    select_lessons_with_active_guards,
)
from kintsugi.flow.criteria_binding import (
    CRITERIA_BINDING_SCHEMA,
    bind_criteria_to_execution,
    collect_pytest_nodeids_isolated,
    compare_collected_nodeids,
    is_bare_test_file_specifier,
    parse_test_specifier,
)
from kintsugi.flow.document_rag import (
    DOC_POINTER_CAPS,
    DOCUMENT_RAG_SCHEMA,
    candidate_doc_files,
    lookup_document_by_id,
    refresh_document_rag,
    select_relevant_documents,
    source_stat_fingerprint,
)
from kintsugi.flow.engine import FlowEngine
from kintsugi.flow.patch_preflight import (
    PATCH_AUDIT_SCHEMA,
    CatalogStatCache,
    audit_patch_bundle,
)
from kintsugi.flow.red_and_coverage import (
    RED_ON_BASE_SCHEMA,
    RUNTIME_COVERAGE_SCHEMA,
    RUNTIME_EDGE_CLASSES,
    TIER_REQUIRED_EDGE_CLASSES,
    classify_red_on_base_outcome,
    derive_required_edge_classes,
    plan_runtime_case_coverage,
    verify_red_on_base,
    verify_runtime_case_coverage,
)
from kintsugi.flow.review_snapshot import (
    AGENT_MEMORY_PACK_SCHEMA,
    REVIEW_TASK_SNAPSHOT_SCHEMA,
    SKILL_CARD_SCHEMA,
    TIER_LESSON_CAPS,
    build_agent_memory_pack,
    build_review_task_snapshot,
    distill_skill_card,
    resolve_skill_route,
)
from kintsugi.flow.risk_gates import (
    BLINDSPOT_SCHEMA,
    CYBERSECURITY_DIFF_SCHEMA,
    LOG_HYGIENE_SCHEMA,
    evaluate_blindspot_score,
    parse_unified_diff,
    scan_diff_cybersecurity,
    scan_diff_log_hygiene,
)
from kintsugi.flow.zero_token_diag import (
    CODE_FOCUS_SCHEMA,
    ZERO_TOKEN_DIAG_SCHEMA,
    compress_diagnostic_output,
    focus_code_outline,
    format_metrics_brief,
    format_status_brief,
    strip_ansi,
)
from kintsugi.flow.manifest_summary import (
    MANIFEST_SUMMARY_SCHEMA,
    MAX_DIAGNOSTIC_UTF8_BYTES,
    build_manifest_summary,
    cap_utf8_bytes,
    record_failure,
    skip_dependents,
)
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
