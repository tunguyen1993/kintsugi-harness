"""Stage 1 & Stage 4 Zero-Trust Durable Runtime, Experience Memory & Token Economics (`kintsugi.runtime`).

Converted to PEP 562 lazy attribute loading in v4.0 so lightweight runtime submodules
(`safety_block_guard`, `workspace_broker`, `action_receipts`) load without importing
all 5,300+ lines of `secure_runner.py`.
"""

from __future__ import annotations

import importlib
from typing import Dict, Tuple

_LAZY_RUNTIME_EXPORTS: Dict[str, Tuple[str, str]] = {
    # kintsugi.capability.schemas
    "ExecutionReceipt": ("kintsugi.capability.schemas", "ExecutionReceipt"),
    "ExecutionStatus": ("kintsugi.capability.schemas", "ExecutionStatus"),
    "Experience": ("kintsugi.capability.schemas", "Experience"),
    "SecurityContext": ("kintsugi.capability.schemas", "SecurityContext"),
    "SecurityProfile": ("kintsugi.capability.schemas", "SecurityProfile"),
    "ToolSpec": ("kintsugi.capability.schemas", "ToolSpec"),
    "TrustStatus": ("kintsugi.capability.schemas", "TrustStatus"),
    "sha256_digest": ("kintsugi.capability.schemas", "sha256_digest"),
    # kintsugi.runtime.experience_store
    "ExperienceStore": ("kintsugi.runtime.experience_store", "ExperienceStore"),
    # kintsugi.runtime.hermetic_worker
    "HermeticEntrypointSpec": ("kintsugi.runtime.hermetic_worker", "HermeticEntrypointSpec"),
    "HermeticExecutionResult": ("kintsugi.runtime.hermetic_worker", "HermeticExecutionResult"),
    "HermeticSpawnRunner": ("kintsugi.runtime.hermetic_worker", "HermeticSpawnRunner"),
    "PinnedModuleFile": ("kintsugi.runtime.hermetic_worker", "PinnedModuleFile"),
    "build_hermetic_seatbelt_profile": ("kintsugi.runtime.hermetic_worker", "build_hermetic_seatbelt_profile"),
    "pin_module_file": ("kintsugi.runtime.hermetic_worker", "pin_module_file"),
    "validate_allowed_import_prefixes": ("kintsugi.runtime.hermetic_worker", "validate_allowed_import_prefixes"),
    "validate_safe_callable_attr": ("kintsugi.runtime.hermetic_worker", "validate_safe_callable_attr"),
    "validate_safe_module_path": ("kintsugi.runtime.hermetic_worker", "validate_safe_module_path"),
    # kintsugi.runtime.orchestrator
    "Stage1ExecutionResult": ("kintsugi.runtime.orchestrator", "Stage1ExecutionResult"),
    "run_stage1_vertical_slice": ("kintsugi.runtime.orchestrator", "run_stage1_vertical_slice"),
    # kintsugi.runtime.run_state
    "ALLOWED_TRANSITIONS": ("kintsugi.runtime.run_state", "ALLOWED_TRANSITIONS"),
    "CHECKPOINT_SCHEMA_VERSION": ("kintsugi.runtime.run_state", "CHECKPOINT_SCHEMA_VERSION"),
    "DEFAULT_RUN_CHECKPOINTS_REL_PATH": ("kintsugi.runtime.run_state", "DEFAULT_RUN_CHECKPOINTS_REL_PATH"),
    "TERMINAL_RUN_STATUSES": ("kintsugi.runtime.run_state", "TERMINAL_RUN_STATUSES"),
    "CheckpointManager": ("kintsugi.runtime.run_state", "CheckpointManager"),
    "InvalidStateTransitionError": ("kintsugi.runtime.run_state", "InvalidStateTransitionError"),
    "ReconciliationRequiredError": ("kintsugi.runtime.run_state", "ReconciliationRequiredError"),
    "RunStateMachine": ("kintsugi.runtime.run_state", "RunStateMachine"),
    "RunStatus": ("kintsugi.runtime.run_state", "RunStatus"),
    "coerce_run_status": ("kintsugi.runtime.run_state", "coerce_run_status"),
    # kintsugi.runtime.secure_runner
    "SecureRunner": ("kintsugi.runtime.secure_runner", "SecureRunner"),
    "canonical_sha256": ("kintsugi.runtime.secure_runner", "canonical_sha256"),
    "compute_callable_sha256": ("kintsugi.runtime.secure_runner", "compute_callable_sha256"),
    "compute_file_sha256_confined": ("kintsugi.runtime.secure_runner", "compute_file_sha256_confined"),
    "probe_linux_landlock_available": ("kintsugi.runtime.secure_runner", "probe_linux_landlock_available"),
    "validate_trusted_host_callable_hygiene": ("kintsugi.runtime.secure_runner", "validate_trusted_host_callable_hygiene"),
    # kintsugi.runtime.token_economics
    "REQUIRED_STAGE4_METRICS": ("kintsugi.runtime.token_economics", "REQUIRED_STAGE4_METRICS"),
    "AdaptiveResourceScheduler": ("kintsugi.runtime.token_economics", "AdaptiveResourceScheduler"),
    "BudgetExceededError": ("kintsugi.runtime.token_economics", "BudgetExceededError"),
    "CancellationError": ("kintsugi.runtime.token_economics", "CancellationError"),
    "CancellationToken": ("kintsugi.runtime.token_economics", "CancellationToken"),
    "RunTelemetry": ("kintsugi.runtime.token_economics", "RunTelemetry"),
    "TokenEconomicsTracker": ("kintsugi.runtime.token_economics", "TokenEconomicsTracker"),
    "WatchdogTimeoutError": ("kintsugi.runtime.token_economics", "WatchdogTimeoutError"),
    # kintsugi.runtime.trace_store
    "DEFAULT_RUN_TRACES_REL_PATH": ("kintsugi.runtime.trace_store", "DEFAULT_RUN_TRACES_REL_PATH"),
    "TraceStore": ("kintsugi.runtime.trace_store", "TraceStore"),
    # kintsugi.runtime.safety_block_guard
    "ALLOWED_PROVENANCE_SOURCE_TYPES": ("kintsugi.runtime.safety_block_guard", "ALLOWED_PROVENANCE_SOURCE_TYPES"),
    "DEFAULT_SAFETY_INCIDENTS_REL_PATH": ("kintsugi.runtime.safety_block_guard", "DEFAULT_SAFETY_INCIDENTS_REL_PATH"),
    "DISALLOWED_AUTOMATED_REVIEWERS": ("kintsugi.runtime.safety_block_guard", "DISALLOWED_AUTOMATED_REVIEWERS"),
    "MAX_DETECT_SCAN_CHARS": ("kintsugi.runtime.safety_block_guard", "MAX_DETECT_SCAN_CHARS"),
    "MAX_PROVENANCE_ITEMS": ("kintsugi.runtime.safety_block_guard", "MAX_PROVENANCE_ITEMS"),
    "PROVIDER_FEEDBACK_URLS": ("kintsugi.runtime.safety_block_guard", "PROVIDER_FEEDBACK_URLS"),
    "SCHEMA_FALSE_POSITIVE_REPORT": ("kintsugi.runtime.safety_block_guard", "SCHEMA_FALSE_POSITIVE_REPORT"),
    "SCHEMA_SAFETY_BLOCK_INCIDENT": ("kintsugi.runtime.safety_block_guard", "SCHEMA_SAFETY_BLOCK_INCIDENT"),
    "ContextProvenanceItem": ("kintsugi.runtime.safety_block_guard", "ContextProvenanceItem"),
    "ReviewDecision": ("kintsugi.runtime.safety_block_guard", "ReviewDecision"),
    "SafetyBlockGuard": ("kintsugi.runtime.safety_block_guard", "SafetyBlockGuard"),
    "SafetyBlockIncident": ("kintsugi.runtime.safety_block_guard", "SafetyBlockIncident"),
    "SafetyBlockPausedError": ("kintsugi.runtime.safety_block_guard", "SafetyBlockPausedError"),
    "SafetyBlockProvider": ("kintsugi.runtime.safety_block_guard", "SafetyBlockProvider"),
    "SafetyBlockSignal": ("kintsugi.runtime.safety_block_guard", "SafetyBlockSignal"),
    "ScopeValidationResult": ("kintsugi.runtime.safety_block_guard", "ScopeValidationResult"),
    "TaskScopeContract": ("kintsugi.runtime.safety_block_guard", "TaskScopeContract"),
    "detect_safety_block": ("kintsugi.runtime.safety_block_guard", "detect_safety_block"),
    "handle_safety_blocks_cli": ("kintsugi.runtime.safety_block_guard", "handle_safety_blocks_cli"),
    "make_provenance_item": ("kintsugi.runtime.safety_block_guard", "make_provenance_item"),
    # kintsugi.runtime.action_receipts (v4.0)
    "SignedActionReceipt": ("kintsugi.runtime.action_receipts", "SignedActionReceipt"),
    "ActionReceiptJournal": ("kintsugi.runtime.action_receipts", "ActionReceiptJournal"),
    "verify_receipt_chain": ("kintsugi.runtime.action_receipts", "verify_receipt_chain"),
    "replay_decision_trace": ("kintsugi.runtime.action_receipts", "replay_decision_trace"),
    "export_intoto_statement_v1": ("kintsugi.runtime.action_receipts", "export_intoto_statement_v1"),
    # kintsugi.runtime.workspace_broker (v4.0)
    "WorkspaceWriteBroker": ("kintsugi.runtime.workspace_broker", "WorkspaceWriteBroker"),
    "BrokerCommitResult": ("kintsugi.runtime.workspace_broker", "BrokerCommitResult"),
    "BrokeredWorkflowFinalizer": ("kintsugi.runtime.workspace_broker", "BrokeredWorkflowFinalizer"),
    "ReconciliationConflictError": ("kintsugi.runtime.workspace_broker", "ReconciliationConflictError"),
    # kintsugi.runtime.agent_loop_guard (PLE v2.8 backport)
    "CompactionHysteresis": ("kintsugi.runtime.agent_loop_guard", "CompactionHysteresis"),
    "RuntimeScar": ("kintsugi.runtime.agent_loop_guard", "RuntimeScar"),
    "SessionRuntimeScarLedger": ("kintsugi.runtime.agent_loop_guard", "SessionRuntimeScarLedger"),
    "VerifierStatus": ("kintsugi.runtime.agent_loop_guard", "VerifierStatus"),
    "build_leaked_tool_recovery_prompt": ("kintsugi.runtime.agent_loop_guard", "build_leaked_tool_recovery_prompt"),
    "build_packaging_countdown_prompt": ("kintsugi.runtime.agent_loop_guard", "build_packaging_countdown_prompt"),
    "classify_verifier_verdict": ("kintsugi.runtime.agent_loop_guard", "classify_verifier_verdict"),
    "compact_anthropic_history": ("kintsugi.runtime.agent_loop_guard", "compact_anthropic_history"),
    "compact_openai_history": ("kintsugi.runtime.agent_loop_guard", "compact_openai_history"),
    "compact_text_middle": ("kintsugi.runtime.agent_loop_guard", "compact_text_middle"),
    "estimate_message_tokens": ("kintsugi.runtime.agent_loop_guard", "estimate_message_tokens"),
    "has_leaked_tool_call": ("kintsugi.runtime.agent_loop_guard", "has_leaked_tool_call"),
    "is_premature_exit": ("kintsugi.runtime.agent_loop_guard", "is_premature_exit"),
    "partition_tool_execution_batches": ("kintsugi.runtime.agent_loop_guard", "partition_tool_execution_batches"),
    "strict_utf8_replace": ("kintsugi.runtime.agent_loop_guard", "strict_utf8_replace"),
}

__all__ = list(_LAZY_RUNTIME_EXPORTS.keys())


def __getattr__(name: str) -> object:
    target = _LAZY_RUNTIME_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_path, attr_name = target
    mod = importlib.import_module(module_path)
    value = getattr(mod, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
