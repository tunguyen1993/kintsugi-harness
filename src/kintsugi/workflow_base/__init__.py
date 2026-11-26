"""Kintsugi Workflow Base — Modular Teach-by-Step Business & Accounting Harness.

Zero external dependencies (Python 3.9+ stdlib only):
  - `tabular_io`: CSV, TSV, JSON/JSONL, XML (XXE-hardened), OpenXML XLSX (formulas + merged/hidden detection)
  - `vault`: Offline Reversible Document Privacy Vault (0600, 1-1 tokens, optional Decimal scale factor K, fail-closed leak check)
  - `engine`: Exact Decimal filters, bank reconciliation, Business Scars, Accounting Truth Gate, Gold Output comparator
  - `store`: Named self-contained workflow directories (`workflows/<slug>/`), Skill compiler & clean shareable `.zip` packager
  - `cli_cmds`: `kintsugi workflow ...` CLI integration
"""

from kintsugi.workflow_base.cli_cmds import handle_workflow_command, register_workflow_parsers
from kintsugi.workflow_base.discovery import (
    confirm_and_package_blueprint,
    customize_blueprint,
    discover_workflow_from_folder,
    render_blueprint_report_md,
)
from kintsugi.workflow_base.intake import (
    assess_workflow_intake,
    render_conversational_workflow_skill_md,
    workflow_onboarding_guide,
)
from kintsugi.workflow_base.engine import (
    apply_classification_and_scars,
    apply_filter_rules,
    project_to_template,
    run_truth_gate,
    verify_against_gold,
)
from kintsugi.workflow_base.store import (
    init_workflow,
    list_workflows,
    package_workflow,
    render_workflow_skill_md,
    run_workflow,
    teach_input,
    teach_rule,
    teach_template,
    verify_workflow_gold,
    workflow_status,
)
from kintsugi.workflow_base.tabular_io import (
    DocumentSecurityError,
    SheetInspection,
    inspect_template,
    read_records,
    write_csv,
    write_xlsx,
)
from kintsugi.workflow_base.vault import (
    DocumentPrivacyVault,
    PrivacyLeakError,
    infer_privacy_policy,
    parse_decimal_strict,
)

__all__ = [
    "DocumentPrivacyVault",
    "DocumentSecurityError",
    "PrivacyLeakError",
    "SheetInspection",
    "apply_classification_and_scars",
    "apply_filter_rules",
    "assess_workflow_intake",
    "confirm_and_package_blueprint",
    "customize_blueprint",
    "discover_workflow_from_folder",
    "handle_workflow_command",
    "infer_privacy_policy",
    "init_workflow",
    "inspect_template",
    "list_workflows",
    "package_workflow",
    "parse_decimal_strict",
    "project_to_template",
    "read_records",
    "register_workflow_parsers",
    "render_blueprint_report_md",
    "render_conversational_workflow_skill_md",
    "render_workflow_skill_md",
    "run_truth_gate",
    "run_workflow",
    "teach_input",
    "teach_rule",
    "teach_template",
    "verify_against_gold",
    "verify_workflow_gold",
    "workflow_onboarding_guide",
    "workflow_status",
    "write_csv",
    "write_xlsx",
]
