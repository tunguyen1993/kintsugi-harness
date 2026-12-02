"""Kintsugi Workflow Base — Modular Teach-by-Step Business & Accounting Harness.

Zero external runtime dependencies (Python 3.9+ stdlib only):
  - `tabular_io`: CSV, TSV, JSON/JSONL, XML (XXE-hardened), OpenXML XLSX (locale Decimal, 15-digit guard, formulas, byte-bound SHA-256 reads)
  - `vault`: Offline Reversible Document Privacy Vault (0600, flock, 1-1 tokens, locale Decimal, diacritic/variant DLP)
  - `engine`: Dynamic `[start, end)` `period_window` w/ business TZ, exact Decimal rules, 1:1/1:n/n:1 bank proof, Truth Gate & Gold verifier
  - `approval_ledger`: Pure-stdlib Ed25519 asymmetric owner signing (`OwnerApprovalSigner`) separated from public-key-only SQLite `0600` `ApprovalLedger` verifier (`APR-*`, owner-sealed `HLD-*`, `CLS-*`, OCR review signatures)
  - `media_bridge`: Local-only page-aware PDF text/hybrid detector, OS Vision/Tesseract Decimal OCR, immutable baseline + edit audit staging & Ed25519-signed CSV export
  - `local_client`: Trusted local Zero-CLI companion (strict local dropzone, public-key-only verification, mandatory preview-before-finalize pause, all-file bundle verification, server-trusted OCR staging)
  - `store`, `discovery`, `intake`, `cli_cmds`: 3-tier release gate, generalized non-PII discovery, schema-allowlisted DLP `.zip`, blind sealed Holdout & atomic period-bundle publication/recovery
"""

from kintsugi.workflow_base.approval_ledger import (
    ApprovalLedger,
    OwnerApprovalSigner,
    ed25519_keygen,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    provision_owner_keypair,
)
from kintsugi.workflow_base.cli_cmds import handle_workflow_command, register_workflow_parsers
from kintsugi.workflow_base.discovery import (
    compute_blueprint_sha256,
    confirm_and_package_blueprint,
    customize_blueprint,
    discover_workflow_from_folder,
    render_blueprint_report_md,
)
from kintsugi.workflow_base.engine import (
    apply_classification_and_scars,
    apply_filter_rules,
    project_to_template,
    resolve_period_bounds,
    resolve_period_bounds_half_open,
    run_truth_gate,
    verify_against_gold,
)
from kintsugi.workflow_base.intake import (
    assess_workflow_intake,
    render_conversational_workflow_skill_md,
    workflow_onboarding_guide,
)
from kintsugi.workflow_base.local_client import LocalWorkflowCompanion
from kintsugi.workflow_base.media_bridge import (
    apply_ocr_human_edits,
    build_ocr_edits_audit_sha256,
    detect_local_ocr_capabilities,
    export_verified_ocr_csv,
    extract_document_local,
    extract_image_text_local,
    extract_pdf_text_local,
    extract_pdf_via_local_ocr,
    ocr_result_to_staging_rows,
    stage_ocr_table,
    validate_ocr_extracted_rows,
)
from kintsugi.workflow_base.store import (
    compute_effective_rules_sha256,
    init_workflow,
    list_workflows,
    package_workflow,
    recover_published_period_bundle,
    render_workflow_skill_md,
    run_workflow,
    sanitize_period_tag,
    teach_input,
    teach_rule,
    teach_template,
    verify_clean_shareable_zip,
    verify_holdout_period,
    verify_published_period_bundle,
    verify_workflow_gold,
    workflow_status,
)
from kintsugi.workflow_base.tabular_io import (
    EXCEL_MAX_SIGNIFICANT_DIGITS,
    DocumentSecurityError,
    SheetInspection,
    count_significant_digits,
    inspect_template,
    read_records,
    read_records_from_bytes,
    read_records_with_sha256,
    verify_xlsx_sum_formulas,
    write_csv,
    write_xlsx,
)
from kintsugi.workflow_base.vault import (
    DocumentPrivacyVault,
    PrivacyLeakError,
    fold_vietnamese_ascii,
    infer_privacy_policy,
    parse_decimal_strict,
    scan_text_for_inline_pii,
)

WORKFLOW_BASE_VERSION = "4.2.0"

__all__ = [
    "ApprovalLedger",
    "DocumentPrivacyVault",
    "DocumentSecurityError",
    "EXCEL_MAX_SIGNIFICANT_DIGITS",
    "LocalWorkflowCompanion",
    "OwnerApprovalSigner",
    "PrivacyLeakError",
    "SheetInspection",
    "WORKFLOW_BASE_VERSION",
    "apply_classification_and_scars",
    "apply_filter_rules",
    "apply_ocr_human_edits",
    "assess_workflow_intake",
    "build_ocr_edits_audit_sha256",
    "compute_blueprint_sha256",
    "compute_effective_rules_sha256",
    "confirm_and_package_blueprint",
    "count_significant_digits",
    "customize_blueprint",
    "detect_local_ocr_capabilities",
    "discover_workflow_from_folder",
    "ed25519_keygen",
    "ed25519_public_key_from_seed",
    "ed25519_sign",
    "ed25519_verify",
    "export_verified_ocr_csv",
    "extract_document_local",
    "extract_image_text_local",
    "extract_pdf_text_local",
    "extract_pdf_via_local_ocr",
    "fold_vietnamese_ascii",
    "handle_workflow_command",
    "infer_privacy_policy",
    "init_workflow",
    "inspect_template",
    "list_workflows",
    "ocr_result_to_staging_rows",
    "package_workflow",
    "parse_decimal_strict",
    "project_to_template",
    "provision_owner_keypair",
    "read_records",
    "read_records_from_bytes",
    "read_records_with_sha256",
    "recover_published_period_bundle",
    "register_workflow_parsers",
    "render_blueprint_report_md",
    "render_conversational_workflow_skill_md",
    "render_workflow_skill_md",
    "resolve_period_bounds",
    "resolve_period_bounds_half_open",
    "run_truth_gate",
    "run_workflow",
    "sanitize_period_tag",
    "scan_text_for_inline_pii",
    "stage_ocr_table",
    "teach_input",
    "teach_rule",
    "teach_template",
    "verify_against_gold",
    "verify_clean_shareable_zip",
    "verify_holdout_period",
    "verify_published_period_bundle",
    "verify_workflow_gold",
    "verify_xlsx_sum_formulas",
    "workflow_onboarding_guide",
    "workflow_status",
    "write_csv",
    "write_xlsx",
]
