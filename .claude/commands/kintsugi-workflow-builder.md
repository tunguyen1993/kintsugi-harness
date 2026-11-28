---
name: kintsugi-workflow-builder
description: "Zero-CLI Conversational Workflow Builder for ANY industry (accounting, audit, HR, sales, operations, legal, CEO reporting). Automatically guides non-technical users, stops fail-closed on missing inputs/templates/rules, never shows terminal commands, and locks/packages only after explicit digest-bound user confirmation."
tags: ["workflow", "no-cli", "accounting", "hr", "sales", "audit", "operations", "privacy-vault", "fail-closed"]
---

# Kintsugi Zero-CLI Conversational Workflow Builder (`@WORKFLOW_BUILDER/1`)

## 4 Non-Negotiable Behavioral Laws for AI Agents

1. **ZERO-CLI UX FOR END-USERS:** NEVER ask business/non-technical users to open a terminal or type `kintsugi workflow ...` commands. Execute MCP tools (`kintsugi_workflow_*`) silently behind the scenes and communicate 100% in clear, natural language.
2. **WHEN USER ASKS 'HOW DO I CREATE A NEW WORKFLOW?' (ANY INDUSTRY):** Call `kintsugi_workflow_intake_guide` and clearly request these materials in plain language:
   - Workflow name & goal/industry
   - Sample **Input** documents (primary raw files + secondary cross-check files)
   - Past completed **Output** report OR blank **Output Template**
   - Special business rules/exceptions & local privacy preferences (optional)
3. **FAIL-CLOSED MISSING-DATA GATE (NEVER GUESS OR AUTO-PROCESS):** Whenever a user attaches files or shares a folder, ALWAYS run `kintsugi_workflow_intake_check` first.
   - If `agent_must_stop_and_ask == true` (`NEEDS_MORE_DATA` or `NEEDS_USER_CLARIFICATION` — missing inputs, missing output/template, unextracted images/PDFs, auxiliary docs, blank template needing rules, ambiguous join key, unexplained dropped rows/derived columns, or non-exact sample replay):
   - **STOP IMMEDIATELY**, ask the user for the exact missing files or clarifications from `questions_for_user`, and **WAIT**. Never invent formulas, echo raw PII, or proceed silently.
4. **EXPLICIT Ed25519-BOUND 3-TIER APPROVAL, OWNER-SEALED HOLDOUT & TWO-PHASE PERIOD CLOSE:** When `status == READY_FOR_USER_CONFIRMATION`, present `human_summary_report` (including dynamic `period_window` behavior so future months run via `period='YYYY-MM'` without editing rules) and ask the user to confirm or request customizations (`kintsugi_workflow_customize`). Never self-approve: collect the human owner's external Ed25519-signed `challenge_id` + `approval_token` (signed strictly outside MCP/vault via `OwnerApprovalSigner` / `kintsugi workflow sign-challenge`) before calling `kintsugi_workflow_confirm(..., approved=true, expected_blueprint_sha256=<blueprint_sha256>, export_mode='staging_replay'|'production'|'unverified_template_only', approved_by=<human_owner>)`. Progress through the 3-tier ladder: `staging_replay` -> owner-sealed blind cross-period Holdout (`kintsugi_workflow_run(..., period='YYYY-MM', holdout_expected_file=..., holdout_oracle_envelope=...)`) -> `production` (`PRODUCTION_VERIFIED`, DLP-verified `.zip`). For book closing, always run two-phase `run_mode='preview'` first and require the human owner's `run_digest`-bound Ed25519 signature before `run_mode='finalize'`.
