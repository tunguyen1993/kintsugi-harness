# Kintsugi Workflow Base (`v4.2.0`) — Zero-CLI Production Book-Closing & Business Harness

Build reusable, named, privacy-protected workflows (`workflows/<workflow-name>/`) for **ANY industry** (**accounting, audit, HR/payroll, sales/e-commerce, operations/logistics, legal, and CEO reporting**) with zero third-party dependencies (100% pure Python `3.9+` stdlib).

## What's New in Workflow Base `v4.2.0` (Production Book-Closing Grade)

1. **Asymmetric Ed25519 Owner Signing & 3-Tier Release Ladder (`approval_ledger.py`):**
   - Pure-stdlib Ed25519 key separation (`provision_owner_keypair` + `OwnerApprovalSigner` holding the `0600` private key strictly outside workflow folders, while `ApprovalLedger` and `LocalWorkflowCompanion` hold ONLY the public key for verification) backed by a `0600` SQLite ledger (`vault/approvals.sqlite`) so neither an LLM nor the companion runtime can self-sign a blueprint, Holdout seal, OCR review, or period close.
   - Explicit 3-tier release progression: owner-signed `staging_replay` (unlocks Holdout) -> owner-sealed blind cross-period Holdout verification (`OwnerApprovalSigner.seal_holdout_oracle`, anti-contamination + anti-training-replay + unseen-vendor clean-ZIP replay) -> owner-signed `production` (`PRODUCTION_VERIFIED`) or explicitly watermarked `unverified_template_only` (`NOT_FOR_BOOK_CLOSING`).
   - Strict schema-allowlist shareable `.kintsugi-workflow.zip` packaging staged in temp memory with zero disk mutation on failure and diacritic-folded Vietnamese DLP checks.
2. **Mandatory Preview Pause, Atomic Bundle Publication & Real-World Accounting Engine (`store.py`, `engine.py`, `tabular_io.py`):**
   - Strict split `preview` -> human review pause -> external Ed25519 sign-off -> `finalize` execution bound by canonical `run_digest` (covering blueprint, byte-bound input SHA-256s, effective rules SHA-256, `ai_classifications_file`, and canonical output rows), enforcing active period-close uniqueness (`PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED`), overlap alias locking, atomic publication of `publication_manifest.json` + all bundle artifacts (`verify_published_period_bundle` / `recover_published_period_bundle`), and audited `reopen_closed_period` (`REO-*`).
   - Post-write `verify_xlsx_sum_formulas` Workbook Acceptance Gate validating exact `=SUM(...)` coordinates, numeric cell types, Excel 15-significant-digit precision limits, deterministic ZIP timestamps, and exact `Decimal` recalculation.
   - Real Vietnamese Unicode diacritic folding (`"Phí vận chuyển"` == `"phi van chuyen"`), multi-keyword `contains_any` rules, strict OpenXML `.xlsx` (`"us"`) vs `vn_eu` CSV/XML locale parsing, Python `3.9+` ISO-8601 UTC+7 timestamps, and `n:1` batch + `1:n` split + `valid_unpaid` + multi-currency reconciliation.
3. **Server-Trusted Offline PDF/OCR Staging & `LocalWorkflowCompanion` (`media_bridge.py`, `local_client.py`):**
   - Pure-stdlib bounded-zlib PDF text & hybrid scanned-page detection (`<= 8 MiB/stream`, `<= 32 MiB/doc`) plus offline Apple Vision (macOS) / Tesseract OCR with real `_page`, `_bbox`, `_field_bboxes`, immutable `source_file_sha256` + `baseline_staging_digest`, deterministic `edit_audit_log` / `edits_audit_sha256`, full-row human sign-off, and Ed25519-verified `export_verified_ocr_csv`.
   - `LocalWorkflowCompanion` enforces dropzone containment, public-key-only verification, SQLite `0600` `preview_presentations` + `ocr_stagings` tables (rejecting auto-finalize and raw caller-supplied OCR payloads), all-file `verify_published_period_bundle` checks on `download_artifact`, and strict 5-tool MCP `--profile workflow` isolation with host-path chat scrubbing.

---

Three ways to use it — starting with the **Zero-CLI Conversational Mode** built specifically for non-technical end-users:
- **Zero-CLI Chat Mode (Recommended for End-Users via MCP `--profile workflow` or `--profile full`):** End-users **NEVER** type terminal commands. When they ask *"how do I create a new workflow?"*, the AI agent asks in plain language for Inputs, past Output / blank Template, special rules, and privacy preferences. When they drop a folder or files, the agent runs a strict **Fail-Closed Missing-Data Intake Check** (`kintsugi_workflow_intake_check`) — stopping immediately to ask whenever inputs, templates, OCR/image extraction, join keys, or rules are missing/ambiguous. Customization, 3-tier owner Ed25519 sign-off (`staging_replay` -> owner-sealed blind Holdout -> `production`), and two-phase period close (`preview` pause -> external Ed25519 sign-off -> `finalize`) always happen in separate explicit steps.
- **Mode A — Auto-Discover from Past Work (`discover` -> `customize` -> `confirm --approve`):** Underlying CLI/API engine used by agents or power users.
- **Mode B — Teach Step-by-Step (`init` -> `teach-input` -> `teach-filter` -> `teach-mapping` -> `teach-template` -> `package`):** Explicit step-by-step workflow authoring.

### Zero-CLI MCP Setup for Non-Technical Users (Claude Desktop / Cursor / Codex / Antigravity)

Configure once in your MCP client (`claude_desktop_config.json`, `.mcp.json`, or `~/.codex/config.toml`) using `--profile workflow` (5 clean business workflow tools) or `--profile full` (all 31 coding + workflow tools):

```json
{
  "mcpServers": {
    "kintsugi-workflows": {
      "command": "kintsugi",
      "args": [
        "mcp",
        "--profile",
        "workflow",
        "--workflows-root",
        "/absolute/path/to/my_private_workflows",
        "--owner-public-key",
        "/absolute/path/to/owner_approval.pub"
      ]
    }
  }
}
```

From then on, non-technical users chat naturally while every high-impact transition enforces an explicit human pause and external Ed25519 owner signature:
1. **Onboarding:** *"Tạo quy trình mới cho phòng nhân sự / kế toán / bán hàng thì cần chuẩn bị gì?"* -> Agent invokes `kintsugi_workflow_intake_guide` and asks for Input + Output/Template + Rules + Privacy in plain language.
2. **Fail-Closed Intake Audit:** *"Đây là thư mục file tháng trước của tôi: `./thang_10/`"* -> Agent invokes `kintsugi_workflow_intake_check`. If anything is missing (e.g. missing output template, unextracted invoice photo/PDF, blank template without rules, unexplained dropped rows), the agent **STOPS and asks** — never guesses!
3. **Separate Customization Only (Never Merged with Confirm):** *"Bỏ lọc tháng 10 đi rồi cho tôi xem lại bản nháp nhé."* -> Agent calls **only** `kintsugi_workflow_customize`, refreshes `BLUEPRINT_REPORT.md` + new `blueprint_sha256`, and pauses for owner inspection (never auto-confirming in the same turn).
4. **3-Tier Owner-Signed Release Ladder (`staging_replay` -> Owner-Sealed Blind Holdout -> `production`):**
   - **4a (`staging_replay`):** After reviewing the updated `blueprint_sha256`, the owner signs the `staging_replay` challenge out-of-band with `OwnerApprovalSigner` -> `kintsugi_workflow_confirm(approved=true, export_mode="staging_replay", ...)` locks staging rules (`STAGING_REPLAY_ONLY`).
   - **4b (Owner-Sealed Blind Holdout):** The owner independently seals an unseen period's Holdout oracle (`OwnerApprovalSigner.seal_holdout_oracle(...)`) and runs blind cross-period Holdout verification to record a passed `HLD-*` receipt.
   - **4c (`production`):** Only after Holdout passes, the owner signs the `production` challenge externally -> `kintsugi_workflow_confirm(approved=true, export_mode="production", ...)` promotes the workflow to `PRODUCTION_VERIFIED` and publishes the DLP-verified `.kintsugi-workflow.zip`.
5. **Mandatory Preview Pause -> Owner Ed25519 Sign-Off -> Finalize & Bundle-Verified Download:**
   - **5a (`preview`):** *"Chạy xem trước kỳ tháng 11 nhé."* -> `kintsugi_workflow_run(run_mode="preview")` / `preview_period_ui(...)` produces a `PREVIEW_ONLY` draft (explicitly **not** finalized or book-closing verified), records `(session_id, workflow, period, run_digest)` in `preview_presentations`, and returns a `period_close` challenge.
   - **5b (`finalize` + Bundle Download):** After reviewing the preview totals and rejected rows, the owner signs the exact `(challenge_id, run_digest)` externally via Ed25519 `OwnerApprovalSigner` -> `kintsugi_workflow_run(run_mode="finalize", ...)` / `finalize_period_ui(...)` locks the `CLS-*` close receipt and atomically publishes the signed bundle (`report.xlsx` with verified live `=SUM(...)`, `report.csv`, `audit_summary.json`, `publication_manifest.json`). Every `download_artifact(...)` call verifies the entire bundle manifest (`verify_published_period_bundle`) before releasing any file.

---

Every workflow runs with:

1. **Offline Reversible Data Privacy Vault (`0600`):** 1-to-1 tokenization of vendor names, tax IDs (MST/EIN/VAT), bank accounts, phone numbers, emails, and national IDs, plus optional secret local `Decimal` money scaling (`--scale-money`) and fail-closed leak checking.
2. **Deterministic Exact-`Decimal` Filtering & Reconciliation:** Period bounds, status exclusion, deduplication, exact VAT/subtotal equations (`subtotal + vat == total`), and bank-transfer proof matching for high-value invoices.
3. **Business Scars (Never Repeat Past Corrections):** Corrections recorded with `record-scar` override generic mapping rules automatically on all future runs.
4. **Locked Output Template + Live Excel Formulas:** Writes `.xlsx` with live `=SUM(...)` formulas (never hardcoded totals), plus `Audit_Trail` and `Rejected_Rows` sheets.
5. **Accounting Truth Gate & Gold Output Verification:** Blocks hallucinated IDs, checks exact grand totals & Debit == Credit balance, and diffs cell-by-cell against hand-crafted Gold Outputs.

---

## Mode A — Auto-Discover from Historical Folder (`discover` -> `customize` -> `confirm --approve`)

Drop your past inputs (e.g. `hoa_don_thang_10.xml`, `sao_ke_ngan_hang.csv`) AND your past finished output report (e.g. `bao_cao_vat_thang_10_final.xlsx`) into one folder — even if input and output column names are completely different:

```bash
# 1. Auto-discover template, column map, filter/mapping rules, privacy policy & live Backtest
kintsugi workflow discover vat-thang-custom \
  --folder ./past_work_oct/ \
  --title "Monthly VAT & Bank Reconciliation" \
  --scale-money \
  --root ./my_private_workflows

# -> Read the generated confirmation report:
#    ./my_private_workflows/vat-thang-custom/BLUEPRINT_REPORT.md
#    (shows Backtest accuracy %, inferred rules, protected columns & open questions)

# 2. Optional: Customize any rule, column mapping, privacy option, or remove an inferred rule
#    (immediately re-runs the historical backtest and refreshes BLUEPRINT_REPORT.md)
kintsugi workflow customize vat-thang-custom \
  --root ./my_private_workflows \
  --add-scar '{"id":"SCAR-001","when":{"ten_ncc":{"contains":"Vina"}},"set":{"account_code":"1531"}}' \
  --remove-rule AUTO_DATE_RANGE \
  --resolve-questions

# 3. Provision owner Ed25519 keypair once (private key strictly outside vault/)
kintsugi workflow provision-keys \
  --private-key ~/.kintsugi_owner_keys/owner.ed25519.key \
  --public-key ./my_private_workflows/vat-thang-custom/vault/owner_approval.pub

# 4. Sign & confirm staging_replay -> run owner-sealed blind Holdout -> confirm production
kintsugi workflow confirm vat-thang-custom \
  --approve \
  --expected-sha256 <BLUEPRINT_SHA256> \
  --export-mode staging_replay \
  --approved-by chief_accountant \
  --owner-private-key ~/.kintsugi_owner_keys/owner.ed25519.key \
  --root ./my_private_workflows

# Seal independent Holdout oracle & verify cross-period Holdout (e.g. 2026-11)
kintsugi workflow seal-holdout vat-thang-custom \
  --root ./my_private_workflows \
  --period 2026-11 \
  --input hoa_don_thang_10=./nov_inputs/hoa_don_thang_11.xml \
  --input sao_ke_ngan_hang=./nov_inputs/sao_ke_thang_11.csv \
  --expected ./nov_gold/bao_cao_vat_thang_11_gold.xlsx \
  --private-key ~/.kintsugi_owner_keys/owner.ed25519.key \
  --sealed-by chief_accountant \
  --out ./nov_gold/holdout_oracle.json

kintsugi workflow run vat-thang-custom \
  --root ./my_private_workflows \
  --period 2026-11 \
  --input hoa_don_thang_10=./nov_inputs/hoa_don_thang_11.xml \
  --input sao_ke_ngan_hang=./nov_inputs/sao_ke_thang_11.csv \
  --holdout-expected ./nov_gold/bao_cao_vat_thang_11_gold.xlsx \
  --holdout-oracle ./nov_gold/holdout_oracle.json \
  --out ./runs/holdout_nov_2026

# Promote to PRODUCTION_VERIFIED after Holdout passes
kintsugi workflow confirm vat-thang-custom \
  --approve \
  --expected-sha256 <BLUEPRINT_SHA256> \
  --export-mode production \
  --approved-by chief_accountant \
  --owner-private-key ~/.kintsugi_owner_keys/owner.ed25519.key \
  --root ./my_private_workflows

# 5. Next month: mandatory 2-step preview -> external Ed25519 sign -> finalize!
kintsugi workflow run vat-thang-custom \
  --root ./my_private_workflows \
  --period 2026-12 --run-mode preview \
  --input hoa_don_thang_10=./dec_inputs/hoa_don_thang_12.xml \
  --input sao_ke_ngan_hang=./dec_inputs/sao_ke_thang_12.csv \
  --out ./runs/dec_2026_preview --scale-money

# After reviewing preview summary & run_digest, sign challenge & finalize:
kintsugi workflow run vat-thang-custom \
  --root ./my_private_workflows \
  --period 2026-12 --run-mode finalize \
  --expected-run-digest <PREVIEW_RUN_DIGEST> \
  --challenge-id <CHALLENGE_ID> \
  --approval-token <ED25519_OWNER_SIGNATURE> \
  --approved-by chief_accountant \
  --input hoa_don_thang_10=./dec_inputs/hoa_don_thang_12.xml \
  --input sao_ke_ngan_hang=./dec_inputs/sao_ke_thang_12.csv \
  --out ./runs/dec_2026_final --scale-money
```

---

## Mode B — Step-by-Step Recipe (Teach Once -> Package -> Reuse Forever)

```bash
# 1. Create a new named workflow (each business task gets its own unique slug)
kintsugi workflow init accounting-vat-reconcile \
  --title "Monthly Input VAT & Bank Reconciliation" \
  --domain accounting \
  --root ./my_private_workflows

# 2. Step 1 — Teach input document schemas (.xml, .xlsx, .csv, .tsv, .json)
#    Automatically infers columns and sensitive fields (Tax ID, Bank Account, Vendor, Money)
kintsugi workflow teach-input accounting-vat-reconcile \
  --source invoices --file ./samples/invoices.xml --role primary --key invoice_no --scale-money \
  --root ./my_private_workflows

kintsugi workflow teach-input accounting-vat-reconcile \
  --source bank_statement --file ./samples/bank.csv --role secondary --key tx_id \
  --root ./my_private_workflows

# 3. Step 2 — Teach deterministic filter & reconciliation rules
kintsugi workflow teach-filter accounting-vat-reconcile --root ./my_private_workflows \
  --spec '{"id":"F_PERIOD","type":"date_range","column":"issue_date","start":"2026-10-01","end":"2026-10-31"}'

kintsugi workflow teach-filter accounting-vat-reconcile --root ./my_private_workflows \
  --spec '{"id":"F_DEDUP","type":"deduplicate","key_columns":["invoice_no"]}'

kintsugi workflow teach-filter accounting-vat-reconcile --root ./my_private_workflows \
  --spec '{"id":"F_VAT_MATH","type":"decimal_equation","lhs_sum":["subtotal","vat"],"rhs":"total","tolerance":"0"}'

kintsugi workflow teach-filter accounting-vat-reconcile --root ./my_private_workflows \
  --spec '{"id":"F_BANK_20M","type":"threshold_requires_match","amount_column":"total","threshold":"20000000","secondary_source":"bank_statement","secondary_amount_column":"transfer_amount","primary_ref_column":"invoice_no","secondary_ref_column":"invoice_ref"}'

# 4. Step 3 — Teach mapping rules & Business Scars (user corrections)
kintsugi workflow teach-mapping accounting-vat-reconcile --root ./my_private_workflows \
  --spec '{"id":"M_CLOUD","when":{"description":{"contains":"cloud"}},"set":{"account_code":"6427"}}'

kintsugi workflow record-scar accounting-vat-reconcile --root ./my_private_workflows \
  --id SCAR-EQUIP-001 \
  --when '{"vendor_name":{"contains":"Vina Office Supplies"}}' \
  --set '{"account_code":"1531"}' \
  --reason "Equipment batch books to 1531 inventory"

# 5. Step 4 — Lock the output Excel/CSV template
kintsugi workflow teach-template accounting-vat-reconcile --root ./my_private_workflows \
  --file ./samples/vat_template.xlsx \
  --sum-col subtotal --sum-col vat --sum-col total \
  --key invoice_no

# 6. Run end-to-end offline (produces report .xlsx/.csv, shielded AI files, 0600 vault & audit summary)
kintsugi workflow run accounting-vat-reconcile --root ./my_private_workflows \
  --input invoices=./samples/invoices.xml \
  --input bank_statement=./samples/bank.csv \
  --out ./runs/oct_2026 --scale-money

# 7. Verify cell-by-cell against your hand-crafted Gold Output
kintsugi workflow verify-gold accounting-vat-reconcile --root ./my_private_workflows \
  --actual ./runs/oct_2026/accounting-vat-reconcile_report.xlsx \
  --expected ./samples/gold_expected.xlsx

# 8. Package into a clean shareable Skill + .zip (automatically excludes vault/, runs/, gold_samples/)
kintsugi workflow package accounting-vat-reconcile --root ./my_private_workflows
```

---

## Standalone Offline Document Privacy Shield

```bash
# Shield any invoice/payroll/customer sheet offline before uploading to ChatGPT / Claude / DeepSeek
kintsugi workflow vault-shield \
  --file payroll_oct.xlsx \
  --vault ./private_payroll.vault.json \
  --out ./payroll_shielded_for_ai.csv \
  --scale-money

# Restore AI output back to real names, Tax IDs, bank accounts, and unscaled amounts offline
kintsugi workflow vault-restore \
  --file ./ai_processed_shielded.csv \
  --vault ./private_payroll.vault.json \
  --out ./payroll_final_real.csv
```
