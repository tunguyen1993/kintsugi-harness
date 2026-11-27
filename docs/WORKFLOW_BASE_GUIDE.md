# Kintsugi Workflow Base (`v3.2.0`) — Zero-CLI Production Book-Closing & Business Harness

Build reusable, named, privacy-protected workflows (`workflows/<workflow-name>/`) for **ANY industry** (**accounting, audit, HR/payroll, sales/e-commerce, operations/logistics, legal, and CEO reporting**) with zero third-party dependencies (100% pure Python `3.9+` stdlib).

## What's New in Workflow Base `v3.2.0` (Production Book-Closing Grade)

1. **Cryptographic Human Approval & 3-Tier Release Ladder (`approval_ledger.py`):**
   - OS-isolated HMAC-SHA256 signing key (`owner_key_path` / `KINTSUGI_OWNER_APPROVAL_KEY_FILE`, `0600`, `O_NOFOLLOW`, `>=32` bytes) backed by a `0600` SQLite ledger (`vault/approvals.sqlite`) so an LLM cannot self-approve a blueprint or period close.
   - Explicit 3-tier release progression: `staging_replay` (unlocks Holdout) -> blind cross-period Holdout verification (anti-contamination + anti-training-replay + unseen-vendor clean-ZIP replay) -> `production` (`PRODUCTION_VERIFIED`) or explicitly watermarked `unverified_template_only` (`NOT_FOR_BOOK_CLOSING`).
   - Strict schema-allowlist shareable `.kintsugi-workflow.zip` packaging staged in temp memory with zero disk mutation on failure and diacritic-folded Vietnamese DLP checks.
2. **Two-Phase Period Close, Workbook Acceptance Gate & Real-World Accounting Engine (`store.py`, `engine.py`, `tabular_io.py`):**
   - Split `preview` -> `finalize` execution bound by canonical `run_digest` (covering blueprint, inputs, `ai_classifications_file`, and canonical output rows), enforcing active period-close uniqueness (`PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED`), overlap alias locking, non-destructive atomic finalization, and audited `reopen_closed_period` (`REO-*`).
   - Post-write `verify_xlsx_sum_formulas` Workbook Acceptance Gate validating exact `=SUM(...)` coordinates, numeric cell types, deterministic ZIP timestamps, and exact `Decimal` recalculation.
   - Real Vietnamese Unicode diacritic folding (`"Phí vận chuyển"` == `"phi van chuyen"`), multi-keyword `contains_any` rules, strict OpenXML `.xlsx` (`"us"`) vs `vn_eu` CSV/XML locale parsing, Python `3.9+` ISO-8601 UTC+7 timestamps, and `n:1` batch + `1:n` split + `valid_unpaid` + multi-currency reconciliation.
3. **Offline PDF/OCR Human-Review Staging & `LocalWorkflowCompanion` (`media_bridge.py`, `local_client.py`):**
   - Pure-stdlib bounded-zlib PDF text & hybrid scanned-page detection (`<= 8 MiB/stream`, `<= 32 MiB/doc`) plus offline Apple Vision (macOS) / Tesseract OCR with real `_page`, `_bbox`, `_field_bboxes`, degraded-image rejection, truncated-page placeholders, full-row human sign-off, and tamper-checked `staging_digest` CSV export.
   - `LocalWorkflowCompanion` enforces dropzone containment, SQLite `0600` cold session resume, strict workflow lock, split `preview_period_ui` / `finalize_period_ui`, receipt + SHA-256 verified `download_artifact`, and strict 5-tool MCP `--profile workflow` isolation with host-path chat scrubbing.

---

Three ways to use it — starting with the **Zero-CLI Conversational Mode** built specifically for non-technical end-users:
- **Zero-CLI Chat Mode (Recommended for End-Users via MCP `--profile workflow` or `--profile full`):** End-users **NEVER** type terminal commands. When they ask *"how do I create a new workflow?"*, the AI agent asks in plain language for Inputs, past Output / blank Template, special rules, and privacy preferences. When they drop a folder or files, the agent runs a strict **Fail-Closed Missing-Data Intake Check** (`kintsugi_workflow_intake_check`) — stopping immediately to ask whenever inputs, templates, OCR/image extraction, join keys, or rules are missing/ambiguous. Once complete, it shows a plain-language summary + Backtest `%` and packages only after explicit user confirmation in chat.
- **Mode A — Auto-Discover from Past Work (`discover` -> `customize` -> `confirm --approve`):** Underlying CLI/API engine used by agents or power users.
- **Mode B — Teach Step-by-Step (`init` -> `teach-input` -> `teach-filter` -> `teach-mapping` -> `teach-template` -> `package`):** Explicit step-by-step workflow authoring.

### Zero-CLI MCP Setup for Non-Technical Users (Claude Desktop / Cursor / Codex / Antigravity)

Configure once in your MCP client (`claude_desktop_config.json`, `.mcp.json`, or `~/.codex/config.toml`) using `--profile workflow` (5 clean business workflow tools) or `--profile full` (all 31 coding + workflow tools):

```json
{
  "mcpServers": {
    "kintsugi-workflows": {
      "command": "kintsugi",
      "args": ["mcp", "--profile", "workflow"]
    }
  }
}
```

From then on, non-technical users simply chat naturally:
1. *"Tạo quy trình mới cho phòng nhân sự / kế toán / bán hàng thì cần chuẩn bị gì?"* -> Agent invokes `kintsugi_workflow_intake_guide` and asks for Input + Output/Template + Rules + Privacy in plain language.
2. *"Đây là thư mục file tháng trước của tôi: `./thang_10/`"* -> Agent invokes `kintsugi_workflow_intake_check`. If anything is missing (e.g. missing output template, unextracted invoice photo/PDF, blank template without rules, unexplained dropped rows), the agent **STOPS and asks** — never guesses!
3. *"Đúng rồi, bỏ lọc tháng 10 đi rồi xác nhận đóng gói giúp tôi."* -> Agent calls `kintsugi_workflow_customize` + `kintsugi_workflow_confirm(approved=true)`.
4. Next month: *"Chạy quy trình này cho bộ file tháng 11 nhé."* -> Agent calls `kintsugi_workflow_run` and returns the verified `.xlsx` report with live `=SUM(...)` formulas and zero PII leaks.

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

# 3. Fail-Closed Approval Gate: workflow is NOT locked or packaged until you explicitly pass --approve
kintsugi workflow confirm vat-thang-custom \
  --approve \
  --root ./my_private_workflows

# 4. Next month: run the packaged workflow directly on new data!
kintsugi workflow run vat-thang-custom \
  --root ./my_private_workflows \
  --input hoa_don_thang_10=./nov_inputs/hoa_don_thang_11.xml \
  --input sao_ke_ngan_hang=./nov_inputs/sao_ke_thang_11.csv \
  --out ./runs/nov_2026 --scale-money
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
