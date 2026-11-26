# Kintsugi Workflow Base — Auto-Discover & Teach-by-Step Business Harness

Build reusable, named, privacy-protected workflows (`workflows/<workflow-name>/`) for **accounting, auditing, finance, HR, and CEO reporting** with zero third-party dependencies.

Two ways to create a custom workflow:
- **Mode A — Auto-Discover from Past Work (Fastest, Part 2):** Drop a folder of past raw inputs + a previously completed report (`.xlsx`/`.csv`). Kintsugi reverse-engineers the template, column mapping, deterministic filters, classification rules & privacy policy offline, runs a live **Backtest Replay** against your past output, presents `BLUEPRINT_REPORT.md` for your confirmation/customization, and packages it only after explicit `--approve`.
- **Mode B — Teach Step-by-Step (Part 1):** Explicitly teach input schemas, filter rules, mapping rules, Business Scars, and output template step by step.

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
