# Kintsugi Workflow Base — Teach-by-Step Business & Accounting Harness

Build reusable, named, privacy-protected workflows (`workflows/<workflow-name>/`) for **accounting, auditing, finance, HR, and CEO reporting** with zero third-party dependencies.

Each workflow is taught step-by-step from real samples and rules, packaged into a self-contained Skill + SHA-256 manifest, and executed with:

1. **Offline Reversible Data Privacy Vault (`0600`):** 1-to-1 tokenization of vendor names, tax IDs (MST/EIN/VAT), bank accounts, phone numbers, emails, and national IDs, plus optional secret local `Decimal` money scaling (`--scale-money`) and fail-closed leak checking.
2. **Deterministic Exact-`Decimal` Filtering & Reconciliation:** Period bounds, status exclusion, deduplication, exact VAT/subtotal equations (`subtotal + vat == total`), and bank-transfer proof matching for high-value invoices.
3. **Business Scars (Never Repeat Past Corrections):** Corrections recorded with `record-scar` override generic mapping rules automatically on all future runs.
4. **Locked Output Template + Live Excel Formulas:** Writes `.xlsx` with live `=SUM(...)` formulas (never hardcoded totals), plus `Audit_Trail` and `Rejected_Rows` sheets.
5. **Accounting Truth Gate & Gold Output Verification:** Blocks hallucinated IDs, checks exact grand totals & Debit == Credit balance, and diffs cell-by-cell against hand-crafted Gold Outputs.

---

## Step-by-Step Recipe (Teach Once -> Package -> Reuse Forever)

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
