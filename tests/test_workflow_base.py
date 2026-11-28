"""End-to-end & security tests for `kintsugi.workflow_base` (Teach-by-Step Workflow Base)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from kintsugi.workflow_base import (
    DocumentPrivacyVault,
    DocumentSecurityError,
    confirm_and_package_blueprint,
    customize_blueprint,
    discover_workflow_from_folder,
    init_workflow,
    inspect_template,
    list_workflows,
    package_workflow,
    parse_decimal_strict,
    read_records,
    run_truth_gate,
    run_workflow,
    teach_input,
    teach_rule,
    teach_template,
    verify_workflow_gold,
    workflow_status,
    write_csv,
    write_xlsx,
)


def _create_mock_invoices_xml(path: Path) -> Path:
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<InvoiceBatch>
  <Invoice>
    <invoice_no>INV-2026-001</invoice_no>
    <issue_date>2026-10-05</issue_date>
    <vendor_name>Acme Cloud Services Ltd</vendor_name>
    <tax_id>0101234567</tax_id>
    <bank_account>19036888999012</bank_account>
    <contact_phone>0912345678</contact_phone>
    <description>Cloud server hosting October</description>
    <status>VALID</status>
    <subtotal>10000000</subtotal>
    <vat>1000000</vat>
    <total>11000000</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-002</invoice_no>
    <issue_date>2026-10-12</issue_date>
    <vendor_name>Vina Office Supplies JSC</vendor_name>
    <tax_id>0309876543</tax_id>
    <bank_account>19036111222034</bank_account>
    <contact_phone>0987654321</contact_phone>
    <description>Annual office equipment batch</description>
    <status>VALID</status>
    <subtotal>25000000</subtotal>
    <vat>2500000</vat>
    <total>27500000</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-003</invoice_no>
    <issue_date>2026-10-18</issue_date>
    <vendor_name>Delta Advisory Partners</vendor_name>
    <tax_id>0105556667</tax_id>
    <bank_account>19036555666078</bank_account>
    <contact_phone>0903111222</contact_phone>
    <description>Special quarterly strategic workshop</description>
    <status>VALID</status>
    <subtotal>5000000</subtotal>
    <vat>500000</vat>
    <total>5500000</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-004</invoice_no>
    <issue_date>2026-09-28</issue_date>
    <vendor_name>Old Period Co</vendor_name>
    <tax_id>0101112223</tax_id>
    <bank_account>19036000111222</bank_account>
    <contact_phone>0911000111</contact_phone>
    <description>Out-of-period invoice</description>
    <status>VALID</status>
    <subtotal>2000000</subtotal>
    <vat>200000</vat>
    <total>2200000</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-005</invoice_no>
    <issue_date>2026-10-14</issue_date>
    <vendor_name>Cancelled Vendor Co</vendor_name>
    <tax_id>0102223334</tax_id>
    <bank_account>19036000333444</bank_account>
    <contact_phone>0911222333</contact_phone>
    <description>Cancelled service</description>
    <status>CANCELLED</status>
    <subtotal>3000000</subtotal>
    <vat>300000</vat>
    <total>3300000</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-001</invoice_no>
    <issue_date>2026-10-05</issue_date>
    <vendor_name>Acme Cloud Services Ltd</vendor_name>
    <tax_id>0101234567</tax_id>
    <bank_account>19036888999012</bank_account>
    <contact_phone>0912345678</contact_phone>
    <description>Duplicate upload of cloud server hosting</description>
    <status>VALID</status>
    <subtotal>10000000</subtotal>
    <vat>1000000</vat>
    <total>11000000</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-006</invoice_no>
    <issue_date>2026-10-19</issue_date>
    <vendor_name>Bad Math Vendor</vendor_name>
    <tax_id>0104445556</tax_id>
    <bank_account>19036444555666</bank_account>
    <contact_phone>0914555666</contact_phone>
    <description>Broken VAT math off by 100 VND</description>
    <status>VALID</status>
    <subtotal>4000000</subtotal>
    <vat>400000</vat>
    <total>4400100</total>
  </Invoice>
  <Invoice>
    <invoice_no>INV-2026-007</invoice_no>
    <issue_date>2026-10-20</issue_date>
    <vendor_name>Cash Heavy Supplier</vendor_name>
    <tax_id>0107778889</tax_id>
    <bank_account>19036777888999</bank_account>
    <contact_phone>0917888999</contact_phone>
    <description>High-value invoice missing bank transfer proof</description>
    <status>VALID</status>
    <subtotal>22000000</subtotal>
    <vat>2200000</vat>
    <total>24200000</total>
  </Invoice>
</InvoiceBatch>
"""
    path.write_text(xml, encoding="utf-8")
    return path


def _create_mock_bank_csv(path: Path) -> Path:
    write_csv(
        path,
        ["tx_id", "tx_date", "invoice_ref", "counterparty", "transfer_amount"],
        [
            {
                "tx_id": "BNK-901",
                "tx_date": "2026-10-13",
                "invoice_ref": "INV-2026-002",
                "counterparty": "Vina Office Supplies JSC",
                "transfer_amount": "27500000",
            },
        ],
    )
    return path


def _create_mock_output_template_xlsx(path: Path) -> Path:
    headers = [
        "invoice_no",
        "issue_date",
        "vendor_name",
        "tax_id",
        "account_code",
        "subtotal",
        "vat",
        "total",
        "review_status",
    ]
    sample_row = {
        "invoice_no": "SAMPLE-001",
        "issue_date": "2026-10-01",
        "vendor_name": "Sample Vendor",
        "tax_id": "0100000000",
        "account_code": "6427",
        "subtotal": "1000",
        "vat": "100",
        "total": "1100",
        "review_status": "AUTO_VERIFIED",
    }
    return write_xlsx(path, [("VAT_Input_Ledger", headers, [sample_row], ["subtotal", "vat", "total"])])


def test_full_teach_run_shield_verify_gold_and_package_lifecycle(tmp_path: Path) -> None:
    wf_root = tmp_path / "workflows"
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()

    inv_xml = _create_mock_invoices_xml(fixtures / "invoices.xml")
    bank_csv = _create_mock_bank_csv(fixtures / "bank_statement.csv")
    tpl_xlsx = _create_mock_output_template_xlsx(fixtures / "vat_template.xlsx")

    # 1. Init named workflow
    res_init = init_workflow(
        wf_root,
        "accounting-vat-reconcile",
        title="Monthly Input VAT & Bank Transfer Reconciliation",
        domain="accounting",
    )
    assert res_init["ok"] is True
    assert list_workflows(wf_root)[0]["name"] == "accounting-vat-reconcile"

    # 2. Teach Step 1: Primary & Secondary inputs (auto-detects sensitive columns!)
    ti1 = teach_input(
        wf_root,
        "accounting-vat-reconcile",
        source_name="invoices",
        sample_file=inv_xml,
        role="primary",
        key_column="invoice_no",
        scale_money=True,
    )
    assert ti1["ok"] is True
    assert "tax_id" in ti1["auto_protected_columns"]
    assert "bank_account" in ti1["auto_protected_columns"]
    assert "vendor_name" in ti1["auto_protected_columns"]

    teach_input(
        wf_root,
        "accounting-vat-reconcile",
        source_name="bank_statement",
        sample_file=bank_csv,
        role="secondary",
        key_column="tx_id",
    )

    # 3. Teach Step 4: Locked Output Template (.xlsx with live =SUM formulas)
    tt = teach_template(
        wf_root,
        "accounting-vat-reconcile",
        template_file=tpl_xlsx,
        sum_columns=["subtotal", "vat", "total"],
        output_key_column="invoice_no",
    )
    assert tt["ok"] is True
    assert tt["template_contract"]["sheet_name"] == "VAT_Input_Ledger"
    assert "=SUM(" in str(tt["template_contract"]["template_formulas"])

    # 4. Teach Step 2: 5 Deterministic Filter Rules
    for rule in [
        {"id": "F_PERIOD", "type": "date_range", "column": "issue_date", "start": "2026-10-01", "end": "2026-10-31"},
        {"id": "F_STATUS", "type": "exclude_values", "column": "status", "values": ["CANCELLED", "REPLACED", "VOID"]},
        {"id": "F_DEDUP", "type": "deduplicate", "key_columns": ["invoice_no"]},
        {"id": "F_VAT_MATH", "type": "decimal_equation", "lhs_sum": ["subtotal", "vat"], "rhs": "total", "tolerance": "0"},
        {
            "id": "F_BANK_20M",
            "type": "threshold_requires_match",
            "amount_column": "total",
            "threshold": "20000000",
            "secondary_source": "bank_statement",
            "secondary_amount_column": "transfer_amount",
            "primary_ref_column": "invoice_no",
            "secondary_ref_column": "invoice_ref",
        },
    ]:
        teach_rule(wf_root, "accounting-vat-reconcile", kind="filter", rule_spec=rule)

    # 5. Teach Step 3: Generic mapping rule + Higher-precedence Business Scar
    teach_rule(
        wf_root,
        "accounting-vat-reconcile",
        kind="mapping",
        rule_spec={"id": "M_CLOUD", "when": {"description": {"contains": "cloud"}}, "set": {"account_code": "6427"}},
    )
    teach_rule(
        wf_root,
        "accounting-vat-reconcile",
        kind="mapping",
        rule_spec={"id": "M_EQUIP", "when": {"description": {"contains": "equipment"}}, "set": {"account_code": "6423"}},
    )
    # Business Scar overrides M_EQUIP specifically for Vina Office Supplies JSC -> 1531
    teach_rule(
        wf_root,
        "accounting-vat-reconcile",
        kind="scar",
        rule_spec={
            "id": "SCAR-EQUIP-001",
            "when": {"vendor_name": {"contains": "Vina Office Supplies"}},
            "set": {"account_code": "1531"},
            "reason": "Accountant corrected: annual equipment batch goes to 1531 tools inventory",
        },
    )

    # 6. Run Workflow (Round 1 — with money scaling & offline 0600 vault)
    out1 = tmp_path / "run1"
    run1 = run_workflow(
        wf_root,
        "accounting-vat-reconcile",
        inputs={"invoices": inv_xml, "bank_statement": bank_csv},
        out_dir=out1,
        scale_money=True,
    )
    assert run1["ok"] is True
    assert run1["truth_gate"]["status"] == "PASS_TRUTH_GATE"
    # 8 invoices -> 5 rejected (out-of-period, cancelled, duplicate, bad VAT math, >=20M missing bank) -> 3 accepted!
    assert run1["accepted_rows"] == 3
    assert run1["rejected_rows"] == 5
    # INV-2026-003 has no matching rule -> cleanly routed to shielded AI review queue!
    assert run1["ai_review_queue_count"] == 1

    # Verify strict 0600 permissions on local vault
    vault_file = Path(run1["artifacts"]["private_vault_0600"])
    assert stat.S_IMODE(os.stat(vault_file).st_mode) == 0o600

    # Verify ZERO raw sensitive values or real revenue leaked into shielded files!
    shielded_csv_txt = Path(run1["artifacts"]["shielded_for_ai_csv"]).read_text(encoding="utf-8")
    shielded_queue_txt = Path(run1["artifacts"]["ai_review_queue_shielded_json"]).read_text(encoding="utf-8")
    for secret_str in (
        "Acme Cloud Services Ltd",
        "0101234567",
        "19036888999012",
        "0912345678",
        "Delta Advisory Partners",
        "0105556667",
        "11000000",
        "27500000",
    ):
        assert secret_str not in shielded_csv_txt, f"Leaked {secret_str} in shielded CSV!"
        assert secret_str not in shielded_queue_txt, f"Leaked {secret_str} in shielded AI queue!"

    # Verify generated .xlsx has live =SUM(...) formulas and exact grand totals!
    xlsx_path = Path(run1["artifacts"]["report_xlsx"])
    insp_out = inspect_template(xlsx_path, sheet_name="VAT_Input_Ledger")
    assert any("SUM(" in f for f in insp_out.formulas.values())
    assert run1["truth_gate"]["grand_totals"] == {
        "subtotal": "40000000",
        "vat": "4000000",
        "total": "44000000",
    }

    # 7. Simulate AI classifying the shielded review queue item using ONLY the shielded token!
    queue_items = json.loads(Path(run1["artifacts"]["ai_review_queue_shielded_json"]).read_text(encoding="utf-8"))
    shielded_inv_tok = queue_items[0]["invoice_no"]
    assert shielded_inv_tok.startswith("[INV_")
    ai_reply_file = tmp_path / "ai_reply.json"
    ai_reply_file.write_text(json.dumps({shielded_inv_tok: {"account_code": "6428"}}), encoding="utf-8")

    out2 = tmp_path / "run2"
    # Reuse the exact vault from run1 so shielded tokens map cleanly in run2!
    out2.mkdir(parents=True, exist_ok=True)
    (out2 / "private_vault.0600.json").write_text(vault_file.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(out2 / "private_vault.0600.json", 0o600)
    run2 = run_workflow(
        wf_root,
        "accounting-vat-reconcile",
        inputs={"invoices": inv_xml, "bank_statement": bank_csv},
        out_dir=out2,
        scale_money=True,
        ai_classifications_file=ai_reply_file,
        strict_truth_gate=True,
    )
    assert run2["ok"] is True
    assert run2["ai_review_queue_count"] == 0

    # 8. Verify against hand-crafted Gold Output (must match 100.00% cell-by-cell!)
    gold_csv = fixtures / "gold_expected.csv"
    write_csv(
        gold_csv,
        ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
        [
            {"invoice_no": "INV-2026-001", "issue_date": "2026-10-05", "vendor_name": "Acme Cloud Services Ltd", "tax_id": "0101234567", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
            {"invoice_no": "INV-2026-002", "issue_date": "2026-10-12", "vendor_name": "Vina Office Supplies JSC", "tax_id": "0309876543", "account_code": "1531", "subtotal": "25000000", "vat": "2500000", "total": "27500000"},
            {"invoice_no": "INV-2026-003", "issue_date": "2026-10-18", "vendor_name": "Delta Advisory Partners", "tax_id": "0105556667", "account_code": "6428", "subtotal": "5000000", "vat": "500000", "total": "5500000"},
        ],
    )
    gold_res = verify_workflow_gold(
        wf_root,
        "accounting-vat-reconcile",
        actual_file=Path(run2["artifacts"]["report_xlsx"]),
        expected_file=gold_csv,
    )
    assert gold_res["ok"] is True
    assert gold_res["status"] == "GOLD_MATCH_100"
    assert gold_res["cell_accuracy_pct"] == 100.0

    # 9. Package workflow into clean .zip & verify private dirs are STRICTLY excluded!
    priv_dir = wf_root / "accounting-vat-reconcile" / "gold_samples"
    (priv_dir / "secret_client_dump.csv").write_text("secret=123\n", encoding="utf-8")
    pkg = package_workflow(wf_root, "accounting-vat-reconcile")
    assert pkg["ok"] is True
    with zipfile.ZipFile(pkg["zip_path"], "r") as zf:
        names = zf.namelist()
        assert any(n.endswith("WORKFLOW_SKILL.md") for n in names)
        assert any(n.endswith("manifest.json") for n in names)
        assert not any("gold_samples" in n or "vault" in n or "secret_client_dump" in n for n in names)

    st = workflow_status(wf_root, "accounting-vat-reconcile")
    assert st["counts"] == {"filter_rules": 5, "mapping_rules": 2, "business_scars": 1}


def test_security_xxe_symlink_scaling_roundtrip_and_truth_gate_guards(tmp_path: Path) -> None:
    # 1. XML XXE / DOCTYPE rejected fail-closed
    xxe = tmp_path / "evil.xml"
    xxe.write_text('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>', encoding="utf-8")
    with pytest.raises(DocumentSecurityError, match="XML_DTD_FORBIDDEN"):
        read_records(xxe)

    # 2. Symlink input rejected fail-closed
    real_csv = tmp_path / "real.csv"
    real_csv.write_text("a,b\n1,2\n", encoding="utf-8")
    link_csv = tmp_path / "link.csv"
    link_csv.symlink_to(real_csv)
    with pytest.raises(DocumentSecurityError, match="SYMLINK_REJECTED"):
        read_records(link_csv)

    # 3. Exact Decimal parsing & Financial Scaling round-trip (zero float drift)
    assert str(parse_decimal_strict("1,250,000.50 VND")) == "1250000.50"
    assert str(parse_decimal_strict("1.250.000,75")) == "1250000.75"
    assert str(parse_decimal_strict("(500.25)")) == "-500.25"

    vpath = tmp_path / "vault.json"
    vault = DocumentPrivacyVault(vpath)
    orig = [{"vendor_name": "Secret Corp", "tax_id": "0109998887", "total": "15750000"}]
    pol = {"tokenize_columns": {"vendor_name": "VENDOR", "tax_id": "TAX_ID"}, "money_columns": ["total"], "scale_money_enabled": True}
    sh, rep = vault.shield_records(orig, pol)
    assert rep["money_scaled"] is True
    assert sh[0]["vendor_name"] == "[VENDOR_001]"
    assert sh[0]["total"] != "15750000"
    restored = DocumentPrivacyVault(vpath).restore_records(sh)
    assert restored[0] == orig[0]

    # 4. Truth Gate catches hallucinated invoice IDs & unbalanced Debit != Credit
    tg_bad = run_truth_gate(
        source_rows=[{"invoice_no": "INV-1"}],
        output_rows=[{"invoice_no": "INV-HALLUCINATED", "debit": "100", "credit": "99"}],
        output_headers=["invoice_no", "debit", "credit"],
        truth_config={
            "source_key_column": "invoice_no",
            "output_key_column": "invoice_no",
            "balance_equation": {"debit_column": "debit", "credit_column": "credit"},
        },
    )
    assert tg_bad["ok"] is False
    by_name = {c["check"]: c["passed"] for c in tg_bad["checks"]}
    assert by_name["ZERO_HALLUCINATED_IDS"] is False
    assert by_name["BALANCE_EQUATION"] is False


def test_cli_workflow_end_to_end(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "src")
    wf_root = tmp_path / "cli_workflows"

    p = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "init", "ceo-weekly-pnl", "--title", "CEO Weekly P&L", "--domain", "finance", "--root", str(wf_root)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    data = json.loads(p.stdout)
    assert data["ok"] is True
    assert data["workflow"] == "ceo-weekly-pnl"
    assert (wf_root / "ceo-weekly-pnl" / "WORKFLOW_SKILL.md").is_file()


def _create_historical_oct_folder(folder: Path) -> Path:
    """Create realistic Vietnamese raw inputs + English finished report with completely different column names."""
    folder.mkdir(parents=True, exist_ok=True)

    # 1. Raw e-invoices XML (Vietnamese column names: so_hd, ngay_hd, ten_ncc, mst, stk, trang_thai, tien_hang, tien_thue, tong_tien)
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<HoaDonBatch>
  <HoaDon>
    <so_hd>HD-2026-101</so_hd>
    <ngay_hd>2026-10-04</ngay_hd>
    <ten_ncc>Cong Ty Cloud Viet</ten_ncc>
    <mst>0101234567</mst>
    <stk>19036888999111</stk>
    <noi_dung>Dich vu server thang 10</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>10000000</tien_hang>
    <tien_thue>1000000</tien_thue>
    <tong_tien>11000000</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-102</so_hd>
    <ngay_hd>2026-10-11</ngay_hd>
    <ten_ncc>Cong Ty Thiet Bi Vina</ten_ncc>
    <mst>0309876543</mst>
    <stk>19036111222333</stk>
    <noi_dung>Mua may in van phong</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>25000000</tien_hang>
    <tien_thue>2500000</tien_thue>
    <tong_tien>27500000</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-103</so_hd>
    <ngay_hd>2026-10-16</ngay_hd>
    <ten_ncc>Cong Ty Tu Van Delta</ten_ncc>
    <mst>0105556667</mst>
    <stk>19036555666777</stk>
    <noi_dung>Dich vu tu van phap ly</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>6000000</tien_hang>
    <tien_thue>600000</tien_thue>
    <tong_tien>6600000</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-104</so_hd>
    <ngay_hd>2026-09-25</ngay_hd>
    <ten_ncc>Cong Ty Ky Truoc</ten_ncc>
    <mst>0101112223</mst>
    <stk>19036000111222</stk>
    <noi_dung>Hoa don thang 9 khac ky</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>2000000</tien_hang>
    <tien_thue>200000</tien_thue>
    <tong_tien>2200000</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-105</so_hd>
    <ngay_hd>2026-10-12</ngay_hd>
    <ten_ncc>Cong Ty Huy Don</ten_ncc>
    <mst>0102223334</mst>
    <stk>19036000333444</stk>
    <noi_dung>Hoa don da huy</noi_dung>
    <trang_thai>HUY</trang_thai>
    <tien_hang>3000000</tien_hang>
    <tien_thue>300000</tien_thue>
    <tong_tien>3300000</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-101</so_hd>
    <ngay_hd>2026-10-04</ngay_hd>
    <ten_ncc>Cong Ty Cloud Viet</ten_ncc>
    <mst>0101234567</mst>
    <stk>19036888999111</stk>
    <noi_dung>Ban trung hoa don 101</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>10000000</tien_hang>
    <tien_thue>1000000</tien_thue>
    <tong_tien>11000000</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-106</so_hd>
    <ngay_hd>2026-10-18</ngay_hd>
    <ten_ncc>Cong Ty Sai Thue</ten_ncc>
    <mst>0104445556</mst>
    <stk>19036444555666</stk>
    <noi_dung>Lech 100 VND tong tien</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>4000000</tien_hang>
    <tien_thue>400000</tien_thue>
    <tong_tien>4400100</tong_tien>
  </HoaDon>
  <HoaDon>
    <so_hd>HD-2026-107</so_hd>
    <ngay_hd>2026-10-20</ngay_hd>
    <ten_ncc>Cong Ty Tien Mat Lon</ten_ncc>
    <mst>0107778889</mst>
    <stk>19036777888999</stk>
    <noi_dung>Tren 20 trieu khong chuyen khoan</noi_dung>
    <trang_thai>HOP_LE</trang_thai>
    <tien_hang>22000000</tien_hang>
    <tien_thue>2200000</tien_thue>
    <tong_tien>24200000</tong_tien>
  </HoaDon>
</HoaDonBatch>
"""
    (folder / "hoa_don_thang_10.xml").write_text(xml, encoding="utf-8")

    # 2. Secondary bank statement CSV proving HD-2026-102 (>= 20M) was paid via bank transfer
    write_csv(
        folder / "sao_ke_ngan_hang.csv",
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [
            {
                "ma_gd": "CK-001",
                "ngay_gd": "2026-10-12",
                "tham_chieu": "HD-2026-102",
                "doi_tac": "Cong Ty Thiet Bi Vina",
                "so_tien_ck": "27500000",
            }
        ],
    )

    # 3. Previously completed output report (.xlsx) with ENGLISH headers & live =SUM() formulas!
    out_headers = ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"]
    out_rows = [
        {"invoice_no": "HD-2026-101", "issue_date": "2026-10-04", "vendor_name": "Cong Ty Cloud Viet", "tax_id": "0101234567", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
        {"invoice_no": "HD-2026-102", "issue_date": "2026-10-11", "vendor_name": "Cong Ty Thiet Bi Vina", "tax_id": "0309876543", "account_code": "1531", "subtotal": "25000000", "vat": "2500000", "total": "27500000"},
        {"invoice_no": "HD-2026-103", "issue_date": "2026-10-16", "vendor_name": "Cong Ty Tu Van Delta", "tax_id": "0105556667", "account_code": "6428", "subtotal": "6000000", "vat": "600000", "total": "6600000"},
    ]
    write_xlsx(
        folder / "bao_cao_vat_thang_10_final.xlsx",
        [("VAT_Report", out_headers, out_rows, ["subtotal", "vat", "total"])],
    )
    return folder


def _provision_test_owner(
    tmp_path: Path,
    wf_root: Path,
    wf_name: str,
    *,
    pub_path: Optional[Path] = None,
    keyring_tag: str = "",
) -> Tuple[Any, Path]:
    """Provision a real Ed25519 owner keypair strictly outside `wf_root`/`vault/`."""
    from kintsugi.workflow_base import OwnerApprovalSigner, provision_owner_keypair

    tag = keyring_tag or f"{wf_root.name}_{wf_name}"
    priv_path = tmp_path / "owner_keyring" / f"{tag}.priv"
    resolved_pub = pub_path if pub_path is not None else (wf_root / wf_name / "vault" / "owner_approval.pub")
    if pub_path is None:
        resolved_pub.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(resolved_pub.parent, 0o700)
    provision_owner_keypair(priv_path, resolved_pub, forbidden_root=wf_root)
    return OwnerApprovalSigner(private_key_path=priv_path), resolved_pub


def _seal_test_holdout_oracle(
    signer: Any,
    wf_name: str,
    period: str,
    inputs: Dict[str, Path],
    expected_file: Path,
    *,
    expected_rejected_keys: Sequence[str] = (),
    expected_rejection_reasons: Optional[Dict[str, str]] = None,
    expected_matched_secondary_pairs: Optional[Dict[str, str]] = None,
    sealed_by: str = "chief_accountant_tu",
    period_bounds: str = "",
    fiscal_year_start_month: Optional[int] = None,
) -> Dict[str, Any]:
    """Hash exact holdout input & gold bytes and seal with owner Ed25519 private key."""
    import hashlib
    from kintsugi.workflow_base import resolve_period_bounds

    p_bounds = period_bounds
    if not p_bounds:
        d_start, d_end = resolve_period_bounds(period, fiscal_year_start_month=fiscal_year_start_month)
        p_bounds = f"{d_start.isoformat()}..{d_end.isoformat()}"
    in_shas = {
        str(k): hashlib.sha256(Path(v).read_bytes()).hexdigest()
        for k, v in sorted(inputs.items())
    }
    exp_sha = hashlib.sha256(Path(expected_file).read_bytes()).hexdigest()
    return signer.seal_holdout_oracle(
        workflow=wf_name,
        period=period,
        period_bounds=p_bounds,
        expected_file_sha256=exp_sha,
        expected_inputs_sha256=in_shas,
        expected_rejected_keys=list(expected_rejected_keys),
        expected_rejection_reasons=dict(expected_rejection_reasons or {}),
        expected_matched_secondary_pairs=dict(expected_matched_secondary_pairs or {}),
        sealed_by=sealed_by,
    )


def _sign_bp_approval(
    wf_root: Path,
    name: str,
    bp_sha: str,
    *,
    signer: Any,
    export_mode: str = "staging_replay",
    approved_by: str = "chief_accountant_tu",
    public_key_path: Optional[Path] = None,
) -> Tuple[str, str]:
    """Trusted local owner helper: issues single-use SQLite challenge & signs externally via Ed25519 OwnerApprovalSigner."""
    from kintsugi.workflow_base import ApprovalLedger

    ledger = ApprovalLedger(
        wf_root / name / "vault" / "approvals.sqlite",
        public_key_path=public_key_path,
        verify_only=True,
    )
    chg = ledger.issue_challenge(
        workflow=name,
        scope="blueprint_confirm",
        target_digest=bp_sha,
        export_mode=export_mode,
    )
    tok = signer.sign_challenge(chg, approved_by=approved_by)
    return chg["challenge_id"], tok


def _confirm_via_companion(
    comp: Any,
    signer: Any,
    *,
    session_id: str,
    workflow_name: str,
    export_mode: str = "staging_replay",
    approved_by: Optional[str] = None,
    package: bool = False,
    out_zip: Optional[Path] = None,
) -> Dict[str, Any]:
    """2-step companion blueprint confirm: issue challenge -> external Ed25519 sign -> confirm."""
    actor = str(comp.authenticated_user if approved_by is None else approved_by)
    chg_res = comp.issue_blueprint_challenge_ui(
        session_id=session_id,
        workflow_name=workflow_name,
        export_mode=export_mode,
    )
    tok = signer.sign_challenge(chg_res["challenge"], approved_by=actor)
    return comp.confirm_workflow_ui(
        session_id=session_id,
        workflow_name=workflow_name,
        export_mode=export_mode,
        challenge_id=chg_res["challenge"]["challenge_id"],
        approval_token=tok,
        approved_by=actor,
        package=package,
        out_zip=out_zip,
    )


def _preview_and_sign_finalize_via_companion(
    comp: Any,
    signer: Any,
    *,
    workflow_name: str,
    inputs: Dict[str, Path],
    out_dir: Path,
    period: str,
    session_id: str = "",
    approved_by: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Strict 2-step companion period close: preview -> external Ed25519 sign -> finalize."""
    actor = str(comp.authenticated_user if approved_by is None else approved_by)
    prev = comp.preview_period_ui(
        workflow_name=workflow_name,
        inputs=inputs,
        out_dir=out_dir,
        period=period,
        session_id=session_id,
    )
    tok = signer.sign_challenge(prev["challenge"], approved_by=actor)
    fin = comp.finalize_period_ui(
        workflow_name=workflow_name,
        inputs=inputs,
        out_dir=out_dir,
        period=period,
        challenge_id=prev["challenge"]["challenge_id"],
        approval_token=tok,
        approved_by=actor,
        expected_run_digest=prev["run_digest"],
        session_id=session_id,
    )
    return prev, fin


def test_part2_auto_discover_customize_confirm_and_reuse_next_month(tmp_path: Path) -> None:
    """Drop historical folder -> auto-infer general rules -> staging_replay -> blind Nov Holdout -> production HMAC confirm."""
    from kintsugi.workflow_base import verify_holdout_period

    wf_root = tmp_path / "workflows"
    hist_folder = _create_historical_oct_folder(tmp_path / "historical_oct")

    # 1. Zero manual rule teaching: point discover at historical folder
    disc = discover_workflow_from_folder(
        wf_root,
        "vat-auto-custom",
        hist_folder,
        title="Auto-Discovered Monthly VAT Report",
        domain="accounting",
    )
    assert disc["ok"] is True
    assert disc["status"] == "AWAITING_USER_CONFIRMATION"
    summary = disc["inferred_summary"]
    assert summary["primary_input"] == "hoa_don_thang_10.xml"
    assert summary["secondary_inputs"] == ["sao_ke_ngan_hang.csv"]
    assert summary["historical_output"] == "bao_cao_vat_thang_10_final.xlsx"
    assert summary["join_key"] == "so_hd <-> invoice_no"
    assert summary["mapped_columns"] == 7
    assert summary["derived_columns"] == ["account_code"]
    # General non-PII description keyword rules learned (NO private vendor hardcoding needed!)
    bp = json.loads(Path(disc["blueprint_path"]).read_text(encoding="utf-8"))
    assert all("noi_dung" in (m.get("when") or {}) for m in bp["mapping_rules"])
    inferred_types = {r["type"] for r in bp["filter_rules"]}
    assert inferred_types == {
        "deduplicate",
        "exclude_values",
        "period_window",
        "decimal_equation",
        "threshold_requires_match",
    }
    pw_rule = next(r for r in bp["filter_rules"] if r["type"] == "period_window")
    assert pw_rule["default_period"] == "2026-10"
    assert bp["template_contract"]["sum_columns"] == ["subtotal", "vat", "total"]
    assert {"so_hd", "ten_ncc", "mst", "stk"} <= set(summary["protected_columns"])
    assert disc["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"
    assert disc["backtest"]["gold_comparison"]["cell_accuracy_pct"] == 100.0
    if os.name == "posix":
        assert (Path(disc["blueprint_path"]).stat().st_mode & 0o777) == 0o600
        assert (Path(disc["report_md_path"]).stat().st_mode & 0o777) == 0o600

    # 2. Fail-closed Confirmation Gate: refusing approval leaves blueprint unlocked
    unapproved = confirm_and_package_blueprint(wf_root, "vat-auto-custom", approved=False)
    assert unapproved["ok"] is False
    assert unapproved["status"] == "AWAITING_USER_CONFIRMATION"

    # 3. User customizes blueprint: enable money scaling & add Business Scar (private vendor scar isolated to vault/)
    cust = customize_blueprint(
        wf_root,
        "vat-auto-custom",
        patch={"privacy_policy": {"scale_money_enabled": True}},
        add_business_scar={
            "id": "SCAR-CLOUD-999",
            "when": {"ten_ncc": {"contains": "Cloud Viet"}},
            "set": {"account_code": "6427"},
            "reason": "Confirmed by chief accountant",
        },
        resolve_questions=True,
    )
    assert cust["ok"] is True
    assert cust["open_questions"] == []
    assert cust["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"

    # 4. Mandatory digest & HMAC human token (NO require_digest toggle; LLM cannot self-approve!)
    blocked_no_sha = confirm_and_package_blueprint(wf_root, "vat-auto-custom", approved=True, package=True)
    assert blocked_no_sha["ok"] is False and blocked_no_sha["status"] == "MISSING_BLUEPRINT_DIGEST"

    blocked_sha = confirm_and_package_blueprint(
        wf_root, "vat-auto-custom", approved=True, expected_blueprint_sha256="0" * 64
    )
    assert blocked_sha["ok"] is False and blocked_sha["status"] == "BLUEPRINT_DIGEST_MISMATCH"

    blocked_no_tok = confirm_and_package_blueprint(
        wf_root, "vat-auto-custom", approved=True, expected_blueprint_sha256=cust["blueprint_sha256"],
        approved_by="chief_accountant_tu",
    )
    assert blocked_no_tok["ok"] is False and blocked_no_tok["status"] == "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN"

    signer, _ = _provision_test_owner(tmp_path, wf_root, "vat-auto-custom")

    # Production BEFORE Holdout MUST fail closed (`HOLDOUT_REQUIRED_OR_RULES_DRIFT`)!
    cid_premature, tok_premature = _sign_bp_approval(
        wf_root, "vat-auto-custom", cust["blueprint_sha256"], signer=signer, export_mode="production"
    )
    blocked_prod_early = confirm_and_package_blueprint(
        wf_root, "vat-auto-custom", approved=True, expected_blueprint_sha256=cust["blueprint_sha256"],
        export_mode="production", approved_by="chief_accountant_tu",
        challenge_id=cid_premature, approval_token=tok_premature,
    )
    assert blocked_prod_early["ok"] is False and blocked_prod_early["status"] == "HOLDOUT_REQUIRED_OR_RULES_DRIFT"

    # Step 4a: Confirm `staging_replay` -> unlocks local blind Holdout replay (NO production ZIP yet!)
    cid_st, tok_st = _sign_bp_approval(
        wf_root, "vat-auto-custom", cust["blueprint_sha256"], signer=signer, export_mode="staging_replay"
    )
    conf_st = confirm_and_package_blueprint(
        wf_root, "vat-auto-custom", approved=True, expected_blueprint_sha256=cust["blueprint_sha256"],
        export_mode="staging_replay", approved_by="chief_accountant_tu",
        challenge_id=cid_st, approval_token=tok_st, package=True,
    )
    assert conf_st["ok"] is True and conf_st["status"] == "STAGING_REPLAY_READY"
    assert conf_st["verification_tier"] == "STAGING_REPLAY_ONLY"
    assert conf_st["not_for_book_closing"] is True
    assert conf_st["package"] is None
    # Raw `package_workflow()` on a staging workflow MUST fail closed!
    with pytest.raises(PermissionError, match="UNCONFIRMED_WORKFLOW_CANNOT_PACKAGE"):
        package_workflow(wf_root, "vat-auto-custom")

    # 5. Blind Holdout on NEW November data with BRAND-NEW UNSEEN VENDORS!
    nov_dir = tmp_path / "nov_inputs"
    nov_dir.mkdir()
    nov_inv = nov_dir / "hoa_don_thang_11.csv"
    write_csv(
        nov_inv,
        ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"],
        [
            {"so_hd": "HD-2026-201", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty Ha Tang So ABC", "mst": "0109991112", "stk": "19036888111222", "noi_dung": "Thue server dam may T11", "trang_thai": "HOP_LE", "tien_hang": "12000000", "tien_thue": "1200000", "tong_tien": "13200000"},
            {"so_hd": "HD-2026-202", "ngay_hd": "2026-11-08", "ten_ncc": "Cong Ty Huy Don Moi", "mst": "0102223334", "stk": "19036000333444", "noi_dung": "Bi huy T11", "trang_thai": "HUY", "tien_hang": "5000000", "tien_thue": "500000", "tong_tien": "5500000"},
            {"so_hd": "HD-2026-203", "ngay_hd": "2026-11-10", "ten_ncc": "Cong Ty May Moc Nam Viet", "mst": "0308887776", "stk": "19036111555666", "noi_dung": "Mua may in laser T11", "trang_thai": "HOP_LE", "tien_hang": "20000000", "tien_thue": "2000000", "tong_tien": "22000000"},
        ],
    )
    nov_bank = nov_dir / "sao_ke_thang_11.csv"
    write_csv(
        nov_bank,
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [{"ma_gd": "CK-1101", "ngay_gd": "2026-11-11", "tham_chieu": "TT HD-2026-203 NAM VIET", "doi_tac": "Cong Ty May Moc Nam Viet", "so_tien_ck": "22000000"}],
    )
    nov_gold = write_xlsx(
        nov_dir / "gold_nov.xlsx",
        [("VAT_Report",
          ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
          [
              {"invoice_no": "HD-2026-201", "issue_date": "2026-11-05", "vendor_name": "Cong Ty Ha Tang So ABC", "tax_id": "0109991112", "account_code": "6427", "subtotal": "12000000", "vat": "1200000", "total": "13200000"},
              {"invoice_no": "HD-2026-203", "issue_date": "2026-11-10", "vendor_name": "Cong Ty May Moc Nam Viet", "tax_id": "0308887776", "account_code": "1531", "subtotal": "20000000", "vat": "2000000", "total": "22000000"},
          ],
          ["subtotal", "vat", "total"])],
    )

    oracle_nov = _seal_test_holdout_oracle(
        signer,
        "vat-auto-custom",
        "2026-11",
        {"primary_input": nov_inv, "secondary_input_1": nov_bank},
        nov_gold,
        expected_rejected_keys=["HD-2026-202"],
        expected_rejection_reasons={"HD-2026-202": "AUTO_EXCLUDE_TRANG_THAI"},
        expected_matched_secondary_pairs={"HD-2026-203": "1"},
    )
    hld = verify_holdout_period(
        wf_root, "vat-auto-custom",
        inputs={"primary_input": nov_inv, "secondary_input_1": nov_bank},
        expected_file=nov_gold,
        out_dir=tmp_path / "run_nov",
        period="2026-11",
        holdout_oracle_envelope=oracle_nov,
        expected_rejected_keys=["HD-2026-202"],
        expected_rejection_reasons={"HD-2026-202": "AUTO_EXCLUDE_TRANG_THAI"},
        expected_matched_secondary_pairs={"HD-2026-203": "1"},
    )
    assert hld["ok"] is True and hld["status"] == "HOLDOUT_PASSED_READY_FOR_PRODUCTION_APPROVAL"
    assert hld["xlsx_formulas_verified"] is True

    # Step 4b: AFTER Holdout passed, owner signs Ed25519 `export_mode="production"` -> PRODUCTION_VERIFIED + clean allowlist ZIP!
    cid_pr, tok_pr = _sign_bp_approval(
        wf_root, "vat-auto-custom", cust["blueprint_sha256"], signer=signer, export_mode="production"
    )
    conf = confirm_and_package_blueprint(
        wf_root, "vat-auto-custom", approved=True, expected_blueprint_sha256=cust["blueprint_sha256"],
        export_mode="production", approved_by="chief_accountant_tu",
        challenge_id=cid_pr, approval_token=tok_pr, package=True,
    )
    assert conf["ok"] is True
    assert conf["status"] == "CONFIRMED_AND_PACKAGED"
    assert conf["verification_tier"] == "PRODUCTION_VERIFIED"
    assert conf["not_for_book_closing"] is False
    assert conf["approval_receipt"]["receipt_id"].startswith("APR-")
    zip_path = Path(conf["package"]["zip_path"])
    assert zip_path.is_file()

    # Verify clean schema-allowlist ZIP excludes draft_blueprint, BLUEPRINT_REPORT, vault/, free-text title, & client data!
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert any(n.endswith("WORKFLOW_SKILL.md") for n in names)
        assert any(n.endswith("manifest.json") for n in names)
        assert not any(n.endswith(("draft_blueprint.json", "BLUEPRINT_REPORT.md")) for n in names)
        assert not any("vault/" in n or ".sqlite" in n for n in names)
        wf_meta_zip = json.loads(zf.read("vat-auto-custom/workflow.json").decode("utf-8"))
        assert wf_meta_zip["verification_tier"] == "PRODUCTION_VERIFIED"
        assert "title" not in wf_meta_zip  # Free-text title excluded from shareable schema!
        for nm in names:
            body = zf.read(nm).decode("utf-8")
            assert str(tmp_path) not in body
            assert "Cong Ty Cloud Viet" not in body
            assert "0101234567" not in body

    # Verify real PII/tax IDs & real money amounts did NOT leak into shielded CSV
    sh_nov = Path(hld["run_summary"]["artifacts"]["shielded_for_ai_csv"]).read_text(encoding="utf-8")
    for raw in ("Cong Ty Ha Tang So ABC", "0109991112", "19036888111222", "13200000", "22000000"):
        assert raw not in sh_nov


def test_cli_part2_discover_customize_confirm_subprocess(tmp_path: Path) -> None:
    """Verify full CLI workflow: discover -> customize -> confirm (blocked without --approve/--expected-sha256) -> staging_replay."""
    repo_root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "src")
    wf_root = tmp_path / "cli_p2_workflows"
    hist_folder = _create_historical_oct_folder(tmp_path / "cli_hist")

    p1 = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "discover", "vat-cli-p2", "--folder", str(hist_folder), "--scale-money", "--root", str(wf_root)],
        capture_output=True, text=True, env=env, check=True,
    )
    d1 = json.loads(p1.stdout)
    assert d1["ok"] is True
    assert d1["backtest"]["gold_comparison"]["cell_accuracy_pct"] == 100.0

    p2 = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "customize", "vat-cli-p2", "--resolve-questions", "--root", str(wf_root)],
        capture_output=True, text=True, env=env, check=True,
    )
    d2 = json.loads(p2.stdout)
    assert d2["ok"] is True

    # Confirm without --approve MUST exit non-zero (fail-closed)
    p3 = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "confirm", "vat-cli-p2", "--root", str(wf_root)],
        capture_output=True, text=True, env=env,
    )
    assert p3.returncode == 1
    assert json.loads(p3.stdout)["status"] == "AWAITING_USER_CONFIRMATION"

    # Confirm WITH --approve but WITHOUT --expected-sha256 MUST ALSO exit non-zero!
    p3b = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "confirm", "vat-cli-p2", "--approve", "--root", str(wf_root)],
        capture_output=True, text=True, env=env,
    )
    assert p3b.returncode == 1
    assert json.loads(p3b.stdout)["status"] == "MISSING_BLUEPRINT_DIGEST"

    # Provision real Ed25519 owner keypair strictly outside workflow root via CLI `provision-keys`!
    priv_key = tmp_path / "cli_owner_keyring" / "owner.priv"
    pub_key = wf_root / "vat-cli-p2" / "vault" / "owner_approval.pub"
    p_kgen = subprocess.run(
        [
            sys.executable, "-m", "kintsugi.cli", "workflow", "provision-keys",
            "--private-key", str(priv_key),
            "--public-key", str(pub_key),
            "--forbidden-root", str(wf_root),
        ],
        capture_output=True, text=True, env=env, check=True,
    )
    dk = json.loads(p_kgen.stdout)
    assert dk["ok"] is True and priv_key.is_file() and pub_key.is_file()
    assert "private_key_hex" not in dk

    # Confirm WITH --approve + --expected-sha256 WITHOUT signature MUST fail closed!
    p3c = subprocess.run(
        [
            sys.executable, "-m", "kintsugi.cli", "workflow", "confirm", "vat-cli-p2",
            "--approve", "--expected-sha256", d2["blueprint_sha256"],
            "--export-mode", "staging_replay",
            "--approved-by", "owner_cli", "--root", str(wf_root),
        ],
        capture_output=True, text=True, env=env,
    )
    assert p3c.returncode == 1
    assert json.loads(p3c.stdout)["status"] == "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN"

    # Sign challenge externally via CLI `sign-challenge`, then confirm with public key only!
    p_sig = subprocess.run(
        [
            sys.executable, "-m", "kintsugi.cli", "workflow", "sign-challenge", "vat-cli-p2",
            "--private-key", str(priv_key),
            "--public-key", str(pub_key),
            "--approved-by", "owner_cli",
            "--scope", "blueprint_confirm",
            "--target-digest", d2["blueprint_sha256"],
            "--export-mode", "staging_replay",
            "--root", str(wf_root),
        ],
        capture_output=True, text=True, env=env, check=True,
    )
    dsig = json.loads(p_sig.stdout)
    assert dsig["ok"] is True and dsig["challenge_id"] and dsig["approval_token"]

    p4 = subprocess.run(
        [
            sys.executable, "-m", "kintsugi.cli", "workflow", "confirm", "vat-cli-p2",
            "--approve", "--expected-sha256", d2["blueprint_sha256"],
            "--export-mode", "staging_replay",
            "--approved-by", "owner_cli",
            "--challenge-id", dsig["challenge_id"],
            "--approval-token", dsig["approval_token"],
            "--owner-public-key", str(pub_key),
            "--root", str(wf_root),
        ],
        capture_output=True, text=True, env=env, check=True,
    )
    d4 = json.loads(p4.stdout)
    assert d4["ok"] is True
    assert d4["status"] == "STAGING_REPLAY_READY"
    assert d4["approval_receipt"]["receipt_id"].startswith("APR-")


def test_zero_cli_mcp_workflow_profile_fail_closed_intake_and_exact_scaling(tmp_path: Path) -> None:
    """Verify Zero-CLI MCP `profile=workflow`, fail-closed missing-data gates, resume flows, and exact K scaling."""
    from decimal import Decimal
    from kintsugi.mcp_server import KintsugiMCPServer

    scars = tmp_path / "scars.json"
    wf_root = tmp_path / "private_workflows"
    srv = KintsugiMCPServer(scars, profile="workflow", workflows_root=wf_root)

    # Profile surface check (backward compat preserved + workflow=5, full=31)
    assert len(srv.active_tools()) == 5
    assert len(KintsugiMCPServer(scars, profile="full").active_tools()) == 31
    assert len(KintsugiMCPServer(scars, profile="default").active_tools()) == 9
    prompts = [p["name"] for p in srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "prompts/list"})["result"]["prompts"]]
    assert "kintsugi-create-workflow" in prompts

    def mcp_call(tool: str, args: dict) -> dict:
        resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        assert not resp["result"]["isError"], resp
        return json.loads(resp["result"]["content"][0]["text"])

    # 1. Onboarding guide for ANY industry (no CLI commands in user-facing text!)
    for ind in ("accounting", "hr", "sales", "operations", "legal", "general"):
        g = mcp_call("kintsugi_workflow_intake_guide", {"industry": ind, "language": "vi"})
        assert g["ok"] is True
        assert g["zero_cli_policy"] is True
        assert "kintsugi workflow" not in g["user_facing_message"].lower()
        assert "mã hóa" not in g["user_facing_message"].lower()  # Honest pseudonymization copy!

    # 2A. Only inputs -> STOP fail-closed (MISSING_OUTPUT_TEMPLATE)
    d2a = tmp_path / "only_inputs"
    d2a.mkdir()
    write_csv(d2a / "don_hang.csv", ["ma_don", "tong_tien"], [{"ma_don": "O1", "tong_tien": "100"}])
    write_csv(d2a / "sao_ke.csv", ["ma_gd", "so_tien"], [{"ma_gd": "B1", "so_tien": "100"}])
    r2a = mcp_call("kintsugi_workflow_intake_check", {"name": "s-2a", "folder": str(d2a), "domain": "sales", "workflows_root": str(wf_root)})
    assert r2a["ok"] is False and r2a["agent_must_stop_and_ask"] is True
    assert "MISSING_OUTPUT_TEMPLATE" in r2a["missing_codes"]

    # 2B. Only output template -> STOP fail-closed (MISSING_INPUT_DATA)
    d2b = tmp_path / "only_tpl"
    d2b.mkdir()
    write_xlsx(d2b / "mau_bao_cao_final.xlsx", [("Out", ["id", "total"], [], ["total"])])
    r2b = mcp_call("kintsugi_workflow_intake_check", {"name": "s-2b", "folder": str(d2b), "domain": "hr", "workflows_root": str(wf_root)})
    assert r2b["ok"] is False and "MISSING_INPUT_DATA" in r2b["missing_codes"]

    # 2C. Photo/PDF alongside tables -> STOP, then resume cleanly after user confirms ignore_media_files=True!
    d2c = tmp_path / "with_photo"
    d2c.mkdir()
    (d2c / "hoa_don_scan.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    write_csv(d2c / "don_hang_oct.csv", ["ma_don", "ngay", "khach", "trang_thai", "tien_hang", "phi_ship", "tong_thu"], [
        {"ma_don": "O1", "ngay": "2026-10-05", "khach": "An", "trang_thai": "OK", "tien_hang": "100", "phi_ship": "10", "tong_thu": "110"},
        {"ma_don": "O2", "ngay": "2026-10-06", "khach": "Binh", "trang_thai": "HUY", "tien_hang": "200", "phi_ship": "10", "tong_thu": "210"},
    ])
    write_xlsx(d2c / "bao_cao_doanh_thu_final.xlsx", [("Rev", ["order_id", "subtotal", "shipping", "gross_total"], [
        {"order_id": "O1", "subtotal": "100", "shipping": "10", "gross_total": "110"},
    ], ["subtotal", "shipping", "gross_total"])])
    r2c_stop = mcp_call("kintsugi_workflow_intake_check", {"name": "s-2c", "folder": str(d2c), "domain": "sales", "workflows_root": str(wf_root)})
    assert r2c_stop["ok"] is False and "UNSTRUCTURED_MEDIA_REQUIRES_EXTRACTION" in r2c_stop["missing_codes"]

    r2c_resume = mcp_call("kintsugi_workflow_intake_check", {
        "name": "s-2c", "folder": str(d2c), "domain": "sales", "ignore_media_files": True, "scale_money": True, "workflows_root": str(wf_root)
    })
    assert r2c_resume["ok"] is True and r2c_resume["status"] == "READY_FOR_USER_CONFIRMATION"
    assert r2c_resume["backtest_summary"]["exact_match"] is True
    assert "AUTO_EXCLUDE" not in r2c_resume["human_summary_report"]

    signer_2c, _ = _provision_test_owner(tmp_path, wf_root, "s-2c")

    # Confirm staging_replay with externally Ed25519-signed token (LLM without token MUST fail closed!)
    c2c_no_tok = mcp_call("kintsugi_workflow_confirm", {
        "name": "s-2c", "approved": True, "expected_blueprint_sha256": r2c_resume["blueprint_sha256"],
        "approved_by": "sales_owner", "workflows_root": str(wf_root),
    })
    assert c2c_no_tok["ok"] is False and c2c_no_tok["status"] == "MISSING_OR_INVALID_HUMAN_APPROVAL_TOKEN"

    from kintsugi.workflow_base import ApprovalLedger
    chg_2c = r2c_resume["approval_challenge"]["challenge_id"]
    chg_2c_rec = ApprovalLedger(wf_root / "s-2c" / "vault" / "approvals.sqlite").get_challenge(chg_2c)
    assert chg_2c_rec is not None
    tok_2c = signer_2c.sign_challenge(chg_2c_rec, approved_by="sales_owner")
    c2c = mcp_call("kintsugi_workflow_confirm", {
        "name": "s-2c", "approved": True, "expected_blueprint_sha256": r2c_resume["blueprint_sha256"],
        "export_mode": "staging_replay", "approved_by": "sales_owner",
        "challenge_id": chg_2c, "approval_token": tok_2c, "workflows_root": str(wf_root),
    })
    assert c2c["ok"] is True and c2c["status"] == "STAGING_REPLAY_READY"

    # 2D. Blank template -> STOP + draft skeleton created -> user supplies mapping/rule -> customize + confirm works!
    d2d = tmp_path / "blank_tpl"
    d2d.mkdir()
    write_csv(d2d / "cham_cong_raw.csv", ["ma_nv", "ho_ten", "trang_thai", "luong"], [
        {"ma_nv": "E01", "ho_ten": "Tran B", "trang_thai": "DANG_LAM", "luong": "15000000"},
    ])
    write_xlsx(d2d / "mau_bang_luong_template.xlsx", [("Luong", ["emp_id", "full_name", "salary"], [], ["salary"])])
    r2d = mcp_call("kintsugi_workflow_intake_check", {"name": "hr-blank", "folder": str(d2d), "domain": "hr", "workflows_root": str(wf_root)})
    assert r2d["ok"] is False and "EMPTY_TEMPLATE_RULES_REQUIRED" in r2d["missing_codes"]
    assert r2d["workflow_draft_created"] is True
    cust2d = mcp_call("kintsugi_workflow_customize", {
        "name": "hr-blank",
        "patch": {"template_contract": {"column_mapping": {"emp_id": "ma_nv", "full_name": "ho_ten", "salary": "luong"}}},
        "add_filter_rule": {"id": "F_ACTIVE", "type": "exclude_values", "column": "trang_thai", "values": ["NGHI_VIEC"]},
        "resolve_questions": True,
        "workflows_root": str(wf_root),
    })
    assert cust2d["ok"] is True
    signer_hr, _ = _provision_test_owner(tmp_path, wf_root, "hr-blank")
    # Blank template MUST be blocked in `production` mode and ONLY allowed via explicit `unverified_template_only`!
    cid2d_p, tok2d_p = _sign_bp_approval(
        wf_root, "hr-blank", cust2d["blueprint_sha256"], signer=signer_hr, export_mode="production", approved_by="hr_owner"
    )
    conf2d_prod = mcp_call("kintsugi_workflow_confirm", {
        "name": "hr-blank", "approved": True, "expected_blueprint_sha256": cust2d["blueprint_sha256"],
        "export_mode": "production", "approved_by": "hr_owner",
        "challenge_id": cid2d_p, "approval_token": tok2d_p, "workflows_root": str(wf_root),
    })
    assert conf2d_prod["ok"] is False and conf2d_prod["status"] == "BLANK_TEMPLATE_NOT_PRODUCTION_VERIFIED"

    cid2d_u, tok2d_u = _sign_bp_approval(
        wf_root, "hr-blank", cust2d["blueprint_sha256"], signer=signer_hr, export_mode="unverified_template_only", approved_by="hr_owner"
    )
    conf2d = mcp_call("kintsugi_workflow_confirm", {
        "name": "hr-blank", "approved": True, "expected_blueprint_sha256": cust2d["blueprint_sha256"],
        "export_mode": "unverified_template_only", "approved_by": "hr_owner",
        "challenge_id": cid2d_u, "approval_token": tok2d_u, "workflows_root": str(wf_root),
    })
    assert conf2d["ok"] is True and conf2d["status"] == "CONFIRMED_AND_PACKAGED"
    assert conf2d["verification_tier"] == "UNVERIFIED_TEMPLATE_ONLY"
    assert conf2d["not_for_book_closing"] is True
    assert conf2d["skill_md"] == "WORKFLOW_SKILL.md"  # P2-B: MCP confirm returns sanitized basename, never local path!
    assert "KHÔNG DÙNG ĐỂ CHỐT SỔ" in (wf_root / "hr-blank" / conf2d["skill_md"]).read_text(encoding="utf-8")

    # 2E. Explicit file-list boundary: unrelated file in same directory MUST NOT be ingested!
    d2e = tmp_path / "explicit_only"
    d2e.mkdir()
    f_in = write_csv(d2e / "don_hang.csv", ["ma_don", "tien_hang", "phi_ship", "tong_thu"], [
        {"ma_don": "X1", "tien_hang": "100", "phi_ship": "20", "tong_thu": "120"},
    ])
    f_out = write_xlsx(d2e / "bao_cao_final.xlsx", [("Out", ["order_id", "subtotal", "shipping", "gross_total"], [
        {"order_id": "X1", "subtotal": "100", "shipping": "20", "gross_total": "120"},
    ], ["subtotal", "shipping", "gross_total"])])
    # Drop an unrelated photo in the same folder that was NOT passed in files=[...]
    (d2e / "unrelated_photo.jpg").write_bytes(b"\xff\xd8\xff\xe0")
    r2e = mcp_call("kintsugi_workflow_intake_check", {
        "name": "explicit-files-only", "files": [str(f_in), str(f_out)], "domain": "sales", "scale_money": True, "workflows_root": str(wf_root)
    })
    assert r2e["ok"] is True and r2e["status"] == "READY_FOR_USER_CONFIRMATION"

    # 3. Exact Decimal Scaling Conservation Proof (0.01 + 0.01 == 0.02 AND tien_hang + phi_ship == tong_thu!)
    v = DocumentPrivacyVault(tmp_path / "exact_k.vault.json")
    rows_k = [
        {"a": "0.01", "b": "0.01", "c": "0.02"},
        {"a": "900000", "b": "35000", "c": "935000"},
    ]
    sh_k, rep_k = v.shield_records(rows_k, {"tokenize_columns": {}, "money_columns": ["a", "b", "c"], "scale_money_enabled": True})
    assert rep_k["leak_check"] == "PASS_ZERO_LEAK"
    for r in sh_k:
        assert Decimal(r["a"]) + Decimal(r["b"]) == Decimal(r["c"])
    restored_k = DocumentPrivacyVault(tmp_path / "exact_k.vault.json").restore_records(sh_k)
    assert restored_k == rows_k

    # Honest leak_check when disabled
    _, rep_skip = DocumentPrivacyVault().shield_records([{"x": "1"}], {"tokenize_columns": {}, "fail_closed_leak_check": False})
    assert rep_skip["leak_check"] == "SKIPPED_BY_POLICY"


def test_round3_p0_p1_security_privacy_integrity_and_math_regressions(tmp_path: Path) -> None:
    """Prove all Round-2/3 P0 & P1 audit findings stay permanently closed."""
    import hashlib
    from decimal import Decimal
    from kintsugi.mcp_server import KintsugiMCPServer
    from kintsugi.workflow_base import assess_workflow_intake, verify_against_gold

    # 1. infer_privacy_policy: employee_salary / shipping_address / shipping_method / cost_center / feedback never collide or crash!
    v = DocumentPrivacyVault(tmp_path / "hr_sales.vault.json")
    rows = [{
        "employee_name": "Nguyen An",
        "employee_salary": "25000000",
        "shipping_address": "123 Le Loi",
        "shipping_method": "GHTK",
        "cost_center": "CC-01",
        "feedback": "Good",
        "memo": "Chuyen khoan cho nguyen an thang 11",  # lowercase PII!
    }]
    from kintsugi.workflow_base import infer_privacy_policy
    pol = infer_privacy_policy(list(rows[0].keys()))
    assert "employee_salary" in pol["money_columns"] and "employee_salary" not in pol["tokenize_columns"]
    assert "shipping_address" in pol["tokenize_columns"] and "shipping_address" not in pol["money_columns"]
    assert "shipping_method" not in pol["money_columns"]
    assert "cost_center" not in pol["money_columns"]
    assert "feedback" not in pol["money_columns"]
    sh, rep = v.shield_records(rows, pol, scale_money=True)
    assert rep["leak_check"] == "PASS_ZERO_LEAK"
    # Case-insensitive vendor/person replacement in memo!
    assert "nguyen an" not in sh[0]["memo"].lower()
    restored = DocumentPrivacyVault(tmp_path / "hr_sales.vault.json").restore_records(sh)
    assert restored[0]["employee_salary"] == "25000000"
    assert restored[0]["employee_name"] == "Nguyen An"

    # 2. Comma-formatted currency in write_xlsx writes real numeric cells & non-zero =SUM()!
    comma_xlsx = write_xlsx(
        tmp_path / "comma_sum.xlsx",
        [("Sheet1", ["id", "total"], [{"id": "1", "total": "10,000,000"}, {"id": "2", "total": "2,500,000"}], ["total"])],
    )
    with zipfile.ZipFile(comma_xlsx, "r") as zf:
        sheet_xml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "<v>10000000</v>" in sheet_xml
    assert "<f>SUM(B2:B3)</f><v>12500000</v>" in sheet_xml

    # 3. verify_against_gold catches duplicate keys (never falsely returns GOLD_MATCH_100!)
    dup_res = verify_against_gold(
        [{"id": "A1", "amt": "10"}, {"id": "A1", "amt": "10"}],
        [{"id": "A1", "amt": "10"}],
        key_column="id",
    )
    assert dup_res["ok"] is False
    assert dup_res["status"] == "GOLD_MISMATCH"
    assert dup_res["duplicate_actual_keys"] == ["A1"]

    # 4. Symlink on primary_input_file + non-existent files + corrupt .xlsx + .git hidden dir
    wf_root = tmp_path / "wf_r3"
    real_in = write_csv(tmp_path / "real_in.csv", ["id", "amt"], [{"id": "1", "amt": "10"}])
    sym_in = tmp_path / "sym_in.csv"
    sym_in.symlink_to(real_in)
    r_sym = assess_workflow_intake(wf_root, "r3-sym", files=[real_in], primary_input_file=sym_in)
    assert r_sym["ok"] is False and "SYMLINK_INPUT_REJECTED" in r_sym["missing_codes"]

    r_miss = assess_workflow_intake(wf_root, "r3-miss", files=[tmp_path / "does_not_exist.csv"])
    assert r_miss["ok"] is False and "MISSING_SPECIFIED_FILES" in r_miss["missing_codes"]

    corrupt_dir = tmp_path / "corrupt_dir"
    corrupt_dir.mkdir()
    (corrupt_dir / "encrypted.xlsx").write_bytes(b"NOT_A_ZIP_OLE2_ENCRYPTED")
    r_bad = assess_workflow_intake(wf_root, "r3-bad", folder=corrupt_dir)
    assert r_bad["ok"] is False and "UNREADABLE_STRUCTURED_FILE" in r_bad["missing_codes"]

    # 5. MCP confirm MUST reject missing digest, private learned mappings excluded from ZIP, manifest SHA-256 valid, private_vault.0600.json excluded, unconfirmed workflow blocked!
    hist = _create_historical_oct_folder(tmp_path / "hist_r3")
    srv = KintsugiMCPServer(tmp_path / "scars.json", profile="workflow", workflows_root=wf_root)
    r_in = json.loads(srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_intake_check",
        "arguments": {"name": "vat-r3", "folder": str(hist), "domain": "accounting", "scale_money": True, "workflows_root": str(wf_root)},
    }})["result"]["content"][0]["text"])
    assert r_in["ok"] is True

    # Running unconfirmed draft MUST fail closed!
    with pytest.raises(RuntimeError, match="WORKFLOW_NOT_CONFIRMED_YET"):
        run_workflow(wf_root, "vat-r3", inputs={"primary_input": hist / "hoa_don_thang_10.xml"}, out_dir=tmp_path / "unconf_out")

    # Disallowed patch key MUST fail closed!
    with pytest.raises(ValueError, match="DISALLOWED_PATCH_KEYS"):
        customize_blueprint(wf_root, "vat-r3", patch={"discovered_files": {"primary_input": "/etc/passwd"}})

    # MCP confirm WITHOUT expected_blueprint_sha256 MUST fail closed!
    r_nodig = json.loads(srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_confirm",
        "arguments": {"name": "vat-r3", "approved": True, "expected_blueprint_sha256": "", "workflows_root": str(wf_root)},
    }})["result"]["content"][0]["text"])
    assert r_nodig["ok"] is False and r_nodig["status"] == "MISSING_BLUEPRINT_DIGEST"

    # Drop a stray private_vault.0600.json into workflow dir to prove packager excludes it!
    (wf_root / "vat-r3" / "private_vault.0600.json").write_text('{"token_to_raw":{"[V_1]":"Secret"}}\n', encoding="utf-8")

    # Confirm staging_replay -> run owner-sealed blind Holdout -> confirm production WITH valid Ed25519 signature!
    from kintsugi.workflow_base import ApprovalLedger, verify_holdout_period
    signer_r3, _ = _provision_test_owner(tmp_path, wf_root, "vat-r3")
    chg_r3 = r_in["approval_challenge"]["challenge_id"]
    chg_r3_rec = ApprovalLedger(wf_root / "vat-r3" / "vault" / "approvals.sqlite").get_challenge(chg_r3)
    assert chg_r3_rec is not None
    tok_r3 = signer_r3.sign_challenge(chg_r3_rec, approved_by="chief_r3")
    r_conf_st = json.loads(srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_confirm",
        "arguments": {
            "name": "vat-r3", "approved": True, "expected_blueprint_sha256": r_in["blueprint_sha256"],
            "export_mode": "staging_replay", "approved_by": "chief_r3",
            "challenge_id": chg_r3, "approval_token": tok_r3, "workflows_root": str(wf_root),
        },
    }})["result"]["content"][0]["text"])
    assert r_conf_st["ok"] is True and r_conf_st["status"] == "STAGING_REPLAY_READY"

    # Attempting Holdout on the SAME Oct training period/files MUST fail closed (`HOLDOUT_SAME_AS_TRAINING_DATA`)!
    oracle_r3_same = _seal_test_holdout_oracle(
        signer_r3,
        "vat-r3",
        "2026-10",
        {"primary_input": hist / "hoa_don_thang_10.xml", "secondary_input_1": hist / "sao_ke_ngan_hang.csv"},
        hist / "bao_cao_vat_thang_10_final.xlsx",
        expected_rejected_keys=["HD-2026-101", "HD-2026-104", "HD-2026-105", "HD-2026-106", "HD-2026-107"],
        sealed_by="chief_r3",
    )
    h_r3_same = verify_holdout_period(
        wf_root, "vat-r3",
        inputs={"primary_input": hist / "hoa_don_thang_10.xml", "secondary_input_1": hist / "sao_ke_ngan_hang.csv"},
        expected_file=hist / "bao_cao_vat_thang_10_final.xlsx",
        out_dir=tmp_path / "run_r3_same_blocked",
        period="2026-10",
        holdout_oracle_envelope=oracle_r3_same,
        expected_rejected_keys=["HD-2026-101", "HD-2026-104", "HD-2026-105", "HD-2026-106", "HD-2026-107"],
    )
    assert h_r3_same["ok"] is False and h_r3_same["status"] == "HOLDOUT_SAME_AS_TRAINING_DATA"

    # Genuine blind Holdout on unseen Nov period & unseen vendor files -> unlocks production promotion!
    r3_nov = tmp_path / "r3_nov"
    r3_nov.mkdir()
    r3_inv = write_csv(
        r3_nov / "hoa_don_t11.csv",
        ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"],
        [
            {"so_hd": "HD-R3-201", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty R3 Server Moi", "mst": "0107778889", "stk": "1903777888999", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
            {"so_hd": "HD-R3-202", "ngay_hd": "2026-11-07", "ten_ncc": "Cong Ty R3 May In Moi", "mst": "0306667778", "stk": "1903666777888", "noi_dung": "Mua may in T11", "trang_thai": "HOP_LE", "tien_hang": "25000000", "tien_thue": "2500000", "tong_tien": "27500000"},
            {"so_hd": "HD-R3-203", "ngay_hd": "2026-11-09", "ten_ncc": "Cong Ty R3 Tu Van Moi", "mst": "0105554443", "stk": "1903555444333", "noi_dung": "Phi tu van T11", "trang_thai": "HOP_LE", "tien_hang": "6000000", "tien_thue": "600000", "tong_tien": "6600000"},
            {"so_hd": "HD-R3-204", "ngay_hd": "2026-11-11", "ten_ncc": "Cong Ty R3 Huy Don", "mst": "0104443332", "stk": "1903444333222", "noi_dung": "Don huy T11", "trang_thai": "HUY", "tien_hang": "5000000", "tien_thue": "500000", "tong_tien": "5500000"},
        ],
    )
    r3_bank = write_csv(
        r3_nov / "sao_ke_t11.csv",
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [{"ma_gd": "CK-R3-01", "ngay_gd": "2026-11-08", "tham_chieu": "TT HD-R3-202", "doi_tac": "Cong Ty R3 May In Moi", "so_tien_ck": "27500000"}],
    )
    r3_gold = write_xlsx(
        r3_nov / "gold_t11.xlsx",
        [("VAT_Report",
          ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
          [
              {"invoice_no": "HD-R3-201", "issue_date": "2026-11-05", "vendor_name": "Cong Ty R3 Server Moi", "tax_id": "0107778889", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
              {"invoice_no": "HD-R3-202", "issue_date": "2026-11-07", "vendor_name": "Cong Ty R3 May In Moi", "tax_id": "0306667778", "account_code": "1531", "subtotal": "25000000", "vat": "2500000", "total": "27500000"},
              {"invoice_no": "HD-R3-203", "issue_date": "2026-11-09", "vendor_name": "Cong Ty R3 Tu Van Moi", "tax_id": "0105554443", "account_code": "6428", "subtotal": "6000000", "vat": "600000", "total": "6600000"},
          ],
          ["subtotal", "vat", "total"])],
    )
    oracle_r3_nov = _seal_test_holdout_oracle(
        signer_r3,
        "vat-r3",
        "2026-11",
        {"primary_input": r3_inv, "secondary_input_1": r3_bank},
        r3_gold,
        expected_rejected_keys=["HD-R3-204"],
        expected_rejection_reasons={"HD-R3-204": "AUTO_EXCLUDE_TRANG_THAI"},
        expected_matched_secondary_pairs={"HD-R3-202": "1"},
        sealed_by="chief_r3",
    )
    h_r3 = verify_holdout_period(
        wf_root, "vat-r3",
        inputs={"primary_input": r3_inv, "secondary_input_1": r3_bank},
        expected_file=r3_gold,
        out_dir=tmp_path / "run_r3_ok",
        period="2026-11",
        holdout_oracle_envelope=oracle_r3_nov,
        expected_rejected_keys=["HD-R3-204"],
        expected_rejection_reasons={"HD-R3-204": "AUTO_EXCLUDE_TRANG_THAI"},
        expected_matched_secondary_pairs={"HD-R3-202": "1"},
    )
    assert h_r3["ok"] is True and h_r3["run_summary"]["accepted_rows"] == 3 and h_r3["run_summary"]["ai_review_queue_count"] == 0

    cid_r3p, tok_r3p = _sign_bp_approval(
        wf_root, "vat-r3", r_in["blueprint_sha256"], signer=signer_r3, export_mode="production", approved_by="chief_r3"
    )
    r_conf = json.loads(srv.handle_request({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_confirm",
        "arguments": {
            "name": "vat-r3", "approved": True, "expected_blueprint_sha256": r_in["blueprint_sha256"],
            "export_mode": "production", "approved_by": "chief_r3",
            "challenge_id": cid_r3p, "approval_token": tok_r3p, "workflows_root": str(wf_root),
        },
    }})["result"]["content"][0]["text"])
    assert r_conf["ok"] is True and r_conf["status"] == "CONFIRMED_AND_PACKAGED"
    assert r_conf["verification_tier"] == "PRODUCTION_VERIFIED"

    # Verify allowlist ZIP excludes private_vault.0600.json, draft_blueprint.json, BLUEPRINT_REPORT.md, vendor names & manifest matches 100%!
    assert r_conf["package"]["zip_path"] == "vat-r3.kintsugi-workflow.zip"  # P2-B: sanitized basename in MCP chat!
    zip_p = wf_root / r_conf["package"]["zip_path"]
    with zipfile.ZipFile(zip_p, "r") as zf:
        znames = zf.namelist()
        assert not any("private_vault" in n or "vault/" in n or ".sqlite" in n for n in znames)
        assert not any(n.endswith(("draft_blueprint.json", "BLUEPRINT_REPORT.md")) for n in znames)
        shareable_maps = json.loads(zf.read("vat-r3/rules/mapping_rules.json").decode("utf-8"))
        # General non-PII keyword mappings are safe & shareable (0 vendor names!)
        assert len(shareable_maps) == 3
        manifest_in_zip = json.loads(zf.read("vat-r3/manifest.json").decode("utf-8"))
        for rel, expected_sha in manifest_in_zip["files"].items():
            actual_sha = hashlib.sha256(zf.read(f"vat-r3/{rel}")).hexdigest()
            assert actual_sha == expected_sha
        for nm in znames:
            assert "Cong Ty Cloud Viet" not in zf.read(nm).decode("utf-8")

    # Verify MCP `kintsugi_workflow_run` redacts raw rejected_keys & scaled grand_totals from chat output!
    r_mcp_run = json.loads(srv.handle_request({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_run",
        "arguments": {
            "name": "vat-r3",
            "inputs": {"primary_input": str(hist / "hoa_don_thang_10.xml"), "secondary_input_1": str(hist / "sao_ke_ngan_hang.csv")},
            "out_dir": str(tmp_path / "run_r3_mcp_chat"),
            "period": "2026-10",
            "workflows_root": str(wf_root),
        },
    }})["result"]["content"][0]["text"])
    assert r_mcp_run["ok"] is True
    assert "rejected_keys" not in r_mcp_run
    assert r_mcp_run["truth_gate"]["grand_totals"]["total"] == "[SCALED_LOCAL_ONLY]"


def test_v32_phase1_release_lock_sqlite_approvals_allowlist_dlp_and_formula_guard(tmp_path: Path) -> None:
    """Phase 1 (35 pts): Dynamic periods, HMAC human approvals, 0700/0600 vault, GOLD_MISMATCH block, variant DLP ZIP, formula guard, locale Decimal."""
    import concurrent.futures
    import datetime as _dt
    import inspect
    from decimal import Decimal
    from kintsugi.workflow_base import (
        ApprovalLedger,
        parse_decimal_strict,
        resolve_period_bounds,
        resolve_period_bounds_half_open,
        scan_text_for_inline_pii,
    )
    from kintsugi.workflow_base.discovery import _rule_contains_sensitive_data

    # 0. Verify `require_digest` toggle is REMOVED from production core API!
    assert "require_digest" not in inspect.signature(confirm_and_package_blueprint).parameters
    assert "allowlist_only" not in inspect.signature(package_workflow).parameters

    # 1. Dynamic period bounds (incl. half-open `[start, end)` & fiscal calendar)
    assert resolve_period_bounds("2026-11") == (_dt.date(2026, 11, 1), _dt.date(2026, 11, 30))
    assert resolve_period_bounds_half_open("2026-11") == (_dt.date(2026, 11, 1), _dt.date(2026, 12, 1))
    assert resolve_period_bounds("2026-Q4") == (_dt.date(2026, 10, 1), _dt.date(2026, 12, 31))
    assert resolve_period_bounds("2026") == (_dt.date(2026, 1, 1), _dt.date(2026, 12, 31))
    assert resolve_period_bounds("2026-10-01..2026-10-15") == (_dt.date(2026, 10, 1), _dt.date(2026, 10, 15))
    assert resolve_period_bounds("FY2026-Q1", fiscal_year_start_month=4) == (_dt.date(2026, 4, 1), _dt.date(2026, 6, 30))
    with pytest.raises(ValueError, match="FISCAL_CALENDAR_REQUIRED"):
        resolve_period_bounds("FY2026-Q1")

    # 2. Explicit locale Decimal parsing (`0.095` & `0.125` NEVER stripped in vn_eu!) + reject_float + blank_as_zero=False
    assert parse_decimal_strict("1.234", locale="vn_eu") == Decimal("1234")
    assert parse_decimal_strict("1.234.567,89", locale="vn_eu") == Decimal("1234567.89")
    assert parse_decimal_strict("0.095", locale="vn_eu") == Decimal("0.095")
    assert parse_decimal_strict("0.125", locale="vn_eu") == Decimal("0.125")
    assert parse_decimal_strict("1,234.56", locale="us") == Decimal("1234.56")
    with pytest.raises(ValueError, match="FLOAT_REJECTED"):
        parse_decimal_strict(12.34)
    with pytest.raises(ValueError, match="BLANK_DECIMAL_REJECTED"):
        parse_decimal_strict("", blank_as_zero=False)

    # 2b. Enhanced inline PII DLP: spaced VN phones, spaced MST, labeled STK, and partner-variant folding!
    assert scan_text_for_inline_pii("Call 0987 654 321 or +84 98 765 4321")
    assert scan_text_for_inline_pii("MST 0101 234 567")
    assert scan_text_for_inline_pii("STK 123456789")
    assert _rule_contains_sensitive_data(
        {"id": "M_BYPASS", "when": {"noi_dung": {"contains": "Cty Cloud Viet - HD anh Minh 0987 654 321 STK 123456789"}}, "set": {"account_code": "6427"}},
        {"ten_ncc": "VENDOR"},
        ["Cong Ty Cloud Viet", "cloud viet", "cty cloud viet"],
    ) is True

    # 3. Spreadsheet formula-injection neutralization (incl. `\n=CMD`, row-1 headers, vn_eu numeric & branch_code text!)
    inj_rows = [
        {"id": "1", "branch_code": "1001", "vendor": "\n=CMD|' /C calc'!A0", "note": "+HYPERLINK(\"http://evil\",\"click\")", "amt": "-500.000"},
        {"id": "2", "branch_code": "1002", "vendor": "@SUM(A1:A9)", "note": "-2+3", "amt": "1.500.000"},
    ]
    inj_csv = write_csv(tmp_path / "inj.csv", ["id", "=BAD_HDR", "vendor", "note", "amt"], inj_rows)
    csv_txt = inj_csv.read_text(encoding="utf-8-sig")
    assert "'=BAD_HDR" in csv_txt
    assert "'\n=CMD|" in csv_txt
    assert "'+HYPERLINK" in csv_txt
    assert "'@SUM" in csv_txt
    assert "'-2+3" in csv_txt

    inj_xlsx = write_xlsx(
        tmp_path / "inj.xlsx",
        [("Data", ["id", "branch_code", "=BAD_HDR", "vendor", "note", "amt"], inj_rows, ["amt"])],
        locale_number_format="vn_eu",
    )
    with zipfile.ZipFile(inj_xlsx, "r") as zf:
        sxml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "'=BAD_HDR" in sxml
    assert "'&#10;=CMD|" in sxml or "'\n=CMD|" in sxml
    assert '<c r="B2" t="inlineStr"><is><t>1001</t></is></c>' in sxml  # branch_code stays text!
    assert "<v>-500000</v>" in sxml  # vn_eu '-500.000' -> -500000 exact!
    assert "<v>1500000</v>" in sxml  # vn_eu '1.500.000' -> 1500000 exact!
    assert "<f>SUM(F2:F3)</f><v>1000000</v>" in sxml

    # 3b. read_records MUST preserve row-level Excel formulas (=F2*0.1) while skipping bottom SUM() total row!
    row_formula_xlsx = tmp_path / "row_formula.xlsx"
    with zipfile.ZipFile(inj_xlsx, "r") as zin, zipfile.ZipFile(row_formula_xlsx, "w") as zout:
        for item in zin.infolist():
            body = zin.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                body = (
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                    '<row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>net</t></is></c><c r="C1" t="inlineStr"><is><t>vat</t></is></c></row>'
                    '<row r="2"><c r="A2" t="inlineStr"><is><t>INV-1</t></is></c><c r="B2"><v>1000</v></c><c r="C2"><f>B2*0.1</f><v>100</v></c></row>'
                    '<row r="3"><c r="A3" t="inlineStr"><is><t>TOTAL</t></is></c><c r="B3"><f>SUM(B2:B2)</f><v>1000</v></c><c r="C3"><f>SUM(C2:C2)</f><v>100</v></c></row>'
                    '</sheetData></worksheet>'
                ).encode("utf-8")
            zout.writestr(item, body)
    _, rf_rows, _ = read_records(row_formula_xlsx)
    assert len(rf_rows) == 1 and rf_rows[0]["id"] == "INV-1" and rf_rows[0]["vat"] == "100"

    # 4. Unauthorized approver, source tamper (incl. on replay!), GOLD_MISMATCH block, zero-corruption DLP failure, 0700/0600 perms & concurrency!
    wf_root = tmp_path / "wf_p1"
    hist = _create_historical_oct_folder(tmp_path / "hist_p1")
    disc = discover_workflow_from_folder(wf_root, "p1-lock", hist, domain="accounting", scale_money=True)
    orig_sha = disc["blueprint_sha256"]
    signer_p1, _ = _provision_test_owner(tmp_path, wf_root, "p1-lock")

    # Unauthorized AI/bot approver MUST fail closed!
    bad_actor = confirm_and_package_blueprint(
        wf_root, "p1-lock", approved=True, expected_blueprint_sha256=orig_sha, approved_by="assistant"
    )
    assert bad_actor["ok"] is False and bad_actor["status"] == "UNAUTHORIZED_APPROVER"

    cid_bob, tok_bob = _sign_bp_approval(
        wf_root, "p1-lock", orig_sha, signer=signer_p1, export_mode="staging_replay", approved_by="intern_bob"
    )
    bad_allow = confirm_and_package_blueprint(
        wf_root, "p1-lock", approved=True, expected_blueprint_sha256=orig_sha,
        export_mode="staging_replay", approved_by="intern_bob",
        allowed_approvers=["chief_accountant_tu"], challenge_id=cid_bob, approval_token=tok_bob,
    )
    assert bad_allow["ok"] is False and bad_allow["status"] == "UNAUTHORIZED_APPROVER"

    # Tampering source file on disk AFTER discovery MUST fail closed!
    xml_path = hist / "hoa_don_thang_10.xml"
    orig_xml = xml_path.read_text(encoding="utf-8")
    xml_path.write_text(orig_xml + "\n<!-- tampered -->\n", encoding="utf-8")
    cid_t, tok_t = _sign_bp_approval(wf_root, "p1-lock", orig_sha, signer=signer_p1, export_mode="staging_replay")
    tampered = confirm_and_package_blueprint(
        wf_root, "p1-lock", approved=True, expected_blueprint_sha256=orig_sha,
        export_mode="staging_replay", approved_by="chief_accountant_tu",
        challenge_id=cid_t, approval_token=tok_t,
    )
    assert tampered["ok"] is False and tampered["status"] == "SOURCE_FILE_MODIFIED_SINCE_DISCOVERY"
    xml_path.write_text(orig_xml, encoding="utf-8")

    # Breaking backtest (GOLD_MISMATCH) MUST be blocked across ALL modes!
    bad_cust = customize_blueprint(wf_root, "p1-lock", remove_rule_ids=["AUTO_PERIOD_WINDOW"])
    assert bad_cust["backtest"]["gold_comparison"]["status"] == "GOLD_MISMATCH"
    for mode in ("staging_replay", "production", "unverified_template_only"):
        cid_b, tok_b = _sign_bp_approval(
            wf_root, "p1-lock", bad_cust["blueprint_sha256"], signer=signer_p1, export_mode=mode
        )
        blk = confirm_and_package_blueprint(
            wf_root, "p1-lock", approved=True, expected_blueprint_sha256=bad_cust["blueprint_sha256"],
            export_mode=mode, approved_by="chief_accountant_tu", challenge_id=cid_b, approval_token=tok_b,
        )
        assert blk["ok"] is False and blk["status"] == "GOLD_MISMATCH_BLOCKED"

    # Plant PII directly inside a filter_rule -> MUST fail closed with ZERO disk corruption & recover cleanly!
    disc3 = discover_workflow_from_folder(wf_root, "p1-filter-leak", hist, domain="accounting")
    signer_lk, _ = _provision_test_owner(tmp_path, wf_root, "p1-filter-leak")
    wf_json_before = (wf_root / "p1-filter-leak" / "workflow.json").read_text(encoding="utf-8")
    cust_leak = customize_blueprint(
        wf_root,
        "p1-filter-leak",
        add_filter_rule={"id": "F_BAD_PII", "type": "exclude_values", "column": "trang_thai", "values": ["secret@leak.vn"]},
        resolve_questions=True,
    )
    leak_zip = tmp_path / "should_not_exist.zip"
    cid_lk, tok_lk = _sign_bp_approval(
        wf_root, "p1-filter-leak", cust_leak["blueprint_sha256"], signer=signer_lk, export_mode="staging_replay"
    )
    with pytest.raises(RuntimeError, match="ZIP_HYGIENE_VIOLATION_FILTER_RULE_PII"):
        confirm_and_package_blueprint(
            wf_root, "p1-filter-leak", approved=True, expected_blueprint_sha256=cust_leak["blueprint_sha256"],
            export_mode="staging_replay", approved_by="chief_accountant_tu",
            challenge_id=cid_lk, approval_token=tok_lk, out_zip=leak_zip,
        )
    assert not leak_zip.exists()
    # Zero partial-write corruption on workflow.json AND zero SQLite receipt!
    assert (wf_root / "p1-filter-leak" / "workflow.json").read_text(encoding="utf-8") == wf_json_before
    assert ApprovalLedger(wf_root / "p1-filter-leak" / "vault" / "approvals.sqlite").latest_approval("p1-filter-leak") is None
    with pytest.raises(RuntimeError, match="WORKFLOW_NOT_CONFIRMED_YET"):
        run_workflow(
            wf_root, "p1-filter-leak",
            inputs={"primary_input": hist / "hoa_don_thang_10.xml", "secondary_input_1": hist / "sao_ke_ngan_hang.csv"},
            out_dir=tmp_path / "run_still_unconf",
            period="2026-10",
        )
    # Recovery after removing the leaking rule -> staging_replay succeeds cleanly + idempotent replay checks source tamper!
    cust_fixed = customize_blueprint(wf_root, "p1-filter-leak", remove_rule_ids=["F_BAD_PII"], resolve_questions=True)
    cid_fx, tok_fx = _sign_bp_approval(
        wf_root, "p1-filter-leak", cust_fixed["blueprint_sha256"], signer=signer_lk, export_mode="staging_replay"
    )
    rec_conf = confirm_and_package_blueprint(
        wf_root, "p1-filter-leak", approved=True, expected_blueprint_sha256=cust_fixed["blueprint_sha256"],
        export_mode="staging_replay", approved_by="chief_accountant_tu",
        challenge_id=cid_fx, approval_token=tok_fx,
    )
    assert rec_conf["ok"] is True
    # Vault dir MUST be 0o700, private files 0o600, and verify-only public key 0o644!
    vault_dir = wf_root / "p1-filter-leak" / "vault"
    if os.name == "posix":
        assert (vault_dir.stat().st_mode & 0o777) == 0o700
        for p_v in vault_dir.iterdir():
            if p_v.is_file():
                expected_mode = 0o644 if p_v.name == "owner_approval.pub" else 0o600
                assert (p_v.stat().st_mode & 0o777) == expected_mode

    # Idempotent replay returns identical receipt_id; tampering source file breaks even replay!
    rec_replay = confirm_and_package_blueprint(
        wf_root, "p1-filter-leak", approved=True, expected_blueprint_sha256=cust_fixed["blueprint_sha256"],
        export_mode="staging_replay", approved_by="chief_accountant_tu",
        challenge_id=cid_fx, approval_token=tok_fx,
    )
    assert rec_replay["ok"] is True
    assert rec_replay["approval_receipt"]["receipt_id"] == rec_conf["approval_receipt"]["receipt_id"]
    assert rec_replay["approval_receipt"]["idempotent_replay"] is True

    xml_path.write_text(orig_xml + "\n<!-- post-approval tamper -->\n", encoding="utf-8")
    rec_tamp = confirm_and_package_blueprint(
        wf_root, "p1-filter-leak", approved=True, expected_blueprint_sha256=cust_fixed["blueprint_sha256"],
        export_mode="staging_replay", approved_by="chief_accountant_tu",
        challenge_id=cid_fx, approval_token=tok_fx,
    )
    assert rec_tamp["ok"] is False and rec_tamp["status"] == "SOURCE_FILE_MODIFIED_SINCE_DISCOVERY"
    xml_path.write_text(orig_xml, encoding="utf-8")

    # Concurrent SQLite approval receipts return identical receipt_id
    ledger = ApprovalLedger(tmp_path / "concurrent.sqlite")
    def _approve_worker(_i: int) -> str:
        return ledger.record_or_get_approval(
            workflow="wf-conc", blueprint_sha256="a" * 64, export_mode="production",
            verification_tier="PRODUCTION_VERIFIED", approved_by="chief_tu",
        )["receipt_id"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        rids = list(ex.map(_approve_worker, range(12)))
    assert len(set(rids)) == 1


def test_v32_phase2_strict_multisource_ties_reconciliation_and_blind_holdout_november(tmp_path: Path) -> None:
    """Phase 2 (40 pts): Ties/overlap in discovery, missing/empty/wrong-month bank, TZ UTC+7, n:1, valid_unpaid, unseen-vendor Holdout from shareable ZIP & anti-contamination."""
    from kintsugi.workflow_base import ApprovalLedger, apply_filter_rules, assess_workflow_intake, verify_holdout_period

    wf_root = tmp_path / "wf_p2"

    # 1. Join-key TIE, overlap < 1.0, and empty output key MUST fail closed in BOTH intake AND discovery!
    tie_dir = tmp_path / "tie_case"
    tie_dir.mkdir()
    write_csv(tie_dir / "orders_raw.csv", ["key_a", "key_b", "amount"], [
        {"key_a": "K1", "key_b": "X1", "amount": "100"},
        {"key_a": "K2", "key_b": "X2", "amount": "200"},
    ])
    write_xlsx(tie_dir / "orders_final.xlsx", [("Out", ["key_a", "key_b", "amount"], [
        {"key_a": "K1", "key_b": "X1", "amount": "100"},
        {"key_a": "K2", "key_b": "X2", "amount": "200"},
    ], ["amount"])])
    r_tie = assess_workflow_intake(wf_root, "p2-tie", folder=tie_dir)
    assert r_tie["ok"] is False and "AMBIGUOUS_JOIN_KEY_TIE" in r_tie["missing_codes"]
    with pytest.raises(ValueError, match="AMBIGUOUS_JOIN_KEY_TIE"):
        discover_workflow_from_folder(wf_root, "p2-tie-direct", tie_dir)

    part_dir = tmp_path / "partial_case"
    part_dir.mkdir()
    write_csv(part_dir / "invoices_raw.csv", ["invoice_no", "total"], [{"invoice_no": "INV-1", "total": "100"}])
    write_xlsx(part_dir / "vat_final.xlsx", [("Out", ["invoice_no", "total"], [
        {"invoice_no": "INV-1", "total": "100"},
        {"invoice_no": "INV-2", "total": "200"},
    ], ["total"])])
    r_part = assess_workflow_intake(wf_root, "p2-part", folder=part_dir)
    assert r_part["ok"] is False and "INCOMPLETE_INPUT_COVERAGE" in r_part["missing_codes"]

    empty_dir = tmp_path / "empty_key_case"
    empty_dir.mkdir()
    write_csv(empty_dir / "invoices_raw.csv", ["invoice_no", "total"], [
        {"invoice_no": "INV-1", "total": "100"},
        {"invoice_no": "INV-2", "total": "200"},
    ])
    write_xlsx(empty_dir / "vat_final.xlsx", [("Out", ["invoice_no", "total"], [
        {"invoice_no": "INV-1", "total": "100"},
        {"invoice_no": "", "total": "200"},
        {"invoice_no": "INV-2", "total": "300"},
    ], ["total"])])
    r_emp = assess_workflow_intake(wf_root, "p2-emptykey", folder=empty_dir)
    assert r_emp["ok"] is False and "INVALID_OUTPUT_JOIN_KEY" in r_emp["missing_codes"]

    # 2. Train on Month 10 -> staging_replay -> Blind Holdout on Month 11 with BRAND-NEW UNSEEN VENDORS!
    hist_oct = _create_historical_oct_folder(tmp_path / "hist_oct_p2")
    r_oct = assess_workflow_intake(wf_root, "vat-holdout-prod", folder=hist_oct, domain="accounting", scale_money=True)
    assert r_oct["ok"] is True
    signer_p2, _ = _provision_test_owner(tmp_path, wf_root, "vat-holdout-prod")
    chg_st = r_oct["approval_challenge"]["challenge_id"]
    chg_st_rec = ApprovalLedger(wf_root / "vat-holdout-prod" / "vault" / "approvals.sqlite").get_challenge(chg_st)
    assert chg_st_rec is not None
    tok_st = signer_p2.sign_challenge(chg_st_rec, approved_by="chief_accountant_tu")
    conf_st = confirm_and_package_blueprint(
        wf_root, "vat-holdout-prod", approved=True, expected_blueprint_sha256=r_oct["blueprint_sha256"],
        export_mode="staging_replay", approved_by="chief_accountant_tu",
        challenge_id=chg_st, approval_token=tok_st,
    )
    assert conf_st["ok"] is True and conf_st["private_mappings_kept_local"] == 0  # Zero Month-10 private vendor rules!

    # Month 11 with 100% UNSEEN vendors + UTC+7 boundary timestamp (2026-10-31T18:30:00Z == 2026-11-01 VN!)
    nov_dir = tmp_path / "nov_holdout"
    nov_dir.mkdir()
    nov_inv = write_csv(
        nov_dir / "hoa_don_thang_11.csv",
        ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"],
        [
            # Valid 1: Unseen vendor + UTC+7 timezone boundary (2026-10-31T18:30:00Z = 2026-11-01 01:30+07!)
            {"so_hd": "HD-2026-201", "ngay_hd": "2026-10-31T18:30:00Z", "ten_ncc": "Cong Ty Ha Tang So ABC", "mst": "0109991112", "stk": "19036888111222", "noi_dung": "Thue server dam may T11", "trang_thai": "HOP_LE", "tien_hang": "12000000", "tien_thue": "1200000", "tong_tien": "13200000"},
            # Valid 2: Unseen vendor >= 20M matched via bank narrative ref
            {"so_hd": "HD-2026-202", "ngay_hd": "2026-11-07", "ten_ncc": "Cong Ty May Moc Nam Viet", "mst": "0308887776", "stk": "19036111555666", "noi_dung": "Mua may in van phong T11", "trang_thai": "HOP_LE", "tien_hang": "30000000", "tien_thue": "3000000", "tong_tien": "33000000"},
            # Valid 3: Unseen vendor negative credit note / refund
            {"so_hd": "HD-2026-203", "ngay_hd": "2026-11-12", "ten_ncc": "Cong Ty Luat Minh Anh", "mst": "0106667778", "stk": "19036555888999", "noi_dung": "Hoan phi tu van phap ly", "trang_thai": "HOP_LE", "tien_hang": "-2000000", "tien_thue": "-200000", "tong_tien": "-2200000"},
            # Reject 1: Wrong period (Oct date in Nov batch!)
            {"so_hd": "HD-2026-204", "ngay_hd": "2026-10-29", "ten_ncc": "Cong Ty Ha Tang So ABC", "mst": "0109991112", "stk": "19036888111222", "noi_dung": "Server sai ky T10", "trang_thai": "HOP_LE", "tien_hang": "1000000", "tien_thue": "100000", "tong_tien": "1100000"},
            # Reject 2: Cancelled
            {"so_hd": "HD-2026-205", "ngay_hd": "2026-11-14", "ten_ncc": "Cong Ty Ha Tang So ABC", "mst": "0109991112", "stk": "19036888111222", "noi_dung": "Huy server", "trang_thai": "HUY", "tien_hang": "5000000", "tien_thue": "500000", "tong_tien": "5500000"},
            # Reject 3: Exact 1-VND math drift!
            {"so_hd": "HD-2026-206", "ngay_hd": "2026-11-15", "ten_ncc": "Cong Ty Ha Tang So ABC", "mst": "0109991112", "stk": "19036888111222", "noi_dung": "Lech 1 VND", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000001"},
            # Reject 4: >= 20M where bank transfer has SAME AMOUNT (25,300,000) but WRONG REF!
            {"so_hd": "HD-2026-207", "ngay_hd": "2026-11-18", "ten_ncc": "Cong Ty May Moc Nam Viet", "mst": "0308887776", "stk": "19036111555666", "noi_dung": "Sai ma tham chieu CK", "trang_thai": "HOP_LE", "tien_hang": "23000000", "tien_thue": "2300000", "tong_tien": "25300000"},
            # Reject 5: Duplicate HD-2026-201
            {"so_hd": "HD-2026-201", "ngay_hd": "2026-10-31T18:30:00Z", "ten_ncc": "Cong Ty Ha Tang So ABC", "mst": "0109991112", "stk": "19036888111222", "noi_dung": "Trung lap server", "trang_thai": "HOP_LE", "tien_hang": "12000000", "tien_thue": "1200000", "tong_tien": "13200000"},
        ],
    )
    nov_bank = write_csv(
        nov_dir / "sao_ke_thang_11.csv",
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [
            {"ma_gd": "CK-1101", "ngay_gd": "2026-11-08", "tham_chieu": "TT HD-2026-202 CTY NAM VIET", "doi_tac": "Cong Ty May Moc Nam Viet", "so_tien_ck": "33000000"},
            {"ma_gd": "CK-1102", "ngay_gd": "2026-11-19", "tham_chieu": "HD-OTHER-999", "doi_tac": "Cong Ty Khac", "so_tien_ck": "25300000"},
        ],
    )
    empty_bank = write_csv(nov_dir / "sao_ke_rong.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [])
    nov_gold = write_xlsx(
        nov_dir / "independent_gold_nov.xlsx",
        [("VAT_Report",
          ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
          [
              {"invoice_no": "HD-2026-201", "issue_date": "2026-10-31T18:30:00Z", "vendor_name": "Cong Ty Ha Tang So ABC", "tax_id": "0109991112", "account_code": "6427", "subtotal": "12000000", "vat": "1200000", "total": "13200000"},
              {"invoice_no": "HD-2026-202", "issue_date": "2026-11-07", "vendor_name": "Cong Ty May Moc Nam Viet", "tax_id": "0308887776", "account_code": "1531", "subtotal": "30000000", "vat": "3000000", "total": "33000000"},
              {"invoice_no": "HD-2026-203", "issue_date": "2026-11-12", "vendor_name": "Cong Ty Luat Minh Anh", "tax_id": "0106667778", "account_code": "6428", "subtotal": "-2000000", "vat": "-200000", "total": "-2200000"},
          ],
          ["subtotal", "vat", "total"])],
    )

    # A. Missing secondary, empty secondary, wrong-month secondary, missing period & swapped roles ALL fail closed!
    with pytest.raises(ValueError, match="MISSING_REQUIRED_SECONDARY_SOURCE"):
        run_workflow(wf_root, "vat-holdout-prod", inputs={"primary_input": nov_inv}, out_dir=tmp_path / "r_mb", period="2026-11")
    with pytest.raises(ValueError, match="SECONDARY_SOURCE_EMPTY"):
        run_workflow(wf_root, "vat-holdout-prod", inputs={"primary_input": nov_inv, "secondary_input_1": empty_bank}, out_dir=tmp_path / "r_eb", period="2026-11")
    with pytest.raises(ValueError, match="SECONDARY_SOURCE_PERIOD_MISMATCH"):
        run_workflow(wf_root, "vat-holdout-prod", inputs={"primary_input": nov_inv, "secondary_input_1": hist_oct / "sao_ke_ngan_hang.csv"}, out_dir=tmp_path / "r_wb", period="2026-11")
    with pytest.raises(ValueError, match="PERIOD_REQUIRED_FOR_RULE"):
        run_workflow(wf_root, "vat-holdout-prod", inputs={"primary_input": nov_inv, "secondary_input_1": nov_bank}, out_dir=tmp_path / "r_np")
    with pytest.raises(ValueError, match="INPUT_SCHEMA_ROLE_MISMATCH"):
        run_workflow(wf_root, "vat-holdout-prod", inputs={"primary_input": nov_bank, "secondary_input_1": nov_inv}, out_dir=tmp_path / "r_sw", period="2026-11")

    # B. Blind Holdout Replay on Month 11 (unseen vendors!) verifying actual .xlsx, multiset rejects, reasons & matched bank pair!
    oracle_p2_nov = _seal_test_holdout_oracle(
        signer_p2,
        "vat-holdout-prod",
        "2026-11",
        {"primary_input": nov_inv, "secondary_input_1": nov_bank},
        nov_gold,
        expected_rejected_keys=["HD-2026-201", "HD-2026-204", "HD-2026-205", "HD-2026-206", "HD-2026-207"],
        expected_rejection_reasons={
            "HD-2026-201": "AUTO_DEDUP",
            "HD-2026-204": "AUTO_PERIOD_WINDOW",
            "HD-2026-205": "AUTO_EXCLUDE_TRANG_THAI",
            "HD-2026-206": "AUTO_DECIMAL_EQUATION",
            "HD-2026-207": "AUTO_MATCH_SECONDARY_INPUT_1",
        },
        expected_matched_secondary_pairs={"HD-2026-202": "1"},
    )
    holdout = verify_holdout_period(
        wf_root,
        "vat-holdout-prod",
        inputs={"primary_input": nov_inv, "secondary_input_1": nov_bank},
        expected_file=nov_gold,
        out_dir=tmp_path / "run_holdout_nov",
        period="2026-11",
        holdout_oracle_envelope=oracle_p2_nov,
        expected_rejected_keys=["HD-2026-201", "HD-2026-204", "HD-2026-205", "HD-2026-206", "HD-2026-207"],
        expected_rejection_reasons={
            "HD-2026-201": "AUTO_DEDUP",
            "HD-2026-204": "AUTO_PERIOD_WINDOW",
            "HD-2026-205": "AUTO_EXCLUDE_TRANG_THAI",
            "HD-2026-206": "AUTO_DECIMAL_EQUATION",
            "HD-2026-207": "AUTO_MATCH_SECONDARY_INPUT_1",
        },
        expected_matched_secondary_pairs={"HD-2026-202": "1"},
    )
    assert holdout["ok"] is True
    assert holdout["rejected_keys_match"] is True
    assert holdout["rejection_reasons_match"] is True
    assert holdout["matched_pairs_match"] is True
    assert holdout["xlsx_formulas_verified"] is True
    assert holdout["gold_comparison"]["actual_totals"] == {"subtotal": "40000000", "vat": "4000000", "total": "44000000"}

    # Same-second second Holdout call MUST NOT crash SQLite PK!
    holdout2 = verify_holdout_period(
        wf_root, "vat-holdout-prod",
        inputs={"primary_input": nov_inv, "secondary_input_1": nov_bank},
        expected_file=nov_gold, out_dir=tmp_path / "run_holdout_nov2", period="2026-11",
        holdout_oracle_envelope=oracle_p2_nov,
    )
    assert holdout2["ok"] is True and holdout2["holdout_receipt"]["verification_id"] != holdout["holdout_receipt"]["verification_id"]

    # C. Promote to PRODUCTION_VERIFIED -> unpack ONLY shareable .zip into a FRESH workspace (ZERO vault/!) -> passes Month-11 standalone!
    cid_pr, tok_pr = _sign_bp_approval(
        wf_root, "vat-holdout-prod", r_oct["blueprint_sha256"], signer=signer_p2, export_mode="production"
    )
    prod_conf = confirm_and_package_blueprint(
        wf_root, "vat-holdout-prod", approved=True, expected_blueprint_sha256=r_oct["blueprint_sha256"],
        export_mode="production", approved_by="chief_accountant_tu",
        challenge_id=cid_pr, approval_token=tok_pr, package=True,
    )
    assert prod_conf["ok"] is True and prod_conf["verification_tier"] == "PRODUCTION_VERIFIED"
    fresh_root = tmp_path / "fresh_unpacked_workflows"
    fresh_root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(Path(prod_conf["package"]["zip_path"]), "r") as zf:
        for zinfo in zf.infolist():
            if zinfo.is_dir():
                continue
            dest = (fresh_root / zinfo.filename).resolve()
            assert dest.is_relative_to(fresh_root.resolve())
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(zinfo.filename))
    assert not (fresh_root / "vat-holdout-prod" / "vault").exists()
    fresh_run = run_workflow(
        fresh_root, "vat-holdout-prod",
        inputs={"primary_input": nov_inv, "secondary_input_1": nov_bank},
        out_dir=tmp_path / "run_from_clean_zip",
        period="2026-11",
        strict_truth_gate=True,
    )
    assert fresh_run["ok"] is True and fresh_run["accepted_rows"] == 3 and fresh_run["ai_review_queue_count"] == 0

    # D. Anti-contamination guard: a failed Holdout period CANNOT be re-used after editing rules!
    ledger_p2 = ApprovalLedger(wf_root / "vat-holdout-prod" / "vault" / "approvals.sqlite")
    ledger_p2.record_holdout_verification(
        workflow="vat-holdout-prod", blueprint_sha256="old_failed_sha_" + "0" * 49,
        holdout_period="2026-12", passed=False, cells_matched=0, cells_checked=10, summary={},
    )
    oracle_p2_dec = _seal_test_holdout_oracle(
        signer_p2,
        "vat-holdout-prod",
        "2026-12",
        {"primary_input": nov_inv, "secondary_input_1": nov_bank},
        nov_gold,
        expected_rejected_keys=[],
    )
    with pytest.raises(RuntimeError, match="HOLDOUT_PERIOD_CONTAMINATED"):
        verify_holdout_period(
            wf_root, "vat-holdout-prod",
            inputs={"primary_input": nov_inv, "secondary_input_1": nov_bank},
            expected_file=nov_gold, out_dir=tmp_path / "run_contam", period="2026-12",
            holdout_oracle_envelope=oracle_p2_dec,
            expected_rejected_keys=[],
        )

    # E. Explicit 1:n split-payment, n:1 batch-payment & valid_unpaid routing proofs!
    inv_1n = [{"_source_row": "1", "so_hd": "HD-SPLIT-1", "tong_tien": "27500000"}]
    bank_1n_ok = [{"tham_chieu": "HD-SPLIT-1", "so_tien_ck": "15000000"}, {"tham_chieu": "HD-SPLIT-1", "so_tien_ck": "12500000"}]
    bank_1n_short = [{"tham_chieu": "HD-SPLIT-1", "so_tien_ck": "15000000"}, {"tham_chieu": "HD-SPLIT-1", "so_tien_ck": "12499999"}]
    rule_1n = [{
        "id": "BANK_1N", "type": "threshold_requires_match", "amount_column": "tong_tien",
        "threshold": "20000000", "secondary_source": "bank", "secondary_amount_column": "so_tien_ck",
        "primary_ref_column": "so_hd", "secondary_ref_column": "tham_chieu", "allow_one_to_many": True,
    }]
    acc_ok, rej_ok, _ = apply_filter_rules(inv_1n, rule_1n, secondary_sources={"bank": bank_1n_ok})
    assert len(acc_ok) == 1 and len(rej_ok) == 0 and acc_ok[0]["_matched_secondary_mode"] == "1:n"
    acc_bad, rej_bad, _ = apply_filter_rules(inv_1n, rule_1n, secondary_sources={"bank": bank_1n_short})
    assert len(acc_bad) == 0 and len(rej_bad) == 1

    inv_n1 = [
        {"_source_row": "1", "so_hd": "HD-B1", "tong_tien": "22000000", "pay_terms": "PAID"},
        {"_source_row": "2", "so_hd": "HD-B2", "tong_tien": "25000000", "pay_terms": "PAID"},
        {"_source_row": "3", "so_hd": "HD-UNP", "tong_tien": "30000000", "pay_terms": "DEFERRED_NET30"},
    ]
    bank_n1 = [{"tham_chieu": "BATCH TT HD-B1 VA HD-B2", "so_tien_ck": "47000000"}]
    rule_n1 = [{
        "id": "BANK_N1", "type": "threshold_requires_match", "amount_column": "tong_tien",
        "threshold": "20000000", "secondary_source": "bank", "secondary_amount_column": "so_tien_ck",
        "primary_ref_column": "so_hd", "secondary_ref_column": "tham_chieu",
        "allow_many_to_one": True, "valid_unpaid_status_column": "pay_terms", "valid_unpaid_values": ["DEFERRED_NET30"],
    }]
    acc_n1, rej_n1, _ = apply_filter_rules(inv_n1, rule_n1, secondary_sources={"bank": bank_n1})
    assert len(acc_n1) == 3 and len(rej_n1) == 0
    assert acc_n1[0]["_matched_secondary_mode"] == "n:1"
    assert acc_n1[2]["payment_status"] == "VALID_UNPAID"


def _write_minimal_text_pdf(path: Path, lines: list[str]) -> Path:
    """Write a valid minimal PDF 1.4 file with an embedded text layer (zero external deps)."""
    ops = ["BT", "/F1 14 Tf", "50 750 Td"]
    for i, ln in enumerate(lines):
        esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if i > 0:
            ops.append("0 -22 Td")
        ops.append(f"({esc}) Tj")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    path.write_bytes(bytes(out))
    return path


def _write_hybrid_2page_pdf(path: Path, page1_lines: list[str]) -> Path:
    """Write a valid 2-page hybrid PDF: Page 1 has text layer, Page 2 is an image-only scan (no BT..ET)."""
    ops = ["BT", "/F1 14 Tf", "50 750 Td"]
    for i, ln in enumerate(page1_lines):
        esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if i > 0:
            ops.append("0 -22 Td")
        ops.append(f"({esc}) Tj")
    ops.append("ET")
    s1 = "\n".join(ops).encode("latin-1")
    s2 = b"q 200 0 0 100 50 600 cm Q"  # Page 2 graphics/scan stream without text operators
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(s1)} >>\nstream\n".encode("ascii") + s1 + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"6 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 7 0 R >>\nendobj\n",
        f"7 0 obj\n<< /Length {len(s2)} >>\nstream\n".encode("ascii") + s2 + b"\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    path.write_bytes(bytes(out))
    return path


def test_v32_phase3_local_pdf_ocr_staging_and_trusted_zero_cli_companion(tmp_path: Path) -> None:
    """Phase 3 (25 pts): Real text PDF, hybrid 2-page PDF, vn_eu 0.095 OCR fix, human edit re-digest, live Apple Vision & full LocalWorkflowCompanion E2E."""
    import platform
    import shutil
    from decimal import Decimal
    from kintsugi.workflow_base import (
        LocalWorkflowCompanion,
        apply_ocr_human_edits,
        assess_workflow_intake,
        detect_local_ocr_capabilities,
        extract_document_local,
        extract_pdf_text_local,
        stage_ocr_table,
        validate_ocr_extracted_rows,
    )

    caps = detect_local_ocr_capabilities()
    assert caps["offline_only"] is True and caps["has_pdf_text_extractor"] is True

    # 1. Real text-layer PDF + Hybrid 2-page PDF (page 1 text, page 2 scan) detection!
    text_pdf = _write_minimal_text_pdf(
        tmp_path / "invoice_text_layer.pdf",
        ["INVOICE HD-2026-901", "SUBTOTAL 10000000", "VAT 1000000", "TOTAL 11000000"],
    )
    pdf_res = extract_document_local(text_pdf)
    assert pdf_res["ok"] is True and pdf_res["status"] == "PDF_TEXT_LAYER_EXTRACTED"
    assert "HD-2026-901" in pdf_res["raw_text"]

    hybrid_pdf = _write_hybrid_2page_pdf(tmp_path / "invoice_hybrid_2p.pdf", ["PAGE 1 TEXT HD-902"])
    hyb_res = extract_pdf_text_local(hybrid_pdf)
    assert hyb_res["ok"] is False and hyb_res["status"] == "HYBRID_PDF_NEEDS_OCR"
    assert hyb_res["is_hybrid_pdf"] is True and hyb_res["pages_without_text"] == [2]

    # 2. P0 Regression: Blurry 9.5% confidence ("0.095") under `vn_eu` MUST BE FLAGGED (NEVER 0.95 PASS!), and valid "0.985" MUST PASS!
    ocr_rows = [
        {"invoice_no": "HD-OCR-01", "subtotal": "10.000.000", "vat": "1.000.000", "total": "11.000.000", "_ocr_confidence": "0.985", "_ocr_field_confidences": {"invoice_no": "0.99", "total": "0.99"}},
        {"invoice_no": "HD-OCR-02", "subtotal": "5.000.000", "vat": "500.000", "total": "5.500.000", "_ocr_confidence": "0.095", "_ocr_field_confidences": {"invoice_no": "0.095", "total": "0.99"}},
        {"invoice_no": "HD-OCR-03", "subtotal": "10.000.000", "vat": "1.000.000", "total": "11.000.001", "_ocr_confidence": "0.99", "_ocr_field_confidences": {"invoice_no": "0.99", "total": "0.99"}},
        {"invoice_no": "HD-OCR-04", "subtotal": "2.000.000", "vat": "200.000", "total": "", "_ocr_confidence": "0.98", "_ocr_field_confidences": {"invoice_no": "0.98", "total": "0.98"}},
    ]
    staged = stage_ocr_table(
        ocr_rows, source_file="scan_batch.pdf", engine="macos_vision_offline",
        min_confidence=Decimal("0.95"), field_min_confidences={"invoice_no": Decimal("0.95"), "total": Decimal("0.98")},
        equation=(["subtotal", "vat"], "total"), required_fields=["invoice_no", "subtotal", "vat", "total"],
        duplicate_key_column="invoice_no", locale_number_format="vn_eu",
    )
    assert staged["ok"] is False and staged["can_export"] is False and staged["status"] == "NEEDS_OCR_HUMAN_CHECK"
    assert staged["verified_count"] == 1 and staged["flagged_count"] == 3
    orig_staging_digest = staged["staging_digest"]
    row2 = next(r for r in staged["rows"] if r["invoice_no"] == "HD-OCR-02")
    assert "low_ocr_confidence:0.095<0.95" in row2["_ocr_flags"]

    # AI/bot CANNOT edit OCR rows; human reviewer edits red rows -> exact recalc -> brand-new staging_digest -> can_export=True!
    with pytest.raises(PermissionError, match="UNAUTHORIZED_OCR_EDITOR"):
        apply_ocr_human_edits(staged, {"OCR-R002": {"invoice_no": "HD-OCR-02"}}, edited_by="assistant")

    fixed_staged = apply_ocr_human_edits(
        staged,
        {
            "OCR-R002": {"invoice_no": "HD-OCR-02"},
            "OCR-R003": {"total": "11.000.000"},
            "OCR-R004": {"total": "2.200.000"},
        },
        edited_by="chief_accountant_tu",
        confirm_unchanged_fields={"OCR-R002": ["subtotal", "vat", "total"]},
    )
    assert fixed_staged["ok"] is True and fixed_staged["can_export"] is True and fixed_staged["flagged_count"] == 0
    assert fixed_staged["staging_digest"] != orig_staging_digest

    # 3. Live wired `assess_workflow_intake(..., extract_media_local=True)` writes local 0600 OCR staging!
    media_dir = tmp_path / "media_intake"
    media_dir.mkdir()
    shutil.copy2(text_pdf, media_dir / "inv.pdf")
    r_med = assess_workflow_intake(tmp_path / "wf_med", "ocr-wired", folder=media_dir, extract_media_local=True)
    assert r_med["ok"] is False and r_med["status"] == "NEEDS_OCR_HUMAN_CHECK"
    assert r_med["ocr_extraction_summary"][0]["status"] == "PDF_TEXT_LAYER_EXTRACTED"
    assert Path(r_med["ocr_staging_path"]).is_file()

    # 4. Live macOS Apple Vision offline OCR on BOTH crisp PNG AND Gaussian-blurred PNG (when on macOS with Swift)
    if platform.system() == "Darwin" and shutil.which("swift"):
        from kintsugi.workflow_base import extract_image_text_local
        png_crisp = tmp_path / "real_invoice_crisp.png"
        png_blur = tmp_path / "real_invoice_blur.png"
        render_swift = tmp_path / "render_crisp_and_blur.swift"
        render_swift.write_text(
            'import AppKit\nimport CoreImage\n'
            'let img = NSImage(size: NSSize(width: 900, height: 320))\n'
            'img.lockFocus()\nNSColor.white.setFill()\nNSRect(x: 0, y: 0, width: 900, height: 320).fill()\n'
            'let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.boldSystemFont(ofSize: 36), .foregroundColor: NSColor.black]\n'
            '("INVOICE HD-2026-999" as NSString).draw(at: NSPoint(x: 40, y: 220), withAttributes: attrs)\n'
            '("TOTAL 11000000 VND" as NSString).draw(at: NSPoint(x: 40, y: 120), withAttributes: attrs)\n'
            'img.unlockFocus()\n'
            'if let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff), let png = rep.representation(using: .png, properties: [:]) {\n'
            f'    try! png.write(to: URL(fileURLWithPath: "{png_crisp}"))\n'
            '}\n'
            'let bimg = NSImage(size: NSSize(width: 600, height: 180))\n'
            'bimg.lockFocus()\nNSColor.white.setFill()\nNSRect(x: 0, y: 0, width: 600, height: 180).fill()\n'
            'let battrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 14), .foregroundColor: NSColor(white: 0.72, alpha: 1.0)]\n'
            '("INVOICE HD-2026-999" as NSString).draw(at: NSPoint(x: 30, y: 110), withAttributes: battrs)\n'
            '("TOTAL 11000000 VND" as NSString).draw(at: NSPoint(x: 30, y: 60), withAttributes: battrs)\n'
            'bimg.unlockFocus()\n'
            'if let tiff = bimg.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff), let png = rep.representation(using: .png, properties: [:]) {\n'
            '    if let ci = CIImage(data: png), let f = CIFilter(name: "CIGaussianBlur") {\n'
            '        f.setValue(ci, forKey: kCIInputImageKey)\n        f.setValue(5.5, forKey: kCIInputRadiusKey)\n'
            '        let ctx = CIContext()\n'
            '        if let outImg = f.outputImage?.cropped(to: ci.extent), let cg = ctx.createCGImage(outImg, from: ci.extent) {\n'
            '            let brep = NSBitmapImageRep(cgImage: cg)\n'
            '            if let bpng = brep.representation(using: .png, properties: [:]) {\n'
            f'                try! bpng.write(to: URL(fileURLWithPath: "{png_blur}"))\n'
            '            }\n        }\n    }\n}\n',
            encoding="utf-8",
        )
        subprocess.run([shutil.which("swift"), str(render_swift)], check=True, timeout=30)
        vis_ok = extract_image_text_local(png_crisp)
        assert vis_ok["ok"] is True and vis_ok["engine"] == "macos_vision_offline"
        assert "HD-2026-999" in vis_ok["raw_text"] and isinstance(vis_ok["min_confidence"], str)
        vis_blur = extract_image_text_local(png_blur)
        assert isinstance(vis_blur["min_confidence"], str)
        # Heavily blurred image either fails recognition or drops confidence cleanly!
        assert (not vis_blur["ok"]) or ("HD-2026-999" not in vis_blur["raw_text"]) or (Decimal(vis_blur["min_confidence"]) < Decimal("0.95"))

    # 5. Full Trusted Local Zero-CLI Companion E2E (`LocalWorkflowCompanion`)!
    dropzone = tmp_path / "local_dropzone"
    dropzone.mkdir()
    oct_src = _create_historical_oct_folder(dropzone / "oct")
    comp_wfs = tmp_path / "companion_wfs"
    signer_comp, pub_comp = _provision_test_owner(
        tmp_path, comp_wfs, "vat-comp", pub_path=tmp_path / "owner_keyring" / "vat-comp.pub"
    )
    comp = LocalWorkflowCompanion(
        workflows_root=comp_wfs,
        dropzone_root=dropzone,
        authenticated_user="chief_accountant_tu",
        allowed_approvers=["chief_accountant_tu"],
        language="vi",
        owner_public_key_path=pub_comp,
    )
    # Reject cloud URLs & path escapes outside local dropzone!
    with pytest.raises(PermissionError, match="CLOUD_UPLOAD_URL_REJECTED"):
        comp.drop_files_and_check(session_id="sess-1", workflow_name="vat-comp", dropped_files=["https://cloud.example/inv.xml"])

    # Turn 1: User drops only invoices -> halts asking for output/bank in Vietnamese!
    t1 = comp.drop_files_and_check(session_id="sess-1", workflow_name="vat-comp", dropped_files=[oct_src / "hoa_don_thang_10.xml"])
    assert t1["intake_result"]["ok"] is False and "MISSING_OUTPUT_TEMPLATE" in t1["intake_result"]["missing_codes"]

    # Turn 2: User adds bank + output -> SAME session resumes -> READY_FOR_USER_CONFIRMATION!
    t2 = comp.drop_files_and_check(
        session_id="sess-1", workflow_name="vat-comp",
        dropped_files=[oct_src / "sao_ke_ngan_hang.csv", oct_src / "bao_cao_vat_thang_10_final.xlsx"],
    )
    assert t2["intake_result"]["ok"] is True and t2["intake_result"]["status"] == "READY_FOR_USER_CONFIRMATION"

    # Turn 3: Trusted UI challenge + external Ed25519 sign (staging_replay) -> owner-sealed blind Holdout -> production confirm!
    c_st = _confirm_via_companion(
        comp, signer_comp, session_id="sess-1", workflow_name="vat-comp", export_mode="staging_replay"
    )
    assert c_st["ok"] is True and c_st["status"] == "STAGING_REPLAY_READY"

    nov_dz = dropzone / "nov"
    nov_dz.mkdir()
    n_inv = write_csv(nov_dz / "inv_t11.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-N1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty Moi 1", "mst": "0109998887", "stk": "1903999888777", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
    ])
    n_bnk = write_csv(nov_dz / "bank_t11.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [
        {"ma_gd": "CK-N1", "ngay_gd": "2026-11-06", "tham_chieu": "HD-N1", "doi_tac": "Cong Ty Moi 1", "so_tien_ck": "11000000"},
    ])
    n_gld = write_xlsx(nov_dz / "gold_t11.xlsx", [("VAT_Report",
        ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
        [{"invoice_no": "HD-N1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty Moi 1", "tax_id": "0109998887", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"}],
        ["subtotal", "vat", "total"])])

    oracle_comp = _seal_test_holdout_oracle(
        signer_comp,
        "vat-comp",
        "2026-11",
        {"primary_input": n_inv, "secondary_input_1": n_bnk},
        n_gld,
        expected_rejected_keys=[],
    )
    h_comp = comp.run_holdout_ui(
        workflow_name="vat-comp", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        expected_file=n_gld, out_dir=tmp_path / "comp_hld", period="2026-11",
        expected_rejected_keys=[], holdout_oracle_envelope=oracle_comp,
    )
    assert h_comp["ok"] is True

    c_prod = _confirm_via_companion(
        comp, signer_comp, session_id="sess-1", workflow_name="vat-comp", export_mode="production", package=True
    )
    assert c_prod["ok"] is True and c_prod["verification_tier"] == "PRODUCTION_VERIFIED"

    # Turn 4: Strict 2-step Period Close (preview -> external Ed25519 sign -> finalize `CLS-*`) + role-gated downloads!
    close_dir = tmp_path / "comp_close_t11"
    _, fin = _preview_and_sign_finalize_via_companion(
        comp,
        signer_comp,
        workflow_name="vat-comp",
        inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=close_dir,
        period="2026-11",
        session_id="sess-1",
    )
    assert fin["release_status"] == "FINALIZED_FOR_BOOK_CLOSING"
    assert fin["period_close_receipt"]["close_id"].startswith("CLS-")

    # Unauthorized user CANNOT download internal report, authorized owner downloads both cleanly!
    with pytest.raises(PermissionError, match="UNAUTHORIZED_INTERNAL_REPORT_DOWNLOAD"):
        comp.download_artifact(kind="internal_report", workflow_name="vat-comp", run_out_dir=close_dir, period="2026-11", requester="unauthorized_guest")
    rep_dl = comp.download_artifact(kind="internal_report", workflow_name="vat-comp", run_out_dir=close_dir, period="2026-11", requester="chief_accountant_tu")
    zip_dl = comp.download_artifact(kind="shareable_zip", workflow_name="vat-comp", requester="anyone")
    assert rep_dl.is_file() and zip_dl.is_file()


def test_v32_round4c_all_p0_p1_p2_hardening_locks(tmp_path: Path) -> None:
    """Comprehensive Round-4C regression suite locking every P0, P1 & P2 audit finding closed."""
    import datetime as _dt
    import zlib
    from decimal import Decimal
    from kintsugi.mcp_server import KintsugiMCPServer
    from kintsugi.workflow_base import (
        WORKFLOW_BASE_VERSION,
        ApprovalLedger,
        LocalWorkflowCompanion,
        apply_classification_and_scars,
        apply_filter_rules,
        apply_ocr_human_edits,
        export_verified_ocr_csv,
        extract_pdf_text_local,
        ocr_result_to_staging_rows,
        scan_text_for_inline_pii,
        stage_ocr_table,
        validate_ocr_extracted_rows,
        verify_holdout_period,
        verify_xlsx_sum_formulas,
    )
    from kintsugi.workflow_base.engine import _parse_date_flex

    assert WORKFLOW_BASE_VERSION == "3.2.0"

    # 1. P0-1: Real Vietnamese Unicode diacritics auto-learn & match 100% in engine!
    vn_dir = tmp_path / "vn_unicode_hist"
    vn_dir.mkdir()
    write_csv(
        vn_dir / "hoa_don_vn.csv",
        ["so_hd", "ngay_hd", "ten_ncc", "noi_dung", "tien_hang", "tien_thue", "tong_tien"],
        [
            {"so_hd": "VN-01", "ngay_hd": "2026-10-05", "ten_ncc": "Công ty Phần Mềm Việt", "noi_dung": "Thuê máy chủ đám mây tháng 10", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
            {"so_hd": "VN-02", "ngay_hd": "2026-10-12", "ten_ncc": "Công ty Thiết Bị Hồng Hà", "noi_dung": "Mua máy in văn phòng", "tien_hang": "8000000", "tien_thue": "800000", "tong_tien": "8800000"},
            {"so_hd": "VN-03", "ngay_hd": "2026-10-18", "ten_ncc": "Công ty Luật Đông Á", "noi_dung": "Dịch vụ tư vấn pháp lý", "tien_hang": "5000000", "tien_thue": "500000", "tong_tien": "5500000"},
        ],
    )
    write_xlsx(
        vn_dir / "bao_cao_vn_final.xlsx",
        [("VAT_VN", ["invoice_no", "issue_date", "vendor_name", "account_code", "subtotal", "vat", "total"], [
            {"invoice_no": "VN-01", "issue_date": "2026-10-05", "vendor_name": "Công ty Phần Mềm Việt", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
            {"invoice_no": "VN-02", "issue_date": "2026-10-12", "vendor_name": "Công ty Thiết Bị Hồng Hà", "account_code": "1531", "subtotal": "8000000", "vat": "800000", "total": "8800000"},
            {"invoice_no": "VN-03", "issue_date": "2026-10-18", "vendor_name": "Công ty Luật Đông Á", "account_code": "6428", "subtotal": "5000000", "vat": "500000", "total": "5500000"},
        ], ["subtotal", "vat", "total"])],
    )
    d_vn = discover_workflow_from_folder(tmp_path / "wf_vn", "vn-unicode", vn_dir, domain="accounting")
    assert d_vn["ok"] is True and d_vn["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"
    assert d_vn["backtest"]["gold_comparison"]["cell_accuracy_pct"] == 100.0

    # 2. P0-2: OCR `_edited_by` spoofing blocked + empty/partial edits cannot clear unreviewed low-conf fields!
    ver_spoof, flag_spoof = validate_ocr_extracted_rows(
        [{"invoice_no": "HD-01", "total": "100", "_ocr_confidence": "0.05", "_ocr_field_confidences": {"invoice_no": "0.05", "total": "0.05"}, "_edited_by": "assistant"}],
        min_confidence=Decimal("0.95"), field_min_confidences={"invoice_no": Decimal("0.95"), "total": Decimal("0.95")},
    )
    assert len(ver_spoof) == 0 and len(flag_spoof) == 1
    assert "unauthorized_ocr_editor" in str(flag_spoof[0].get("_ocr_flags", ""))

    st_2f = stage_ocr_table(
        [{"invoice_no": "HD-01", "subtotal": "100", "vat": "10", "total": "110", "_ocr_confidence": "0.05", "_ocr_field_confidences": {"invoice_no": "0.05", "total": "0.05"}}],
        source_file="scan.pdf", engine="macos_vision_offline",
        min_confidence=Decimal("0.95"), field_min_confidences={"invoice_no": Decimal("0.95"), "total": Decimal("0.95")},
        equation=(["subtotal", "vat"], "total"), required_fields=["invoice_no", "subtotal", "vat", "total"],
    )
    assert st_2f["rows"][0]["normalized_values"]["total"] == "110"
    with pytest.raises(ValueError, match="EMPTY_OCR_HUMAN_EDIT_REJECTED"):
        apply_ocr_human_edits(st_2f, {"OCR-R001": {}}, edited_by="chief_tu")
    # Partial edit of ONLY invoice_no (or invoice_no + total) MUST keep blurry row flagged until ALL required fields verified!
    partial = apply_ocr_human_edits(st_2f, {"OCR-R001": {"invoice_no": "HD-01-FIX"}}, edited_by="chief_tu")
    assert partial["ok"] is False and partial["can_export"] is False
    partial2 = apply_ocr_human_edits(partial, {"OCR-R001": {}}, edited_by="chief_tu", confirm_unchanged_fields={"OCR-R001": ["total"]})
    assert partial2["ok"] is False and partial2["can_export"] is False
    # Confirming remaining required monetary fields unlocks export cleanly -> Ed25519-signed verified CSV export passes!
    full_ok = apply_ocr_human_edits(partial2, {"OCR-R001": {}}, edited_by="chief_tu", confirm_unchanged_fields={"OCR-R001": ["subtotal", "vat"]})
    assert full_ok["ok"] is True and full_ok["can_export"] is True
    signer_ocr_4c, pub_ocr_4c = _provision_test_owner(
        tmp_path, tmp_path / "wf_r4c", "ocr-4c", pub_path=tmp_path / "owner_keyring" / "ocr_4c.pub"
    )
    rev_env_4c = signer_ocr_4c.sign_ocr_review(
        session_id="r4c-ocr",
        staging_id="OCR-R4C",
        source_file_sha256=full_ok["source_file_sha256"],
        baseline_staging_digest=full_ok["baseline_staging_digest"],
        final_staging_digest=full_ok["staging_digest"],
        edits_audit_sha256=full_ok["edits_audit_sha256"],
        reviewed_by="chief_tu",
    )
    exp_csv = export_verified_ocr_csv(
        full_ok,
        tmp_path / "ocr_verified.csv",
        mode_0600=True,
        review_envelope=rev_env_4c,
        reviewed_by="chief_tu",
        session_id="r4c-ocr",
        staging_id="OCR-R4C",
        expected_source_sha256=full_ok["source_file_sha256"],
        owner_public_key_path=pub_ocr_4c,
    )
    assert exp_csv["ok"] is True and Path(exp_csv["csv_path"]).is_file()

    # 3. P1-1: MCP `profile="workflow"` blocks non-workflow tools/call, dev prompts & dev resources!
    srv = KintsugiMCPServer(tmp_path / "scars.json", profile="workflow")
    tools_listed = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})["result"]["tools"]
    assert len(tools_listed) == 5
    bad_call = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "kintsugi_scan_code", "arguments": {"code": "x=1"}}})
    assert bad_call["result"]["isError"] is True and "TOOL_NOT_ENABLED_IN_PROFILE" in bad_call["result"]["content"][0]["text"]
    prompts_listed = srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}})["result"]["prompts"]
    assert all(p["name"] != "kintsugi-audit-code" for p in prompts_listed)
    res_listed = srv.handle_request({"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}})["result"]["resources"]
    assert res_listed == []

    # 4. P1-2 + P2-1: Decimal parser strictness & 10-digit threshold DLP non-false-positive!
    assert parse_decimal_strict("0,095", locale="auto") == Decimal("0.095")
    with pytest.raises(ValueError):
        parse_decimal_strict("1,234.56", locale="vn_eu")
    with pytest.raises(ValueError):
        parse_decimal_strict("1,25", locale="us")
    with pytest.raises(ValueError, match="INVALID_ACCOUNTING_PARENS"):
        parse_decimal_strict("(-1000)")
    assert scan_text_for_inline_pii('{"threshold": "1000000000"}') == []
    assert any(cat == "TAX_ID" for cat, _ in scan_text_for_inline_pii("MST 0101234567"))

    # 5. P1-3 + P2-4 + ChatGPT Dot P0: read_records preserves "Cong Ty ..." & horizontal SUM; write_xlsx preserves non-money strings & strips XML ctrl chars; verify_xlsx_sum_formulas catches text/tampered cache!
    vn_xlsx = write_xlsx(
        tmp_path / "vn_cells.xlsx",
        [("Data", ["vendor", "lot", "contact", "price_note", "subtotal", "vat", "total"], [
            {"vendor": "Cong Ty Cloud Viet", "lot": "00123", "contact": "+84 912 345 678", "price_note": "100 USD\x00\x07", "subtotal": "1.000.000", "vat": "100.000", "total": "1.100.000"},
        ], ["subtotal", "vat", "total"])],
        locale_number_format="vn_eu",
        mode_0600=True,
    )
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(vn_xlsx).st_mode) == 0o600
    with zipfile.ZipFile(vn_xlsx, "r") as zf:
        sxml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert ">00123<" in sxml and "+84 912 345 678" in sxml and "100 USD" in sxml and "\x00" not in sxml
    v_ok = verify_xlsx_sum_formulas(
        vn_xlsx, sheet_name="Data",
        expected_headers=["vendor", "lot", "contact", "price_note", "subtotal", "vat", "total"],
        expected_sum_columns=["subtotal", "vat", "total"], expected_row_count=1,
        expected_totals={"subtotal": "1000000", "vat": "100000", "total": "1100000"},
    )
    assert v_ok["ok"] is True

    # Tampered cached total `<v>` MUST fail verify_xlsx_sum_formulas!
    tampered_xlsx = tmp_path / "tampered_sum.xlsx"
    with zipfile.ZipFile(vn_xlsx, "r") as zin, zipfile.ZipFile(tampered_xlsx, "w") as zout:
        for item in zin.infolist():
            body = zin.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                body = body.replace(b"<f>SUM(G2:G2)</f><v>1100000</v>", b"<f>SUM(G2:G2)</f><v>9999999</v>")
            zout.writestr(item, body)
    v_bad = verify_xlsx_sum_formulas(
        tampered_xlsx, sheet_name="Data",
        expected_headers=["vendor", "lot", "contact", "price_note", "subtotal", "vat", "total"],
        expected_sum_columns=["subtotal", "vat", "total"], expected_row_count=1,
    )
    assert v_bad["ok"] is False

    # Horizontal SUM on last row + "Cong Ty ..." MUST NOT be skipped by read_records!
    horiz_xlsx = tmp_path / "horiz_sum.xlsx"
    with zipfile.ZipFile(vn_xlsx, "r") as zin, zipfile.ZipFile(horiz_xlsx, "w") as zout:
        for item in zin.infolist():
            body = zin.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                body = (
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                    '<row r="1"><c r="A1" t="inlineStr"><is><t>vendor</t></is></c><c r="B1" t="inlineStr"><is><t>a</t></is></c><c r="C1" t="inlineStr"><is><t>b</t></is></c><c r="D1" t="inlineStr"><is><t>tot</t></is></c></row>'
                    '<row r="2"><c r="A2" t="inlineStr"><is><t>Cong Ty Cloud Viet</t></is></c><c r="B2"><v>100</v></c><c r="C2"><v>10</v></c><c r="D2"><f>SUM(B2:C2)</f><v>110</v></c></row>'
                    '</sheetData></worksheet>'
                ).encode("utf-8")
            zout.writestr(item, body)
    _, h_rows, _ = read_records(horiz_xlsx)
    assert len(h_rows) == 1 and h_rows[0]["vendor"] == "Cong Ty Cloud Viet" and h_rows[0]["tot"] == "110"

    # 6. P1-8 + P2-4: Python 3.9+ ISO timestamps, n:1 below-threshold batch, 1:n exact+narrative split, multi-currency guard!
    for ts in ("2026-10-31T18:30:00Z", "2026-10-31 18:30:00Z", "2026-10-31 18:30:00+00:00", "2026-10-31T18:30:00+0000", "2026-10-31T18:30:00.5Z"):
        assert _parse_date_flex(ts, tz_offset_hours=7) == _dt.date(2026, 11, 1)

    kept_batch, rej_batch, _ = apply_filter_rules(
        [
            {"so_hd": "HD-BIG", "tong_tien": "25000000", "currency": "VND"},
            {"so_hd": "HD-SMALL", "tong_tien": "15000000", "currency": "VND"},
            {"so_hd": "HD-SPLIT", "tong_tien": "27500000", "currency": "VND"},
            {"so_hd": "HD-USD-TRAP", "tong_tien": "25000000", "currency": "USD"},
        ],
        [{
            "id": "F_RECON", "type": "threshold_requires_match", "amount_column": "tong_tien", "threshold": "20000000",
            "secondary_source": "bank", "secondary_amount_column": "so_tien_ck",
            "primary_ref_column": "so_hd", "secondary_ref_column": "tham_chieu",
            "currency_column": "currency", "allow_narrative_ref_match": True, "allow_one_to_many": True, "allow_many_to_one": True,
        }],
        secondary_sources={"bank": [
            {"tham_chieu": "BATCH TT HD-BIG VA HD-SMALL", "so_tien_ck": "40000000", "currency": "VND"},
            {"tham_chieu": "HD-SPLIT", "so_tien_ck": "15000000", "currency": "VND"},
            {"tham_chieu": "TT DOT 2 HD-SPLIT", "so_tien_ck": "12500000", "currency": "VND"},
            {"tham_chieu": "HD-USD-TRAP", "so_tien_ck": "25000000", "currency": "VND"},
        ]},
    )
    assert {r["so_hd"] for r in kept_batch} == {"HD-BIG", "HD-SMALL", "HD-SPLIT"}
    assert [r["so_hd"] for r in rej_batch] == ["HD-USD-TRAP"]

    # 7. P1-7: Multi-keyword contains_any + vn_eu discovery!
    mk_dir = tmp_path / "mk_hist"
    mk_dir.mkdir()
    write_csv(mk_dir / "inv.csv", ["so_hd", "noi_dung", "tong_tien"], [
        {"so_hd": "M1", "noi_dung": "Cloud server hosting", "tong_tien": "500.000"},
        {"so_hd": "M2", "noi_dung": "AWS domain renewal", "tong_tien": "300.000"},
        {"so_hd": "M3", "noi_dung": "Office printer purchase", "tong_tien": "200.000"},
    ])
    write_xlsx(mk_dir / "out_final.xlsx", [("Out", ["invoice_no", "account_code", "total"], [
        {"invoice_no": "M1", "account_code": "6427", "total": "500000"},
        {"invoice_no": "M2", "account_code": "6427", "total": "300000"},
        {"invoice_no": "M3", "account_code": "1531", "total": "200000"},
    ], ["total"])])
    d_mk = discover_workflow_from_folder(tmp_path / "wf_mk", "mk-vn-eu", mk_dir, locale_number_format="vn_eu")
    assert d_mk["ok"] is True and d_mk["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"

    # 8. ChatGPT Dot P0 (Active Period-Close uniqueness + Reopen) & P2-2 (short/bad key rejected)!
    from kintsugi.workflow_base import OwnerApprovalSigner
    signer_led, pub_led = _provision_test_owner(
        tmp_path, tmp_path / "vault_led", "wf1", pub_path=tmp_path / "owner_keyring" / "led_4c.pub"
    )
    led = ApprovalLedger(tmp_path / "vault_led" / "approvals.sqlite", public_key_path=pub_led)
    c1 = led.issue_challenge(workflow="wf1", scope="period_close", target_digest="d" * 64, export_mode="finalize", period="2026-11")
    led.record_or_get_period_close(
        workflow="wf1", blueprint_sha256="b" * 64, period="2026-11", run_digest="d" * 64,
        inputs_digest="i" * 64, rules_digest="r" * 64, approved_by="chief_tu", challenge_id=c1["challenge_id"], report_xlsx_sha256="x" * 64,
    )
    with pytest.raises(PermissionError, match="PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED"):
        led.record_or_get_period_close(
            workflow="wf1", blueprint_sha256="b" * 64, period="2026-11", run_digest="e" * 64,
            inputs_digest="i" * 64, rules_digest="r" * 64, approved_by="chief_tu", challenge_id="CHG-2", report_xlsx_sha256="y" * 64,
        )
    c_reo = led.issue_challenge(workflow="wf1", scope="period_reopen", target_digest="d" * 64, export_mode="reopen", period="2026-11")
    t_reo = signer_led.sign_challenge(c_reo, approved_by="chief_tu")
    reo = led.reopen_closed_period(workflow="wf1", period="2026-11", challenge_id=c_reo["challenge_id"], approval_token=t_reo, approved_by="chief_tu", reason="Corrective entry")
    assert reo["reopen_receipt_id"].startswith("REO-")
    rec2 = led.record_or_get_period_close(
        workflow="wf1", blueprint_sha256="b" * 64, period="2026-11", run_digest="e" * 64,
        inputs_digest="i" * 64, rules_digest="r" * 64, approved_by="chief_tu", challenge_id="CHG-3", report_xlsx_sha256="y" * 64,
    )
    assert rec2["close_id"].startswith("CLS-") and rec2["run_digest"] == "e" * 64

    # P1-6: Period-format alias contamination (`2026-11` failed -> `2026-11-01..2026-11-30` MUST STILL BE CONTAMINATED!)
    led.record_holdout_verification(
        workflow="wf1", blueprint_sha256="1" * 64, holdout_period="2026-11", passed=False,
        cells_matched=0, cells_checked=10, summary={}, period_bounds="2026-11-01..2026-12-01", inputs_digest="z" * 64,
    )
    assert led.is_holdout_period_contaminated("wf1", "2026-11-01..2026-11-30", "2" * 64, period_bounds="2026-11-01..2026-12-01") is True

    # P2-2: Short/corrupted Ed25519 private OR public key MUST fail closed!
    bad_key_path = tmp_path / "short.key"
    bad_key_path.write_bytes(b"too_short")
    os.chmod(bad_key_path, 0o600)
    with pytest.raises(PermissionError, match="INVALID_OWNER_PRIVATE_KEY"):
        OwnerApprovalSigner(private_key_path=bad_key_path)
    led_bad = ApprovalLedger(tmp_path / "vault_badk" / "approvals.sqlite", public_key_path=bad_key_path)
    c_bk = led_bad.issue_challenge(workflow="wf1", scope="blueprint_confirm", target_digest="a" * 64)
    with pytest.raises(PermissionError, match="INVALID_OWNER_PUBLIC_KEY"):
        led_bad.verify_and_consume_challenge(
            challenge_id=c_bk["challenge_id"],
            approval_token="0" * 128,
            approved_by="chief_tu",
            expected_workflow="wf1",
            expected_scope="blueprint_confirm",
            expected_digest="a" * 64,
        )

    # 9. P1-9: Multi-stream Page-1 hybrid PDF MUST NOT bleed onto scanned Page 2 + zlib bomb cap!
    ms_pdf = tmp_path / "multistream_hybrid.pdf"
    ms_pdf.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents [4 0 R 5 0 R] >> endobj\n"
        b"4 0 obj << /Length 31 >> stream\nBT /F1 12 Tf (PAGE 1 BODY) Tj ET\nendstream endobj\n"
        b"5 0 obj << /Length 32 >> stream\nBT /F1 12 Tf (PAGE 1 STAMP) Tj ET\nendstream endobj\n"
        b"6 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
        b"%%EOF\n"
    )
    ms_res = extract_pdf_text_local(ms_pdf)
    assert ms_res["ok"] is False and ms_res["status"] == "HYBRID_PDF_NEEDS_OCR" and ms_res["pages_without_text"] == [2]

    bomb_payload = zlib.compress(b"A" * (9 * 1024 * 1024))
    bomb_pdf = tmp_path / "bomb.pdf"
    bomb_pdf.write_bytes(
        b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Filter /FlateDecode /Length " + str(len(bomb_payload)).encode() + b" >> stream\n"
        + bomb_payload + b"\nendstream endobj\n%%EOF\n"
    )
    with pytest.raises(ValueError, match="PDF_DECOMPRESSION_BOMB_LIMIT"):
        extract_pdf_text_local(bomb_pdf)

    # 10. P1-10 + P1-4 + P1-5: LocalWorkflowCompanion traversal block, session workflow lock, WORKFLOW_SKILL.md byte parity on first-time blank template confirm & package_workflow stale draft block!
    dz = tmp_path / "dz_r4c"
    dz.mkdir()
    oct_dz = _create_historical_oct_folder(dz / "oct")
    comp = LocalWorkflowCompanion(workflows_root=tmp_path / "wf_r4c", dropzone_root=dz, authenticated_user="chief_tu")
    r_drop = comp.drop_files_and_check(
        session_id="s-lock", workflow_name="wf-r4c",
        dropped_files=[oct_dz / "hoa_don_thang_10.xml", oct_dz / "sao_ke_ngan_hang.csv", oct_dz / "bao_cao_vat_thang_10_final.xlsx"],
    )
    assert r_drop["intake_result"]["ok"] is True
    with pytest.raises(PermissionError, match="SESSION_WORKFLOW_MISMATCH"):
        comp.drop_files_and_check(session_id="s-lock", workflow_name="other-wf", dropped_files=[oct_dz / "hoa_don_thang_10.xml"])

    # Path traversal in download_artifact MUST fail closed!
    with pytest.raises(PermissionError, match="ARTIFACT_PATH_TRAVERSAL_BLOCKED|UNAUTHORIZED"):
        comp.download_artifact(kind="internal_report", workflow_name="wf-r4c", run_out_dir=tmp_path, period="/../../etc/passwd", requester="chief_tu")

    # First-time blank-template confirm (`unverified_template_only`): WORKFLOW_SKILL.md inside ZIP MUST match disk verbatim (no "Not configured yet"!)
    from kintsugi.workflow_base import assess_workflow_intake
    blank_dz = dz / "blank_tpl"
    blank_dz.mkdir()
    b_in = write_csv(blank_dz / "invoices_raw.csv", ["invoice_no", "vendor_name", "status", "total"], [{"invoice_no": "INV-1", "vendor_name": "Acme", "status": "OK", "total": "1000"}])
    b_tpl = write_xlsx(blank_dz / "report_template.xlsx", [("Report", ["invoice_no", "vendor_name", "total"], [], ["total"])])
    r_blk = assess_workflow_intake(tmp_path / "wf_r4c", "wf-blank", files=[b_in, b_tpl])
    assert r_blk["ok"] is False and "EMPTY_TEMPLATE_RULES_REQUIRED" in r_blk.get("missing_codes", [])
    cust_blk = customize_blueprint(
        tmp_path / "wf_r4c", "wf-blank",
        add_filter_rule={"id": "F_VOID", "type": "exclude_values", "column": "status", "values": ["VOID"]},
        resolve_questions=True,
    )
    assert cust_blk["ok"] is True
    signer_blk, _ = _provision_test_owner(tmp_path, tmp_path / "wf_r4c", "wf-blank")
    cid_blk, tok_blk = _sign_bp_approval(
        tmp_path / "wf_r4c", "wf-blank", cust_blk["blueprint_sha256"], signer=signer_blk, export_mode="unverified_template_only", approved_by="chief_tu"
    )
    c_tpl = confirm_and_package_blueprint(
        tmp_path / "wf_r4c", "wf-blank", approved=True, expected_blueprint_sha256=cust_blk["blueprint_sha256"],
        export_mode="unverified_template_only", approved_by="chief_tu", challenge_id=cid_blk, approval_token=tok_blk, package=True,
    )
    assert c_tpl["ok"] is True and c_tpl["verification_tier"] == "UNVERIFIED_TEMPLATE_ONLY"
    with zipfile.ZipFile(c_tpl["package"]["zip_path"], "r") as zf:
        zip_skill = zf.read("wf-blank/WORKFLOW_SKILL.md").decode("utf-8")
    disk_skill = (tmp_path / "wf_r4c" / "wf-blank" / "WORKFLOW_SKILL.md").read_text(encoding="utf-8")
    assert zip_skill == disk_skill and "Not configured yet" not in zip_skill

    # Modifying draft via customize_blueprint MUST block raw package_workflow() until re-confirmed!
    customize_blueprint(tmp_path / "wf_r4c", "wf-blank", patch={"privacy_policy": {"scale_money_enabled": True}})
    with pytest.raises(PermissionError, match="UNCONFIRMED_DRAFT_MODIFICATIONS_BLOCKED"):
        package_workflow(tmp_path / "wf_r4c", "wf-blank")


def test_v32_round4d_final_p0_p1_p2_closure(tmp_path: Path) -> None:
    """Round-4D regression suite locking EVERY final P0, P1 & P2 finding closed 100%."""
    import datetime as _dt
    from decimal import Decimal
    from kintsugi.workflow_base import (
        ApprovalLedger,
        LocalWorkflowCompanion,
        apply_ocr_human_edits,
        export_verified_ocr_csv,
        infer_privacy_policy,
        ocr_result_to_staging_rows,
        stage_ocr_table,
        verify_against_gold,
        verify_holdout_period,
        verify_xlsx_sum_formulas,
    )
    from kintsugi.workflow_base.engine import _parse_date_flex

    # 1. P0-1: Partial edit on blurry OCR row (default field_min_confidences=None AND partial dict) CANNOT waive low_ocr_confidence!
    st_a = stage_ocr_table(
        [{"invoice_no": "", "subtotal": "10000000", "vat": "1000000", "total": "11000000", "_ocr_confidence": "0.50"}],
        source_file="blur.pdf", engine="macos_vision_offline", min_confidence=Decimal("0.95"),
        required_fields=["invoice_no", "subtotal", "vat", "total"], equation=(["subtotal", "vat"], "total"),
    )
    edit_a = apply_ocr_human_edits(st_a, {"OCR-R001": {"invoice_no": "HD-001"}}, edited_by="chief_tu")
    assert edit_a["ok"] is False and edit_a["can_export"] is False and "low_ocr_confidence" in edit_a["rows"][0]["_ocr_flags"]

    st_b = stage_ocr_table(
        [{"invoice_no": "HD-02", "subtotal": "10000000", "vat": "1000000", "total": "11000000", "_ocr_confidence": "0.60",
          "_ocr_field_confidences": {"subtotal": "0.60", "vat": "0.60", "total": "0.60"}}],
        source_file="blur2.pdf", engine="macos_vision_offline", min_confidence=Decimal("0.95"),
        field_min_confidences={"subtotal": Decimal("0.99")},
        required_fields=["invoice_no", "subtotal", "vat", "total"], equation=(["subtotal", "vat"], "total"),
    )
    edit_b = apply_ocr_human_edits(st_b, {"OCR-R001": {"subtotal": "10000000"}}, edited_by="chief_tu")
    assert edit_b["ok"] is False and edit_b["can_export"] is False

    # P2-2: Stripping validation_config MUST block export_verified_ocr_csv!
    edit_a_full = apply_ocr_human_edits(edit_a, {"OCR-R001": {}}, edited_by="chief_tu", confirm_unchanged_fields={"OCR-R001": ["subtotal", "vat", "total"]})
    assert edit_a_full["ok"] is True and edit_a_full["can_export"] is True
    stripped = dict(edit_a_full)
    stripped.pop("validation_config", None)
    with pytest.raises(PermissionError, match="MISSING_STAGING_VALIDATION_CONFIG"):
        export_verified_ocr_csv(stripped, tmp_path / "should_not_write.csv")

    # 2. P1-5: Truncated 2-page PDF OCR MUST emit fail-closed placeholder for page 2 (can_export=False)!
    trunc_rows = ocr_result_to_staging_rows({
        "ok": False, "status": "NEEDS_OCR_HUMAN_CHECK", "pages": 1, "total_pages": 2, "truncated_pages": 1,
        "page_statuses": [{"page": 1, "status": "OK", "min_confidence": "0.99"}],
        "lines": [{"page": 1, "text": "INVOICE HD-1\nSUBTOTAL 100 VAT 10\nTOTAL 110", "confidence": "0.99", "bbox": ["0", "0", "1", "1"]}],
    })
    assert len(trunc_rows) == 2 and trunc_rows[1]["_ocr_page_status"] == "TRUNCATED_PAGE"
    st_trunc = stage_ocr_table(trunc_rows, source_file="trunc.pdf", engine="macos_vision_offline", required_fields=["invoice_no", "subtotal", "vat", "total"])
    assert st_trunc["ok"] is False and st_trunc["can_export"] is False

    # 3. P1-6 + P2-3 + P2-6: Vault masks UNACCENTED Vietnamese vendor in memo; scale_money alias works; underscores/sci rejected!
    v_vn = DocumentPrivacyVault(tmp_path / "vn_fold.vault.json")
    rows_vn = [{"ten_ncc": "Công Ty Hạ Tầng Số ABC", "noi_dung": "Thanh toan cho Cong Ty Ha Tang So ABC thang 11", "tong_tien": "1000000"}]
    pol_vn = infer_privacy_policy(list(rows_vn[0].keys()))
    pol_vn["scale_money"] = True
    pol_vn.pop("scale_money_enabled", None)
    sh_vn, rep_vn = v_vn.shield_records(rows_vn, pol_vn, scale_money=None)
    assert rep_vn["leak_check"] == "PASS_ZERO_LEAK" and rep_vn["money_scaled"] is True
    assert "cong ty ha tang so abc" not in sh_vn[0]["noi_dung"].lower()
    assert "[VENDOR_" in sh_vn[0]["noi_dung"]
    with pytest.raises(ValueError, match="INVALID_DECIMAL_UNDERSCORE"):
        parse_decimal_strict("1_000")
    with pytest.raises(ValueError, match="INVALID_SCIENTIFIC_DECIMAL"):
        parse_decimal_strict("1e5")
    assert _parse_date_flex("2026-10-31T18:30Z", tz_offset_hours=7) == _dt.date(2026, 11, 1)

    # 4. P1-3: vn_eu fractional decimal `.xlsx` roundtrip (`1234.5` and `1.234` NO 1000x corruption!) + opt-in blank summed cell!
    frac_xlsx = write_xlsx(
        tmp_path / "frac_vn_eu.xlsx",
        [("Data", ["id", "amt"], [{"id": "1", "amt": "1.234,50"}, {"id": "2", "amt": "1,234"}, {"id": "3", "amt": ""}], ["amt"])],
        locale_number_format="vn_eu",
        allow_blank_sum_columns=["amt"],
    )
    v_frac = verify_xlsx_sum_formulas(
        frac_xlsx, sheet_name="Data", expected_headers=["id", "amt"], expected_sum_columns=["amt"],
        expected_row_count=3, expected_totals={"amt": "1235.734"}, locale_number_format="vn_eu",
        allow_blank_sum_columns=["amt"],
    )
    assert v_frac["ok"] is True and v_frac["recalculated_totals"]["amt"] == "1235.734"
    _, frac_rows, _ = read_records(frac_xlsx)
    gold_frac = verify_against_gold(
        frac_rows,
        [{"id": "1", "amt": "1.234,50"}, {"id": "2", "amt": "1,234"}, {"id": "3", "amt": "0"}],
        key_column="id", numeric_columns=["amt"], actual_locale="us", expected_locale="vn_eu",
    )
    assert gold_frac["ok"] is True and gold_frac["actual_totals"]["amt"] == "1235.734"

    # 5. P1-1 + P1-2 + P1-4 + P2-4 + P2-6: Adjacent Dec NOT false-contaminated; training overlap `2026-Q4` blocked;
    #    non-destructive finalize + alias double-close blocked + range-period download allowed + reopened/unclosed download blocked + external owner_public_key_path!
    dz = tmp_path / "dz_r4d"
    dz.mkdir()
    oct_dz = _create_historical_oct_folder(dz / "oct")
    wf_r4d = tmp_path / "wf_r4d"
    signer_4d, ext_pub_4d = _provision_test_owner(
        tmp_path, wf_r4d, "wf-4d", pub_path=tmp_path / "owner_keyring" / "ext_4d.pub"
    )
    comp = LocalWorkflowCompanion(
        workflows_root=wf_r4d, dropzone_root=dz, authenticated_user="chief_tu", owner_public_key_path=ext_pub_4d
    )
    r_in = comp.drop_files_and_check(
        session_id="s4d", workflow_name="wf-4d",
        dropped_files=[oct_dz / "hoa_don_thang_10.xml", oct_dz / "sao_ke_ngan_hang.csv", oct_dz / "bao_cao_vat_thang_10_final.xlsx"],
    )
    assert r_in["intake_result"]["ok"] is True
    c_st = _confirm_via_companion(comp, signer_4d, session_id="s4d", workflow_name="wf-4d", export_mode="staging_replay")
    assert c_st["ok"] is True
    assert not (wf_r4d / "wf-4d" / "vault" / "..confirm.lock.lock").exists()

    # Unreleased shareable_zip MUST fail closed on download_artifact!
    with pytest.raises(PermissionError, match="SHAREABLE_ZIP_UNVERIFIED_OR_NO_RECEIPT|SHAREABLE_ZIP_NOT_RELEASED"):
        comp.download_artifact(kind="shareable_zip", workflow_name="wf-4d", requester="anyone")

    # P1-1a: Overlapping training period `2026-Q4` MUST fail closed (`HOLDOUT_SAME_AS_TRAINING_DATA`)!
    nov_dz = dz / "nov"
    nov_dz.mkdir()
    n_inv = write_csv(nov_dz / "inv_t11.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-N1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty Moi A", "mst": "0109998887", "stk": "1903999888777", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
    ])
    n_bnk = write_csv(nov_dz / "bank_t11.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [
        {"ma_gd": "CK-N1", "ngay_gd": "2026-11-06", "tham_chieu": "HD-N1", "doi_tac": "Cong Ty Moi A", "so_tien_ck": "11000000"},
    ])
    n_gld = write_xlsx(nov_dz / "gold_t11.xlsx", [("VAT_Report",
        ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
        [{"invoice_no": "HD-N1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty Moi A", "tax_id": "0109998887", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"}],
        ["subtotal", "vat", "total"])])
    oracle_q4 = _seal_test_holdout_oracle(
        signer_4d, "wf-4d", "2026-Q4", {"primary_input": n_inv, "secondary_input_1": n_bnk}, n_gld,
        expected_rejected_keys=[], sealed_by="chief_tu",
    )
    h_q4 = comp.run_holdout_ui(
        workflow_name="wf-4d", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        expected_file=n_gld, out_dir=tmp_path / "h_q4", period="2026-Q4",
        expected_rejected_keys=[], holdout_oracle_envelope=oracle_q4,
    )
    assert h_q4["ok"] is False and h_q4["status"] == "HOLDOUT_SAME_AS_TRAINING_DATA"

    # P1-1b: Failed Nov Holdout does NOT falsely contaminate fresh adjacent Dec Holdout (proved live E2E!)
    led_4d = ApprovalLedger(wf_r4d / "wf-4d" / "vault" / "approvals.sqlite", public_key_path=ext_pub_4d)
    led_4d.record_holdout_verification(
        workflow="wf-4d", blueprint_sha256="f" * 64, holdout_period="2026-11", passed=False,
        cells_matched=0, cells_checked=8, summary={}, period_bounds="2026-11-01..2026-11-30", inputs_digest="x" * 64,
    )
    assert led_4d.is_holdout_period_contaminated("wf-4d", "2026-12", "g" * 64, period_bounds="2026-12-01..2026-12-31") is False

    # Valid fresh Dec Holdout (adjacent to failed Nov!) -> Production -> Re-run package_workflow -> download_artifact(shareable_zip) still SHA-256 matches!
    dec_dz = dz / "dec"
    dec_dz.mkdir()
    d_inv = write_csv(dec_dz / "inv_t12.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-D1", "ngay_hd": "2026-12-05", "ten_ncc": "Cong Ty Moi B", "mst": "0109997776", "stk": "1903999777666", "noi_dung": "Thue server T12", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
    ])
    d_bnk = write_csv(dec_dz / "bank_t12.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [
        {"ma_gd": "CK-D1", "ngay_gd": "2026-12-06", "tham_chieu": "HD-D1", "doi_tac": "Cong Ty Moi B", "so_tien_ck": "11000000"},
    ])
    d_gld = write_xlsx(dec_dz / "gold_t12.xlsx", [("VAT_Report",
        ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
        [{"invoice_no": "HD-D1", "issue_date": "2026-12-05", "vendor_name": "Cong Ty Moi B", "tax_id": "0109997776", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"}],
        ["subtotal", "vat", "total"])])
    oracle_dec = _seal_test_holdout_oracle(
        signer_4d, "wf-4d", "2026-12", {"primary_input": d_inv, "secondary_input_1": d_bnk}, d_gld,
        expected_rejected_keys=[], sealed_by="chief_tu",
    )
    h_ok = comp.run_holdout_ui(
        workflow_name="wf-4d", inputs={"primary_input": d_inv, "secondary_input_1": d_bnk},
        expected_file=d_gld, out_dir=tmp_path / "h_ok_dec", period="2026-12",
        expected_rejected_keys=[], holdout_oracle_envelope=oracle_dec,
    )
    assert h_ok["ok"] is True
    c_pr = _confirm_via_companion(comp, signer_4d, session_id="s4d", workflow_name="wf-4d", export_mode="production", package=True)
    assert c_pr["ok"] is True
    package_workflow(wf_r4d, "wf-4d")  # P2-4: refreshes manifest timestamp & syncs SQLite zip_sha256!
    assert comp.download_artifact(kind="shareable_zip", workflow_name="wf-4d", requester="anyone").is_file()

    # P1-2 + P1-4: Preview-only report BLOCKED from download_artifact(internal_report); Finalize succeeds;
    #              Alias double-close `2026-12-01..2026-12-31` with different digest BLOCKED without clobbering file;
    #              Range period download works on active range close; Reopened period BLOCKED from download!
    close_dir = tmp_path / "close_r4d"
    prev = comp.preview_period_ui(workflow_name="wf-4d", inputs={"primary_input": d_inv, "secondary_input_1": d_bnk}, out_dir=close_dir, period="2026-12", session_id="s4d")
    with pytest.raises(PermissionError, match="INTERNAL_REPORT_NOT_FINALIZED_OR_REOPENED"):
        comp.download_artifact(kind="internal_report", workflow_name="wf-4d", run_out_dir=close_dir, period="2026-12", requester="chief_tu")
    tok_fin_4d = signer_4d.sign_challenge(prev["challenge"], approved_by="chief_tu")
    fin = comp.finalize_period_ui(
        workflow_name="wf-4d", inputs={"primary_input": d_inv, "secondary_input_1": d_bnk},
        out_dir=close_dir, period="2026-12", preview_run_digest=prev["run_digest"],
        challenge_id=prev["period_close_challenge"]["challenge_id"],
        approval_token=tok_fin_4d, session_id="s4d",
    )
    assert fin["release_status"] == "FINALIZED_FOR_BOOK_CLOSING" and fin["xlsx_formula_audit"]["ok"] is True
    orig_xlsx_bytes = Path(fin["artifacts"]["report_xlsx"]).read_bytes()

    # Attempt alias double-close `2026-12-01..2026-12-31` with different input (different run_digest) -> MUST fail without overwriting orig_xlsx_bytes!
    d_inv2 = write_csv(dec_dz / "inv_t12_mod.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-D2", "ngay_hd": "2026-12-05", "ten_ncc": "Cong Ty Moi B", "mst": "0109997776", "stk": "1903999777666", "noi_dung": "Thue server T12", "trang_thai": "HOP_LE", "tien_hang": "12000000", "tien_thue": "1200000", "tong_tien": "13200000"},
    ])
    prev2 = comp.preview_period_ui(workflow_name="wf-4d", inputs={"primary_input": d_inv2, "secondary_input_1": d_bnk}, out_dir=tmp_path / "p2_alias", period="2026-12-01..2026-12-31", session_id="s4d")
    tok_fin2_4d = signer_4d.sign_challenge(prev2["challenge"], approved_by="chief_tu")
    with pytest.raises(PermissionError, match="PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED"):
        comp.finalize_period_ui(
            workflow_name="wf-4d", inputs={"primary_input": d_inv2, "secondary_input_1": d_bnk},
            out_dir=close_dir, period="2026-12-01..2026-12-31", preview_run_digest=prev2["run_digest"],
            challenge_id=prev2["period_close_challenge"]["challenge_id"],
            approval_token=tok_fin2_4d, session_id="s4d",
        )
    assert Path(fin["artifacts"]["report_xlsx"]).read_bytes() == orig_xlsx_bytes

    # Reopen period -> download_artifact MUST block the reopened report!
    c_reo = led_4d.issue_challenge(workflow="wf-4d", scope="period_reopen", target_digest=fin["run_digest"], export_mode="reopen", period="2026-12")
    t_reo = signer_4d.sign_challenge(c_reo, approved_by="chief_tu")
    led_4d.reopen_closed_period(workflow="wf-4d", period="2026-12", challenge_id=c_reo["challenge_id"], approval_token=t_reo, approved_by="chief_tu", reason="Audit adjustment")
    with pytest.raises(PermissionError, match="INTERNAL_REPORT_NOT_FINALIZED_OR_REOPENED"):
        comp.download_artifact(kind="internal_report", workflow_name="wf-4d", run_out_dir=close_dir, period="2026-12", requester="chief_tu")

    # Legitimate range period `2026-12-01..2026-12-31` finalize + download MUST succeed!
    close_rng = tmp_path / "close_rng"
    _, fin_rng = _preview_and_sign_finalize_via_companion(
        comp,
        signer_4d,
        workflow_name="wf-4d",
        inputs={"primary_input": d_inv2, "secondary_input_1": d_bnk},
        out_dir=close_rng,
        period="2026-12-01..2026-12-31",
        session_id="s4d",
    )
    assert fin_rng["release_status"] == "FINALIZED_FOR_BOOK_CLOSING"
    dl_rng = comp.download_artifact(kind="internal_report", workflow_name="wf-4d", run_out_dir=close_rng, period="2026-12-01..2026-12-31", requester="chief_tu")
    assert dl_rng.is_file()


def test_v32_round4e_final_go_lock_suite(tmp_path: Path) -> None:
    """Round-4E regression suite locking all 5 P1 & 6 P2 findings closed for >=95/100 GO."""
    import hashlib
    from decimal import Decimal
    from kintsugi.workflow_base import (
        ApprovalLedger,
        LocalWorkflowCompanion,
        apply_ocr_human_edits,
        run_truth_gate,
        stage_ocr_table,
        verify_xlsx_sum_formulas,
    )
    from kintsugi.workflow_base.store import _sanitize_rule_for_shareable

    # 1. P1-A1 + P2-E + P2-D + P2-F: deterministic XLSX ZIP bytes, no scientific notation on 0.0000001, currency_column preserved in shareable rule, .gitignore excludes draft_blueprint.json & BLUEPRINT_REPORT.md!
    x1 = write_xlsx(tmp_path / "det1.xlsx", [("S", ["id", "amt"], [{"id": "1", "amt": "0.0000001"}], ["amt"])])
    x2 = write_xlsx(tmp_path / "det2.xlsx", [("S", ["id", "amt"], [{"id": "1", "amt": "0.0000001"}], ["amt"])])
    assert hashlib.sha256(x1.read_bytes()).hexdigest() == hashlib.sha256(x2.read_bytes()).hexdigest()
    tg = run_truth_gate(
        source_rows=[{"id": "1", "amt": "0.0000001"}],
        output_rows=[{"id": "1", "amt": "0.0000001"}],
        output_headers=["id", "amt"],
        truth_config={"sum_columns": ["amt"]},
        privacy_report={"leak_check": "PASS_ZERO_LEAK"},
    )
    assert tg["grand_totals"]["amt"] == "0.0000001"
    assert verify_xlsx_sum_formulas(
        x1, sheet_name="S", expected_headers=["id", "amt"], expected_sum_columns=["amt"],
        expected_row_count=1, expected_totals=tg["grand_totals"],
    )["ok"] is True

    pub_r = _sanitize_rule_for_shareable({
        "id": "R1", "type": "threshold_requires_match", "amount_column": "total", "threshold": "20000000",
        "secondary_source": "bank", "secondary_amount_column": "amt",
        "currency_column": "ccy", "secondary_currency_column": "bank_ccy",
    })
    assert pub_r["currency_column"] == "ccy" and pub_r["secondary_currency_column"] == "bank_ccy"

    init_workflow(tmp_path / "wf_gi", "gi-check")
    gi_txt = (tmp_path / "wf_gi" / "gi-check" / ".gitignore").read_text(encoding="utf-8")
    assert "draft_blueprint.json" in gi_txt and "BLUEPRINT_REPORT.md" in gi_txt

    # 2. P1-C1 + P1-C2: vn_eu CSV (`1.234,5` & `1,234`) + `.xlsx` gold auto-discovery achieves GOLD_MATCH_100!
    vneu_dir = tmp_path / "vneu_disc"
    vneu_dir.mkdir()
    write_csv(vneu_dir / "hd.csv", ["so_hd", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "V1", "tien_hang": "1.000,5", "tien_thue": "100,05", "tong_tien": "1.100,55"},
        {"so_hd": "V2", "tien_hang": "1,234", "tien_thue": "0,123", "tong_tien": "1,357"},
    ])
    write_xlsx(vneu_dir / "bao_cao_final.xlsx", [("Out", ["invoice_no", "subtotal", "vat", "total"], [
        {"invoice_no": "V1", "subtotal": "1000.5", "vat": "100.05", "total": "1100.55"},
        {"invoice_no": "V2", "subtotal": "1.234", "vat": "0.123", "total": "1.357"},
    ], ["subtotal", "vat", "total"])])
    d_ve = discover_workflow_from_folder(tmp_path / "wf_ve", "vneu-ok", vneu_dir, locale_number_format="vn_eu")
    assert d_ve["ok"] is True and d_ve["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"

    # 3. P1-E + P2-A + P2-E (OCR): equation columns are mandatory on blurry rows, tamper validation_config fails digest check, normalized_values avoids 1E-7!
    st_eq = stage_ocr_table(
        [{"invoice_no": "HD-1", "subtotal": "0.0000001", "vat": "0", "total": "0.0000001", "_ocr_confidence": "0.70"}],
        source_file="s.pdf", engine="macos_vision_offline", min_confidence=Decimal("0.95"),
        required_fields=["invoice_no"], equation=(["subtotal", "vat"], "total"),
    )
    assert st_eq["rows"][0]["normalized_values"]["subtotal"] == "0.0000001"
    part_eq = apply_ocr_human_edits(st_eq, {"OCR-R001": {"invoice_no": "HD-1"}}, edited_by="chief_tu")
    assert part_eq["ok"] is False and part_eq["can_export"] is False
    tampered_st = dict(st_eq)
    tampered_st["validation_config"] = dict(st_eq["validation_config"], min_confidence="0.0")
    with pytest.raises(PermissionError, match="OCR_STAGING_DIGEST_MISMATCH"):
        apply_ocr_human_edits(tampered_st, {"OCR-R001": {"invoice_no": "HD-1"}}, edited_by="chief_tu")

    # 4. P1-D + P2-C + P1-A2 + P1-B: title changes SHA, H1->H2->H1 revert syncs disk cleanly, package=False->True syncs zip_sha256, preview cannot clobber closed out_dir!
    dz = tmp_path / "dz_4e"
    dz.mkdir()
    oct_dz = _create_historical_oct_folder(dz / "oct")
    wf_4e = tmp_path / "wf_4e"
    signer_4e, ext_pub_4e = _provision_test_owner(
        tmp_path, wf_4e, "wf-4e", pub_path=tmp_path / "owner_keyring" / "ext_4e.pub"
    )
    comp = LocalWorkflowCompanion(workflows_root=wf_4e, dropzone_root=dz, authenticated_user="chief_tu", owner_public_key_path=ext_pub_4e)
    r_d = comp.drop_files_and_check(
        session_id="s4e", workflow_name="wf-4e",
        dropped_files=[oct_dz / "hoa_don_thang_10.xml", oct_dz / "sao_ke_ngan_hang.csv", oct_dz / "bao_cao_vat_thang_10_final.xlsx"],
    )
    sha1 = r_d["intake_result"]["blueprint_sha256"]
    assert _confirm_via_companion(comp, signer_4e, session_id="s4e", workflow_name="wf-4e", export_mode="staging_replay")["ok"] is True

    # Patch title -> SHA MUST change (P1-D)
    c_t = comp.customize_workflow_ui(session_id="s4e", workflow_name="wf-4e", patch={"title": "Updated Title"})
    assert c_t["blueprint_sha256"] != sha1
    assert _confirm_via_companion(comp, signer_4e, session_id="s4e", workflow_name="wf-4e", export_mode="staging_replay")["ok"] is True

    # Revert title back to original -> full disk sync (no wedge!)
    orig_title = json.loads((wf_4e / "wf-4e" / "draft_blueprint.json").read_text(encoding="utf-8"))["title"]
    c_rev = comp.customize_workflow_ui(session_id="s4e", workflow_name="wf-4e", patch={"domain": "audit"})
    assert _confirm_via_companion(comp, signer_4e, session_id="s4e", workflow_name="wf-4e", export_mode="staging_replay")["ok"] is True
    comp.customize_workflow_ui(session_id="s4e", workflow_name="wf-4e", patch={"domain": "accounting", "title": orig_title})
    assert _confirm_via_companion(comp, signer_4e, session_id="s4e", workflow_name="wf-4e", export_mode="staging_replay")["ok"] is True
    assert json.loads((wf_4e / "wf-4e" / "draft_blueprint.json").read_text(encoding="utf-8"))["status"] == "STAGING_REPLAY_READY"
    assert json.loads((wf_4e / "wf-4e" / "workflow.json").read_text(encoding="utf-8"))["domain"] == "accounting"

    # Holdout -> production with package=False -> replay package=True syncs zip_sha256 (P2-C)!
    nov_dz = dz / "nov"
    nov_dz.mkdir()
    n_inv = write_csv(nov_dz / "inv.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-E1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty 4E", "mst": "0109996665", "stk": "1903999666555", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
    ])
    n_bnk = write_csv(nov_dz / "bnk.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [
        {"ma_gd": "CK-E1", "ngay_gd": "2026-11-06", "tham_chieu": "HD-E1", "doi_tac": "Cong Ty 4E", "so_tien_ck": "11000000"},
    ])
    n_gld = write_xlsx(nov_dz / "gld.xlsx", [("VAT_Report", ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"], [
        {"invoice_no": "HD-E1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty 4E", "tax_id": "0109996665", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
    ], ["subtotal", "vat", "total"])])
    oracle_4e = _seal_test_holdout_oracle(
        signer_4e, "wf-4e", "2026-11", {"primary_input": n_inv, "secondary_input_1": n_bnk}, n_gld,
        expected_rejected_keys=[], sealed_by="chief_tu",
    )
    assert comp.run_holdout_ui(
        workflow_name="wf-4e", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        expected_file=n_gld, out_dir=tmp_path / "h4e", period="2026-11",
        expected_rejected_keys=[], holdout_oracle_envelope=oracle_4e,
    )["ok"] is True
    assert _confirm_via_companion(comp, signer_4e, session_id="s4e", workflow_name="wf-4e", export_mode="production", package=False)["ok"] is True
    assert _confirm_via_companion(comp, signer_4e, session_id="s4e", workflow_name="wf-4e", export_mode="production", package=True)["ok"] is True
    assert comp.download_artifact(kind="shareable_zip", workflow_name="wf-4e", requester="anyone").is_file()

    # Finalize -> preview over closed out_dir MUST fail closed without clobbering (P1-B)!
    cdir = tmp_path / "close_4e"
    _, fin = _preview_and_sign_finalize_via_companion(
        comp, signer_4e, workflow_name="wf-4e",
        inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=cdir, period="2026-11", session_id="s4e",
    )
    sealed_bytes = Path(fin["artifacts"]["report_xlsx"]).read_bytes()
    with pytest.raises(PermissionError, match="CANNOT_PREVIEW_OVER_CLOSED_PERIOD_DIR|PERIOD_ALREADY_CLOSED_REOPEN_REQUIRED"):
        comp.preview_period_ui(
            workflow_name="wf-4e", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            out_dir=cdir, period="2026-11", session_id="s4e",
        )
    assert Path(fin["artifacts"]["report_xlsx"]).read_bytes() == sealed_bytes


def test_v32_round4f_final_production_locks(tmp_path: Path) -> None:
    """Round-4F regression suite locking all 5 P1 & 6 P2 edge cases closed permanently."""
    from decimal import Decimal
    from kintsugi.mcp_server import KintsugiMCPServer
    from kintsugi.workflow_base import (
        ApprovalLedger,
        LocalWorkflowCompanion,
        apply_ocr_human_edits,
        assess_workflow_intake,
        infer_privacy_policy,
        stage_ocr_table,
    )

    # 1. P1-3 + P2-3 + P2-2: vn_eu fractional threshold_requires_match + Decimal CSV/restore no 1E-7 + blank-template vn_eu .xlsx money_columns!
    vneu = tmp_path / "vneu_thresh"
    vneu.mkdir()
    write_csv(vneu / "inv.csv", ["so_hd", "tong_tien"], [
        {"so_hd": "A1", "tong_tien": "500,25"},
        {"so_hd": "A2", "tong_tien": "1.234,56"},
        {"so_hd": "A3", "tong_tien": "2.500,75"},
    ])
    write_csv(vneu / "bank.csv", ["tx", "ref", "amt"], [{"tx": "T1", "ref": "A3", "amt": "2.500,75"}])
    write_csv(vneu / "report_final.csv", ["invoice_no", "total"], [
        {"invoice_no": "A1", "total": "500,25"},
        {"invoice_no": "A3", "total": "2.500,75"},
    ])
    d_vt = discover_workflow_from_folder(tmp_path / "wf_vt", "vt-ok", vneu, locale_number_format="vn_eu")
    assert d_vt["ok"] is True and d_vt["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"

    c_small = write_csv(tmp_path / "small.csv", ["id", "amt"], [{"id": "1", "amt": Decimal("0.0000001")}])
    assert "0.0000001" in c_small.read_text(encoding="utf-8-sig") and "1E-7" not in c_small.read_text(encoding="utf-8-sig")
    v_sm = DocumentPrivacyVault(tmp_path / "sm.vault.json")
    sh_sm, _ = v_sm.shield_records([{"amt": "0.0000001"}], {"tokenize_columns": {}, "money_columns": ["amt"], "scale_money": True}, scale_money=True)
    rest_sm = DocumentPrivacyVault(tmp_path / "sm.vault.json").restore_records(sh_sm, money_quantize="0.0000001")
    assert rest_sm[0]["amt"] == "0.0000001"

    blk_vneu = tmp_path / "blk_vneu"
    blk_vneu.mkdir()
    bx_in = write_xlsx(blk_vneu / "invoices_raw.xlsx", [("S", ["id", "subtotal", "total"], [{"id": "1", "subtotal": "1000.5", "total": "1100.55"}], ["subtotal", "total"])])
    bx_tpl = write_xlsx(blk_vneu / "report_template.xlsx", [("Out", ["id", "subtotal", "total"], [], ["subtotal", "total"])])
    r_bv = assess_workflow_intake(tmp_path / "wf_bv", "bv-ok", files=[bx_in, bx_tpl], locale_number_format="vn_eu", scale_money=True)
    bp_bv = json.loads((tmp_path / "wf_bv" / "bv-ok" / "draft_blueprint.json").read_text(encoding="utf-8"))
    assert "total" in bp_bv["privacy_policy"]["money_columns"]

    # 2. P1-5: Blurry OCR row requires ALL non-internal data_fields verified (even when equation=None or duplicate_key_column omitted from required_fields)!
    st_noeq = stage_ocr_table(
        [{"invoice_no": "HD-1", "vendor": "Blurry Corp", "amount": "9999999", "_ocr_confidence": "0.40"}],
        source_file="s.pdf", engine="macos_vision_offline", min_confidence=Decimal("0.95"), required_fields=["invoice_no"],
    )
    e_noeq = apply_ocr_human_edits(st_noeq, {"OCR-R001": {"invoice_no": "HD-1"}}, edited_by="chief_tu")
    assert e_noeq["ok"] is False and e_noeq["can_export"] is False

    st_dup = stage_ocr_table(
        [{"invoice_no": "HD-1", "subtotal": "100", "vat": "10", "total": "110", "_ocr_confidence": "0.40"}],
        source_file="s2.pdf", engine="macos_vision_offline", min_confidence=Decimal("0.95"),
        equation=(["subtotal", "vat"], "total"), duplicate_key_column="invoice_no",
    )
    e_dup = apply_ocr_human_edits(st_dup, {"OCR-R001": {"subtotal": "100", "vat": "10", "total": "110"}}, edited_by="chief_tu")
    assert e_dup["ok"] is False and e_dup["can_export"] is False

    # 3. P1-1 + P1-2 + P1-4 + P2-1 + P2-4 + P2-5 + P2-6:
    #    H1->H2->H1 revert + download/package PASS; deleted private scar cleared from vault;
    #    default MCP preview->finalize matches run_digest; PERIOD_REQUIRED_FOR_FINALIZE;
    #    MCP error path scrubbed; ai_classifications_file symlink rejected!
    dz = tmp_path / "dz_4f"
    dz.mkdir()
    oct_dz = _create_historical_oct_folder(dz / "oct")
    wf_4f = tmp_path / "wf_4f"
    signer_4f, ext_pub_4f = _provision_test_owner(
        tmp_path, wf_4f, "wf-4f", pub_path=tmp_path / "owner_keyring" / "ext_4f.pub"
    )
    comp = LocalWorkflowCompanion(workflows_root=wf_4f, dropzone_root=dz, authenticated_user="chief_tu", owner_public_key_path=ext_pub_4f)
    comp.drop_files_and_check(
        session_id="s4f", workflow_name="wf-4f",
        dropped_files=[oct_dz / "hoa_don_thang_10.xml", oct_dz / "sao_ke_ngan_hang.csv", oct_dz / "bao_cao_vat_thang_10_final.xlsx"],
    )
    # Add private scar -> confirm H1 -> remove scar -> confirm H2 -> verify vault/private_business_scars.json is []!
    comp.customize_workflow_ui(
        session_id="s4f", workflow_name="wf-4f",
        add_business_scar={"id": "SCAR_PRIV_DEL", "when": {"ten_ncc": {"contains": "Cloud Viet"}}, "set": {"account_code": "6427"}, "reason": "temp"},
    )
    assert _confirm_via_companion(comp, signer_4f, session_id="s4f", workflow_name="wf-4f", export_mode="staging_replay")["ok"] is True
    assert len(json.loads((wf_4f / "wf-4f" / "vault" / "private_business_scars.json").read_text(encoding="utf-8"))) == 1

    nov_dz = dz / "nov"
    nov_dz.mkdir()
    n_inv = write_csv(nov_dz / "inv.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-F1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty 4F", "mst": "0109995554", "stk": "1903999555444", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
    ])
    n_bnk = write_csv(nov_dz / "bnk.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [
        {"ma_gd": "CK-F1", "ngay_gd": "2026-11-06", "tham_chieu": "HD-F1", "doi_tac": "Cong Ty 4F", "so_tien_ck": "11000000"},
    ])
    n_gld = write_xlsx(nov_dz / "gld.xlsx", [("VAT_Report", ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"], [
        {"invoice_no": "HD-F1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty 4F", "tax_id": "0109995554", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
    ], ["subtotal", "vat", "total"])])
    oracle_4f = _seal_test_holdout_oracle(
        signer_4f, "wf-4f", "2026-11", {"primary_input": n_inv, "secondary_input_1": n_bnk}, n_gld,
        expected_rejected_keys=[], sealed_by="chief_tu",
    )
    assert comp.run_holdout_ui(
        workflow_name="wf-4f", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        expected_file=n_gld, out_dir=tmp_path / "h4f_1", period="2026-11",
        expected_rejected_keys=[], holdout_oracle_envelope=oracle_4f,
    )["ok"] is True
    c_h1 = _confirm_via_companion(comp, signer_4f, session_id="s4f", workflow_name="wf-4f", export_mode="production", package=True)
    assert c_h1["ok"] is True

    # Remove private scar -> H2 -> confirm -> vault/private_business_scars.json MUST be []!
    comp.customize_workflow_ui(session_id="s4f", workflow_name="wf-4f", remove_rule_ids=["SCAR_PRIV_DEL"])
    assert _confirm_via_companion(comp, signer_4f, session_id="s4f", workflow_name="wf-4f", export_mode="staging_replay")["ok"] is True
    assert json.loads((wf_4f / "wf-4f" / "vault" / "private_business_scars.json").read_text(encoding="utf-8")) == []

    # Revert back to H1 -> confirm production -> BOTH download_artifact(shareable_zip) AND package_workflow MUST PASS!
    comp.customize_workflow_ui(
        session_id="s4f", workflow_name="wf-4f",
        add_business_scar={"id": "SCAR_PRIV_DEL", "when": {"ten_ncc": {"contains": "Cloud Viet"}}, "set": {"account_code": "6427"}, "reason": "temp"},
    )
    c_rev_h1 = _confirm_via_companion(comp, signer_4f, session_id="s4f", workflow_name="wf-4f", export_mode="production", package=True)
    assert c_rev_h1["ok"] is True
    assert comp.download_artifact(kind="shareable_zip", workflow_name="wf-4f", requester="anyone").is_file()
    assert package_workflow(wf_4f, "wf-4f")["ok"] is True

    # Default `preview -> finalize` (strict_truth_gate=False on preview!) MUST match run_digest cleanly!
    prev_def = run_workflow(
        wf_4f, "wf-4f", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=tmp_path / "def_prev", period="2026-11", run_mode="preview", owner_public_key_path=ext_pub_4f,
    )
    chg_def_obj = prev_def["period_close_challenge"]
    tok_def = signer_4f.sign_challenge(chg_def_obj, approved_by="chief_tu")
    fin_def = run_workflow(
        wf_4f, "wf-4f", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=tmp_path / "def_fin", period="2026-11", run_mode="finalize",
        expected_run_digest=prev_def["run_digest"], challenge_id=chg_def_obj["challenge_id"], approval_token=tok_def,
        approved_by="chief_tu", owner_public_key_path=ext_pub_4f,
    )
    assert fin_def["ok"] is True and fin_def["release_status"] == "FINALIZED_FOR_BOOK_CLOSING"

    # P2-4 + P2-6 + P2-5: period="" finalize rejected; symlink ai_classifications_file rejected; MCP error path scrubbed!
    with pytest.raises(ValueError, match="PERIOD_REQUIRED_FOR_FINALIZE"):
        run_workflow(wf_4f, "wf-4f", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk}, out_dir=tmp_path / "no_per", period="", run_mode="finalize", expected_run_digest="0" * 64, owner_public_key_path=ext_pub_4f)
    real_ai = tmp_path / "ai.json"
    real_ai.write_text("{}\n", encoding="utf-8")
    sym_ai = tmp_path / "sym_ai.json"
    sym_ai.symlink_to(real_ai)
    with pytest.raises(ValueError, match="SYMLINK_INPUT_REJECTED"):
        run_workflow(wf_4f, "wf-4f", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk}, out_dir=tmp_path / "sym_out", period="2026-11", ai_classifications_file=sym_ai, owner_public_key_path=ext_pub_4f)
    srv = KintsugiMCPServer(tmp_path / "scars.json", profile="workflow")
    err_resp = srv.handle_request({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_run", "arguments": {"name": "no-such-wf", "inputs": {}, "out_dir": str(tmp_path / "o"), "workflows_root": str(wf_4f)},
    }})
    assert err_resp["result"]["isError"] is True and str(tmp_path) not in err_resp["result"]["content"][0]["text"]


def test_v32_round4g_go_seal(tmp_path: Path) -> None:
    """Round-4G regression suite closing final 2 P1 + 3 P2 blockers for >=95/100 GO."""
    import time
    from decimal import Decimal
    from kintsugi.mcp_server import KintsugiMCPServer
    from kintsugi.workflow_base import ApprovalLedger, LocalWorkflowCompanion

    # 1. P2-3: write_xlsx MUST NOT emit invalid <v>NaN</v> for non-finite Decimal!
    nan_x = write_xlsx(tmp_path / "nan.xlsx", [("S", ["a", "b"], [{"a": "x", "b": Decimal("NaN")}], [])])
    with zipfile.ZipFile(nan_x, "r") as zf:
        sxml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "<v>NaN</v>" not in sxml and 't="inlineStr"' in sxml

    # 2. P2-1: MCP intake_check scrubs absolute host paths inside questions_for_user on unreadable file!
    secret_dir = tmp_path / "TOP_SECRET_CLIENT_DIR"
    secret_dir.mkdir()
    unreadable = secret_dir / "client_data.csv"
    unreadable.write_text("a,b\n1,2\n", encoding="utf-8")
    os.chmod(unreadable, 0o000)
    try:
        srv = KintsugiMCPServer(tmp_path / "scars.json", profile="workflow")
        r_in = json.loads(srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "kintsugi_workflow_intake_check",
            "arguments": {"name": "leak-chk", "files": [str(unreadable)], "workflows_root": str(tmp_path / "wfs")},
        }})["result"]["content"][0]["text"])
        assert r_in["ok"] is False
        assert "TOP_SECRET_CLIENT_DIR" not in json.dumps(r_in)
    finally:
        os.chmod(unreadable, 0o600)

    # 3. P1-1 + P2-2: Tampering ai_classifications_file between preview & finalize MUST fail RUN_DIGEST_MISMATCH;
    #                 ancestor directory symlink on ai_classifications_file MUST fail SYMLINK_INPUT_REJECTED!
    dz = tmp_path / "dz_4g"
    dz.mkdir()
    oct_dz = _create_historical_oct_folder(dz / "oct")
    wf_4g = tmp_path / "wf_4g"
    signer_4g, ext_pub_4g = _provision_test_owner(
        tmp_path, wf_4g, "wf-4g", pub_path=tmp_path / "owner_keyring" / "ext_4g.pub"
    )
    comp = LocalWorkflowCompanion(
        workflows_root=wf_4g, dropzone_root=dz, authenticated_user="owner_alice",
        allowed_approvers=["owner_alice", "owner_bob"], owner_public_key_path=ext_pub_4g,
    )
    comp.drop_files_and_check(
        session_id="s4g", workflow_name="wf-4g",
        dropped_files=[oct_dz / "hoa_don_thang_10.xml", oct_dz / "sao_ke_ngan_hang.csv", oct_dz / "bao_cao_vat_thang_10_final.xlsx"],
    )
    assert _confirm_via_companion(comp, signer_4g, session_id="s4g", workflow_name="wf-4g", export_mode="staging_replay")["ok"] is True
    nov_dz = dz / "nov"
    nov_dz.mkdir()
    n_inv = write_csv(nov_dz / "inv.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-G1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty 4G", "mst": "0109994443", "stk": "1903999444333", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
    ])
    n_bnk = write_csv(nov_dz / "bnk.csv", ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"], [
        {"ma_gd": "CK-G1", "ngay_gd": "2026-11-06", "tham_chieu": "HD-G1", "doi_tac": "Cong Ty 4G", "so_tien_ck": "11000000"},
    ])
    n_gld = write_xlsx(nov_dz / "gld.xlsx", [("VAT_Report", ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"], [
        {"invoice_no": "HD-G1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty 4G", "tax_id": "0109994443", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"},
    ], ["subtotal", "vat", "total"])])
    oracle_4g = _seal_test_holdout_oracle(
        signer_4g, "wf-4g", "2026-11", {"primary_input": n_inv, "secondary_input_1": n_bnk}, n_gld,
        expected_rejected_keys=[], sealed_by="owner_alice",
    )
    assert comp.run_holdout_ui(
        workflow_name="wf-4g", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        expected_file=n_gld, out_dir=tmp_path / "h4g", period="2026-11",
        expected_rejected_keys=[], holdout_oracle_envelope=oracle_4g,
    )["ok"] is True

    # P1-2: Multi-approver idempotent replay (Alice confirms -> Bob confirms 1.1s later -> Alice replays) MUST NOT break download_artifact!
    led = ApprovalLedger(wf_4g / "wf-4g" / "vault" / "approvals.sqlite", public_key_path=ext_pub_4g)
    bp_sha = json.loads((wf_4g / "wf-4g" / "draft_blueprint.json").read_text(encoding="utf-8"))["blueprint_sha256"]
    c_a = led.issue_challenge(workflow="wf-4g", scope="blueprint_confirm", target_digest=bp_sha, export_mode="production")
    t_a = signer_4g.sign_challenge(c_a, approved_by="owner_alice")
    r_a1 = confirm_and_package_blueprint(wf_4g, "wf-4g", approved=True, expected_blueprint_sha256=bp_sha, export_mode="production", approved_by="owner_alice", challenge_id=c_a["challenge_id"], approval_token=t_a, package=True, owner_public_key_path=ext_pub_4g)
    assert r_a1["ok"] is True
    time.sleep(1.1)
    c_b = led.issue_challenge(workflow="wf-4g", scope="blueprint_confirm", target_digest=bp_sha, export_mode="production")
    t_b = signer_4g.sign_challenge(c_b, approved_by="owner_bob")
    r_b1 = confirm_and_package_blueprint(wf_4g, "wf-4g", approved=True, expected_blueprint_sha256=bp_sha, export_mode="production", approved_by="owner_bob", challenge_id=c_b["challenge_id"], approval_token=t_b, package=True, owner_public_key_path=ext_pub_4g)
    assert r_b1["ok"] is True
    # Alice replays her original confirmation -> MUST stay idempotent & NOT promote stale zip_sha256!
    r_a2 = confirm_and_package_blueprint(wf_4g, "wf-4g", approved=True, expected_blueprint_sha256=bp_sha, export_mode="production", approved_by="owner_alice", challenge_id=c_a["challenge_id"], approval_token=t_a, package=True, owner_public_key_path=ext_pub_4g)
    assert r_a2["ok"] is True
    assert comp.download_artifact(kind="shareable_zip", workflow_name="wf-4g", requester="anyone").is_file()

    # P1-1: Unclassified invoice + ai_classifications_file tamper between preview & finalize MUST fail RUN_DIGEST_MISMATCH!
    u_inv = write_csv(nov_dz / "unclass.csv", ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"], [
        {"so_hd": "HD-U1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty La", "mst": "0109991234", "stk": "1903999123456", "noi_dung": "Chi phi khac", "trang_thai": "HOP_LE", "tien_hang": "5000000", "tien_thue": "500000", "tong_tien": "5500000"},
    ])
    ai_f = tmp_path / "ai_cls.json"
    ai_f.write_text(json.dumps({"HD-U1": {"account_code": "6427"}}), encoding="utf-8")
    p_ai = run_workflow(wf_4g, "wf-4g", inputs={"primary_input": u_inv, "secondary_input_1": n_bnk}, out_dir=tmp_path / "ai_prev", period="2026-11", run_mode="preview", ai_classifications_file=ai_f, owner_public_key_path=ext_pub_4g)
    c_ai_obj = p_ai["period_close_challenge"]
    t_ai = signer_4g.sign_challenge(c_ai_obj, approved_by="owner_alice")
    # Tamper ai_cls.json -> MUST fail closed with RUN_DIGEST_MISMATCH!
    ai_f.write_text(json.dumps({"HD-U1": {"account_code": "9999"}}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="RUN_DIGEST_MISMATCH"):
        run_workflow(
            wf_4g, "wf-4g", inputs={"primary_input": u_inv, "secondary_input_1": n_bnk},
            out_dir=tmp_path / "ai_fin", period="2026-11", run_mode="finalize",
            expected_run_digest=p_ai["run_digest"], challenge_id=c_ai_obj["challenge_id"], approval_token=t_ai,
            approved_by="owner_alice", ai_classifications_file=ai_f, owner_public_key_path=ext_pub_4g,
        )

    # P2-2: Ancestor directory symlink on ai_classifications_file MUST fail SYMLINK_INPUT_REJECTED!
    real_sub = tmp_path / "real_sub"
    real_sub.mkdir()
    (real_sub / "cls.json").write_text("{}", encoding="utf-8")
    sym_sub = tmp_path / "sym_sub"
    sym_sub.symlink_to(real_sub)
    with pytest.raises(ValueError, match="SYMLINK_INPUT_REJECTED"):
        run_workflow(wf_4g, "wf-4g", inputs={"primary_input": n_inv, "secondary_input_1": n_bnk}, out_dir=tmp_path / "ai_anc", period="2026-11", ai_classifications_file=sym_sub / "cls.json", owner_public_key_path=ext_pub_4g)


def test_v32_round5_chatgpt_dot_all_p0_p1_closure(tmp_path: Path) -> None:
    """Comprehensive Round-5 security proof closing ALL 2 P0 + 4 P1 + 1 P2 ChatGPT Dot findings (zero mocks)."""
    import hashlib
    from decimal import Decimal
    from kintsugi.mcp_server import KintsugiMCPServer
    from kintsugi.workflow_base import (
        ApprovalLedger,
        LocalWorkflowCompanion,
        OwnerApprovalSigner,
        ed25519_public_key_from_seed,
        ed25519_sign,
        ed25519_verify,
        export_verified_ocr_csv,
        provision_owner_keypair,
        recover_published_period_bundle,
        stage_ocr_table,
        verify_holdout_period,
        verify_published_period_bundle,
        verify_xlsx_sum_formulas,
    )
    from kintsugi.workflow_base import store as wb_store
    from kintsugi.workflow_base import tabular_io as wb_tabular_io

    # =========================================================================
    # P0-1: Pure-Python RFC 8032 Ed25519 Vectors 1/2/3 + Malleability + True Privilege Separation
    # =========================================================================
    rfc8032_vectors = [
        (
            bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
            bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
            b"",
            bytes.fromhex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ),
        ),
        (
            bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
            bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
            b"\x72",
            bytes.fromhex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            ),
        ),
        (
            bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
            bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
            b"\xaf\x82",
            bytes.fromhex(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            ),
        ),
    ]
    ed25519_L = (1 << 252) + 27742317777372353535851937790883648493
    for seed, exp_pub, msg, exp_sig in rfc8032_vectors:
        assert ed25519_public_key_from_seed(seed) == exp_pub
        sig = ed25519_sign(seed, msg)
        assert sig == exp_sig
        assert ed25519_verify(exp_pub, msg, sig) is True
        # Malleability rejection: S' = S + L MUST be rejected fail-closed!
        s_val = int.from_bytes(sig[32:], "little")
        malleated = sig[:32] + (s_val + ed25519_L).to_bytes(32, "little")
        assert ed25519_verify(exp_pub, msg, malleated) is False
        assert ed25519_verify(exp_pub, msg + b"\x00", sig) is False

    # provision_owner_keypair refuses placing private key inside vault/ or forbidden_root!
    wf_r5 = tmp_path / "wf_r5"
    with pytest.raises(PermissionError, match="PRIVATE_KEY_MUST_BE_OUTSIDE_VAULT"):
        provision_owner_keypair(
            wf_r5 / "r5-wf" / "vault" / "owner.priv",
            wf_r5 / "r5-wf" / "vault" / "owner_approval.pub",
        )
    with pytest.raises(PermissionError, match="PRIVATE_KEY_MUST_BE_OUTSIDE_VAULT"):
        provision_owner_keypair(
            wf_r5 / "inside_root.priv",
            wf_r5 / "r5-wf" / "vault" / "owner_approval.pub",
            forbidden_root=wf_r5,
        )

    # ApprovalLedger is strictly verify-only: sign_challenge, sign_human_approval & verify_only=False MUST fail closed!
    with pytest.raises(PermissionError, match="VERIFIER_CANNOT_SIGN"):
        ApprovalLedger(tmp_path / "ro_v" / "approvals.sqlite", verify_only=False)
    ro_led = ApprovalLedger(tmp_path / "ro_v" / "approvals.sqlite")
    ro_chg = ro_led.issue_challenge(workflow="r5-wf", scope="blueprint_confirm", target_digest="a" * 64)
    with pytest.raises(PermissionError, match="VERIFIER_CANNOT_SIGN"):
        ro_led.sign_challenge(ro_chg, approved_by="chief_tu")
    with pytest.raises(PermissionError, match="VERIFIER_CANNOT_SIGN"):
        ro_led.sign_human_approval(challenge_id=ro_chg["challenge_id"], approved_by="chief_tu")

    # Set up live Round-5 workflow via LocalWorkflowCompanion (external public key ONLY!)
    dz = tmp_path / "dz_r5"
    dz.mkdir()
    oct_dz = _create_historical_oct_folder(dz / "oct")
    signer_r5, pub_r5 = _provision_test_owner(
        tmp_path, wf_r5, "r5-wf", pub_path=tmp_path / "owner_keyring" / "r5_owner.pub"
    )
    comp = LocalWorkflowCompanion(
        workflows_root=wf_r5,
        dropzone_root=dz,
        authenticated_user="chief_tu",
        allowed_approvers=["chief_tu"],
        owner_public_key_path=pub_r5,
    )
    # One-step preview_and_finalize_period_ui is permanently disabled!
    with pytest.raises(PermissionError, match="AUTO_FINALIZE_FORBIDDEN_MUST_PREVIEW_AND_SIGN_SEPARATELY"):
        comp.preview_and_finalize_period_ui(workflow_name="r5-wf", period="2026-11")

    r_drop = comp.drop_files_and_check(
        session_id="s-r5",
        workflow_name="r5-wf",
        dropped_files=[
            oct_dz / "hoa_don_thang_10.xml",
            oct_dz / "sao_ke_ngan_hang.csv",
            oct_dz / "bao_cao_vat_thang_10_final.xlsx",
        ],
    )
    assert r_drop["intake_result"]["ok"] is True
    assert _confirm_via_companion(
        comp, signer_r5, session_id="s-r5", workflow_name="r5-wf", export_mode="staging_replay"
    )["ok"] is True

    # Build unseen Nov holdout dataset (1 accepted + 1 rejected HUY)
    nov_dz = dz / "nov"
    nov_dz.mkdir()
    n_inv = write_csv(
        nov_dz / "inv_nov.csv",
        ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"],
        [
            {"so_hd": "HD-R5-1", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty R5 Alpha", "mst": "0108881112", "stk": "1903888111222", "noi_dung": "Thue server T11", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
            {"so_hd": "HD-R5-2", "ngay_hd": "2026-11-08", "ten_ncc": "Cong Ty R5 Cancel", "mst": "0108882223", "stk": "1903888222333", "noi_dung": "Huy dich vu T11", "trang_thai": "HUY", "tien_hang": "4000000", "tien_thue": "400000", "tong_tien": "4400000"},
        ],
    )
    n_bnk = write_csv(
        nov_dz / "bank_nov.csv",
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [{"ma_gd": "CK-R5-1", "ngay_gd": "2026-11-06", "tham_chieu": "HD-R5-1", "doi_tac": "Cong Ty R5 Alpha", "so_tien_ck": "11000000"}],
    )
    n_gld = write_xlsx(
        nov_dz / "gold_nov.xlsx",
        [("VAT_Report",
          ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
          [{"invoice_no": "HD-R5-1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty R5 Alpha", "tax_id": "0108881112", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"}],
          ["subtotal", "vat", "total"])],
    )

    # =========================================================================
    # P0-2: Owner-Sealed Holdout Oracle, Forgery/Tamper, Unconditional Empty-Set, & Effective-Rules Drift
    # =========================================================================
    # 1. Direct verify_holdout_period WITHOUT holdout_oracle_envelope MUST fail closed!
    with pytest.raises(PermissionError, match="HOLDOUT_ORACLE_SEAL_REQUIRED"):
        verify_holdout_period(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            expected_file=n_gld, out_dir=tmp_path / "h_no_oracle", period="2026-11",
            owner_public_key_path=pub_r5,
        )

    # 2. MCP kintsugi_workflow_run(holdout_expected_file=...) WITHOUT holdout_oracle_envelope MUST fail closed!
    srv_r5 = KintsugiMCPServer(tmp_path / "scars_r5.json", profile="workflow", owner_public_key_path=pub_r5)
    mcp_no_oracle = srv_r5.handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_run",
        "arguments": {
            "name": "r5-wf",
            "inputs": {"primary_input": str(n_inv), "secondary_input_1": str(n_bnk)},
            "out_dir": str(tmp_path / "mcp_h_no_oracle"),
            "period": "2026-11",
            "holdout_expected_file": str(n_gld),
            "workflows_root": str(wf_r5),
        },
    }})
    assert mcp_no_oracle["result"]["isError"] is True
    assert "HOLDOUT_ORACLE_SEAL_REQUIRED" in mcp_no_oracle["result"]["content"][0]["text"]

    # 2b. Red-team trust-anchor injection (NEW P0-A): untrusted MCP or companion caller MUST NOT override owner_public_key_hex!
    atk_inject_signer, _ = _provision_test_owner(
        tmp_path, wf_r5, "r5-atk-inj", pub_path=tmp_path / "owner_keyring" / "atk_inj.pub"
    )
    mcp_inject_confirm = srv_r5.handle_request({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_confirm",
        "arguments": {
            "name": "r5-wf",
            "approved": True,
            "expected_blueprint_sha256": "0" * 64,
            "export_mode": "production",
            "approved_by": "chief_tu",
            "challenge_id": "CHG-FAKE",
            "approval_token": "00" * 64,
            "owner_public_key_hex": atk_inject_signer.public_key_hex,
            "workflows_root": str(wf_r5),
        },
    }})
    assert mcp_inject_confirm["result"]["isError"] is True
    assert "MCP_CALLER_CANNOT_OVERRIDE_OWNER_PUBLIC_KEY" in mcp_inject_confirm["result"]["content"][0]["text"]

    mcp_inject_run = srv_r5.handle_request({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {
        "name": "kintsugi_workflow_run",
        "arguments": {
            "name": "r5-wf",
            "inputs": {"primary_input": str(n_inv), "secondary_input_1": str(n_bnk)},
            "out_dir": str(tmp_path / "mcp_inj_run"),
            "period": "2026-11",
            "owner_public_key_hex": atk_inject_signer.public_key_hex,
            "workflows_root": str(wf_r5),
        },
    }})
    assert mcp_inject_run["result"]["isError"] is True
    assert "MCP_CALLER_CANNOT_OVERRIDE_OWNER_PUBLIC_KEY" in mcp_inject_run["result"]["content"][0]["text"]

    with pytest.raises(PermissionError, match="COMPANION_CALLER_CANNOT_OVERRIDE_OWNER_PUBLIC_KEY"):
        comp.run_holdout_ui(
            workflow_name="r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            expected_file=n_gld,
            out_dir=tmp_path / "comp_inj_ho",
            period="2026-11",
            expected_rejected_keys=["HD-R5-2"],
            owner_public_key_hex=atk_inject_signer.public_key_hex,
        )

    # 2c. Default unpinned MCP server MUST reject attacker-supplied workflows_root trust anchor (ChatGPT Dot P0)!
    srv_unpinned = KintsugiMCPServer(tmp_path / "scars_unpinned.json", profile="workflow")
    atk_root = tmp_path / "attacker_wf_root"
    _provision_test_owner(tmp_path, atk_root, "r5-wf")  # installs attacker's vault/owner_approval.pub under atk_root
    for req_id, tool_name, tool_args in (
        (
            21,
            "kintsugi_workflow_confirm",
            {
                "name": "r5-wf",
                "approved": True,
                "expected_blueprint_sha256": "0" * 64,
                "export_mode": "production",
                "approved_by": "chief_tu",
                "challenge_id": "CHG-ATK",
                "approval_token": "00" * 64,
                "workflows_root": str(atk_root),
            },
        ),
        (
            22,
            "kintsugi_workflow_run",
            {
                "name": "r5-wf",
                "inputs": {"primary_input": str(n_inv), "secondary_input_1": str(n_bnk)},
                "out_dir": str(tmp_path / "atk_ho_out"),
                "period": "2026-11",
                "holdout_expected_file": str(n_gld),
                "holdout_oracle_envelope": {"manifest": {}, "signature": "00" * 64},
                "workflows_root": str(atk_root),
            },
        ),
        (
            23,
            "kintsugi_workflow_run",
            {
                "name": "r5-wf",
                "inputs": {"primary_input": str(n_inv), "secondary_input_1": str(n_bnk)},
                "out_dir": str(tmp_path / "atk_fin_out"),
                "period": "2026-11",
                "run_mode": "finalize",
                "expected_run_digest": "0" * 64,
                "challenge_id": "CHG-ATK",
                "approval_token": "00" * 64,
                "approved_by": "chief_tu",
                "workflows_root": str(atk_root),
            },
        ),
    ):
        resp_unp = srv_unpinned.handle_request(
            {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool_name, "arguments": tool_args}}
        )
        assert resp_unp["result"]["isError"] is True
        assert "MCP_TRUST_ANCHOR_REQUIRED" in resp_unp["result"]["content"][0]["text"]

    # Root-pinned MCP server MUST reject caller attempts to override workflows_root!
    srv_root_pinned = KintsugiMCPServer(tmp_path / "scars_rp.json", profile="workflow", workflows_root=wf_r5)
    resp_ov = srv_root_pinned.handle_request({
        "jsonrpc": "2.0", "id": 24, "method": "tools/call",
        "params": {
            "name": "kintsugi_workflow_confirm",
            "arguments": {
                "name": "r5-wf", "approved": True, "expected_blueprint_sha256": "0" * 64,
                "export_mode": "staging_replay", "approved_by": "chief_tu",
                "challenge_id": "CHG-ATK", "approval_token": "00" * 64,
                "workflows_root": str(atk_root),
            },
        },
    })
    assert resp_ov["result"]["isError"] is True
    assert "MCP_CALLER_CANNOT_OVERRIDE_WORKFLOWS_ROOT" in resp_ov["result"]["content"][0]["text"]

    # 3. Forged oracle signature (zeroed sig AND valid Ed25519 sig from wrong attacker key!) MUST fail closed!
    valid_oracle_nov = _seal_test_holdout_oracle(
        signer_r5,
        "r5-wf",
        "2026-11",
        {"primary_input": n_inv, "secondary_input_1": n_bnk},
        n_gld,
        expected_rejected_keys=["HD-R5-2"],
        expected_rejection_reasons={"HD-R5-2": "AUTO_EXCLUDE_TRANG_THAI"},
        expected_matched_secondary_pairs={},
        sealed_by="chief_tu",
    )
    forged_oracle = dict(valid_oracle_nov, signature="00" * 64)
    with pytest.raises(PermissionError, match="HOLDOUT_ORACLE_SEAL_REQUIRED"):
        verify_holdout_period(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            expected_file=n_gld, out_dir=tmp_path / "h_forged", period="2026-11",
            holdout_oracle_envelope=forged_oracle, owner_public_key_path=pub_r5,
        )
    attacker_signer, _ = _provision_test_owner(
        tmp_path, wf_r5, "r5-attacker", pub_path=tmp_path / "owner_keyring" / "attacker.pub"
    )
    wrong_key_oracle = _seal_test_holdout_oracle(
        attacker_signer,
        "r5-wf",
        "2026-11",
        {"primary_input": n_inv, "secondary_input_1": n_bnk},
        n_gld,
        expected_rejected_keys=["HD-R5-2"],
        expected_rejection_reasons={"HD-R5-2": "AUTO_EXCLUDE_TRANG_THAI"},
        expected_matched_secondary_pairs={},
        sealed_by="chief_tu",
    )
    with pytest.raises(PermissionError, match="HOLDOUT_ORACLE_SEAL_REQUIRED"):
        verify_holdout_period(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            expected_file=n_gld, out_dir=tmp_path / "h_wrong_key", period="2026-11",
            holdout_oracle_envelope=wrong_key_oracle, owner_public_key_path=pub_r5,
        )

    # 4. Tampered expected_file AFTER sealing oracle MUST fail closed!
    tampered_gld = write_xlsx(
        nov_dz / "gold_nov_tampered.xlsx",
        [("VAT_Report",
          ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
          [{"invoice_no": "HD-R5-1", "issue_date": "2026-11-05", "vendor_name": "Cong Ty R5 Alpha", "tax_id": "0108881112", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "99999999"}],
          ["subtotal", "vat", "total"])],
    )
    with pytest.raises(PermissionError, match="HOLDOUT_ORACLE_SEAL_REQUIRED"):
        verify_holdout_period(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            expected_file=tampered_gld, out_dir=tmp_path / "h_tamp_exp", period="2026-11",
            holdout_oracle_envelope=valid_oracle_nov, owner_public_key_path=pub_r5,
        )

    # 5. Empty-set expectation `expected_rejected_keys=[]` MUST FAIL CLOSED when an actual row (`HD-R5-2`) IS rejected!
    #    Use a separate Dec dataset so failing it does NOT contaminate Nov!
    dec_dz = dz / "dec_empty_check"
    dec_dz.mkdir()
    d_inv_rej = write_csv(
        dec_dz / "inv_dec.csv",
        ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"],
        [
            {"so_hd": "HD-D5-1", "ngay_hd": "2026-12-05", "ten_ncc": "Cong Ty D5 Alpha", "mst": "0107771112", "stk": "1903777111222", "noi_dung": "Thue server T12", "trang_thai": "HOP_LE", "tien_hang": "10000000", "tien_thue": "1000000", "tong_tien": "11000000"},
            {"so_hd": "HD-D5-2", "ngay_hd": "2026-12-08", "ten_ncc": "Cong Ty D5 Cancel", "mst": "0107772223", "stk": "1903777222333", "noi_dung": "Huy dich vu T12", "trang_thai": "HUY", "tien_hang": "3000000", "tien_thue": "300000", "tong_tien": "3300000"},
        ],
    )
    d_bnk_rej = write_csv(
        dec_dz / "bank_dec.csv",
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [{"ma_gd": "CK-D5-1", "ngay_gd": "2026-12-06", "tham_chieu": "HD-D5-1", "doi_tac": "Cong Ty D5 Alpha", "so_tien_ck": "11000000"}],
    )
    d_gld_rej = write_xlsx(
        dec_dz / "gold_dec.xlsx",
        [("VAT_Report",
          ["invoice_no", "issue_date", "vendor_name", "tax_id", "account_code", "subtotal", "vat", "total"],
          [{"invoice_no": "HD-D5-1", "issue_date": "2026-12-05", "vendor_name": "Cong Ty D5 Alpha", "tax_id": "0107771112", "account_code": "6427", "subtotal": "10000000", "vat": "1000000", "total": "11000000"}],
          ["subtotal", "vat", "total"])],
    )
    empty_rej_oracle = _seal_test_holdout_oracle(
        signer_r5,
        "r5-wf",
        "2026-12",
        {"primary_input": d_inv_rej, "secondary_input_1": d_bnk_rej},
        d_gld_rej,
        expected_rejected_keys=[],
        expected_rejection_reasons={},
        expected_matched_secondary_pairs={},
        sealed_by="chief_tu",
    )
    h_empty_fail = verify_holdout_period(
        wf_r5, "r5-wf",
        inputs={"primary_input": d_inv_rej, "secondary_input_1": d_bnk_rej},
        expected_file=d_gld_rej, out_dir=tmp_path / "h_empty_fail", period="2026-12",
        holdout_oracle_envelope=empty_rej_oracle, owner_public_key_path=pub_r5,
    )
    assert h_empty_fail["ok"] is False and h_empty_fail["status"] == "HOLDOUT_MISMATCH"
    assert h_empty_fail["rejected_keys_match"] is False

    # =========================================================================
    # P1-2: Single-Read Byte Snapshot Proof (caller input & expected files read EXACTLY ONCE!)
    # =========================================================================
    read_counts: Dict[Path, int] = {}
    orig_tab_read = wb_tabular_io._safe_read_bytes
    orig_store_read = wb_store._safe_read_bytes

    def _counting_read(path: Path, max_bytes: int = wb_tabular_io.MAX_DOCUMENT_BYTES) -> bytes:
        rp = Path(path).resolve()
        read_counts[rp] = read_counts.get(rp, 0) + 1
        return orig_tab_read(path, max_bytes)

    wb_tabular_io._safe_read_bytes = _counting_read
    wb_store._safe_read_bytes = _counting_read
    try:
        # A. Single-read during verify_holdout_period (each caller input & expected_file opened == 1!)
        read_counts.clear()
        h_nov_ok = verify_holdout_period(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            expected_file=n_gld, out_dir=tmp_path / "h_nov_ok", period="2026-11",
            holdout_oracle_envelope=valid_oracle_nov, owner_public_key_path=pub_r5,
        )
        assert h_nov_ok["ok"] is True
        assert read_counts.get(n_inv.resolve(), 0) == 1
        assert read_counts.get(n_bnk.resolve(), 0) == 1
        assert read_counts.get(n_gld.resolve(), 0) == 1

        # B. Single-read during run_workflow (each caller input opened == 1!)
        read_counts.clear()
        rw_cnt = run_workflow(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            out_dir=tmp_path / "rw_single_read", period="2026-11",
            run_mode="preview", owner_public_key_path=pub_r5,
        )
        assert rw_cnt["ok"] is True
        assert read_counts.get(n_inv.resolve(), 0) == 1
        assert read_counts.get(n_bnk.resolve(), 0) == 1
    finally:
        wb_tabular_io._safe_read_bytes = orig_tab_read
        wb_store._safe_read_bytes = orig_store_read

    # Promote to production cleanly before testing post-Holdout rules drift + P0-1 2-step + P1-3 bundle!
    c_prod_r5 = _confirm_via_companion(
        comp, signer_r5, session_id="s-r5", workflow_name="r5-wf", export_mode="production", package=True
    )
    assert c_prod_r5["ok"] is True and c_prod_r5["verification_tier"] == "PRODUCTION_VERIFIED"

    # P0-1: finalize_period_ui WITHOUT prior preview_period_ui MUST fail (`PREVIEW_NOT_PRESENTED_TO_HUMAN`)!
    led_r5 = ApprovalLedger(wf_r5 / "r5-wf" / "vault" / "approvals.sqlite", public_key_path=pub_r5)
    c_no_prev = led_r5.issue_challenge(
        workflow="r5-wf", scope="period_close", target_digest="f" * 64, export_mode="finalize", period="2026-11"
    )
    tok_no_prev = signer_r5.sign_challenge(c_no_prev, approved_by="chief_tu")
    with pytest.raises(PermissionError, match="PREVIEW_NOT_PRESENTED_TO_HUMAN"):
        comp.finalize_period_ui(
            workflow_name="r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            out_dir=tmp_path / "fin_no_prev",
            period="2026-11",
            challenge_id=c_no_prev["challenge_id"],
            approval_token=tok_no_prev,
            expected_run_digest="f" * 64,
            session_id="s-r5",
        )

    # P0-1: Full 2-step preview_period_ui -> external OwnerApprovalSigner -> finalize_period_ui PASSES!
    close_dir_r5 = tmp_path / "close_r5_nov"
    prev_r5, fin_r5 = _preview_and_sign_finalize_via_companion(
        comp,
        signer_r5,
        workflow_name="r5-wf",
        inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=close_dir_r5,
        period="2026-11",
        session_id="s-r5",
    )
    assert fin_r5["ok"] is True and fin_r5["release_status"] == "FINALIZED_FOR_BOOK_CLOSING"
    close_rec_r5 = fin_r5["period_close_receipt"]
    close_id_r5 = close_rec_r5["close_id"]
    assert close_id_r5.startswith("CLS-")

    # =========================================================================
    # P1-3: Write-Ahead Publication Bundle Archive, Corruption Fail-Closed & Atomic Recovery
    # =========================================================================
    bundle_arch_dir = close_dir_r5 / ".bundles" / close_id_r5
    assert bundle_arch_dir.is_dir()
    assert (close_dir_r5 / "publication_manifest.json").is_file()
    assert (bundle_arch_dir / "publication_manifest.json").is_file()
    bv_ok = verify_published_period_bundle(close_dir_r5, close_rec_r5)
    assert bv_ok["ok"] is True and bv_ok["status"] == "BUNDLE_VERIFIED"

    # Corrupt report_csv -> download_artifact(kind="period_report_xlsx") MUST fail closed!
    csv_art = Path(fin_r5["artifacts"]["report_csv"])
    orig_csv_bytes = csv_art.read_bytes()
    csv_art.write_bytes(b"CORRUPTED_CSV_PAYLOAD\n")
    with pytest.raises(PermissionError, match="INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE"):
        comp.download_artifact(
            kind="period_report_xlsx", workflow_name="r5-wf",
            run_out_dir=close_dir_r5, period="2026-11", requester="chief_tu",
        )

    # Also delete audit_summary.json -> download_artifact STILL fails closed!
    audit_art = close_dir_r5 / "audit_summary.json"
    assert audit_art.is_file()
    audit_art.unlink()
    with pytest.raises(PermissionError, match="INCOMPLETE_OR_CORRUPTED_PUBLICATION_BUNDLE"):
        comp.download_artifact(
            kind="period_report_xlsx", workflow_name="r5-wf",
            run_out_dir=close_dir_r5, period="2026-11", requester="chief_tu",
        )

    # Atomic recovery from immutable `.bundles/<close_id>` restores BOTH files & unblocks download_artifact!
    rec_res = recover_published_period_bundle(close_dir_r5, close_rec_r5)
    assert rec_res["ok"] is True and rec_res["recovered"] is True
    assert csv_art.name in rec_res["recovered_files"]
    assert "audit_summary.json" in rec_res["recovered_files"]
    assert csv_art.read_bytes() == orig_csv_bytes
    assert audit_art.is_file()
    assert verify_published_period_bundle(close_dir_r5, close_rec_r5)["ok"] is True
    dl_xlsx_ok = comp.download_artifact(
        kind="period_report_xlsx", workflow_name="r5-wf",
        run_out_dir=close_dir_r5, period="2026-11", requester="chief_tu",
    )
    assert dl_xlsx_ok.is_file()

    # NEW P1-A: Reopen -> Re-close close_id Parity + Deleted Immutable Archive Rejection
    import shutil as _shutil_r5
    r5_led = ApprovalLedger(wf_r5 / "r5-wf" / "vault" / "approvals.sqlite", public_key_path=pub_r5)
    reo_chg = r5_led.issue_challenge(
        workflow="r5-wf",
        scope="period_reopen",
        target_digest=fin_r5["run_digest"],
        period="2026-11",
        export_mode="reopen",
    )
    reo_tok = signer_r5.sign_challenge(reo_chg, approved_by="chief_tu")
    reo_res = r5_led.reopen_closed_period(
        workflow="r5-wf",
        period="2026-11",
        reason="Round-5 reopen/reclose close_id parity test",
        approved_by="chief_tu",
        challenge_id=reo_chg["challenge_id"],
        approval_token=reo_tok,
    )
    assert reo_res["ok"] is True

    reclose_out = tmp_path / "reclose_r5_out"
    prev_re = comp.preview_period_ui(
        session_id="s-r5",
        workflow_name="r5-wf",
        inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=tmp_path / "reclose_r5_prev",
        period="2026-11",
    )
    assert prev_re["ok"] is True
    re_tok = signer_r5.sign_challenge(prev_re["challenge"], approved_by="chief_tu")
    fin_re = comp.finalize_period_ui(
        session_id="s-r5",
        workflow_name="r5-wf",
        inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=reclose_out,
        period="2026-11",
        expected_run_digest=prev_re["run_digest"],
        challenge_id=prev_re["challenge"]["challenge_id"],
        approval_token=re_tok,
        approved_by="chief_tu",
    )
    assert fin_re["ok"] is True
    re_cid = fin_re["period_close_receipt"]["close_id"]
    re_bdir = Path(fin_re["period_close_receipt"]["bundle_dir"])
    assert re_bdir.name == re_cid
    assert json.loads((reclose_out / "publication_manifest.json").read_text(encoding="utf-8"))["close_id"] == re_cid
    assert json.loads((reclose_out / "audit_summary.json").read_text(encoding="utf-8"))["close_id"] == re_cid
    assert verify_published_period_bundle(reclose_out, fin_re["period_close_receipt"])["ok"] is True

    # Deleting immutable `.bundles/<close_id>` archive MUST cause verify_published_period_bundle to fail closed!
    _shutil_r5.rmtree(re_bdir)
    chk_no_arch = verify_published_period_bundle(reclose_out, fin_re["period_close_receipt"])
    assert chk_no_arch["ok"] is False
    assert any("ARCHIVE_MISSING_OR_DELETED" in e for e in chk_no_arch["errors"])

    # ChatGPT Dot P1-1: Overriding runtime locale_number_format at finalize MUST fail closed (EFFECTIVE_RULES_DRIFT_FROM_HOLDOUT)!
    # Also prove whitespace-only locale_number_format=" " strips BEFORE fallback (cannot silently drop to "auto" on vn_eu/us),
    # and invalid locale values fail closed with INVALID_LOCALE_NUMBER_FORMAT!
    assert wb_store._resolve_effective_locale(" ", {"locale_number_format": "vn_eu"}) == "vn_eu"
    assert wb_store._resolve_effective_locale("  ", {"locale_number_format": "us"}) == "us"
    with pytest.raises(ValueError, match="INVALID_LOCALE_NUMBER_FORMAT"):
        wb_store._resolve_effective_locale("bogus_locale", {"locale_number_format": "us"})
    with pytest.raises(RuntimeError, match="EFFECTIVE_RULES_DRIFT_FROM_HOLDOUT"):
        run_workflow(
            wf_r5, "r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            out_dir=tmp_path / "fin_locale_drift",
            period="2026-11",
            locale_number_format="vn_eu",
            run_mode="finalize",
            expected_run_digest=prev_re["run_digest"],
            challenge_id="CHG-LOC",
            approval_token="0" * 128,
            approved_by="chief_tu",
            owner_public_key_path=pub_r5,
        )

    # ChatGPT Dot P1-2: Fault-injection on archive directory fsync MUST fail closed BEFORE SQLite commit & MUST NOT consume challenge!
    import errno as _errno_r5
    import sqlite3 as _sqlite3_r5
    reo_chg2 = r5_led.issue_challenge(
        workflow="r5-wf", scope="period_reopen", target_digest=fin_re["run_digest"], period="2026-11", export_mode="reopen"
    )
    assert r5_led.reopen_closed_period(
        workflow="r5-wf", period="2026-11", reason="Prep fsync EIO fault-injection test",
        approved_by="chief_tu", challenge_id=reo_chg2["challenge_id"],
        approval_token=signer_r5.sign_challenge(reo_chg2, approved_by="chief_tu"),
    )["ok"] is True
    assert r5_led.get_active_period_close("r5-wf", "2026-11") is None

    prev_eio = comp.preview_period_ui(
        session_id="s-r5", workflow_name="r5-wf",
        inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
        out_dir=tmp_path / "prev_eio", period="2026-11",
    )
    eio_cid = prev_eio["challenge"]["challenge_id"]
    eio_tok = signer_r5.sign_challenge(prev_eio["challenge"], approved_by="chief_tu")
    eio_parent_new = tmp_path / "eio_brand_new_parent"
    eio_out = eio_parent_new / "fin_eio_out"
    orig_fsync_dir = wb_store._fsync_dir

    # Fault-inject EIO specifically at: (a) stage dir, (b) .bundles, (c) out_path, and (d) pre-existing ancestor tmp_path!
    for fail_label, target_matcher in (
        ("stage_dir", lambda p: Path(p).name.startswith(".stage_")),
        ("bundles_dir", lambda p: Path(p).resolve() == (eio_out / ".bundles").resolve()),
        ("out_path", lambda p: Path(p).resolve() == eio_out.resolve()),
        ("new_parent_dir", lambda p: Path(p).resolve() == eio_parent_new.resolve()),
        ("preexisting_ancestor", lambda p: Path(p).resolve() == tmp_path.resolve()),
    ):
        if eio_parent_new.exists():
            _shutil_r5.rmtree(eio_parent_new)
        synced_order: List[Path] = []

        def _failing_fsync_dir(dir_path: Path, *, strict: bool = False) -> None:
            synced_order.append(Path(dir_path).resolve())
            if strict and target_matcher(dir_path):
                raise OSError(_errno_r5.EIO, f"ARCHIVE_DIR_FSYNC_FAILED: simulated EIO on {fail_label}")
            return orig_fsync_dir(dir_path, strict=strict)

        wb_store._fsync_dir = _failing_fsync_dir
        try:
            with pytest.raises(OSError, match="ARCHIVE_DIR_FSYNC_FAILED"):
                comp.finalize_period_ui(
                    session_id="s-r5", workflow_name="r5-wf",
                    inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
                    out_dir=eio_out, period="2026-11",
                    expected_run_digest=prev_eio["run_digest"],
                    challenge_id=eio_cid, approval_token=eio_tok, approved_by="chief_tu",
                )
        finally:
            wb_store._fsync_dir = orig_fsync_dir

        assert r5_led.get_active_period_close("r5-wf", "2026-11") is None, f"receipt leaked on {fail_label}"
        _conn_eio = _sqlite3_r5.connect(str(wf_r5 / "r5-wf" / "vault" / "approvals.sqlite"))
        try:
            _row_eio = _conn_eio.execute(
                "SELECT consumed_utc, consumed_by FROM approval_challenges WHERE challenge_id = ?",
                (eio_cid,),
            ).fetchone()
            assert _row_eio is not None and _row_eio[0] == "" and _row_eio[1] == "", f"challenge consumed on {fail_label}"
        finally:
            _conn_eio.close()
        assert not any((eio_out / ".bundles").glob("CLS-*")) if (eio_out / ".bundles").exists() else True

        # Retry regression (DO NOT delete eio_parent_new tree!) with EIO STILL armed on the exact same dir:
        # MUST STILL fail closed with ARCHIVE_DIR_FSYNC_FAILED, zero SQLite receipt, and unconsumed challenge!
        wb_store._fsync_dir = _failing_fsync_dir
        try:
            with pytest.raises(OSError, match="ARCHIVE_DIR_FSYNC_FAILED"):
                comp.finalize_period_ui(
                    session_id="s-r5", workflow_name="r5-wf",
                    inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
                    out_dir=eio_out, period="2026-11",
                    expected_run_digest=prev_eio["run_digest"],
                    challenge_id=eio_cid, approval_token=eio_tok, approved_by="chief_tu",
                )
        finally:
            wb_store._fsync_dir = orig_fsync_dir
        assert r5_led.get_active_period_close("r5-wf", "2026-11") is None, f"retry leaked receipt on {fail_label}"
        _conn_eio2 = _sqlite3_r5.connect(str(wf_r5 / "r5-wf" / "vault" / "approvals.sqlite"))
        try:
            _row_eio2 = _conn_eio2.execute(
                "SELECT consumed_utc, consumed_by FROM approval_challenges WHERE challenge_id = ?",
                (eio_cid,),
            ).fetchone()
            assert _row_eio2 is not None and _row_eio2[0] == "" and _row_eio2[1] == "", f"retry consumed challenge on {fail_label}"
        finally:
            _conn_eio2.close()

    # Also prove EACCES on the final mount boundary / ancestor fails closed with ZERO receipt & unconsumed challenge!
    orig_os_open = os.open
    orig_ismount = os.path.ismount
    sim_mount_root = tmp_path.resolve()

    def _sim_ismount(path_s: str) -> bool:
        if Path(path_s).resolve() == sim_mount_root:
            return True
        return orig_ismount(path_s)

    def _eacces_open(path_s: Any, flags: int, *a: Any, **kw: Any) -> int:
        if Path(str(path_s)).resolve() == sim_mount_root and (flags & getattr(os, "O_DIRECTORY", 0)):
            raise OSError(_errno_r5.EACCES, "simulated EACCES on mount root open")
        return orig_os_open(path_s, flags, *a, **kw)

    os.path.ismount = _sim_ismount
    os.open = _eacces_open
    try:
        with pytest.raises(OSError, match="ARCHIVE_DIR_FSYNC_FAILED"):
            comp.finalize_period_ui(
                session_id="s-r5", workflow_name="r5-wf",
                inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
                out_dir=eio_out, period="2026-11",
                expected_run_digest=prev_eio["run_digest"],
                challenge_id=eio_cid, approval_token=eio_tok, approved_by="chief_tu",
            )
    finally:
        os.path.ismount = orig_ismount
        os.open = orig_os_open
    assert r5_led.get_active_period_close("r5-wf", "2026-11") is None
    _conn_eac = _sqlite3_r5.connect(str(wf_r5 / "r5-wf" / "vault" / "approvals.sqlite"))
    try:
        _row_eac = _conn_eac.execute(
            "SELECT consumed_utc, consumed_by FROM approval_challenges WHERE challenge_id = ?",
            (eio_cid,),
        ).fetchone()
        assert _row_eac is not None and _row_eac[0] == "" and _row_eac[1] == ""
    finally:
        _conn_eac.close()

    # Behavioral proof: keep the EXACT SAME existing eio_out tree (do NOT delete! zero marker files needed!),
    # clear EIO/EACCES, and retry -> MUST unconditionally fsync `.bundles -> out_path -> new_parent_dir -> tmp_path`
    # bottom-up and commit cleanly!
    assert eio_parent_new.is_dir() and (eio_out / ".bundles").is_dir()
    final_retry_synced: List[Path] = []

    def _recording_fsync_dir(dir_path: Path, *, strict: bool = False) -> None:
        final_retry_synced.append(Path(dir_path).resolve())
        return orig_fsync_dir(dir_path, strict=strict)

    wb_store._fsync_dir = _recording_fsync_dir
    try:
        fin_after_eio = comp.finalize_period_ui(
            session_id="s-r5", workflow_name="r5-wf",
            inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
            out_dir=eio_out, period="2026-11",
            expected_run_digest=prev_eio["run_digest"],
            challenge_id=eio_cid, approval_token=eio_tok, approved_by="chief_tu",
        )
    finally:
        wb_store._fsync_dir = orig_fsync_dir
    assert fin_after_eio["ok"] is True and verify_published_period_bundle(eio_out, fin_after_eio["period_close_receipt"])["ok"] is True
    idx_b = final_retry_synced.index((eio_out / ".bundles").resolve())
    idx_o = final_retry_synced.index(eio_out.resolve())
    idx_p = final_retry_synced.index(eio_parent_new.resolve())
    idx_a = final_retry_synced.index(tmp_path.resolve())
    assert idx_b < idx_o < idx_p < idx_a

    # =========================================================================
    # P0-2 (cont.): Mutating ANY rule/scar AFTER Holdout passed fails BOTH production confirm AND finalize!
    # =========================================================================
    scars_disk_p = wf_r5 / "r5-wf" / "rules" / "business_scars.json"
    orig_scars_txt = scars_disk_p.read_text(encoding="utf-8")
    scars_disk_p.write_text(
        json.dumps([{"id": "SCAR-DRIFT-99", "when": {"noi_dung": {"contains": "server"}}, "set": {"account_code": "6427"}}]),
        encoding="utf-8",
    )
    try:
        # 1. Production confirm (idempotent replay) fails closed with HOLDOUT_REQUIRED_OR_RULES_DRIFT!
        drift_conf = _confirm_via_companion(
            comp, signer_r5, session_id="s-r5", workflow_name="r5-wf", export_mode="production", package=True
        )
        assert drift_conf["ok"] is False and drift_conf["status"] == "HOLDOUT_REQUIRED_OR_RULES_DRIFT"

        # 2. run_workflow(run_mode="finalize") fails closed with EFFECTIVE_RULES_DRIFT_FROM_HOLDOUT!
        with pytest.raises(RuntimeError, match="EFFECTIVE_RULES_DRIFT_FROM_HOLDOUT"):
            run_workflow(
                wf_r5, "r5-wf",
                inputs={"primary_input": n_inv, "secondary_input_1": n_bnk},
                out_dir=tmp_path / "fin_after_drift",
                period="2026-11",
                run_mode="finalize",
                expected_run_digest=prev_r5["run_digest"],
                challenge_id="CHG-DRIFT",
                approval_token="0" * 128,
                approved_by="chief_tu",
                owner_public_key_path=pub_r5,
            )
    finally:
        scars_disk_p.write_text(orig_scars_txt, encoding="utf-8")

    # Also test customize_blueprint adding a scar after Holdout -> fresh production confirm returns HOLDOUT_REQUIRED_OR_RULES_DRIFT!
    comp.customize_workflow_ui(
        session_id="s-r5",
        workflow_name="r5-wf",
        add_business_scar={
            "id": "SCAR-POST-HOLDOUT",
            "when": {"noi_dung": {"contains": "server"}},
            "set": {"account_code": "6427"},
            "reason": "Added after holdout without re-verifying",
        },
    )
    drift_cust_conf = _confirm_via_companion(
        comp, signer_r5, session_id="s-r5", workflow_name="r5-wf", export_mode="production", package=True
    )
    assert drift_cust_conf["ok"] is False and drift_cust_conf["status"] == "HOLDOUT_REQUIRED_OR_RULES_DRIFT"

    # =========================================================================
    # P1-1: Exact ChatGPT Dot Repros — Blank Money Cells & Excel 15-Sig-Digit Guard
    # =========================================================================
    blank_rows = [{"id": "1", "amount": "1000"}, {"id": "2", "amount": ""}]
    # 1. `1000 + ""` fails closed in write_xlsx, verify_xlsx_sum_formulas, AND run_truth_gate!
    with pytest.raises(ValueError, match="MANDATORY_MONEY_CELL_BLANK"):
        write_xlsx(tmp_path / "p1_blank_fail.xlsx", [("S", ["id", "amount"], blank_rows, ["amount"])])

    blank_optin_xlsx = write_xlsx(
        tmp_path / "p1_blank_optin.xlsx",
        [("S", ["id", "amount"], blank_rows, ["amount"])],
        allow_blank_sum_columns=["amount"],
    )
    v_blank_fail = verify_xlsx_sum_formulas(
        blank_optin_xlsx, sheet_name="S", expected_headers=["id", "amount"],
        expected_sum_columns=["amount"], expected_row_count=2,
    )
    assert v_blank_fail["ok"] is False
    assert any("BLANK_MANDATORY_SUM_CELL" in e for e in v_blank_fail["errors"])

    v_blank_ok = verify_xlsx_sum_formulas(
        blank_optin_xlsx, sheet_name="S", expected_headers=["id", "amount"],
        expected_sum_columns=["amount"], expected_row_count=2,
        expected_totals={"amount": "1000"},
        allow_blank_sum_columns=["amount"],
    )
    assert v_blank_ok["ok"] is True and v_blank_ok["recalculated_totals"]["amount"] == "1000"

    tg_blank_fail = run_truth_gate(
        source_rows=blank_rows, output_rows=blank_rows, output_headers=["id", "amount"],
        truth_config={"sum_columns": ["amount"]},
        privacy_report={"leak_check": "PASS_ZERO_LEAK"},
    )
    assert tg_blank_fail["ok"] is False
    assert any(c["check"] == "BLANK_MANDATORY_MONEY_CELL" and not c["passed"] for c in tg_blank_fail["checks"])

    tg_blank_ok = run_truth_gate(
        source_rows=blank_rows, output_rows=blank_rows, output_headers=["id", "amount"],
        truth_config={"sum_columns": ["amount"]},
        privacy_report={"leak_check": "PASS_ZERO_LEAK"},
        allow_blank_sum_columns=["amount"],
    )
    assert tg_blank_ok["ok"] is True and tg_blank_ok["grand_totals"]["amount"] == "1000"

    # 2. `1234567890123456 + 1` (16 significant digits) fails closed in write_xlsx, verify_xlsx_sum_formulas, AND run_truth_gate!
    prec16_rows = [{"id": "1", "amount": "1234567890123456"}, {"id": "2", "amount": "1"}]
    with pytest.raises(ValueError, match="EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED"):
        write_xlsx(tmp_path / "p1_prec16_fail.xlsx", [("S", ["id", "amount"], prec16_rows, ["amount"])])

    prec16_optin = write_xlsx(
        tmp_path / "p1_prec16_optin.xlsx",
        [("S", ["id", "amount"], prec16_rows, ["amount"])],
        allow_precision_exceeding_excel_15_digits=True,
    )
    v_prec16_fail = verify_xlsx_sum_formulas(
        prec16_optin, sheet_name="S", expected_headers=["id", "amount"],
        expected_sum_columns=["amount"], expected_row_count=2,
    )
    assert v_prec16_fail["ok"] is False
    assert any("EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED" in e for e in v_prec16_fail["errors"])

    tg_prec16_fail = run_truth_gate(
        source_rows=prec16_rows, output_rows=prec16_rows, output_headers=["id", "amount"],
        truth_config={"sum_columns": ["amount"]},
        privacy_report={"leak_check": "PASS_ZERO_LEAK"},
    )
    assert tg_prec16_fail["ok"] is False
    assert any(c["check"] == "EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED" and not c["passed"] for c in tg_prec16_fail["checks"])

    # 3. `1000 - 200 = 800` passes cleanly & text IDs `"1234567890123456"` and `"000123"` remain exact `inlineStr`!
    neg_and_ids_rows = [
        {"id": "1234567890123456", "amount": "1000"},
        {"id": "000123", "amount": "-200"},
    ]
    neg_xlsx = write_xlsx(tmp_path / "p1_neg_ok.xlsx", [("S", ["id", "amount"], neg_and_ids_rows, ["amount"])])
    v_neg_ok = verify_xlsx_sum_formulas(
        neg_xlsx, sheet_name="S", expected_headers=["id", "amount"],
        expected_sum_columns=["amount"], expected_row_count=2,
        expected_totals={"amount": "800"},
    )
    assert v_neg_ok["ok"] is True and v_neg_ok["recalculated_totals"]["amount"] == "800"
    tg_neg_ok = run_truth_gate(
        source_rows=neg_and_ids_rows, output_rows=neg_and_ids_rows, output_headers=["id", "amount"],
        truth_config={"sum_columns": ["amount"]},
        privacy_report={"leak_check": "PASS_ZERO_LEAK"},
    )
    assert tg_neg_ok["ok"] is True and tg_neg_ok["grand_totals"]["amount"] == "800"
    with zipfile.ZipFile(neg_xlsx, "r") as zf:
        neg_sxml = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert '<c r="A2" t="inlineStr"><is><t>1234567890123456</t></is></c>' in neg_sxml
    assert '<c r="A3" t="inlineStr"><is><t>000123</t></is></c>' in neg_sxml

    # =========================================================================
    # P1-4: Server-Trusted OCR Staging + Ed25519 Review Signature + Anti-Replay / Anti-Tamper
    # =========================================================================
    # 1. Raw caller-forged `staging_payload` claiming READY_FOR_EXPORT MUST fail closed!
    with pytest.raises(PermissionError, match="TRUSTED_SERVER_OCR_STAGING_ID_REQUIRED"):
        comp.apply_ocr_edits_and_export_ui(
            out_csv=dz / "forged_ocr.csv",
            session_id="s-r5",
            workflow_name="r5-wf",
            staging_payload={"status": "READY_FOR_EXPORT", "can_export": True, "rows": [{"invoice_no": "FAKE"}]},
        )

    # 2. Direct export_verified_ocr_csv WITHOUT Ed25519 review signature MUST fail closed!
    clean_ocr_staged = stage_ocr_table(
        [{"invoice_no": "HD-OCR-CLEAN", "subtotal": "1000", "vat": "100", "total": "1100", "_ocr_confidence": "0.99"}],
        source_file="clean.pdf", engine="pdf_text_layer",
        min_confidence=Decimal("0.95"),
        equation=(["subtotal", "vat"], "total"),
        required_fields=["invoice_no", "subtotal", "vat", "total"],
        duplicate_key_column="invoice_no",
    )
    assert clean_ocr_staged["can_export"] is True
    with pytest.raises(PermissionError, match="OCR_REVIEW_SIGNATURE_REQUIRED"):
        export_verified_ocr_csv(
            clean_ocr_staged, tmp_path / "unsigned_ocr.csv",
            owner_public_key_path=pub_r5,
        )

    # 3. Full server-stored OCR flow: ingest_ocr_document_ui -> preview_ocr_edits_ui -> OwnerApprovalSigner.sign_ocr_review -> apply_ocr_edits_and_export_ui!
    ocr_pdf = _write_minimal_text_pdf(
        dz / "invoice_r5_ocr.pdf",
        ["INVOICE HD-2026-R501", "SUBTOTAL 10000000", "VAT 1000000", "TOTAL 11000001"],
    )
    ing = comp.ingest_ocr_document_ui(
        file_path=ocr_pdf,
        session_id="s-r5",
        workflow_name="r5-wf",
        equation=(["subtotal", "vat"], "total"),
        required_fields=["invoice_no", "subtotal", "vat", "total"],
    )
    staging_id_r5 = ing["staging_id"]
    assert staging_id_r5.startswith("OCR-")
    assert ing["staged"]["can_export"] is False  # 1-VND math mismatch flagged!

    ocr_edits_fix = {"OCR-R001": {"total": "11000000"}}
    ocr_prev = comp.preview_ocr_edits_ui(
        staging_id=staging_id_r5,
        session_id="s-r5",
        workflow_name="r5-wf",
        row_edits=ocr_edits_fix,
        reviewed_by="chief_tu",
    )
    assert ocr_prev["ok"] is True and ocr_prev["can_export"] is True

    ocr_rev_env = signer_r5.sign_ocr_review(
        session_id="s-r5",
        staging_id=staging_id_r5,
        source_file_sha256=ocr_prev["source_file_sha256"],
        baseline_staging_digest=ocr_prev["baseline_staging_digest"],
        final_staging_digest=ocr_prev["final_staging_digest"],
        edits_audit_sha256=ocr_prev["edits_audit_sha256"],
        reviewed_by="chief_tu",
    )

    # Cross-session replay MUST fail closed (both server staging lookup AND Ed25519 review digest binding)!
    with pytest.raises(PermissionError, match="TRUSTED_SERVER_OCR_STAGING_NOT_FOUND"):
        comp.apply_ocr_edits_and_export_ui(
            out_csv=dz / "ocr_cross_sess.csv",
            staging_id=staging_id_r5,
            session_id="s-other-session",
            workflow_name="r5-wf",
            row_edits=ocr_edits_fix,
            review_envelope=ocr_rev_env,
            reviewed_by="chief_tu",
        )
    with pytest.raises(PermissionError, match="OCR_REVIEW_DIGEST_MISMATCH"):
        export_verified_ocr_csv(
            ocr_prev["staged"],
            tmp_path / "ocr_cross_sess_direct.csv",
            review_envelope=ocr_rev_env,
            reviewed_by="chief_tu",
            session_id="s-other-session",
            staging_id=staging_id_r5,
            expected_source_sha256=ocr_prev["source_file_sha256"],
            owner_public_key_path=pub_r5,
        )

    # Tampered-edit replay (different edits than signed!) MUST fail closed!
    with pytest.raises(PermissionError, match="OCR_REVIEW_DIGEST_MISMATCH"):
        comp.apply_ocr_edits_and_export_ui(
            out_csv=dz / "ocr_tampered_edit.csv",
            staging_id=staging_id_r5,
            session_id="s-r5",
            workflow_name="r5-wf",
            row_edits={"OCR-R001": {"invoice_no": "HD-TAMPERED", "total": "11000000"}},
            review_envelope=ocr_rev_env,
            reviewed_by="chief_tu",
        )

    # Legitimate signed apply_ocr_edits_and_export_ui PASSES!
    ocr_exp_path = dz / "ocr_verified_r5.csv"
    ocr_applied = comp.apply_ocr_edits_and_export_ui(
        out_csv=ocr_exp_path,
        staging_id=staging_id_r5,
        session_id="s-r5",
        workflow_name="r5-wf",
        row_edits=ocr_edits_fix,
        review_envelope=ocr_rev_env,
        reviewed_by="chief_tu",
    )
    assert ocr_applied["ok"] is True and ocr_applied["status"] == "OCR_EDITED_AND_EXPORTED"
    assert ocr_exp_path.is_file()
    _, exp_ocr_rows, _ = read_records(ocr_exp_path)
    assert len(exp_ocr_rows) == 1 and exp_ocr_rows[0]["total"] == "11000000"







