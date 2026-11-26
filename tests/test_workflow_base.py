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


def test_part2_auto_discover_customize_confirm_and_reuse_next_month(tmp_path: Path) -> None:
    """Drop historical folder -> auto-infer rules/template/privacy -> 100% backtest -> customize -> approve -> reuse on Nov."""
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
    # 7 direct columns mapped despite Vietnamese->English rename, 1 derived (account_code)
    assert summary["mapped_columns"] == 7
    assert summary["derived_columns"] == ["account_code"]
    # All 5 filter rule types auto-inferred from kept vs dropped rows!
    bp = json.loads(Path(disc["blueprint_path"]).read_text(encoding="utf-8"))
    inferred_types = {r["type"] for r in bp["filter_rules"]}
    assert inferred_types == {
        "deduplicate",
        "exclude_values",
        "date_range",
        "decimal_equation",
        "threshold_requires_match",
    }
    # account_code MUST NOT be summed in sum_columns!
    assert bp["template_contract"]["sum_columns"] == ["subtotal", "vat", "total"]
    # Vietnamese sensitive columns auto-protected!
    assert {"so_hd", "ten_ncc", "mst", "stk"} <= set(summary["protected_columns"])
    # Backtest replay achieves exact 100.0% match against historical output!
    assert disc["backtest"]["gold_comparison"]["status"] == "GOLD_MATCH_100"
    assert disc["backtest"]["gold_comparison"]["cell_accuracy_pct"] == 100.0
    assert Path(disc["report_md_path"]).is_file()
    report_txt = Path(disc["report_md_path"]).read_text(encoding="utf-8")
    assert "100.0%" in report_txt
    assert "AWAITING_USER_CONFIRMATION" in report_txt

    # 2. Fail-closed Confirmation Gate: refusing approval leaves blueprint unlocked
    unapproved = confirm_and_package_blueprint(wf_root, "vat-auto-custom", approved=False)
    assert unapproved["ok"] is False
    assert unapproved["status"] == "AWAITING_USER_CONFIRMATION"

    # 3. User customizes blueprint: enable money scaling, drop Oct-only date_range for multi-month reuse, add Business Scar
    cust = customize_blueprint(
        wf_root,
        "vat-auto-custom",
        patch={"privacy_policy": {"scale_money_enabled": True}},
        remove_rule_ids=["AUTO_DATE_RANGE"],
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
    assert cust["status"] == "AWAITING_USER_CONFIRMATION"

    # 4. Explicit Owner Approval -> commits rules/template/privacy, scrubs local paths, packages clean .zip
    conf = confirm_and_package_blueprint(wf_root, "vat-auto-custom", approved=True, package=True)
    assert conf["ok"] is True
    assert conf["status"] == "CONFIRMED_AND_PACKAGED"
    zip_path = Path(conf["package"]["zip_path"])
    assert zip_path.is_file()

    # Verify clean zip has ZERO absolute local paths & ZERO private folders
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert any(n.endswith("WORKFLOW_SKILL.md") for n in names)
        assert any(n.endswith("manifest.json") for n in names)
        bp_in_zip = zf.read("vat-auto-custom/draft_blueprint.json").decode("utf-8")
        assert str(tmp_path) not in bp_in_zip
        assert "source_folder" not in bp_in_zip

    # 5. Reuse the confirmed custom workflow directly on NEW November data!
    nov_dir = tmp_path / "nov_inputs"
    nov_dir.mkdir()
    nov_inv = nov_dir / "hoa_don_thang_11.csv"
    write_csv(
        nov_inv,
        ["so_hd", "ngay_hd", "ten_ncc", "mst", "stk", "noi_dung", "trang_thai", "tien_hang", "tien_thue", "tong_tien"],
        [
            {"so_hd": "HD-2026-201", "ngay_hd": "2026-11-05", "ten_ncc": "Cong Ty Cloud Viet", "mst": "0101234567", "stk": "19036888999111", "noi_dung": "Server T11", "trang_thai": "HOP_LE", "tien_hang": "12000000", "tien_thue": "1200000", "tong_tien": "13200000"},
            {"so_hd": "HD-2026-202", "ngay_hd": "2026-11-08", "ten_ncc": "Cong Ty Huy Don", "mst": "0102223334", "stk": "19036000333444", "noi_dung": "Bi huy T11", "trang_thai": "HUY", "tien_hang": "5000000", "tien_thue": "500000", "tong_tien": "5500000"},
            {"so_hd": "HD-2026-203", "ngay_hd": "2026-11-10", "ten_ncc": "Cong Ty Thiet Bi Vina", "mst": "0309876543", "stk": "19036111222333", "noi_dung": "May in T11", "trang_thai": "HOP_LE", "tien_hang": "20000000", "tien_thue": "2000000", "tong_tien": "22000000"},
        ],
    )
    nov_bank = nov_dir / "sao_ke_thang_11.csv"
    write_csv(
        nov_bank,
        ["ma_gd", "ngay_gd", "tham_chieu", "doi_tac", "so_tien_ck"],
        [{"ma_gd": "CK-1101", "ngay_gd": "2026-11-11", "tham_chieu": "HD-2026-203", "doi_tac": "Cong Ty Thiet Bi Vina", "so_tien_ck": "22000000"}],
    )

    nov_run = run_workflow(
        wf_root,
        "vat-auto-custom",
        inputs={"hoa_don_thang_10": nov_inv, "sao_ke_ngan_hang": nov_bank},
        out_dir=tmp_path / "run_nov",
        strict_truth_gate=True,
    )
    assert nov_run["ok"] is True
    assert nov_run["truth_gate"]["status"] == "PASS_TRUTH_GATE"
    assert nov_run["accepted_rows"] == 2
    assert nov_run["rejected_rows"] == 1
    assert nov_run["truth_gate"]["grand_totals"] == {
        "subtotal": "32000000",
        "vat": "3200000",
        "total": "35200000",
    }
    # Verify real PII/tax IDs & real money amounts did NOT leak into shielded CSV
    sh_nov = Path(nov_run["artifacts"]["shielded_for_ai_csv"]).read_text(encoding="utf-8")
    for raw in ("Cong Ty Cloud Viet", "0101234567", "19036888999111", "13200000", "22000000"):
        assert raw not in sh_nov


def test_cli_part2_discover_customize_confirm_subprocess(tmp_path: Path) -> None:
    """Verify full CLI workflow: discover -> customize -> confirm (blocked without --approve) -> confirm --approve."""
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
        [sys.executable, "-m", "kintsugi.cli", "workflow", "customize", "vat-cli-p2", "--remove-rule", "AUTO_DATE_RANGE", "--resolve-questions", "--root", str(wf_root)],
        capture_output=True, text=True, env=env, check=True,
    )
    assert json.loads(p2.stdout)["ok"] is True

    # Confirm without --approve MUST exit non-zero (fail-closed)
    p3 = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "confirm", "vat-cli-p2", "--root", str(wf_root)],
        capture_output=True, text=True, env=env,
    )
    assert p3.returncode == 1
    assert json.loads(p3.stdout)["status"] == "AWAITING_USER_CONFIRMATION"

    # Confirm WITH --approve packages cleanly
    p4 = subprocess.run(
        [sys.executable, "-m", "kintsugi.cli", "workflow", "confirm", "vat-cli-p2", "--approve", "--root", str(wf_root)],
        capture_output=True, text=True, env=env, check=True,
    )
    d4 = json.loads(p4.stdout)
    assert d4["ok"] is True
    assert d4["status"] == "CONFIRMED_AND_PACKAGED"
    assert Path(d4["package"]["zip_path"]).is_file()
