"""Zero-CLI Conversational Onboarding & Fail-Closed Missing-Data Intake Gate.

Designed for non-technical end-users across ANY industry (accounting, audit, HR,
sales, logistics, legal, operations, CEO reporting):
  1. Never asks end-users to run terminal commands — the AI agent orchestrates
     everything behind the scenes and converses in plain human language.
  2. When asked "how do I create a new workflow?", returns a structured,
     plain-language checklist asking for:
       - Workflow name & business goal/industry
       - Input files (primary raw data + secondary reference sources)
       - Past completed output report OR blank output template
       - Business rules/exceptions & privacy preferences
  3. When a user drops a folder or attaches files, runs a strict FAIL-CLOSED audit:
       - Symlink inputs rejected before resolve()
       - Empty submission -> STOP & ask
       - Unstructured images/PDFs needing OCR/extraction -> STOP & ask (unless user
         explicitly confirmed `ignore_media_files=True`)
       - Auxiliary Word/text/unknown docs -> STOP & ask whether they contain extra rules
         (unless user explicitly confirmed `ignore_aux_files=True`)
       - Unreadable/corrupted spreadsheet -> STOP & ask (no raw traceback)
       - Only inputs, missing output/template -> STOP & ask
       - Only output/template, missing inputs -> STOP & ask
       - Multiple ambiguous output candidates -> STOP & ask which one is canonical
       - Blank output template (0 historical rows) -> save editable draft skeleton,
         STOP & ask for mappings/rules
       - Missing join key / unexplained dropped rows / unexplained derived columns
         or non-exact backtest -> STOP & ask clarifying questions (zero raw PII echoed!)
       - Complete & exact integer backtest pass -> Present jargon-free human summary
         bound to `blueprint_sha256` and STOP for explicit user confirmation.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kintsugi.workflow_base.approval_ledger import ApprovalLedger
from kintsugi.workflow_base.discovery import (
    _SUPPORTED_EXTS,
    _find_best_join_key_detailed,
    _is_exact_backtest_pass,
    _is_numeric_col,
    _profile_file,
    compute_blueprint_sha256,
    discover_workflow_from_folder,
)
from kintsugi.workflow_base.media_bridge import (
    _compute_ocr_staging_digest,
    detect_local_ocr_capabilities,
    extract_document_local,
    ocr_result_to_staging_rows,
    stage_ocr_table,
)
from kintsugi.workflow_base.store import (
    _resolve_workflow_dir,
    _utc_now,
    _write_json,
    init_workflow,
)
from kintsugi.workflow_base.tabular_io import DocumentSecurityError, inspect_template
from kintsugi.workflow_base.vault import infer_privacy_policy

_UNSTRUCTURED_MEDIA_EXTS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".heic", ".tif", ".tiff", ".bmp",
}
_DOC_TEXT_EXTS = {".docx", ".doc", ".txt", ".md"}

_INDUSTRY_EXAMPLES: Dict[str, Dict[str, Dict[str, str]]] = {
    "accounting": {
        "vi": {
            "label": "Kế toán / Thuế",
            "inputs": "Hóa đơn đầu vào/đầu ra (.xml, .xlsx, .csv), sao kê ngân hàng, phiếu thu/chi",
            "output": "Bảng kê VAT, sổ hạch toán hoặc báo cáo tổng hợp kỳ trước đã hoàn thiện (.xlsx/.csv)",
            "rules": "Ví dụ: bỏ hóa đơn hủy/trùng, chỉ lấy trong kỳ, hóa đơn >= 20 triệu phải khớp sao kê ngân hàng",
        },
        "en": {
            "label": "Accounting & Tax",
            "inputs": "Invoices (.xml, .xlsx, .csv), bank statements, expense vouchers",
            "output": "Completed VAT ledger, journal entries, or prior-period accounting report (.xlsx/.csv)",
            "rules": "E.g., drop cancelled/duplicate invoices, restrict to period, require bank proof above threshold",
        },
    },
    "audit": {
        "vi": {
            "label": "Kiểm toán / Kiểm soát nội bộ",
            "inputs": "Sổ cái, bảng cân đối phát sinh, danh sách chứng từ & sao kê đối chiếu",
            "output": "Giấy tờ làm việc (working paper) hoặc bảng phát hiện sai lệch mẫu (.xlsx/.csv)",
            "rules": "Ví dụ: kiểm tra Nợ == Có, đối chiếu chéo mã giao dịch, gắn cờ chênh lệch vượt ngưỡng trọng yếu",
        },
        "en": {
            "label": "Audit & Internal Controls",
            "inputs": "General ledger, trial balance, vouchers, and third-party confirmations",
            "output": "Audit working paper or exception findings schedule (.xlsx/.csv)",
            "rules": "E.g., Debit == Credit balance check, cross-reference IDs, flag material variances",
        },
    },
    "hr": {
        "vi": {
            "label": "Nhân sự / Chấm công / Tính lương",
            "inputs": "Bảng chấm công, danh sách nhân sự, bảng thưởng/phạt/nghỉ phép",
            "output": "Bảng lương tổng hợp hoặc báo cáo nhân sự kỳ trước (.xlsx/.csv)",
            "rules": "Ví dụ: loại nhân viên đã nghỉ việc trước kỳ, kiểm tra công chuẩn & công thức thực lĩnh, che tên/CCCD/số tài khoản/quy mô lương",
        },
        "en": {
            "label": "HR & Payroll",
            "inputs": "Timesheets, employee roster, leave/bonus records",
            "output": "Completed payroll register or HR summary template (.xlsx/.csv)",
            "rules": "E.g., exclude terminated staff, validate gross-to-net equation, pseudonymize employee PII & scale salaries",
        },
    },
    "sales": {
        "vi": {
            "label": "Kinh doanh / Bán hàng / Thương mại điện tử",
            "inputs": "Danh sách đơn hàng sàn/POS/CRM, bảng hoàn hủy, bảng đối soát vận chuyển/COD",
            "output": "Báo cáo doanh thu ròng, hoa hồng hoặc P&L bán hàng mẫu (.xlsx/.csv)",
            "rules": "Ví dụ: loại đơn hủy/hoàn hàng, đối chiếu tiền COD về tài khoản, phân nhóm theo kênh bán",
        },
        "en": {
            "label": "Sales & E-Commerce",
            "inputs": "Order exports (CRM/POS/marketplace), returns log, payout/COD settlements",
            "output": "Net revenue, commission, or channel P&L report (.xlsx/.csv)",
            "rules": "E.g., exclude cancelled/returned orders, reconcile payouts, classify by sales channel",
        },
    },
    "operations": {
        "vi": {
            "label": "Vận hành / Kho vận / Chuỗi cung ứng",
            "inputs": "Phiếu nhập/xuất kho, bảng tồn kho hệ thống, bảng kiểm kê thực tế hoặc đơn vận chuyển",
            "output": "Báo cáo tồn kho đối chiếu, báo cáo chênh lệch hoặc KPI giao nhận (.xlsx/.csv)",
            "rules": "Ví dụ: lọc mã SKU ngừng hoạt động, tính chênh lệch tồn thực tế vs sổ sách, cảnh báo vượt định mức",
        },
        "en": {
            "label": "Operations & Logistics",
            "inputs": "Warehouse receipts/shipments, inventory exports, physical counts, carrier logs",
            "output": "Inventory variance, fulfillment SLA, or operations KPI report (.xlsx/.csv)",
            "rules": "E.g., filter inactive SKUs, compute book-vs-actual variance, flag SLA breaches",
        },
    },
    "legal": {
        "vi": {
            "label": "Pháp chế / Quản lý hợp đồng",
            "inputs": "Bảng tổng hợp hợp đồng, phụ lục gia hạn, lịch thanh toán/nghiệm thu",
            "output": "Bảng theo dõi hiệu lực hợp đồng, rủi ro hoặc lịch gia hạn mẫu (.xlsx/.csv)",
            "rules": "Ví dụ: lọc hợp đồng hết hiệu lực, gắn cờ hợp đồng sắp đáo hạn, ẩn tên đối tác & thông tin mật",
        },
        "en": {
            "label": "Legal & Contract Ops",
            "inputs": "Contract register, amendments, renewal/payment schedules",
            "output": "Active obligations tracker or renewal risk report (.xlsx/.csv)",
            "rules": "E.g., filter expired contracts, flag upcoming renewals, pseudonymize counterparty names & terms",
        },
    },
    "general": {
        "vi": {
            "label": "Mọi ngành nghề / Quy trình văn phòng tổng quát",
            "inputs": "Tất cả file dữ liệu thô đầu vào của 1 kỳ thực tế (Excel, CSV, XML, JSON, hoặc file đối chiếu phụ)",
            "output": "File kết quả cuối cùng kỳ trước đã làm xong HOẶC file biểu mẫu (mẫu trống) đúng cột/công thức mong muốn",
            "rules": "Các điều kiện lọc bỏ dòng, quy tắc phân loại/tính toán đặc thù, và các cột dữ liệu nhạy cảm cần che",
        },
        "en": {
            "label": "Any Industry / General Business Workflow",
            "inputs": "All raw source files from a real period (Excel, CSV, XML, JSON, plus any cross-check files)",
            "output": "A previously completed output report OR a blank output template with exact headers/formulas",
            "rules": "Row exclusion criteria, classification/calculation rules, and sensitive columns to pseudonymize",
        },
    },
}


def workflow_onboarding_guide(
    *,
    industry: str = "general",
    language: str = "vi",
) -> Dict[str, Any]:
    """Return a zero-CLI, plain-language onboarding checklist for agents to guide end-users."""
    lang = "en" if str(language or "").strip().lower().startswith("en") else "vi"
    ind_key = str(industry or "general").strip().lower()
    if ind_key not in _INDUSTRY_EXAMPLES:
        ind_key = "general"
    ex = _INDUSTRY_EXAMPLES[ind_key][lang]

    if lang == "vi":
        checklist = [
            {
                "item": "1. Tên quy trình & Mục tiêu công việc",
                "required": True,
                "description": "Bạn muốn đặt tên quy trình này là gì và dùng cho nghiệp vụ nào (kế toán, nhân sự, bán hàng, kho vận, kiểm toán, pháp chế...)?",
            },
            {
                "item": "2. Tài liệu đầu vào mẫu (Inputs)",
                "required": True,
                "description": f"Gửi toàn bộ file dữ liệu gốc của 1 kỳ thực tế (cả nguồn chính và file đối chiếu phụ nếu có). Ví dụ ({ex['label']}): {ex['inputs']}.",
            },
            {
                "item": "3. File kết quả mẫu kỳ trước HOẶC Biểu mẫu đầu ra (Output / Template)",
                "required": True,
                "description": f"Rất quan trọng để hệ thống hiểu chính xác bảng kết quả cuối cùng cần xuất ra. Ví dụ: {ex['output']}.",
            },
            {
                "item": "4. Quy tắc nghiệp vụ riêng & Ngoại lệ (nếu chưa thể hiện hết trong file mẫu)",
                "required": False,
                "description": f"Những điều kiện lọc dòng, quy tắc phân loại hoặc công thức bắt buộc đúng. Ví dụ: {ex['rules']}.",
            },
            {
                "item": "5. Yêu cầu bảo vệ dữ liệu nhạy cảm (ẩn danh cục bộ trên máy)",
                "required": False,
                "description": "Cho biết cột nào cần thay bằng mã đại diện (tên khách hàng/đối tác, MST, số tài khoản, CCCD) hoặc bật ẩn quy mô số tiền trước khi nhờ AI phân loại dòng khó.",
            },
        ]
        user_facing_message = (
            "Để tạo một quy trình mới hoàn toàn tự động (bạn **không cần biết hay gõ bất kỳ câu lệnh nào**), "
            "bạn chỉ cần đính kèm trực tiếp các file vào khung chat (hoặc gom chung vào 1 thư mục rồi gửi cho tôi):\n\n"
            f"1. **Tên quy trình & mục tiêu** (ví dụ: `{ex['label']}`).\n"
            f"2. **Tài liệu đầu vào mẫu (Inputs):** {ex['inputs']}.\n"
            f"3. **File kết quả kỳ trước đã làm xong HOẶC biểu mẫu đầu ra trống:** {ex['output']}.\n"
            f"4. **Quy tắc riêng / ngoại lệ (nếu có):** {ex['rules']}.\n"
            "5. **Bảo vệ dữ liệu nhạy cảm:** Hệ thống mặc định tự **che cục bộ bằng mã đại diện (có thể khôi phục nguyên bản trên máy)** cho tên đối tác, MST, số tài khoản, SĐT, email, CCCD — và có thể bật ẩn quy mô số tiền nếu bạn muốn.\n\n"
            "👉 **Cam kết an toàn:** Bạn cứ gửi toàn bộ file hiện có. Nếu phát hiện thiếu bất kỳ tài liệu nào "
            "(thiếu file đầu vào, thiếu mẫu kết quả, có ảnh/PDF chưa trích xuất thành bảng, có file Word/ghi chú cần làm rõ, hoặc còn dòng/cột chưa rõ quy tắc), "
            "tôi sẽ **dừng lại hỏi bổ sung ngay — tuyệt đối không tự ý đoán hay tự xử lý**. "
            "Sau khi phân tích xong, tôi sẽ trình bày lại toàn bộ quy trình bằng tiếng Việt dễ hiểu và chỉ đóng gói khi bạn xác nhận đồng ý."
        )
    else:
        checklist = [
            {
                "item": "1. Workflow Name & Business Goal",
                "required": True,
                "description": "What should we name this workflow and what recurring job does it solve?",
            },
            {
                "item": "2. Sample Input Documents (Inputs)",
                "required": True,
                "description": f"All raw source files from one real period (primary + any cross-check sources). Example ({ex['label']}): {ex['inputs']}.",
            },
            {
                "item": "3. Past Completed Output OR Blank Output Template",
                "required": True,
                "description": f"Required so the system locks exact columns, sheet layout, and formulas. Example: {ex['output']}.",
            },
            {
                "item": "4. Special Business Rules & Exceptions (optional if visible in past output)",
                "required": False,
                "description": f"Filtering criteria, classification logic, or reconciliation equations. Example: {ex['rules']}.",
            },
            {
                "item": "5. Data Privacy Preferences (local 0600 pseudonymization)",
                "required": False,
                "description": "Any extra sensitive columns to replace with local placeholder tokens or whether to scale monetary amounts before AI review.",
            },
        ]
        user_facing_message = (
            "To build a custom reusable workflow (**no terminal commands required**), simply attach your files here "
            "or point me to a folder containing:\n\n"
            f"1. **Workflow name & goal** (e.g., `{ex['label']}`).\n"
            f"2. **Sample Input Documents (Inputs):** {ex['inputs']}.\n"
            f"3. **Previously Completed Output Report OR Blank Output Template:** {ex['output']}.\n"
            f"4. **Special Rules / Exceptions (optional):** {ex['rules']}.\n"
            "5. **Sensitive Fields to Shield (optional):** Names, tax IDs, bank accounts, phone numbers, emails, and national IDs are replaced locally with reversible placeholder tokens (reverse map stored strictly on your machine).\n\n"
            "If anything is missing or ambiguous (missing inputs, missing output/template, unextracted images/PDFs, extra docs, or unexplained rules), "
            "I will **stop and ask you to clarify or supply the missing items — never guess or auto-process**. "
            "Once complete, I will show you a clear plain-language summary and only package it after your explicit confirmation."
        )

    return {
        "ok": True,
        "status": "ONBOARDING_GUIDE",
        "industry": ind_key,
        "language": lang,
        "zero_cli_policy": True,
        "agent_instructions": (
            "NEVER show raw CLI commands to end-users. Ask for the required items in plain, "
            "friendly human language using `user_facing_message`. Once the user provides files "
            "or a folder, ALWAYS call `kintsugi_workflow_intake_check` first and STOP if `agent_must_stop_and_ask` is true."
        ),
        "required_documents_checklist": checklist,
        "supported_structured_formats": sorted(_SUPPORTED_EXTS),
        "unstructured_formats_requiring_extraction": sorted(_UNSTRUCTURED_MEDIA_EXTS),
        "user_facing_message": user_facing_message,
    }


def _collect_all_files(
    folder: Optional[Path],
    files: Optional[Sequence[Path]],
) -> Tuple[List[Path], List[str], List[str]]:
    """Collect regular non-symlink files; skip hidden dirs (.git/) and report symlinks or missing paths."""
    collected: List[Path] = []
    rejected_symlinks: List[str] = []
    missing_paths: List[str] = []
    seen: set[Path] = set()

    if folder is not None:
        raw_root = Path(folder)
        if raw_root.is_symlink():
            rejected_symlinks.append(raw_root.name)
        elif not raw_root.exists() or not raw_root.is_dir():
            missing_paths.append(raw_root.name or str(raw_root))
        else:
            resolved_root = raw_root.resolve()
            for p in sorted(resolved_root.rglob("*")):
                rel_parts = p.relative_to(resolved_root).parts
                if any(part.startswith((".", "~$")) for part in rel_parts):
                    continue
                if p.is_symlink():
                    rejected_symlinks.append(p.name)
                    continue
                if p.is_file():
                    rp = p.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        collected.append(rp)

    for fp in files or []:
        p = Path(fp)
        if p.is_symlink():
            rejected_symlinks.append(p.name)
            continue
        if not p.exists() or not p.is_file():
            missing_paths.append(p.name or str(p))
            continue
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            collected.append(rp)
    return collected, rejected_symlinks, missing_paths


def _describe_rule_human(rule: Dict[str, Any], language: str) -> str:
    """Translate internal filter rule specs into plain human language (zero `AUTO_*` dev jargon)."""
    rtype = str(rule.get("type") or "")
    if language == "en":
        if rtype == "deduplicate":
            return f"Remove duplicate rows sharing the same `{', '.join(rule.get('key_columns') or [])}` (keep first occurrence)"
        if rtype == "exclude_values":
            return f"Exclude rows where `{rule.get('column')}` is in `{rule.get('values')}`"
        if rtype == "period_window":
            return (
                f"Dynamic period filter on `{rule.get('column')}` "
                f"(learned default period `{rule.get('default_period', '-')}`; pass any new period such as `2026-11`, `2026-Q4`, or `2026` when running next month without editing rules)"
            )
        if rtype == "date_range":
            return f"Keep only rows with `{rule.get('column')}` within `{rule.get('start')}` to `{rule.get('end')}` (note: update or convert to dynamic period before reusing in a new period)"
        if rtype == "decimal_equation":
            lhs = " + ".join(rule.get("lhs_sum") or [])
            return f"Verify exact math: `{lhs} == {rule.get('rhs')}` (reject mismatches)"
        if rtype == "threshold_requires_match":
            return f"Rows with `{rule.get('amount_column')} >= {rule.get('threshold')}` must match supporting proof in `{rule.get('secondary_source')}`"
        return f"Custom rule ({rtype})"

    if rtype == "deduplicate":
        return f"Loại bỏ các dòng trùng mã `{', '.join(rule.get('key_columns') or [])}` (giữ bản ghi đầu tiên)"
    if rtype == "exclude_values":
        return f"Loại bỏ các dòng có cột `{rule.get('column')}` thuộc giá trị `{rule.get('values')}`"
    if rtype == "period_window":
        return (
            f"Lọc kỳ động theo cột ngày `{rule.get('column')}` "
            f"(mặc định học từ kỳ `{rule.get('default_period', '-')}`; sang tháng/quý mới chỉ cần chọn kỳ mới như `2026-11` hoặc `2026-Q4`, không cần sửa lại quy tắc)"
        )
    if rtype == "date_range":
        return (
            f"Chỉ giữ các dòng có ngày `{rule.get('column')}` nằm trong khoảng `{rule.get('start')}` đến `{rule.get('end')}` "
            "(lưu ý: cần gỡ hoặc đổi khoảng ngày khi chạy sang kỳ mới)"
        )
    if rtype == "decimal_equation":
        lhs = " + ".join(rule.get("lhs_sum") or [])
        return f"Kiểm tra cộng khớp tuyệt đối từng đồng: `{lhs} == {rule.get('rhs')}` (loại dòng sai lệch)"
    if rtype == "threshold_requires_match":
        return (
            f"Các dòng có giá trị `{rule.get('amount_column')} >= {rule.get('threshold')}` bắt buộc phải khớp đối chiếu với nguồn phụ `{rule.get('secondary_source')}`"
        )
    return f"Quy tắc tùy chỉnh ({rtype})"


def _render_human_confirmation_summary(
    disc: Dict[str, Any],
    bp: Dict[str, Any],
    language: str,
) -> str:
    """Render a zero-CLI, jargon-free Vietnamese/English confirmation summary for chat."""
    s = disc["inferred_summary"]
    bt = disc["backtest"]["gold_comparison"]
    tpl = bp.get("template_contract") or {}
    priv = bp.get("privacy_policy") or {}
    rules = bp.get("filter_rules") or []
    maps = bp.get("mapping_rules") or []
    tok_cols = list((priv.get("tokenize_columns") or {}).keys())
    money_cols = list(priv.get("money_columns") or [])
    sha_short = str(bp.get("blueprint_sha256") or "")[:12]

    if language == "en":
        lines = [
            f"### Proposed Reusable Workflow: `{disc['workflow']}` (draft `{sha_short}`)",
            f"- **Sample Verification:** Matched **`{bt.get('cells_matched', 0)}/{bt.get('cells_checked', 0)}`** cells across **`{bt.get('expected_rows', 0)}`** sample rows (exact match on the submitted period sample).",
            f"- **Primary Input Role:** `primary_input` (learned from `{s['primary_input']}`)",
        ]
        if s["secondary_inputs"]:
            lines.append(
                f"- **Supporting Reference Input(s):** {', '.join(f'`{r}` (from `{fn}`)' for r, fn in zip(s.get('secondary_source_roles', []), s['secondary_inputs']))}"
            )
        lines.extend([
            f"- **Output Layout:** Sheet `{tpl.get('sheet_name', 'Report')}`, `{len(tpl.get('headers') or [])}` columns, live Excel `=SUM()` on `{tpl.get('sum_columns', [])}`",
            f"- **Filtering & Validation Rules ({len(rules)}):**",
        ])
        for r in rules:
            lines.append(f"  - {_describe_rule_human(r, 'en')}")
        if maps:
            lines.append(f"- **Learned Classification Rules:** `{len(maps)}` rule(s) inferred from your past output (stored locally in workflow rules).")
        lines.extend([
            f"- **Local Privacy Protection:** Automatically replaces `{tok_cols}` with reversible local placeholder tokens; monetary scaling: `{'Enabled' if priv.get('scale_money_enabled') else 'Disabled'}` on `{money_cols}`.",
            "",
            "**Please confirm:** Is this workflow complete and accurate? Reply **Confirm** to lock and package it, or tell me any rule, period filter, column, or privacy setting you want to adjust.",
        ])
        return "\n".join(lines)

    lines = [
        f"### Đề xuất quy trình đã suy luận: `{disc['workflow']}` (phiên bản nháp `{sha_short}`)",
        f"- **Kiểm tra đối chiếu trên mẫu kỳ cũ:** Khớp tuyệt đối **`{bt.get('cells_matched', 0)}/{bt.get('cells_checked', 0)}`** ô trên **`{bt.get('expected_rows', 0)}`** dòng mẫu (trên đúng kỳ bạn vừa gửi).",
        f"- **Nguồn dữ liệu đầu vào chính:** vai trò `primary_input` (học từ file `{s['primary_input']}` — các kỳ sau đổi tên file vẫn chạy bình thường).",
    ]
    if s["secondary_inputs"]:
        pairs = ", ".join(
            f"vai trò `{r}` (từ `{fn}`)"
            for r, fn in zip(s.get("secondary_source_roles", []), s["secondary_inputs"])
        )
        lines.append(f"- **Nguồn đối chiếu phụ:** {pairs}.")
    lines.extend([
        f"- **Cấu trúc bảng kết quả đầu ra:** Sheet `{tpl.get('sheet_name', 'Report')}`, `{len(tpl.get('headers') or [])}` cột, tự đặt công thức Excel `=SUM()` cho `{tpl.get('sum_columns', [])}`.",
        f"- **Các quy tắc lọc & kiểm tra đã suy luận ({len(rules)} quy tắc):**",
    ])
    for r in rules:
        lines.append(f"  - {_describe_rule_human(r, 'vi')}")
    if maps:
        lines.append(f"- **Quy tắc phân loại tự động đã học:** `{len(maps)}` quy tắc ánh xạ từ kết quả cũ của bạn (lưu riêng cục bộ trên máy, không đóng gói tên đối tác thật vào file chia sẻ).")
    lines.extend([
        f"- **Bảo vệ dữ liệu nhạy cảm cục bộ:** tự che các cột `{tok_cols}` bằng mã đại diện có thể khôi phục trên máy; ẩn quy mô số tiền: `{'Bật' if priv.get('scale_money_enabled') else 'Tắt'}` đồng bộ trên `{money_cols}`.",
        "",
        "👉 **Anh/chị kiểm tra xem quy trình trên đã đầy đủ chưa:**",
        "- Nếu muốn chỉnh (ví dụ: bỏ điều kiện khóa cứng tháng cũ để dùng cho nhiều tháng, thêm/bớt quy tắc ngoại lệ, bật/tắt ẩn quy mô tiền...), cứ nhắn trực tiếp bằng tiếng Việt.",
        "- Nếu đã đúng ý, anh/chị nhắn **\"Xác nhận đóng gói\"** để em chốt thành quy trình hoàn chỉnh dùng lâu dài nhé!",
    ])
    return "\n".join(lines)


def _persist_blank_template_draft(
    root: Path,
    name: str,
    title: str,
    domain: str,
    input_profs: Sequence[Dict[str, Any]],
    out_prof: Dict[str, Any],
    scale_money: bool,
    open_questions: List[str],
    primary_input_file: Optional[Path] = None,
    locale_number_format: str = "auto",
) -> Dict[str, Any]:
    """Create an editable draft skeleton for a blank output template so user answers continue smoothly."""
    wf_dir = _resolve_workflow_dir(root, name)
    if not (wf_dir / "workflow.json").exists():
        init_workflow(root, name, title=title, domain=domain)
    tpl_insp = inspect_template(out_prof["path"])
    if primary_input_file is not None:
        pi_res = Path(primary_input_file).resolve()
        primary_prof = next((pr for pr in input_profs if pr["path"].resolve() == pi_res), input_profs[0])
    else:
        primary_prof = input_profs[0]
    secondary_profs = [pr for pr in input_profs if pr["path"].resolve() != primary_prof["path"].resolve()]
    privacy = infer_privacy_policy(primary_prof["headers"])
    tok_keys = set((privacy.get("tokenize_columns") or {}).keys())
    if primary_prof["rows"]:
        prim_loc = "us" if str(primary_prof.get("format") or "").lower() == "xlsx" else locale_number_format
        privacy["money_columns"] = sorted(
            c for c in (privacy.get("money_columns") or [])
            if c not in tok_keys and _is_numeric_col(primary_prof["rows"], c, locale=prim_loc)
        )
    if scale_money:
        privacy["scale_money_enabled"] = True

    inputs_schema = {
        "schema_version": "1.0",
        "primary_source": "primary_input",
        "sources": {
            "primary_input": {
                "role": "primary",
                "format": primary_prof["format"],
                "columns": primary_prof["headers"],
                "key_column": primary_prof["headers"][0] if primary_prof["headers"] else "",
                "original_sample_filename": primary_prof["name"],
                "sample_rows_seen": len(primary_prof["rows"]),
            },
            **{
                f"secondary_input_{idx}": {
                    "role": "secondary",
                    "format": sp["format"],
                    "columns": sp["headers"],
                    "key_column": sp["headers"][0] if sp["headers"] else "",
                    "original_sample_filename": sp["name"],
                    "sample_rows_seen": len(sp["rows"]),
                }
                for idx, sp in enumerate(secondary_profs, start=1)
            },
        },
    }
    sum_cols = infer_privacy_policy(tpl_insp.headers)["money_columns"]
    blueprint: Dict[str, Any] = {
        "schema_version": "1.0",
        "name": wf_dir.name,
        "title": title or wf_dir.name.replace("-", " ").title(),
        "domain": domain,
        "locale_number_format": str(locale_number_format or "auto").strip().lower(),
        "status": "NEEDS_USER_CLARIFICATION",
        "blank_template_mode": True,
        "backtest_stale": True,
        "discovered_utc": _utc_now(),
        "primary_source": "primary_input",
        "primary_key_column": primary_prof["headers"][0] if primary_prof["headers"] else "",
        "output_key_column": tpl_insp.headers[0] if tpl_insp.headers else "",
        "discovered_files": {
            "primary_input": str(primary_prof["path"]),
            "secondary_inputs": {f"secondary_input_{i}": str(sp["path"]) for i, sp in enumerate(secondary_profs, start=1)},
            "historical_output": str(out_prof["path"]),
        },
        "inputs_schema": inputs_schema,
        "privacy_policy": privacy,
        "template_contract": {
            "schema_version": "1.0",
            "sheet_name": tpl_insp.sheet_name,
            "headers": tpl_insp.headers,
            "header_row": tpl_insp.header_row,
            "data_start_row": tpl_insp.data_start_row,
            "template_formulas": tpl_insp.formulas,
            "merged_cells": tpl_insp.merged_cells,
            "hidden_rows": tpl_insp.hidden_rows,
            "column_mapping": {},
            "defaults": {},
            "sum_columns": sum_cols,
        },
        "filter_rules": [],
        "mapping_rules": [],
        "business_scars": [],
        "truth_gate": {
            "schema_version": "1.0",
            "source_key_column": primary_prof["headers"][0] if primary_prof["headers"] else "",
            "output_key_column": tpl_insp.headers[0] if tpl_insp.headers else "",
            "required_output_columns": tpl_insp.headers,
            "sum_columns": sum_cols,
            "allow_pending_review": True,
        },
        "open_questions": list(open_questions),
    }
    blueprint["blueprint_sha256"] = compute_blueprint_sha256(blueprint)
    _write_json(wf_dir / "draft_blueprint.json", blueprint, mode_0600=True)
    return {
        "workflow_draft_created": True,
        "blueprint_path": str(wf_dir / "draft_blueprint.json"),
        "blueprint_sha256": blueprint["blueprint_sha256"],
        "detected_template_headers": tpl_insp.headers,
        "detected_input_schemas": {pr["name"]: pr["headers"] for pr in input_profs},
        "suggested_privacy_columns": list(privacy["tokenize_columns"].keys()),
    }


def assess_workflow_intake(
    root: Path,
    name: str,
    *,
    folder: Optional[Path] = None,
    files: Optional[Sequence[Path]] = None,
    title: str = "",
    domain: str = "general",
    output_file: Optional[Path] = None,
    primary_input_file: Optional[Path] = None,
    scale_money: bool = False,
    locale_number_format: str = "auto",
    ignore_media_files: bool = False,
    extract_media_local: bool = False,
    ignore_aux_files: bool = False,
    language: str = "vi",
    sanitize_for_chat: bool = False,
) -> Dict[str, Any]:
    """Fail-closed intake inspector: STOPS and asks user whenever data/rules are missing or ambiguous."""
    lang = "en" if str(language or "").strip().lower().startswith("en") else "vi"
    all_files, rejected_symlinks, missing_paths = _collect_all_files(folder, files)

    # Gate 0 pre-check: validate explicit output_file & primary_input_file BEFORE any .resolve()!
    for label, explicit_p in (("output_file", output_file), ("primary_input_file", primary_input_file)):
        if explicit_p is None:
            continue
        p_raw = Path(explicit_p)
        if p_raw.is_symlink():
            rejected_symlinks.append(p_raw.name)
        elif not p_raw.exists() or not p_raw.is_file():
            missing_paths.append(p_raw.name or str(p_raw))
        else:
            rp = p_raw.resolve()
            if files is not None and rp not in all_files:
                all_files.append(rp)

    structured_files = [p for p in all_files if p.suffix.lower() in _SUPPORTED_EXTS]
    media_files = [p for p in all_files if p.suffix.lower() in _UNSTRUCTURED_MEDIA_EXTS]
    doc_files = [p for p in all_files if p.suffix.lower() in _DOC_TEXT_EXTS]
    other_files = [
        p for p in all_files
        if p.suffix.lower() not in (_SUPPORTED_EXTS | _UNSTRUCTURED_MEDIA_EXTS | _DOC_TEXT_EXTS)
    ]

    inventory = {
        "structured_files": [p.name for p in structured_files],
        "unstructured_media_files": [p.name for p in media_files],
        "text_doc_files": [p.name for p in doc_files],
        "unsupported_files": [p.name for p in other_files],
        "rejected_symlinks": rejected_symlinks,
        "missing_paths": missing_paths,
    }

    def _scrub_host_paths(text: str) -> str:
        s = str(text)
        s = re.sub(r"""(['"])(?:/[^'"\n/]+)+/([^/'"\n]+)/?\1""", r"\1\2\1", s)
        s = re.sub(
            r"""(['"])(?:[A-Za-z]:\\|\\\\[^'"\n\\]+\\)(?:[^'"\n\\]+\\)*([^\\'"\n]+)\\?\1""",
            r"\1\2\1",
            s,
        )
        s = re.sub(r"""(['"])[A-Za-z]:/(?:[^'"\n/]+/)*([^/'"\n]+)/?\1""", r"\1\2\1", s)
        s = re.sub(r"""(?<![A-Za-z0-9._/-])(?:/[^\s:'",()\[\]<>/]+)+/([^/\s:'",()\[\]<>]+)/?""", r"\1", s)
        s = re.sub(
            r"""(?:[A-Za-z]:\\|\\\\[^\s:'",()\[\]<>\\]+\\)(?:[^\s:'",()\[\]<>\\]+\\)*([^\\\s:'",()\[\]<>]+)\\?""",
            r"\1",
            s,
        )
        s = re.sub(r"""[A-Za-z]:/(?:[^\s:'",()\[\]<>/]+/)*([^/\s:'",()\[\]<>]+)/?""", r"\1", s)
        return s

    def _sanitize_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
        if not sanitize_for_chat:
            return payload
        for key in ("blueprint_path", "report_md_path", "ocr_staging_path"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                payload[key] = Path(val).name
        for lkey in ("questions_for_user", "warnings"):
            items = payload.get(lkey)
            if isinstance(items, list):
                payload[lkey] = [_scrub_host_paths(x) if isinstance(x, str) else x for x in items]
        for skey in ("user_message", "message"):
            val = payload.get(skey)
            if isinstance(val, str) and val.strip():
                payload[skey] = _scrub_host_paths(val)
        return payload

    def _halt(
        status: str,
        missing_codes: List[str],
        questions: List[str],
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "ok": False,
            "status": status,
            "workflow": name,
            "domain": domain,
            "agent_must_stop_and_ask": True,
            "do_not_auto_proceed": True,
            "ready_for_confirmation": False,
            "missing_codes": missing_codes,
            "file_inventory": inventory,
            "questions_for_user": questions,
            "agent_instructions": (
                "FAIL-CLOSED STOP: Required materials or business rules are missing or ambiguous. "
                "DO NOT guess, DO NOT fabricate rules or output columns, and DO NOT package. "
                "Ask the user clearly in plain language using `questions_for_user` and wait for their reply."
            ),
        }
        if extra:
            payload.update(extra)
        return _sanitize_payload(payload)

    # Gate 0: Reject symlinked or non-existent explicit paths fail-closed
    if rejected_symlinks:
        q = (
            [f"Phát hiện liên kết tắt (symlink) bị từ chối vì lý do bảo mật: {', '.join(rejected_symlinks)}. Anh/chị vui lòng gửi file gốc trực tiếp nhé."]
            if lang == "vi"
            else [f"Symlink inputs were rejected for security: {', '.join(rejected_symlinks)}. Please provide the regular files directly."]
        )
        return _halt("NEEDS_MORE_DATA", ["SYMLINK_INPUT_REJECTED"], q)
    if missing_paths:
        q = (
            [f"Không tìm thấy {len(missing_paths)} file/thư mục đã chỉ định: {', '.join(missing_paths[:5])}. Anh/chị vui lòng kiểm tra lại và gửi đúng file nhé."]
            if lang == "vi"
            else [f"Could not find {len(missing_paths)} specified path(s): {', '.join(missing_paths[:5])}. Please verify and re-attach."]
        )
        return _halt("NEEDS_MORE_DATA", ["MISSING_SPECIFIED_FILES"], q)

    # Gate 1: No files at all
    if not all_files:
        q = (
            [
                "Chưa thấy tài liệu nào được gửi lên. Anh/chị vui lòng đính kèm hoặc chọn thư mục chứa: (1) File dữ liệu đầu vào mẫu (Excel/CSV/XML/JSON) và (2) File kết quả kỳ trước đã làm xong hoặc biểu mẫu đầu ra trống."
            ]
            if lang == "vi"
            else [
                "No readable files were found. Please attach or select a folder containing: (1) sample input files (Excel/CSV/XML/JSON) and (2) a past completed output report or blank output template."
            ]
        )
        return _halt("NEEDS_MORE_DATA", ["MISSING_ALL_FILES"], q)

    # Gate 2: Unstructured images / PDF scans -> run offline local OCR preview if explicitly requested, else STOP & ask!
    if media_files and not ignore_media_files:
        media_names = ", ".join(p.name for p in media_files[:10])
        ocr_caps = detect_local_ocr_capabilities()
        if extract_media_local:
            wf_dir = _resolve_workflow_dir(root, name)
            if not (wf_dir / "workflow.json").exists():
                init_workflow(root, name, title=title, domain=domain)
            extracted_docs: List[Dict[str, Any]] = []
            staged_tables: List[Dict[str, Any]] = []
            redacted_summary: List[Dict[str, Any]] = []
            for mp in media_files:
                ex = extract_document_local(mp)
                extracted_docs.append(ex)
                staged_rows_in = ocr_result_to_staging_rows(ex)
                staged_tbl = stage_ocr_table(
                    staged_rows_in,
                    source_file=str(mp),
                    engine=str(ex.get("engine") or "local_ocr"),
                    equation=(("subtotal", "vat"), "total"),
                    required_fields=("invoice_no", "subtotal", "vat", "total"),
                    duplicate_key_column="invoice_no",
                    locale_number_format=locale_number_format,
                )
                staged_tables.append(staged_tbl)
                redacted_summary.append({
                    "file": mp.name,
                    "ok": bool(ex.get("ok")),
                    "status": ex.get("status"),
                    "engine": ex.get("engine"),
                    "pages": ex.get("pages", ex.get("total_pages", 1)),
                    "truncated_pages": ex.get("truncated_pages", 0),
                    "page_statuses": list(ex.get("page_statuses") or []),
                    "lines_detected": len(ex.get("lines") or []),
                    "min_confidence": ex.get("min_confidence", "1.0000" if ex.get("status") == "PDF_TEXT_LAYER_EXTRACTED" else "0"),
                    "staging_status": staged_tbl.get("status"),
                    "staging_digest": staged_tbl.get("staging_digest"),
                    "staged_rows": staged_tbl.get("total_rows", 0),
                    "verified_rows": staged_tbl.get("verified_count", 0),
                    "flagged_rows": staged_tbl.get("flagged_count", 0),
                    "can_export": bool(staged_tbl.get("can_export")),
                })
            combined_rows = [r for tbl in staged_tables for r in (tbl.get("rows") or [])]
            overall_digest = (
                staged_tables[0]["staging_digest"]
                if len(staged_tables) == 1
                else _compute_ocr_staging_digest(
                    combined_rows,
                    staged_tables[0].get("validation_config") if staged_tables else None,
                )
            )
            staging_p = wf_dir / "vault" / "ocr_intake_staging.0600.json"
            _write_json(
                staging_p,
                {
                    "extracted_utc": _utc_now(),
                    "documents": extracted_docs,
                    "staged_tables": staged_tables,
                    "rows": combined_rows,
                    "staging_digest": overall_digest,
                },
                mode_0600=True,
            )
            q = (
                [
                    f"Đã chạy trích xuất cục bộ (100% offline trên máy, không gửi ảnh lên cloud) cho {len(media_files)} file ({media_names}).",
                    "Kết quả đã lưu bảng trung gian bảo mật `0600` cục bộ. Anh/chị vui lòng rà soát & xác nhận các dòng/số liệu đã trích xuất (mọi dòng mờ hoặc lệch tổng sẽ gắn cờ đỏ `NEEDS_OCR_HUMAN_CHECK`) trước khi chốt vào quy trình nhé!",
                ]
                if lang == "vi"
                else [
                    f"Completed 100% offline local extraction for {len(media_files)} file(s) ({media_names}) into local `0600` staging.",
                    "Please inspect and confirm the staged OCR table (any low-confidence or math-mismatched rows stay flagged `NEEDS_OCR_HUMAN_CHECK`) before continuing.",
                ]
            )
            return _halt(
                "NEEDS_OCR_HUMAN_CHECK",
                ["OCR_STAGING_REQUIRES_HUMAN_REVIEW"],
                q,
                extra={
                    "local_ocr_capabilities": ocr_caps,
                    "ocr_extraction_summary": redacted_summary,
                    "ocr_staging_path": str(staging_p),
                },
            )
        ocr_hint_vi = (
            f"Máy hiện có sẵn công cụ đọc nội bộ offline (`{ocr_caps['recommended_engine']}`) nên có thể trích xuất trực tiếp trên máy không gửi ảnh lên cloud."
            if ocr_caps.get("has_local_ocr")
            else "Lưu ý: máy hiện chưa cài công cụ OCR cục bộ cho ảnh scan (chỉ đọc được PDF có lớp text)."
        )
        ocr_hint_en = (
            f"Local offline extraction is available on this machine (`{ocr_caps['recommended_engine']}`) without uploading images to cloud."
            if ocr_caps.get("has_local_ocr")
            else "Note: no local image OCR adapter was detected on this machine (only text-layer PDFs can be parsed locally)."
        )
        if not structured_files:
            q = (
                [
                    f"Phát hiện {len(media_files)} file ảnh chụp / PDF ({media_names}) chưa ở dạng bảng dữ liệu (Excel/CSV/XML). {ocr_hint_vi}",
                    "Anh/chị muốn gửi thêm file bảng gốc (XML/Excel/CSV) hay cho chạy bước trích xuất cục bộ ra bảng kiểm chứng (các dòng mờ/lệch tổng sẽ gắn cờ đỏ chờ anh/chị xác nhận) trước khi dựng quy trình?",
                    "Ngoài ra, anh/chị nhớ gửi kèm file kết quả kỳ trước hoặc biểu mẫu đầu ra mẫu nhé.",
                ]
                if lang == "vi"
                else [
                    f"Detected {len(media_files)} image/PDF file(s) ({media_names}) that are not structured tables yet. {ocr_hint_en}",
                    "Would you like to provide structured source files (Excel/CSV/XML) or run a verified local offline extraction step first? (Rows with low confidence or math mismatches are always flagged for human check.)",
                ]
            )
            return _halt(
                "NEEDS_MORE_DATA",
                ["UNSTRUCTURED_MEDIA_REQUIRES_EXTRACTION", "MISSING_STRUCTURED_DATA"],
                q,
                extra={"local_ocr_capabilities": ocr_caps},
            )
        q = (
            [
                f"Ngoài các file bảng ({', '.join(p.name for p in structured_files[:8])}), tôi còn thấy {len(media_files)} file ảnh/PDF ({media_names}). {ocr_hint_vi}",
                "Các file ảnh/PDF này là chứng từ đầu vào cần trích xuất thêm, hay chỉ là bản scan tham khảo đã có dữ liệu trong các file bảng trên? Xin xác nhận trước khi tôi phân tích tiếp.",
            ]
            if lang == "vi"
            else [
                f"Alongside structured files ({', '.join(p.name for p in structured_files[:8])}), I found {len(media_files)} image/PDF file(s) ({media_names}). {ocr_hint_en}",
                "Do these image/PDF files require extraction into tables, or are they already covered by the structured files and safe to skip? Please confirm before I proceed.",
            ]
        )
        return _halt(
            "NEEDS_USER_CLARIFICATION",
            ["UNSTRUCTURED_MEDIA_REQUIRES_EXTRACTION"],
            q,
            extra={"local_ocr_capabilities": ocr_caps},
        )

    # Gate 2b: Auxiliary Word/text/unknown docs -> confirm whether they hold business rules before ignoring!
    aux_files = doc_files + other_files
    if aux_files and not ignore_aux_files:
        aux_names = ", ".join(p.name for p in aux_files[:10])
        q = (
            [
                f"Phát hiện thêm {len(aux_files)} tài liệu không phải bảng tính ({aux_names}).",
                "Các file này có chứa hướng dẫn quy tắc nghiệp vụ cần đưa vào quy trình hay anh/chị muốn tôi bỏ qua và chỉ phân tích các file bảng?",
            ]
            if lang == "vi"
            else [
                f"Found {len(aux_files)} non-tabular document(s) ({aux_names}).",
                "Do these contain extra business rules we should review first, or should I ignore them and proceed with the structured tables only?",
            ]
        )
        return _halt("NEEDS_USER_CLARIFICATION", ["AUXILIARY_DOCS_CONFIRMATION_NEEDED"], q)

    if not structured_files:
        q = (
            [
                f"Chưa tìm thấy file bảng dữ liệu nào (hỗ trợ: {', '.join(sorted(_SUPPORTED_EXTS))}). "
                "Anh/chị vui lòng gửi bổ sung file dữ liệu đầu vào và file mẫu kết quả nhé."
            ]
            if lang == "vi"
            else [
                f"No supported structured files found (supported: {', '.join(sorted(_SUPPORTED_EXTS))}). Please provide input data files and a target output template/report."
            ]
        )
        return _halt("NEEDS_MORE_DATA", ["MISSING_STRUCTURED_DATA"], q)

    # Profile every structured file safely (turn encrypted/corrupt/0-sheet files into clean user questions!)
    profiles: List[Dict[str, Any]] = []
    unreadable: List[str] = []
    for p in structured_files:
        try:
            profiles.append(_profile_file(p))
        except (ValueError, DocumentSecurityError, OSError, zipfile.BadZipFile, IndexError) as exc:
            unreadable.append(f"{p.name} ({exc})")
    if unreadable:
        q = (
            [
                f"Không thể đọc được {len(unreadable)} file dữ liệu: {'; '.join(unreadable[:5])}.",
                "Anh/chị vui lòng kiểm tra lại file (không đặt mật khẩu, đúng định dạng Excel/CSV/XML) rồi gửi lại giúp tôi nhé.",
            ]
            if lang == "vi"
            else [
                f"Could not parse {len(unreadable)} file(s): {'; '.join(unreadable[:5])}. Please check the file format (unencrypted Excel/CSV/XML) and re-upload."
            ]
        )
        return _halt("NEEDS_USER_CLARIFICATION", ["UNREADABLE_STRUCTURED_FILE"], q)

    # Gate 3: Only 1 structured file -> determine whether Input or Output/Template is missing!
    if len(profiles) == 1 and not (output_file and primary_input_file):
        only = profiles[0]
        if output_file and Path(output_file).resolve() == only["path"].resolve():
            is_only_output = True
        elif primary_input_file and Path(primary_input_file).resolve() == only["path"].resolve():
            is_only_output = False
        else:
            is_only_output = only["out_score"] > 0 or len(only["rows"]) == 0

        if is_only_output:
            q = (
                [
                    f"Tôi đã nhận được file mẫu đầu ra / kết quả `{only['name']}` ({len(only['headers'])} cột: {', '.join(only['headers'][:8])}), nhưng **đang thiếu tài liệu dữ liệu gốc đầu vào**.",
                    "Anh/chị vui lòng bổ sung 1 bộ file dữ liệu đầu vào thực tế (cùng file đối chiếu phụ nếu có) để hệ thống đối chiếu và suy luận quy trình nhé.",
                ]
                if lang == "vi"
                else [
                    f"I received the output/template file `{only['name']}` ({len(only['headers'])} columns), but **sample raw input files are missing**.",
                    "Please provide the corresponding raw input document(s) so I can align columns and infer the workflow rules.",
                ]
            )
            return _halt("NEEDS_MORE_DATA", ["MISSING_INPUT_DATA"], q)
        q = (
            [
                f"Tôi đã nhận được file dữ liệu đầu vào `{only['name']}` ({len(only['rows'])} dòng, {len(only['headers'])} cột), nhưng **đang thiếu file kết quả mẫu kỳ trước hoặc biểu mẫu đầu ra**.",
                "Anh/chị vui lòng gửi bổ sung file báo cáo/kết quả đã hoàn thiện từ kỳ trước (hoặc file mẫu trống đúng các cột cần xuất) để tôi suy luận chính xác biểu mẫu và quy tắc xử lý nhé.",
            ]
            if lang == "vi"
            else [
                f"I received the input file `{only['name']}` ({len(only['rows'])} rows, {len(only['headers'])} columns), but **a past completed output report or blank output template is missing**.",
                "Please provide a completed sample output or target template file before I proceed.",
            ]
        )
        return _halt("NEEDS_MORE_DATA", ["MISSING_OUTPUT_TEMPLATE"], q)

    # Gate 4: Multiple files -> verify clear Output/Template identification
    if output_file:
        out_raw = Path(output_file)
        out_p = out_raw.resolve()
        out_prof = next((pr for pr in profiles if pr["path"].resolve() == out_p), None)
        if out_prof is None:
            try:
                out_prof = _profile_file(out_p)
            except (ValueError, DocumentSecurityError, OSError, zipfile.BadZipFile, IndexError) as exc:
                q = (
                    [f"Không thể đọc được file mẫu đầu ra `{out_raw.name}` ({exc}). Anh/chị vui lòng kiểm tra lại định dạng file nhé."]
                    if lang == "vi"
                    else [f"Could not parse target output file `{out_raw.name}` ({exc}). Please check the file format."]
                )
                return _halt("NEEDS_USER_CLARIFICATION", ["UNREADABLE_STRUCTURED_FILE"], q)
    else:
        positive_outs = [pr for pr in profiles if pr["out_score"] > 0]
        if not positive_outs:
            names_str = ", ".join(f"`{pr['name']}`" for pr in profiles)
            q = (
                [
                    f"Tôi thấy các file {names_str} có vẻ **đều là dữ liệu đầu vào** và chưa nhận diện rõ file nào là **file kết quả mẫu / biểu mẫu đầu ra**.",
                    "Anh/chị vui lòng gửi bổ sung file kết quả kỳ trước / biểu mẫu đầu ra, hoặc chỉ rõ giúp tôi file nào trong danh sách trên là kết quả đầu ra nhé!",
                ]
                if lang == "vi"
                else [
                    f"All detected files ({names_str}) look like **raw input sources**, and no output report/template could be identified with certainty.",
                    "Please supply your target output report/template or specify which file is the expected output.",
                ]
            )
            return _halt("NEEDS_MORE_DATA", ["MISSING_OUTPUT_TEMPLATE"], q)
        if len(positive_outs) >= 2:
            cands = ", ".join(f"`{pr['name']}`" for pr in positive_outs[:5])
            q = (
                [
                    f"Phát hiện nhiều file có thể là báo cáo/biểu mẫu đầu ra ({cands}) nhưng chưa rõ file nào là mẫu chuẩn cuối cùng.",
                    "Anh/chị xác nhận giúp tôi chính xác 1 file kết quả chuẩn cần dùng để dựng quy trình nhé!",
                ]
                if lang == "vi"
                else [
                    f"Multiple candidate output/template files were detected ({cands}).",
                    "Please specify which exact file is the canonical target output/template before I proceed.",
                ]
            )
            return _halt("NEEDS_USER_CLARIFICATION", ["AMBIGUOUS_MULTIPLE_OUTPUTS"], q)
        out_prof = positive_outs[0]

    input_profs = [pr for pr in profiles if pr["path"].resolve() != out_prof["path"].resolve()]
    if not input_profs:
        q = (
            [
                f"Đã xác định file kết quả mẫu `{out_prof['name']}` nhưng chưa có file dữ liệu gốc đầu vào nào đi kèm.",
                "Anh/chị vui lòng bổ sung file dữ liệu đầu vào mẫu nhé!",
            ]
            if lang == "vi"
            else [
                f"Target output `{out_prof['name']}` was found, but no raw input files were provided. Please add your sample input file(s)."
            ]
        )
        return _halt("NEEDS_MORE_DATA", ["MISSING_INPUT_DATA"], q)

    # Gate 5: Blank output template (0 historical rows) -> save editable draft skeleton, STOP & ask rules!
    if len(out_prof["rows"]) == 0:
        in_names = ", ".join(f"`{p['name']}`" for p in input_profs)
        tpl_insp = inspect_template(out_prof["path"])
        hdr_names = ", ".join(f"`{h}`" for h in tpl_insp.headers)
        q = (
            [
                f"Tôi đã đọc được file đầu vào ({in_names}) và **biểu mẫu đầu ra trống** `{out_prof['name']}` gồm {len(tpl_insp.headers)} cột ({hdr_names}).",
                "Vì biểu mẫu hiện chưa có dòng kết quả mẫu từ kỳ trước để tự đối chiếu ngược quy tắc, anh/chị vui lòng chọn 1 trong 2 cách sau (tôi không tự bịa quy tắc):",
                "  (a) Gửi thêm 1 file kết quả đã làm xong của kỳ trước để tôi tự đối chiếu ngược quy tắc lọc và ánh xạ cột; HOẶC",
                "  (b) Cho tôi biết ngắn gọn bằng tiếng Việt: (1) Cột nào ở đầu vào đi vào cột nào ở đầu ra? (2) Dòng nào cần loại bỏ? (3) Quy tắc phân loại / tính toán nào bắt buộc áp dụng?",
            ]
            if lang == "vi"
            else [
                f"I read your input file(s) ({in_names}) and the **blank output template** `{out_prof['name']}` ({len(tpl_insp.headers)} columns: {hdr_names}).",
                "Because the template has 0 historical rows to reverse-engineer rules from, please either (a) add one past completed report, OR (b) describe the column mappings, row filter rules, and classification/calculation rules.",
            ]
        )
        draft_meta = _persist_blank_template_draft(
            root, name, title, domain, input_profs, out_prof, scale_money, q,
            primary_input_file=Path(primary_input_file) if primary_input_file else None,
            locale_number_format=locale_number_format,
        )
        return _halt("NEEDS_USER_CLARIFICATION", ["EMPTY_TEMPLATE_RULES_REQUIRED"], q, extra=draft_meta)

    # Gate 6: Strict join-key check — halt fail-closed on missing key, tie, empty/duplicate output keys, or overlap < 1.0!
    if primary_input_file is not None:
        pi_res = Path(primary_input_file).resolve()
        candidate_profs = [pr for pr in input_profs if pr["path"].resolve() == pi_res] or input_profs
    else:
        candidate_profs = input_profs

    best_det: Optional[Dict[str, Any]] = None
    best_prof: Optional[Dict[str, Any]] = None
    scored_files: List[Tuple[float, int, Dict[str, Any], Dict[str, Any]]] = []
    for pr in candidate_profs:
        det = _find_best_join_key_detailed(pr, out_prof, locale_number_format=locale_number_format)
        scored_files.append((det["overlap"], len(det["matched_values"]), pr, det))
    scored_files.sort(key=lambda x: (x[0], x[1]), reverse=True)
    if scored_files:
        best_prof = scored_files[0][2]
        best_det = scored_files[0][3]
        if (
            primary_input_file is None
            and len(scored_files) >= 2
            and scored_files[0][0] > 0.0
            and abs(scored_files[0][0] - scored_files[1][0]) < 1e-9
            and scored_files[0][1] == scored_files[1][1]
        ):
            tied_files = [x[2]["name"] for x in scored_files[:4] if abs(x[0] - scored_files[0][0]) < 1e-9 and x[1] == scored_files[0][1]]
            q = (
                [
                    f"Phát hiện nhiều file đầu vào có cùng độ khớp khóa nối với file kết quả ({', '.join(tied_files)}).",
                    "Anh/chị xác nhận giúp chính xác file nào là nguồn đầu vào chính (`primary_input`) nhé!",
                ]
                if lang == "vi"
                else [
                    f"Multiple input files tied equally on join-key overlap with the output ({', '.join(tied_files)}).",
                    "Please specify which file is the canonical primary input before I proceed.",
                ]
            )
            return _halt("NEEDS_USER_CLARIFICATION", ["AMBIGUOUS_PRIMARY_INPUT_TIE"], q)

    if best_det is None or best_det["overlap"] <= 0.0:
        in_summary = "; ".join(f"`{pr['name']}` ({', '.join(pr['headers'][:6])})" for pr in input_profs)
        q = (
            [
                f"Không tìm thấy cột định danh chung khớp dữ liệu giữa tài liệu đầu vào ({in_summary}) và file kết quả `{out_prof['name']}` ({', '.join(out_prof['headers'][:6])}).",
                "Có thể file đầu vào và file kết quả thuộc 2 kỳ khác nhau, hoặc mã định danh đã bị đổi định dạng. Anh/chị vui lòng kiểm tra lại đúng cặp file cùng kỳ hoặc chỉ rõ cột khóa nối giữa 2 file giúp tôi nhé!",
            ]
            if lang == "vi"
            else [
                f"Could not find a matching identifier column linking inputs ({in_summary}) to historical output `{out_prof['name']}`.",
                "Please verify both files come from the same period or tell me which input column matches which output key column.",
            ]
        )
        return _halt("NEEDS_USER_CLARIFICATION", ["AMBIGUOUS_JOIN_KEY"], q)

    if len(best_det.get("tied_candidates") or []) >= 2:
        ties = ", ".join(f"`{ic} <-> {oc}`" for ic, oc, _ in best_det["tied_candidates"][:5])
        q = (
            [
                f"Phát hiện nhiều cặp cột khóa nối hòa điểm nhau giữa `{best_prof['name'] if best_prof else ''}` và `{out_prof['name']}`: {ties}.",
                "Hệ thống dừng lại để tránh tự chọn nhầm khóa nối. Anh/chị xác nhận giúp chính xác cặp cột định danh duy nhất nào là khóa chính nhé!",
            ]
            if lang == "vi"
            else [
                f"Multiple join-key column pairs tied equally between `{best_prof['name'] if best_prof else ''}` and `{out_prof['name']}`: {ties}.",
                "Stopping fail-closed instead of guessing. Please specify which exact column pair is the canonical primary join key.",
            ]
        )
        return _halt(
            "NEEDS_USER_CLARIFICATION",
            ["AMBIGUOUS_JOIN_KEY_TIE"],
            q,
            extra={"tied_join_candidates": best_det["tied_candidates"]},
        )

    if int(best_det.get("empty_out_keys", 0)) > 0 or int(best_det.get("duplicate_out_keys", 0)) > 0:
        q = (
            [
                f"Cột khóa `{best_det['out_key']}` trong file kết quả `{out_prof['name']}` có "
                f"{best_det['empty_out_keys']} dòng trống mã và {best_det['duplicate_out_keys']} dòng trùng mã.",
                "Hệ thống không tự ghép khi khóa kết quả bị trống hoặc trùng. Anh/chị kiểm tra lại file kết quả mẫu hoặc chỉ rõ cột khóa duy nhất giúp tôi nhé!",
            ]
            if lang == "vi"
            else [
                f"Join key `{best_det['out_key']}` in `{out_prof['name']}` contains "
                f"{best_det['empty_out_keys']} empty key(s) and {best_det['duplicate_out_keys']} duplicate key(s).",
                "Refusing to auto-link ambiguous output rows. Please clean the sample output or specify a unique key column.",
            ]
        )
        return _halt("NEEDS_USER_CLARIFICATION", ["INVALID_OUTPUT_JOIN_KEY"], q)

    if float(best_det.get("overlap", 0.0)) < 1.0:
        matched_n = len(best_det.get("matched_values") or set())
        total_n = int(best_det.get("total_out_rows", 0))
        q = (
            [
                f"File kết quả mẫu `{out_prof['name']}` có **{total_n}** dòng nhưng tài liệu đầu vào chỉ phủ được **{matched_n}/{total_n}** dòng (độ phủ `{round(best_det['overlap'] * 100, 1)}% < 100%`).",
                "Có thể còn thiếu file chứng từ đầu vào của cùng kỳ hoặc một số dòng trong báo cáo mẫu được nhập tay từ nguồn khác. Anh/chị bổ sung đủ file đầu vào hoặc giải thích các dòng thiếu giúp tôi trước khi dựng quy trình nhé!",
            ]
            if lang == "vi"
            else [
                f"Sample output `{out_prof['name']}` has **{total_n}** row(s) but inputs only cover **{matched_n}/{total_n}** (`{round(best_det['overlap'] * 100, 1)}% < 100%`).",
                "Stopping fail-closed: some input documents may be missing. Please attach the missing source files or clarify the unmatched output rows.",
            ]
        )
        return _halt("NEEDS_MORE_DATA", ["INCOMPLETE_INPUT_COVERAGE"], q)

    # Pass ONLY the exact authorized structured files to discovery (never re-scan parent folders!)
    disc = discover_workflow_from_folder(
        root,
        name,
        folder=Path(folder).resolve() if folder is not None else None,
        explicit_files=structured_files,
        title=title,
        domain=domain,
        output_file=out_prof["path"],
        primary_input_file=Path(primary_input_file) if primary_input_file else None,
        scale_money=scale_money,
        locale_number_format=locale_number_format,
    )
    bp = json.loads(Path(disc["blueprint_path"]).read_text(encoding="utf-8"))
    gold = (disc.get("backtest") or {}).get("gold_comparison") or {}
    exact_pass = _is_exact_backtest_pass(disc.get("backtest"))
    open_qs = list(disc.get("open_questions") or [])

    # Gate 7: If exact integer backtest did NOT pass OR open questions remain -> STOP & ASK (ZERO raw PII!)
    if not exact_pass or open_qs:
        missing_codes: List[str] = []
        questions: List[str] = []
        if not exact_pass:
            missing_codes.append("BACKTEST_INCOMPLETE")
            missing_cnt = len(gold.get("missing_keys") or [])
            extra_cnt = len(gold.get("extra_keys") or [])
            mm_list = gold.get("mismatches") or []
            mm_cols = sorted({str(m.get("column") or "") for m in mm_list if m.get("column")})
            if lang == "vi":
                questions.append(
                    f"Khi đối chiếu thử lại trên file kết quả cũ, hiện khớp **{gold.get('cells_matched', 0)}/{gold.get('cells_checked', 0)}** ô "
                    f"(thiếu {missing_cnt} dòng, dư {extra_cnt} dòng, lệch {len(mm_list)} ô). "
                    "Tôi đã dừng lại để hỏi anh/chị bổ sung quy tắc còn thiếu (không tự đoán và không đưa giá trị nhạy cảm ra khung chat):"
                )
                if extra_cnt:
                    questions.append(f"- Có {extra_cnt} dòng ở file đầu vào bị loại trong báo cáo cũ nhưng chưa có quy tắc giải thích. Điều kiện loại bỏ các dòng này là gì?")
                if missing_cnt:
                    questions.append(f"- Có {missing_cnt} dòng có trong báo cáo cũ nhưng bị bộ lọc tự suy luận loại nhầm. Ngoại lệ nào cần giữ lại?")
                if mm_cols:
                    questions.append(f"- Có {len(mm_list)} ô còn lệch giá trị tại các cột: {', '.join(f'`{c}`' for c in mm_cols)}. Anh/chị giải thích giúp quy tắc tính/phân loại các cột này nhé!")
            else:
                questions.append(
                    f"Sample replay matched **{gold.get('cells_matched', 0)}/{gold.get('cells_checked', 0)}** cells "
                    f"(missing_rows={missing_cnt}, extra_rows={extra_cnt}, mismatched_cells={len(mm_list)}). "
                    "I stopped rather than guessing (raw sensitive values withheld):"
                )
                if extra_cnt:
                    questions.append(f"- Why were {extra_cnt} input row(s) excluded from your past output?")
                if missing_cnt:
                    questions.append(f"- Why were {missing_cnt} past output row(s) kept despite inferred filters?")
                if mm_cols:
                    questions.append(f"- Mismatched columns: {mm_cols}. Please clarify the rule for these columns.")
        for q_item in open_qs:
            if "dropped row" in q_item.lower():
                if "UNEXPLAINED_DROPPED_ROWS" not in missing_codes:
                    missing_codes.append("UNEXPLAINED_DROPPED_ROWS")
            elif "derived column" in q_item.lower():
                if "UNEXPLAINED_DERIVED_COLUMNS" not in missing_codes:
                    missing_codes.append("UNEXPLAINED_DERIVED_COLUMNS")
            questions.append(f"- {q_item}")

        return _halt(
            "NEEDS_USER_CLARIFICATION",
            missing_codes or ["NEEDS_RULE_CLARIFICATION"],
            questions,
            extra={
                "workflow_draft_created": True,
                "blueprint_sha256": bp["blueprint_sha256"],
                "blueprint_path": disc["blueprint_path"],
                "report_md_path": disc["report_md_path"],
                "backtest_summary": {
                    "cells_matched": gold.get("cells_matched", 0),
                    "cells_checked": gold.get("cells_checked", 0),
                    "expected_rows": gold.get("expected_rows", 0),
                    "actual_rows": gold.get("actual_rows", 0),
                    "exact_match": exact_pass,
                },
                "inferred_summary": disc["inferred_summary"],
            },
        )

    # Gate 8: Complete & Exact Match -> Issue single-use SQLite approval challenge & WAIT for trusted human confirmation!
    wf_dir = _resolve_workflow_dir(root, disc["workflow"])
    ledger = ApprovalLedger(wf_dir / "vault" / "approvals.sqlite")
    staging_challenge = ledger.issue_challenge(
        workflow=disc["workflow"],
        scope="blueprint_confirm",
        target_digest=bp["blueprint_sha256"],
        export_mode="staging_replay",
    )
    human_summary = _render_human_confirmation_summary(disc, bp, lang)
    return _sanitize_payload({
        "ok": True,
        "status": "READY_FOR_USER_CONFIRMATION",
        "workflow": disc["workflow"],
        "domain": domain,
        "blueprint_sha256": bp["blueprint_sha256"],
        "approval_challenge": staging_challenge,
        "agent_must_stop_and_ask": True,
        "do_not_auto_proceed": True,
        "ready_for_confirmation": True,
        "missing_codes": [],
        "file_inventory": inventory,
        "blueprint_path": disc["blueprint_path"],
        "report_md_path": disc["report_md_path"],
        "backtest_summary": {
            "cells_matched": gold.get("cells_matched", 0),
            "cells_checked": gold.get("cells_checked", 0),
            "expected_rows": gold.get("expected_rows", 0),
            "actual_rows": gold.get("actual_rows", 0),
            "exact_match": True,
        },
        "inferred_summary": disc["inferred_summary"],
        "human_summary_report": human_summary,
        "agent_instructions": (
            "Present `human_summary_report` to the user in plain language (NO terminal commands!). "
            "WAIT for explicit human approval signed externally by the owner's Ed25519 private key (`approval_token` for "
            "`approval_challenge.challenge_id`). Never self-approve! First confirm `export_mode='staging_replay'`, "
            "pass owner-sealed blind cross-period Holdout (`kintsugi_workflow_run` with `holdout_expected_file` + `holdout_oracle_envelope`), "
            "then approve `export_mode='production'`."
        ),
    })


def render_conversational_workflow_skill_md() -> str:
    """Render the zero-CLI conversational Workflow Builder skill compiled into `.claude/skills/`."""
    return (
        "---\n"
        "name: kintsugi-workflow-builder\n"
        'description: "Zero-CLI Conversational Workflow Builder for ANY industry (accounting, audit, HR, sales, operations, legal, CEO reporting). Automatically guides non-technical users, stops fail-closed on missing inputs/templates/rules, never shows terminal commands, and locks/packages only after explicit digest-bound user confirmation."\n'
        'tags: ["workflow", "no-cli", "accounting", "hr", "sales", "audit", "operations", "privacy-vault", "fail-closed"]\n'
        "---\n\n"
        "# Kintsugi Zero-CLI Conversational Workflow Builder (`@WORKFLOW_BUILDER/1`)\n\n"
        "## 4 Non-Negotiable Behavioral Laws for AI Agents\n\n"
        "1. **ZERO-CLI UX FOR END-USERS:** NEVER ask business/non-technical users to open a terminal or type `kintsugi workflow ...` commands. "
        "Execute MCP tools (`kintsugi_workflow_*`) silently behind the scenes and communicate 100% in clear, natural language.\n"
        "2. **WHEN USER ASKS 'HOW DO I CREATE A NEW WORKFLOW?' (ANY INDUSTRY):** Call `kintsugi_workflow_intake_guide` "
        "and clearly request these materials in plain language:\n"
        "   - Workflow name & goal/industry\n"
        "   - Sample **Input** documents (primary raw files + secondary cross-check files)\n"
        "   - Past completed **Output** report OR blank **Output Template**\n"
        "   - Special business rules/exceptions & local privacy preferences (optional)\n"
        "3. **FAIL-CLOSED MISSING-DATA GATE (NEVER GUESS OR AUTO-PROCESS):** Whenever a user attaches files or shares a folder, ALWAYS run `kintsugi_workflow_intake_check` first.\n"
        "   - If `agent_must_stop_and_ask == true` (`NEEDS_MORE_DATA` or `NEEDS_USER_CLARIFICATION` — missing inputs, missing output/template, unextracted images/PDFs, auxiliary docs, blank template needing rules, ambiguous join key, unexplained dropped rows/derived columns, or non-exact sample replay):\n"
        "   - **STOP IMMEDIATELY**, ask the user for the exact missing files or clarifications from `questions_for_user`, and **WAIT**. Never invent formulas, echo raw PII, or proceed silently.\n"
        "4. **EXPLICIT DIGEST-BOUND CONFIRMATION, ALLOWLIST DLP ZIP & BLIND HOLDOUT:** When `status == READY_FOR_USER_CONFIRMATION`, present `human_summary_report` (including dynamic `period_window` behavior so future months run via `period='YYYY-MM'` without editing rules) and ask the user to confirm or request customizations (`kintsugi_workflow_customize`). "
        "Call `kintsugi_workflow_confirm(..., approved=true, expected_blueprint_sha256=<blueprint_sha256>, export_mode='production', approved_by=<human_owner>)` **ONLY AFTER** the human owner explicitly approves (`export_mode='unverified_template_only'` is strictly reserved for blank templates stamped NOT FOR BOOK CLOSING; `GOLD_MISMATCH` is always blocked). "
        "Before closing books on a new period, verify blind cross-period Holdout via `kintsugi_workflow_run(..., period='YYYY-MM', holdout_expected_file=...)` to earn `PRODUCTION_VERIFIED`.\n"
    )
