"""Zero-dependency tabular & document I/O for Kintsugi Workflow Base.

Supports CSV, TSV, JSON/JSONL, e-invoice XML (with fail-closed XXE/DTD guard),
and OpenXML XLSX (stdlib zipfile + ElementTree with ZIP-bomb & path guards).
Preserves Excel formula metadata, merged-cell detection, and hidden-row detection.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as _xml_escape

MAX_DOCUMENT_BYTES = 25 * 1024 * 1024  # 25 MiB cap per file
MAX_XLSX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB ZIP-bomb cap
MAX_XLSX_ENTRIES = 512

_XML_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_CELL_REF_RE = re.compile(r"^([A-Z]+)([0-9]+)$")
_DTD_OR_ENTITY_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class DocumentSecurityError(ValueError):
    """Raised fail-closed on XXE/DTD, ZIP-bomb, symlink, or path-escape input."""


@dataclass
class SheetInspection:
    sheet_name: str
    headers: List[str]
    header_row: int
    data_start_row: int
    row_count: int
    formulas: Dict[str, str] = field(default_factory=dict)
    merged_cells: List[str] = field(default_factory=list)
    hidden_rows: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sheet_name": self.sheet_name,
            "headers": list(self.headers),
            "header_row": self.header_row,
            "data_start_row": self.data_start_row,
            "row_count": self.row_count,
            "formulas": dict(self.formulas),
            "merged_cells": list(self.merged_cells),
            "hidden_rows": list(self.hidden_rows),
        }


def _safe_read_bytes(path: Path, max_bytes: int = MAX_DOCUMENT_BYTES) -> bytes:
    """Read a regular non-symlink file with bounded size."""
    p = Path(path)
    if p.is_symlink():
        raise DocumentSecurityError(f"SYMLINK_REJECTED: refusing symlink input {p}")
    st = os.lstat(p)
    if st.st_size > max_bytes:
        raise DocumentSecurityError(
            f"FILE_TOO_LARGE: {p.name} ({st.st_size} bytes > {max_bytes})"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags)
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except Exception:
        raise
    if len(raw) > max_bytes:
        raise DocumentSecurityError(f"FILE_TOO_LARGE: {p.name} exceeded {max_bytes} bytes")
    return raw


def _parse_xml_safe(raw: bytes, label: str = "xml") -> ET.Element:
    """Parse XML fail-closed against DTD/XXE/entity expansion."""
    if _DTD_OR_ENTITY_RE.search(raw[:65536]):
        raise DocumentSecurityError(f"XML_DTD_FORBIDDEN: rejected DOCTYPE/ENTITY in {label}")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"XML_PARSE_ERROR ({label}): {exc}") from exc


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _index_to_col_letters(idx: int) -> str:
    n = idx + 1
    out: List[str] = []
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out.append(chr(ord("A") + rem))
    return "".join(reversed(out))


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _read_xlsx_zip_safe(path: Path) -> Tuple[List[str], Dict[str, Tuple[List[List[str]], Dict[str, str], List[str], List[int]]]]:
    """Read XLSX sheets safely using stdlib zipfile + XML without external deps."""
    raw = _safe_read_bytes(path)
    zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    try:
        infos = zf.infolist()
        if len(infos) > MAX_XLSX_ENTRIES:
            raise DocumentSecurityError(f"XLSX_TOO_MANY_ENTRIES: {len(infos)} > {MAX_XLSX_ENTRIES}")
        total_uncompressed = 0
        for info in infos:
            if ".." in Path(info.filename).parts or info.filename.startswith("/"):
                raise DocumentSecurityError(f"XLSX_PATH_ESCAPE: {info.filename}")
            total_uncompressed += max(0, info.file_size)
            if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
                raise DocumentSecurityError("XLSX_ZIP_BOMB: uncompressed payload exceeds cap")

        shared_strings: List[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            ss_root = _parse_xml_safe(zf.read("xl/sharedStrings.xml"), "xl/sharedStrings.xml")
            for si in ss_root:
                if _local_tag(si.tag) == "si":
                    parts = [el.text or "" for el in si.iter() if _local_tag(el.tag) == "t"]
                    shared_strings.append("".join(parts))

        # Map workbook sheet names to targets via workbook.xml + rels
        sheet_targets: List[Tuple[str, str]] = []
        if "xl/workbook.xml" in zf.namelist():
            wb_root = _parse_xml_safe(zf.read("xl/workbook.xml"), "xl/workbook.xml")
            rel_map: Dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in zf.namelist():
                rels_root = _parse_xml_safe(
                    zf.read("xl/_rels/workbook.xml.rels"), "xl/_rels/workbook.xml.rels"
                )
                for rel in rels_root:
                    rid = rel.attrib.get("Id", "")
                    tgt = rel.attrib.get("Target", "")
                    if rid and tgt:
                        norm = tgt.lstrip("/")
                        if not norm.startswith("xl/"):
                            norm = f"xl/{norm}"
                        rel_map[rid] = norm
            for el in wb_root.iter():
                if _local_tag(el.tag) == "sheet":
                    name = el.attrib.get("name", "Sheet1")
                    rid = next(
                        (v for k, v in el.attrib.items() if k.endswith("}id") or k == "r:id"),
                        "",
                    )
                    tgt = rel_map.get(rid, "")
                    if tgt and tgt in zf.namelist():
                        sheet_targets.append((name, tgt))

        if not sheet_targets:
            for name in sorted(zf.namelist()):
                if name.startswith("xl/worksheets/sheet") and name.endswith(".xml"):
                    sheet_targets.append((Path(name).stem, name))

        sheets_out: Dict[str, Tuple[List[List[str]], Dict[str, str], List[str], List[int]]] = {}
        sheet_order: List[str] = []
        for sheet_name, member in sheet_targets:
            sheet_order.append(sheet_name)
            root = _parse_xml_safe(zf.read(member), member)
            grid_rows: Dict[int, Dict[int, str]] = {}
            formulas: Dict[str, str] = {}
            merged_cells: List[str] = []
            hidden_rows: List[int] = []
            max_col = 0
            max_row = 0

            for el in root.iter():
                ltag = _local_tag(el.tag)
                if ltag == "mergeCell":
                    ref = el.attrib.get("ref", "")
                    if ref:
                        merged_cells.append(ref)
                elif ltag == "row":
                    r_num = int(el.attrib.get("r", "0") or "0")
                    if el.attrib.get("hidden") in ("1", "true", "True") and r_num > 0:
                        hidden_rows.append(r_num)
                    cur_col = 0
                    for cell in el:
                        if _local_tag(cell.tag) != "c":
                            continue
                        cref = cell.attrib.get("r", "")
                        m = _CELL_REF_RE.match(cref)
                        if m:
                            c_idx = _col_letters_to_index(m.group(1))
                            r_idx = int(m.group(2))
                        else:
                            c_idx = cur_col
                            r_idx = r_num if r_num > 0 else max_row + 1
                            cref = f"{_index_to_col_letters(c_idx)}{r_idx}"
                        cur_col = c_idx + 1
                        max_col = max(max_col, c_idx + 1)
                        max_row = max(max_row, r_idx)

                        ctype = cell.attrib.get("t", "")
                        val = ""
                        for child in cell:
                            ctag = _local_tag(child.tag)
                            if ctag == "f":
                                ftext = (child.text or "").strip()
                                if ftext:
                                    formulas[cref] = f"={ftext}" if not ftext.startswith("=") else ftext
                            elif ctag == "v":
                                raw_v = child.text or ""
                                if ctype == "s":
                                    si_idx = int(raw_v) if raw_v.isdigit() else -1
                                    val = shared_strings[si_idx] if 0 <= si_idx < len(shared_strings) else ""
                                elif ctype == "b":
                                    val = "TRUE" if raw_v == "1" else "FALSE"
                                else:
                                    val = raw_v
                            elif ctag == "is":
                                val = "".join(t.text or "" for t in child.iter() if _local_tag(t.tag) == "t")
                        grid_rows.setdefault(r_idx, {})[c_idx] = val

            rows_list: List[List[str]] = []
            for r_idx in range(1, max_row + 1):
                rmap = grid_rows.get(r_idx, {})
                rows_list.append([rmap.get(c, "") for c in range(max_col)])
            sheets_out[sheet_name] = (rows_list, formulas, merged_cells, sorted(set(hidden_rows)))
        return sheet_order, sheets_out
    finally:
        zf.close()


def _detect_header_row(rows: List[List[str]]) -> int:
    """Return 1-based index of the most probable header row."""
    best_idx = 1
    best_score = -1
    for i, row in enumerate(rows[:15], start=1):
        non_empty = [c.strip() for c in row if c.strip()]
        if not non_empty:
            continue
        # Prefer first wide row with distinct non-numeric text headers
        text_like = sum(1 for c in non_empty if not re.fullmatch(r"[-+]?[0-9.,]+", c))
        score = len(non_empty) * 2 + text_like
        if score > best_score:
            best_score = score
            best_idx = i
    return best_idx


def _extract_xml_records(root: ET.Element) -> Tuple[List[str], List[Dict[str, str]]]:
    """Extract flat or repeating records from e-invoice/business XML safely."""
    # Look for repeating sibling groups with child elements (e.g. <Invoice>, <HDon>, <Row>, <Item>)
    best_group: List[ET.Element] = []
    for parent in [root, *list(root.iter())]:
        by_tag: Dict[str, List[ET.Element]] = {}
        for child in list(parent):
            if list(child):
                by_tag.setdefault(_local_tag(child.tag), []).append(child)
        for group in by_tag.values():
            if len(group) >= 2 and len(group) > len(best_group):
                best_group = group

    if not best_group:
        # Single invoice document -> flatten leaf tags into 1 record
        rec: Dict[str, str] = {}
        for el in root.iter():
            if not list(el) and el.text and el.text.strip():
                key = _local_tag(el.tag)
                if key not in rec:
                    rec[key] = el.text.strip()
        return list(rec.keys()), ([rec] if rec else [])

    records: List[Dict[str, str]] = []
    headers: List[str] = []
    seen_headers = set()
    for node in best_group:
        rec = {}
        for el in node.iter():
            if el is node:
                continue
            if not list(el) and el.text is not None:
                key = _local_tag(el.tag)
                if key not in rec:
                    rec[key] = el.text.strip()
                    if key not in seen_headers:
                        seen_headers.add(key)
                        headers.append(key)
        if rec:
            records.append(rec)
    return headers, records


def read_records(
    path: Path,
    *,
    sheet_name: Optional[str] = None,
    header_row: Optional[int] = None,
    skip_formula_summary_rows: bool = True,
) -> Tuple[List[str], List[Dict[str, str]], Dict[str, Any]]:
    """Read tabular records from CSV, TSV, JSON, JSONL, XML, or XLSX."""
    p = Path(path)
    ext = p.suffix.lower()
    meta: Dict[str, Any] = {"path": str(p), "format": ext.lstrip(".")}

    if ext in (".csv", ".tsv"):
        raw = _safe_read_bytes(p)
        text = raw.decode("utf-8-sig")
        delim = "\t" if ext == ".tsv" else ","
        if ext == ".csv":
            sample = text[:4096]
            if sample.count(";") > sample.count(",") and sample.count(";") > 0:
                delim = ";"
        reader = csv.DictReader(io.StringIO(text), delimiter=delim)
        headers = [str(h).strip() for h in (reader.fieldnames or []) if h is not None]
        rows: List[Dict[str, str]] = []
        for idx, row in enumerate(reader, start=2):
            cleaned = {str(k).strip(): ("" if v is None else str(v).strip()) for k, v in row.items() if k is not None}
            if any(cleaned.values()):
                cleaned["_source_row"] = str(idx)
                rows.append(cleaned)
        meta["row_count"] = len(rows)
        return headers, rows, meta

    if ext in (".json", ".jsonl"):
        raw = _safe_read_bytes(p)
        text = raw.decode("utf-8-sig").strip()
        items: List[Dict[str, Any]] = []
        if ext == ".jsonl":
            for ln in text.splitlines():
                ln = ln.strip()
                if ln:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        items.append(obj)
        else:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                items = [x for x in parsed if isinstance(x, dict)]
            elif isinstance(parsed, dict):
                for key in ("records", "rows", "items", "data", "invoices"):
                    if isinstance(parsed.get(key), list):
                        items = [x for x in parsed[key] if isinstance(x, dict)]
                        break
                else:
                    items = [parsed]
        headers = []
        seen = set()
        rows = []
        for idx, obj in enumerate(items, start=1):
            rec: Dict[str, str] = {}
            for k, v in obj.items():
                ks = str(k).strip()
                rec[ks] = "" if v is None else str(v).strip()
                if ks not in seen and not ks.startswith("_"):
                    seen.add(ks)
                    headers.append(ks)
            rec.setdefault("_source_row", str(idx))
            rows.append(rec)
        meta["row_count"] = len(rows)
        return headers, rows, meta

    if ext == ".xml":
        raw = _safe_read_bytes(p)
        root = _parse_xml_safe(raw, p.name)
        headers, recs = _extract_xml_records(root)
        for idx, r in enumerate(recs, start=1):
            r["_source_row"] = str(idx)
        meta["row_count"] = len(recs)
        return headers, recs, meta

    if ext == ".xlsx":
        order, sheets = _read_xlsx_zip_safe(p)
        chosen = sheet_name if (sheet_name and sheet_name in sheets) else order[0]
        grid, formulas, merged, hidden = sheets[chosen]
        h_row = header_row or _detect_header_row(grid)
        raw_headers = grid[h_row - 1] if 1 <= h_row <= len(grid) else []
        headers = [h.strip() if h.strip() else f"col_{i+1}" for i, h in enumerate(raw_headers)]
        # Trim trailing empty synthetic headers
        while headers and headers[-1].startswith("col_") and all(
            (len(r) < len(headers) or not r[len(headers) - 1].strip()) for r in grid[h_row:]
        ):
            headers.pop()

        formula_rows = {int(_CELL_REF_RE.match(k).group(2)) for k in formulas if _CELL_REF_RE.match(k)}
        rows = []
        for r_idx in range(h_row + 1, len(grid) + 1):
            if skip_formula_summary_rows and r_idx in formula_rows:
                # Skip grand-total formula rows automatically so they are never double-counted!
                continue
            raw_r = grid[r_idx - 1]
            rec = {
                headers[c]: (raw_r[c].strip() if c < len(raw_r) else "")
                for c in range(len(headers))
            }
            if any(rec.values()):
                rec["_source_row"] = str(r_idx)
                if r_idx in hidden:
                    rec["_hidden_row"] = "true"
                rows.append(rec)
        meta.update({
            "sheet_name": chosen,
            "available_sheets": order,
            "header_row": h_row,
            "row_count": len(rows),
            "formulas": formulas,
            "merged_cells": merged,
            "hidden_rows": hidden,
        })
        return headers, rows, meta

    raise ValueError(f"UNSUPPORTED_FORMAT: {ext} (supported: .csv, .tsv, .json, .jsonl, .xml, .xlsx)")


def inspect_template(path: Path, *, sheet_name: Optional[str] = None) -> SheetInspection:
    """Inspect an output template (.xlsx or .csv/.tsv) into a locked schema contract."""
    p = Path(path)
    ext = p.suffix.lower()
    if ext == ".xlsx":
        order, sheets = _read_xlsx_zip_safe(p)
        chosen = sheet_name if (sheet_name and sheet_name in sheets) else order[0]
        grid, formulas, merged, hidden = sheets[chosen]
        h_row = _detect_header_row(grid)
        raw_headers = grid[h_row - 1] if 1 <= h_row <= len(grid) else []
        headers = [h.strip() for h in raw_headers if h.strip()]
        return SheetInspection(
            sheet_name=chosen,
            headers=headers,
            header_row=h_row,
            data_start_row=h_row + 1,
            row_count=max(0, len(grid) - h_row),
            formulas=formulas,
            merged_cells=merged,
            hidden_rows=hidden,
        )
    if ext in (".csv", ".tsv"):
        headers, rows, _ = read_records(p)
        return SheetInspection(
            sheet_name="Report",
            headers=headers,
            header_row=1,
            data_start_row=2,
            row_count=len(rows),
        )
    raise ValueError(f"UNSUPPORTED_TEMPLATE_FORMAT: {ext} (supported: .xlsx, .csv, .tsv)")


def write_csv(path: Path, headers: Sequence[str], records: Sequence[Dict[str, Any]]) -> Path:
    """Write UTF-8-SIG CSV cleanly (Excel-compatible for Vietnamese/Unicode)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(headers), extrasaction="ignore")
        writer.writeheader()
        for rec in records:
            writer.writerow({h: rec.get(h, "") for h in headers})
    return p


def _is_numeric_str(val: Any) -> Optional[str]:
    if isinstance(val, (int, Decimal)) and not isinstance(val, bool):
        return str(val)
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?", s):
        try:
            d = Decimal(s)
            if d.is_finite():
                return s
        except InvalidOperation:
            return None
    return None


def _build_sheet_xml(
    headers: Sequence[str],
    records: Sequence[Dict[str, Any]],
    *,
    sum_columns: Sequence[str] = (),
    total_label: str = "TOTAL",
) -> str:
    """Build valid OpenXML worksheet XML with live Excel =SUM(...) formula totals."""
    sum_set = set(sum_columns)
    row_xml_parts: List[str] = []

    # Row 1: Header row (style s="1" bold)
    hdr_cells: List[str] = []
    for c_idx, h in enumerate(headers):
        ref = f"{_index_to_col_letters(c_idx)}1"
        hdr_cells.append(f'<c r="{ref}" t="inlineStr" s="1"><is><t>{_xml_escape(str(h))}</t></is></c>')
    row_xml_parts.append(f'<row r="1">{"".join(hdr_cells)}</row>')

    # Data rows: 2 .. N+1
    for r_offset, rec in enumerate(records):
        r_num = r_offset + 2
        cells: List[str] = []
        for c_idx, h in enumerate(headers):
            ref = f"{_index_to_col_letters(c_idx)}{r_num}"
            raw_val = rec.get(h, "")
            num_s = _is_numeric_str(raw_val)
            if num_s is None and h in sum_set and str(raw_val or "").strip():
                from kintsugi.workflow_base.vault import _format_exact_decimal, parse_decimal_strict

                try:
                    num_s = _format_exact_decimal(parse_decimal_strict(raw_val))
                except ValueError:
                    num_s = None
            if num_s is not None:
                cells.append(f'<c r="{ref}"><v>{num_s}</v></c>')
            else:
                cells.append(
                    f'<c r="{ref}" t="inlineStr"><is><t>{_xml_escape(str(raw_val))}</t></is></c>'
                )
        row_xml_parts.append(f'<row r="{r_num}">{"".join(cells)}</row>')

    # Live formula Grand Total row (NEVER hardcoded totals!)
    if sum_set and records:
        from kintsugi.workflow_base.vault import parse_decimal_strict

        tot_row = len(records) + 2
        last_data = len(records) + 1
        t_cells: List[str] = []
        for c_idx, h in enumerate(headers):
            col_l = _index_to_col_letters(c_idx)
            ref = f"{col_l}{tot_row}"
            if c_idx == 0 and h not in sum_set:
                t_cells.append(f'<c r="{ref}" t="inlineStr" s="1"><is><t>{_xml_escape(total_label)}</t></is></c>')
            elif h in sum_set:
                # Compute exact cached Decimal value alongside the live Excel =SUM(...) formula
                exact_sum = Decimal("0")
                for rec in records:
                    rv = rec.get(h, "")
                    num_s = _is_numeric_str(rv)
                    if num_s is not None:
                        exact_sum += Decimal(num_s)
                    elif str(rv or "").strip():
                        try:
                            exact_sum += parse_decimal_strict(rv)
                        except ValueError:
                            # Non-numeric display cell inside a summed column contributes 0 to Excel SUM()
                            exact_sum += Decimal("0")
                t_cells.append(
                    f'<c r="{ref}" s="1"><f>SUM({col_l}2:{col_l}{last_data})</f><v>{exact_sum}</v></c>'
                )
        row_xml_parts.append(f'<row r="{tot_row}">{"".join(t_cells)}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{_XML_NS_MAIN}">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData>'
        "</worksheet>"
    )


def write_xlsx(
    path: Path,
    sheets: Sequence[Tuple[str, Sequence[str], Sequence[Dict[str, Any]], Sequence[str]]],
) -> Path:
    """Write a valid multi-sheet OpenXML .xlsx workbook using pure Python stdlib.

    Each tuple in `sheets` is `(sheet_name, headers, records, sum_columns)`.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if not sheets:
        raise ValueError("write_xlsx requires at least one sheet")

    content_types = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ]
    wb_sheets: List[str] = []
    wb_rels: List[str] = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
        '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>',
    ]

    for idx, (sname, _, _, _) in enumerate(sheets, start=1):
        safe_name = re.sub(r"[\[\]:*?/\\]", "_", sname)[:31] or f"Sheet{idx}"
        content_types.append(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(f'<sheet name="{_xml_escape(safe_name)}" sheetId="{idx}" r:id="rId{idx}"/>')
        wb_rels.append(
            f'<Relationship Id="rId{idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
        )
    content_types.append("</Types>")
    wb_rels.append("</Relationships>")

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<workbook xmlns="{_XML_NS_MAIN}" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{"".join(wb_sheets)}</sheets>'
        "</workbook>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<styleSheet xmlns="{_XML_NS_MAIN}">'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
        "</styleSheet>"
    )

    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "".join(content_types))
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", "".join(wb_rels))
        zf.writestr("xl/styles.xml", styles_xml)
        for idx, (_, headers, records, sum_cols) in enumerate(sheets, start=1):
            zf.writestr(
                f"xl/worksheets/sheet{idx}.xml",
                _build_sheet_xml(headers, records, sum_columns=sum_cols),
            )
    return p
