"""Zero-dependency tabular & document I/O for Kintsugi Workflow Base.

Supports CSV, TSV, JSON/JSONL, e-invoice XML (with fail-closed XXE/DTD guard),
and OpenXML XLSX (stdlib zipfile + ElementTree with ZIP-bomb & path guards).
Preserves Excel formula metadata, merged-cell detection, and hidden-row detection.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import secrets
import stat
import zipfile
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as _sax_xml_escape

MAX_DOCUMENT_BYTES = 25 * 1024 * 1024  # 25 MiB cap per file
MAX_XLSX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MiB ZIP-bomb cap
_MAX_XLSX_MEMBER_BYTES = 32 * 1024 * 1024  # 32 MiB per-member decompressed cap
MAX_XLSX_ENTRIES = 512
EXCEL_MAX_SIGNIFICANT_DIGITS = 15


def count_significant_digits(val: Decimal) -> int:
    """Count significant base-10 digits of a finite Decimal (returns 0 for zero).

    Uses exact `Decimal.as_tuple().digits` without context-precision truncation.
    """
    if not isinstance(val, Decimal):
        val = Decimal(val)
    if not val.is_finite():
        raise ValueError(f"NON_FINITE_DECIMAL: {val!r}")
    if val == 0:
        return 0
    digits = "".join(str(x) for x in val.as_tuple().digits).strip("0")
    return len(digits)

_XML_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_CELL_REF_RE = re.compile(r"^([A-Z]+)([0-9]+)$")
_DTD_OR_ENTITY_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_ILLEGAL_XML_10_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_FORMULA_RANGE_RE = re.compile(r"\$?([A-Z]+)\$?(\d+):\$?([A-Z]+)\$?(\d+)", re.IGNORECASE)
_SUMMARY_LABEL_RE = re.compile(
    r"^(?:total|grand\s*total|tổng(?:\s*cộng)?|tong(?:\s*cong)?|cộng(?:\s*dồn)?|cong\s*cong)\b",
    re.IGNORECASE,
)
_PURE_PLAIN_NUMERIC_RE = re.compile(r"-?(?:0(?:\.[0-9]+|,[0-9]+)?|[1-9][0-9.,]*)")
_EXCEL_ERROR_TOKENS = ("#VALUE!", "#REF!", "#NAME?", "#DIV/0!", "#N/A", "#NUM!", "#NULL!")


def _strip_illegal_xml_chars(text: Any) -> str:
    """Strip illegal XML 1.0 control bytes while preserving \\t, \\n, and \\r."""
    return _ILLEGAL_XML_10_RE.sub("", "" if text is None else str(text))


def _xml_escape(text: Any, *, escape_quotes: bool = False) -> str:
    """Escape XML 1.0 text after removing illegal control characters."""
    cleaned = _strip_illegal_xml_chars(text)
    if escape_quotes:
        return _sax_xml_escape(cleaned, {'"': "&quot;"})
    return _sax_xml_escape(cleaned)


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
    """Read a regular non-symlink file (rejecting leaf & ancestor symlinks) with bounded size."""
    p = Path(path)
    if p.is_symlink():
        raise DocumentSecurityError(f"SYMLINK_REJECTED: refusing symlink input {p}")
    for anc in p.parents:
        if str(anc) in ("/", "/var", "/tmp", "/etc"):
            continue
        if anc.is_symlink():
            raise DocumentSecurityError(f"SYMLINK_REJECTED: refusing ancestor symlink directory for {p.name}")
    st = os.lstat(p)
    if st.st_size > max_bytes:
        raise DocumentSecurityError(
            f"FILE_TOO_LARGE: {p.name} ({st.st_size} bytes > {max_bytes})"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            os.close(fd)
            raise DocumentSecurityError(f"NON_REGULAR_FILE_REJECTED: {p.name}")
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


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    name: str,
    max_bytes: Optional[int] = None,
    *,
    remaining_budget: Optional[List[int]] = None,
) -> bytes:
    """Stream-read a ZIP member with strict per-member and cumulative decompression caps."""
    per_member_cap = max(0, int(_MAX_XLSX_MEMBER_BYTES if max_bytes is None else max_bytes))
    if remaining_budget is not None:
        rem = max(0, int(remaining_budget[0]))
        read_cap = min(per_member_cap, rem)
    else:
        read_cap = per_member_cap
    with zf.open(name, "r") as fh:
        data = fh.read(read_cap + 1)
    if len(data) > per_member_cap:
        raise DocumentSecurityError(f"XLSX_MEMBER_TOO_LARGE: {name}")
    if remaining_budget is not None:
        if len(data) > remaining_budget[0]:
            raise DocumentSecurityError(
                f"XLSX_ZIP_BOMB: cumulative decompressed payload exceeds cap at {name}"
            )
        remaining_budget[0] -= len(data)
    return data


def _open_xlsx_zip_index_bytes(
    raw: bytes,
    *,
    remaining_budget: Optional[List[int]] = None,
) -> Tuple[zipfile.ZipFile, List[str], List[Tuple[str, str]]]:
    """Safely open an XLSX archive from raw bytes with ZIP-bomb/path-escape guards and resolve sharedStrings + sheet targets."""
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise DocumentSecurityError(f"FILE_TOO_LARGE: XLSX buffer ({len(raw)} bytes > {MAX_DOCUMENT_BYTES})")
    zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    budget = remaining_budget if remaining_budget is not None else [MAX_XLSX_UNCOMPRESSED_BYTES]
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
            ss_root = _parse_xml_safe(
                _read_zip_member_bounded(zf, "xl/sharedStrings.xml", remaining_budget=budget),
                "xl/sharedStrings.xml",
            )
            for si in ss_root:
                if _local_tag(si.tag) == "si":
                    parts = [el.text or "" for el in si.iter() if _local_tag(el.tag) == "t"]
                    shared_strings.append("".join(parts))

        sheet_targets: List[Tuple[str, str]] = []
        if "xl/workbook.xml" in zf.namelist():
            wb_root = _parse_xml_safe(
                _read_zip_member_bounded(zf, "xl/workbook.xml", remaining_budget=budget),
                "xl/workbook.xml",
            )
            rel_map: Dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in zf.namelist():
                rels_root = _parse_xml_safe(
                    _read_zip_member_bounded(zf, "xl/_rels/workbook.xml.rels", remaining_budget=budget),
                    "xl/_rels/workbook.xml.rels",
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
        return zf, shared_strings, sheet_targets
    except Exception:
        zf.close()
        raise


def _open_xlsx_zip_index(
    path: Path,
    *,
    remaining_budget: Optional[List[int]] = None,
) -> Tuple[zipfile.ZipFile, List[str], List[Tuple[str, str]]]:
    """Safely open an XLSX archive from path with ZIP-bomb/path-escape guards."""
    return _open_xlsx_zip_index_bytes(_safe_read_bytes(path), remaining_budget=remaining_budget)


def _read_xlsx_zip_safe_bytes(
    raw: bytes,
) -> Tuple[List[str], Dict[str, Tuple[List[List[str]], Dict[str, str], List[str], List[int]]]]:
    """Read XLSX sheets safely from raw bytes using stdlib zipfile + XML without external deps."""
    budget = [MAX_XLSX_UNCOMPRESSED_BYTES]
    zf, shared_strings, sheet_targets = _open_xlsx_zip_index_bytes(raw, remaining_budget=budget)
    try:

        sheets_out: Dict[str, Tuple[List[List[str]], Dict[str, str], List[str], List[int]]] = {}
        sheet_order: List[str] = []
        for sheet_name, member in sheet_targets:
            sheet_order.append(sheet_name)
            root = _parse_xml_safe(
                _read_zip_member_bounded(zf, member, remaining_budget=budget),
                member,
            )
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


def _read_xlsx_zip_safe(path: Path) -> Tuple[List[str], Dict[str, Tuple[List[List[str]], Dict[str, str], List[str], List[int]]]]:
    """Read XLSX sheets safely using stdlib zipfile + XML without external deps."""
    return _read_xlsx_zip_safe_bytes(_safe_read_bytes(path))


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


def read_records_from_bytes(
    raw: bytes,
    filename: str,
    *,
    sheet_name: Optional[str] = None,
    header_row: Optional[int] = None,
    skip_formula_summary_rows: bool = True,
    source_path: Optional[str] = None,
) -> Tuple[List[str], List[Dict[str, str]], Dict[str, Any]]:
    """Parse tabular records directly from an in-memory byte snapshot (zero second filesystem open)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("read_records_from_bytes requires bytes")
    raw_bytes = bytes(raw)
    if len(raw_bytes) > MAX_DOCUMENT_BYTES:
        raise DocumentSecurityError(
            f"FILE_TOO_LARGE: {filename} ({len(raw_bytes)} bytes > {MAX_DOCUMENT_BYTES})"
        )
    fname = Path(filename).name or str(filename)
    ext = Path(fname).suffix.lower()
    meta: Dict[str, Any] = {"path": source_path or str(filename), "format": ext.lstrip(".")}

    if ext in (".csv", ".tsv"):
        text = raw_bytes.decode("utf-8-sig")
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
        text = raw_bytes.decode("utf-8-sig").strip()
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
        root = _parse_xml_safe(raw_bytes, fname)
        headers, recs = _extract_xml_records(root)
        for idx, r in enumerate(recs, start=1):
            r["_source_row"] = str(idx)
        meta["row_count"] = len(recs)
        return headers, recs, meta

    if ext == ".xlsx":
        order, sheets = _read_xlsx_zip_safe_bytes(raw_bytes)
        if not order:
            raise ValueError("XLSX_HAS_NO_SHEETS")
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

        summary_formula_rows: set[int] = set()
        for fref, fexpr in formulas.items():
            m_ref = _CELL_REF_RE.match(fref)
            if not m_ref:
                continue
            r_no = int(m_ref.group(2))
            fexpr_s = str(fexpr or "")
            if not re.search(r"(?i)\b(?:SUM|SUBTOTAL|AVERAGE|COUNT|SUMIF|SUMIFS)\s*\(", fexpr_s):
                continue
            # Classify as summary/aggregate ONLY when the formula references a vertical column range
            # (multi-row range r1 != r2, or single-data-row column total like B3=SUM(B2:B2) where c1==c2 and r1<r_no).
            # Horizontal row-level sums like H2=SUM(F2:G2) (r1==r2==r_no, c1!=c2) are NEVER summary rows!
            has_vertical_range = False
            for m_rng in _FORMULA_RANGE_RE.finditer(fexpr_s):
                c1, r1_s, c2, r2_s = m_rng.groups()
                r1, r2 = int(r1_s), int(r2_s)
                if r1 != r2 or (c1.upper() == c2.upper() and r1 < r_no):
                    has_vertical_range = True
                    break
            if has_vertical_range:
                summary_formula_rows.add(r_no)

        rows = []
        for r_idx in range(h_row + 1, len(grid) + 1):
            raw_r = grid[r_idx - 1]
            if skip_formula_summary_rows and r_idx in summary_formula_rows:
                # Skip ONLY aggregate summary/grand-total rows (preserve row-level formulas like =F2*0.1!)
                first_txt = next((c.strip().lower() for c in raw_r if c.strip()), "")
                if r_idx == len(grid) or _SUMMARY_LABEL_RE.match(first_txt):
                    continue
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


def read_records_with_sha256(
    path: Path,
    *,
    sheet_name: Optional[str] = None,
    header_row: Optional[int] = None,
    skip_formula_summary_rows: bool = True,
) -> Tuple[List[str], List[Dict[str, str]], Dict[str, Any], str, bytes]:
    """Read a regular non-symlink file ONCE, hash its exact bytes, and parse records (zero TOCTOU)."""
    p = Path(path)
    raw = _safe_read_bytes(p)
    sha256 = hashlib.sha256(raw).hexdigest()
    headers, rows, meta = read_records_from_bytes(
        raw,
        p.name,
        sheet_name=sheet_name,
        header_row=header_row,
        skip_formula_summary_rows=skip_formula_summary_rows,
        source_path=str(p),
    )
    meta["sha256"] = sha256
    return headers, rows, meta, sha256, raw


def read_records(
    path: Path,
    *,
    sheet_name: Optional[str] = None,
    header_row: Optional[int] = None,
    skip_formula_summary_rows: bool = True,
) -> Tuple[List[str], List[Dict[str, str]], Dict[str, Any]]:
    """Read tabular records from CSV, TSV, JSON, JSONL, XML, or XLSX via single-read byte snapshot."""
    headers, rows, meta, _, _ = read_records_with_sha256(
        path,
        sheet_name=sheet_name,
        header_row=header_row,
        skip_formula_summary_rows=skip_formula_summary_rows,
    )
    return headers, rows, meta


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


def _open_atomic_0600_temp(target: Path) -> Tuple[int, Path]:
    """Create a sibling temp file with atomic 0600 permissions (no 0644 -> 0600 window)."""
    p = Path(target)
    if p.parent.is_symlink() or p.is_symlink():
        raise DocumentSecurityError(f"SYMLINK_REJECTED: refusing symlink target {p}")
    tmp_path = p.with_name(f".{p.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    if os.name == "posix":
        os.fchmod(fd, 0o600)
    return fd, tmp_path


def write_csv(
    path: Path,
    headers: Sequence[str],
    records: Sequence[Dict[str, Any]],
    *,
    mode_0600: bool = False,
) -> Path:
    """Write UTF-8-SIG CSV cleanly (Excel-compatible, neutralizing formula injection on headers & cells)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    safe_headers = [_neutralize_spreadsheet_text(h) for h in headers]

    def _emit_rows(fh: Any) -> None:
        writer = csv.writer(fh)
        writer.writerow(safe_headers)
        for rec in records:
            row_vals: List[Any] = []
            for h in headers:
                v = rec.get(h, "")
                num_s = _is_numeric_str(v)
                if num_s is not None:
                    row_vals.append(num_s)
                else:
                    row_vals.append(_neutralize_spreadsheet_text(v))
            writer.writerow(row_vals)

    if mode_0600:
        fd, tmp_path = _open_atomic_0600_temp(p)
        try:
            with os.fdopen(fd, "w", encoding="utf-8-sig", newline="") as fh:
                _emit_rows(fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, p)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
    else:
        with p.open("w", encoding="utf-8-sig", newline="") as fh:
            _emit_rows(fh)
    return p


_EXCEL_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _neutralize_spreadsheet_text(val: Any) -> str:
    """Prevent CSV/Excel formula injection (DDE/hyperlink/macro/newline-prefixed) on free-text cells."""
    s = _strip_illegal_xml_chars(val)
    stripped = s.lstrip(" \t\r\n")
    if (s and s[0] in _EXCEL_FORMULA_PREFIXES) or (stripped and stripped[0] in _EXCEL_FORMULA_PREFIXES):
        return "'" + s
    return s


def _is_numeric_str(val: Any) -> Optional[str]:
    if isinstance(val, bool):
        return None
    if isinstance(val, Decimal):
        if not val.is_finite():
            return None
        from kintsugi.workflow_base.vault import _format_exact_decimal

        return _format_exact_decimal(val)
    if isinstance(val, int):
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


_TEXT_IDENTIFIER_COL_HINTS = (
    "tax_id", "mst", "ma_so_thue", "stk", "so_tk", "so_tai_khoan", "bank_account",
    "account_no", "account_code", "tk_", "tai_khoan", "phone", "sdt", "cccd",
    "cmnd", "ssn", "zip", "postal", "invoice_no", "so_hd", "doc_no", "voucher",
    "code", "_id", "ma_", "so_",
)


def _is_text_identifier_header(header: str) -> bool:
    hl = str(header or "").strip().lower().replace("-", "_").replace(" ", "_")
    return hl == "id" or any(h in hl for h in _TEXT_IDENTIFIER_COL_HINTS)


def _build_sheet_xml(
    headers: Sequence[str],
    records: Sequence[Dict[str, Any]],
    *,
    sum_columns: Sequence[str] = (),
    total_label: str = "TOTAL",
    locale_number_format: str = "auto",
    allow_blank_sum_columns: Sequence[str] = (),
    allow_precision_exceeding_excel_15_digits: bool = False,
) -> str:
    """Build valid OpenXML worksheet XML with live Excel =SUM(...) formula totals & strict Decimal contract."""
    from kintsugi.workflow_base.vault import _format_exact_decimal, parse_decimal_strict

    sum_set = set(sum_columns)
    allow_blank_set = set(allow_blank_sum_columns)
    loc = str(locale_number_format or "auto").strip().lower()
    row_xml_parts: List[str] = []
    col_totals: Dict[str, Decimal] = {c: Decimal("0") for c in sum_set}

    # Row 1: Header row (style s="1" bold, formula-injection neutralized!)
    hdr_cells: List[str] = []
    for c_idx, h in enumerate(headers):
        ref = f"{_index_to_col_letters(c_idx)}1"
        safe_hdr = _neutralize_spreadsheet_text(h)
        hdr_cells.append(f'<c r="{ref}" t="inlineStr" s="1"><is><t>{_xml_escape(safe_hdr)}</t></is></c>')
    row_xml_parts.append(f'<row r="1">{"".join(hdr_cells)}</row>')

    # Data rows: 2 .. N+1
    for r_offset, rec in enumerate(records):
        r_num = r_offset + 2
        cells: List[str] = []
        for c_idx, h in enumerate(headers):
            ref = f"{_index_to_col_letters(c_idx)}{r_num}"
            raw_val = rec.get(h, "")
            raw_s = "" if raw_val is None else str(raw_val).strip()
            num_s: Optional[str] = None
            if h in sum_set:
                if not raw_s:
                    if h not in allow_blank_set:
                        raise ValueError(
                            f"MANDATORY_MONEY_CELL_BLANK: row {r_num} col '{h}' cannot be blank"
                        )
                    cells.append(f'<c r="{ref}"/>')
                    continue
                try:
                    dec_val = parse_decimal_strict(raw_val, locale=loc, blank_as_zero=False)
                except ValueError as exc:
                    raise ValueError(
                        f"INVALID_MONEY_CELL: row {r_num} col '{h}' value={raw_val!r}: {exc}"
                    ) from exc
                sig = count_significant_digits(dec_val)
                if not allow_precision_exceeding_excel_15_digits and sig > EXCEL_MAX_SIGNIFICANT_DIGITS:
                    raise ValueError(
                        f"EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED: row {r_num} col '{h}' has {sig} > "
                        f"{EXCEL_MAX_SIGNIFICANT_DIGITS} significant digits"
                    )
                col_totals[h] += dec_val
                num_s = _format_exact_decimal(dec_val)
            elif not _is_text_identifier_header(h):
                if isinstance(raw_val, (int, Decimal)) and not isinstance(raw_val, bool):
                    if isinstance(raw_val, int) or raw_val.is_finite():
                        dec_non_sum = Decimal(raw_val)
                        if (
                            allow_precision_exceeding_excel_15_digits
                            or count_significant_digits(dec_non_sum) <= EXCEL_MAX_SIGNIFICANT_DIGITS
                        ):
                            num_s = _format_exact_decimal(dec_non_sum)
                elif loc == "vn_eu" and raw_s:
                    # Only convert non-summed cells under vn_eu when strictly pure plain numeric
                    # (no leading zeros like "00123", no leading "+", no spaces, no currency/alpha chars).
                    if (
                        not re.match(r"^[+-]?0\d", raw_s)
                        and not raw_s.startswith("+")
                        and not re.search(r"[A-Za-z\s$€£¥₫()]", raw_s)
                        and _PURE_PLAIN_NUMERIC_RE.fullmatch(raw_s)
                    ):
                        try:
                            dec_vn = parse_decimal_strict(raw_s, locale="vn_eu", blank_as_zero=False)
                            if (
                                allow_precision_exceeding_excel_15_digits
                                or count_significant_digits(dec_vn) <= EXCEL_MAX_SIGNIFICANT_DIGITS
                            ):
                                num_s = _format_exact_decimal(dec_vn)
                        except ValueError:
                            num_s = None
                else:
                    num_s = _is_numeric_str(raw_val)
            # Never store >=13-digit non-summed IDs/bank accounts or >15-sig-digit numbers as IEEE-754 Excel floats!
            if num_s is not None and h not in sum_set:
                if num_s.lstrip("-").isdigit() and len(num_s.lstrip("-")) >= 13:
                    num_s = None
                elif not allow_precision_exceeding_excel_15_digits:
                    try:
                        if count_significant_digits(Decimal(num_s)) > EXCEL_MAX_SIGNIFICANT_DIGITS:
                            num_s = None
                    except (InvalidOperation, ValueError):
                        num_s = None
            if num_s is not None:
                cells.append(f'<c r="{ref}"><v>{num_s}</v></c>')
            else:
                safe_text = _neutralize_spreadsheet_text(raw_val)
                cells.append(
                    f'<c r="{ref}" t="inlineStr"><is><t>{_xml_escape(safe_text)}</t></is></c>'
                )
        row_xml_parts.append(f'<row r="{r_num}">{"".join(cells)}</row>')

    # Live formula Grand Total row (NEVER hardcoded totals!)
    if sum_set and records:
        tot_row = len(records) + 2
        last_data = len(records) + 1
        t_cells: List[str] = []
        for c_idx, h in enumerate(headers):
            col_l = _index_to_col_letters(c_idx)
            ref = f"{col_l}{tot_row}"
            if c_idx == 0 and h not in sum_set:
                t_cells.append(f'<c r="{ref}" t="inlineStr" s="1"><is><t>{_xml_escape(total_label)}</t></is></c>')
            elif h in sum_set:
                exact_sum = col_totals[h]
                tot_sig = count_significant_digits(exact_sum)
                if not allow_precision_exceeding_excel_15_digits and tot_sig > EXCEL_MAX_SIGNIFICANT_DIGITS:
                    raise ValueError(
                        f"EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED: SUM for col '{h}' has {tot_sig} > "
                        f"{EXCEL_MAX_SIGNIFICANT_DIGITS} significant digits"
                    )
                t_cells.append(
                    f'<c r="{ref}" s="1"><f>SUM({col_l}2:{col_l}{last_data})</f><v>{_format_exact_decimal(exact_sum)}</v></c>'
                )
        row_xml_parts.append(f'<row r="{tot_row}">{"".join(t_cells)}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{_XML_NS_MAIN}">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData>'
        "</worksheet>"
    )


def _writestr_deterministic(
    zf: zipfile.ZipFile,
    member_name: str,
    data: Union[str, bytes],
) -> None:
    """Write a ZIP member with a fixed timestamp so identical workbooks hash deterministically."""
    zi = zipfile.ZipInfo(member_name, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(zi, data)


def write_xlsx(
    path: Path,
    sheets: Sequence[Tuple[str, Sequence[str], Sequence[Dict[str, Any]], Sequence[str]]],
    *,
    locale_number_format: str = "auto",
    mode_0600: bool = False,
    allow_blank_sum_columns: Sequence[str] = (),
    allow_precision_exceeding_excel_15_digits: bool = False,
) -> Path:
    """Write a valid multi-sheet OpenXML .xlsx workbook using pure Python stdlib.

    Each tuple in `sheets` is `(sheet_name, headers, records, sum_columns)`.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if not sheets:
        raise ValueError("write_xlsx requires at least one sheet")

    # Build & validate all worksheet XMLs in memory BEFORE opening target file (fail-closed, zero partial writes)
    built_sheet_xmls: List[str] = [
        _build_sheet_xml(
            headers,
            records,
            sum_columns=sum_cols,
            locale_number_format=locale_number_format,
            allow_blank_sum_columns=allow_blank_sum_columns,
            allow_precision_exceeding_excel_15_digits=allow_precision_exceeding_excel_15_digits,
        )
        for (_, headers, records, sum_cols) in sheets
    ]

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
        safe_name = re.sub(r"[\[\]:*?/\\]", "_", _strip_illegal_xml_chars(sname))[:31] or f"Sheet{idx}"
        content_types.append(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(
            f'<sheet name="{_xml_escape(safe_name, escape_quotes=True)}" sheetId="{idx}" r:id="rId{idx}"/>'
        )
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

    def _populate_zip(zf: zipfile.ZipFile) -> None:
        _writestr_deterministic(zf, "[Content_Types].xml", "".join(content_types))
        _writestr_deterministic(zf, "_rels/.rels", root_rels)
        _writestr_deterministic(zf, "xl/workbook.xml", workbook_xml)
        _writestr_deterministic(zf, "xl/_rels/workbook.xml.rels", "".join(wb_rels))
        _writestr_deterministic(zf, "xl/styles.xml", styles_xml)
        for idx, sheet_xml in enumerate(built_sheet_xmls, start=1):
            _writestr_deterministic(
                zf,
                f"xl/worksheets/sheet{idx}.xml",
                sheet_xml,
            )

    if mode_0600:
        fd, tmp_path = _open_atomic_0600_temp(p)
        try:
            with os.fdopen(fd, "wb") as fh:
                with zipfile.ZipFile(fh, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    _populate_zip(zf)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, p)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
    else:
        with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            _populate_zip(zf)
    return p


def verify_xlsx_sum_formulas(
    xlsx_path: Path,
    *,
    sheet_name: str = "",
    expected_headers: Sequence[str] = (),
    expected_sum_columns: Sequence[str] = (),
    expected_row_count: Optional[int] = None,
    expected_totals: Optional[Dict[str, str]] = None,
    locale_number_format: str = "auto",
    allow_blank_sum_columns: Sequence[str] = (),
    allow_precision_exceeding_excel_15_digits: bool = False,
) -> Dict[str, Any]:
    """Directly parse XLSX worksheet XML to verify numeric cell encoding, blank-money guard, <=15 sig digits, live =SUM(...) formulas, and exact cached totals."""
    from kintsugi.workflow_base.vault import _format_exact_decimal, parse_decimal_strict

    errors: List[str] = []
    verified_formulas: Dict[str, str] = {}
    recalculated_totals: Dict[str, str] = {}
    allow_blank_set = set(allow_blank_sum_columns)

    budget = [MAX_XLSX_UNCOMPRESSED_BYTES]
    zf, shared_strings, sheet_targets = _open_xlsx_zip_index(Path(xlsx_path), remaining_budget=budget)
    try:
        if not sheet_targets:
            errors.append("WORKBOOK_HAS_NO_SHEETS")
            return {
                "ok": False,
                "sheet_name": sheet_name,
                "data_row_count": 0,
                "verified_formulas": verified_formulas,
                "recalculated_totals": recalculated_totals,
                "errors": errors,
            }

        chosen_name = ""
        chosen_member = ""
        if sheet_name:
            for sname, member in sheet_targets:
                if sname == sheet_name:
                    chosen_name, chosen_member = sname, member
                    break
            if not chosen_member:
                errors.append(f"SHEET_NOT_FOUND: {sheet_name!r}")
                return {
                    "ok": False,
                    "sheet_name": sheet_name,
                    "data_row_count": 0,
                    "verified_formulas": verified_formulas,
                    "recalculated_totals": recalculated_totals,
                    "errors": errors,
                }
        else:
            chosen_name, chosen_member = sheet_targets[0]

        root = _parse_xml_safe(
            _read_zip_member_bounded(zf, chosen_member, remaining_budget=budget),
            chosen_member,
        )
    finally:
        zf.close()

    # Parse raw XML cells preserving `t`, `<f>`, `<v>`, and `<is>` text
    cells_by_row: Dict[int, Dict[int, Dict[str, Any]]] = {}
    max_row = 0
    for el in root.iter():
        if _local_tag(el.tag) != "row":
            continue
        r_num = int(el.attrib.get("r", "0") or "0")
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
            max_row = max(max_row, r_idx)

            ctype = cell.attrib.get("t", "")
            formula_txt: Optional[str] = None
            raw_v: Optional[str] = None
            text_val = ""
            for child in cell:
                ctag = _local_tag(child.tag)
                if ctag == "f":
                    formula_txt = (child.text or "").strip()
                elif ctag == "v":
                    raw_v = child.text if child.text is not None else ""
                    if ctype == "s":
                        si_idx = int(raw_v) if raw_v.isdigit() else -1
                        text_val = shared_strings[si_idx] if 0 <= si_idx < len(shared_strings) else ""
                    elif ctype == "b":
                        text_val = "TRUE" if raw_v == "1" else "FALSE"
                    else:
                        text_val = raw_v
                elif ctag == "is":
                    text_val = "".join(t.text or "" for t in child.iter() if _local_tag(t.tag) == "t")
            cells_by_row.setdefault(r_idx, {})[c_idx] = {
                "ref": cref,
                "t": ctype,
                "f": formula_txt,
                "v": raw_v,
                "text": text_val,
            }

    # 1. Row 1 headers
    row1_map = cells_by_row.get(1, {})
    max_hdr_col = (max(row1_map.keys()) + 1) if row1_map else 0
    row1_headers = [str(row1_map.get(c, {}).get("text", "")).strip() for c in range(max_hdr_col)]
    while row1_headers and not row1_headers[-1]:
        row1_headers.pop()

    if expected_headers:
        exp_hdr_list = [str(h).strip() for h in expected_headers]
        if row1_headers != exp_hdr_list:
            errors.append(f"HEADER_MISMATCH: expected {exp_hdr_list!r}, got {row1_headers!r}")

    # 2. Determine data row count vs total row
    sum_cols_list = list(
        dict.fromkeys([*expected_sum_columns, *(expected_totals.keys() if expected_totals else ())])
    )
    non_empty_rows = [
        r
        for r in sorted(cells_by_row.keys())
        if r >= 2
        and any(
            (cinfo.get("text") or "").strip() or (cinfo.get("f") or "").strip()
            for cinfo in cells_by_row[r].values()
        )
    ]

    if not non_empty_rows:
        data_count = 0
    else:
        last_r = non_empty_rows[-1]
        last_row_cells = cells_by_row.get(last_r, {})
        last_has_sum_formula = any(
            bool(re.search(r"(?i)\bSUM\s*\(", str(cinfo.get("f") or "")))
            for cinfo in last_row_cells.values()
        )
        first_non_empty_last = next(
            (
                str(last_row_cells[c].get("text") or "").strip().lower()
                for c in sorted(last_row_cells.keys())
                if str(last_row_cells[c].get("text") or "").strip()
            ),
            "",
        )
        last_looks_like_total_row = (
            last_has_sum_formula
            or (
                bool(sum_cols_list)
                and (
                    bool(_SUMMARY_LABEL_RE.match(first_non_empty_last))
                    or (expected_row_count is not None and last_r == 2 + expected_row_count)
                )
            )
        )
        if last_looks_like_total_row and last_r >= 3:
            data_count = last_r - 2
        else:
            data_count = last_r - 1

    if expected_row_count is not None and data_count != expected_row_count:
        errors.append(f"ROW_COUNT_MISMATCH: expected {expected_row_count}, got {data_count}")

    # 3. Verify every summed column's numeric XML cells, blank guard, <=15 sig digits, live =SUM(...) formula, cached <v>, and expected total
    for col_name in sum_cols_list:
        if col_name not in row1_headers:
            errors.append(f"MISSING_SUM_COLUMN: {col_name!r}")
            continue
        c_idx = row1_headers.index(col_name)
        col_ltr = _index_to_col_letters(c_idx)
        recalc_sum = Decimal("0")

        for r_idx in range(2, 2 + data_count):
            cinfo = cells_by_row.get(r_idx, {}).get(c_idx)
            cell_ref = f"{col_ltr}{r_idx}"
            if cinfo is None:
                if col_name not in allow_blank_set:
                    errors.append(f"BLANK_MANDATORY_SUM_CELL:{cell_ref} ({col_name})")
                else:
                    recalc_sum += Decimal("0")
                continue
            ctype = str(cinfo.get("t") or "")
            raw_v = cinfo.get("v")
            text_val = str(cinfo.get("text") or "")
            if ctype in ("inlineStr", "s", "str", "b", "e"):
                errors.append(
                    f"NON_NUMERIC_DATA_CELL: {cell_ref} ({col_name}) has t={ctype!r} value={text_val!r}"
                )
                continue
            if any(tok in (raw_v or "") or tok in text_val for tok in _EXCEL_ERROR_TOKENS):
                errors.append(f"DATA_CELL_FORMULA_ERROR: {cell_ref} ({col_name}) value={raw_v!r}")
                continue
            if raw_v is None or not str(raw_v).strip():
                if cinfo.get("f"):
                    errors.append(f"MISSING_NUMERIC_VALUE: {cell_ref} ({col_name})")
                elif col_name not in allow_blank_set:
                    errors.append(f"BLANK_MANDATORY_SUM_CELL:{cell_ref} ({col_name})")
                else:
                    recalc_sum += Decimal("0")
                continue
            try:
                d_cell = Decimal(str(raw_v).strip())
            except InvalidOperation:
                errors.append(f"INVALID_NUMERIC_XML_VALUE: {cell_ref} ({col_name}) value={raw_v!r}")
                continue
            if not d_cell.is_finite():
                errors.append(f"NON_FINITE_NUMERIC_VALUE: {cell_ref} ({col_name}) value={raw_v!r}")
                continue
            if not allow_precision_exceeding_excel_15_digits:
                sig = count_significant_digits(d_cell)
                if sig > EXCEL_MAX_SIGNIFICANT_DIGITS:
                    errors.append(
                        f"EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED:{cell_ref} ({col_name}, sig={sig})"
                    )
            recalc_sum += d_cell

        if not allow_precision_exceeding_excel_15_digits:
            tot_sig = count_significant_digits(recalc_sum)
            if tot_sig > EXCEL_MAX_SIGNIFICANT_DIGITS:
                errors.append(
                    f"EXCEL_15_SIG_DIGIT_PRECISION_EXCEEDED:SUM({col_name}) (sig={tot_sig})"
                )

        recalculated_totals[col_name] = _format_exact_decimal(recalc_sum)

        if data_count > 0:
            total_row_idx = 2 + data_count
            tot_ref = f"{col_ltr}{total_row_idx}"
            tinfo = cells_by_row.get(total_row_idx, {}).get(c_idx)
            if tinfo is None:
                errors.append(f"MISSING_TOTAL_CELL: {tot_ref} ({col_name})")
            else:
                t_type = str(tinfo.get("t") or "")
                t_formula = tinfo.get("f")
                t_raw_v = tinfo.get("v")
                t_text = str(tinfo.get("text") or "")

                if t_type == "e" or any(
                    tok in (t_raw_v or "") or tok in t_text for tok in _EXCEL_ERROR_TOKENS
                ):
                    errors.append(
                        f"TOTAL_FORMULA_ERROR: {tot_ref} ({col_name}) t={t_type!r} v={t_raw_v!r}"
                    )
                elif t_type in ("inlineStr", "s", "str"):
                    errors.append(f"TOTAL_CELL_IS_TEXT: {tot_ref} ({col_name}) t={t_type!r}")

                expected_formula = f"SUM({col_ltr}2:{col_ltr}{1 + data_count})"
                f_norm = str(t_formula or "").strip().lstrip("=").strip().upper()
                if not f_norm:
                    errors.append(f"MISSING_SUM_FORMULA: {tot_ref} ({col_name}) expected {expected_formula!r}")
                elif f_norm != expected_formula.upper():
                    errors.append(
                        f"FORMULA_MISMATCH: {tot_ref} ({col_name}) expected {expected_formula!r}, got {t_formula!r}"
                    )
                else:
                    verified_formulas[col_name] = f"={expected_formula}"

                if t_raw_v is None or not str(t_raw_v).strip():
                    errors.append(f"MISSING_CACHED_TOTAL_VALUE: {tot_ref} ({col_name})")
                else:
                    try:
                        cached_dec = Decimal(str(t_raw_v).strip())
                        if not cached_dec.is_finite():
                            errors.append(f"NON_FINITE_CACHED_TOTAL: {tot_ref} ({col_name}) v={t_raw_v!r}")
                        elif cached_dec != recalc_sum:
                            errors.append(
                                f"CACHED_TOTAL_MISMATCH: {tot_ref} ({col_name}) "
                                f"cached={_format_exact_decimal(cached_dec)} != recalculated={_format_exact_decimal(recalc_sum)}"
                            )
                    except InvalidOperation:
                        errors.append(f"INVALID_CACHED_TOTAL_VALUE: {tot_ref} ({col_name}) v={t_raw_v!r}")

        if expected_totals is not None and col_name in expected_totals:
            try:
                # `expected_totals` carries canonical str(Decimal) values ('.' decimal separator),
                # never vn_eu locale-formatted strings (which would corrupt e.g. '1.234' -> 1234).
                exp_dec = parse_decimal_strict(
                    expected_totals[col_name],
                    locale="us",
                    blank_as_zero=False,
                )
                if recalc_sum != exp_dec:
                    errors.append(
                        f"EXPECTED_TOTAL_MISMATCH: {col_name} "
                        f"expected={_format_exact_decimal(exp_dec)}, recalculated={_format_exact_decimal(recalc_sum)}"
                    )
            except ValueError as exc:
                errors.append(f"INVALID_EXPECTED_TOTAL: {col_name} ({exc})")

    return {
        "ok": len(errors) == 0,
        "sheet_name": chosen_name,
        "data_row_count": data_count,
        "verified_formulas": verified_formulas,
        "recalculated_totals": recalculated_totals,
        "errors": errors,
    }
