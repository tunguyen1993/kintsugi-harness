"""Local-Only Offline Media / PDF / OCR Intake Bridge & Staging Table (Zero External Runtime Deps).

Inspects and invokes local OS-native offline text & OCR capabilities without ever uploading
raw documents to external cloud services:
  - PDF text layer: Poppler `pdftotext` (page-aware via `\\f` breaks) or safe stdlib FlateDecode
    PDF text parser (indirect `/Type /Page` -> `/Contents` mapping, hard 32 MiB / 8 MiB
    decompression bomb cap, detects hybrid text+scan PDFs per page without stream bleed!).
  - Scanned PDFs & images: macOS Apple Vision (`VNRecognizeTextRequest` via built-in `swift`)
    or local `tesseract` CLI TSV output with per-page completeness tracking (`page_statuses`)
    and exact `Decimal` string confidences.
  - OS Float/Double Boundary Note: Apple Vision's native Swift APIs (`VNRecognizedText.confidence`
    and `VNRecognizedTextObservation.boundingBox`) yield native OS `Float`/`Double` values strictly
    inside the OS Swift boundary and are immediately formatted to fixed 4-decimal strings via
    `String(format: "%.4f", ...)` before crossing into Python as exact `Decimal` — ZERO `float`
    ever enters business, validation, or accounting control logic!
  - No silent page truncation or dropped pages: if `total_pages > max_pages` or ANY page returns
    `OCR_FAILED` / `EMPTY_TEXT`, fails closed (`OCR_PAGE_FAILED` / `NEEDS_OCR_HUMAN_CHECK`).
  - Intermediate OCR staging table (`stage_ocr_table`) preserving `raw_text`, `page`, `bbox`,
    `fields`, `field_confidences`, `normalized_values`, `flags`, `edited_by`, `_human_verified_fields`,
    immutable `source_file_sha256`, immutable `baseline_staging_digest`, deterministic
    `edit_audit_log` / `edits_audit_sha256`, and post-edit SHA-256 `staging_digest`.
  - Human review & correction loop (`apply_ocr_human_edits`) rejecting AI/bot editors, rejecting
    empty/partial edit bypasses, preserving `baseline_staging_digest` + `source_file_sha256`,
    appending deterministic edit audit records, re-running exact `Decimal` validation, issuing a fresh
    `staging_digest`, and fail-closed Ed25519-signed `export_verified_ocr_csv`.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import zlib
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from kintsugi.workflow_base.tabular_io import write_csv
from kintsugi.workflow_base.vault import parse_decimal_strict

_MAX_MEDIA_BYTES = 25 * 1024 * 1024  # 25 MB hard cap
_MAX_PDF_DECOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MiB total decompressed cap across all streams
_MAX_PDF_STREAM_BYTES = 8 * 1024 * 1024  # 8 MiB hard cap per individual PDF stream
_FORBIDDEN_EDITORS = {"", "ai", "llm", "model", "assistant", "bot", "agent", "auto", "system"}
_NON_NUMERIC_FIELD_TOKENS = (
    "id", "no", "num", "code", "date", "ngay", "mst", "tax_id", "stk",
    "account", "phone", "tel", "email", "name", "ten", "vendor", "partner",
    "customer", "status", "trang_thai", "desc", "note", "noi_dung", "address",
    "dia_chi", "serial", "ky_hieu", "so_hd", "invoice",
)
_NUMERIC_FIELD_HINTS = (
    "subtotal", "vat", "total", "amount", "price", "tax", "net", "gross",
    "qty", "quantity", "rate", "fee", "discount", "tien", "thue", "tong",
    "so_tien", "thanh_tien", "don_gia", "so_luong", "debit", "credit",
)

_APPLE_VISION_SWIFT = r'''
import Foundation
import Vision
import ImageIO
import PDFKit

let args = CommandLine.arguments
if args.count < 2 {
    fputs("{\"ok\":false,\"error\":\"missing_path\"}\n", stderr)
    exit(2)
}
let path = args[1]
let maxPages = args.count >= 3 ? (Int(args[2]) ?? 50) : 50
let url = URL(fileURLWithPath: path)

func runOCR(cgImage: CGImage, pageIndex: Int) -> (lines: [[String: Any]], failed: Bool, minConf: String) {
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = true
    if #available(macOS 13.0, *) {
        request.automaticallyDetectsLanguage = true
    }
    let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
    do {
        try handler.perform([request])
    } catch {
        return ([], true, "0.0000")
    }
    guard let obs = request.results else { return ([], false, "0.0000") }
    var out: [[String: Any]] = []
    var minVal: Double = 1.0
    var hasConf = false
    for item in obs {
        if let top = item.topCandidates(1).first {
            let box = item.boundingBox
            let confD = Double(top.confidence)
            if !hasConf || confD < minVal {
                minVal = confD
                hasConf = true
            }
            let confStr = String(format: "%.4f", confD)
            out.append([
                "page": pageIndex + 1,
                "text": top.string,
                "confidence": confStr,
                "bbox": [
                    String(format: "%.4f", Double(box.origin.x)),
                    String(format: "%.4f", Double(box.origin.y)),
                    String(format: "%.4f", Double(box.size.width)),
                    String(format: "%.4f", Double(box.size.height))
                ]
            ])
        }
    }
    let minStr = hasConf ? String(format: "%.4f", minVal) : "0.0000"
    return (out, false, minStr)
}

var allLines: [[String: Any]] = []
var pageStatuses: [[String: Any]] = []
var pagesProcessed = 0
var totalPages = 0
var truncatedPages = 0
let ext = url.pathExtension.lowercased()

if ext == "pdf" {
    if let doc = PDFDocument(url: url) {
        totalPages = doc.pageCount
        let count = min(doc.pageCount, maxPages)
        truncatedPages = max(0, totalPages - count)
        for i in 0..<count {
            if let page = doc.page(at: i) {
                let rect = page.bounds(for: .mediaBox)
                let scale: CGFloat = 2.0
                let w = max(1, Int(rect.width * scale))
                let h = max(1, Int(rect.height * scale))
                let cs = CGColorSpaceCreateDeviceRGB()
                if let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) {
                    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
                    ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
                    ctx.scaleBy(x: scale, y: scale)
                    page.draw(with: .mediaBox, to: ctx)
                    if let cg = ctx.makeImage() {
                        pagesProcessed += 1
                        let res = runOCR(cgImage: cg, pageIndex: i)
                        allLines.append(contentsOf: res.lines)
                        let st = res.failed ? "OCR_FAILED" : (res.lines.isEmpty ? "EMPTY_TEXT" : "OK")
                        pageStatuses.append([
                            "page": i + 1,
                            "status": st,
                            "min_confidence": res.minConf
                        ])
                    } else {
                        pageStatuses.append(["page": i + 1, "status": "OCR_FAILED", "min_confidence": "0.0000"])
                    }
                } else {
                    pageStatuses.append(["page": i + 1, "status": "OCR_FAILED", "min_confidence": "0.0000"])
                }
            } else {
                pageStatuses.append(["page": i + 1, "status": "OCR_FAILED", "min_confidence": "0.0000"])
            }
        }
    }
} else {
    totalPages = 1
    if let src = CGImageSourceCreateWithURL(url as CFURL, nil),
       let cg = CGImageSourceCreateImageAtIndex(src, 0, nil) {
        pagesProcessed = 1
        let res = runOCR(cgImage: cg, pageIndex: 0)
        allLines.append(contentsOf: res.lines)
        let st = res.failed ? "OCR_FAILED" : (res.lines.isEmpty ? "EMPTY_TEXT" : "OK")
        pageStatuses.append([
            "page": 1,
            "status": st,
            "min_confidence": res.minConf
        ])
    } else {
        pageStatuses.append(["page": 1, "status": "OCR_FAILED", "min_confidence": "0.0000"])
    }
}

let allPagesOk = !pageStatuses.isEmpty && pageStatuses.allSatisfy { ($0["status"] as? String) == "OK" }
let payload: [String: Any] = [
    "ok": pagesProcessed > 0 && truncatedPages == 0 && allPagesOk,
    "engine": "macos_vision_offline",
    "pages": pagesProcessed,
    "total_pages": totalPages,
    "truncated_pages": truncatedPages,
    "page_statuses": pageStatuses,
    "lines": allLines
]
if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
   let text = String(data: data, encoding: .utf8) {
    print(text)
} else {
    print("{\"ok\":false,\"error\":\"json_encode_failed\"}")
    exit(1)
}
'''


def _check_safe_media_path(path: Path) -> Path:
    raw = Path(path)
    if raw.is_symlink():
        raise ValueError(f"SYMLINK_REJECTED: {raw}")
    rp = raw.resolve()
    if not rp.exists() or not rp.is_file():
        raise FileNotFoundError(f"MEDIA_FILE_NOT_FOUND: {raw}")
    if rp.stat().st_size > _MAX_MEDIA_BYTES:
        raise ValueError(f"MEDIA_FILE_TOO_LARGE: {rp.stat().st_size} > {_MAX_MEDIA_BYTES}")
    return rp


def _read_media_bytes_bounded(path: Path, max_bytes: int = _MAX_MEDIA_BYTES) -> bytes:
    """Safely read local media bytes with O_NOFOLLOW, regular-file check, and hard size cap."""
    raw = Path(path)
    if raw.is_symlink():
        raise ValueError(f"SYMLINK_REJECTED: {raw}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(raw), flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"MEDIA_FILE_NOT_FOUND: {raw}")
    except OSError as exc:
        if raw.is_symlink() or exc.errno == getattr(errno, "ELOOP", -1):
            raise ValueError(f"SYMLINK_REJECTED: {raw}") from exc
        raise
    chunks: List[bytes] = []
    total = 0
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"NOT_REGULAR_MEDIA_FILE: {raw}")
        if st.st_size > max_bytes:
            raise ValueError(f"MEDIA_FILE_TOO_LARGE: {st.st_size} > {max_bytes}")
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"MEDIA_FILE_TOO_LARGE: {total} > {max_bytes}")
            chunks.append(chunk)
    return b"".join(chunks)


def _sha256_media_file_bounded(path: Path, max_bytes: int = _MAX_MEDIA_BYTES) -> str:
    """Compute exact SHA-256 of a local media file via bounded O_NOFOLLOW streaming read."""
    raw = Path(path)
    if raw.is_symlink():
        raise ValueError(f"SYMLINK_REJECTED: {raw}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(raw), flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"MEDIA_FILE_NOT_FOUND: {raw}")
    except OSError as exc:
        if raw.is_symlink() or exc.errno == getattr(errno, "ELOOP", -1):
            raise ValueError(f"SYMLINK_REJECTED: {raw}") from exc
        raise
    h = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"NOT_REGULAR_MEDIA_FILE: {raw}")
        if st.st_size > max_bytes:
            raise ValueError(f"MEDIA_FILE_TOO_LARGE: {st.st_size} > {max_bytes}")
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"MEDIA_FILE_TOO_LARGE: {total} > {max_bytes}")
            h.update(chunk)
    return h.hexdigest()


def detect_local_ocr_capabilities() -> Dict[str, Any]:
    """Passively detect available offline local OCR / PDF text extractors without executing untrusted binaries."""
    sys_name = platform.system()
    tesseract = shutil.which("tesseract")
    pdftotext = shutil.which("pdftotext")
    swift = shutil.which("swift") if sys_name == "Darwin" else None

    engines: List[Dict[str, Any]] = []
    if swift and sys_name == "Darwin":
        engines.append({
            "id": "macos_vision_offline",
            "label": "Apple Vision Framework (100% offline macOS built-in)",
            "supports": [".png", ".jpg", ".jpeg", ".webp", ".heic", ".tif", ".tiff", ".pdf"],
            "available": True,
        })
    if tesseract:
        engines.append({
            "id": "tesseract_ocr_offline",
            "label": "Tesseract OCR (100% offline local CLI)",
            "supports": [".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"],
            "available": True,
        })
    if pdftotext:
        engines.append({
            "id": "poppler_pdftotext_offline",
            "label": "Poppler pdftotext (100% offline text-layer PDF extractor)",
            "supports": [".pdf"],
            "available": True,
        })
    engines.append({
        "id": "stdlib_pdf_text_layer",
        "label": "Stdlib PDF Text-Layer Extractor (text-based PDFs only; scans require OS OCR)",
        "supports": [".pdf"],
        "available": True,
    })

    has_image_ocr = any(e["id"] in ("macos_vision_offline", "tesseract_ocr_offline") for e in engines)
    return {
        "os": sys_name,
        "offline_only": True,
        "has_local_ocr": has_image_ocr,
        "has_pdf_text_extractor": True,
        "engines": engines,
        "recommended_engine": engines[0]["id"] if engines else None,
    }


def _unescape_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:
            nxt = raw[i + 1]
            esc_map = {
                ord("n"): 10,
                ord("r"): 13,
                ord("t"): 9,
                ord("b"): 8,
                ord("f"): 12,
                ord("("): ord("("),
                ord(")"): ord(")"),
                ord("\\"): ord("\\"),
            }
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
                continue
            if 0x30 <= nxt <= 0x37:
                oct_digits = raw[i + 1 : i + 4]
                m = re.match(rb"[0-7]{1,3}", oct_digits)
                if m:
                    out.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
            out.append(nxt)
            i += 2
            continue
        out.append(b)
        i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("latin-1", errors="replace")


def _count_pdf_pages_stdlib(data: bytes) -> int:
    # Match `/Type /Page` (excluding `/Type /Pages`)
    pages = re.findall(rb"/Type\s*/Page(?![A-Za-z])", data)
    return max(1, len(pages))


def _decompress_pdf_stream_bounded(s_body: bytes, remaining_total: int) -> Tuple[bytes, int]:
    """Safely decompress a PDF stream with strict per-stream (8 MiB) & total (32 MiB) anti-bomb caps."""
    cap = min(_MAX_PDF_STREAM_BYTES, remaining_total)
    if cap <= 0:
        raise ValueError("PDF_DECOMPRESSION_BOMB_LIMIT")
    try:
        d = zlib.decompressobj()
        out = d.decompress(s_body, max_length=cap)
        if d.unconsumed_tail:
            raise ValueError("PDF_DECOMPRESSION_BOMB_LIMIT")
        rem_after = cap - len(out)
        tail = d.flush(rem_after + 1)
        if len(tail) > rem_after:
            raise ValueError("PDF_DECOMPRESSION_BOMB_LIMIT")
        full = out + tail
        return full, len(full)
    except zlib.error:
        if len(s_body) > cap:
            raise ValueError("PDF_DECOMPRESSION_BOMB_LIMIT")
        return s_body, len(s_body)


def _extract_text_lines_from_pdf_stream(blob: bytes) -> List[str]:
    """Extract literal and hex text runs inside `BT..ET` operators from a single PDF content stream."""
    if b"BT" not in blob or b"ET" not in blob:
        return []
    lit_re = re.compile(rb"\((?:\\.|[^\\()])*\)")
    hex_re = re.compile(rb"<([0-9A-Fa-f]{4,})>")
    lines: List[str] = []
    for bt in re.finditer(rb"BT\b(.*?)ET\b", blob, re.S):
        blk = bt.group(1)
        parts: List[str] = []
        for tok in lit_re.finditer(blk):
            txt = _unescape_pdf_literal(tok.group(0)[1:-1]).strip()
            if txt:
                parts.append(txt)
        if not parts:
            for htok in hex_re.finditer(blk):
                hx = htok.group(1)
                if len(hx) % 2 == 0:
                    raw_b = bytes.fromhex(hx.decode("ascii"))
                    if raw_b.startswith(b"\xfe\xff"):
                        txt = raw_b[2:].decode("utf-16-be", errors="replace").strip()
                    else:
                        txt = raw_b.decode("latin-1", errors="replace").strip()
                    if txt and any(ch.isalnum() for ch in txt):
                        parts.append(txt)
        if parts:
            lines.append(" ".join(parts))
    return lines


def _extract_stream_body(obj_body: bytes) -> Optional[bytes]:
    m = re.search(rb"stream\r?\n(.*?)\r?\nendstream", obj_body, re.S)
    if m is not None:
        return m.group(1)
    m2 = re.search(rb"stream\r?\n(.*?)endstream", obj_body, re.S)
    return m2.group(1) if m2 is not None else None


def _extract_pdf_text_per_page_stdlib(data: bytes) -> Tuple[int, Dict[int, List[str]]]:
    """Extract embedded text strictly per `/Type /Page` -> `/Contents` object map (never bleeds multi-stream pages!)."""
    obj_map: Dict[int, bytes] = {}
    obj_order: List[int] = []
    for m in re.finditer(rb"(\d+)\s+\d+\s+obj\b(.*?)endobj", data, re.S):
        oid = int(m.group(1))
        if oid not in obj_map:
            obj_order.append(oid)
        obj_map[oid] = m.group(2)

    page_obj_ids: List[int] = [
        oid
        for oid in obj_order
        if re.search(rb"/Type\s*/Page(?![A-Za-z])", obj_map[oid]) is not None
    ]
    total_pages = max(len(page_obj_ids), _count_pdf_pages_stdlib(data))
    remaining_total = _MAX_PDF_DECOMPRESSED_BYTES
    page_texts: Dict[int, List[str]] = {}

    if page_obj_ids:
        for p_idx, page_oid in enumerate(page_obj_ids, start=1):
            p_body = obj_map[page_oid]
            content_ids: List[int] = []
            m_arr = re.search(rb"/Contents\s*\[([^\]]+)\]", p_body, re.S)
            if m_arr is not None:
                content_ids = [int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R\b", m_arr.group(1))]
            else:
                m_single = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R\b", p_body)
                if m_single is not None:
                    content_ids = [int(m_single.group(1))]

            # Resolve one-hop indirect array `/Contents N 0 R` -> `N 0 obj [a 0 R b 0 R] endobj`
            resolved_cids: List[int] = []
            for cid in content_ids:
                c_body = obj_map.get(cid)
                if c_body is None:
                    continue
                if _extract_stream_body(c_body) is None:
                    arr_inner = re.search(rb"\[([^\]]+)\]", c_body, re.S)
                    if arr_inner is not None:
                        resolved_cids.extend(
                            int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R\b", arr_inner.group(1))
                        )
                        continue
                resolved_cids.append(cid)

            p_lines: List[str] = []
            for cid in resolved_cids:
                c_body = obj_map.get(cid)
                if c_body is None:
                    continue
                s_body = _extract_stream_body(c_body)
                if s_body is None:
                    continue
                blob, used = _decompress_pdf_stream_bounded(s_body, remaining_total)
                remaining_total -= used
                p_lines.extend(_extract_text_lines_from_pdf_stream(blob))
            if p_lines:
                page_texts[p_idx] = p_lines
        return total_pages, page_texts

    # No explicit `/Type /Page` indirect objects found (e.g. compressed ObjStm or raw stream fragment).
    # Still enforce decompression bomb caps on any streams; NEVER distribute streams across multiple pages!
    single_page_lines: List[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        blob, used = _decompress_pdf_stream_bounded(m.group(1), remaining_total)
        remaining_total -= used
        if total_pages == 1 and b"/ObjStm" not in data:
            single_page_lines.extend(_extract_text_lines_from_pdf_stream(blob))
    if single_page_lines and total_pages == 1:
        page_texts[1] = single_page_lines
    return total_pages, page_texts


def _build_text_page_statuses(total_pages: int, pages_without_text: Sequence[int]) -> List[Dict[str, Any]]:
    missing = set(pages_without_text)
    return [
        {
            "page": p_idx,
            "status": "EMPTY_TEXT" if p_idx in missing else "OK",
            "min_confidence": "0.0000" if p_idx in missing else "1.0000",
        }
        for p_idx in range(1, max(1, total_pages) + 1)
    ]


def extract_pdf_text_local(pdf_path: Path) -> Dict[str, Any]:
    """Extract embedded text layer per page from a local PDF offline (flags scanned & hybrid PDFs!)."""
    rp = _check_safe_media_path(pdf_path)
    if rp.suffix.lower() != ".pdf":
        raise ValueError(f"EXPECTED_PDF_FILE: {rp.name}")

    raw_bytes = _read_media_bytes_bounded(rp)
    source_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    total_pages = _count_pdf_pages_stdlib(raw_bytes)
    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        proc = subprocess.run(
            [pdftotext, "-layout", str(rp), "-"],
            capture_output=True,
            text=True,
            timeout=20,
            shell=False,
        )
        if proc.returncode == 0:
            raw_pages = proc.stdout.split("\f")
            if raw_pages and not raw_pages[-1].strip() and len(raw_pages) > 1:
                raw_pages = raw_pages[:-1]
            eff_total = max(total_pages, len(raw_pages))
            lines_out: List[Dict[str, Any]] = []
            pages_without_text: List[int] = []
            for p_idx in range(1, eff_total + 1):
                p_txt = raw_pages[p_idx - 1] if p_idx <= len(raw_pages) else ""
                p_lines = [ln.strip() for ln in p_txt.splitlines() if ln.strip()]
                if not p_lines:
                    pages_without_text.append(p_idx)
                for ln in p_lines:
                    lines_out.append({"page": p_idx, "text": ln, "confidence": "1.0000"})
            p_statuses = _build_text_page_statuses(eff_total, pages_without_text)
            if lines_out and not pages_without_text:
                return {
                    "ok": True,
                    "status": "PDF_TEXT_LAYER_EXTRACTED",
                    "engine": "poppler_pdftotext_offline",
                    "file": rp.name,
                    "source_file_sha256": source_file_sha256,
                    "total_pages": eff_total,
                    "pages_without_text": [],
                    "page_statuses": p_statuses,
                    "is_scanned_pdf": False,
                    "is_hybrid_pdf": False,
                    "lines": lines_out,
                    "raw_text": "\n".join(str(x["text"]) for x in lines_out),
                }
            if lines_out and pages_without_text:
                return {
                    "ok": False,
                    "status": "HYBRID_PDF_NEEDS_OCR",
                    "engine": "poppler_pdftotext_offline",
                    "file": rp.name,
                    "source_file_sha256": source_file_sha256,
                    "total_pages": eff_total,
                    "pages_without_text": pages_without_text,
                    "page_statuses": p_statuses,
                    "is_scanned_pdf": False,
                    "is_hybrid_pdf": True,
                    "lines": lines_out,
                    "raw_text": "\n".join(str(x["text"]) for x in lines_out),
                    "message": f"Hybrid PDF: page(s) {pages_without_text} have no text layer and require local OS OCR.",
                }

    stdlib_pages, page_map = _extract_pdf_text_per_page_stdlib(raw_bytes)
    lines_out = []
    pages_without_text = []
    for p_idx in range(1, stdlib_pages + 1):
        plines = page_map.get(p_idx) or []
        if not plines:
            pages_without_text.append(p_idx)
        for ln in plines:
            lines_out.append({"page": p_idx, "text": ln, "confidence": "1.0000"})
    p_statuses = _build_text_page_statuses(stdlib_pages, pages_without_text)

    if lines_out and not pages_without_text:
        return {
            "ok": True,
            "status": "PDF_TEXT_LAYER_EXTRACTED",
            "engine": "stdlib_pdf_text_layer",
            "file": rp.name,
            "source_file_sha256": source_file_sha256,
            "total_pages": stdlib_pages,
            "pages_without_text": [],
            "page_statuses": p_statuses,
            "is_scanned_pdf": False,
            "is_hybrid_pdf": False,
            "lines": lines_out,
            "raw_text": "\n".join(str(x["text"]) for x in lines_out),
        }
    if lines_out and pages_without_text:
        return {
            "ok": False,
            "status": "HYBRID_PDF_NEEDS_OCR",
            "engine": "stdlib_pdf_text_layer",
            "file": rp.name,
            "source_file_sha256": source_file_sha256,
            "total_pages": stdlib_pages,
            "pages_without_text": pages_without_text,
            "page_statuses": p_statuses,
            "is_scanned_pdf": False,
            "is_hybrid_pdf": True,
            "lines": lines_out,
            "raw_text": "\n".join(str(x["text"]) for x in lines_out),
            "message": f"Hybrid PDF: page(s) {pages_without_text} lack an embedded text layer and require local OS OCR.",
        }

    return {
        "ok": False,
        "status": "SCAN_PDF_NEEDS_OCR",
        "engine": "none_text_layer",
        "file": rp.name,
        "source_file_sha256": source_file_sha256,
        "total_pages": stdlib_pages,
        "pages_without_text": list(range(1, stdlib_pages + 1)),
        "page_statuses": p_statuses,
        "is_scanned_pdf": True,
        "is_hybrid_pdf": False,
        "lines": [],
        "raw_text": "",
        "message": "PDF contains no embedded text layer (scanned document) — run local OS OCR adapter.",
    }


def _normalize_ocr_page_statuses(
    raw_statuses: Optional[Sequence[Dict[str, Any]]],
    lines: Sequence[Dict[str, Any]],
    expected_pages: int,
) -> List[Dict[str, Any]]:
    """Build exact Decimal per-page completeness statuses (`OK` | `OCR_FAILED` | `EMPTY_TEXT`) for every rendered page."""
    raw_by_page: Dict[int, Dict[str, Any]] = {}
    for item in raw_statuses or []:
        if isinstance(item, dict) and item.get("page") is not None:
            try:
                p_no = int(item["page"])
            except (TypeError, ValueError):
                continue
            raw_by_page[p_no] = item

    confs_by_page: Dict[int, List[Decimal]] = {}
    for ln in lines:
        try:
            p_no = int(ln.get("page", 1))
        except (TypeError, ValueError):
            p_no = 1
        c_raw = str(ln.get("confidence", "")).strip()
        try:
            c_dec = Decimal(c_raw).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP) if c_raw else Decimal("0.0000")
        except InvalidOperation:
            c_dec = Decimal("0.0000")
        confs_by_page.setdefault(p_no, []).append(c_dec)

    page_count = max(
        int(expected_pages),
        max(raw_by_page.keys(), default=0),
        max(confs_by_page.keys(), default=0),
    )
    if page_count <= 0:
        return []

    out: List[Dict[str, Any]] = []
    for p_no in range(1, page_count + 1):
        raw_entry = raw_by_page.get(p_no) or {}
        raw_st = str(raw_entry.get("status") or "").strip().upper()
        p_confs = confs_by_page.get(p_no) or []
        if raw_st == "OCR_FAILED":
            out.append({"page": p_no, "status": "OCR_FAILED", "min_confidence": "0.0000"})
        elif p_confs:
            p_min = min(p_confs).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
            out.append({"page": p_no, "status": "OK", "min_confidence": str(p_min)})
        else:
            st = "OCR_FAILED" if raw_st == "OCR_FAILED" else "EMPTY_TEXT"
            out.append({"page": p_no, "status": st, "min_confidence": "0.0000"})
    return out


def extract_image_text_local(
    media_path: Path,
    *,
    timeout_sec: int = 30,
    max_pages: int = 50,
) -> Dict[str, Any]:
    """Run local OS-native offline OCR (macOS Apple Vision or local Tesseract CLI) with Decimal confidences."""
    rp = _check_safe_media_path(media_path)
    source_file_sha256 = _sha256_media_file_bounded(rp)
    sys_name = platform.system()
    vision_err = ""

    # 1. Prefer macOS built-in Apple Vision (100% offline, supports Vietnamese/English + scanned PDFs)
    swift_bin = shutil.which("swift") if sys_name == "Darwin" else None
    if swift_bin:
        fd, script_str = tempfile.mkstemp(prefix="kintsugi_vision_", suffix=".swift")
        script_path = Path(script_str)
        try:
            os.close(fd)
            script_path.write_text(_APPLE_VISION_SWIFT, encoding="utf-8")
            proc = subprocess.run(
                [swift_bin, str(script_path), str(rp), str(int(max_pages))],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout.strip().splitlines()[-1])
                lines = data.get("lines") or []
                truncated = int(data.get("truncated_pages", 0))
                pages_done = int(data.get("pages", 0))
                total_p = int(data.get("total_pages", pages_done))
                expected_rendered = min(total_p, int(max_pages)) if total_p > 0 else max(pages_done, 1)
                page_statuses = _normalize_ocr_page_statuses(
                    data.get("page_statuses"),
                    lines,
                    expected_rendered,
                )
                confs: List[Decimal] = []
                for ln in lines:
                    c_raw = str(ln.get("confidence", "")).strip()
                    if c_raw:
                        try:
                            confs.append(Decimal(c_raw).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))
                        except InvalidOperation:
                            confs.append(Decimal("0"))
                min_c = min(confs) if confs else Decimal("0")
                any_page_failed = (not page_statuses) or any(ps["status"] != "OK" for ps in page_statuses)
                if any_page_failed:
                    ok_flag = False
                    status = "OCR_PAGE_FAILED"
                elif truncated > 0 or not bool(data.get("ok")):
                    ok_flag = False
                    status = "NEEDS_OCR_HUMAN_CHECK"
                else:
                    ok_flag = True
                    status = "OCR_EXTRACTED_LOCAL"
                return {
                    "ok": ok_flag,
                    "status": status,
                    "engine": "macos_vision_offline",
                    "file": rp.name,
                    "source_file_sha256": source_file_sha256,
                    "pages": pages_done,
                    "total_pages": total_p,
                    "truncated_pages": truncated,
                    "page_statuses": page_statuses,
                    "lines": lines,
                    "min_confidence": str(min_c),
                    "raw_text": "\n".join(str(ln.get("text", "")) for ln in lines),
                }
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            vision_err = str(exc)
        finally:
            if script_path.exists():
                script_path.unlink()

    # 2. Fallback to local Tesseract CLI (TSV mode with exact Decimal confidences — zero float!)
    tess_bin = shutil.which("tesseract")
    if tess_bin and rp.suffix.lower() != ".pdf":
        try:
            proc = subprocess.run(
                [tess_bin, str(rp), "stdout", "tsv"],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                lines_out: List[Dict[str, Any]] = []
                rows_tsv = proc.stdout.splitlines()[1:]
                cur_line_key: Optional[Tuple[str, str, str]] = None
                cur_words: List[str] = []
                cur_confs: List[Decimal] = []
                for row_s in rows_tsv:
                    parts = row_s.split("\t")
                    if len(parts) < 12:
                        continue
                    txt = parts[11].strip()
                    if not txt:
                        continue
                    try:
                        c_val = Decimal(parts[10].strip())
                    except InvalidOperation:
                        c_val = Decimal("-1")
                    lkey = (parts[1], parts[2], parts[4])
                    if cur_line_key is not None and lkey != cur_line_key and cur_words:
                        line_c = (
                            (min(cur_confs) / Decimal("100")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
                            if cur_confs
                            else Decimal("0")
                        )
                        lines_out.append({
                            "page": int(cur_line_key[0]) if cur_line_key[0].isdigit() else 1,
                            "text": " ".join(cur_words),
                            "confidence": str(line_c),
                        })
                        cur_words = []
                        cur_confs = []
                    cur_line_key = lkey
                    cur_words.append(txt)
                    if c_val >= 0:
                        cur_confs.append(c_val)
                if cur_words and cur_line_key is not None:
                    line_c = (
                        (min(cur_confs) / Decimal("100")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
                        if cur_confs
                        else Decimal("0")
                    )
                    lines_out.append({
                        "page": int(cur_line_key[0]) if cur_line_key[0].isdigit() else 1,
                        "text": " ".join(cur_words),
                        "confidence": str(line_c),
                    })
                confs = [Decimal(str(ln["confidence"])) for ln in lines_out]
                min_c = min(confs) if confs else Decimal("0")
                page_statuses = _normalize_ocr_page_statuses(None, lines_out, 1)
                any_page_failed = (not page_statuses) or any(ps["status"] != "OK" for ps in page_statuses)
                return {
                    "ok": (not any_page_failed) and len(lines_out) > 0,
                    "status": "OCR_PAGE_FAILED" if any_page_failed else "OCR_EXTRACTED_LOCAL",
                    "engine": "tesseract_ocr_offline",
                    "file": rp.name,
                    "source_file_sha256": source_file_sha256,
                    "pages": 1,
                    "total_pages": 1,
                    "truncated_pages": 0,
                    "page_statuses": page_statuses,
                    "lines": lines_out,
                    "min_confidence": str(min_c),
                    "raw_text": "\n".join(str(ln["text"]) for ln in lines_out),
                }
        except (OSError, subprocess.SubprocessError) as exc:
            vision_err = f"{vision_err}; tesseract={exc}".strip("; ")

    return {
        "ok": False,
        "status": "NEEDS_OCR_HUMAN_CHECK",
        "engine": "unavailable",
        "file": rp.name,
        "source_file_sha256": source_file_sha256,
        "pages": 0,
        "total_pages": 0,
        "truncated_pages": 0,
        "page_statuses": [],
        "lines": [],
        "min_confidence": "0",
        "raw_text": "",
        "error": vision_err or "No local OS OCR adapter (Apple Vision / Tesseract) available on this host.",
    }


def extract_pdf_via_local_ocr(
    pdf_path: Path,
    *,
    timeout_sec: int = 30,
    max_pages: int = 50,
) -> Dict[str, Any]:
    """Run local offline OS OCR across all rendered PDF pages with strict per-page completeness enforcement."""
    rp = _check_safe_media_path(pdf_path)
    if rp.suffix.lower() != ".pdf":
        raise ValueError(f"EXPECTED_PDF_FILE: {rp.name}")
    ocr_res = extract_image_text_local(rp, timeout_sec=timeout_sec, max_pages=max_pages)
    if ocr_res.get("engine") != "unavailable":
        total_p = int(ocr_res.get("total_pages") or ocr_res.get("pages") or 0)
        expected_rendered = min(total_p, int(max_pages)) if total_p > 0 else max(int(ocr_res.get("pages") or 0), 1)
        page_statuses = _normalize_ocr_page_statuses(
            ocr_res.get("page_statuses"),
            ocr_res.get("lines") or [],
            expected_rendered,
        )
        ocr_res["page_statuses"] = page_statuses
        if (not page_statuses) or any(ps.get("status") != "OK" for ps in page_statuses):
            ocr_res["ok"] = False
            ocr_res["status"] = "OCR_PAGE_FAILED"
        elif int(ocr_res.get("truncated_pages") or 0) > 0:
            ocr_res["ok"] = False
            ocr_res["status"] = "NEEDS_OCR_HUMAN_CHECK"
    return ocr_res


def extract_document_local(media_path: Path, *, max_pages: int = 50) -> Dict[str, Any]:
    """Unified local offline document reader: prefers PDF text layer per page, runs OS OCR for scan/hybrid pages."""
    rp = _check_safe_media_path(media_path)
    if rp.suffix.lower() == ".pdf":
        text_res = extract_pdf_text_local(rp)
        if text_res.get("ok"):
            return text_res
        # Scanned OR hybrid PDF -> run local OS OCR across all pages so scanned pages are NEVER dropped!
        ocr_res = extract_pdf_via_local_ocr(rp, max_pages=max_pages)
        ocr_res["is_scanned_pdf"] = bool(text_res.get("is_scanned_pdf", False))
        ocr_res["is_hybrid_pdf"] = bool(text_res.get("is_hybrid_pdf", False))
        ocr_res["pages_without_text"] = list(text_res.get("pages_without_text") or [])
        if ocr_res.get("engine") == "unavailable" and not ocr_res.get("page_statuses"):
            ocr_res["page_statuses"] = [
                {"page": p_i, "status": "OCR_FAILED", "min_confidence": "0.0000"}
                for p_i in range(1, max(1, int(text_res.get("total_pages") or 1)) + 1)
            ]
        p_statuses = ocr_res.get("page_statuses") or []
        if ocr_res.get("engine") != "unavailable" and (not p_statuses or any(ps.get("status") != "OK" for ps in p_statuses)):
            ocr_res["ok"] = False
            ocr_res["status"] = "OCR_PAGE_FAILED"
        elif int(ocr_res.get("truncated_pages") or 0) > 0:
            ocr_res["ok"] = False
            ocr_res["status"] = "NEEDS_OCR_HUMAN_CHECK"
        return ocr_res
    return extract_image_text_local(rp, max_pages=max_pages)


def _parse_confidence_decimal(raw_conf: Any) -> Decimal:
    """Parse OCR confidence score strictly as neutral Decimal (`0..1` or `0%..100%`) — NEVER apply vn_eu thousands-dot!"""
    if isinstance(raw_conf, bool):
        raise ValueError(f"BOOL_CONFIDENCE_REJECTED: {raw_conf!r}")
    if isinstance(raw_conf, float):
        raise ValueError(f"FLOAT_CONFIDENCE_REJECTED: pass string or Decimal, got {raw_conf!r}")
    s = str(raw_conf).strip()
    if not s:
        raise ValueError("EMPTY_CONFIDENCE")
    is_pct = s.endswith("%")
    s_clean = s.rstrip("%").strip().replace(",", ".")
    try:
        conf_d = Decimal(s_clean)
    except InvalidOperation as exc:
        raise ValueError(f"INVALID_CONFIDENCE: {raw_conf!r}") from exc
    if not conf_d.is_finite():
        raise ValueError(f"NON_FINITE_CONFIDENCE: {raw_conf!r}")
    if is_pct or conf_d > Decimal("1"):
        conf_d = conf_d / Decimal("100")
    if conf_d < Decimal("0") or conf_d > Decimal("1"):
        raise ValueError(f"OUT_OF_RANGE_CONFIDENCE: {raw_conf!r}")
    return conf_d


def validate_ocr_extracted_rows(
    rows: Sequence[Dict[str, Any]],
    *,
    min_confidence: Decimal = Decimal("0.95"),
    confidence_column: str = "_ocr_confidence",
    field_confidences_column: str = "_ocr_field_confidences",
    field_min_confidences: Optional[Dict[str, Decimal]] = None,
    equation: Optional[Tuple[Sequence[str], str]] = None,
    required_fields: Sequence[str] = (),
    duplicate_key_column: Optional[str] = None,
    locale_number_format: str = "auto",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Split OCR-extracted records into `(verified_rows, needs_human_check_rows)` fail-closed.

    A row passes into `verified_rows` ONLY if:
      1. Every required field is non-empty (blank required money cells NEVER default to 0!).
      2. `_edited_by` is never a forbidden AI/bot/system identifier (`unauthorized_ocr_editor:*`).
      3. Row confidence AND critical per-field confidences are known neutral Decimals `>= threshold`,
         OR explicitly waived per-field by an authorized human via `_human_verified_fields`.
      4. Duplicate key check passes (if `duplicate_key_column` is specified).
      5. Exact `Decimal` equation (`sum(lhs) == rhs`) holds with `0` drift — high confidence NEVER overrides broken math!
    """
    verified: List[Dict[str, Any]] = []
    flagged: List[Dict[str, Any]] = []
    seen_keys: Dict[str, int] = {}
    field_mins = field_min_confidences or {}

    for idx, raw in enumerate(rows, start=1):
        rec = dict(raw)
        reasons: List[str] = []

        for rf in required_fields:
            if not str(rec.get(rf, "") or "").strip():
                reasons.append(f"missing_required_field:{rf}")

        if duplicate_key_column:
            kv = str(rec.get(duplicate_key_column, "") or "").strip().lower()
            if not kv:
                reasons.append(f"missing_duplicate_key:{duplicate_key_column}")
            elif kv in seen_keys:
                reasons.append(f"duplicate_ocr_key:{duplicate_key_column}={kv}(first_row={seen_keys[kv]})")
            else:
                seen_keys[kv] = idx

        # P0-2: Reject forbidden AI/bot editors and require explicit per-field `_human_verified_fields`
        # waivers — an unqualified `_edited_by` NEVER waives unverified low-confidence fields!
        editor = str(rec.get("_edited_by") or "").strip()
        if editor and editor.lower() in _FORBIDDEN_EDITORS:
            reasons.append(f"unauthorized_ocr_editor:{editor}")
            editor_authorized = False
        else:
            editor_authorized = bool(editor)

        raw_hvf = rec.get("_human_verified_fields")
        if editor_authorized and isinstance(raw_hvf, (list, tuple, set)):
            human_verified_fields = {str(x).strip() for x in raw_hvf if str(x).strip()}
        else:
            human_verified_fields = set()

        # Evaluate per-field confidence independently; per-field waivers NEVER waive row-level confidence!
        fconf_map = rec.get(field_confidences_column)
        field_reasons: List[str] = []
        if field_mins:
            if not isinstance(fconf_map, dict):
                unverified_f = [fname for fname in field_mins if fname not in human_verified_fields]
                if unverified_f:
                    if len(unverified_f) == len(field_mins):
                        field_reasons.append("missing_field_confidences")
                    else:
                        for fname in unverified_f:
                            field_reasons.append(f"unknown_field_confidence:{fname}")
            else:
                for fname, f_thresh in field_mins.items():
                    f_raw = fconf_map.get(fname)
                    if f_raw is None or str(f_raw).strip() == "":
                        if fname not in human_verified_fields:
                            field_reasons.append(f"unknown_field_confidence:{fname}")
                    else:
                        try:
                            fc_d = _parse_confidence_decimal(f_raw)
                            if fc_d < f_thresh:
                                if fname not in human_verified_fields:
                                    field_reasons.append(f"low_field_confidence:{fname}={fc_d}<{f_thresh}")
                        except ValueError:
                            if fname not in human_verified_fields:
                                field_reasons.append(f"invalid_field_confidence:{fname}={f_raw!r}")

        # Row-level confidence waived ONLY if authorized human verified `"_row"`, OR ALL non-internal data fields
        # on the row (`data_fields` | `required_fields` | `equation` columns | `field_min_confidences` | `duplicate_key_column`)!
        req_fields = [str(f).strip() for f in required_fields if str(f).strip()]
        eq_cols: set[str] = set()
        if equation is not None:
            eq_cols.update(str(c).strip() for c in equation[0] if str(c).strip())
            rhs_col_name = str(equation[1]).strip()
            if rhs_col_name:
                eq_cols.add(rhs_col_name)
        dup_col = str(duplicate_key_column or "").strip()
        data_fields = {
            str(k)
            for k in rec.keys()
            if not str(k).startswith("_") and k not in ("review_status", "normalized_values")
        }
        full_row_fields = (
            data_fields
            | set(req_fields)
            | eq_cols
            | {str(k).strip() for k in field_mins.keys() if str(k).strip()}
            | ({dup_col} if dup_col else set())
        )
        row_conf_waived = bool(
            editor_authorized
            and human_verified_fields
            and (
                "_row" in human_verified_fields
                or (bool(full_row_fields) and full_row_fields.issubset(human_verified_fields))
            )
        )
        if str(rec.get("_ocr_page_status") or "").strip().upper() == "TRUNCATED_PAGE" and not row_conf_waived:
            reasons.append("truncated_ocr_page")
        raw_conf = rec.get(confidence_column)
        if not row_conf_waived:
            if raw_conf is None or str(raw_conf).strip() == "":
                reasons.append("unknown_ocr_confidence")
            else:
                try:
                    conf_d = _parse_confidence_decimal(raw_conf)
                    if conf_d < min_confidence:
                        reasons.append(f"low_ocr_confidence:{conf_d}<{min_confidence}")
                except ValueError:
                    reasons.append(f"invalid_ocr_confidence:{raw_conf!r}")
        reasons.extend(field_reasons)

        if equation is not None:
            lhs_cols, rhs_col = equation
            try:
                lhs_sum = sum(
                    (
                        parse_decimal_strict(
                            rec.get(c, ""),
                            locale=locale_number_format,
                            blank_as_zero=False,
                            reject_float=True,
                        )
                        for c in lhs_cols
                    ),
                    Decimal("0"),
                )
                rhs_val = parse_decimal_strict(
                    rec.get(rhs_col, ""),
                    locale=locale_number_format,
                    blank_as_zero=False,
                    reject_float=True,
                )
                if lhs_sum != rhs_val:
                    reasons.append(f"ocr_math_mismatch:sum({list(lhs_cols)})={lhs_sum}!={rhs_col}={rhs_val}")
            except ValueError as exc:
                reasons.append(f"ocr_number_parse_error:{exc}")

        human_verified = editor_authorized and bool(human_verified_fields)
        if reasons:
            rec["_ocr_row"] = str(idx)
            rec["review_status"] = "NEEDS_OCR_HUMAN_CHECK"
            rec["_ocr_flags"] = "; ".join(reasons)
            flagged.append(rec)
        else:
            rec["review_status"] = "HUMAN_CORRECTED_EXACT" if human_verified else "OCR_VERIFIED_EXACT"
            rec["_ocr_flags"] = ""
            verified.append(rec)

    return verified, flagged


def build_ocr_edits_audit_sha256(edit_audit_log: Sequence[Dict[str, Any]]) -> str:
    """Compute canonical SHA-256 digest over a deterministic OCR human edit audit log."""
    if not isinstance(edit_audit_log, (list, tuple)):
        raise ValueError("INVALID_OCR_EDIT_AUDIT_LOG: expected list or tuple of edit entries")
    normalized: List[Dict[str, Any]] = []
    for entry in edit_audit_log:
        if not isinstance(entry, dict):
            raise ValueError("INVALID_OCR_EDIT_AUDIT_LOG: each edit entry must be a dict")
        normalized.append(dict(entry))
    canonical = json.dumps(
        normalized,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _compute_ocr_staging_digest(
    staged_rows: Sequence[Dict[str, Any]],
    validation_config: Optional[Dict[str, Any]] = None,
    *,
    source_file_sha256: str = "",
    baseline_staging_digest: str = "",
    edits_audit_sha256: str = "",
) -> str:
    """Compute canonical SHA-256 staging digest binding rows, validation_config, source hash, baseline & edit audit."""
    eff_edits_sha = str(edits_audit_sha256 or "").strip() or build_ocr_edits_audit_sha256([])
    payload: Dict[str, Any] = {
        "rows": list(staged_rows),
        "validation_config": validation_config if isinstance(validation_config, dict) else {},
        "source_file_sha256": str(source_file_sha256 or ""),
        "edits_audit_sha256": eff_edits_sha,
    }
    if str(baseline_staging_digest or "").strip():
        payload["baseline_staging_digest"] = str(baseline_staging_digest).strip()
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _verify_ocr_staging_integrity(
    staged: Dict[str, Any],
    *,
    context: str = "export",
) -> Tuple[str, str, str, str, List[Dict[str, Any]]]:
    """Fail-closed integrity verification for an OCR staging payload (baseline + edit log + final digest)."""
    if not isinstance(staged, dict):
        raise PermissionError(
            f"OCR_STAGING_DIGEST_MISMATCH: staged OCR payload must be a dict ({context})."
        )
    vcfg = staged.get("validation_config")
    rows = staged.get("rows")
    expected_digest = str(staged.get("staging_digest") or "").strip()
    baseline_digest = str(staged.get("baseline_staging_digest") or "").strip()
    src_sha = str(staged.get("source_file_sha256") or "")
    raw_audit_log = staged.get("edit_audit_log")
    stored_edits_sha = str(staged.get("edits_audit_sha256") or "").strip()

    if (
        not isinstance(vcfg, dict)
        or not vcfg
        or not isinstance(rows, list)
        or not expected_digest
        or not baseline_digest
        or not isinstance(raw_audit_log, list)
        or not stored_edits_sha
    ):
        raise PermissionError(
            f"OCR_STAGING_DIGEST_MISMATCH: staged OCR payload lacks required digest/baseline/audit fields ({context})."
        )
    try:
        computed_edits_sha = build_ocr_edits_audit_sha256(raw_audit_log)
    except ValueError as exc:
        raise PermissionError(f"OCR_STAGING_DIGEST_MISMATCH: invalid edit_audit_log ({context}): {exc}") from exc

    if not hmac.compare_digest(computed_edits_sha, stored_edits_sha):
        raise PermissionError(
            f"OCR_STAGING_DIGEST_MISMATCH: edit_audit_log does not match edits_audit_sha256 ({context})."
        )

    if len(raw_audit_log) == 0:
        actual_base = _compute_ocr_staging_digest(
            rows,
            vcfg,
            source_file_sha256=src_sha,
            baseline_staging_digest="",
            edits_audit_sha256=computed_edits_sha,
        )
        if not hmac.compare_digest(baseline_digest, actual_base) or not hmac.compare_digest(expected_digest, actual_base):
            raise PermissionError(
                f"OCR_STAGING_DIGEST_MISMATCH: baseline OCR staging payload was tampered ({context})."
            )
    else:
        actual_post = _compute_ocr_staging_digest(
            rows,
            vcfg,
            source_file_sha256=src_sha,
            baseline_staging_digest=baseline_digest,
            edits_audit_sha256=computed_edits_sha,
        )
        if not hmac.compare_digest(expected_digest, actual_post):
            raise PermissionError(
                f"OCR_STAGING_DIGEST_MISMATCH: post-edit OCR staging payload was tampered ({context})."
            )

    return expected_digest, baseline_digest, src_sha, computed_edits_sha, [dict(e) for e in raw_audit_log]


def _is_candidate_numeric_field(field_name: str, raw_val: Any, eq_cols: set[str]) -> bool:
    if field_name in eq_cols:
        return True
    kl = str(field_name or "").strip().lower()
    if any(h in kl for h in _NUMERIC_FIELD_HINTS):
        if "tax_id" in kl or kl in ("mst", "invoice_no", "so_hd"):
            return False
        return True
    parts = {p for p in re.split(r"[^a-z0-9]+", kl) if p}
    if parts & set(_NON_NUMERIC_FIELD_TOKENS):
        return False
    s = str(raw_val or "").strip()
    if len(s) >= 2 and s[0] == "0" and s[1].isdigit():
        return False
    return True


def _format_exact_decimal(d: Decimal) -> str:
    """Format an exact finite Decimal without scientific notation or trailing insignificant zeros."""
    if d == 0:
        return "0"
    s = format(d, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s or "0"


def _build_normalized_values(
    rec: Dict[str, Any],
    *,
    equation: Optional[Tuple[Sequence[str], str]],
    locale_number_format: str,
) -> Dict[str, str]:
    """Compute exact normalized Decimal strings for numeric fields on a staged OCR row."""
    eq_cols: set[str] = set()
    if equation is not None:
        eq_cols.update(str(c) for c in equation[0])
        eq_cols.add(str(equation[1]))
    normalized: Dict[str, str] = {}
    for k, v in rec.items():
        if str(k).startswith("_") or k in ("review_status", "normalized_values"):
            continue
        if v is None or str(v).strip() == "":
            continue
        if not _is_candidate_numeric_field(str(k), v, eq_cols):
            continue
        try:
            d = parse_decimal_strict(
                v,
                locale=locale_number_format,
                blank_as_zero=False,
                reject_float=True,
            )
            normalized[str(k)] = _format_exact_decimal(d)
        except ValueError:
            continue
    return normalized


def _union_decimal_bbox(bboxes: Sequence[Sequence[Any]]) -> List[str]:
    """Compute exact Decimal union bounding box `[x, y, w, h]` across OCR observations (zero float)."""
    parsed: List[Tuple[Decimal, Decimal, Decimal, Decimal]] = []
    for box in bboxes:
        if not isinstance(box, (list, tuple)) or len(box) != 4:
            continue
        try:
            x = Decimal(str(box[0]).strip())
            y = Decimal(str(box[1]).strip())
            w = Decimal(str(box[2]).strip())
            h = Decimal(str(box[3]).strip())
            if all(v.is_finite() for v in (x, y, w, h)):
                parsed.append((x, y, w, h))
        except InvalidOperation:
            continue
    if not parsed:
        return []
    x0 = min(b[0] for b in parsed)
    y0 = min(b[1] for b in parsed)
    x1 = max(b[0] + b[2] for b in parsed)
    y1 = max(b[1] + b[3] for b in parsed)
    q = Decimal("0.0001")
    return [
        str(x0.quantize(q, rounding=ROUND_HALF_UP)),
        str(y0.quantize(q, rounding=ROUND_HALF_UP)),
        str((x1 - x0).quantize(q, rounding=ROUND_HALF_UP)),
        str((y1 - y0).quantize(q, rounding=ROUND_HALF_UP)),
    ]


_OCR_FIELD_PATTERNS: Dict[str, Tuple[re.Pattern[str], ...]] = {
    "invoice_no": (
        re.compile(
            r"(?i)(?:invoice(?:\s*(?:no|num|number|#))?|s[oố]\s*(?:h[oó]a\s*[đd][oơ]n|h[đd])|"
            r"h[oó]a\s*[đd][oơ]n(?:\s*s[oố])?|inv(?:\s*#)?)\s*[:#=\-]?\s*([A-Za-z0-9][A-Za-z0-9_\-/]{1,40})"
        ),
        re.compile(r"\b((?:HD|INV|BILL|REC)-[A-Za-z0-9\-]+)\b", re.IGNORECASE),
    ),
    "subtotal": (
        re.compile(
            r"(?i)(?:c[oộ]ng\s*ti[eề]n\s*h[aà]ng|ti[eề]n\s*h[aà]ng|th[aà]nh\s*ti[eề]n|"
            r"sub[\s\-]?total|net\s*(?:amount|total)?)\s*(?:\([^)]*\))?\s*[:=\-]?\s*([0-9][0-9.,]*[0-9]|[0-9])"
        ),
    ),
    "vat": (
        re.compile(
            r"(?i)(?:ti[eề]n\s*thu[eế](?:\s*gtgt)?|thu[eế]\s*(?:gtgt|vat)|vat|tax(?:\s*amount)?)"
            r"\s*(?:\([^)]*\))?\s*(?:[0-9]{1,2}\s*%\s*)?[:=\-]?\s*([0-9][0-9.,]*[0-9]|[0-9])"
        ),
    ),
    "total": (
        re.compile(
            r"(?i)(?:t[oổ]ng\s*(?:c[oộ]ng(?:\s*ti[eề]n\s*thanh\s*to[aá]n)?|ti[eề]n(?:\s*thanh\s*to[aá]n)?|"
            r"thanh\s*to[aá]n)|grand\s*total|(?<![A-Za-z0-9_])total(?:\s*(?:amount|due|payable))?)"
            r"\s*(?:\([^)]*\))?\s*[:=\-]?\s*([0-9][0-9.,]*[0-9]|[0-9])"
        ),
    ),
    "issue_date": (
        re.compile(
            r"(?i)(?:ng[aà]y(?:\s*h[oó]a\s*[đd][oơ]n)?|issue\s*date|date)\s*[:=\-]?\s*"
            r"(\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{4})"
        ),
    ),
    "tax_id": (
        re.compile(r"(?i)(?:m[aã]\s*s[oố]\s*thu[eế]|mst|tax\s*id)\s*[:=\-]?\s*([0-9]{10}(?:-[0-9]{3})?)"),
    ),
}


def ocr_result_to_staging_rows(
    ocr_result: Dict[str, Any],
    *,
    required_fields: Sequence[str] = ("invoice_no", "subtotal", "vat", "total"),
    source_file_sha256: Optional[str] = None,
    source_path: Optional[Union[Path, str]] = None,
) -> List[Dict[str, Any]]:
    """Parse real OCR lines from `extract_document_local`/`extract_image_text_local` into staging rows.

    Preserves REAL `_page`, `_bbox`, `_raw_text`, `_ocr_confidence`, `_ocr_field_confidences`,
    and `_source_file_sha256` from the OCR engine's observations, and emits fail-closed placeholder
    rows for any failed/empty page.
    """
    resolved_src_sha = str(source_file_sha256 or "").strip()
    if not resolved_src_sha:
        resolved_src_sha = str(ocr_result.get("source_file_sha256") or "").strip()
    if not resolved_src_sha and source_path is not None:
        resolved_src_sha = _sha256_media_file_bounded(Path(source_path))
    if not resolved_src_sha and ocr_result.get("source_path"):
        sp = Path(str(ocr_result["source_path"]))
        if sp.is_symlink():
            raise ValueError(f"SYMLINK_REJECTED: {sp}")
        if sp.is_file():
            resolved_src_sha = _sha256_media_file_bounded(sp)

    lines = ocr_result.get("lines") or []
    lines_by_page: Dict[int, List[Dict[str, Any]]] = {}
    for ln in lines:
        if not isinstance(ln, dict):
            continue
        try:
            p_no = int(ln.get("page", 1))
        except (TypeError, ValueError):
            p_no = 1
        lines_by_page.setdefault(p_no, []).append(ln)

    status_by_page: Dict[int, str] = {}
    for ps in ocr_result.get("page_statuses") or []:
        if isinstance(ps, dict) and ps.get("page") is not None:
            try:
                status_by_page[int(ps["page"])] = str(ps.get("status") or "").strip().upper()
            except (TypeError, ValueError):
                continue

    all_pages: set[int] = set(lines_by_page.keys()) | set(status_by_page.keys())
    for p_miss in ocr_result.get("pages_without_text") or []:
        try:
            all_pages.add(int(p_miss))
        except (TypeError, ValueError):
            continue
    total_pages = int(ocr_result.get("total_pages") or 0)
    if total_pages > 0:
        all_pages.update(range(1, total_pages + 1))

    rendered_pages = int(ocr_result.get("pages") or 0)
    truncated_pages = int(ocr_result.get("truncated_pages") or 0)

    target_fields = list(dict.fromkeys(["invoice_no", "subtotal", "vat", "total", *required_fields]))
    rows_out: List[Dict[str, Any]] = []
    for p_no in sorted(all_pages):
        p_lines = lines_by_page.get(p_no) or []
        is_truncated_page = (
            (truncated_pages > 0 and p_no > rendered_pages)
            or (bool(status_by_page) and p_no not in status_by_page)
            or (not status_by_page and not p_lines)
        )
        if is_truncated_page:
            row = {rf: "" for rf in required_fields}
            row["_page"] = p_no
            row["_bbox"] = []
            row["_raw_text"] = ""
            row["_ocr_confidence"] = "0.0000"
            row["_ocr_field_confidences"] = {}
            row["_ocr_page_status"] = "TRUNCATED_PAGE"
            row["_edited_by"] = ""
            row["_human_verified_fields"] = []
            if resolved_src_sha:
                row["_source_file_sha256"] = resolved_src_sha
            rows_out.append(row)
            continue

        p_status = status_by_page.get(p_no, "OK" if p_lines else "EMPTY_TEXT")
        row = {rf: "" for rf in required_fields}
        field_confs: Dict[str, str] = {}
        field_bboxes: Dict[str, List[str]] = {}
        page_confs: List[Decimal] = []
        page_bboxes: List[Sequence[Any]] = []
        raw_texts: List[str] = []

        for ln in p_lines:
            txt = str(ln.get("text") or "").strip()
            if not txt:
                continue
            raw_texts.append(txt)
            c_raw = str(ln.get("confidence", "")).strip()
            try:
                c_dec = _parse_confidence_decimal(c_raw).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
            except ValueError:
                c_dec = Decimal("0.0000")
            c_str = str(c_dec)
            page_confs.append(c_dec)
            ln_bbox = ln.get("bbox")
            if isinstance(ln_bbox, (list, tuple)) and len(ln_bbox) == 4:
                page_bboxes.append(ln_bbox)

            for fname in target_fields:
                if row.get(fname):
                    continue
                patterns = _OCR_FIELD_PATTERNS.get(fname)
                if not patterns:
                    continue
                for pat in patterns:
                    m = pat.search(txt)
                    if m is not None:
                        val = m.group(1).strip()
                        if val:
                            row[fname] = val
                            field_confs[fname] = c_str
                            if isinstance(ln_bbox, (list, tuple)) and len(ln_bbox) == 4:
                                field_bboxes[fname] = [str(x) for x in ln_bbox]
                            break

        if p_status != "OK" or not page_confs:
            row_conf_str = "0.0000"
        else:
            row_conf_str = str(min(page_confs).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))

        row["_page"] = p_no
        row["_bbox"] = _union_decimal_bbox(page_bboxes)
        if field_bboxes:
            row["_field_bboxes"] = field_bboxes
        row["_raw_text"] = "\n".join(raw_texts)
        row["_ocr_confidence"] = row_conf_str
        row["_ocr_field_confidences"] = field_confs
        row["_ocr_page_status"] = p_status
        row["_edited_by"] = ""
        row["_human_verified_fields"] = []
        if resolved_src_sha:
            row["_source_file_sha256"] = resolved_src_sha
        rows_out.append(row)

    return rows_out


def stage_ocr_table(
    rows: Sequence[Dict[str, Any]],
    *,
    source_file: str,
    engine: str,
    min_confidence: Decimal = Decimal("0.95"),
    field_min_confidences: Optional[Dict[str, Decimal]] = None,
    equation: Optional[Tuple[Sequence[str], str]] = None,
    required_fields: Sequence[str] = (),
    duplicate_key_column: Optional[str] = None,
    locale_number_format: str = "auto",
    source_file_sha256: Optional[str] = None,
    baseline_staging_digest: Optional[str] = None,
    edit_audit_log: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build a verifiable intermediate OCR staging table preserving immutable baseline digest, source SHA-256 & edit audit."""
    resolved_src_sha = str(source_file_sha256 or "").strip()
    if not resolved_src_sha:
        for src in rows:
            if isinstance(src, dict) and str(src.get("_source_file_sha256") or "").strip():
                resolved_src_sha = str(src.get("_source_file_sha256")).strip()
                break
    if not resolved_src_sha and str(source_file or "").strip():
        sp = Path(str(source_file))
        if sp.is_symlink():
            raise ValueError(f"SYMLINK_REJECTED: {sp}")
        if sp.exists() and sp.is_file():
            resolved_src_sha = _sha256_media_file_bounded(sp)

    staged_rows: List[Dict[str, Any]] = []
    for idx, src in enumerate(rows, start=1):
        rec = copy.deepcopy(src)
        rec.setdefault("_row_id", f"OCR-R{idx:03d}")
        rec.setdefault("_page", int(src.get("_page", 1)))
        rec.setdefault("_bbox", list(src.get("_bbox") or []))
        rec.setdefault("_raw_text", str(src.get("_raw_text") or ""))
        rec.setdefault("_edited_by", str(src.get("_edited_by") or ""))
        rec.setdefault("_human_verified_fields", list(src.get("_human_verified_fields") or []))
        staged_rows.append(rec)

    v2, f2 = validate_ocr_extracted_rows(
        staged_rows,
        min_confidence=min_confidence,
        field_min_confidences=field_min_confidences,
        equation=equation,
        required_fields=required_fields,
        duplicate_key_column=duplicate_key_column,
        locale_number_format=locale_number_format,
    )
    by_rid = {r["_row_id"]: r for r in (*v2, *f2)}
    ordered_rows: List[Dict[str, Any]] = []
    for orig in staged_rows:
        checked = by_rid[orig["_row_id"]]
        checked["normalized_values"] = _build_normalized_values(
            checked,
            equation=equation,
            locale_number_format=locale_number_format,
        )
        ordered_rows.append(checked)
    validation_config: Dict[str, Any] = {
        "min_confidence": str(min_confidence),
        "field_min_confidences": {k: str(v) for k, v in (field_min_confidences or {}).items()},
        "equation": [list(equation[0]), equation[1]] if equation else None,
        "required_fields": list(required_fields),
        "duplicate_key_column": duplicate_key_column,
        "locale_number_format": locale_number_format,
    }
    audit_list: List[Dict[str, Any]] = [dict(e) for e in (edit_audit_log or ())]
    edits_audit_sha256 = build_ocr_edits_audit_sha256(audit_list)
    explicit_baseline = str(baseline_staging_digest or "").strip()
    if len(audit_list) == 0 and not explicit_baseline:
        base_digest = _compute_ocr_staging_digest(
            ordered_rows,
            validation_config,
            source_file_sha256=resolved_src_sha,
            baseline_staging_digest="",
            edits_audit_sha256=edits_audit_sha256,
        )
        final_digest = base_digest
    else:
        base_digest = explicit_baseline or _compute_ocr_staging_digest(
            ordered_rows,
            validation_config,
            source_file_sha256=resolved_src_sha,
            baseline_staging_digest="",
            edits_audit_sha256=build_ocr_edits_audit_sha256([]),
        )
        final_digest = _compute_ocr_staging_digest(
            ordered_rows,
            validation_config,
            source_file_sha256=resolved_src_sha,
            baseline_staging_digest=base_digest,
            edits_audit_sha256=edits_audit_sha256,
        )
    return {
        "ok": len(f2) == 0 and len(ordered_rows) > 0,
        "status": "OCR_STAGING_READY" if (len(f2) == 0 and ordered_rows) else "NEEDS_OCR_HUMAN_CHECK",
        "source_file": Path(source_file).name,
        "source_file_sha256": resolved_src_sha,
        "engine": engine,
        "locale_number_format": locale_number_format,
        "total_rows": len(ordered_rows),
        "verified_count": len(v2),
        "flagged_count": len(f2),
        "can_export": len(f2) == 0 and len(ordered_rows) > 0,
        "baseline_staging_digest": base_digest,
        "staging_digest": final_digest,
        "edit_audit_log": audit_list,
        "edits_audit_sha256": edits_audit_sha256,
        "rows": ordered_rows,
        "validation_config": validation_config,
    }


def apply_ocr_human_edits(
    staged: Dict[str, Any],
    row_edits: Dict[str, Dict[str, Any]],
    *,
    edited_by: str,
    confirm_unchanged_fields: Optional[Dict[str, Sequence[str]]] = None,
) -> Dict[str, Any]:
    """Apply authenticated human corrections to OCR staging rows, preserving immutable baseline & audit trail."""
    _, orig_baseline, orig_src_sha, _, orig_audit_log = _verify_ocr_staging_integrity(
        staged,
        context="pre-edit",
    )
    vcfg_in = staged["validation_config"]
    rows_in = staged["rows"]

    editor = str(edited_by or "").strip()
    if editor.lower() in _FORBIDDEN_EDITORS:
        raise PermissionError(f"UNAUTHORIZED_OCR_EDITOR: human reviewer identity required, got {edited_by!r}")

    edits_map = row_edits or {}
    confirm_map = confirm_unchanged_fields or {}
    target_rids = list(dict.fromkeys([*edits_map.keys(), *confirm_map.keys()]))
    if not target_rids:
        raise ValueError(
            "EMPTY_OCR_HUMAN_EDIT_REJECTED: at least one row must specify edited fields or explicit confirm_unchanged_fields"
        )

    cleaned_edits: Dict[str, Dict[str, Any]] = {}
    cleaned_confirms: Dict[str, Set[str]] = {}
    for rid in target_rids:
        raw_changes = edits_map.get(rid) or {}
        if not isinstance(raw_changes, dict):
            raise ValueError(f"INVALID_OCR_HUMAN_EDIT: row {rid} edits must be a dict")
        changes = {str(k): v for k, v in raw_changes.items() if not str(k).startswith("_")}
        confirmed = {
            str(f).strip()
            for f in (confirm_map.get(rid) or [])
            if str(f).strip() and (str(f).strip() == "_row" or not str(f).strip().startswith("_"))
        }
        if not changes and not confirmed:
            raise ValueError(
                f"EMPTY_OCR_HUMAN_EDIT_REJECTED: row {rid} must specify edited fields or explicit confirm_unchanged_fields"
            )
        cleaned_edits[str(rid)] = changes
        cleaned_confirms[str(rid)] = confirmed

    vcfg = vcfg_in
    eq_raw = vcfg.get("equation")
    eq_tuple = (eq_raw[0], eq_raw[1]) if eq_raw else None
    eq_cols: Set[str] = set()
    if eq_tuple is not None:
        eq_cols.update(str(c).strip() for c in eq_tuple[0] if str(c).strip())
        rhs_col_name = str(eq_tuple[1]).strip()
        if rhs_col_name:
            eq_cols.add(rhs_col_name)
    fmins = {k: Decimal(str(v)) for k, v in (vcfg.get("field_min_confidences") or {}).items()}
    req_fields = [str(f).strip() for f in (vcfg.get("required_fields") or ()) if str(f).strip()]
    dup_col = str(vcfg.get("duplicate_key_column") or "").strip()
    base_mandatory = (
        set(req_fields)
        | eq_cols
        | {str(k).strip() for k in fmins.keys() if str(k).strip()}
        | ({dup_col} if dup_col else set())
    )

    rows_copy = copy.deepcopy(rows_in)
    new_audit_log: List[Dict[str, Any]] = copy.deepcopy(orig_audit_log)
    known_rids = {str(r.get("_row_id") or "") for r in rows_copy}
    for rid in cleaned_edits:
        if rid not in known_rids:
            raise ValueError(f"UNKNOWN_OCR_ROW_ID: {rid}")

    for row_idx, r in enumerate(rows_copy):
        rid = str(r.get("_row_id") or "")
        if rid not in cleaned_edits:
            continue
        changes = cleaned_edits[rid]
        confirmed = cleaned_confirms[rid]
        for k in sorted(changes.keys()):
            v = changes[k]
            old_val = r.get(k, "")
            old_str = "" if old_val is None else str(old_val)
            new_str = "" if v is None else str(v)
            r[k] = v
            new_audit_log.append({
                "row_index": row_idx,
                "field": str(k),
                "old_value": old_str,
                "new_value": new_str,
                "reviewed_by": editor,
            })

        for cf in sorted(confirmed - set(changes.keys())):
            cur_val = r.get(cf, "")
            cur_str = "" if cur_val is None else str(cur_val)
            new_audit_log.append({
                "row_index": row_idx,
                "field": str(cf),
                "old_value": cur_str,
                "new_value": cur_str,
                "reviewed_by": editor,
            })

        prior_editor = str(r.get("_edited_by") or "").strip()
        prior_valid = bool(prior_editor) and prior_editor.lower() not in _FORBIDDEN_EDITORS
        verified_set: Set[str] = (
            {str(x).strip() for x in (r.get("_human_verified_fields") or []) if str(x).strip()}
            if prior_valid
            else set()
        )
        verified_set.update(changes.keys())
        verified_set.update(confirmed)

        data_fields = {
            str(k)
            for k in r.keys()
            if not str(k).startswith("_") and k not in ("review_status", "normalized_values")
        }
        full_row_fields = data_fields | base_mandatory
        if "_row" in confirmed or (bool(full_row_fields) and full_row_fields.issubset(verified_set)):
            verified_set.add("_row")

        r["_human_verified_fields"] = sorted(verified_set)
        r["_edited_by"] = editor

    return stage_ocr_table(
        rows_copy,
        source_file=str(staged.get("source_file") or ""),
        engine=str(staged.get("engine") or "human_reviewed"),
        min_confidence=Decimal(str(vcfg.get("min_confidence") or "0.95")),
        field_min_confidences=fmins or None,
        equation=eq_tuple,
        required_fields=req_fields,
        duplicate_key_column=vcfg.get("duplicate_key_column"),
        locale_number_format=str(vcfg.get("locale_number_format") or "auto"),
        source_file_sha256=orig_src_sha,
        baseline_staging_digest=orig_baseline,
        edit_audit_log=new_audit_log,
    )


def export_verified_ocr_csv(
    staged: Dict[str, Any],
    out_csv: Path,
    *,
    mode_0600: bool = True,
    require_signed_review: bool = True,
    review_signature: Optional[Union[str, Dict[str, Any]]] = None,
    review_envelope: Optional[Dict[str, Any]] = None,
    reviewed_by: Optional[str] = None,
    session_id: str = "",
    staging_id: str = "",
    expected_source_sha256: Optional[str] = None,
    owner_public_key_path: Optional[Path] = None,
    owner_public_key_hex: Optional[str] = None,
    ledger_db_path: Optional[Path] = None,
    allowed_reviewers: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Fail-closed export of verified OCR staging rows with Ed25519 owner review verification."""
    if not isinstance(staged, dict):
        raise ValueError("INVALID_OCR_STAGING_PAYLOAD")
    rows = staged.get("rows")
    if not isinstance(rows, list) or not rows:
        raise PermissionError("OCR_EXPORT_BLOCKED: staged table has no rows")
    if (
        staged.get("can_export") is not True
        or staged.get("status") != "OCR_STAGING_READY"
        or int(staged.get("flagged_count", -1)) != 0
    ):
        raise PermissionError(
            f"OCR_EXPORT_BLOCKED: status={staged.get('status')!r}, can_export={staged.get('can_export')!r}, "
            f"flagged_count={staged.get('flagged_count')!r}"
        )

    vcfg = staged.get("validation_config")
    if not isinstance(vcfg, dict) or not vcfg:
        raise PermissionError("MISSING_STAGING_VALIDATION_CONFIG: staged payload lacks validation_config")

    # 1. Verify full staging_digest + immutable baseline_staging_digest + edit_audit_log integrity FIRST.
    actual_digest, baseline_digest, actual_src_sha, edits_audit_sha, _ = _verify_ocr_staging_integrity(
        staged,
        context="export",
    )

    # 2. If expected_source_sha256 is supplied, enforce exact constant-time match against source_file_sha256.
    if expected_source_sha256 is not None and str(expected_source_sha256).strip():
        exp_src = str(expected_source_sha256).strip()
        if not actual_src_sha or not hmac.compare_digest(actual_src_sha, exp_src):
            raise PermissionError(
                "OCR_SOURCE_SHA256_MISMATCH: staging payload source_file_sha256 does not match expected source file digest"
            )

    for r in rows:
        if str(r.get("review_status") or "") not in ("OCR_VERIFIED_EXACT", "HUMAN_CORRECTED_EXACT"):
            raise PermissionError(f"OCR_EXPORT_BLOCKED: row {r.get('_row_id', '?')} is not verified")
        if str(r.get("_ocr_flags") or "").strip():
            raise PermissionError(f"OCR_EXPORT_BLOCKED: row {r.get('_row_id', '?')} still has flags")

    eq_raw = vcfg.get("equation")
    eq_tuple = (eq_raw[0], eq_raw[1]) if eq_raw else None
    fmins = {k: Decimal(str(v)) for k, v in (vcfg.get("field_min_confidences") or {}).items()}
    _, reflagged = validate_ocr_extracted_rows(
        rows,
        min_confidence=Decimal(str(vcfg.get("min_confidence") or "0.95")),
        field_min_confidences=fmins or None,
        equation=eq_tuple,
        required_fields=list(vcfg.get("required_fields") or ()),
        duplicate_key_column=vcfg.get("duplicate_key_column"),
        locale_number_format=str(vcfg.get("locale_number_format") or "auto"),
    )
    if reflagged:
        raise PermissionError(f"OCR_EXPORT_BLOCKED: re-validation flagged {len(reflagged)} row(s)")

    # 3. Require and cryptographically verify Ed25519 owner review signature when require_signed_review=True.
    raw_sig: Optional[Union[str, Dict[str, Any]]] = (
        review_envelope if review_envelope is not None else review_signature
    )
    reviewer = str(
        reviewed_by
        if reviewed_by is not None
        else (raw_sig.get("reviewed_by") if isinstance(raw_sig, dict) else "")
        or ""
    ).strip()
    review_verification: Optional[Dict[str, Any]] = None
    if require_signed_review:
        if (
            raw_sig is None
            or (isinstance(raw_sig, str) and not raw_sig.strip())
            or (isinstance(raw_sig, dict) and not raw_sig)
            or not reviewer
        ):
            raise PermissionError(
                "OCR_REVIEW_SIGNATURE_REQUIRED: export requires owner Ed25519 review signature bound to baseline + edits"
            )
        if reviewer.lower() in _FORBIDDEN_EDITORS:
            raise PermissionError(f"UNAUTHORIZED_OCR_EDITOR: human reviewer identity required, got {reviewed_by!r}")

        eff_pub_path: Optional[Path] = None
        if owner_public_key_path is not None:
            raw_pk = Path(owner_public_key_path)
            if raw_pk.is_symlink():
                raise PermissionError(f"SYMLINK_OWNER_PUBLIC_KEY_REJECTED: {raw_pk.name}")
            eff_pub_path = raw_pk.resolve()
        elif not str(owner_public_key_hex or "").strip():
            env_pk = os.environ.get("KINTSUGI_OWNER_PUBLIC_KEY_FILE", "").strip()
            if env_pk:
                raw_epk = Path(env_pk)
                if raw_epk.is_symlink():
                    raise PermissionError(f"SYMLINK_OWNER_PUBLIC_KEY_REJECTED: {raw_epk.name}")
                eff_pub_path = raw_epk.resolve()

        eff_pub_hex = str(owner_public_key_hex or "").strip() or None
        if ledger_db_path is None and eff_pub_path is None and eff_pub_hex is None:
            raise PermissionError(
                "OWNER_PUBLIC_KEY_REQUIRED: export requires owner_public_key_path, owner_public_key_hex, "
                "ledger_db_path, or KINTSUGI_OWNER_PUBLIC_KEY_FILE"
            )

        from kintsugi.workflow_base.approval_ledger import (
            ApprovalLedger,
            _build_ocr_review_payload,
            _canonical_json_bytes,
        )

        if isinstance(raw_sig, dict):
            envelope: Dict[str, Any] = dict(raw_sig)
        elif isinstance(raw_sig, str):
            sig_clean = raw_sig.strip()
            if sig_clean.upper().startswith("ED25519-V1:"):
                sig_clean = sig_clean.split(":", 1)[1].strip()
            payload_obj = _build_ocr_review_payload(
                session_id=str(session_id or ""),
                staging_id=str(staging_id or ""),
                source_file_sha256=actual_src_sha,
                baseline_staging_digest=baseline_digest,
                final_staging_digest=actual_digest,
                edits_audit_sha256=edits_audit_sha,
                reviewed_by=reviewer,
            )
            exp_rev_digest = hashlib.sha256(_canonical_json_bytes(payload_obj)).hexdigest()
            envelope = {
                "algorithm": "ed25519",
                "review_digest": exp_rev_digest,
                "signature": sig_clean,
                "reviewed_by": reviewer,
            }
        else:
            raise PermissionError(
                "OCR_REVIEW_SIGNATURE_REQUIRED: review_signature must be a signed dict envelope or Ed25519 hex string"
            )

        def _verify_with_ledger(db_p: Path) -> Dict[str, Any]:
            ledger = ApprovalLedger(
                db_p,
                public_key_path=eff_pub_path,
                public_key_hex=eff_pub_hex,
                verify_only=True,
            )
            return ledger.verify_ocr_review_signature(
                envelope,
                session_id=str(session_id or ""),
                staging_id=str(staging_id or ""),
                source_file_sha256=actual_src_sha,
                baseline_staging_digest=baseline_digest,
                final_staging_digest=actual_digest,
                edits_audit_sha256=edits_audit_sha,
                expected_reviewed_by=reviewer,
                allowed_reviewers=allowed_reviewers,
            )

        try:
            if ledger_db_path is not None:
                raw_db = Path(ledger_db_path)
                if raw_db.is_symlink():
                    raise PermissionError(f"SYMLINK_LEDGER_REJECTED: {raw_db.name}")
                review_verification = _verify_with_ledger(raw_db)
            else:
                with tempfile.TemporaryDirectory(prefix="kintsugi_ocr_verify_") as td:
                    review_verification = _verify_with_ledger(Path(td) / "approvals.sqlite")
        except PermissionError:
            raise
        except (ValueError, OSError, RuntimeError) as exc:
            raise PermissionError(f"OCR_REVIEW_SIGNATURE_INVALID: {exc}") from exc

        if not isinstance(review_verification, dict) or not review_verification.get("ok"):
            raise PermissionError(
                f"OCR_REVIEW_SIGNATURE_INVALID: Ed25519 review signature failed verification ({review_verification!r})"
            )

    out_p = Path(out_csv)
    if out_p.is_symlink():
        raise PermissionError(f"SYMLINK_OUTPUT_REJECTED: {out_p.name}")

    clean_headers: List[str] = []
    seen_h: Set[str] = set()
    for r in rows:
        for k in r.keys():
            ks = str(k)
            if ks.startswith("_") or ks in ("review_status", "normalized_values"):
                continue
            if ks not in seen_h:
                seen_h.add(ks)
                clean_headers.append(ks)
    if not clean_headers:
        raise ValueError("OCR_EXPORT_BLOCKED: no exportable data columns")

    clean_records: List[Dict[str, Any]] = []
    for r in rows:
        norm_map = r.get("normalized_values") if isinstance(r.get("normalized_values"), dict) else {}
        rec_out: Dict[str, Any] = {}
        for h in clean_headers:
            if h in norm_map and str(norm_map[h]).strip() != "":
                rec_out[h] = norm_map[h]
            else:
                rec_out[h] = r.get(h, "")
        clean_records.append(rec_out)

    write_csv(out_p, clean_headers, clean_records, mode_0600=mode_0600)
    csv_sha = hashlib.sha256(out_p.read_bytes()).hexdigest()
    return {
        "ok": True,
        "status": "OCR_CSV_EXPORTED",
        "csv_path": str(out_p),
        "csv_sha256": csv_sha,
        "source_file_sha256": actual_src_sha,
        "baseline_staging_digest": baseline_digest,
        "staging_digest": actual_digest,
        "edits_audit_sha256": edits_audit_sha,
        "review_verified": bool(require_signed_review),
        "reviewed_by": reviewer if require_signed_review else "",
        "session_id": str(session_id or ""),
        "staging_id": str(staging_id or ""),
        "rows_exported": len(clean_records),
        "headers": clean_headers,
        "mode_0600": bool(mode_0600),
    }
