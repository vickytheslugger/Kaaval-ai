import csv
import io
import os
import re
import uuid
import shutil
import tempfile
import subprocess
from datetime import datetime
from typing import Any, Dict, List

import docx
import pandas as pd
import pymupdf


def _extract_pdf(raw_bytes: bytes) -> Dict[str, Any]:
    doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
    pages_text = []
    ocr_used = False
    try:
        for page in doc:
            txt = page.get_text("text", sort=True).strip()
            if len(txt) < 30:
                # Attempt built-in PyMuPDF Tesseract OCR if Tesseract is installed on the workstation
                try:
                    tp = page.get_textpage_ocr(language="eng+tam", dpi=300)
                    ocr_txt = page.get_text(textpage=tp).strip()
                    if ocr_txt:
                        txt = ocr_txt
                        ocr_used = True
                except Exception:
                    pass
            if txt:
                pages_text.append(txt)
        page_count = len(doc)
    finally:
        doc.close()

    full_text = "\n\n".join(pages_text).strip()
    if len(full_text) < 15:
        raise ValueError(
            "Scanned/image-only PDF detected with no selectable text. "
            "Install Tesseract OCR (eng+tam) or upload a text-based PDF/DOCX."
        )
    return {"text": full_text, "pages": page_count, "ocr_used": ocr_used, "format": "pdf"}


def _extract_docx(raw_bytes: bytes) -> Dict[str, Any]:
    document = docx.Document(io.BytesIO(raw_bytes))
    chunks = []

    for para in document.paragraphs:
        t = para.text.strip()
        if t:
            chunks.append(t)

    # Extract tables (citizens frequently list UTRs, amounts, UPI IDs, and URLs in tables)
    for table in document.tables:
        for row in table.rows:
            seen_cells = []
            for cell in row.cells:
                ct = " ".join(cell.text.split()).strip()
                if ct and (not seen_cells or seen_cells[-1] != ct):
                    seen_cells.append(ct)
            if seen_cells:
                chunks.append(" | ".join(seen_cells))

    full_text = "\n".join(chunks).strip()
    if not full_text:
        raise ValueError("DOCX file appears empty or contains only embedded images.")
    return {"text": full_text, "pages": 1, "ocr_used": False, "format": "docx"}


def _extract_legacy_doc(raw_bytes: bytes) -> Dict[str, Any]:
    # Many .doc files in real offices are actually renamed .docx (ZIP archive)
    if raw_bytes[:4] == b"PK\x03\x04":
        return _extract_docx(raw_bytes)

    # Handle RTF disguised as .doc
    if raw_bytes.lstrip().startswith(b"{\\rtf"):
        decoded = raw_bytes.decode("latin-1", errors="ignore")
        plain = re.sub(r"\\[a-z]+\d*\s?|[{}]", " ", decoded)
        plain = re.sub(r"\s+", " ", plain).strip()
        if len(plain) >= 15:
            return {"text": plain, "pages": 1, "ocr_used": False, "format": "doc(rtf)"}

    # Tier 1: LibreOffice headless conversion (if installed)
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if soffice:
        with tempfile.TemporaryDirectory() as tmpdir:
            in_path = os.path.join(tmpdir, "complaint.doc")
            with open(in_path, "wb") as f:
                f.write(raw_bytes)
            subprocess.run(
                [soffice, "--headless", "--convert-to", "txt:Text (encoded):UTF8", "--outdir", tmpdir, in_path],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=20,
            )
            txt_path = os.path.join(tmpdir, "complaint.txt")
            if os.path.exists(txt_path):
                with open(txt_path, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read().strip()
                if len(text) >= 15:
                    return {"text": text, "pages": 1, "ocr_used": False, "format": "doc(libreoffice)"}

    # Tier 2: Windows MS Word COM automation (if pywin32 + Word installed)
    try:
        import pythoncom
        import win32com.client

        pythoncom.CoInitialize()
        with tempfile.TemporaryDirectory() as tmpdir:
            in_path = os.path.join(tmpdir, "complaint.doc")
            with open(in_path, "wb") as f:
                f.write(raw_bytes)
            word = win32com.client.Dispatch("Word.Application")
            word.Visible = False
            try:
                wdoc = word.Documents.Open(in_path, ReadOnly=True)
                text = wdoc.Content.Text.strip()
                wdoc.Close(False)
            finally:
                word.Quit()
            if len(text) >= 15:
                return {"text": text, "pages": 1, "ocr_used": False, "format": "doc(word-com)"}
    except Exception:
        pass

    # Tier 3: Pure-Python zero-dependency fallback (extracts readable UTF-16LE + ASCII text blocks)
    utf16_text = raw_bytes.decode("utf-16le", errors="ignore")
    # Keep printable ASCII, common punctuation, and Tamil Unicode block (\u0B80-\u0BFF)
    runs = re.findall(r"[A-Za-z0-9\u0B80-\u0BFF:/@._\-+?,()₹\s]{12,}", utf16_text)
    cleaned = "\n".join(r.strip() for r in runs if len(r.strip()) >= 12)
    if len(cleaned) < 20:
        ascii_runs = re.findall(rb"[ -~\r\n\t]{15,}", raw_bytes)
        cleaned = "\n".join(r.decode("ascii", errors="ignore").strip() for r in ascii_runs)

    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    if len(cleaned) < 15:
        raise ValueError("Could not parse legacy binary .doc file. Save it as .docx or .pdf and re-upload.")
    return {"text": cleaned, "pages": 1, "ocr_used": False, "format": "doc(fallback)"}


def extract_ack_id(text: str) -> str:
    """Find an official NCRP/CSR/station acknowledgement ID in English/Tamil/Tanglish text or generate one."""
    patterns = [
        r"(?:acknowledgement|ack|complaint|ncrp|csr|fir|ref(?:erence)?|case|புகார்|வழக்கு|pugar)\s*(?:no|number|id|எண்)?[\s:#\-]*([A-Z0-9][A-Z0-9\-/]{4,24})",
        r"\b(3\d{13})\b",
        r"\b([A-Z]{2,6}[-/][A-Z0-9\-/]{3,20})\b",
    ]
    for pat in patterns:
        m = re.search(pat, text or "", re.IGNORECASE)
        if m:
            candidate = m.group(1).strip(" .,:;")
            if any(ch.isdigit() for ch in candidate):
                return candidate
    return f"TNCCW_{datetime.now().strftime('%Y%m%d')}_{uuid.uuid4().hex[:6].upper()}"


def _decode_text_bytes(raw_bytes: bytes) -> str:
    """Decode text bytes cleanly across UTF-8 (with BOM), UTF-16, CP1252, and Latin-1."""
    if not raw_bytes:
        return ""
    for enc in ("utf-8-sig", "utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            return raw_bytes.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("utf-8", errors="ignore")


def parse_tabular_complaints(filename: str, raw_bytes: bytes) -> List[Dict[str, str]]:
    """
    Parse uploaded CSV/XLSX complaint tables flexibly across unfamiliar or station-specific
    column names, messy encodings/delimiters, Tamil/Tanglish/English text, or missing IDs.
    """
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Uploaded spreadsheet is empty.")

    ext = os.path.splitext((filename or "").lower())[1]
    if ext == ".xlsx":
        try:
            sheets = pd.read_excel(io.BytesIO(raw_bytes), sheet_name=None, dtype=str)
        except Exception as exc:
            raise ValueError(f"Failed to read XLSX spreadsheet: {exc}") from exc
        frames = [df for df in sheets.values() if df is not None and not df.empty]
        df = pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
    elif ext == ".csv":
        decoded = _decode_text_bytes(raw_bytes).strip()
        if not decoded:
            raise ValueError("Uploaded CSV file contains no text.")
        sep = ","
        try:
            dialect = csv.Sniffer().sniff(decoded[:4096], delimiters=",;\t|")
            sep = dialect.delimiter
        except Exception:
            sep = None
        try:
            read_kwargs: Dict[str, Any] = {"dtype": str, "keep_default_na": False}
            if sep is None:
                read_kwargs.update({"sep": None, "engine": "python"})
            else:
                read_kwargs["sep"] = sep
            df = pd.read_csv(io.StringIO(decoded), **read_kwargs)
        except Exception as exc:
            raise ValueError(f"Failed to parse CSV file: {exc}") from exc
    else:
        raise ValueError(f"Unsupported spreadsheet format '{ext}'. Upload .csv or .xlsx.")

    if df is None or df.empty:
        # Handle single-row headerless CSV text parsed as column names by pandas
        cols_raw = [str(c).strip() for c in (df.columns if df is not None else []) if str(c).strip()]
        if ext == ".csv" and any((" " in c and len(c) > 20) or "://" in c or "@" in c for c in cols_raw):
            merged_line = " | ".join(c for c in cols_raw if not c.startswith("Unnamed:"))
            if len(merged_line) >= 3:
                return [{
                    "ncrp_complaint_id": extract_ack_id(merged_line)[:64],
                    "raw_narrative": merged_line,
                    "suspect_details": "",
                }]
        raise ValueError("Uploaded spreadsheet contains no complaint rows.")

    def _col_tokens(col_name: str) -> set[str]:
        parts = re.split(r"[_\s\-./]+|(?<=[a-z])(?=[A-Z])", col_name.strip())
        return {p.lower() for p in parts if p}

    id_exact = ("acknowledgement", "ack_no", "ackno", "ncrp", "complaint_id", "case_id", "case_no", "caseref", "ref_no", "sr_no", "sno", "sl_no", "complaint_no")
    id_tok_hints = {"acknowledgement", "ack", "ackno", "ncrp", "ticket", "fir", "csr", "reference", "ref", "sno"}
    narr_tok_hints = {
        "additional", "narrative", "description", "details", "summary", "statement",
        "incident", "complaint", "text", "message", "notes", "remarks", "content",
        "body", "allegation", "report", "grievance", "matter", "info", "brief", "facts",
    }
    suspect_tok_hints = {
        "suspect", "accused", "scammer", "fraudster", "culprit", "offender",
        "url", "link", "website", "domain", "site", "phone", "mobile", "whatsapp",
        "upi", "vpa", "payment", "email", "account", "ifsc", "handle", "telegram",
        "wallet", "crypto", "channel",
    }

    cols = [str(c) for c in df.columns]
    cols_low = {c: c.strip().lower() for c in cols}
    col_toks = {c: _col_tokens(c) for c in cols}

    id_col = next(
        (
            c for c in cols
            if any(h == cols_low[c] or h in cols_low[c] for h in id_exact)
            or (col_toks[c] & id_tok_hints)
            or ({"case", "no"} <= col_toks[c])
            or ({"case", "id"} <= col_toks[c])
            or cols_low[c] in ("id", "ref", "case", "no")
        ),
        None,
    )

    narr_cols = [
        c for c in cols
        if c != id_col
        and not (col_toks[c] & suspect_tok_hints)
        and (col_toks[c] & narr_tok_hints)
    ]
    suspect_cols = [
        c for c in cols
        if c != id_col and c not in narr_cols and (col_toks[c] & suspect_tok_hints)
    ]

    parsed_rows: List[Dict[str, str]] = []
    for _, row in df.iterrows():
        cell_map: Dict[str, str] = {}
        for col in cols:
            raw_cell = row.get(col)
            txt = "" if raw_cell is None else str(raw_cell).strip()
            if txt.lower() in ("", "nan", "none", "nat"):
                txt = ""
            cell_map[col] = txt

        raw_id = cell_map.get(id_col, "").strip() if id_col else ""

        if narr_cols:
            narrative_parts = [cell_map[c] for c in narr_cols if cell_map.get(c)]
        else:
            # Unfamiliar schema: combine all non-ID non-suspect text cells cleanly
            narrative_parts = [
                cell_map[c] for c in cols
                if c != id_col and c not in suspect_cols and cell_map.get(c)
            ]

        suspect_parts = [
            f"{c}: {cell_map[c]}" if not any(ch in cell_map[c] for ch in (":", "@", "http")) else cell_map[c]
            for c in suspect_cols
            if cell_map.get(c)
        ]

        narrative = "\n".join(narrative_parts).strip()
        suspect = "\n".join(suspect_parts).strip()
        if not narrative and suspect:
            narrative = suspect
            suspect = ""
        if not narrative or len(narrative) < 3:
            continue

        ncrp_id = raw_id or extract_ack_id(f"{narrative}\n{suspect}")
        parsed_rows.append({
            "ncrp_complaint_id": ncrp_id[:64],
            "raw_narrative": narrative,
            "suspect_details": suspect,
        })

    if not parsed_rows:
        raise ValueError("Uploaded spreadsheet contained no readable complaint text rows.")
    return parsed_rows


def parse_complaint_document(filename: str, raw_bytes: bytes) -> Dict[str, Any]:
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Uploaded complaint document is empty.")
    ext = os.path.splitext((filename or "").lower())[1]
    if ext == ".pdf":
        res = _extract_pdf(raw_bytes)
    elif ext == ".docx":
        res = _extract_docx(raw_bytes)
    elif ext == ".doc":
        res = _extract_legacy_doc(raw_bytes)
    elif ext == ".txt":
        txt = _decode_text_bytes(raw_bytes).strip()
        if len(txt) < 3:
            raise ValueError("Uploaded text complaint is empty or too short.")
        res = {"text": txt, "pages": 1, "ocr_used": False, "format": "txt"}
    else:
        raise ValueError(f"Unsupported complaint format '{ext}'. Upload .pdf, .docx, .doc, .txt, .csv, or .xlsx.")

    res["detected_complaint_id"] = extract_ack_id(res["text"])
    return res