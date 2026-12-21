import io
import os
import re
import uuid
import shutil
import tempfile
import subprocess
from datetime import datetime
from typing import Dict, Any

import pymupdf
import docx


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
    """Finds official NCRP/1930 acknowledgement ID in the letter or generates a station intake ID."""
    patterns = [
        r"(?:acknowledgement|ack|complaint|ncrp|csr|fir|ref(?:erence)?)\s*(?:no|number|id)?[\s:#\-]*([A-Z0-9\-/]{6,22})",
        r"\b(3\d{13})\b",  # Standard 14-digit NCRP acknowledgement number format
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            candidate = m.group(1).strip(" .,:;")
            if any(ch.isdigit() for ch in candidate):
                return candidate
    return f"TNCCW_{datetime.now().strftime('%Y%m%d')}_{uuid.uuid4().hex[:6].upper()}"


def parse_complaint_document(filename: str, raw_bytes: bytes) -> Dict[str, Any]:
    ext = os.path.splitext((filename or "").lower())[1]
    if ext == ".pdf":
        res = _extract_pdf(raw_bytes)
    elif ext == ".docx":
        res = _extract_docx(raw_bytes)
    elif ext == ".doc":
        res = _extract_legacy_doc(raw_bytes)
    elif ext == ".txt":
        res = {"text": raw_bytes.decode("utf-8", errors="ignore").strip(), "pages": 1, "ocr_used": False, "format": "txt"}
    else:
        raise ValueError(f"Unsupported complaint letter format '{ext}'. Upload .pdf, .docx, .doc, or .txt.")

    res["detected_complaint_id"] = extract_ack_id(res["text"])
    return res