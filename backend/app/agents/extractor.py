import os
import re
import json
from urllib.parse import urlparse
from typing import List, Dict
import httpx
from pydantic import BaseModel, Field
from dotenv import load_dotenv

load_dotenv()

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3.5:4b")

class LLMExtractionSchema(BaseModel):
    urls: List[str] = Field(default_factory=list)
    upi_ids: List[str] = Field(default_factory=list)
    phones: List[str] = Field(default_factory=list)
    social_handles: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    bank_accounts: List[str] = Field(default_factory=list)

def deobfuscate_text(text: str) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"hxxps://", "https://", text, flags=re.IGNORECASE)
    cleaned = re.sub(r"hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    return cleaned

def extract_domain(url_or_host: str) -> str:
    u = url_or_host.strip()
    if not u.startswith(("http://", "https://")):
        u = "http://" + u
    parsed = urlparse(u)
    host = (parsed.netloc or parsed.path.split("/")[0]).lower()
    host = host.split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    return host

def regex_extract(text: str) -> Dict[str, List[str]]:
    clean = deobfuscate_text(text)

    # URLs (full http/https + fb.com/t.me/wa.me shorthand)
    urls = re.findall(r"https?://[^\s,;|\"'<>()]+", clean, flags=re.IGNORECASE)
    short_social_urls = re.findall(r"\b(?:fb\.com|facebook\.com|t\.me|wa\.me|instagram\.com)/[^\s,;|\"'<>()]+", clean, flags=re.IGNORECASE)
    urls = list(dict.fromkeys(urls + ["https://" + u for u in short_social_urls if not u.startswith("http")]))

    # Emails (contains a dot after @)
    emails = re.findall(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", clean)

    # UPI IDs (Indian VPA format: no dot-tld after @, allows sentence-ending period)
    upi_ids = re.findall(r"\b[a-zA-Z0-9.\-_]{2,64}@[a-zA-Z]{2,24}(?!(?:\.[a-zA-Z0-9]|[\-a-zA-Z0-9]))", clean)
    upi_ids = [u for u in upi_ids if u not in emails]

    # Indian mobile numbers
    raw_phones = re.findall(r"(?<!\d)(?:\+91[\-\s]?)?([6-9]\d{9})(?!\d)", clean)
    phones = [f"+91{p}" for p in raw_phones]

    # Social handles (@username not part of email/UPI)
    social_handles = re.findall(r"(?<![a-zA-Z0-9.\-_])(@[a-zA-Z0-9_]{3,32})\b", clean)

    # Bank account numbers (11 to 18 digits) ? exclude NCRP Ack IDs, UTR/RRN refs & 91-prefixed phones
    bank_accounts = []
    for m in re.finditer(r"\b(\d{11,18})\b", clean):
        num = m.group(1)
        prefix_ctx = clean[max(0, m.start() - 45):m.start()].lower()
        if re.search(r"(acknowledgement|ack\b|ncrp|complaint|csr|fir|utr|rrn|txn|transaction|ref(?:erence)?|mobile|phone|whatsapp|call)", prefix_ctx):
            continue
        if len(num) == 12 and num.startswith("91") and num[2] in "6789":
            continue
        bank_accounts.append(num)

    return {
        "urls": list(dict.fromkeys(urls)),
        "upi_ids": list(dict.fromkeys(u.lower() for u in upi_ids)),
        "phones": list(dict.fromkeys(phones)),
        "social_handles": list(dict.fromkeys(h.lower() for h in social_handles)),
        "emails": list(dict.fromkeys(e.lower() for e in emails)),
        "bank_accounts": list(dict.fromkeys(bank_accounts)),
    }

def llm_extract(text: str) -> Dict[str, List[str]]:
    clean = deobfuscate_text(text)
    prompt = (
        "You are a Tamil Nadu Police Cyber Crime Wing indicator extraction agent. "
        "The complaint may be in Pure English, Pure Tamil, or Pure Tanglish. "
        "Extract ONLY explicitly present cyber indicators (urls, upi_ids, phones, social_handles, emails, bank_accounts). "
        "Do not invent or hallucinate values. Return strict JSON matching the schema.\n\n"
        f"Complaint text:\n{clean}"
    )
    payload = {
        "model": OLLAMA_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "think": False,
        "format": LLMExtractionSchema.model_json_schema(),
        "options": {"temperature": 0},
    }
    try:
        with httpx.Client(timeout=25.0) as client:
            resp = client.post(f"{OLLAMA_BASE_URL}/api/chat", json=payload)
            resp.raise_for_status()
            content = resp.json()["message"]["content"]
            parsed = LLMExtractionSchema.model_validate_json(content)
            return parsed.model_dump()
    except Exception:
        # Graceful fallback so batch ingestion never stalls if Ollama is busy
        return LLMExtractionSchema().model_dump()

def extract_indicators(narrative: str, suspect_details: str = "", use_llm: bool = True) -> List[Dict[str, str]]:
    combined = f"{narrative or ''}\n{suspect_details or ''}"
    rx = regex_extract(combined)
    ai = llm_extract(combined) if use_llm else LLMExtractionSchema().model_dump()

    merged = {
        k: list(dict.fromkeys(rx.get(k, []) + ai.get(k, [])))
        for k in ["urls", "upi_ids", "phones", "social_handles", "emails", "bank_accounts"]
    }

    records: List[Dict[str, str]] = []
    seen = set()

    def add_item(ind_type: str, raw_val: str, norm_val: str):
        key = (ind_type, norm_val)
        if norm_val and key not in seen:
            seen.add(key)
            records.append({
                "indicator_type": ind_type,
                "raw_value": raw_val.strip(),
                "normalized_value": norm_val.strip(),
            })

    for u in [x.strip().rstrip(".,;:!?)]}'\"") for x in merged["urls"]]:
        clean_u = deobfuscate_text(u).rstrip(".,;)")
        add_item("url", u, clean_u)
        dom = extract_domain(clean_u)
        if dom and "." in dom:
            add_item("domain", dom, dom)

    for upi in merged["upi_ids"]:
        if "@" in upi and "." not in upi.split("@")[1]:
            add_item("upi_id", upi, upi.lower())

    for ph in merged["phones"]:
        digits = re.sub(r"\D", "", ph)[-10:]
        if len(digits) == 10:
            add_item("phone", ph, f"+91{digits}")

    for h in merged["social_handles"]:
        norm_h = h if h.startswith("@") else f"@{h}"
        add_item("social_handle", h, norm_h.lower())

    for em in merged["emails"]:
        if "@" in em and "." in em.split("@")[1]:
            add_item("email", em, em.lower())

    for acc in merged["bank_accounts"]:
        digits = re.sub(r"\D", "", acc)
        if 11 <= len(digits) <= 18:
            add_item("bank_acc", acc, f"ACC_{digits}")

    return records