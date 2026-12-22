import re
from urllib.parse import urlparse
from typing import Any, Dict, List, Tuple

from backend.app.agents.local_ai import LLMExtractionSchema, extract_with_local_ollama
from backend.app.agents.platforms import extract_social_profile_from_url, is_social_platform_domain
from backend.app.scoring.payment_intel import is_valid_upi_vpa, parse_upi_uri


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


def detect_narrative_language(text: str) -> str:
    """Detect English, Tamil, Tanglish, or Tamil / Mixed narrative language."""
    if not text:
        return "English"
    has_tamil = bool(re.search(r"[\u0B80-\u0BFF]", text))
    has_tanglish = bool(re.search(
        r"\b(?:la|nu|sonnanga|panna|anupinen|anupunga|varala|aagiduchu|bro|than|kuduthen|kadan|velai|panam|vanthuchu|eduthutanga)\b",
        text,
        re.IGNORECASE,
    ))
    if has_tamil and has_tanglish:
        return "Tamil / Mixed"
    if has_tamil:
        return "Tamil"
    if has_tanglish:
        return "Tanglish"
    return "English"


def regex_extract(text: str) -> Dict[str, List[str]]:
    clean = deobfuscate_text(text)

    # URLs (full http/https + social/messaging platform shorthands)
    urls = re.findall(r"https?://[^\s,;|\"'<>()]+", clean, flags=re.IGNORECASE)
    short_social_urls = re.findall(
        r"\b(?:fb\.com|facebook\.com|t\.me|telegram\.me|wa\.me|chat\.whatsapp\.com|api\.whatsapp\.com|instagram\.com|instagr\.am|x\.com|twitter\.com|youtube\.com|youtu\.be|linkedin\.com|threads\.net)/[^\s,;|\"'<>()]+",
        clean,
        flags=re.IGNORECASE,
    )
    existing_norm_urls = {u.lower().removeprefix("https://").removeprefix("http://") for u in urls}
    urls = list(dict.fromkeys(
        urls + [
            "https://" + u
            for u in short_social_urls
            if not u.lower().startswith("http") and u.lower() not in existing_norm_urls
        ]
    ))

    # Emails (contains a dot after @)
    emails = re.findall(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", clean)

    # UPI IDs (explicit upi:// URIs + Indian VPA format, excluding emails)
    uri_upis = []
    for m in re.finditer(r"upi://(?:pay|collect|mandate)\?[^\s,;|\"'<>()]+", clean, flags=re.IGNORECASE):
        info = parse_upi_uri(m.group(0))
        if info and info.get("pa"):
            uri_upis.append(info["pa"])

    raw_upis = re.findall(r"\b[a-zA-Z0-9.\-_]{2,64}@[a-zA-Z]{2,24}(?!(?:\.[a-zA-Z0-9]|[\-a-zA-Z0-9]))", clean)
    valid_raw_upis = [u for u in raw_upis if is_valid_upi_vpa(u, require_known_handle=True)]
    upi_ids = [
        u for u in (uri_upis + valid_raw_upis)
        if u.lower() not in {e.lower() for e in emails} and is_valid_upi_vpa(u)
    ]

    # Indian mobile numbers
    raw_phones = re.findall(r"(?<!\d)(?:\+91[\-\s]?)?([6-9]\d{9})(?!\d)", clean)
    phones = [f"+91{p}" for p in raw_phones]

    # Social handles (@username not part of email/UPI)
    social_handles = re.findall(r"(?<![a-zA-Z0-9.\-_])(@[a-zA-Z0-9_]{3,32})\b", clean)

    # Bank account numbers (11 to 18 digits) — exclude NCRP Ack IDs, UTR/RRN refs & non-bank 91-prefixed phones
    bank_accounts = []
    for m in re.finditer(r"\b(\d{11,18})\b", clean):
        num = m.group(1)
        prefix_ctx = clean[max(0, m.start() - 45):m.start()].lower()
        if re.search(r"(acknowledgement|ack\b|ncrp|complaint|csr|fir|utr|rrn|txn|transaction|ref(?:erence)?|mobile|phone|whatsapp|call)", prefix_ctx):
            continue
        has_bank_ctx = bool(re.search(r"(?:a/c|ac\b|acc(?:ount)?|bank|ifsc|imps|neft|rtgs|beneficiary)", prefix_ctx))
        if len(num) == 12 and num.startswith("91") and num[2] in "6789" and not has_bank_ctx:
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
    res = extract_with_local_ollama(clean)
    return res["data"]


def extract_indicators_with_metadata(
    narrative: str,
    suspect_details: str = "",
    use_llm: bool = True,
) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    combined = deobfuscate_text(f"{narrative or ''}\n{suspect_details or ''}")
    rx = regex_extract(combined)
    if use_llm:
        ai_res = extract_with_local_ollama(combined)
        ai = ai_res["data"]
    else:
        ai_res = {
            "data": LLMExtractionSchema().model_dump(),
            "ai_used": False,
            "ai_fallback_used": False,
            "hallucinations_filtered": 0,
            "error": None,
        }
        ai = ai_res["data"]

    merged = {
        k: list(dict.fromkeys(rx.get(k, []) + ai.get(k, [])))
        for k in ["urls", "upi_ids", "phones", "social_handles", "emails", "bank_accounts"]
    }

    records: List[Dict[str, str]] = []
    seen = set()

    def add_item(ind_type: str, raw_val: str, norm_val: str) -> None:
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
            if is_social_platform_domain(dom):
                profile = extract_social_profile_from_url(clean_u)
                for h_val in profile["social_handles"]:
                    add_item("social_handle", u, h_val)
                for ph_val in profile["phones"]:
                    add_item("phone", u, ph_val)
            else:
                add_item("domain", dom, dom)

    for upi in merged["upi_ids"]:
        if is_valid_upi_vpa(upi):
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

    meta = {
        "language": detect_narrative_language(combined),
        "ai_used": ai_res["ai_used"],
        "ai_fallback_used": ai_res["ai_fallback_used"],
        "hallucinations_filtered": ai_res["hallucinations_filtered"],
        "ai_error": ai_res["error"],
    }
    return records, meta


def extract_indicators(narrative: str, suspect_details: str = "", use_llm: bool = True) -> List[Dict[str, str]]:
    records, _ = extract_indicators_with_metadata(narrative, suspect_details=suspect_details, use_llm=use_llm)
    return records
