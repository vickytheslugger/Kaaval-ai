import re
from urllib.parse import urlparse
from typing import Any, Dict, List, Optional, Tuple

from backend.app.agents.local_ai import LLMExtractionSchema, extract_with_local_ollama
from backend.app.agents.platforms import (
    extract_social_profile_from_url,
    is_public_suffix_or_hosting_apex,
    is_social_platform_domain,
)
from backend.app.scoring.payment_intel import (
    _BTC_ADDR_RE,
    _EVM_ADDR_RE,
    _IFSC_RE,
    _TRON_ADDR_RE,
    is_valid_upi_vpa,
    parse_upi_uri,
)

_OBFUSCATED_TOKEN_RE = re.compile(
    r"(?<!@)\b[a-zA-Z0-9-]+(?:\s*(?:\[\.\]|\(\.\)|\[dot\]|\(dot\))\s*[a-zA-Z0-9-]+)+(?:/[^\s,;|\"'<>()]*)?",
    flags=re.IGNORECASE,
)
_FILE_EXT_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "webp", "svg", "pdf", "csv", "xlsx", "xls",
    "doc", "docx", "txt", "json", "zip", "rar", "apk", "exe", "html", "htm",
})
_PLATFORM_CTX_RE = re.compile(
    r"(?:\b(telegram|tg)\b|\b(instagram|insta|ig)\b|\b(facebook|fb)\b|\b(whatsapp|wa)\b"
    r"|\b(twitter)\b|\b(x)(?=\s*@|\s+(?:handle|id|account)\b)|(?<=\bon\s)(x)\b"
    r"|\b(youtube|yt)\b|\b(linkedin|lnkd)\b|\b(threads)\b|\b(discord)\b)",
    flags=re.IGNORECASE,
)
_PLATFORM_ALIAS_MAP = {
    "telegram": "telegram", "tg": "telegram",
    "instagram": "instagram", "insta": "instagram", "ig": "instagram",
    "facebook": "facebook", "fb": "facebook",
    "whatsapp": "whatsapp", "wa": "whatsapp",
    "twitter": "x", "x": "x",
    "youtube": "youtube", "yt": "youtube",
    "linkedin": "linkedin", "lnkd": "linkedin",
    "threads": "threads",
    "discord": "discord",
}


def _label_social_handle(raw_handle: str, clean_text: str, pos: Optional[int] = None) -> str:
    h = str(raw_handle or "").strip().lower()
    if ":" in h and not h.startswith("@"):
        return h
    norm_at = h if h.startswith("@") else f"@{h}"
    if pos is None:
        m_pos = re.search(re.escape(norm_at), clean_text, flags=re.IGNORECASE)
        pos = m_pos.start() if m_pos else -1

    platform = None
    if pos >= 0:
        pre_start = max(0, pos - 60)
        pre_seg = clean_text[pre_start:pos]
        # Restrict preceding search to current clause after last sentence break or prior @handle
        boundary = max(
            pre_seg.rfind("\n"),
            pre_seg.rfind("."),
            pre_seg.rfind(";"),
            pre_seg.rfind("@"),
        )
        if boundary >= 0:
            pre_seg = pre_seg[boundary + 1:]
        matches = list(_PLATFORM_CTX_RE.finditer(pre_seg + "@"))
        if matches:
            token = next(g for g in matches[-1].groups() if g)
            platform = _PLATFORM_ALIAS_MAP.get(token.lower())
        if not platform:
            post_end = min(len(clean_text), pos + len(norm_at) + 35)
            post_seg = clean_text[pos + len(norm_at):post_end]
            for sep in ("\n", ".", ";", "@"):
                idx = post_seg.find(sep)
                if idx >= 0:
                    post_seg = post_seg[:idx]
            post_matches = list(_PLATFORM_CTX_RE.finditer(post_seg))
            if post_matches:
                token = next(g for g in post_matches[0].groups() if g)
                platform = _PLATFORM_ALIAS_MAP.get(token.lower())
    return f"{platform or 'social'}:{norm_at}"


def deobfuscate_text(text: str) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"[\u200b\u200c\u200d\ufeff\u2060]", "", text)
    cleaned = re.sub(r"hxxps?\s*(?:\[:\]|:)//", lambda m: "https://" if "s" in m.group(0).lower() else "http://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\[:\]", ":", cleaned)
    cleaned = re.sub(
        r"(?<=[a-zA-Z0-9\]\)])\s*(?:\[\.\]|\(\.\)|\[dot\]|\(dot\))\s*(?=[a-zA-Z0-9])",
        ".",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", ".", cleaned, flags=re.IGNORECASE)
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
        r"\b(?:la|nu|sonnanga|panna|panni|anupinen|anupna|anupunga|varala|aagiduchu|bro|than|kuduthen|kadan|velai|panam|kaasu|vanthuchu|vanthu|eduthutanga|eduthutaanga|emathitanga|katta|ketaanga|kattinen|potta)\b",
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
    raw_text = text or ""
    clean = deobfuscate_text(raw_text)

    # URLs (full http/https + social/messaging platform shorthands + scheme-less www. / obfuscated hosts)
    urls = re.findall(r"https?://[^\s,;|\"'<>()\u0B80-\u0BFF]+", clean, flags=re.IGNORECASE)
    short_social_urls = re.findall(
        r"\b(?:fb\.com|facebook\.com|t\.me|telegram\.me|wa\.me|chat\.whatsapp\.com|api\.whatsapp\.com|instagram\.com|instagr\.am|x\.com|twitter\.com|youtube\.com|youtu\.be|linkedin\.com|threads\.net)/[^\s,;|\"'<>()\u0B80-\u0BFF]+",
        clean,
        flags=re.IGNORECASE,
    )
    www_urls = re.findall(
        r"(?<!://)\bwww\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:/[^\s,;|\"'<>()\u0B80-\u0BFF]*)?",
        clean,
        flags=re.IGNORECASE,
    )
    obf_hosts = []
    for m in _OBFUSCATED_TOKEN_RE.finditer(raw_text):
        deobf = deobfuscate_text(m.group(0)).strip().rstrip(".,;:!?)]}'\"")
        host_part = deobf.split("/")[0].lower()
        labels = host_part.split(".")
        if len(labels) >= 2 and len(labels[-1]) >= 2 and labels[-1].isalpha() and labels[-1] not in _FILE_EXT_TLDS:
            obf_hosts.append(deobf)

    existing_norm_urls = {u.lower().rstrip(".,;:)").removeprefix("https://").removeprefix("http://") for u in urls}
    for cand in short_social_urls + www_urls + obf_hosts:
        cand_clean = cand.strip().rstrip(".,;:!?)]}'\"")
        cand_norm = cand_clean.lower().removeprefix("https://").removeprefix("http://")
        if cand_norm and cand_norm not in existing_norm_urls:
            existing_norm_urls.add(cand_norm)
            urls.append(f"https://{cand_clean}")
    urls = list(dict.fromkeys(urls))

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

    # Indian mobile numbers (supports 98401 23456, +91 98401 23456, 98401-23456, 9840 123 456, 9876543210)
    raw_phones = re.findall(
        r"(?<!\d)(?:\+?91[\s\-]?|0)?([6-9]\d{4}[\s\-]?\d{5}|[6-9]\d{2}[\s\-]?\d{3}[\s\-]?\d{4}|[6-9]\d{3}[\s\-]?\d{3}[\s\-]?\d{3})(?!\d)",
        clean,
    )
    phones = [f"+91{re.sub(r'[^0-9]', '', p)}" for p in raw_phones if len(re.sub(r'[^0-9]', '', p)) == 10]

    # Social handles (@username not part of email/UPI), labeled by platform from surrounding context
    social_handles = [
        _label_social_handle(m.group(1), clean, pos=m.start())
        for m in re.finditer(r"(?<![a-zA-Z0-9.\-_])(@[a-zA-Z0-9_](?:[a-zA-Z0-9_.]*[a-zA-Z0-9_])?)\b", clean)
        if 3 <= len(m.group(1)) <= 33
    ]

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

    # IFSC codes (RBI 11-char format: 4 letters + '0' + 6 alphanumeric, plus lowercase if explicit 'IFSC:' context)
    non_url_text = re.sub(r"https?://[^\s,;|\"'<>()]+", " ", clean, flags=re.IGNORECASE)
    ifsc_codes = list(_IFSC_RE.findall(non_url_text))
    for m in re.finditer(r"\bifsc(?:\s*code)?[:\s\-]+([a-zA-Z]{4}0[a-zA-Z0-9]{6})\b", non_url_text, flags=re.IGNORECASE):
        ifsc_codes.append(m.group(1).upper())

    # Crypto wallet addresses (BTC Bech32/Base58, EVM/ETH/BSC 0x..., TRON TRC-20 T...)
    crypto_wallets: List[str] = []
    for m in _BTC_ADDR_RE.finditer(non_url_text):
        addr = m.group(0)
        if sum(c.isdigit() for c in addr) >= 2:
            crypto_wallets.append(addr.lower() if addr.lower().startswith("bc1") else addr)
    for m in _EVM_ADDR_RE.finditer(non_url_text):
        crypto_wallets.append(m.group(1).lower())
    for m in _TRON_ADDR_RE.finditer(non_url_text):
        addr = m.group(1)
        if sum(c.isdigit() for c in addr) >= 2:
            crypto_wallets.append(addr)

    return {
        "urls": list(dict.fromkeys(urls)),
        "upi_ids": list(dict.fromkeys(u.lower() for u in upi_ids)),
        "phones": list(dict.fromkeys(phones)),
        "social_handles": list(dict.fromkeys(social_handles)),
        "emails": list(dict.fromkeys(e.lower() for e in emails)),
        "bank_accounts": list(dict.fromkeys(bank_accounts)),
        "ifsc_codes": list(dict.fromkeys(c.upper() for c in ifsc_codes)),
        "crypto_wallets": list(dict.fromkeys(crypto_wallets)),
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
    raw_combined = f"{narrative or ''}\n{suspect_details or ''}"
    combined = deobfuscate_text(raw_combined)
    rx = regex_extract(raw_combined)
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
        for k in ["urls", "upi_ids", "phones", "social_handles", "emails", "bank_accounts", "ifsc_codes", "crypto_wallets"]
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
            elif not is_public_suffix_or_hosting_apex(dom):
                add_item("domain", dom, dom)

    for upi in merged["upi_ids"]:
        if is_valid_upi_vpa(upi):
            add_item("upi_id", upi, upi.lower())

    for ph in merged["phones"]:
        digits = re.sub(r"\D", "", ph)[-10:]
        if len(digits) == 10:
            add_item("phone", ph, f"+91{digits}")

    for h in merged["social_handles"]:
        labeled_h = h.lower() if (":" in h and not h.startswith("@")) else _label_social_handle(h, combined)
        add_item("social_handle", h, labeled_h)

    _WEBMAIL_DOMAINS = frozenset({
        "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.in",
        "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
        "me.com", "proton.me", "protonmail.com", "rediffmail.com", "zoho.com",
        "zohomail.com", "aol.com", "yandex.com", "gmx.com", "mail.com",
    })
    for em in merged["emails"]:
        if "@" in em and "." in em.split("@")[1]:
            norm_em = em.lower().strip()
            add_item("email", em, norm_em)
            em_dom = extract_domain(norm_em.split("@", 1)[1])
            if (
                em_dom
                and "." in em_dom
                and em_dom not in _WEBMAIL_DOMAINS
                and not is_social_platform_domain(em_dom)
                and not is_public_suffix_or_hosting_apex(em_dom)
                and not any(em_dom.endswith(sfx) for sfx in (".gov.in", ".nic.in", ".ac.in", ".edu.in", ".mil.in"))
            ):
                add_item("domain", em, em_dom)

    for acc in merged["bank_accounts"]:
        digits = re.sub(r"\D", "", acc)
        if 11 <= len(digits) <= 18:
            add_item("bank_acc", acc, f"ACC_{digits}")

    for code in merged["ifsc_codes"]:
        norm_ifsc = str(code or "").strip().upper()
        if _IFSC_RE.fullmatch(norm_ifsc):
            add_item("ifsc", code, norm_ifsc)

    for addr in merged["crypto_wallets"]:
        raw_w = str(addr or "").strip()
        if raw_w:
            norm_w = raw_w.lower() if raw_w.lower().startswith(("bc1", "0x")) else raw_w
            add_item("crypto_wallet", raw_w, norm_w)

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
