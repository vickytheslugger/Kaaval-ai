import re
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

# Known NPCI / Indian UPI PSP handles (lowercase, without leading '@')
KNOWN_UPI_PSP_HANDLES = frozenset({
    "okaxis", "okhdfcbank", "okhdfc", "okicici", "oksbi",
    "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptsbi", "pthdfc", "ptaxis",
    "upi", "sbi", "sbipay", "icici", "icicipay", "ezpay",
    "hdfcbank", "hdfcbankjd", "kotak", "kmbl", "indus", "federal", "fbl",
    "apl", "rapl", "amazonpay",
    "waaxis", "wahdfcbank", "waicici", "wasbi",
    "barodampay", "bob", "aubank", "bandhan", "citi", "citigold",
    "dbs", "hsbc", "idbi", "idfcfirst", "indianbank", "iob", "jkb",
    "jupiteraxis", "kbl", "kvb", "mahb", "pnb", "psb", "rbl",
    "sib", "srcb", "tmb", "ubi", "ucobank", "unionbank", "cnrb",
    "yesbank", "yespay", "yesg", "superyes",
    "slice", "cred", "naviaxis", "pingpay", "airtel", "jio", "postbank",
    "ikwik", "freecharge", "timecosmos", "abfspay", "payzapp",
    "fam", "fampay", "bharatpe", "payu", "razorpay", "cashfree", "axisb",
    "axisbank",
})

MERCHANT_VPA_PREFIXES = (
    "paytmqr", "bharatpe", "gpay-", "rzp", "razorpay", "cashfree",
    "payu", "pine", "ezpay", "billdesk", "ccavenue", "phonepe.merch",
    "merchant", "bharatqr", "pos.", "sbimops", "irctc", "tangedco",
)

RECOGNISED_PAYMENT_GATEWAYS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "Razorpay": {
        "domains": ("razorpay.com", "rzp.io", "checkout.razorpay.com", "pages.razorpay.com", "api.razorpay.com"),
        "keywords": ("razorpay",),
    },
    "Cashfree": {
        "domains": ("cashfree.com", "sdk.cashfree.com", "payments.cashfree.com"),
        "keywords": ("cashfree",),
    },
    "PayU": {
        "domains": ("payu.in", "payu.com", "secure.payu.in", "pmny.in", "payumoney.com"),
        "keywords": ("payu", "payumoney", "payubiz"),
    },
    "CCAvenue": {
        "domains": ("ccavenue.com", "secure.ccavenue.com"),
        "keywords": ("ccavenue",),
    },
    "BillDesk": {
        "domains": ("billdesk.com", "pgi.billdesk.com"),
        "keywords": ("billdesk",),
    },
    "PhonePe PG": {
        "domains": ("mercury.phonepe.com", "phon.pe", "api.phonepe.com"),
        "keywords": ("phonepe payment gateway", "phonepe pg", "powered by phonepe", "mercury.phonepe"),
    },
    "Paytm PG": {
        "domains": ("securegw.paytm.in", "securegw-stage.paytm.in", "paytm.me"),
        "keywords": ("paytm payment gateway", "paytm pg", "powered by paytm", "securegw.paytm"),
    },
    "Stripe": {
        "domains": ("stripe.com", "js.stripe.com", "checkout.stripe.com", "buy.stripe.com"),
        "keywords": ("stripe",),
    },
    "PayPal": {
        "domains": ("paypal.com", "paypalobjects.com", "paypal.me"),
        "keywords": ("paypal",),
    },
    "Juspay": {
        "domains": ("juspay.in", "api.juspay.in"),
        "keywords": ("juspay",),
    },
    "Instamojo": {
        "domains": ("instamojo.com", "imojo.in"),
        "keywords": ("instamojo",),
    },
    "Easebuzz": {
        "domains": ("easebuzz.in", "pay.easebuzz.in"),
        "keywords": ("easebuzz",),
    },
    "SBI ePay": {
        "domains": ("sbiepay.sbi", "onlinesbi.sbi", "sbi.co.in"),
        "keywords": ("sbi epay", "sbiepay"),
    },
    "HDFC SmartGateway": {
        "domains": ("smartgateway.hdfcbank.com",),
        "keywords": ("smartgateway", "hdfc payment gateway"),
    },
    "ICICI Eazypay": {
        "domains": ("eazypay.icicibank.com",),
        "keywords": ("eazypay", "icici payment gateway"),
    },
    "SabPaisa": {
        "domains": ("sabpaisa.in",),
        "keywords": ("sabpaisa",),
    },
    "Zaakpay": {
        "domains": ("zaakpay.com",),
        "keywords": ("zaakpay",),
    },
    "Airpay": {
        "domains": ("airpay.co.in",),
        "keywords": ("airpay",),
    },
    "BharatPe": {
        "domains": ("bharatpe.com",),
        "keywords": ("bharatpe",),
    },
    "Pine Labs": {
        "domains": ("pinelabs.com", "pluralonline.com"),
        "keywords": ("pine labs", "pinelabs", "plural gateway"),
    },
    "Worldline": {
        "domains": ("worldline.com",),
        "keywords": ("worldline",),
    },
}

OFFICIAL_BRAND_GATEWAY_DOMAINS: Dict[str, str] = {
    "onlinesbi.sbi": "SBI ePay (Official)",
    "sbi.co.in": "SBI ePay (Official)",
    "hdfcbank.com": "HDFC SmartGateway (Official)",
    "icicibank.com": "ICICI Eazypay (Official)",
    "tangedco.org": "TANGEDCO Official Bill Pay",
    "tnebnet.org": "TNEB Official Bill Pay",
    "irctc.co.in": "IRCTC iPay (Official)",
}

CRYPTO_QR_SCHEMES = (
    "bitcoin:", "ethereum:", "tron:", "litecoin:", "dogecoin:",
    "solana:", "bnb:", "usdt:", "ripple:",
)

PAYMENT_APP_QR_SCHEMES = (
    "paytmmp://", "phonepe://", "tez://", "gpay://", "bhim://", "cred://",
)

CONTACT_QR_PREFIXES = (
    "BEGIN:VCARD", "MECARD:", "BIZCARD:", "TEL:", "MAILTO:", "SMSTO:", "SMS:", "MATMSG:",
)

_VPA_STRICT_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_BTC_ADDR_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_EVM_ADDR_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")
_TRON_ADDR_RE = re.compile(r"\b(T[1-9A-HJ-NP-Za-km-z]{33})\b")


_NON_VPA_HANDLES = frozenset({
    "localhost", "bastion", "local", "internal", "localdomain", "lan",
    "home", "corp", "docker", "postgres", "redis", "ollama", "server",
    "example", "invalid", "test", "admin", "ubuntu",
})


def _deobfuscate_urls(text: str) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"hxxps://", "https://", text, flags=re.IGNORECASE)
    cleaned = re.sub(r"hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")


def _apex_host(url_or_host: Optional[str]) -> str:
    if not url_or_host:
        return ""
    u = _deobfuscate_urls(url_or_host.strip())
    if "://" in u:
        try:
            h = urlparse(u).hostname or ""
        except ValueError:
            h = u.split("://", 1)[-1].split("/")[0].split(":")[0]
    else:
        h = u.split("/")[0].split(":")[0]
    return h.rstrip(".").lower().removeprefix("www.")


def _domain_matches(host: str, candidate: str) -> bool:
    h = host.lower().removeprefix("www.")
    c = candidate.lower().removeprefix("www.")
    return h == c or h.endswith("." + c)


def is_valid_upi_vpa(vpa: Optional[str], require_known_handle: bool = False) -> bool:
    if not vpa:
        return False
    s = unquote(vpa).strip()
    if not _VPA_STRICT_RE.fullmatch(s):
        return False
    _, handle = s.split("@", 1)
    h_low = handle.lower()
    # Reject obvious email-like or non-VPA strings unless handle has letters
    if not re.search(r"[a-zA-Z]", handle) or h_low in _NON_VPA_HANDLES:
        return False
    if require_known_handle and h_low not in KNOWN_UPI_PSP_HANDLES:
        return False
    return True


def _looks_like_emvco_bharat_qr(payload: str) -> bool:
    """Detect EMVCo / BharatQR Merchant Presented Mode TLV strings (starts with 000201)."""
    if not payload.startswith("000201") or len(payload) < 20:
        return False
    # Must contain standard EMVCo tags such as currency (5303), country (5802), or CRC (6304)
    return bool(re.search(r"(5303\d{3}|5802[A-Z]{2}|6304[0-9A-Fa-f]{4})", payload))


def parse_upi_uri(payload: str) -> Optional[Dict[str, Any]]:
    """Parse a UPI URI (`upi://pay?...`, `upi://collect?...`, `upi://mandate?...`) without fabricating fields."""
    if not payload:
        return None
    raw = payload.strip()
    low = raw.lower()
    if not (low.startswith("upi://") or low.startswith("upi:")):
        return None

    parsed = urlparse(raw)
    action = (parsed.netloc or parsed.path or "").strip("/").lower()
    if action and action not in ("pay", "collect", "mandate", "paytm", ""):
        return None

    qs = parse_qs(parsed.query, keep_blank_values=False)

    def _first(key: str) -> Optional[str]:
        vals = qs.get(key) or qs.get(key.upper())
        if not vals:
            return None
        val = unquote(vals[0]).strip()
        return val or None

    raw_pa = _first("pa")
    vpa = raw_pa.lower() if is_valid_upi_vpa(raw_pa) else None
    pn = _first("pn")
    mc = _first("mc")
    am = _first("am")
    cu = _first("cu")
    tr = _first("tr")
    tid = _first("tid")
    tn = _first("tn")
    mode = _first("mode")
    orgid = _first("orgid")
    sign = _first("sign")

    is_merchant_mc = bool(mc and re.fullmatch(r"\d{4}", mc) and mc != "0000")
    local_part = vpa.split("@", 1)[0] if vpa else ""
    has_merchant_prefix = any(local_part.startswith(pfx) for pfx in MERCHANT_VPA_PREFIXES)
    has_signature = bool(sign or orgid)
    is_merchant_qr = is_merchant_mc or has_merchant_prefix or has_signature
    has_beneficiary_info = bool(pn and (is_merchant_qr or tr or tid))

    return {
        "scheme": "upi",
        "action": action or "pay",
        "pa": vpa,
        "raw_pa": raw_pa,
        "pn": pn,
        "mc": mc,
        "am": am,
        "cu": cu,
        "tr": tr,
        "tid": tid,
        "tn": tn,
        "mode": mode,
        "orgid": orgid,
        "sign": sign,
        "is_merchant_qr": is_merchant_qr,
        "has_beneficiary_info": has_beneficiary_info,
    }


def classify_qr_payload(payload: Optional[str]) -> Dict[str, Any]:
    """
    Classify a decoded QR payload into one of:
    - UPI QR
    - Normal URL QR
    - Contact QR
    - Other Payment QR
    - Unreadable QR
    - Unknown QR
    """
    if payload is None or not str(payload).strip():
        return {
            "raw_payload": None,
            "qr_type": "Unreadable QR",
            "is_payment_qr": False,
            "verification_status": "Requires Verification",
            "extracted_vpa": None,
            "upi_details": None,
            "extracted_url": None,
            "reason": "QR image could not be decoded or produced an empty payload.",
        }

    s = str(payload).strip()
    low = s.lower()
    upper = s.upper()

    # 1. UPI URI Scheme
    upi_info = parse_upi_uri(s)
    if upi_info is not None:
        vpa = upi_info["pa"]
        ver_status = "Verified" if upi_info["has_beneficiary_info"] else "Requires Verification"
        return {
            "raw_payload": s,
            "qr_type": "UPI QR",
            "is_payment_qr": True,
            "verification_status": ver_status,
            "extracted_vpa": vpa,
            "upi_details": upi_info,
            "extracted_url": None,
            "reason": (
                f"Detected UPI URI scheme (upi://{upi_info['action']})"
                + (f" with VPA '{vpa}'." if vpa else " without a valid VPA (pa).")
            ),
        }

    # 2. Contact QR (vCard / MECARD / tel / mailto / SMS)
    if any(upper.startswith(pfx) for pfx in CONTACT_QR_PREFIXES):
        return {
            "raw_payload": s,
            "qr_type": "Contact QR",
            "is_payment_qr": False,
            "verification_status": "Not Applicable",
            "extracted_vpa": None,
            "upi_details": None,
            "extracted_url": None,
            "reason": "Decoded structured contact/communication payload (non-payment QR).",
        }

    # 3. Other Payment QR (EMVCo/BharatQR, Crypto URIs/Addresses, Payment App Schemes, Recognised Gateway URLs)
    if _looks_like_emvco_bharat_qr(s):
        return {
            "raw_payload": s,
            "qr_type": "Other Payment QR",
            "is_payment_qr": True,
            "verification_status": "Requires Verification",
            "extracted_vpa": None,
            "upi_details": None,
            "extracted_url": None,
            "reason": "Decoded EMVCo / BharatQR merchant-presented payment payload.",
        }

    if any(low.startswith(sch) for sch in CRYPTO_QR_SCHEMES) or (
        _BTC_ADDR_RE.fullmatch(s) or _EVM_ADDR_RE.fullmatch(s) or _TRON_ADDR_RE.fullmatch(s)
    ):
        return {
            "raw_payload": s,
            "qr_type": "Other Payment QR",
            "is_payment_qr": True,
            "verification_status": "Requires Verification",
            "extracted_vpa": None,
            "upi_details": None,
            "extracted_url": None,
            "reason": "Decoded cryptocurrency payment URI or wallet address QR.",
        }

    if any(low.startswith(sch) for sch in PAYMENT_APP_QR_SCHEMES):
        qs = parse_qs(urlparse(s).query)
        raw_pa = unquote(qs["pa"][0]).strip() if qs.get("pa") else None
        vpa = raw_pa.lower() if is_valid_upi_vpa(raw_pa) else None
        return {
            "raw_payload": s,
            "qr_type": "Other Payment QR",
            "is_payment_qr": True,
            "verification_status": "Requires Verification",
            "extracted_vpa": vpa,
            "upi_details": None,
            "extracted_url": None,
            "reason": "Decoded payment-application deep-link QR.",
        }

    # 4. HTTP/HTTPS URLs: distinguish payment gateway / UPI-wrapped URLs vs Normal URL QR
    url_candidate = f"https://{s}" if low.startswith("www.") else s
    if url_candidate.lower().startswith(("http://", "https://")):
        parsed = urlparse(url_candidate)
        host = _apex_host(url_candidate)
        if host:
            # Check if URL explicitly carries a payment gateway domain or explicit UPI `pa=` parameter
            qs = parse_qs(parsed.query)
            raw_pa = unquote(qs["pa"][0]).strip() if qs.get("pa") else None
            explicit_vpa = raw_pa.lower() if is_valid_upi_vpa(raw_pa) else None
            matched_gw = None
            for gw_name, spec in RECOGNISED_PAYMENT_GATEWAYS.items():
                if any(_domain_matches(host, gd) for gd in spec["domains"]):
                    matched_gw = gw_name
                    break

            if matched_gw or explicit_vpa or re.search(r"/(?:upi-?pay|qr-?pay|payment-?link)\b", parsed.path, re.IGNORECASE):
                return {
                    "raw_payload": s,
                    "qr_type": "Other Payment QR",
                    "is_payment_qr": True,
                    "verification_status": "Requires Verification",
                    "extracted_vpa": explicit_vpa,
                    "upi_details": None,
                    "extracted_url": url_candidate,
                    "gateway": matched_gw,
                    "reason": (
                        f"Decoded payment gateway QR link ({matched_gw})."
                        if matched_gw
                        else "Decoded payment link QR."
                    ),
                }

            return {
                "raw_payload": s,
                "qr_type": "Normal URL QR",
                "is_payment_qr": False,
                "verification_status": "Not Applicable",
                "extracted_vpa": None,
                "upi_details": None,
                "extracted_url": url_candidate,
                "reason": f"Decoded standard web URL ({host}); not a UPI or payment QR.",
            }

    # 5. Unknown QR (non-UPI, non-URL, non-contact, non-payment opaque data)
    return {
        "raw_payload": s,
        "qr_type": "Unknown QR",
        "is_payment_qr": False,
        "verification_status": "Unknown",
        "extracted_vpa": None,
        "upi_details": None,
        "extracted_url": None,
        "reason": "Decoded QR content does not match UPI, payment, contact, or web URL schemes.",
    }


def decode_qr_image_bytes(
    image_bytes: bytes,
    decoder: Optional[Callable[[Any], List[str]]] = None,
) -> Tuple[List[str], Optional[str]]:
    """
    Decode QR payloads from raw image bytes using an optional custom decoder,
    or pyzbar + Pillow, or OpenCV QRCodeDetector if available.
    Returns (decoded_payloads, error_reason_if_any).
    """
    if not image_bytes:
        return [], "Empty image bytes"

    if decoder is not None:
        try:
            res = decoder(image_bytes) or []
            cleaned = [str(x).strip() for x in res if x is not None and str(x).strip()]
            return list(dict.fromkeys(cleaned)), (None if cleaned else "No QR code detected in image")
        except Exception as exc:
            return [], f"QR decode failure: {exc}"

    try:
        from io import BytesIO
        from PIL import Image
        img = Image.open(BytesIO(image_bytes))
    except ImportError:
        return [], "Image/QR decoder library unavailable"
    except Exception as exc:
        return [], f"Invalid or corrupt QR image: {exc}"

    try:
        from pyzbar.pyzbar import decode as pyzbar_decode
        decoded = []
        for qr in pyzbar_decode(img):
            txt = qr.data.decode("utf-8", errors="ignore").strip()
            if txt:
                decoded.append(txt)
        return list(dict.fromkeys(decoded)), (None if decoded else "No decodable QR payload in image")
    except ImportError:
        return [], "pyzbar decoder unavailable"
    except Exception as exc:
        return [], f"pyzbar decode error: {exc}"


def decode_and_classify_qr_image(
    image_bytes: bytes,
    decoder: Optional[Callable[[Any], List[str]]] = None,
) -> List[Dict[str, Any]]:
    """Decode raw QR image bytes and classify every decoded payload (or return Unreadable QR)."""
    payloads, err = decode_qr_image_bytes(image_bytes, decoder=decoder)
    if not payloads:
        unreadable = classify_qr_payload(None)
        if err:
            unreadable["reason"] = err
        return [unreadable]
    return [classify_qr_payload(p) for p in payloads]


def analyze_qr_codes(
    decoded_payloads: Optional[List[str]] = None,
    unreadable_qr_count: int = 0,
    preclassified: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Classify all QR payloads/images for an investigation target without assuming UPI."""
    records: List[Dict[str, Any]] = []
    seen_raw: set[str] = set()

    for item in (preclassified or []):
        raw = item.get("raw_payload")
        if raw:
            if raw in seen_raw:
                continue
            seen_raw.add(raw)
        records.append(item)

    for payload in (decoded_payloads or []):
        key = str(payload).strip()
        if key in seen_raw:
            continue
        if key:
            seen_raw.add(key)
        records.append(classify_qr_payload(payload))

    existing_unreadable = sum(1 for r in records if r["qr_type"] == "Unreadable QR")
    for _ in range(max(0, unreadable_qr_count - existing_unreadable)):
        records.append(classify_qr_payload(None))

    vpas = list(dict.fromkeys(r["extracted_vpa"] for r in records if r.get("extracted_vpa")))
    upi_qr_count = sum(1 for r in records if r["qr_type"] == "UPI QR")
    other_pay_qr_count = sum(1 for r in records if r["qr_type"] == "Other Payment QR")
    normal_url_qr_count = sum(1 for r in records if r["qr_type"] == "Normal URL QR")
    contact_qr_count = sum(1 for r in records if r["qr_type"] == "Contact QR")
    unknown_qr_count = sum(1 for r in records if r["qr_type"] == "Unknown QR")
    unreadable_count = sum(1 for r in records if r["qr_type"] == "Unreadable QR")
    payment_qr_count = upi_qr_count + other_pay_qr_count

    if not records:
        ver_status = "Not Applicable"
    elif payment_qr_count > 0:
        ver_status = (
            "Verified"
            if all(r["verification_status"] == "Verified" for r in records if r["is_payment_qr"])
            else "Requires Verification"
        )
    elif unreadable_count > 0:
        ver_status = "Requires Verification"
    elif unknown_qr_count > 0:
        ver_status = "Unknown"
    else:
        ver_status = "Not Applicable"

    return {
        "records": records,
        "total_qrs": len(records),
        "payment_qr_count": payment_qr_count,
        "upi_qr_count": upi_qr_count,
        "other_payment_qr_count": other_pay_qr_count,
        "normal_url_qr_count": normal_url_qr_count,
        "contact_qr_count": contact_qr_count,
        "unknown_qr_count": unknown_qr_count,
        "unreadable_qr_count": unreadable_count,
        "extracted_vpas": vpas,
        "qr_verification_status": ver_status,
    }


class _PaymentHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.form_actions: List[str] = []
        self.script_urls: List[str] = []
        self.iframe_urls: List[str] = []
        self.href_urls: List[str] = []
        self.card_inputs: List[str] = []
        self.qr_img_hints: int = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "form" and attr_map.get("action"):
            self.form_actions.append(attr_map["action"].strip())
        elif t == "script" and attr_map.get("src"):
            self.script_urls.append(attr_map["src"].strip())
        elif t == "iframe" and attr_map.get("src"):
            self.iframe_urls.append(attr_map["src"].strip())
        elif t == "a" and attr_map.get("href"):
            self.href_urls.append(attr_map["href"].strip())
        elif t == "input":
            combined = " ".join([
                attr_map.get("name", ""),
                attr_map.get("id", ""),
                attr_map.get("autocomplete", ""),
                attr_map.get("placeholder", ""),
            ]).lower()
            if any(k in combined for k in ("card", "cvv", "cvc", "cc-number", "cc-exp", "expiry")):
                self.card_inputs.append(combined.strip())
        elif t == "img":
            img_meta = " ".join([
                attr_map.get("src", ""),
                attr_map.get("alt", ""),
                attr_map.get("id", ""),
                attr_map.get("class", ""),
            ]).lower()
            if re.search(r"(?:\bqr\b|qr[-_ ]?code|scan[-_ ]?pay)", img_meta):
                self.qr_img_hints += 1


def _extract_vpas_from_text(text: str) -> Tuple[List[str], int]:
    """
    Extract genuine UPI VPAs from text/HTML while avoiding emails and code tokens.
    Returns (deduplicated_vpas, raw_occurrence_count).
    """
    if not text:
        return [], 0

    raw_matches: List[str] = []

    # 1. Explicit upi:// URIs embedded in text
    for m in re.finditer(r"upi://(?:pay|collect|mandate)\?[^\s\"'<>()]+", text, re.IGNORECASE):
        info = parse_upi_uri(m.group(0))
        if info and info.get("pa"):
            raw_matches.append(info["pa"])

    # 2. Candidate VPA handles in text (exclude email domains with dots after @)
    for m in re.finditer(
        r"\b([a-zA-Z0-9.\-_]{2,64}@[a-zA-Z]{2,24})(?!(?:\.[a-zA-Z0-9]|[\-a-zA-Z0-9]))",
        text,
    ):
        cand = m.group(1)
        if not is_valid_upi_vpa(cand):
            continue
        handle = cand.split("@", 1)[1].lower()
        ctx_before = text[max(0, m.start() - 35):m.start()].lower()
        has_upi_ctx = bool(re.search(r"\b(?:upi|vpa|bhim|gpay|phonepe|paytm|pa=)\b", ctx_before))
        if handle in KNOWN_UPI_PSP_HANDLES or has_upi_ctx:
            raw_matches.append(cand.lower())

    deduped = list(dict.fromkeys(raw_matches))
    return deduped, len(raw_matches)


def _extract_bank_accounts(text: str) -> Tuple[List[str], List[str], int]:
    """Extract normalized bank account numbers and IFSC codes with duplicate count."""
    if not text:
        return [], [], 0

    ifsc_raw = _IFSC_RE.findall(text.upper())
    ifsc_codes = list(dict.fromkeys(ifsc_raw))

    raw_accs: List[str] = []
    # Match 11-18 digit numbers possibly separated by spaces or hyphens when in banking context, or contiguous 11-18 digits
    for m in re.finditer(r"(?<!\d)(\d(?:[\d \-]{9,22}\d))(?!\d)", text):
        digits = re.sub(r"\D", "", m.group(1))
        if not (11 <= len(digits) <= 18):
            continue
        prefix_ctx = text[max(0, m.start() - 50):m.start()].lower()
        if re.search(
            r"\b(?:acknowledgement|ack|ncrp|complaint|csr|fir|utr|rrn|txn|transaction|ref(?:erence)?|mobile|phone|whatsapp|call|order)\b",
            prefix_ctx,
        ):
            continue
        has_bank_ctx = bool(re.search(
            r"\b(?:a/c|ac\b|acc(?:ount)?|bank|ifsc|imps|neft|rtgs|beneficiary)\b",
            prefix_ctx,
        ))
        if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789" and not has_bank_ctx:
            continue
        # If separated by spaces/dashes, require banking context so phone numbers/dates don't match
        if (" " in m.group(1) or "-" in m.group(1)) and not has_bank_ctx:
            continue
        raw_accs.append(digits)

    return list(dict.fromkeys(raw_accs)), ifsc_codes, len(raw_accs)


def _extract_crypto_addresses(text: str) -> Tuple[List[str], int]:
    if not text:
        return [], 0
    raw: List[str] = []
    for m in _BTC_ADDR_RE.finditer(text):
        raw.append(m.group(0))
    for m in _EVM_ADDR_RE.finditer(text):
        raw.append(m.group(1).lower())
    for m in _TRON_ADDR_RE.finditer(text):
        # Require crypto context nearby for T... 34-char strings to avoid false positives
        ctx = text[max(0, m.start() - 50):min(len(text), m.end() + 30)].lower()
        if any(k in ctx for k in ("usdt", "trc20", "tron", "wallet", "crypto", "deposit")):
            raw.append(m.group(1))
    return list(dict.fromkeys(raw)), len(raw)


def _detect_payment_gateway(
    domain: str,
    combined_text: str,
    all_urls: List[str],
    has_checkout_interface: bool,
) -> Dict[str, Any]:
    """
    Identify payment gateway from scripts, iframes, form actions, payment links, and text.
    Never invents 'Unidentified Custom Checkout' or personal UPI when gateway is simply unknown.
    """
    d_low = _apex_host(domain)

    # 1. Official bank/utility domain itself acts as official gateway
    for official_dom, official_gw in OFFICIAL_BRAND_GATEWAY_DOMAINS.items():
        if _domain_matches(d_low, official_dom):
            return {
                "gateway": official_gw,
                "gateway_status": "Recognised",
                "gateway_domain": d_low,
                "evidence": [f"Official portal domain '{d_low}' mapped to {official_gw}."],
            }

    # 2. Match gateway domains in scripts, iframes, forms, or links (strongest signal)
    for url in all_urls:
        host = _apex_host(url)
        if not host:
            continue
        for gw_name, spec in RECOGNISED_PAYMENT_GATEWAYS.items():
            if any(_domain_matches(host, gd) for gd in spec["domains"]):
                return {
                    "gateway": gw_name,
                    "gateway_status": "Recognised",
                    "gateway_domain": host,
                    "evidence": [f"Detected {gw_name} endpoint/host '{host}'."],
                }

    # 3. Match explicit gateway keywords in text / HTML
    low_txt = combined_text.lower()
    for gw_name, spec in RECOGNISED_PAYMENT_GATEWAYS.items():
        for kw in spec["keywords"]:
            if re.search(rf"\b{re.escape(kw)}\b", low_txt):
                return {
                    "gateway": gw_name,
                    "gateway_status": "Recognised",
                    "gateway_domain": None,
                    "evidence": [f"Detected recognised payment gateway keyword '{kw}'."],
                }

    # 4. Unknown gateway if a payment checkout/gateway interface exists but wasn't recognised
    if has_checkout_interface:
        return {
            "gateway": "Unknown",
            "gateway_status": "Requires Verification",
            "gateway_domain": None,
            "evidence": ["Payment checkout/gateway interface detected, but provider could not be matched to recognised gateways."],
        }

    return {
        "gateway": "Not Identified",
        "gateway_status": "Not Identified",
        "gateway_domain": None,
        "evidence": [],
    }


def extract_payment_intelligence(
    domain: str,
    visible_text: str = "",
    elems: Optional[Dict[str, Any]] = None,
    decoded_qrs: Optional[List[str]] = None,
    html_content: str = "",
    narrative: str = "",
    original_url: Optional[str] = None,
    final_url: Optional[str] = None,
    redirect_chain: Optional[List[str]] = None,
    prior_payment_identifiers: Optional[List[str]] = None,
    flagged_mule_links: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Comprehensive, evidence-backed payment mode, QR classification, gateway detection,
    and deduplicated identifier extraction.
    """
    elems = elems or {}
    decoded_qrs = decoded_qrs if decoded_qrs is not None else (elems.get("decoded_qr_payloads") or [])

    parser = _PaymentHTMLParser()
    if html_content:
        try:
            parser.feed(html_content)
        except Exception:
            pass

    # Merge DOM info collected by Zone B with locally parsed HTML
    form_actions = list(dict.fromkeys((elems.get("form_actions") or []) + parser.form_actions))
    script_urls = list(dict.fromkeys((elems.get("script_urls") or []) + parser.script_urls))
    iframe_urls = list(dict.fromkeys((elems.get("iframe_urls") or []) + parser.iframe_urls))
    href_urls = list(dict.fromkeys((elems.get("href_urls") or []) + parser.href_urls))
    card_inputs = list(dict.fromkeys((elems.get("card_inputs") or []) + parser.card_inputs))

    unreadable_qr_count = int(elems.get("unreadable_qr_count") or 0)
    if not decoded_qrs and (elems.get("unreadable_qr_detected") or (elems.get("qr_images_detected_count") or 0) > 0):
        unreadable_qr_count = max(unreadable_qr_count, int(elems.get("qr_images_detected_count") or 1))
    elif not decoded_qrs and not html_content and elems.get("qr_image_found"):
        # If upstream explicitly flagged qr_image_found=True with zero decoded payloads, mark Unreadable QR (NOT UPI!)
        unreadable_qr_count = max(unreadable_qr_count, 1)

    qr_summary = analyze_qr_codes(
        decoded_payloads=decoded_qrs,
        unreadable_qr_count=unreadable_qr_count,
        preclassified=elems.get("qr_classifications"),
    )

    page_text = _deobfuscate_urls(visible_text or "")
    clean_narrative = _deobfuscate_urls(narrative or "")
    qr_raw_text = " ".join(r.get("raw_payload") or "" for r in qr_summary["records"])
    page_all_html_text = " ".join([page_text, " ".join(form_actions + href_urls)])
    combined_page_and_qr = " ".join([page_text, qr_raw_text])
    combined_all_text = " ".join([combined_page_and_qr, clean_narrative])
    low_page = page_text.lower()
    low_page_qr = combined_page_and_qr.lower()
    low_all = combined_all_text.lower()

    # Extract & deduplicate identifiers separately by provenance source: 'qr', 'page', 'complaint'
    qr_vpas = list(dict.fromkeys(v.lower() for v in qr_summary["extracted_vpas"]))
    page_vpas, page_vpa_raw_cnt = _extract_vpas_from_text(page_all_html_text)
    narr_vpas, narr_vpa_raw_cnt = _extract_vpas_from_text(clean_narrative)
    all_vpas = list(dict.fromkeys([v.lower() for v in (qr_vpas + page_vpas + narr_vpas)]))
    vpa_raw_occurrences = len(qr_vpas) + page_vpa_raw_cnt + narr_vpa_raw_cnt

    qr_banks, qr_ifscs, qr_bank_raw_cnt = _extract_bank_accounts(qr_raw_text)
    page_banks, page_ifscs, page_bank_raw_cnt = _extract_bank_accounts(page_all_html_text)
    narr_banks, narr_ifscs, narr_bank_raw_cnt = _extract_bank_accounts(clean_narrative)
    bank_accounts = list(dict.fromkeys(qr_banks + page_banks + narr_banks))
    ifsc_codes = list(dict.fromkeys(qr_ifscs + page_ifscs + narr_ifscs))
    bank_raw_cnt = qr_bank_raw_cnt + page_bank_raw_cnt + narr_bank_raw_cnt

    qr_cryptos, qr_crypto_raw_cnt = _extract_crypto_addresses(qr_raw_text)
    page_cryptos, page_crypto_raw_cnt = _extract_crypto_addresses(page_all_html_text)
    narr_cryptos, narr_crypto_raw_cnt = _extract_crypto_addresses(clean_narrative)
    crypto_addresses = list(dict.fromkeys(qr_cryptos + page_cryptos + narr_cryptos))
    crypto_raw_cnt = qr_crypto_raw_cnt + page_crypto_raw_cnt + narr_crypto_raw_cnt

    # Payment links separated into page/QR links vs complaint-only links
    qr_pay_urls = [r["extracted_url"] for r in qr_summary["records"] if r.get("extracted_url")]
    page_dom_urls = list(dict.fromkeys(script_urls + iframe_urls + form_actions + href_urls + (redirect_chain or [])))
    page_payment_links: List[str] = []
    complaint_payment_links: List[str] = []

    def _collect_pay_links(candidate_urls: List[str], dest: List[str]) -> None:
        for u in candidate_urls:
            u_clean = u.strip()
            u_low = u_clean.lower()
            host = _apex_host(u_clean)
            is_gw_link = any(
                any(_domain_matches(host, gd) for gd in spec["domains"])
                for spec in RECOGNISED_PAYMENT_GATEWAYS.values()
            )
            if (
                u_low.startswith("upi://")
                or is_gw_link
                or re.search(r"/(?:pay|payment|checkout|upi|billing|deposit)(?:[/?#_-]|$)", u_low)
            ):
                dest.append(u_clean)

    _collect_pay_links(page_dom_urls, page_payment_links)
    for m in re.finditer(r"(?:https?://[^\s,;|\"'<>()]+|upi://[^\s,;|\"'<>()]+)", page_text, re.IGNORECASE):
        _collect_pay_links([m.group(0).rstrip(".,;)")], page_payment_links)
    qr_payment_links: List[str] = []
    _collect_pay_links(qr_pay_urls, qr_payment_links)
    for m in re.finditer(r"(?:https?://[^\s,;|\"'<>()]+|upi://[^\s,;|\"'<>()]+)", clean_narrative, re.IGNORECASE):
        _collect_pay_links([m.group(0).rstrip(".,;)")], complaint_payment_links)

    page_payment_links = list(dict.fromkeys(page_payment_links))
    qr_payment_links = list(dict.fromkeys(qr_payment_links))
    complaint_payment_links = list(dict.fromkeys(complaint_payment_links))
    payment_links = list(dict.fromkeys(qr_payment_links + page_payment_links + complaint_payment_links))
    page_all_urls = list(dict.fromkeys(page_dom_urls + qr_pay_urls + page_payment_links))

    # Build provenance-labeled indicator index: each indicator knows whether it came from 'complaint', 'page', and/or 'qr'
    labeled_map: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def _tag_source(ind_type: str, values: List[str], src: str) -> None:
        for v in values:
            val_s = str(v or "").strip()
            if not val_s:
                continue
            key = (ind_type, val_s.lower())
            if key not in labeled_map:
                labeled_map[key] = {"type": ind_type, "value": val_s, "sources": [src]}
            elif src not in labeled_map[key]["sources"]:
                labeled_map[key]["sources"].append(src)

    _tag_source("upi_vpa", qr_vpas, "qr")
    _tag_source("upi_vpa", page_vpas, "page")
    _tag_source("upi_vpa", narr_vpas, "complaint")
    _tag_source("bank_account", qr_banks, "qr")
    _tag_source("bank_account", page_banks, "page")
    _tag_source("bank_account", narr_banks, "complaint")
    _tag_source("ifsc", qr_ifscs, "qr")
    _tag_source("ifsc", page_ifscs, "page")
    _tag_source("ifsc", narr_ifscs, "complaint")
    _tag_source("crypto_address", qr_cryptos, "qr")
    _tag_source("crypto_address", page_cryptos, "page")
    _tag_source("crypto_address", narr_cryptos, "complaint")
    _tag_source("payment_link", qr_payment_links, "qr")
    _tag_source("payment_link", page_payment_links, "page")
    _tag_source("payment_link", complaint_payment_links, "complaint")

    labeled_indicators = list(labeled_map.values())
    indicators_by_source = {
        "qr": [item for item in labeled_indicators if "qr" in item["sources"]],
        "page": [item for item in labeled_indicators if "page" in item["sources"]],
        "complaint": [item for item in labeled_indicators if "complaint" in item["sources"]],
    }
    page_or_qr_vpas = list(dict.fromkeys([v.lower() for v in (qr_vpas + page_vpas)]))
    page_or_qr_banks = list(dict.fromkeys(qr_banks + page_banks))
    page_or_qr_ifscs = list(dict.fromkeys(qr_ifscs + page_ifscs))
    page_or_qr_cryptos = list(dict.fromkeys(qr_cryptos + page_cryptos))
    page_or_qr_payment_links = list(dict.fromkeys(qr_payment_links + page_payment_links))

    # Detect individual payment rails (full context vs strictly page/QR context)
    _crypto_kw_pat = r"\b(?:usdt|trc20|erc20|bep20|bitcoin|btc|ethereum|eth|solana|binance\s+pay|crypto(?:currency)?|metamask|trust\s+wallet|wallet\s+address|tether)\b"
    _gift_kw_pat = r"\b(?:gift\s+card|gift\s+voucher|e-?gift|redeem\s+code|voucher\s+code|google\s+play\s+(?:gift\s+)?card|amazon\s+(?:pay\s+)?(?:gift\s+)?card|steam\s+card|itunes\s+card|apple\s+gift\s+card)\b"
    page_or_qr_has_crypto = bool(
        page_or_qr_cryptos
        or any(r["qr_type"] == "Other Payment QR" and "crypto" in r["reason"].lower() for r in qr_summary["records"])
        or re.search(_crypto_kw_pat, low_page_qr)
    )
    page_or_qr_gift_card = bool(re.search(_gift_kw_pat, low_page_qr))
    is_crypto = bool(page_or_qr_has_crypto or crypto_addresses or re.search(_crypto_kw_pat, low_all))
    is_gift = bool(page_or_qr_gift_card or re.search(_gift_kw_pat, low_all))
    has_imps_neft_rtgs = bool(re.search(r"\b(?:imps|neft|rtgs)\b", low_all))
    has_bank_transfer = bool(
        bank_accounts
        or ifsc_codes
        or re.search(r"\b(?:bank\s+transfer|wire\s+transfer|account\s+number|a/c\s*no|beneficiary\s+account|iban|swift\s+code)\b", low_all)
    )
    page_has_cards = bool(
        card_inputs
        or re.search(
            r"\b(?:credit\s+card|debit\s+card|card\s+number|card\s+details|rupay|mastercard|visa\s+card|american\s+express|amex|maestro|cvv|cvc|cardholder)\b",
            low_page_qr,
        )
    )
    has_cards = bool(
        page_has_cards
        or re.search(
            r"\b(?:credit\s+card|debit\s+card|card\s+number|card\s+details|rupay|mastercard|visa\s+card|american\s+express|amex|maestro|cvv|cvc|cardholder)\b",
            low_all,
        )
    )
    page_has_net_banking = bool(re.search(r"\b(?:net\s*banking|internet\s+banking|online\s+banking|e-?banking)\b", low_page_qr))
    has_net_banking = bool(page_has_net_banking or re.search(r"\b(?:net\s*banking|internet\s+banking|online\s+banking|e-?banking)\b", low_all))
    detected_wallets: List[str] = []
    page_wallets: List[str] = []
    wallet_patterns = [
        ("Paytm Wallet", r"\bpaytm\s+wallet\b"),
        ("PhonePe Wallet", r"\bphonepe\s+wallet\b"),
        ("Amazon Pay", r"\bamazon\s+pay\b"),
        ("Mobikwik", r"\bmobikwik\b"),
        ("Freecharge", r"\bfreecharge\b"),
        ("Airtel Money", r"\bairtel\s+(?:money|payments?\s+bank\s+wallet)\b"),
        ("JioMoney", r"\bjiomoney\b"),
        ("Ola Money", r"\bola\s+money\b"),
        ("PayZapp", r"\bpayzapp\b"),
        ("Digital Wallet", r"\b(?:e-?wallet|mobile\s+wallet|digital\s+wallet)\b"),
    ]
    for w_label, w_pat in wallet_patterns:
        if re.search(w_pat, low_all):
            detected_wallets.append(w_label)
        if re.search(w_pat, low_page_qr):
            page_wallets.append(w_label)

    has_upi_qr = qr_summary["upi_qr_count"] > 0
    has_other_payment_qr = qr_summary["other_payment_qr_count"] > 0
    has_payment_qr = has_upi_qr or has_other_payment_qr
    upi_text_re = r"\b(?:upi|vpa|bhim|gpay|google\s+pay|phonepe\s+(?:upi|qr|app|id|vpa)|paytm\s+(?:upi|qr|vpa)|upi\s+id|collect\s+request)\b"
    has_upi_text = bool(
        re.search(upi_text_re, low_page_qr)
        or (not has_cards and not has_net_banking and re.search(upi_text_re, clean_narrative.lower()))
    )
    # UPI is ONLY detected when UPI QR, valid extracted VPA, or explicit UPI text exists — NEVER from non-UPI/unreadable QRs!
    has_upi = bool(has_upi_qr or all_vpas or has_upi_text)
    has_page_upi = bool(has_upi_qr or page_or_qr_vpas or re.search(upi_text_re, low_page_qr))

    has_payment_links = bool(
        payment_links
        or re.search(r"\b(?:payment\s+link|pay\s+link|click\s+(?:here\s+)?to\s+pay)\b", low_all)
    )
    has_page_payment_links = bool(
        page_or_qr_payment_links
        or re.search(r"\b(?:payment\s+link|pay\s+link|click\s+(?:here\s+)?to\s+pay)\b", low_page_qr)
    )

    # Checkout/gateway interface indicator on PAGE ONLY (never inferred from complaint text!)
    has_checkout_interface = bool(
        elems.get("payment_page")
        or card_inputs
        or (form_actions and any(re.search(r"(?:pay|checkout|billing|order)", fa, re.IGNORECASE) for fa in form_actions))
        or page_has_cards
        or page_has_net_banking
        or page_wallets
        or has_page_payment_links
        or re.search(r"\b(?:payment\s+gateway|checkout|pay\s+now|proceed\s+to\s+pay|payment\s+method|select\s+payment)\b", low_page_qr)
    )

    gw_info = _detect_payment_gateway(
        domain=domain,
        combined_text=combined_page_and_qr,
        all_urls=page_all_urls,
        has_checkout_interface=has_checkout_interface,
    )

    has_page_or_qr_payment_context = bool(
        has_page_upi
        or has_payment_qr
        or page_or_qr_banks
        or page_or_qr_ifscs
        or page_or_qr_has_crypto
        or page_or_qr_gift_card
        or page_has_cards
        or page_has_net_banking
        or page_wallets
        or has_checkout_interface
        or gw_info["gateway_status"] == "Recognised"
    )

    # Canonical payment modes list (covering all 11 required categories)
    modes: List[str] = []
    if has_upi:
        modes.append("UPI")
    if has_upi_qr:
        modes.append("UPI QR")
    if has_other_payment_qr:
        modes.append("QR Payment")
    if has_bank_transfer:
        modes.append("Bank Transfer")
    if has_imps_neft_rtgs:
        modes.append("IMPS/NEFT/RTGS")
    if has_cards:
        modes.append("Debit/Credit Card")
    if has_net_banking:
        modes.append("Net Banking")
    if gw_info["gateway_status"] == "Recognised":
        modes.append("Payment Gateway")
    if detected_wallets:
        modes.append("Wallet")
    if is_crypto:
        modes.append("Cryptocurrency")
    if is_gift:
        modes.append("Gift Cards/Vouchers")
    if has_payment_links:
        modes.append("Payment Link")
    modes = list(dict.fromkeys(modes))

    # Determine whether payment context exists at all (normal/contact/unknown QRs alone do NOT create payment context)
    has_payment_currency_demand = bool(
        re.search(r"(?:\b(?:rs\.?|inr)\s*\d+|\₹\s*\d+|ரூ\.?\s*\d+)\s*(?:pay|fee|deposit|paid|debited|transfer|send)?", low_all)
        and re.search(r"\b(?:pay|fee|deposit|paid|debited|transfer|send|payment)\b", low_all)
    )
    has_payment_context = bool(
        modes
        or has_payment_qr
        or has_checkout_interface
        or has_payment_currency_demand
    )

    # Personal UPI assessment — NEVER inferred merely because gateway is Unknown / Not Identified!
    personal_upi = False
    personal_upi_confidence = "none"
    personal_upi_evidence: List[str] = []
    page_or_qr_personal_upi = False

    d_low = _apex_host(domain)
    brand_stem = d_low.split(".")[0].replace("-", "")

    for rec in qr_summary["records"]:
        if rec["qr_type"] == "UPI QR" and rec.get("upi_details"):
            uinfo = rec["upi_details"]
            vpa = uinfo.get("pa")
            if vpa and not uinfo.get("is_merchant_qr"):
                local = vpa.split("@", 1)[0]
                if not (brand_stem and len(brand_stem) >= 3 and brand_stem in local.replace(".", "").replace("_", "")):
                    personal_upi = True
                    page_or_qr_personal_upi = True
                    personal_upi_confidence = "confirmed"
                    personal_upi_evidence.append(
                        f"UPI QR VPA '{vpa}' [source=qr] lacks merchant category code (mc) or verified merchant attributes."
                    )

    if not personal_upi and all_vpas:
        for vpa in all_vpas:
            local, handle = vpa.split("@", 1)
            is_merchant_pfx = any(local.startswith(pfx) for pfx in MERCHANT_VPA_PREFIXES)
            matches_domain = bool(brand_stem and len(brand_stem) >= 3 and brand_stem in local.replace(".", "").replace("_", ""))
            v_srcs = labeled_map.get(("upi_vpa", vpa.lower()), {}).get("sources", [])
            src_tag = "+".join(v_srcs) if v_srcs else "unknown"
            in_page_or_qr = any(s in ("page", "qr") for s in v_srcs)
            if not is_merchant_pfx and not matches_domain:
                if re.fullmatch(r"[6-9]\d{9}", local):
                    personal_upi = True
                    if in_page_or_qr:
                        page_or_qr_personal_upi = True
                    personal_upi_confidence = "confirmed"
                    personal_upi_evidence.append(
                        f"Mobile-number personal UPI VPA '{vpa}' [source={src_tag}] extracted without merchant registration."
                    )
                elif handle in KNOWN_UPI_PSP_HANDLES:
                    personal_upi = True
                    if in_page_or_qr:
                        page_or_qr_personal_upi = True
                    if personal_upi_confidence != "confirmed":
                        personal_upi_confidence = "suspected"
                    personal_upi_evidence.append(
                        f"Extracted UPI VPA '{vpa}' [source={src_tag}] appears unrelated to domain '{d_low}' and lacks merchant verification."
                    )

    # Beneficiary visibility & names
    beneficiary_names = list(dict.fromkeys(
        r["upi_details"]["pn"]
        for r in qr_summary["records"]
        if r.get("upi_details") and r["upi_details"].get("pn")
    ))
    beneficiary_visible = bool(
        beneficiary_names
        or (gw_info["gateway_status"] == "Recognised" and has_payment_context)
    )

    # External payment form / link domains (ONLY from page DOM / QR — never complaint narrative URLs)
    external_payment_domains: List[str] = []
    for u in page_or_qr_payment_links + form_actions + iframe_urls:
        u_clean = u.strip()
        if "://" in u_clean and not u_clean.lower().startswith(("http://", "https://")):
            continue
        h = _apex_host(u_clean)
        if not h or _domain_matches(h, d_low):
            continue
        is_recognised_gw = any(
            any(_domain_matches(h, gd) for gd in spec["domains"])
            for spec in RECOGNISED_PAYMENT_GATEWAYS.values()
        )
        if not is_recognised_gw:
            external_payment_domains.append(h)
    external_payment_domains = list(dict.fromkeys(external_payment_domains))

    # Payment redirect domains (from redirect_chain excluding initial host and recognised gateways)
    redirect_payment_domains: List[str] = []
    for u in (redirect_chain or []):
        h = _apex_host(u)
        if h and not _domain_matches(h, d_low):
            is_recognised_gw = any(
                any(_domain_matches(h, gd) for gd in spec["domains"])
                for spec in RECOGNISED_PAYMENT_GATEWAYS.values()
            )
            if not is_recognised_gw and re.search(r"(?:pay|checkout|upi|wallet|deposit)", u, re.IGNORECASE):
                redirect_payment_domains.append(h)
    redirect_payment_domains = list(dict.fromkeys(redirect_payment_domains))

    # Combined deduplicated payment identifiers for PAY_05 / PAY_15 (true rotation across prior history)
    all_distinct_account_ids = list(dict.fromkeys(all_vpas + [f"ACC_{a}" for a in bank_accounts] + crypto_addresses))
    current_ids_norm = {x.lower() for x in all_distinct_account_ids}
    prior_ids_norm = list(dict.fromkeys(x.lower().strip() for x in (prior_payment_identifiers or []) if x))
    prior_ids_set = set(prior_ids_norm)
    combined_across_history = list(dict.fromkeys(
        [x.lower() for x in all_distinct_account_ids] + prior_ids_norm
    ))
    identifier_rotated = bool(
        len(combined_across_history) >= 2
        and prior_ids_set
        and current_ids_norm
        and (prior_ids_set - current_ids_norm)
    )

    traditional_rail_present = any(
        m in modes for m in ("UPI", "UPI QR", "Bank Transfer", "IMPS/NEFT/RTGS", "Debit/Credit Card", "Net Banking", "Payment Gateway", "Wallet")
    )
    crypto_only = bool(is_crypto and not traditional_rail_present)

    if not has_payment_context:
        payment_data_status = "Missing"
    elif gw_info["gateway_status"] == "Requires Verification" or qr_summary["qr_verification_status"] in ("Requires Verification", "Unknown"):
        payment_data_status = "Requires Verification"
    else:
        payment_data_status = "Present"

    return {
        "has_payment_context": has_payment_context,
        "has_page_or_qr_payment_context": has_page_or_qr_payment_context,
        "has_checkout_interface": has_checkout_interface,
        "payment_data_status": payment_data_status,
        "modes": modes,
        "gateway": gw_info["gateway"],
        "gateway_status": gw_info["gateway_status"],
        "gateway_domain": gw_info["gateway_domain"],
        "gateway_evidence": gw_info["evidence"],
        "personal_upi": personal_upi,
        "page_or_qr_personal_upi": page_or_qr_personal_upi,
        "personal_upi_confidence": personal_upi_confidence,
        "personal_upi_evidence": personal_upi_evidence,
        "crypto_only": crypto_only,
        "has_crypto": is_crypto,
        "page_or_qr_has_crypto": page_or_qr_has_crypto,
        "gift_card": is_gift,
        "page_or_qr_gift_card": page_or_qr_gift_card,
        "qr_embedded": qr_summary["total_qrs"] > 0,
        "payment_qr_embedded": has_payment_qr,
        "qr_verification_status": qr_summary["qr_verification_status"],
        "qr_summary": qr_summary,
        "qr_classifications": qr_summary["records"],
        "beneficiary_visible": beneficiary_visible,
        "beneficiary_names": beneficiary_names,
        "external_payment_domains": external_payment_domains,
        "redirect_payment_domains": redirect_payment_domains,
        "flagged_mule_links": list(dict.fromkeys(flagged_mule_links or [])),
        "repeated_identifier_changes": identifier_rotated,
        "labeled_indicators": labeled_indicators,
        "indicators_by_source": indicators_by_source,
        "page_or_qr_identifiers": {
            "upi_vpas": page_or_qr_vpas,
            "bank_accounts": page_or_qr_banks,
            "ifsc_codes": page_or_qr_ifscs,
            "crypto_addresses": page_or_qr_cryptos,
            "payment_links": page_or_qr_payment_links,
        },
        "identifiers": {
            "upi_vpas": all_vpas,
            "bank_accounts": bank_accounts,
            "ifsc_codes": ifsc_codes,
            "crypto_addresses": crypto_addresses,
            "payment_links": payment_links,
            "wallets": detected_wallets,
            "card_inputs": card_inputs,
            "duplicate_counts": {
                "upi_vpas_collapsed": max(0, vpa_raw_occurrences - len(all_vpas)),
                "bank_accounts_collapsed": max(0, bank_raw_cnt - len(bank_accounts)),
                "crypto_addresses_collapsed": max(0, crypto_raw_cnt - len(crypto_addresses)),
            },
        },
    }
