import re
import json
import yaml
import httpx
from urllib.parse import urlparse
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional

RULES_PATH = Path("config/rules.yaml")
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_MODEL = "qwen3.5:4b"

VALID_21_CATEGORIES = [
    "Phishing website",
    "Fake banking/financial website",
    "Fake e-commerce/shopping website",
    "Fake job/recruitment website",
    "Fake investment/trading website",
    "Cryptocurrency/virtual-asset scam website",
    "Fake loan website",
    "Fake customer-care/support website",
    "Fake government website",
    "Fake courier/delivery website",
    "Fake hotel/travel/ticket-booking website",
    "Fake matrimony/dating scam website",
    "Tech-support scam website",
    "Lottery/prize/reward scam website",
    "Charity/donation scam website",
    "Impersonation/brand-abuse website",
    "Malware/APK-distribution website",
    "Illegal gambling/betting/gaming website",
    "Other cyber-fraud website",
    "Suspicious website - category undetermined",
    "Benign/legitimate website",
]

FREE_HOSTING_SUFFIXES = (
    ".pages.dev", ".weebly.com", ".blogspot.com", ".sites.google.com",
    ".firebaseapp.com", ".web.app", ".wixsite.com", ".netlify.app",
    ".vercel.app", ".github.io", ".herokuapp.com", ".duckdns.org",
    ".workers.dev", ".godaddysites.com", ".myshopify.com",
)

TRUSTED_GOV_SUFFIXES = (".gov.in", ".nic.in", ".ac.in", ".edu.in", ".res.in", ".mil.in", ".sbi")

TRUSTED_OFFICIAL_DOMAINS = frozenset({
    "sbi.co.in",
    "onlinesbi.sbi",
    "sbicard.com",
    "tnpolice.gov.in",
    "tangedco.org",
    "tnebnet.org",
    "irctc.co.in",
    "rbi.org.in",
    "npci.org.in",
    "cert-in.org.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "bankofbaroda.in",
    "pnbindia.in",
    "canarabank.com",
    "unionbankofindia.co.in",
    "indianbank.in",
    "iob.in",
    "indusind.com",
    "yesbank.in",
    "federalbank.co.in",
    "idfcfirstbank.com",
    "licindia.in",
})

RISKY_TLDS = (
    ".xyz", ".top", ".shop", ".site", ".cc", ".buzz", ".click", ".loan",
    ".vip", ".icu", ".cfd", ".sbs", ".tk", ".ml", ".ga", ".cf", ".pw", ".co",
)

LURE_HOST_TOKENS = (
    "sign-in", "signin", "login", "verify", "kyc", "secure", "recover",
    "recoovery", "update", "lending", "loan", "slot", "casino", "bet",
    "task", "refund", "bigsale", "trade", "crypto", "support", "desk", "bill-pay",
)

VICTIM_LOSS_PATTERNS = [
    r"\bdebited\b", r"\bcheated\b", r"\bstolen\b", r"\bscam\b", r"\bfraud\b",
    r"\bthreatened\b", r"\bdigital\s+arrest\b", r"\breturn\s+varala\b",
    r"\bcard\s+details\b", r"\bkyc\s+expired\b", r"\baccount\s+blocked\b",
    r"\bhold\s+aagiduchu\b", r"\bpay\s+panna\b", r"\bupi\s+anupinen\b",
    r"போய்விட்டது", r"ஏமாற்றி", r"மோசடி", r"இழந்தேன்",
]

def load_rules() -> Dict[str, Any]:
    with open(RULES_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def _has_any_pattern(text: str, patterns: List[str]) -> bool:
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)

def _apex_host(url_or_host: str | None) -> str:
    if not url_or_host:
        return ""
    h = urlparse(url_or_host).hostname if "://" in url_or_host else url_or_host
    return (h or "").lower().removeprefix("www.")

def _level_from_pct(pct: float, thresholds: Dict[str, float]) -> str:
    if pct < thresholds["low_max"]:
        return "Low"
    if pct < thresholds["medium_max"]:
        return "Medium"
    if pct < thresholds["high_max"]:
        return "High"
    return "Critical"

def is_trusted_official_domain(domain: str | None) -> bool:
    """Return True if domain (or its apex) is an official Indian bank/government/public-utility portal."""
    d_low = _apex_host(domain)
    if not d_low or any(d_low.endswith(sfx) for sfx in FREE_HOSTING_SUFFIXES):
        return False
    if any(d_low != sfx.lstrip(".") and d_low.endswith(sfx) for sfx in TRUSTED_GOV_SUFFIXES):
        return True
    return any(d_low == td or d_low.endswith("." + td) for td in TRUSTED_OFFICIAL_DOMAINS)

_FRAUD_THEME_RULES: List[Tuple[List[str], Tuple[str, str, float]]] = [
    ([r"\bapk\b", r"\bdownload\s+app\b", r"\binstall\s+apk\b", r"\bmalware\b"], ("Malware/APK-distribution website", "Malware/APK-distribution website", 0.92)),
    ([r"\bdigital\s+arrest\b", r"\bcbi\b", r"\btrai\b", r"\benforcement\s+directorate\b", r"\bcustoms\s+parcel\b", r"\bpolice\s+impersonat", r"போலீஸ்"], ("Fake government website", "Impersonation/brand-abuse website", 0.91)),
    ([r"\bslot\d*\b", r"\bbetting\b", r"\bgambling\b", r"\bcasino\b", r"\brummy\b", r"\baviator\b"], ("Illegal gambling/betting/gaming website", "Illegal gambling/betting/gaming website", 0.92)),
    ([r"\bjob\b", r"\btask\b", r"\bpart[-\s]?time\b", r"\byoutube\s+like\b", r"\bprepaid\s+mission\b", r"\brecruitment\b", r"வேலை"], ("Fake job/recruitment website", "Fake job/recruitment website", 0.92)),
    ([r"\bloan\b", r"\blending\b", r"\binstant\s+credit\b", r"\bquick_cash\b", r"கடன்"], ("Fake loan website", "Fake loan website", 0.91)),
    ([r"\bzerodha\b", r"\bcrypto\b", r"\busdt\b", r"\btrading\b", r"\bstock\b", r"\bipo\b", r"\b300%\b", r"பங்கு"], ("Fake investment/trading website", "Cryptocurrency/virtual-asset scam website", 0.93)),
    # Customer-care/refund checked before courier so bluedart-refund-desk.site maps accurately
    ([r"\brefund\b", r"\bcustomer[-\s]?care\b", r"\bhelpline\b", r"\bsupport\s+desk\b"], ("Fake customer-care/support website", "Fake customer-care/support website", 0.90)),
    ([r"\bcourier\b", r"\bbluedart\b", r"\bdtdc\b", r"\bfedex\b", r"\bindia\s+post\b", r"\bdelivery\b", r"\bparcel\b", r"கூரியர்"], ("Fake courier/delivery website", "Fake courier/delivery website", 0.90)),
    ([r"\btangedco\b", r"\beb\s+bill\b", r"\belectricity\b", r"\bparivahan\b", r"\bchallan\b", r"\baadhaar\b"], ("Fake government website", "Phishing website", 0.89)),
    ([r"\bhotel\b", r"\birctc\b", r"\bflight\b", r"\bticket\b", r"\bbooking\b", r"\bmakemytrip\b"], ("Fake hotel/travel/ticket-booking website", "Fake hotel/travel/ticket-booking website", 0.89)),
    ([r"\bmatrimony\b", r"\bdating\b", r"\bshaadi\b"], ("Fake matrimony/dating scam website", "Fake matrimony/dating scam website", 0.89)),
    ([r"\blottery\b", r"\bprize\b", r"\blucky\s+draw\b", r"\bkbc\b"], ("Lottery/prize/reward scam website", "Lottery/prize/reward scam website", 0.90)),
    ([r"\bflipkart\b", r"\bamazon\b", r"\biphone\b", r"\bbigsale\b", r"\bproduto\b", r"\.shop\b", r"ஐபோன்"], ("Fake e-commerce/shopping website", "Fake e-commerce/shopping website", 0.91)),
    ([r"\bsbi\b", r"\bhdfc\b", r"\bicici\b", r"\baxis\b", r"\bkyc\b", r"\bnetbanking\b", r"\byono\b", r"\bsign[-\s]?in\b", r"\bxfinity\b", r"\bpaypal\b", r"\bbank\b", r"வங்கி"], ("Fake banking/financial website", "Phishing website", 0.93)),
]

def _sanitize_narrative_for_classification(narrative: str) -> str:
    clean_narr = re.sub(r"\b[\w.\-]+@[a-zA-Z]+\b", "", narrative or "")
    return re.sub(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", "", clean_narr)

def extract_narrative_fraud_context(narrative: str) -> str:
    """Summarize the fraud scenario described in the victim narrative independent of target domain verdict."""
    clean_narr = _sanitize_narrative_for_classification(narrative).lower()
    for patterns, (_, fraud_label, _) in _FRAUD_THEME_RULES:
        if _has_any_pattern(clean_narr, patterns):
            return fraud_label
    if _has_any_pattern(clean_narr, VICTIM_LOSS_PATTERNS):
        return "Other cyber-fraud incident"
    return "None detected"

def _llm_classify_fallback(domain: str, narrative: str, page_title: str, visible_text: str) -> Tuple[str, str, float]:
    prompt = (
        "You are a Tamil Nadu Police Cyber Crime classifier. Classify the TARGET DOMAIN/WEBSITE itself "
        "(NOT just the victim's narrative story) into EXACTLY ONE category from this list:\n"
        f"{json.dumps(VALID_21_CATEGORIES)}\n\n"
        "Important: Separate narrative fraud context from the target domain verdict. If the target domain is "
        "a genuine official bank or government website merely mentioned in a complaint narrative, classify it as "
        '"Benign/legitimate website".\n\n'
        f"Target Domain: {domain}\nPage Title: {page_title}\n"
        f"Complaint Narrative Context: {narrative[:600]}\nPage Text: {visible_text[:400]}\n\n"
        'Return ONLY valid JSON: {"website_type": "<one from list>", "fraud_type": "<one from list>", "confidence": 0.85}'
    )
    try:
        with httpx.Client(timeout=20.0) as client:
            r = client.post(
                OLLAMA_URL,
                json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False, "format": "json"},
            )
            data = json.loads(r.json().get("response", "{}"))
            wt = data.get("website_type")
            ft = data.get("fraud_type")
            conf = float(data.get("confidence", 0.78))
            if wt in VALID_21_CATEGORIES and ft in VALID_21_CATEGORIES:
                return (wt, ft, min(0.95, max(0.5, conf)))
    except Exception:
        pass
    return ("Suspicious website - category undetermined", "Other cyber-fraud website", 0.65)

def classify_fraud_type(
    domain: str,
    narrative: str,
    page_title: str,
    visible_text: str,
    is_benign: bool,
    is_established_clean: bool,
    website_risk_pct: float,
    payment_risk_pct: float,
    is_lookalike: bool,
    blacklist_status: str,
) -> Tuple[str, str, float]:
    if is_benign:
        return ("Benign/legitimate website", "Benign/legitimate website", 0.98)

    # Trusted official bank/government domains must never inherit a phishing verdict from victim narrative keywords
    if is_trusted_official_domain(domain) and not is_lookalike and blacklist_status not in ("Confirmed Blacklisted", "Reported"):
        return ("Benign/legitimate website", "Benign/legitimate website", 0.97)

    has_victim_loss = _has_any_pattern(narrative, VICTIM_LOSS_PATTERNS)

    # Protect established clean domains when telemetry is low-risk and narrative shows normal non-fraud usage
    if (
        is_established_clean
        and website_risk_pct < 20.0
        and payment_risk_pct < 20.0
        and not is_lookalike
        and blacklist_status == "Not Found"
        and not has_victim_loss
    ):
        return ("Benign/legitimate website", "Benign/legitimate website", 0.94)

    clean_narr = _sanitize_narrative_for_classification(narrative)
    text = f"{domain} {page_title} {clean_narr} {visible_text[:400]}".lower()

    for patterns, verdict in _FRAUD_THEME_RULES:
        if _has_any_pattern(text, patterns):
            return verdict

    return _llm_classify_fallback(domain, narrative, page_title, visible_text)

def compute_correlation_signals(conn, indicator_id: str, dom_intel: Dict[str, Any]) -> Dict[str, Any]:
    """Query PostgreSQL for shared hosting IP clusters, repeat payment handles, and flagged mule links."""
    shared_ip_count = 0
    shared_payment_contact = False
    multi_upi_same_complaint = False
    flagged_mule_links: List[str] = []
    linked_complaint_count = 0

    with conn.cursor() as cur:
        ip_val = dom_intel.get("ip")
        if ip_val:
            cur.execute(
                """
                SELECT COUNT(DISTINCT i.normalized_value) AS cnt
                FROM evidence_vault e
                JOIN indicators i ON i.id = e.indicator_id
                WHERE e.domain_intel->>'ip' = %s
                  AND i.correlation_status != 'Whitelisted or Benign'
                """,
                (ip_val,),
            )
            shared_ip_count = cur.fetchone()["cnt"]

        cur.execute("SELECT complaint_id FROM indicators WHERE id = %s", (indicator_id,))
        c_row = cur.fetchone()
        if c_row:
            cid = c_row["complaint_id"]
            cur.execute(
                """
                SELECT COUNT(DISTINCT i2.complaint_id) AS linked_complaints
                FROM indicators i1
                JOIN indicators i2 ON i1.normalized_value = i2.normalized_value
                WHERE i1.complaint_id = %s AND i1.indicator_type IN ('upi_id', 'phone', 'bank_acc')
                GROUP BY i1.normalized_value
                ORDER BY linked_complaints DESC LIMIT 1
                """,
                (cid,),
            )
            sc = cur.fetchone()
            linked_complaint_count = sc["linked_complaints"] if sc else 0
            shared_payment_contact = linked_complaint_count >= 2

            cur.execute(
                "SELECT COUNT(DISTINCT normalized_value) AS cnt FROM indicators WHERE complaint_id = %s AND indicator_type = 'upi_id'",
                (cid,),
            )
            multi_upi_same_complaint = cur.fetchone()["cnt"] >= 2

            cur.execute(
                """
                SELECT DISTINCT t.receiver_account
                FROM transactions t
                WHERE t.complaint_id = %s AND t.flagged_for_investigation = TRUE
                """,
                (cid,),
            )
            flagged_mule_links = [r["receiver_account"] for r in cur.fetchall()]

    return {
        "shared_ip_count": shared_ip_count,
        "shared_payment_contact": shared_payment_contact,
        "linked_complaint_count": linked_complaint_count,
        "multi_upi_same_complaint": multi_upi_same_complaint,
        "flagged_mule_links": flagged_mule_links,
    }

def evaluate_dual_risk(
    conn,
    indicator_id: str,
    domain: str,
    narrative: str,
    correlation_status: str,
    blacklist_status: str,
    is_lookalike: bool,
    zone_b: Dict[str, Any],
    agent_trace: Optional[List[Dict[str, Any]]] = None,
    correlation_signals: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    rules = load_rules()
    thresholds = rules["thresholds"]
    d_low = domain.lower().removeprefix("www.")
    site_online = zone_b["site_online"]
    dom_intel = zone_b["domain_intel"] or {}
    elems = zone_b["detected_elements"] or {}
    pay = zone_b["payment_signals"] or {}
    is_benign = correlation_status == "Whitelisted or Benign"

    age = dom_intel.get("domain_age_days")
    is_free_host = any(d_low.endswith(sfx) for sfx in FREE_HOSTING_SUFFIXES)
    is_trusted_official = is_trusted_official_domain(d_low)
    is_risky_tld = any(d_low.endswith(tld) for tld in RISKY_TLDS)
    has_lure_token = any(tok in d_low for tok in LURE_HOST_TOKENS)
    has_victim_loss = _has_any_pattern(narrative, VICTIM_LOSS_PATTERNS)

    # An established domain (>= 3 years old) or trusted official Indian bank/gov domain is NOT suspicious infrastructure
    is_established_clean = (not is_free_host) and (
        (is_trusted_official and not is_lookalike and blacklist_status not in ("Confirmed Blacklisted", "Reported"))
        or (age is not None and age >= 1095 and not has_victim_loss)
    )

    # Dynamic DB checks (reusing precomputed CorrelationAgent signals when available)
    corr_sig = correlation_signals if correlation_signals is not None else compute_correlation_signals(conn, indicator_id, dom_intel)
    shared_ip_count = corr_sig["shared_ip_count"]
    shared_payment_contact = corr_sig["shared_payment_contact"]
    multi_upi_same_complaint = corr_sig["multi_upi_same_complaint"]

    # Determine suspicious redirect (cross-domain OR mock-scams redirect, ignoring benign www. -> apex redirects)
    rchain = zone_b.get("redirect_chain") or []
    orig_host = _apex_host(zone_b.get("original_url"))
    final_host = _apex_host(zone_b.get("final_url"))
    is_cross_domain_redirect = bool(orig_host and final_host and orig_host != final_host)
    is_mock_redirect = any("/redirect-" in u for u in rchain)
    has_suspicious_redirect = is_cross_domain_redirect or is_mock_redirect

    # Determine insecure HTTP (unencrypted HTTP that did not upgrade to HTTPS on an established/gov domain)
    orig_url = (zone_b.get("original_url") or "").lower()
    final_url = (zone_b.get("final_url") or "").lower()
    is_insecure_http = (
        orig_url.startswith("http://")
        and not final_url.startswith("https://")
        and not is_established_clean
        and not is_benign
    )

    # --- 1. WEBSITE RISK ENGINE ---
    web_triggered: List[Dict[str, Any]] = []
    web_applicable_weight = 0.0
    web_triggered_weight = 0.0
    applicable_count = 0

    for rule in rules["website_red_flags"]:
        rid = rule["id"]
        cat = rule["category"]
        w = float(rule["weight"])
        if cat == "Content" and not site_online:
            continue

        applicable_count += 1
        web_applicable_weight += w
        reason = None

        if rid == "DOM_01" and not is_benign and not is_established_clean:
            if age is not None and age < 90:
                reason = f"Newly registered domain ({age} days old)."
            elif is_free_host:
                reason = f"Hosted on abused free-subdomain platform ({d_low}); apex WHOIS age masked."
            elif age is None and (is_risky_tld or has_lure_token or has_victim_loss):
                reason = "WHOIS creation date unavailable/redacted on high-risk TLD or reported lure domain."
        elif rid == "DOM_02" and not is_benign and not is_established_clean and any(
            k in (dom_intel.get("registrar") or "").lower() for k in ["privacy", "redacted", "proxy"]
        ):
            reason = "WHOIS registrar details are privacy-protected."
        elif rid == "DOM_03" and not is_benign and not is_established_clean and (
            is_lookalike or is_free_host or has_lure_token or (is_risky_tld and has_victim_loss)
        ):
            if is_free_host:
                reason = f"Subdomain '{domain}' abuses a free hosting platform for phishing/impersonation."
            elif is_lookalike:
                reason = f"Domain '{domain}' exhibits typosquatting/brand look-alike similarity."
            else:
                reason = f"Hostname '{domain}' uses deceptive lure keywords or high-risk scam TLD."
        elif rid == "DOM_04" and shared_ip_count >= 2 and not is_benign and not is_established_clean:
            reason = f"Hosting IP {dom_intel.get('ip')} is shared across {shared_ip_count} reported domains."
        elif rid == "DOM_05" and not is_benign and not is_established_clean and (
            is_insecure_http
            or ("let's encrypt" in (dom_intel.get("ssl_issuer") or "").lower() and (age is None or age < 90))
        ):
            reason = "Unencrypted HTTP transport or short-lived DV SSL on newly registered/unverified domain."
        elif rid == "CNT_01" and not is_benign and not is_established_clean and (
            elems.get("suspicious_claims") or (has_victim_loss and (has_lure_token or is_free_host or is_risky_tld))
        ):
            reason = "Deceptive institutional claims or victim-reported impersonation on unverified domain."
        elif rid == "CNT_02" and not is_benign and not is_established_clean and (
            elems.get("suspicious_claims") or has_victim_loss
        ):
            reason = "Urgency/coercion or financial loss pattern corroborated by NCRP complaint."
        elif rid == "CNT_03" and elems.get("login_form") and not is_benign and not is_established_clean:
            reason = "Credential/password collection form detected on unverified domain."
        elif rid == "CNT_04" and has_suspicious_redirect and not is_benign and not is_established_clean:
            reason = f"Suspicious URL redirection observed ({len(rchain)} hops)."
        elif rid == "COR_01" and blacklist_status in ("Confirmed Blacklisted", "Reported"):
            reason = f"Matched authorised threat list with status: {blacklist_status}."
        elif rid == "COR_02" and correlation_status in ("Previously Reported", "Blacklisted") and not is_benign and not is_established_clean:
            reason = "Indicator appears in prior NCRP complaint history."
        elif rid == "COR_04" and shared_payment_contact and not is_benign and not is_established_clean:
            reason = "Complaint shares a repeated UPI/phone/account identifier seen across multiple complaints."

        if reason:
            web_triggered_weight += w
            web_triggered.append({
                "rule_id": rid, "category": cat, "label": rule["label"],
                "weight": w, "reason": reason, "officer_confirmed": None,
            })

    website_risk_pct = round((web_triggered_weight / web_applicable_weight) * 100, 2) if web_applicable_weight > 0 else 0.0

    # --- 2. PAYMENT RISK ENGINE ---
    pay_triggered: List[Dict[str, Any]] = []
    pay_applicable_weight = 0.0
    pay_triggered_weight = 0.0
    has_payment_context = bool(
        pay.get("modes")
        or elems.get("payment_page")
        or _has_any_pattern(narrative, [r"\bupi\b", r"\busdt\b", r"\brs\.?\s*\d", r"\bpaid\b", r"\bdebited\b", r"\btransfer\b", r"ரூ"])
    )

    if has_payment_context and not is_benign and not is_established_clean:
        for rule in rules["payment_red_flags"]:
            rid = rule["id"]
            w = float(rule["weight"])
            if not site_online and rid in ("PAY_06", "PAY_07", "PAY_08", "PAY_09", "PAY_10", "PAY_13", "PAY_16"):
                continue

            pay_applicable_weight += w
            reason = None
            if rid == "PAY_01" and (pay.get("crypto_only") or pay.get("gift_card")):
                reason = "Anonymous or hard-to-trace payment rail (crypto/gift card) requested."
            elif rid == "PAY_02" and pay.get("personal_upi"):
                reason = "Directs commercial/verification payment to a personal UPI handle."
            elif rid == "PAY_04" and pay.get("personal_upi"):
                reason = "Beneficiary UPI ID does not match claimed brand or entity."
            elif rid == "PAY_05" and multi_upi_same_complaint:
                reason = "Multiple distinct UPI IDs requested in the same complaint."
            elif rid == "PAY_07" and "unidentified" in (pay.get("gateway") or "").lower():
                reason = "Unidentified custom payment checkout detected."
            elif rid == "PAY_11" and pay.get("crypto_only"):
                reason = "Cryptocurrency/USDT transfer demanded."
            elif rid == "PAY_12" and pay.get("gift_card"):
                reason = "Gift card/voucher payment requested."
            elif rid == "PAY_13" and pay.get("qr_embedded"):
                reason = "Static QR image displayed without verified merchant beneficiary info."
            elif rid == "PAY_16" and pay.get("qr_embedded"):
                reason = "Payment instructions embedded in static QR/image instead of recognised gateway."

            if reason:
                pay_triggered_weight += w
                pay_triggered.append({
                    "rule_id": rid, "category": "Payment", "label": rule["label"],
                    "weight": w, "reason": reason, "officer_confirmed": None,
                })

    payment_risk_pct = round((pay_triggered_weight / pay_applicable_weight) * 100, 2) if pay_applicable_weight > 0 else 0.0

    overall_pct = max(website_risk_pct, payment_risk_pct) if not is_benign else 0.0
    risk_level = _level_from_pct(overall_pct, thresholds)
    if blacklist_status == "Confirmed Blacklisted" and elems.get("login_form") and risk_level == "Low":
        risk_level = "High"

    website_type, fraud_type, confidence = classify_fraud_type(
        domain=domain,
        narrative=narrative,
        page_title=zone_b.get("page_title") or "",
        visible_text=zone_b.get("visible_text") or "",
        is_benign=is_benign,
        is_established_clean=is_established_clean,
        website_risk_pct=website_risk_pct,
        payment_risk_pct=payment_risk_pct,
        is_lookalike=is_lookalike,
        blacklist_status=blacklist_status,
    )
    action_rec = "Monitor" if (is_benign or website_type == "Benign/legitimate website") else ("Notice" if risk_level in ("High", "Critical") else "Verify")

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO risk_assessments (
                indicator_id, evidence_id, payment_modes, payment_gateway,
                beneficiary_visible, anonymous_payment, suspicious_payment,
                illegal_gateway_indicator, payment_red_flags, payment_risk_pct,
                website_red_flags, applicable_criteria_count, weighted_risk_score,
                website_risk_pct, risk_level, ai_website_type, ai_fraud_type,
                ai_confidence, agent_trace, action_recommended
            )
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING id
            """,
            (
                indicator_id,
                zone_b["evidence_id"],
                pay.get("modes", []),
                pay.get("gateway", "Not Identified"),
                is_benign or is_established_clean,
                bool(pay.get("crypto_only") or pay.get("gift_card")),
                len(pay_triggered) > 0,
                "Requires Verification" if len(pay_triggered) > 0 else "No",
                json.dumps(pay_triggered),
                payment_risk_pct,
                json.dumps(web_triggered),
                applicable_count,
                round(web_triggered_weight, 2),
                website_risk_pct,
                risk_level,
                website_type,
                fraud_type,
                confidence,
                json.dumps(agent_trace or []),
                action_rec,
            ),
        )
        assessment_id = str(cur.fetchone()["id"])

    narrative_fraud_context = extract_narrative_fraud_context(narrative)

    return {
        "assessment_id": assessment_id,
        "domain": domain,
        "site_online": site_online,
        "capture_failure_reason": zone_b["capture_failure_reason"],
        "website_risk_pct": website_risk_pct,
        "payment_risk_pct": payment_risk_pct,
        "risk_level": risk_level,
        "ai_website_type": website_type,
        "ai_fraud_type": fraud_type,
        "ai_confidence": confidence,
        "narrative_fraud_context": narrative_fraud_context,
        "agent_trace": agent_trace or [],
        "action_recommended": action_rec,
        "website_flags_count": len(web_triggered),
        "payment_flags_count": len(pay_triggered),
    }