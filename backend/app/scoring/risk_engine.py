import re
import json
import yaml
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional

from backend.app.agents.correlator import correlate_infrastructure_and_redirects
from backend.app.agents.local_ai import (
    assess_complaint_semantics_with_ollama,
    classify_with_local_ollama,
)
from backend.app.agents.platforms import (
    is_non_correlatable_domain,
    is_official_government_domain,
    is_social_platform_domain,
)
from backend.app.scoring.payment_intel import (
    MERCHANT_VPA_PREFIXES,
    RECOGNISED_PAYMENT_GATEWAYS,
    _apex_host,
    extract_payment_intelligence,
)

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

DYNAMIC_DNS_SUFFIXES = (
    ".duckdns.org", ".ddns.net", ".no-ip.com", ".no-ip.org", ".noip.com",
    ".hopto.org", ".zapto.org", ".servehttp.com", ".dynu.net", ".freedns.afraid.org",
)

FREE_HOSTING_SUFFIXES = DYNAMIC_DNS_SUFFIXES + (
    ".pages.dev", ".weebly.com", ".blogspot.com", ".sites.google.com",
    ".firebaseapp.com", ".web.app", ".wixsite.com", ".netlify.app",
    ".vercel.app", ".github.io", ".herokuapp.com",
    ".workers.dev", ".godaddysites.com", ".myshopify.com",
    ".framer.app", ".gitbook.io",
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
    "update", "loan", "casino", "bet", "task", "refund", "trade",
    "crypto", "support", "desk", "bill-pay", "pay", "auth", "account",
    "claim", "reward", "bonus", "wallet", "subsidy", "grant",
)

VICTIM_LOSS_PATTERNS = [
    r"\bdebited\b", r"\bdeducted\b", r"\bcheated\b", r"\bstole\b", r"\bstolen\b", r"\bscam(?:med)?\b",
    r"\bfraud\b", r"\bdefraud(?:ed|ing)?\b", r"\bdrain(?:ed|ing)?\b", r"\bswintl(?:ed|ing)\b|\bswindl(?:ed|ing)\b",
    r"\bduped\b", r"\bsiphon(?:ed|ing)?\b", r"\brobbed\b", r"\bthreatened\b", r"\bdigital\s+arrest\b",
    r"\bextort", r"\bblackmail", r"\bvanished\b", r"\bblocked\s+access\b",
    r"\bwithdrawal\s+(?:blocked|locked|frozen)\b", r"\blocked\s+withdrawal\b",
    r"\botp\s+(?:shared|entered|stolen|took|theft)\b", r"\breturn\s+varala\b",
    r"\bnever\s+(?:shipped|delivered|received|refunded)\b", r"\bpay\s+pann", r"\bblock\s+pann",
    r"\bkattinen\b", r"\bcard\s+details\b", r"\bkyc\s+expired\b", r"\baccount\s+blocked\b",
    r"\bhold\s+aagiduchu\b", r"\bpay\s+panna\b", r"\bkatta\s+sonnanga\b",
    r"\bupi\s+anupinen\b", r"\bkaasu\s+pochu\b", r"\bpochu\b", r"\bpochudhu\b", r"\bemath",
    r"\bpanam\s+(?:pochu|kuduthen|anupinen|pochi)\b", r"\bematri\b",
    r"போய்விட்டது", r"கழிந்தது", r"கழிக்கப்பட்டது", r"பறிபோனது", r"நஷ்டம்",
    r"ஏமாற்றி", r"ஏமாற்ற", r"மோசடி", r"இழந்தேன்", r"அனுப்பினேன்",
]

ADVISORY_AWARENESS_PATTERNS = [
    r"\b(?:awareness|advisory|guideline|guidelines|public\s+notice|cyber\s+hygiene|scam\s+alert|educational)\b",
    r"\bnever\s+(?:ask|share|disclose|click)\b",
    r"\bdo\s+not\s+share\b",
    r"\bdid\s+not\s+(?:click|pay|send|share)\b",
    r"விழிப்புணர்வு",
    r"கேட்காது",
    r"பகிர\s*வேண்டாம்",
    r"வழிகாட்டுதல்",
]

def load_rules(rules_path: Optional[Path | str] = None) -> Dict[str, Any]:
    target = Path(rules_path) if rules_path is not None else RULES_PATH
    with open(target, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def _has_any_pattern(text: str, patterns: List[str]) -> bool:
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)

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
    if is_official_government_domain(d_low):
        return True
    if any(d_low != sfx.lstrip(".") and d_low.endswith(sfx) for sfx in TRUSTED_GOV_SUFFIXES):
        return True
    return any(d_low == td or d_low.endswith("." + td) for td in TRUSTED_OFFICIAL_DOMAINS)

_FRAUD_THEME_RULES: List[Tuple[List[str], Tuple[str, str, float]]] = [
    ([r"\bapk\b", r"\bdownload\s+app\b", r"\binstall\s+apk\b", r"\bmalware\b", r"\btrojan\b"], ("Malware/APK-distribution website", "Malware/APK-distribution website", 0.92)),
    ([r"\bsextort", r"\bmorphed\b", r"\bnude\b", r"\bblackmail"], ("Other cyber-fraud website", "Other cyber-fraud website", 0.90)),
    ([r"\bdigital\s+arrest\b", r"\bcbi\b", r"\btrai\b", r"\benforcement\s+directorate\b", r"\bcustoms\s+parcel\b", r"\bpolice\s+impersonat", r"போலீஸ்"], ("Fake government website", "Impersonation/brand-abuse website", 0.91)),
    ([r"\bvendor\s+invoice\b", r"\bimpersonated\s+(?:our\s+)?(?:director|ceo|md|boss|manager)\b", r"\burgent\s+wire\b"], ("Impersonation/brand-abuse website", "Impersonation/brand-abuse website", 0.90)),
    ([r"\bbetting\b", r"\bgambling\b", r"\bcasino\b", r"\brummy\b", r"\baviator\b", r"\bsportsbook\b"], ("Illegal gambling/betting/gaming website", "Illegal gambling/betting/gaming website", 0.92)),
    ([r"\bjob\b", r"\btask\b", r"\bpart[-\s]?time\b", r"\bwork\s+from\s+home\b", r"\bwfh\b", r"\bprepaid\b", r"\bvip\s+upgrade\b", r"\breview\s+(?:task|mission)\b", r"\brecruitment\b", r"\bvelai\b", r"வேலை"], ("Fake job/recruitment website", "Fake job/recruitment website", 0.92)),
    ([r"\bloan\b", r"\bpersonal\s+credit\b", r"\binstant\s+credit\b", r"\binstant\s+loan\b", r"\bkadan\b", r"கடன்(?!\s*(?:கார்டு|அட்டை|card))"], ("Fake loan website", "Fake loan website", 0.91)),
    ([r"\bcrypto\b", r"\busdt\b", r"\bbitcoin\b", r"\btrading\b", r"\bstock\b", r"\bipo\b", r"\bguaranteed\s+returns\b", r"\bforex\b", r"பங்கு"], ("Fake investment/trading website", "Cryptocurrency/virtual-asset scam website", 0.92)),
    # Check customer-care/refund before courier so support-refund scams map accurately
    ([r"\brefund\b", r"\bcustomer[-\s]?care\b", r"\bhelpline\b", r"\bsupport\s+desk\b", r"\btoll[-\s]?free\b"], ("Fake customer-care/support website", "Fake customer-care/support website", 0.90)),
    ([r"\bcourier\b", r"\bdelivery\b", r"\bparcel\b", r"\bconsignment\b", r"\btracking\b", r"கூரியர்"], ("Fake courier/delivery website", "Fake courier/delivery website", 0.90)),
    ([r"\beb\s+bill\b", r"\belectricity\b", r"\bwater\s+bill\b", r"\bgas\s+connection\b", r"\bparivahan\b", r"\bchallan\b", r"\baadhaar\b", r"\bepfo\b", r"\bsubsidy\b", r"மின்சார", r"அரசு", r"ஓய்வூதிய", r"உதவித்தொகை", r"ரேஷன்"], ("Fake government website", "Phishing website", 0.89)),
    ([r"\bhotel\b", r"\bflight\b", r"\bticket\b", r"\bbooking\b", r"\bvisa\b", r"\btravel\b"], ("Fake hotel/travel/ticket-booking website", "Fake hotel/travel/ticket-booking website", 0.89)),
    ([r"\bmatrimony\b", r"\bdating\b", r"\bshaadi\b"], ("Fake matrimony/dating scam website", "Fake matrimony/dating scam website", 0.89)),
    ([r"\blottery\b", r"\bprize\b", r"\blucky\s+draw\b", r"\bjackpot\b", r"பரிசு"], ("Lottery/prize/reward scam website", "Lottery/prize/reward scam website", 0.90)),
    ([r"\bdonat", r"\bcharit", r"\brelief\s+fund\b", r"\bcrowdfund", r"\btemple\s+(?:trust|fund)\b"], ("Charity/donation scam website", "Charity/donation scam website", 0.89)),
    ([r"\btech\s+support\b", r"\bremote\s+access\b", r"\banydesk\b", r"\bteamviewer\b", r"\bvirus\s+alert\b"], ("Tech-support scam website", "Tech-support scam website", 0.90)),
    ([r"\be[-\s]?commerce\b", r"\bshopping\b", r"\bdiscount", r"\bcheckout\b", r"\bnever\s+(?:shipped|delivered)\b", r"\biphone\b", r"\border\s+(?:confirm|placed|pannen)\b", r"\.shop\b", r"ஐபோன்"], ("Fake e-commerce/shopping website", "Fake e-commerce/shopping website", 0.90)),
    ([r"\bkyc\b", r"\bnetbanking\b", r"\bsign[-\s]?in\b", r"\botp\b", r"\bcredit\s+card\b", r"\bdebit\s+card\b", r"\bbank\b", r"வங்கி"], ("Fake banking/financial website", "Phishing website", 0.92)),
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

def _llm_classify_fallback_with_meta(domain: str, narrative: str, page_title: str, visible_text: str) -> Dict[str, Any]:
    return classify_with_local_ollama(
        domain=domain,
        narrative=narrative,
        page_title=page_title,
        visible_text=visible_text,
        valid_categories=VALID_21_CATEGORIES,
    )

def _llm_classify_fallback(domain: str, narrative: str, page_title: str, visible_text: str) -> Tuple[str, str, float]:
    res = _llm_classify_fallback_with_meta(domain, narrative, page_title, visible_text)
    return (res["website_type"], res["fraud_type"], res["confidence"])

def classify_fraud_type_with_metadata(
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
    has_corroborating_evidence: bool = True,
    use_llm: bool = True,
) -> Dict[str, Any]:
    if is_benign:
        return {
            "website_type": "Benign/legitimate website",
            "fraud_type": "Benign/legitimate website",
            "confidence": 0.98,
            "ai_used": False,
            "ai_fallback_used": False,
            "ai_uncertainty": "low",
            "ai_uncertainty_reason": "",
        }

    # Trusted official bank/government domains must never inherit a phishing verdict from victim narrative keywords
    if is_trusted_official_domain(domain) and not is_lookalike and blacklist_status not in ("Confirmed Blacklisted", "Reported"):
        return {
            "website_type": "Benign/legitimate website",
            "fraud_type": "Benign/legitimate website",
            "confidence": 0.97,
            "ai_used": False,
            "ai_fallback_used": False,
            "ai_uncertainty": "low",
            "ai_uncertainty_reason": "",
        }

    has_victim_loss = _has_any_pattern(narrative, VICTIM_LOSS_PATTERNS)

    # Protect established clean domains when telemetry is low-risk and narrative shows normal non-fraud usage
    if (
        is_established_clean
        and website_risk_pct < 20.0
        and payment_risk_pct < 20.0
        and not is_lookalike
        and blacklist_status in ("Not Found", "Unknown")
        and not has_victim_loss
    ):
        return {
            "website_type": "Benign/legitimate website",
            "fraud_type": "Benign/legitimate website",
            "confidence": 0.94,
            "ai_used": False,
            "ai_fallback_used": False,
            "ai_uncertainty": "low",
            "ai_uncertainty_reason": "",
        }

    # Critical rule: a blacklist match alone must never establish that a domain is fraudulent
    if blacklist_status in ("Confirmed Blacklisted", "Reported", "Suspected") and not has_corroborating_evidence and not has_victim_loss:
        return {
            "website_type": "Suspicious website - category undetermined",
            "fraud_type": "Suspicious website - category undetermined",
            "confidence": 0.45,
            "ai_used": False,
            "ai_fallback_used": False,
            "ai_uncertainty": "high",
            "ai_uncertainty_reason": "Blacklist match alone cannot establish fraud without corroborating technical, content, or payment evidence.",
        }

    clean_narr = _sanitize_narrative_for_classification(narrative)
    text = f"{domain} {page_title} {clean_narr} {visible_text[:400]}".lower()

    for patterns, verdict in _FRAUD_THEME_RULES:
        if _has_any_pattern(text, patterns):
            return {
                "website_type": verdict[0],
                "fraud_type": verdict[1],
                "confidence": verdict[2],
                "ai_used": False,
                "ai_fallback_used": False,
                "ai_uncertainty": "low" if verdict[2] >= 0.85 else "medium",
                "ai_uncertainty_reason": "",
            }

    zero_signal_clean = (
        website_risk_pct == 0.0
        and payment_risk_pct == 0.0
        and not is_lookalike
        and blacklist_status in ("Not Found", "Unknown")
        and not has_corroborating_evidence
        and not has_victim_loss
    )

    if not use_llm:
        if zero_signal_clean:
            return {
                "website_type": "Benign/legitimate website",
                "fraud_type": "Benign/legitimate website",
                "confidence": 0.55,
                "ai_used": False,
                "ai_fallback_used": True,
                "ai_uncertainty": "high",
                "ai_uncertainty_reason": "No technical, payment, or victim-loss risk signals observed; local Ollama skipped.",
            }
        return {
            "website_type": "Suspicious website - category undetermined",
            "fraud_type": "Suspicious website - category undetermined",
            "confidence": 0.55,
            "ai_used": False,
            "ai_fallback_used": True,
            "ai_uncertainty": "high",
            "ai_uncertainty_reason": "Local Ollama skipped (use_llm=False); rule-based undetermined baseline used.",
        }

    ai_res = _llm_classify_fallback_with_meta(domain, narrative, page_title, visible_text)
    if ai_res.get("ai_fallback_used") and ai_res.get("website_type") == "Suspicious website - category undetermined" and zero_signal_clean:
        return {
            "website_type": "Benign/legitimate website",
            "fraud_type": "Benign/legitimate website",
            "confidence": 0.55,
            "ai_used": False,
            "ai_fallback_used": True,
            "ai_uncertainty": "high",
            "ai_uncertainty_reason": "No technical, payment, or victim-loss risk signals observed and local AI fallback triggered.",
        }
    return {
        "website_type": ai_res["website_type"],
        "fraud_type": ai_res["fraud_type"],
        "confidence": ai_res["confidence"],
        "ai_used": ai_res["ai_used"],
        "ai_fallback_used": ai_res["ai_fallback_used"],
        "ai_uncertainty": ai_res["uncertainty"],
        "ai_uncertainty_reason": ai_res["uncertainty_reason"],
    }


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
    has_corroborating_evidence: bool = True,
    use_llm: bool = True,
) -> Tuple[str, str, float]:
    res = classify_fraud_type_with_metadata(
        domain=domain,
        narrative=narrative,
        page_title=page_title,
        visible_text=visible_text,
        is_benign=is_benign,
        is_established_clean=is_established_clean,
        website_risk_pct=website_risk_pct,
        payment_risk_pct=payment_risk_pct,
        is_lookalike=is_lookalike,
        blacklist_status=blacklist_status,
        has_corroborating_evidence=has_corroborating_evidence,
        use_llm=use_llm,
    )
    return (res["website_type"], res["fraud_type"], res["confidence"])

def compute_correlation_signals(conn, indicator_id: str, dom_intel: Dict[str, Any]) -> Dict[str, Any]:
    """Query PostgreSQL for shared hosting IP clusters, repeat payment handles, prior takedowns, and flagged mule links."""
    shared_ip_count = 0
    shared_payment_contact = False
    multi_upi_same_complaint = False
    flagged_mule_links: List[str] = []
    linked_complaint_count = 0
    prior_takedown_or_block = False
    prior_payment_identifiers: List[str] = []
    if is_non_correlatable_domain(dom_intel.get("_domain_name")):
        return {
            "shared_ip_count": 0,
            "shared_payment_contact": False,
            "linked_complaint_count": 0,
            "multi_upi_same_complaint": False,
            "flagged_mule_links": [],
            "prior_takedown_or_block": False,
            "prior_payment_identifiers": [],
            "shared_nameserver_domains": [],
            "shared_ssl_domains": [],
            "redirect_related_domains": [],
        }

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

            cur.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM risk_assessments ra
                    JOIN evidence_vault e ON e.id = ra.evidence_id
                    WHERE e.domain_intel->>'ip' = %s
                      AND ra.indicator_id != %s
                      AND (
                          ra.action_recommended = 'Block'
                          OR ra.nodal_approval_status = 'Approved'
                      )
                ) AS has_prior_action
                """,
                (ip_val, indicator_id),
            )
            row_prior = cur.fetchone()
            prior_takedown_or_block = bool(row_prior and row_prior.get("has_prior_action"))

        cur.execute("SELECT complaint_id, normalized_value FROM indicators WHERE id = %s", (indicator_id,))
        c_row = cur.fetchone()
        if c_row:
            cid = c_row["complaint_id"]
            dom_norm = c_row.get("normalized_value")
            cur.execute(
                """
                SELECT COUNT(DISTINCT i2.complaint_id) AS linked_complaints
                FROM indicators i1
                JOIN indicators i2 ON LOWER(i1.normalized_value) = LOWER(i2.normalized_value)
                WHERE i1.complaint_id = %s AND i1.indicator_type IN ('upi_id', 'phone', 'bank_acc')
                GROUP BY LOWER(i1.normalized_value)
                ORDER BY linked_complaints DESC LIMIT 1
                """,
                (cid,),
            )
            sc = cur.fetchone()
            linked_complaint_count = sc["linked_complaints"] if sc else 0
            shared_payment_contact = linked_complaint_count >= 2

            cur.execute(
                "SELECT COUNT(DISTINCT LOWER(normalized_value)) AS cnt FROM indicators WHERE complaint_id = %s AND indicator_type = 'upi_id'",
                (cid,),
            )
            row_upi = cur.fetchone()
            multi_upi_same_complaint = bool(row_upi and row_upi["cnt"] >= 2)

            cur.execute(
                """
                SELECT DISTINCT t.receiver_account
                FROM transactions t
                WHERE t.complaint_id = %s AND t.flagged_for_investigation = TRUE
                """,
                (cid,),
            )
            flagged_mule_links = [r["receiver_account"] for r in cur.fetchall()]

            if dom_norm:
                cur.execute(
                    """
                    SELECT DISTINCT i2.normalized_value
                    FROM indicators i_dom
                    JOIN indicators i2 ON i2.complaint_id = i_dom.complaint_id
                    WHERE LOWER(i_dom.normalized_value) = LOWER(%s)
                      AND i_dom.complaint_id != %s
                      AND i2.indicator_type IN ('upi_id', 'bank_acc')
                    """,
                    (dom_norm, cid),
                )
                prior_payment_identifiers = [r["normalized_value"] for r in cur.fetchall()]

                if not prior_takedown_or_block:
                    cur.execute(
                        """
                        SELECT EXISTS (
                            SELECT 1 FROM domain_monitor_snapshots
                            WHERE LOWER(domain) = LOWER(%s) AND alert_type = 'TAKEDOWN'
                        ) AS has_td
                        """,
                        (dom_norm,),
                    )
                    td_row = cur.fetchone()
                    prior_takedown_or_block = bool(td_row and td_row.get("has_td"))

    infra_corr = {}
    if c_row_dom := dom_intel.get("_domain_name"):
        infra_corr = correlate_infrastructure_and_redirects(conn, c_row_dom, dom_intel)

    return {
        "shared_ip_count": max(shared_ip_count, len(infra_corr.get("shared_ip_domains") or []) + (1 if infra_corr.get("shared_ip_domains") else 0)),
        "shared_payment_contact": shared_payment_contact,
        "linked_complaint_count": linked_complaint_count,
        "multi_upi_same_complaint": multi_upi_same_complaint,
        "flagged_mule_links": flagged_mule_links,
        "prior_takedown_or_block": prior_takedown_or_block,
        "prior_payment_identifiers": prior_payment_identifiers,
        "shared_nameserver_domains": infra_corr.get("shared_nameserver_domains") or [],
        "shared_ssl_domains": infra_corr.get("shared_ssl_domains") or [],
        "redirect_related_domains": infra_corr.get("redirect_related_domains") or [],
    }


def _make_flag(
    rule: Dict[str, Any],
    category: str,
    reason: str,
    evidence: List[str],
    finding_status: str = "confirmed",
) -> Dict[str, Any]:
    return {
        "rule_id": rule["id"],
        "category": category,
        "label": rule["label"],
        "weight": float(rule["weight"]),
        "finding_status": finding_status,  # "confirmed" | "suspected"
        "reason": reason,
        "evidence": list(dict.fromkeys(str(e) for e in evidence if e)),
        "officer_confirmed": None,
    }


def score_website_risk(
    domain: str,
    narrative: str,
    correlation_status: str,
    blacklist_status: str,
    is_lookalike: bool,
    zone_b: Dict[str, Any],
    corr_sig: Dict[str, Any],
    rules: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate configurable weighted website rules with evidence links, deduplication, and confirmed/suspected separation."""
    cfg = rules or load_rules()
    d_low = domain.lower().removeprefix("www.")
    site_online = bool(zone_b.get("site_online"))
    dom_intel = zone_b.get("domain_intel") or {}
    elems = zone_b.get("detected_elements") or {}
    is_benign = correlation_status == "Whitelisted or Benign"

    age = dom_intel.get("domain_age_days")
    creation_date = dom_intel.get("creation_date")
    matched_dyn_dns_sfx = next((sfx for sfx in DYNAMIC_DNS_SUFFIXES if d_low.endswith(sfx)), None)
    matched_free_host_sfx = next((sfx for sfx in FREE_HOSTING_SUFFIXES if d_low.endswith(sfx)), None)
    is_dyn_dns = matched_dyn_dns_sfx is not None
    is_free_host = matched_free_host_sfx is not None
    is_trusted_official = is_trusted_official_domain(d_low)
    is_risky_tld = any(d_low.endswith(tld) for tld in RISKY_TLDS)
    has_lure_token = any(tok in d_low for tok in LURE_HOST_TOKENS)
    has_victim_loss = _has_any_pattern(narrative, VICTIM_LOSS_PATTERNS)

    page_title = zone_b.get("page_title") or ""
    visible_text = zone_b.get("visible_text") or ""
    href_urls = elems.get("href_urls") or []
    page_blob_low = f"{page_title} {visible_text} {' '.join(str(u) for u in href_urls)}".lower()
    govt_impersonation_signal = bool(
        re.search(
            r"\b(?:government\s+(?:app|portal|website)|national\s+informatics\s+centre|\bnic\b|rto\b|parivahan|mparivahan|e-?challan|aadhaar|uidai|epfo|income\s+tax|cyber\s*crime|tn\s*police)\b",
            f"{d_low} {page_blob_low} {narrative}".lower(),
        )
    )
    apk_download_detected = bool(
        site_online
        and (
            re.search(r"(?:\bdownload\s+apk\b|\binstall\s+apk\b|\.apk\b|\bandroid\s+package\b)", page_blob_low)
            or any(".apk" in str(u).lower() for u in href_urls)
        )
    )

    is_established_clean = (not is_free_host) and (
        (is_trusted_official and not is_lookalike and blacklist_status not in ("Confirmed Blacklisted", "Reported"))
        or (age is not None and age >= 1095 and not has_victim_loss)
    )

    shared_ip_count = int(corr_sig.get("shared_ip_count") or 0)
    shared_payment_contact = bool(corr_sig.get("shared_payment_contact"))
    prior_takedown_or_block = bool(corr_sig.get("prior_takedown_or_block"))

    rchain = zone_b.get("redirect_chain") or []
    orig_host = _apex_host(zone_b.get("original_url"))
    final_host = _apex_host(zone_b.get("final_url"))
    is_cross_domain_redirect = bool(orig_host and final_host and orig_host != final_host)
    has_suspicious_redirect = is_cross_domain_redirect or len(rchain) >= 3

    orig_url = (zone_b.get("original_url") or "").lower()
    final_url = (zone_b.get("final_url") or "").lower()
    is_insecure_http = (
        orig_url.startswith("http://")
        and not final_url.startswith("https://")
        and not is_established_clean
        and not is_benign
    )

    triggered: List[Dict[str, Any]] = []
    seen_rule_ids: set[str] = set()
    applicable_weight = 0.0
    confirmed_weight = 0.0
    suspected_weight = 0.0
    applicable_count = 0

    for rule in cfg.get("website_red_flags", []):
        rid = rule["id"]
        if rid in seen_rule_ids:
            continue
        seen_rule_ids.add(rid)

        cat = rule.get("category", "Domain")
        w = float(rule["weight"])
        if cat == "Content" and not site_online:
            continue

        applicable_count += 1
        applicable_weight += w
        reason: Optional[str] = None
        evidence: List[str] = []
        finding_status = "confirmed"

        if rid == "DOM_01" and not is_benign and not is_established_clean:
            # Trigger "recently registered" ONLY when a real registration age/date exists (never when masked/missing)
            if age is not None and age < 90:
                finding_status = "confirmed" if age < 30 else "suspected"
                reason = f"Newly registered domain ({age} days old)."
                evidence = [f"domain_age_days={age}"] + ([f"creation_date={creation_date}"] if creation_date else [])
        elif rid == "DOM_02" and not is_benign and not is_established_clean and any(
            k in (dom_intel.get("registrar") or "").lower() for k in ["privacy", "redacted", "proxy"]
        ):
            finding_status = "suspected"
            reason = "WHOIS registrar details are privacy-protected."
            evidence = [f"registrar={dom_intel.get('registrar')}"]
        elif rid == "DOM_03" and not is_benign and not is_established_clean and (
            is_lookalike or has_lure_token or (is_risky_tld and has_victim_loss)
        ):
            if is_lookalike:
                reason = f"Domain '{domain}' exhibits typosquatting/brand look-alike similarity."
                evidence = [f"lookalike_domain={domain}"]
            else:
                reason = f"Hostname '{domain}' uses deceptive lure keywords or high-risk scam TLD."
                evidence = [f"domain={domain}"]
        elif rid == "DOM_04" and shared_ip_count >= 2 and not is_benign and not is_established_clean:
            reason = f"Hosting IP {dom_intel.get('ip')} is shared across {shared_ip_count} reported domains."
            evidence = [f"ip={dom_intel.get('ip')}", f"shared_ip_count={shared_ip_count}"]
        elif rid == "DOM_05" and not is_benign and not is_established_clean and (
            is_insecure_http
            or dom_intel.get("ssl_is_valid") is False
            or ("let's encrypt" in (dom_intel.get("ssl_issuer") or "").lower() and age is not None and age < 90)
            or ("let's encrypt" in (dom_intel.get("ssl_issuer") or "").lower() and (is_free_host or is_dyn_dns))
        ):
            if dom_intel.get("ssl_is_valid") is False:
                err_txt = dom_intel.get("ssl_verification_error") or "Certificate validation failed"
                reason = f"HTTPS certificate validation failed ({err_txt}) on target domain."
                evidence = [
                    f"ssl_issuer={dom_intel.get('ssl_issuer')}",
                    f"ssl_subject={dom_intel.get('ssl_subject')}",
                    "ssl_is_valid=False",
                    f"ssl_error={err_txt}",
                ]
            else:
                reason = "Unencrypted HTTP transport or short-lived DV SSL on newly registered/unverified domain."
                evidence = [f"ssl_issuer={dom_intel.get('ssl_issuer')}", f"insecure_http={is_insecure_http}"]
        elif rid == "DOM_06" and not is_benign and not is_established_clean and (is_dyn_dns or is_free_host):
            host_kind = "free dynamic DNS service" if is_dyn_dns else "free subdomain hosting platform"
            reason = f"Domain '{d_low}' uses a {host_kind} ({matched_free_host_sfx}), masking underlying operator ownership."
            evidence = [
                f"{'dynamic_dns_suffix' if is_dyn_dns else 'free_hosting_suffix'}={matched_free_host_sfx}",
                f"domain={d_low}",
            ]
        elif rid == "CNT_01" and not is_benign and not is_established_clean and (
            elems.get("suspicious_claims")
            or (govt_impersonation_signal and (is_lookalike or is_dyn_dns or is_free_host or is_risky_tld or has_victim_loss))
            or (has_victim_loss and (has_lure_token or is_free_host or is_risky_tld))
        ):
            reason = "Deceptive institutional claims or victim-reported impersonation on unverified domain."
            evidence = [
                f"suspicious_claims={bool(elems.get('suspicious_claims'))}",
                f"govt_impersonation_signal={govt_impersonation_signal}",
                f"victim_loss_narrative={has_victim_loss}",
            ]
        elif rid == "CNT_02" and not is_benign and not is_established_clean and (
            elems.get("suspicious_claims") or has_victim_loss
        ):
            reason = "Urgency/coercion or financial loss pattern corroborated by NCRP complaint."
            evidence = [f"suspicious_claims={bool(elems.get('suspicious_claims'))}", f"victim_loss_narrative={has_victim_loss}"]
        elif rid == "CNT_03" and elems.get("login_form") and not is_benign and not is_established_clean:
            reason = "Credential/password collection form detected on unverified domain."
            evidence = ["login_form=True"]
        elif rid == "CNT_04" and has_suspicious_redirect and not is_benign and not is_established_clean:
            reason = f"Suspicious URL redirection observed ({len(rchain)} hops)."
            evidence = [f"redirect_hops={len(rchain)}", f"final_url={zone_b.get('final_url')}"]
        elif rid == "CNT_05" and apk_download_detected and not is_benign and not is_established_clean:
            reason = "Live page promotes direct APK / executable installation on an unverified domain."
            evidence = ["apk_download_detected=True", f"page_title={page_title}"]
        elif rid == "COR_01" and blacklist_status in ("Confirmed Blacklisted", "Reported", "Suspected"):
            finding_status = "confirmed" if blacklist_status == "Confirmed Blacklisted" else "suspected"
            reason = f"Matched configured threat intelligence source with status '{blacklist_status}' (corroborating evidence still required)."
            evidence = [f"blacklist_status={blacklist_status}"]
        elif rid == "COR_02" and (correlation_status == "Previously Reported" or int(corr_sig.get("prior_hits") or 0) > 0) and not is_benign and not is_established_clean:
            reason = "Indicator appears in prior NCRP complaint history."
            evidence = [f"correlation_status={correlation_status}"]
        elif rid == "COR_03" and prior_takedown_or_block and not is_benign and not is_established_clean:
            reason = "Prior takedown/blocking action recorded on this domain or shared hosting infrastructure."
            evidence = [f"ip={dom_intel.get('ip')}", "prior_takedown_or_block=True"]
        elif rid == "COR_04" and shared_payment_contact and not is_benign and not is_established_clean:
            reason = "Complaint shares a repeated UPI/phone/account identifier seen across multiple complaints."
            evidence = [f"linked_complaint_count={corr_sig.get('linked_complaint_count', 0)}"]

        if reason:
            if finding_status == "confirmed":
                confirmed_weight += w
            else:
                suspected_weight += w
            triggered.append(_make_flag(rule, cat, reason, evidence, finding_status=finding_status))

    confirmed_flags = [f for f in triggered if f["finding_status"] == "confirmed"]
    suspected_flags = [f for f in triggered if f["finding_status"] == "suspected"]
    confirmed_pct = round((confirmed_weight / applicable_weight) * 100, 2) if applicable_weight > 0 else 0.0
    suspected_pct = round((suspected_weight / applicable_weight) * 100, 2) if applicable_weight > 0 else 0.0

    return {
        "flags": triggered,
        "confirmed_flags": confirmed_flags,
        "suspected_flags": suspected_flags,
        "applicable_rules_count": applicable_count,
        "triggered_rules_count": len(triggered),
        "confirmed_flags_count": len(confirmed_flags),
        "suspected_flags_count": len(suspected_flags),
        "applicable_weight": round(applicable_weight, 2),
        "confirmed_weight": round(confirmed_weight, 2),
        "suspected_weight": round(suspected_weight, 2),
        "website_risk_pct": confirmed_pct,
        "confirmed_website_risk_pct": confirmed_pct,
        "suspected_website_risk_pct": suspected_pct,
        "is_benign": is_benign,
        "is_established_clean": is_established_clean,
        "is_dyn_dns": is_dyn_dns,
        "is_free_host": is_free_host,
        "is_risky_tld": is_risky_tld,
        "has_lure_token": has_lure_token,
        "has_victim_loss": has_victim_loss,
        "has_suspicious_redirect": has_suspicious_redirect,
        "govt_impersonation_signal": govt_impersonation_signal,
        "apk_download_detected": apk_download_detected,
    }


def score_payment_risk(
    domain: str,
    narrative: str,
    zone_b: Dict[str, Any],
    is_benign: bool = False,
    is_established_clean: bool = False,
    is_lookalike: bool = False,
    blacklist_status: str = "Not Found",
    corr_sig: Optional[Dict[str, Any]] = None,
    has_suspicious_redirect: bool = False,
    rules: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Evaluate configurable weighted payment rules with:
    - Strict rule deduplication
    - Evidence linkage and per-flag explanations
    - Confirmed vs suspected separation (unknown info never counted as confirmed suspicious)
    - Accurate applicable vs triggered rule counts
    """
    cfg = rules or load_rules()
    corr_sig = corr_sig or {}
    d_low = _apex_host(domain)
    site_online = bool(zone_b.get("site_online"))
    elems = zone_b.get("detected_elements") or {}
    decoded_qrs = zone_b.get("decoded_qr_payloads") or elems.get("decoded_qr_payloads") or []
    visible_text = zone_b.get("visible_text") or ""
    page_title = zone_b.get("page_title") or ""
    html_content = zone_b.get("html_content") or ""

    # Always derive unified payment intelligence unless an explicit prebuilt payment_signals override lacks raw text/QRs
    pay = extract_payment_intelligence(
        domain=d_low,
        visible_text=visible_text,
        elems=elems,
        decoded_qrs=decoded_qrs,
        html_content=html_content,
        narrative=narrative or "",
        original_url=zone_b.get("original_url"),
        final_url=zone_b.get("final_url"),
        redirect_chain=zone_b.get("redirect_chain"),
        prior_payment_identifiers=corr_sig.get("prior_payment_identifiers"),
        flagged_mule_links=corr_sig.get("flagged_mule_links"),
    )

    # Respect explicit upstream payment_signals fields when caller supplied synthetic test overrides (e.g. modes/gateway)
    raw_pay = zone_b.get("payment_signals") or {}
    if raw_pay.get("modes") and not pay["modes"]:
        pay["modes"] = list(dict.fromkeys(raw_pay["modes"]))
        pay["has_payment_context"] = True
    if raw_pay.get("gateway") and pay["gateway"] == "Not Identified":
        gw_raw = raw_pay["gateway"]
        if gw_raw in ("Unknown", "Requires Verification", "Unidentified Custom Checkout"):
            pay["gateway"] = "Unknown"
            pay["gateway_status"] = "Requires Verification"
            pay["has_payment_context"] = True
        elif gw_raw != "Not Identified":
            pay["gateway"] = gw_raw
            pay["gateway_status"] = "Recognised"
            pay["has_payment_context"] = True
    if raw_pay.get("gateway_domain") and not pay["gateway_domain"]:
        pay["gateway_domain"] = raw_pay["gateway_domain"]

    identifiers = pay["identifiers"]
    upi_vpas = identifiers["upi_vpas"]
    bank_accounts = identifiers["bank_accounts"]
    ifsc_codes = identifiers["ifsc_codes"]
    crypto_addresses = identifiers["crypto_addresses"]
    payment_links = identifiers["payment_links"]
    card_inputs = identifiers["card_inputs"]

    page_qr_ids = pay.get("page_or_qr_identifiers") or {
        "upi_vpas": upi_vpas,
        "bank_accounts": bank_accounts,
        "ifsc_codes": ifsc_codes,
        "crypto_addresses": crypto_addresses,
        "payment_links": payment_links,
    }
    page_or_qr_vpas = page_qr_ids["upi_vpas"]
    page_or_qr_banks = page_qr_ids["bank_accounts"]
    page_or_qr_cryptos = page_qr_ids["crypto_addresses"]
    page_or_qr_payment_links = page_qr_ids["payment_links"]
    has_page_or_qr_payment_context = bool(pay.get("has_page_or_qr_payment_context", pay.get("has_payment_context")))
    has_checkout_interface = bool(pay.get("has_checkout_interface", elems.get("payment_page")))
    page_or_qr_personal_upi = bool(pay.get("page_or_qr_personal_upi", False))
    page_or_qr_has_crypto = bool(pay.get("page_or_qr_has_crypto", False))
    page_or_qr_gift_card = bool(pay.get("page_or_qr_gift_card", False))

    src_lookup: Dict[Tuple[str, str], str] = {
        (item["type"], str(item["value"]).lower()): "+".join(item["sources"])
        for item in (pay.get("labeled_indicators") or [])
    }

    def _ev_tag(ind_type: str, label_key: str, values: List[str], fmt_fn=None) -> List[str]:
        out = []
        for val in values:
            val_s = str(val)
            src = src_lookup.get((ind_type, val_s.lower()), "unknown")
            rendered = fmt_fn(val_s) if fmt_fn else val_s
            out.append(f"{label_key}={rendered} [source={src}]")
        return out

    qr_summary = pay["qr_summary"]
    has_payment_context = bool(pay["has_payment_context"])
    gateway_status = pay["gateway_status"]
    gateway_domain = pay["gateway_domain"]
    personal_upi = bool(pay["personal_upi"])
    personal_upi_conf = pay["personal_upi_confidence"]
    has_crypto = bool(pay["has_crypto"])
    gift_card = bool(pay["gift_card"])
    payment_qr_embedded = bool(pay["payment_qr_embedded"])
    external_payment_domains = pay["external_payment_domains"]
    redirect_payment_domains = pay["redirect_payment_domains"]
    flagged_mule_links = pay["flagged_mule_links"]
    beneficiary_names = pay["beneficiary_names"]
    repeated_identifier_changes = bool(pay["repeated_identifier_changes"])
    multi_upi_same_complaint = bool(corr_sig.get("multi_upi_same_complaint"))

    combined_claim_text = f"{d_low} {page_title} {visible_text} {narrative}".lower()
    page_and_domain_text = f"{d_low} {page_title} {visible_text}".lower()
    has_gambling_advisory = bool(
        re.search(
            r"\b(?:beware\s+of|avoid|stay\s+safe|warning|advisory|awareness|cyber\s+safety|report\s+(?:illegal|online)\s+(?:gambling|betting)|scam\s+alert)\b",
            page_and_domain_text,
        )
    )
    is_gambling = bool(
        not has_gambling_advisory
        and re.search(r"\b(?:casino|betting|gambling|rummy|aviator|sportsbook)\b", page_and_domain_text)
    )
    is_commercial_or_institutional = bool(
        re.search(
            r"\b(?:bank|kyc|government|gov|police|electricity|utility|eb\s+bill|courier|parcel|delivery|shopping|retail|store|e-?commerce|loan|credit|trading|investment|ticket|booking|visa|customs|clearance|trust|charity|donation|insurance|tax|subsidy|order|registration|activation|verification|fee|membership)\b",
            combined_claim_text,
        )
    )
    has_victim_loss = _has_any_pattern(narrative, VICTIM_LOSS_PATTERNS)

    verified_merchant_qr_vpas = {
        r["extracted_vpa"].lower()
        for r in qr_summary.get("records", [])
        if r.get("qr_type") == "UPI QR"
        and (r.get("upi_details") or {}).get("is_merchant_qr")
        and r.get("extracted_vpa")
    }
    brand_stem = d_low.split(".")[0].replace("-", "")
    mismatched_vpas = []
    for v in upi_vpas:
        v_low = v.lower()
        if v_low in verified_merchant_qr_vpas:
            continue
        local = v_low.split("@", 1)[0]
        if any(local.startswith(pfx) for pfx in MERCHANT_VPA_PREFIXES) and gateway_status == "Recognised":
            continue
        if not (brand_stem and len(brand_stem) >= 3 and brand_stem in local.replace(".", "").replace("_", "")):
            mismatched_vpas.append(v)

    # Standard multi-tenant hosted gateways are NOT domain mismatches unless brand/beneficiary itself mismatches
    standard_gw_hosts = tuple(
        gd for spec in RECOGNISED_PAYMENT_GATEWAYS.values() for gd in spec["domains"]
    )
    is_standard_gw_host = bool(
        gateway_domain and any(gateway_domain == gd or gateway_domain.endswith("." + gd) for gd in standard_gw_hosts)
    )

    triggered: List[Dict[str, Any]] = []
    seen_rule_ids: set[str] = set()
    applicable_weight = 0.0
    confirmed_weight = 0.0
    suspected_weight = 0.0
    applicable_count = 0

    if has_payment_context and not is_benign and not is_established_clean:
        for rule in cfg.get("payment_red_flags", []):
            rid = rule["id"]
            if rid in seen_rule_ids:
                continue
            seen_rule_ids.add(rid)

            w = float(rule["weight"])
            has_page_qr_artifacts = bool(
                decoded_qrs
                or page_or_qr_payment_links
                or page_or_qr_banks
                or page_or_qr_cryptos
                or page_or_qr_vpas
                or has_checkout_interface
            )
            if not site_online and not has_page_qr_artifacts and rid in ("PAY_06", "PAY_07", "PAY_08", "PAY_09", "PAY_10", "PAY_13", "PAY_16"):
                continue

            # Determine per-rule applicability cleanly, keeping page-based rules strictly on page/QR evidence
            is_applicable = False
            if rid in ("PAY_01", "PAY_11", "PAY_12", "PAY_14"):
                is_applicable = True
            elif rid == "PAY_02":
                is_applicable = bool(upi_vpas or bank_accounts or ifsc_codes or "UPI" in pay["modes"] or "Bank Transfer" in pay["modes"] or "IMPS/NEFT/RTGS" in pay["modes"])
            elif rid == "PAY_03":
                is_applicable = bool(upi_vpas or bank_accounts or flagged_mule_links or beneficiary_names)
            elif rid == "PAY_04":
                is_applicable = bool(upi_vpas)
            elif rid == "PAY_05":
                is_applicable = bool(upi_vpas or bank_accounts or crypto_addresses or multi_upi_same_complaint)
            elif rid == "PAY_06":
                is_applicable = bool(page_or_qr_payment_links or redirect_payment_domains or (has_page_or_qr_payment_context and has_suspicious_redirect))
            elif rid == "PAY_07":
                is_applicable = bool(has_checkout_interface or (site_online and gateway_status != "Not Identified"))
            elif rid == "PAY_08":
                is_applicable = bool(has_page_or_qr_payment_context or payment_qr_embedded)
            elif rid == "PAY_09":
                is_applicable = bool(gateway_domain and not is_standard_gw_host)
            elif rid == "PAY_10":
                is_applicable = bool(external_payment_domains or elems.get("form_actions") or elems.get("iframe_urls"))
            elif rid == "PAY_13":
                # Only applicable for payment QRs, or unreadable/unknown QRs when NOT backed by a recognised gateway
                is_applicable = bool(
                    payment_qr_embedded
                    or (
                        gateway_status != "Recognised"
                        and (qr_summary["unreadable_qr_count"] > 0 or qr_summary["unknown_qr_count"] > 0)
                        and (elems.get("payment_page") or re.search(r"\b(?:scan\s+(?:and|to)\s+pay|pay\s+via\s+qr)\b", page_and_domain_text))
                    )
                )
            elif rid == "PAY_15":
                is_applicable = bool(corr_sig.get("prior_payment_identifiers") is not None and (upi_vpas or bank_accounts or crypto_addresses))
            elif rid == "PAY_16":
                is_applicable = bool(
                    gateway_status != "Recognised"
                    and (
                        (site_online and has_page_or_qr_payment_context)
                        or decoded_qrs
                        or page_or_qr_banks
                        or page_or_qr_cryptos
                        or page_or_qr_vpas
                    )
                )

            if not is_applicable:
                continue

            applicable_count += 1
            applicable_weight += w
            reason: Optional[str] = None
            evidence: List[str] = []
            finding_status = "confirmed"

            if rid == "PAY_01" and (has_crypto or gift_card):
                reason = "Anonymous or hard-to-trace payment rail (cryptocurrency or gift card/voucher) requested."
                evidence = (
                    _ev_tag("crypto_address", "crypto_address", crypto_addresses)
                    + (["rail=Cryptocurrency"] if has_crypto else [])
                    + (["rail=Gift Cards/Vouchers"] if gift_card else [])
                )
            elif rid == "PAY_02":
                if personal_upi and (is_commercial_or_institutional or is_lookalike or has_victim_loss):
                    finding_status = "confirmed" if personal_upi_conf == "confirmed" else "suspected"
                    reason = "Commercial/institutional claim directs payment to a personal/unverified UPI handle."
                    evidence = list(pay["personal_upi_evidence"]) + _ev_tag("upi_vpa", "upi_vpa", upi_vpas)
                elif bank_accounts and is_commercial_or_institutional and gateway_status != "Recognised":
                    finding_status = "confirmed" if (is_lookalike or has_victim_loss or elems.get("suspicious_claims")) else "suspected"
                    reason = "Direct bank account transfer requested for commercial/institutional claim without verified merchant gateway."
                    evidence = (
                        _ev_tag("bank_account", "bank_account", bank_accounts, fmt_fn=lambda a: f"ACC_{a}")
                        + _ev_tag("ifsc", "ifsc", ifsc_codes)
                    )
            elif rid == "PAY_03":
                if flagged_mule_links:
                    reason = "Linked transaction points to an investigator-flagged mule receiver account."
                    evidence = [f"flagged_mule_account={m} [source=complaint_txn]" for m in flagged_mule_links]
                elif beneficiary_names and is_lookalike:
                    reason = "Payment beneficiary name belongs to an unrelated third party on a lookalike domain."
                    evidence = [f"beneficiary_name={bn} [source=qr]" for bn in beneficiary_names] + [f"domain={d_low}"]
            elif rid == "PAY_04" and mismatched_vpas and (is_lookalike or is_commercial_or_institutional or elems.get("suspicious_claims")):
                reason = "Extracted UPI VPA does not match the claimed business or domain identity."
                evidence = _ev_tag("upi_vpa", "upi_vpa", mismatched_vpas) + [f"claimed_domain={d_low}"]
            elif rid == "PAY_05":
                distinct_upis = len(upi_vpas) >= 2 or multi_upi_same_complaint
                distinct_banks = len(bank_accounts) >= 2
                distinct_crypto = len(crypto_addresses) >= 2
                if distinct_upis or distinct_banks or distinct_crypto:
                    reason = "Multiple distinct payment identifiers detected across the investigation."
                    evidence = (
                        _ev_tag("upi_vpa", "upi_vpa", upi_vpas)
                        + _ev_tag("bank_account", "bank_account", bank_accounts, fmt_fn=lambda a: f"ACC_{a}")
                        + _ev_tag("crypto_address", "crypto_address", crypto_addresses)
                    )
            elif rid == "PAY_06" and (redirect_payment_domains or (page_or_qr_payment_links and has_suspicious_redirect)):
                reason = "Page payment link or checkout redirects to an unrecognised external domain."
                evidence = [f"redirect_domain={d}" for d in redirect_payment_domains] + _ev_tag("payment_link", "payment_link", page_or_qr_payment_links[:3])
            elif rid == "PAY_07" and gateway_status in ("Unknown", "Requires Verification") and has_checkout_interface:
                # CRITICAL: Unknown gateway alone is NEVER counted as confirmed suspicious activity!
                if card_inputs and (is_lookalike or elems.get("login_form") or not (zone_b.get("final_url") or "").startswith("https://")):
                    finding_status = "confirmed"
                    reason = "Custom unrecognised page checkout collects card/credential details without a recognised payment gateway."
                    evidence = [f"card_inputs={len(card_inputs)} [source=page]", "gateway=Unknown"]
                else:
                    finding_status = "suspected"
                    reason = "Page payment gateway interface is unrecognised and requires verification (unknown is not treated as confirmed malicious)."
                    evidence = list(pay["gateway_evidence"]) or ["gateway=Unknown [source=page]"]
            elif rid == "PAY_08" and has_page_or_qr_payment_context and (
                blacklist_status in ("Confirmed Blacklisted", "Reported")
                or is_lookalike
                or is_gambling
            ):
                reason = "Unauthorised payment collection detected on a blacklisted, lookalike, or prohibited site."
                evidence = [
                    f"blacklist_status={blacklist_status}",
                    f"is_lookalike={is_lookalike}",
                    f"prohibited_gambling={is_gambling}",
                    "page_or_qr_payment_context=True",
                ]
            elif rid == "PAY_09" and gateway_domain and not is_standard_gw_host and gateway_domain != d_low and not gateway_domain.endswith("." + d_low):
                reason = f"Page payment gateway domain '{gateway_domain}' does not match target domain '{d_low}'."
                evidence = [f"gateway_domain={gateway_domain} [source=page]", f"target_domain={d_low}"]
            elif rid == "PAY_10" and external_payment_domains:
                reason = "Page payment form or checkout link is hosted on a separate unrecognised external domain."
                evidence = [f"external_payment_domain={d} [source=page]" for d in external_payment_domains]
            elif rid == "PAY_11" and has_crypto:
                reason = "Cryptocurrency transfer (e.g., USDT/BTC/ETH/TRC20) demanded."
                evidence = _ev_tag("crypto_address", "crypto_address", crypto_addresses) or ["crypto_keyword_detected=True"]
            elif rid == "PAY_12" and gift_card:
                reason = "Gift card or prepaid voucher code payment requested."
                evidence = ["gift_card_request_detected=True"]
            elif rid == "PAY_13":
                if payment_qr_embedded and qr_summary["qr_verification_status"] != "Verified":
                    unverified_pay_qrs = [
                        r for r in qr_summary["records"]
                        if r["is_payment_qr"] and r["verification_status"] != "Verified"
                    ]
                    reason = "Payment QR code lacks verified merchant category/beneficiary metadata."
                    evidence = [
                        f"qr_type={r['qr_type']}, vpa={r.get('extracted_vpa') or 'none'} [source=qr]"
                        for r in unverified_pay_qrs
                    ]
                elif not payment_qr_embedded and (qr_summary["unreadable_qr_count"] > 0 or qr_summary["unknown_qr_count"] > 0):
                    finding_status = "suspected"
                    reason = "QR image on payment page could not be decoded or classified as a verified payment QR; requires verification."
                    evidence = [
                        f"unreadable_qr_count={qr_summary['unreadable_qr_count']} [source=qr]",
                        f"unknown_qr_count={qr_summary['unknown_qr_count']} [source=qr]",
                    ]
            elif rid == "PAY_14" and is_commercial_or_institutional and (has_crypto or gift_card or personal_upi_conf == "confirmed"):
                reason = "Requested payment rail (crypto, gift card, or personal UPI) is inconsistent with claimed business/institution."
                evidence = [f"modes={','.join(pay['modes'])}"]
            elif rid == "PAY_15" and repeated_identifier_changes:
                reason = "Repeated changes in payment identifiers observed across linked complaints/infrastructure."
                evidence = [f"prior_identifiers={len(corr_sig.get('prior_payment_identifiers') or [])}"]
            elif rid == "PAY_16" and gateway_status != "Recognised":
                # Strictly page/QR-only check: NEVER use complaint-only VPAs or bank accounts for PAY_16!
                has_unverified_pay_qr = payment_qr_embedded and qr_summary["qr_verification_status"] != "Verified"
                has_raw_embedded = bool(
                    page_or_qr_banks
                    or page_or_qr_cryptos
                    or page_or_qr_gift_card
                    or page_or_qr_personal_upi
                    or has_unverified_pay_qr
                )
                if has_raw_embedded:
                    reason = "Concrete payment instructions embedded directly in webpage text or QR code instead of a recognised payment gateway."
                    evidence = (
                        _ev_tag("upi_vpa", "upi_vpa", page_or_qr_vpas)
                        + _ev_tag("bank_account", "bank_account", page_or_qr_banks, fmt_fn=lambda a: f"ACC_{a}")
                        + _ev_tag("crypto_address", "crypto_address", page_or_qr_cryptos)
                        + ([f"payment_qr_count={qr_summary['payment_qr_count']} [source=qr]"] if has_unverified_pay_qr else [])
                    )

            if reason:
                if finding_status == "confirmed":
                    confirmed_weight += w
                else:
                    suspected_weight += w
                triggered.append(_make_flag(rule, "Payment", reason, evidence, finding_status=finding_status))

    confirmed_flags = [f for f in triggered if f["finding_status"] == "confirmed"]
    suspected_flags = [f for f in triggered if f["finding_status"] == "suspected"]

    confirmed_pct = round((confirmed_weight / applicable_weight) * 100, 2) if applicable_weight > 0 else 0.0
    suspected_pct = round((suspected_weight / applicable_weight) * 100, 2) if applicable_weight > 0 else 0.0

    # Determine illegal_gateway_indicator cleanly without marking unknown as confirmed illegal
    has_pay08 = any(f["rule_id"] == "PAY_08" and f["finding_status"] == "confirmed" for f in confirmed_flags)
    if not has_payment_context or is_benign or is_established_clean:
        illegal_gw_indicator = "No" if has_payment_context else "Not Applicable"
    elif has_pay08:
        illegal_gw_indicator = "Confirmed Suspicious"
    elif gateway_status in ("Unknown", "Requires Verification") or len(suspected_flags) > 0 or len(confirmed_flags) > 0:
        illegal_gw_indicator = "Requires Verification"
    else:
        illegal_gw_indicator = "No"

    return {
        "payment_intel": pay,
        "flags": triggered,
        "confirmed_flags": confirmed_flags,
        "suspected_flags": suspected_flags,
        "applicable_rules_count": applicable_count,
        "triggered_rules_count": len(triggered),
        "confirmed_flags_count": len(confirmed_flags),
        "suspected_flags_count": len(suspected_flags),
        "applicable_weight": round(applicable_weight, 2),
        "confirmed_weight": round(confirmed_weight, 2),
        "suspected_weight": round(suspected_weight, 2),
        "payment_risk_pct": confirmed_pct,
        "confirmed_payment_risk_pct": confirmed_pct,
        "suspected_payment_risk_pct": suspected_pct,
        "suspicious_payment": len(confirmed_flags) > 0,
        "illegal_gateway_indicator": illegal_gw_indicator,
    }


def _extract_complaint_signals(
    narrative: str,
    payment_intel: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Extract structural financial-transfer, coercion/threat, deception/pretext, and
    benign routine-bill signals from a multilingual complaint without leaking webpage handles.
    """
    text = (narrative or "").strip()
    low = text.lower()
    low_prose = re.sub(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\b", " ", low)
    low_prose = re.sub(r"https?://\S+", " ", low_prose)

    pay_ids = (payment_intel or {}).get("identifiers") or {}
    vpas = list(pay_ids.get("upi_vpas") or [])
    banks = list(pay_ids.get("bank_accounts") or [])
    ifscs = list(pay_ids.get("ifsc_codes") or [])
    cryptos = list(pay_ids.get("crypto_addresses") or [])
    if not (vpas or banks or ifscs or cryptos):
        from backend.app.scoring.payment_intel import _extract_bank_accounts, _extract_crypto_addresses, _extract_vpas_from_text
        vpas, _ = _extract_vpas_from_text(text)
        banks, ifscs, _ = _extract_bank_accounts(text)
        cryptos, _ = _extract_crypto_addresses(text)

    # Extract INR / USD / crypto amounts and transaction/UTR references
    inr_matches = re.findall(r"(?:^|[^\w])(?:rs\.?|inr|₹|ரூ\.?)\s*([\d,]+(?:\.\d{1,2})?)", low)
    usd_matches = re.findall(r"\b([\d,]+(?:\.\d{1,2})?)\s*(?:usd|usdt)\b|\$\s*([\d,]+(?:\.\d{1,2})?)", low)
    max_inr = 0.0
    for amt_str in inr_matches:
        try:
            max_inr = max(max_inr, float(amt_str.replace(",", "")))
        except ValueError:
            pass
    max_usd = 0.0
    for g1, g2 in usd_matches:
        raw_u = g1 or g2
        if raw_u:
            try:
                max_usd = max(max_usd, float(raw_u.replace(",", "")))
            except ValueError:
                pass
    utr_matches = re.findall(r"\b(?:utr|rrn|txn(?:\s*id)?)\s*[:#\-]?\s*([A-Z0-9]{8,24})\b", text, re.IGNORECASE)

    is_advisory_notice = _has_any_pattern(low, ADVISORY_AWARENESS_PATTERNS)
    hard_theft_hit = _has_any_pattern(low_prose, [
        r"\b(?:lost|losing|stole|stolen|debited|deducted|drained|draining|defrauded|swindled|duped|cheated|siphoned|robbed|scammed|scammer|vanished|absconded|unauthorised|unauthorized|extort\w*|blackmail\w*|sextort\w*)\b",
        r"\b(?:return\s+varala|kaasu\s+pochu|pochu|pochudhu|emath\w*|katta\s+sonnanga|empty\s+aayiduch\w*|kaali\s+aayiduch\w*|block\s+pann\w*|cheat\s+pann\w*)\b",
        r"\b(?:never\s+(?:shipped|delivered|received|refunded)|stopped\s+replying|blocked\s+me|no\s+reply|switched\s+off)\b",
        r"\b(?:blocked\s+access|withdrawal\s+(?:blocked|locked|frozen)|locked\s+withdrawal|withdrawal\s+block\w*)\b",
        r"போய்விட்டது|கழிந்தது|கழிக்கப்பட்டது|பறிபோனது|நஷ்டம்|ஏமாற்றி|ஏமாற்ற|ஏமாந்தேன்|திருடப்பட\w*|மோசடி|இழந்தேன்",
    ])

    threat_or_coercion_hits = re.findall(
        r"\b(?:digital\s+arrest|arrest\w*|warrant|fir\b|court\s+notice|custody|narcotics|drugs|seized|miratti|bayam|disconnect\w*|suspend\w*|deactivat\w*|blackmail\w*|extort\w*|threaten\w*|cbi|trai|ncb|enforcement\s+directorate|cyber\s+(?:crime|police|cell)|police\s+(?:clearance|officer|case)|freeze\s+(?:account|sim)|lock\s+aag\w*|cut\s+aag\w*)\b|கைது|மிரட்டி|வழக்கு|முடக்கப்பட்டது|துண்டிக்கப்படும்",
        low_prose,
    )
    if re.search(r"\bvideo\s+call\b", low_prose) and re.search(r"\b(?:police|cbi|officer|crime|arrest|customs|parcel|trai|case|investigat\w*)\b", low_prose):
        threat_or_coercion_hits.append("video_call_coercion")

    deception_or_pretext_hits = re.findall(
        r"\b(?:impersonat\w*|posed\s+as|pretend\w*|spoof\w*|deceived|tricked|lured|misled|promised|promising|nu\s+solli|fake\s+\w+|customs\s+(?:fee|hold|duty|clearance|bond|agent|release|parcel)|clearance\s+(?:fee|payment|charges?)|processing\s+fee|handling\s+fee|unlock\s+fee|tax\s+fee|registration\s+fee|penalty|diplomatic\s+gift|gold\s+gift|birthday\s+gift|matrimony|shaadi|prepaid\s+task|part[-\s]?time|youtube\s+task|hotel[-\s]?(?:review|rating|task)|rating\s+work|vendor\s+invoice|routing\b|double\s+(?:return|reversal|profit)|guaranteed\s+return\w*|ipo\s+vip|apk\b|sim\s*swap|biometric\w*|subsidy|morphed\s+video|sebi)\b|என\s*கூறி|போல்\s*நடித்து|அப்டேட்|பரிசு",
        low_prose,
    )
    if re.search(r"\b(?:matrimony|bride|groom|shaadi|friend\s+request|uk\s+doctor|foreign\s+gift)\b", low_prose) and re.search(r"\b(?:gift|parcel|customs|fee|duty|charges?|clearance|transfer\w*|sent|paid|kattinen|anupinen)\b", low_prose):
        deception_or_pretext_hits.append("matrimony_or_gift_pretext")

    otp_hits = (
        []
        if (is_advisory_notice and not hard_theft_hit)
        else re.findall(
            r"\b(?:otp|pin|cvv|cvc|card\s+details|netbanking\s+(?:password|otp|credentials)|anydesk|teamviewer|quicksupport|remote\s+(?:app|desk|access|control)|screen\s*shar(?:e|ing)|sim\s*swap|\.apk\b|malicious\s+apk)\b|ஓடிபி",
            low,
        )
    )

    transfer_action_hit = bool(
        re.search(
            r"\b(?:paid|to\s+pay|pay\s+(?:rs|inr|₹|fee|fine|penalty|deposit|tax|panna)|sent|send|transferred|to\s+transfer|transfer\b|remitted|routed|routing|deposited|deposit\b|took|collected|demanded|asked|compelled|forced|squeezed|costing|invested|charged|converted|cleared|potten|anupinen|anuppa|kattinen|kattunen|kuduthen|koduthen|pannen|panen|vaangitanga)\b|கட்டவும்|கட்டினேன்|அனுப்பினேன்|செலுத்தி|வாங்கி",
            low_prose,
        )
    )
    negative_fee_guard = bool(re.search(r"\bno\s+(?:extra\s+)?(?:fee|fees|charges?)\s+(?:requested|paid|asked|charged)\b", low_prose))
    benign_delay_or_routine_bill = bool(
        re.search(
            r"\b(?:delivery\s+delayed|delayed\s+by|portal\s+downtime|site\s+slow|tracking\s+status|branch\s+locator|certificate\s+application|utility\s+bill|electricity\s+utility\s+bill|broadband\s+(?:bill|invoice)|hospital\s+(?:diagnostic\s+)?(?:lab\s+)?bill|property\s+tax|tax\s+invoice|subscription\s+renewed|split\s+(?:dinner|lunch)\s+share|monthly\s+newspaper|settled\s+(?:normally|cleanly)|auto-?refunded|auto-?reversed|receipt\s+(?:pdf\s+)?downloaded|got\s+receipt|invoice\s+copy\s+saved|no\s+money\s+lost|no\s+charges?\s+paid)\b|கட்டணம்\s+ஏதுமில்லை|சரியாக\s+செலுத்தப்பட்டது",
            low_prose,
        )
        and not hard_theft_hit
        and not threat_or_coercion_hits
        and not deception_or_pretext_hits
        and not otp_hits
    )

    return {
        "text": text,
        "low": low,
        "low_prose": low_prose,
        "vpas": vpas,
        "banks": banks,
        "ifscs": ifscs,
        "cryptos": cryptos,
        "distinct_pay_ids": len(set(vpas)) + len(set(banks)) + len(set(cryptos)),
        "has_amount": bool(inr_matches or usd_matches or utr_matches),
        "max_inr": max_inr,
        "max_usd": max_usd,
        "utr_matches": utr_matches,
        "is_advisory_notice": is_advisory_notice,
        "benign_routine_or_delay": benign_delay_or_routine_bill,
        "hard_theft_hit": hard_theft_hit,
        "threat_or_coercion_hits": threat_or_coercion_hits,
        "deception_or_pretext_hits": deception_or_pretext_hits,
        "otp_hits": otp_hits,
        "transfer_action_hit": transfer_action_hit and not negative_fee_guard,
    }


def score_complaint_risk(
    narrative: str,
    payment_intel: Optional[Dict[str, Any]] = None,
    rules: Optional[Dict[str, Any]] = None,
    use_llm: bool = False,
) -> Dict[str, Any]:
    """
    Score victim-report risk independently of website capture availability using
    structural amount + transfer + threat/deception signals and optional local Ollama semantics:
    - Reported money sent/lost under threat, coercion, deception, or theft (CMP_01)
    - OTP / PIN / CVV / credential or remote-access compromise (CMP_02)
    - Suspect payment IDs / bank accounts / IFSC / crypto wallets in the report (CMP_03)
    - Threat / coercion / impersonation / advance-fee deception context (CMP_04)
    Normal bill payments and advisories with zero threat/deception stay 0% (Low).
    """
    cfg = rules or load_rules()
    thresholds = cfg["thresholds"]
    text = (narrative or "").strip()
    if not text:
        return {
            "complaint_risk_pct": 0.0,
            "complaint_risk_level": "Low",
            "complaint_red_flags": [],
            "complaint_score_breakdown": "0.0 / 100.0 = 0.0% (no complaint text)",
            "ai_complaint_used": False,
        }

    sig = _extract_complaint_signals(text, payment_intel=payment_intel)
    is_advisory = sig["is_advisory_notice"]
    is_routine_bill = sig["benign_routine_or_delay"]
    hard_theft = sig["hard_theft_hit"]
    coercion_or_deception = list(dict.fromkeys([*sig["threat_or_coercion_hits"], *sig["deception_or_pretext_hits"]]))
    has_rule_threat_or_deception = bool(coercion_or_deception)

    llm_sem: Dict[str, Any] = {"ai_used": False, "money_sent_or_lost": False, "threat_coercion_or_deception": False, "benign_routine": False}
    should_query_llm = bool(use_llm and not (is_advisory and not hard_theft) and not is_routine_bill)
    if should_query_llm:
        llm_sem = assess_complaint_semantics_with_ollama(text, VALID_21_CATEGORIES)
        if llm_sem.get("benign_routine") and not (hard_theft or has_rule_threat_or_deception or sig["otp_hits"]):
            is_routine_bill = True

    suppress_routine = bool((is_advisory and not hard_theft) or (is_routine_bill and not hard_theft and not has_rule_threat_or_deception and not sig["otp_hits"]))

    has_transfer_signal = bool(sig["transfer_action_hit"] or (sig["has_amount"] and sig["utr_matches"]) or llm_sem.get("money_sent_or_lost"))
    has_threat_or_deception = bool(has_rule_threat_or_deception or llm_sem.get("threat_coercion_or_deception"))
    has_money_loss = bool(
        not suppress_routine
        and (
            hard_theft
            or (sig["has_amount"] and sig["utr_matches"])
            or ((sig["has_amount"] or sig["distinct_pay_ids"] > 0 or llm_sem.get("money_sent_or_lost")) and has_transfer_signal and has_threat_or_deception)
        )
    )

    flags: List[Dict[str, Any]] = []
    score = 0.0

    # CMP_01: Financial loss / money transferred under threat, coercion, deception, or theft (up to 45 pts)
    if has_money_loss:
        high_value = bool(sig["max_inr"] >= 10000 or sig["max_usd"] >= 120 or len(sig["utr_matches"]) >= 2)
        pts = 45.0 if (high_value or (sig["has_amount"] and has_threat_or_deception)) else 35.0
        score += pts
        ev: List[str] = []
        if sig["max_inr"] > 0:
            ev.append(f"reported_amount=Rs {sig['max_inr']:,.0f}")
        elif sig["max_usd"] > 0:
            ev.append(f"reported_amount_usd={sig['max_usd']:,.0f}")
        if sig["utr_matches"]:
            ev.append(f"utr_count={len(sig['utr_matches'])}")
        if llm_sem.get("amount_or_transfer_quote"):
            ev.append(f"llm_quote={llm_sem['amount_or_transfer_quote']}")
        if not ev:
            ev.append("victim_loss_statement=True")
        flags.append({
            "rule_id": "CMP_01",
            "category": "Complaint",
            "label": "Financial loss or transfer under threat/deception reported by victim",
            "weight": pts,
            "finding_status": "confirmed",
            "reason": "Victim report documents monetary loss or transfer induced by threat, coercion, deception, or unauthorized debit.",
            "evidence": ev,
            "officer_confirmed": None,
        })

    # CMP_02: OTP / PIN / card / remote-access / APK compromise (25 pts)
    if sig["otp_hits"]:
        pts = 25.0
        score += pts
        flags.append({
            "rule_id": "CMP_02",
            "category": "Complaint",
            "label": "OTP, credential, card, remote-access, or APK compromise reported",
            "weight": pts,
            "finding_status": "confirmed",
            "reason": "Complaint describes sensitive credential, OTP, card, APK, or remote-access exposure.",
            "evidence": [f"keywords={','.join(dict.fromkeys(sig['otp_hits']))}"],
            "officer_confirmed": None,
        })

    # CMP_03: Suspect payment IDs / accounts / crypto / UTR reported in complaint (up to 25 pts)
    if (sig["distinct_pay_ids"] > 0 or sig["ifscs"] or sig["utr_matches"]) and not suppress_routine and (has_money_loss or has_threat_or_deception or sig["otp_hits"] or hard_theft or not re.search(r"\b(?:split|dinner|lunch|newspaper|rent|roommate|friend|brother|sister|family|electricity|hospital|broadband|bill|invoice|receipt)\b", sig["low_prose"])):
        pts = 25.0 if (sig["distinct_pay_ids"] >= 2 or (sig["distinct_pay_ids"] >= 1 and (sig["ifscs"] or sig["utr_matches"]))) else 15.0
        score += pts
        ev = (
            [f"upi_vpa={v}" for v in sig["vpas"][:4]]
            + [f"bank_account=ACC_{b}" for b in sig["banks"][:3]]
            + [f"ifsc={c}" for c in sig["ifscs"][:3]]
            + [f"crypto={c}" for c in sig["cryptos"][:3]]
            + [f"utr={u}" for u in sig["utr_matches"][:3]]
        )
        flags.append({
            "rule_id": "CMP_03",
            "category": "Complaint",
            "label": "Suspect payment identifiers or accounts documented in complaint",
            "weight": pts,
            "finding_status": "confirmed",
            "reason": "Victim report provides specific beneficiary UPI, bank account, IFSC, or crypto destination details.",
            "evidence": ev,
            "officer_confirmed": None,
        })

    # CMP_04: Coercion / threat / deception / impersonation / advance-fee lure in report (20 pts)
    if not suppress_routine and has_threat_or_deception and (has_money_loss or sig["distinct_pay_ids"] > 0 or sig["otp_hits"] or has_transfer_signal):
        pts = 20.0
        score += pts
        markers = list(dict.fromkeys(coercion_or_deception[:5]))
        if llm_sem.get("context_quote"):
            markers.append(f"ollama:{llm_sem['context_quote'][:60]}")
        flags.append({
            "rule_id": "CMP_04",
            "category": "Complaint",
            "label": "Threat, coercion, deception, or impersonation described in report",
            "weight": pts,
            "finding_status": "confirmed",
            "reason": "Complaint narrative reflects pressure tactics, digital-arrest/authority coercion, advance-fee gift/pretext, or impersonation.",
            "evidence": [f"markers={','.join(markers) or 'semantic_threat_or_deception'}"],
            "officer_confirmed": None,
        })

    pct = round(min(100.0, score), 2)
    level = _level_from_pct(pct, thresholds)
    return {
        "complaint_risk_pct": pct,
        "complaint_risk_level": level,
        "complaint_red_flags": flags,
        "complaint_score_breakdown": f"{score:.1f} report points (capped 100.0) = {pct}% ({level})",
        "ai_complaint_used": bool(llm_sem.get("ai_used")),
        "ai_complaint_category": llm_sem.get("suggested_fraud_category"),
        "ai_complaint_summary": llm_sem.get("summary") or "",
    }


def compute_overall_risk(
    *,
    website_risk_pct: float,
    payment_risk_pct: float,
    complaint_risk_pct: float,
    blacklist_status: str,
    web_confirmed_flags: List[Dict[str, Any]],
    pay_confirmed_flags: List[Dict[str, Any]],
    complaint_red_flags: List[Dict[str, Any]],
    is_benign: bool,
    is_established_clean: bool,
    is_lookalike: bool,
    elems: Dict[str, Any],
    thresholds: Dict[str, float],
) -> Dict[str, Any]:
    """
    Compute unified overall risk combining Website, Payment, Complaint, and corroborated Feed matches.
    A threat-feed match alone never elevates risk above Low without corroborating evidence.
    """
    feed_match_present = blacklist_status in ("Confirmed Blacklisted", "Reported", "Suspected")
    feed_confirmed = blacklist_status == "Confirmed Blacklisted"
    has_money_lost = any(f.get("rule_id") == "CMP_01" for f in (complaint_red_flags or []))
    has_otp_shared = any(f.get("rule_id") == "CMP_02" for f in (complaint_red_flags or []))
    has_complaint_evidence = bool(complaint_risk_pct >= thresholds["low_max"] or has_money_lost or has_otp_shared)
    non_blacklist_confirmed = (
        sum(1 for f in (web_confirmed_flags or []) if f.get("rule_id") != "COR_01")
        + len(pay_confirmed_flags or [])
    )
    has_strong_web_pay = bool(
        any(f.get("rule_id") not in ("COR_01", "DOM_02", "DOM_06") for f in (web_confirmed_flags or []))
        or len(pay_confirmed_flags or []) > 0
        or is_lookalike
        or elems.get("login_form")
        or elems.get("suspicious_claims")
    )
    has_web_pay_corroboration = bool(
        non_blacklist_confirmed > 0
        or is_lookalike
        or elems.get("suspicious_claims")
        or (elems.get("login_form") and (website_risk_pct > 0 or payment_risk_pct > 0))
    )
    has_corroborating_evidence = bool(has_web_pay_corroboration or has_complaint_evidence)
    blacklist_only_match = bool(feed_match_present and not has_corroborating_evidence)

    reasons: List[str] = []
    feed_corroborated = bool(feed_match_present and has_corroborating_evidence)

    if is_benign:
        overall_pct = 0.0
        risk_level = _level_from_pct(overall_pct, thresholds)
        reasons.append("Whitelisted or benign correlation status forces Website/Payment risk to 0.0% (Low).")
    elif blacklist_only_match:
        low_cap = round(max(0.0, float(thresholds["low_max"]) - 0.01), 2)
        overall_pct = min(round(max(website_risk_pct, payment_risk_pct), 2), low_cap)
        risk_level = _level_from_pct(overall_pct, thresholds)
        reasons.append(
            f"Threat-feed match ({blacklist_status}) alone cannot prove fraud without corroborating webpage, payment, or complaint-loss evidence; overall capped at {risk_level} ({overall_pct}%)."
        )
    else:
        tech_pct = max(float(website_risk_pct or 0.0), float(payment_risk_pct or 0.0))
        overall_pct = max(tech_pct, float(complaint_risk_pct or 0.0))
        reasons.append(
            f"Base overall = max(Website {website_risk_pct}%, Payment {payment_risk_pct}%, Complaint {complaint_risk_pct}%) = {overall_pct:.2f}%."
        )

        if feed_corroborated:
            if has_money_lost and has_otp_shared:
                floor_pct = max(thresholds["medium_max"] + 10.0, thresholds["high_max"] if feed_confirmed else 60.0)
                if overall_pct < floor_pct:
                    overall_pct = floor_pct
                reasons.append(
                    f"Corroborated threat-feed match ({blacklist_status}) + money lost [CMP_01] + OTP/credential exposure [CMP_02] guarantees >= {floor_pct:.0f}% ({_level_from_pct(floor_pct, thresholds)})."
                )
            elif feed_confirmed and (has_strong_web_pay or has_complaint_evidence):
                floor_pct = float(thresholds["medium_max"])  # 50.0 -> High
                if overall_pct < floor_pct:
                    overall_pct = floor_pct
                reasons.append(
                    f"Confirmed Blacklisted feed match backed by strong corroborating fraud evidence establishes >= {floor_pct:.0f}% ({_level_from_pct(floor_pct, thresholds)})."
                )
            else:
                floor_pct = float(thresholds["low_max"])  # 25.0 -> Medium
                if overall_pct < floor_pct:
                    overall_pct = floor_pct
                reasons.append(
                    f"Corroborated threat-feed match ({blacklist_status}) ensures >= {floor_pct:.0f}% ({_level_from_pct(floor_pct, thresholds)}+)."
                )

        if feed_confirmed and elems.get("login_form") and overall_pct < float(thresholds["medium_max"]):
            overall_pct = max(overall_pct, float(thresholds["medium_max"]))
            reasons.append("Confirmed Blacklisted feed match + login form elevated score to High threshold.")

        overall_pct = round(min(100.0, float(overall_pct)), 2)
        risk_level = _level_from_pct(overall_pct, thresholds)

    overall_pct = round(min(100.0, float(overall_pct)), 2)
    risk_level = _level_from_pct(overall_pct, thresholds)
    overall_formula = (
        f"Overall {risk_level} ({overall_pct}%): " + " ".join(reasons)
    )
    return {
        "overall_pct": overall_pct,
        "risk_level": risk_level,
        "blacklist_only_match": blacklist_only_match,
        "feed_corroborated": feed_corroborated,
        "has_corroborating_evidence": has_corroborating_evidence,
        "overall_formula": overall_formula,
        "overall_reasons": reasons,
    }


def evaluate_dual_risk_in_memory(
    domain: str,
    narrative: str,
    correlation_status: str,
    blacklist_status: str,
    is_lookalike: bool,
    zone_b: Dict[str, Any],
    correlation_signals: Optional[Dict[str, Any]] = None,
    rules: Optional[Dict[str, Any]] = None,
    use_llm: bool = True,
) -> Dict[str, Any]:
    """Pure dual risk evaluation (Website + Payment scored separately) without requiring DB persistence."""
    if is_social_platform_domain(domain):
        return {
            "domain": domain,
            "site_online": bool(zone_b.get("site_online")),
            "capture_failure_reason": zone_b.get("capture_failure_reason"),
            "platform_excluded": True,
            "website_risk_pct": 0.0,
            "confirmed_website_risk_pct": 0.0,
            "suspected_website_risk_pct": 0.0,
            "payment_risk_pct": 0.0,
            "confirmed_payment_risk_pct": 0.0,
            "suspected_payment_risk_pct": 0.0,
            "risk_level": "Low",
            "ai_website_type": "Social/Messaging Platform Excluded (Track Profile/Channel Only)",
            "ai_fraud_type": "Other cyber-fraud website",
            "ai_confidence": 0.0,
            "ai_used": False,
            "ai_fallback_used": False,
            "ai_uncertainty": "low",
            "ai_uncertainty_reason": "Hosting social/messaging platform domain excluded; investigate profile/channel/number instead.",
            "blacklist_only_match": False,
            "narrative_fraud_context": extract_narrative_fraud_context(narrative),
            "action_recommended": "Monitor",
            "website_flags_count": 0,
            "website_applicable_rules_count": 0,
            "website_triggered_rules_count": 0,
            "website_confirmed_flags_count": 0,
            "website_suspected_flags_count": 0,
            "payment_flags_count": 0,
            "payment_applicable_rules_count": 0,
            "payment_triggered_rules_count": 0,
            "payment_confirmed_flags_count": 0,
            "payment_suspected_flags_count": 0,
            "applicable_rules_count": 0,
            "triggered_rules_count": 0,
            "website_red_flags": [],
            "confirmed_website_flags": [],
            "suspected_website_flags": [],
            "payment_red_flags": [],
            "confirmed_payment_flags": [],
            "suspected_payment_flags": [],
            "payment_intel": {
                "payment_modes": [],
                "gateway": "Not Applicable",
                "gateway_domain": None,
                "beneficiary_visible": False,
                "anonymous_payment": False,
                "suspicious_payment": False,
                "illegal_gateway_indicator": False,
                "flagged_keywords": [],
            },
            "suspicious_payment": False,
            "illegal_gateway_indicator": False,
            "web_confirmed_weight": 0.0,
        }
    cfg = rules or load_rules()
    thresholds = cfg["thresholds"]
    corr_sig = correlation_signals or {}

    web_res = score_website_risk(
        domain=domain,
        narrative=narrative,
        correlation_status=correlation_status,
        blacklist_status=blacklist_status,
        is_lookalike=is_lookalike,
        zone_b=zone_b,
        corr_sig=corr_sig,
        rules=cfg,
    )

    pay_res = score_payment_risk(
        domain=domain,
        narrative=narrative,
        zone_b=zone_b,
        is_benign=web_res["is_benign"],
        is_established_clean=web_res["is_established_clean"],
        is_lookalike=is_lookalike,
        blacklist_status=blacklist_status,
        corr_sig=corr_sig,
        has_suspicious_redirect=web_res["has_suspicious_redirect"],
        rules=cfg,
    )
    # Score complaint report risk strictly from complaint text/identifiers (never scraped webpage phone/account numbers)
    complaint_res = score_complaint_risk(
        narrative=narrative,
        payment_intel=None,
        rules=cfg,
        use_llm=use_llm,
    )

    website_risk_pct = web_res["website_risk_pct"]
    payment_risk_pct = pay_res["payment_risk_pct"]
    complaint_risk_pct = complaint_res["complaint_risk_pct"]
    elems = zone_b.get("detected_elements") or {}

    overall_eval = compute_overall_risk(
        website_risk_pct=website_risk_pct,
        payment_risk_pct=payment_risk_pct,
        complaint_risk_pct=complaint_risk_pct,
        blacklist_status=blacklist_status,
        web_confirmed_flags=web_res["confirmed_flags"],
        pay_confirmed_flags=pay_res["confirmed_flags"],
        complaint_red_flags=complaint_res["complaint_red_flags"],
        is_benign=web_res["is_benign"],
        is_established_clean=web_res["is_established_clean"],
        is_lookalike=is_lookalike,
        elems=elems,
        thresholds=thresholds,
    )
    risk_level = overall_eval["risk_level"]
    blacklist_only_match = overall_eval["blacklist_only_match"]
    has_corroborating_evidence = overall_eval["has_corroborating_evidence"]

    cls_meta = classify_fraud_type_with_metadata(
        domain=domain,
        narrative=narrative,
        page_title=zone_b.get("page_title") or "",
        visible_text=zone_b.get("visible_text") or "",
        is_benign=web_res["is_benign"],
        is_established_clean=web_res["is_established_clean"],
        website_risk_pct=website_risk_pct,
        payment_risk_pct=payment_risk_pct,
        is_lookalike=is_lookalike,
        blacklist_status=blacklist_status,
        has_corroborating_evidence=has_corroborating_evidence,
        use_llm=use_llm,
    )
    website_type = cls_meta["website_type"]
    fraud_type = cls_meta["fraud_type"]
    confidence = cls_meta["confidence"]

    base_risk_level = risk_level
    has_cnt01_confirmed = any(f["rule_id"] == "CNT_01" and f["finding_status"] == "confirmed" for f in web_res["confirmed_flags"])
    has_cnt05_confirmed = any(f["rule_id"] == "CNT_05" and f["finding_status"] == "confirmed" for f in web_res["confirmed_flags"])
    has_fake_govt_identity = bool(
        not web_res["is_benign"]
        and not web_res["is_established_clean"]
        and has_cnt01_confirmed
        and (web_res["govt_impersonation_signal"] or website_type == "Fake government website")
    )
    has_apk_distribution = bool(
        web_res["apk_download_detected"]
        or has_cnt05_confirmed
        or fraud_type == "Malware/APK-distribution website"
    )
    escalation_applied = False
    escalation_reason = None
    if has_fake_govt_identity and has_apk_distribution and not blacklist_only_match and risk_level in ("Low", "Medium"):
        overall_eval["overall_pct"] = round(max(overall_eval["overall_pct"], float(thresholds["medium_max"])), 2)
        risk_level = _level_from_pct(overall_eval["overall_pct"], thresholds)
        escalation_applied = True
        escalation_reason = (
            f"Compound severity escalation: confirmed fake government/institutional identity [CNT_01] "
            f"combined with APK/executable distribution signal raises overall risk from {base_risk_level} "
            f"(Website {website_risk_pct}% | Payment {payment_risk_pct}%) to {risk_level} ({overall_eval['overall_pct']}%)."
        )
        overall_eval["overall_reasons"].append(escalation_reason)
        overall_eval["overall_formula"] = f"Overall {risk_level} ({overall_eval['overall_pct']}%): " + " ".join(overall_eval["overall_reasons"])

    score_explanation = {
        "website_formula": f"{web_res['confirmed_weight']:.1f} confirmed weight / {web_res['applicable_weight']:.1f} applicable weight = {website_risk_pct}%",
        "payment_formula": f"{pay_res['confirmed_weight']:.1f} confirmed weight / {pay_res['applicable_weight']:.1f} applicable weight = {payment_risk_pct}%",
        "complaint_formula": complaint_res["complaint_score_breakdown"],
        "overall_pct": overall_eval["overall_pct"],
        "overall_formula": overall_eval["overall_formula"],
        "overall_reasons": overall_eval["overall_reasons"],
        "feed_corroborated": overall_eval["feed_corroborated"],
        "base_risk_level": base_risk_level,
        "final_risk_level": risk_level,
        "escalation_applied": escalation_applied,
        "escalation_reason": escalation_reason,
        "triggered_website_rules": [
            {"rule_id": f["rule_id"], "label": f["label"], "weight": f["weight"], "status": f["finding_status"]}
            for f in web_res["flags"]
        ],
        "triggered_payment_rules": [
            {"rule_id": f["rule_id"], "label": f["label"], "weight": f["weight"], "status": f["finding_status"]}
            for f in pay_res["flags"]
        ],
    }

    action_rec = (
        "Monitor"
        if (web_res["is_benign"] or website_type == "Benign/legitimate website")
        else ("Notice" if (risk_level in ("High", "Critical") and not blacklist_only_match) else "Verify")
    )

    return {
        "domain": domain,
        "site_online": bool(zone_b.get("site_online")),
        "capture_failure_reason": zone_b.get("capture_failure_reason"),
        "website_risk_pct": website_risk_pct,
        "confirmed_website_risk_pct": web_res["confirmed_website_risk_pct"],
        "suspected_website_risk_pct": web_res["suspected_website_risk_pct"],
        "payment_risk_pct": payment_risk_pct,
        "confirmed_payment_risk_pct": pay_res["confirmed_payment_risk_pct"],
        "suspected_payment_risk_pct": pay_res["suspected_payment_risk_pct"],
        "risk_level": risk_level,
        "ai_website_type": website_type,
        "ai_fraud_type": fraud_type,
        "ai_confidence": confidence,
        "ai_used": cls_meta["ai_used"],
        "ai_fallback_used": cls_meta["ai_fallback_used"],
        "ai_uncertainty": cls_meta["ai_uncertainty"],
        "ai_uncertainty_reason": cls_meta["ai_uncertainty_reason"],
        "blacklist_only_match": blacklist_only_match,
        "narrative_fraud_context": extract_narrative_fraud_context(narrative),
        "complaint_risk_pct": complaint_res["complaint_risk_pct"],
        "complaint_risk_level": complaint_res["complaint_risk_level"],
        "complaint_red_flags": complaint_res["complaint_red_flags"],
        "score_explanation": score_explanation,
        "action_recommended": action_rec,
        "website_flags_count": web_res["triggered_rules_count"],
        "website_applicable_rules_count": web_res["applicable_rules_count"],
        "website_triggered_rules_count": web_res["triggered_rules_count"],
        "website_confirmed_flags_count": web_res["confirmed_flags_count"],
        "website_suspected_flags_count": web_res["suspected_flags_count"],
        "payment_flags_count": pay_res["triggered_rules_count"],
        "payment_applicable_rules_count": pay_res["applicable_rules_count"],
        "payment_triggered_rules_count": pay_res["triggered_rules_count"],
        "payment_confirmed_flags_count": pay_res["confirmed_flags_count"],
        "payment_suspected_flags_count": pay_res["suspected_flags_count"],
        "applicable_rules_count": web_res["applicable_rules_count"] + pay_res["applicable_rules_count"],
        "triggered_rules_count": web_res["triggered_rules_count"] + pay_res["triggered_rules_count"],
        "website_red_flags": web_res["flags"],
        "confirmed_website_flags": web_res["confirmed_flags"],
        "suspected_website_flags": web_res["suspected_flags"],
        "payment_red_flags": pay_res["flags"],
        "confirmed_payment_flags": pay_res["confirmed_flags"],
        "suspected_payment_flags": pay_res["suspected_flags"],
        "payment_intel": pay_res["payment_intel"],
        "suspicious_payment": pay_res["suspicious_payment"],
        "illegal_gateway_indicator": pay_res["illegal_gateway_indicator"],
        "web_confirmed_weight": web_res["confirmed_weight"],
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
    rules: Optional[Dict[str, Any]] = None,
    use_llm: bool = True,
) -> Dict[str, Any]:
    dom_intel = zone_b.get("domain_intel") or {}
    corr_sig = (
        correlation_signals
        if correlation_signals is not None
        else compute_correlation_signals(conn, indicator_id, dom_intel)
    )

    result = evaluate_dual_risk_in_memory(
        domain=domain,
        narrative=narrative,
        correlation_status=correlation_status,
        blacklist_status=blacklist_status,
        is_lookalike=is_lookalike,
        zone_b=zone_b,
        correlation_signals=corr_sig,
        rules=rules,
        use_llm=use_llm,
    )
    pay_intel = result["payment_intel"]

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO risk_assessments (
                indicator_id, evidence_id, payment_modes, payment_gateway, gateway_domain,
                beneficiary_visible, anonymous_payment, suspicious_payment,
                illegal_gateway_indicator, payment_red_flags, payment_risk_pct,
                website_red_flags, applicable_criteria_count, weighted_risk_score,
                website_risk_pct, risk_level, ai_website_type, ai_fraud_type,
                ai_confidence, agent_trace, action_recommended
            )
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING id
            """,
            (
                indicator_id,
                zone_b["evidence_id"],
                pay_intel["modes"],
                pay_intel["gateway"],
                pay_intel["gateway_domain"],
                bool(pay_intel["beneficiary_visible"] or result["website_risk_pct"] == 0.0 and correlation_status == "Whitelisted or Benign"),
                bool(pay_intel["has_crypto"] or pay_intel["gift_card"]),
                bool(result["suspicious_payment"]),
                result["illegal_gateway_indicator"],
                json.dumps(result["payment_red_flags"]),
                result["payment_risk_pct"],
                json.dumps(result["website_red_flags"]),
                result["applicable_rules_count"],
                round(result["web_confirmed_weight"], 2),
                result["website_risk_pct"],
                result["risk_level"],
                result["ai_website_type"],
                result["ai_fraud_type"],
                result["ai_confidence"],
                json.dumps(agent_trace or []),
                result["action_recommended"],
            ),
        )
        assessment_id = str(cur.fetchone()["id"])

    return {
        "assessment_id": assessment_id,
        "domain": result["domain"],
        "site_online": result["site_online"],
        "capture_failure_reason": result["capture_failure_reason"],
        "website_risk_pct": result["website_risk_pct"],
        "confirmed_website_risk_pct": result["confirmed_website_risk_pct"],
        "suspected_website_risk_pct": result["suspected_website_risk_pct"],
        "payment_risk_pct": result["payment_risk_pct"],
        "confirmed_payment_risk_pct": result["confirmed_payment_risk_pct"],
        "suspected_payment_risk_pct": result["suspected_payment_risk_pct"],
        "risk_level": result["risk_level"],
        "ai_website_type": result["ai_website_type"],
        "ai_fraud_type": result["ai_fraud_type"],
        "ai_confidence": result["ai_confidence"],
        "ai_used": result["ai_used"],
        "ai_fallback_used": result["ai_fallback_used"],
        "ai_uncertainty": result["ai_uncertainty"],
        "ai_uncertainty_reason": result["ai_uncertainty_reason"],
        "blacklist_only_match": result["blacklist_only_match"],
        "narrative_fraud_context": result["narrative_fraud_context"],
        "complaint_risk_pct": result["complaint_risk_pct"],
        "complaint_risk_level": result["complaint_risk_level"],
        "complaint_red_flags": result["complaint_red_flags"],
        "score_explanation": result["score_explanation"],
        "payment_intel": pay_intel,
        "agent_trace": agent_trace or [],
        "action_recommended": result["action_recommended"],
        "website_flags_count": result["website_flags_count"],
        "website_applicable_rules_count": result["website_applicable_rules_count"],
        "website_triggered_rules_count": result["website_triggered_rules_count"],
        "website_confirmed_flags_count": result["website_confirmed_flags_count"],
        "website_suspected_flags_count": result["website_suspected_flags_count"],
        "payment_flags_count": result["payment_flags_count"],
        "payment_applicable_rules_count": result["payment_applicable_rules_count"],
        "payment_triggered_rules_count": result["payment_triggered_rules_count"],
        "payment_confirmed_flags_count": result["payment_confirmed_flags_count"],
        "payment_suspected_flags_count": result["payment_suspected_flags_count"],
        "applicable_rules_count": result["applicable_rules_count"],
        "triggered_rules_count": result["triggered_rules_count"],
        "payment_gateway": pay_intel["gateway"],
        "payment_gateway_status": pay_intel["gateway_status"],
        "payment_modes": pay_intel["modes"],
        "qr_classifications": pay_intel["qr_classifications"],
    }