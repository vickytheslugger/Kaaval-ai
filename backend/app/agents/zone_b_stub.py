import hashlib
import json
from datetime import datetime, timezone
from typing import Dict, Any

def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def simulate_zone_b_collection(conn, indicator_id: str, domain: str, original_url: str) -> Dict[str, Any]:
    d = domain.lower()
    now = datetime.now(timezone.utc).isoformat()

    # 1. Offline / Dead Domain Test Case (Req d — exact failure enum)
    if "dead999" in d:
        payload = {
            "site_online": False,
            "original_url": original_url,
            "final_url": None,
            "http_status": None,
            "redirect_chain": [],
            "capture_failure_reason": "DNS resolution failure",
            "page_title": None,
            "visible_text": "",
            "detected_elements": {},
            "domain_intel": {
                "registrar": "NameCheap, Inc.",
                "creation_date": "2026-12-01",
                "expiry_date": "2027-12-01",
                "domain_age_days": 14,
                "status": "clientHold",
                "abuse_email": "abuse@namecheap.com",
                "hosting_provider": "Unknown (NXDOMAIN)",
                "cdn_proxy": "None",
                "ip": None,
                "asn": None,
                "ssl_issuer": None,
            },
            "payment_signals": {"modes": [], "gateway": "Not Identified", "personal_upi": False, "crypto_only": False, "gift_card": False, "qr_embedded": False},
        }
    # 2. Benign / Whitelisted Portal Test Case
    elif d == "onlinesbi.sbi":
        payload = {
            "site_online": True,
            "original_url": original_url,
            "final_url": "https://retail.onlinesbi.sbi/",
            "http_status": 200,
            "redirect_chain": [original_url, "https://retail.onlinesbi.sbi/"],
            "capture_failure_reason": None,
            "page_title": "State Bank of India - Personal Banking",
            "visible_text": "Official State Bank of India Online Banking Portal.",
            "detected_elements": {"login_form": True, "payment_page": False, "suspicious_claims": False},
            "domain_intel": {
                "registrar": "State Bank of India (Brand TLD)",
                "creation_date": "2016-05-10",
                "expiry_date": "2030-05-10",
                "domain_age_days": 3870,
                "status": "serverDeleteProhibited",
                "abuse_email": "abuse@sbi.co.in",
                "hosting_provider": "State Bank of India Data Center",
                "cdn_proxy": "Akamai",
                "ip": "103.68.221.10",
                "asn": "AS134059",
                "ssl_issuer": "DigiCert EV SSL CA",
            },
            "payment_signals": {"modes": ["Net Banking"], "gateway": "SBI ePay (Official)", "personal_upi": False, "crypto_only": False, "gift_card": False, "qr_embedded": False},
        }
    # 3. Active Scam / Phishing Site Profile (Shared Infra IP for Fraud Ring Demo)
    else:
        is_crypto = "trade" in d or "zerodha" in d
        is_gift = "flipkart" in d or "sale" in d
        is_login = "sbi" in d or "kyc" in d or "login" in original_url
        shared_ip = "185.220.101.45" if any(k in d for k in ["sbi", "amazon", "loan"]) else "91.199.212.52"

        payload = {
            "site_online": True,
            "original_url": original_url,
            "final_url": f"https://{d}/verify-now",
            "http_status": 200,
            "redirect_chain": [original_url, f"https://{d}/verify-now"],
            "capture_failure_reason": None,
            "page_title": f"Urgent Verification Portal - {d}",
            "visible_text": f"Complete urgent verification on {d}. Guaranteed instant approval. Pay fee via UPI or QR immediately.",
            "detected_elements": {
                "login_form": is_login,
                "payment_page": True,
                "suspicious_claims": True,
                "qr_image_found": not is_crypto,
            },
            "domain_intel": {
                "registrar": "PDR Ltd. / Privacy Protected",
                "creation_date": "2026-12-08",
                "expiry_date": "2027-12-08",
                "domain_age_days": 7,
                "status": "clientTransferProhibited",
                "abuse_email": "abuse@registrar-privacy.example",
                "hosting_provider": "Offshore Bulletproof Host Ltd",
                "cdn_proxy": "Cloudflare (Proxy Masked)",
                "ip": shared_ip,
                "asn": "AS20473",
                "ssl_issuer": "Let's Encrypt (90-day DV)",
            },
            "payment_signals": {
                "modes": ["Cryptocurrency", "IMPS/NEFT/RTGS"] if is_crypto else (["Gift cards/vouchers", "UPI"] if is_gift else ["UPI", "UPI QR"]),
                "gateway": "Unidentified Custom Checkout",
                "personal_upi": not is_crypto,
                "crypto_only": is_crypto,
                "gift_card": is_gift,
                "qr_embedded": not is_crypto,
            },
        }

    # Compute Hash-Chained Evidence Record (Req n)
    with conn.cursor() as cur:
        cur.execute("SELECT record_hash FROM evidence_vault ORDER BY captured_at DESC LIMIT 1")
        last = cur.fetchone()
        prev_hash = last["record_hash"] if last else "0" * 64

        screenshot_hash = _sha256(f"PNG_CAPTURE::{domain}::{now}") if payload["site_online"] else None
        html_hash = _sha256(payload["visible_text"] or domain) if payload["site_online"] else None
        record_hash = _sha256(f"{prev_hash}|{original_url}|{screenshot_hash}|{now}")

        cur.execute(
            """
            INSERT INTO evidence_vault (
                indicator_id, original_url, final_url, http_status, redirect_chain,
                capture_failure_reason, page_title, visible_text, detected_elements,
                domain_intel, screenshot_path, screenshot_sha256, html_path, html_sha256,
                prev_record_hash, record_hash
            )
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING id
            """,
            (
                indicator_id,
                payload["original_url"],
                payload["final_url"],
                payload["http_status"],
                json.dumps(payload["redirect_chain"]),
                payload["capture_failure_reason"],
                payload["page_title"],
                payload["visible_text"],
                json.dumps(payload["detected_elements"]),
                json.dumps(payload["domain_intel"]),
                f"evidence_store/{domain}.png" if payload["site_online"] else None,
                screenshot_hash,
                f"evidence_store/{domain}.html" if payload["site_online"] else None,
                html_hash,
                prev_hash,
                record_hash,
            ),
        )
        payload["evidence_id"] = str(cur.fetchone()["id"])
        payload["record_hash"] = record_hash

    return payload