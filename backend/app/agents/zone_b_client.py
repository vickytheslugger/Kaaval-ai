import os
import hashlib
import json
import httpx
from datetime import datetime, timezone
from typing import Dict, Any

ZONE_B_URL = os.getenv("ZONE_B_URL", "http://127.0.0.1:8001")

DEMO_TARGET_MAP = {}  # Production mode: live targets only  # Production mode: live targets only

def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def _verify_file_sha256(rel_path: str | None, expected_sha256: str | None) -> bool:
    if not rel_path or not expected_sha256:
        return True
    if not os.path.exists(rel_path):
        return False
    h = hashlib.sha256()
    with open(rel_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest() == expected_sha256

def _derive_payment_signals(domain: str, visible_text: str, elems: Dict[str, Any], decoded_qrs: list[str]) -> Dict[str, Any]:
    txt = f"{domain} {visible_text} {' '.join(decoded_qrs)}".lower()
    is_crypto = any(k in txt for k in ["usdt", "trc20", "btc", "wallet address", "crypto"])
    is_gift = any(k in txt for k in ["gift card", "voucher", "redeem code", "amazon pay card"])
    has_qr = len(decoded_qrs) > 0 or bool(elems.get("qr_image_found"))
    has_upi = any(k in txt for k in ["upi://", "@okaxis", "@okhdfc", "@okicici", "@oksbi", "@ybl", "@ibl", "@paytm"]) or has_qr
    has_bank = any(k in txt for k in ["imps", "neft", "rtgs", "ifsc", "account number"])

    modes = []
    if is_crypto:
        modes.append("Cryptocurrency")
    if is_gift:
        modes.append("Gift cards/vouchers")
    if has_upi:
        modes.extend(["UPI", "UPI QR"] if has_qr else ["UPI"])
    if has_bank:
        modes.append("IMPS/NEFT/RTGS")

    gw = "Not Identified"
    for known in ["razorpay", "cashfree", "payu", "ccavenue", "billdesk", "phonepe", "stripe"]:
        if known in txt:
            gw = known.title()
            break
    if gw == "Not Identified" and (has_upi or is_crypto or is_gift or has_bank):
        gw = "Unidentified Custom Checkout"

    return {
        "modes": list(dict.fromkeys(modes)) if modes else [],
        "gateway": gw,
        "personal_upi": has_upi and gw == "Unidentified Custom Checkout",
        "crypto_only": is_crypto,
        "gift_card": is_gift,
        "qr_embedded": has_qr,
    }

def collect_via_zone_b(conn, indicator_id: str, domain: str, original_url: str) -> Dict[str, Any]:
    d = domain.lower()
    target_url = DEMO_TARGET_MAP.get(d, original_url)
    now = datetime.now(timezone.utc).isoformat()

    try:
        with httpx.Client(timeout=65.0) as client:
            resp = client.post(f"{ZONE_B_URL}/collect", json={"url": target_url, "domain": d})
            if resp.status_code == 403:
                zb = {
                    "site_online": False,
                    "capture_failure_reason": "Access denied",
                    "domain_intel": {},
                    "detected_elements": {},
                    "decoded_qr_payloads": [],
                    "redirect_chain": [original_url],
                    "captured_at": now,
                }
            else:
                resp.raise_for_status()
                zb = resp.json()
    except Exception as e:
        zb = {
            "site_online": False,
            "capture_failure_reason": "Timeout" if isinstance(e, httpx.TimeoutException) or "timeout" in str(e).lower() else "Page unavailable",
            "domain_intel": {},
            "detected_elements": {},
            "decoded_qr_payloads": [],
            "redirect_chain": [original_url],
            "captured_at": now,
        }

    # Strict cross-zone SHA-256 verification
    if not _verify_file_sha256(zb.get("screenshot_path"), zb.get("screenshot_sha256")):
        raise RuntimeError(f"Cross-Zone Integrity Failure: Screenshot SHA-256 mismatch for {domain}")
    if not _verify_file_sha256(zb.get("html_path"), zb.get("html_sha256")):
        raise RuntimeError(f"Cross-Zone Integrity Failure: HTML SHA-256 mismatch for {domain}")

    dedup_chain = list(dict.fromkeys(zb.get("redirect_chain") or [original_url]))
    decoded_qrs = zb.get("decoded_qr_payloads") or []
    elems = zb.get("detected_elements") or {}
    elems["decoded_qr_payloads"] = decoded_qrs

    pay_signals = _derive_payment_signals(d, zb.get("visible_text") or "", elems, decoded_qrs)
    captured_at = zb.get("captured_at") or now

    with conn.cursor() as cur:
        cur.execute("SELECT record_hash FROM evidence_vault ORDER BY captured_at DESC LIMIT 1")
        last = cur.fetchone()
        prev_hash = last["record_hash"] if last else "0" * 64
        record_hash = _sha256_str(f"{prev_hash}|{original_url}|{zb.get('screenshot_sha256')}|{captured_at}")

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
                original_url,
                zb.get("final_url"),
                zb.get("http_status"),
                json.dumps(dedup_chain),
                zb.get("capture_failure_reason"),
                zb.get("page_title"),
                zb.get("visible_text") or "",
                json.dumps(elems),
                json.dumps(zb.get("domain_intel") or {}),
                zb.get("screenshot_path"),
                zb.get("screenshot_sha256"),
                zb.get("html_path"),
                zb.get("html_sha256"),
                prev_hash,
                record_hash,
            ),
        )
        ev_id = str(cur.fetchone()["id"])

    return {
        "evidence_id": ev_id,
        "site_online": bool(zb.get("site_online")),
        "original_url": original_url,
        "final_url": zb.get("final_url"),
        "http_status": zb.get("http_status"),
        "redirect_chain": dedup_chain,
        "capture_failure_reason": zb.get("capture_failure_reason"),
        "page_title": zb.get("page_title"),
        "visible_text": zb.get("visible_text") or "",
        "detected_elements": elems,
        "decoded_qr_payloads": decoded_qrs,
        "domain_intel": zb.get("domain_intel") or {},
        "payment_signals": pay_signals,
        "screenshot_path": zb.get("screenshot_path"),
        "screenshot_sha256": zb.get("screenshot_sha256"),
        "record_hash": record_hash,
    }