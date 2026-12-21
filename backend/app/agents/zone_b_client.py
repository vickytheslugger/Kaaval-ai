import os
import hashlib
import json
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from backend.app.cache.redis_client import get_cached_zone_b, set_cached_zone_b

ZONE_B_URL = os.getenv("ZONE_B_URL", "http://127.0.0.1:8001")

DEMO_TARGET_MAP = {}  # Production mode: live targets only

def _normalize_utc_iso(ts: Any) -> str:
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
    else:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()

def compute_evidence_record_hash(
    prev_record_hash: str,
    indicator_id: Optional[str],
    original_url: str,
    final_url: Optional[str],
    http_status: Optional[int],
    redirect_chain: Any,
    capture_failure_reason: Optional[str],
    page_title: Optional[str],
    visible_text: Optional[str],
    detected_elements: Any,
    domain_intel: Any,
    screenshot_path: Optional[str],
    screenshot_sha256: Optional[str],
    html_path: Optional[str],
    html_sha256: Optional[str],
    captured_at: Any,
) -> str:
    """Compute canonical SHA-256 payload digest for an evidence_vault record chained to prev_record_hash."""
    payload = {
        "prev_record_hash": prev_record_hash,
        "indicator_id": str(indicator_id) if indicator_id is not None else None,
        "original_url": original_url or "",
        "final_url": final_url,
        "http_status": http_status,
        "redirect_chain": redirect_chain or [],
        "capture_failure_reason": capture_failure_reason,
        "page_title": page_title,
        "visible_text": visible_text or "",
        "detected_elements": detected_elements or {},
        "domain_intel": domain_intel or {},
        "screenshot_path": screenshot_path,
        "screenshot_sha256": screenshot_sha256,
        "html_path": html_path,
        "html_sha256": html_sha256,
        "captured_at": _normalize_utc_iso(captured_at),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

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

def fetch_zone_b_raw(
    domain: str,
    original_url: str,
    mobile_emulation: bool = False,
    force_rescan: bool = False,
) -> Dict[str, Any]:
    """Call Zone B collector (or Redis cache when force_rescan=False) and verify artifact SHA-256."""
    d = domain.lower()
    target_url = DEMO_TARGET_MAP.get(d, original_url)
    now = datetime.now(timezone.utc).isoformat()
    ssrf_blocked = False

    if not force_rescan:
        cached = get_cached_zone_b(d, target_url, mobile_emulation=mobile_emulation)
        if cached is not None:
            zb = dict(cached["payload"])
            if not _verify_file_sha256(zb.get("screenshot_path"), zb.get("screenshot_sha256")):
                raise RuntimeError(f"Cross-Zone Integrity Failure (cached): Screenshot SHA-256 mismatch for {domain}")
            if not _verify_file_sha256(zb.get("html_path"), zb.get("html_sha256")):
                raise RuntimeError(f"Cross-Zone Integrity Failure (cached): HTML SHA-256 mismatch for {domain}")
            zb["mobile_emulation"] = mobile_emulation
            zb["cache_hit"] = True
            zb["cache_key"] = cached["key"]
            zb["cache_ttl_remaining"] = cached["ttl_remaining"]
            return zb

    transport_error = False
    try:
        with httpx.Client(timeout=65.0) as client:
            resp = client.post(
                f"{ZONE_B_URL}/collect",
                json={"url": target_url, "domain": d, "mobile_emulation": mobile_emulation},
            )
            if resp.status_code == 403:
                ssrf_blocked = True
                zb = {
                    "site_online": False,
                    "http_status": 403,
                    "capture_failure_reason": "Access denied",
                    "domain_intel": {},
                    "detected_elements": {},
                    "decoded_qr_payloads": [],
                    "redirect_chain": [original_url],
                    "captured_at": now,
                    "ssrf_blocked": True,
                }
            else:
                resp.raise_for_status()
                zb = resp.json()
                zb["ssrf_blocked"] = False
    except Exception as e:
        transport_error = True
        zb = {
            "site_online": False,
            "http_status": None,
            "capture_failure_reason": "Timeout" if isinstance(e, httpx.TimeoutException) or "timeout" in str(e).lower() else "Page unavailable",
            "domain_intel": {},
            "detected_elements": {},
            "decoded_qr_payloads": [],
            "redirect_chain": [original_url],
            "captured_at": now,
            "ssrf_blocked": ssrf_blocked,
        }

    # Strict cross-zone SHA-256 verification
    if not _verify_file_sha256(zb.get("screenshot_path"), zb.get("screenshot_sha256")):
        raise RuntimeError(f"Cross-Zone Integrity Failure: Screenshot SHA-256 mismatch for {domain}")
    if not _verify_file_sha256(zb.get("html_path"), zb.get("html_sha256")):
        raise RuntimeError(f"Cross-Zone Integrity Failure: HTML SHA-256 mismatch for {domain}")

    zb["mobile_emulation"] = mobile_emulation
    zb["cache_hit"] = False
    zb["cache_ttl_remaining"] = 0

    # Cache valid Zone B capture/WHOIS responses (skip transient Zone B transport failures)
    if not transport_error and not ssrf_blocked:
        cache_key = set_cached_zone_b(d, target_url, zb, mobile_emulation=mobile_emulation)
        zb["cache_key"] = cache_key
    else:
        zb["cache_key"] = None
    return zb

def save_zone_b_evidence(conn, indicator_id: str, domain: str, original_url: str, zb: Dict[str, Any]) -> Dict[str, Any]:
    """Persist a verified Zone B capture into the hash-chained evidence_vault table."""
    d = domain.lower()
    now = datetime.now(timezone.utc).isoformat()
    dedup_chain = list(dict.fromkeys(zb.get("redirect_chain") or [original_url]))
    decoded_qrs = zb.get("decoded_qr_payloads") or []
    elems = dict(zb.get("detected_elements") or {})
    elems["decoded_qr_payloads"] = decoded_qrs

    pay_signals = _derive_payment_signals(d, zb.get("visible_text") or "", elems, decoded_qrs)
    captured_at_raw = zb.get("captured_at") or now
    captured_at_dt = datetime.fromisoformat(_normalize_utc_iso(captured_at_raw))
    domain_intel = zb.get("domain_intel") or {}
    visible_text = zb.get("visible_text") or ""

    with conn.cursor() as cur:
        cur.execute("SELECT record_hash FROM evidence_vault ORDER BY captured_at DESC, id DESC LIMIT 1")
        last = cur.fetchone()
        prev_hash = last["record_hash"] if last else "0" * 64
        record_hash = compute_evidence_record_hash(
            prev_record_hash=prev_hash,
            indicator_id=indicator_id,
            original_url=original_url,
            final_url=zb.get("final_url"),
            http_status=zb.get("http_status"),
            redirect_chain=dedup_chain,
            capture_failure_reason=zb.get("capture_failure_reason"),
            page_title=zb.get("page_title"),
            visible_text=visible_text,
            detected_elements=elems,
            domain_intel=domain_intel,
            screenshot_path=zb.get("screenshot_path"),
            screenshot_sha256=zb.get("screenshot_sha256"),
            html_path=zb.get("html_path"),
            html_sha256=zb.get("html_sha256"),
            captured_at=captured_at_dt,
        )

        cur.execute(
            """
            INSERT INTO evidence_vault (
                indicator_id, original_url, final_url, http_status, redirect_chain,
                capture_failure_reason, page_title, visible_text, detected_elements,
                domain_intel, screenshot_path, screenshot_sha256, html_path, html_sha256,
                prev_record_hash, record_hash, captured_at
            )
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                visible_text,
                json.dumps(elems),
                json.dumps(domain_intel),
                zb.get("screenshot_path"),
                zb.get("screenshot_sha256"),
                zb.get("html_path"),
                zb.get("html_sha256"),
                prev_hash,
                record_hash,
                captured_at_dt,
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
        "visible_text": visible_text,
        "detected_elements": elems,
        "decoded_qr_payloads": decoded_qrs,
        "domain_intel": domain_intel,
        "payment_signals": pay_signals,
        "screenshot_path": zb.get("screenshot_path"),
        "screenshot_sha256": zb.get("screenshot_sha256"),
        "record_hash": record_hash,
        "mobile_emulation": bool(zb.get("mobile_emulation")),
        "cache_hit": bool(zb.get("cache_hit")),
        "cache_key": zb.get("cache_key"),
        "cache_ttl_remaining": zb.get("cache_ttl_remaining", 0),
    }

def collect_via_zone_b(
    conn,
    indicator_id: str,
    domain: str,
    original_url: str,
    mobile_emulation: bool = False,
    force_rescan: bool = False,
) -> Dict[str, Any]:
    zb = fetch_zone_b_raw(domain, original_url, mobile_emulation=mobile_emulation, force_rescan=force_rescan)
    return save_zone_b_evidence(conn, indicator_id, domain, original_url, zb)