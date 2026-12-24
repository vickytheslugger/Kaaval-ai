import os
import hashlib
import json
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from backend.app.cache.redis_client import get_cached_zone_b, set_cached_zone_b
from backend.app.evidence.vault import (
    CHAIN_OF_CUSTODY_DISCLAIMER,
    build_evidence_manifest,
    compute_evidence_record_hash,
    compute_manifest_sha256,
    normalize_utc_iso as _normalize_utc_iso,
    summarize_payment_findings,
)
from backend.app.scoring.payment_intel import extract_payment_intelligence

ZONE_B_URL = os.getenv("ZONE_B_URL", "http://127.0.0.1:8001")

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

def _derive_payment_signals(
    domain: str,
    visible_text: str,
    elems: Dict[str, Any],
    decoded_qrs: list[str],
    original_url: Optional[str] = None,
    final_url: Optional[str] = None,
    redirect_chain: Optional[list[str]] = None,
) -> Dict[str, Any]:
    return extract_payment_intelligence(
        domain=domain,
        visible_text=visible_text,
        elems=elems,
        decoded_qrs=decoded_qrs,
        original_url=original_url,
        final_url=final_url,
        redirect_chain=redirect_chain,
    )

def fetch_zone_b_raw(
    domain: str,
    original_url: str,
    mobile_emulation: bool = False,
    force_rescan: bool = False,
) -> Dict[str, Any]:
    """Call Zone B collector (or Redis cache when force_rescan=False) and verify artifact SHA-256."""
    d = domain.lower()
    target_url = original_url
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
    zb["transport_error"] = transport_error

    # Cache valid Zone B capture/WHOIS responses (skip transient Zone B transport failures)
    if not transport_error and not ssrf_blocked:
        cache_key = set_cached_zone_b(d, target_url, zb, mobile_emulation=mobile_emulation)
        zb["cache_key"] = cache_key
    else:
        zb["cache_key"] = None
    return zb

def save_zone_b_evidence(
    conn,
    indicator_id: str,
    domain: str,
    original_url: str,
    zb: Dict[str, Any],
    complaint_reference: Optional[str] = None,
    evidence_source: str = "sandboxed_playwright_zone_b",
) -> Dict[str, Any]:
    """Persist a verified Zone B capture into the hash-chained evidence_vault table with deterministic manifest."""
    d = domain.lower()
    now = datetime.now(timezone.utc).isoformat()
    dedup_chain = list(dict.fromkeys(zb.get("redirect_chain") or [original_url]))
    decoded_qrs = zb.get("decoded_qr_payloads") or []
    elems = dict(zb.get("detected_elements") or {})
    elems["decoded_qr_payloads"] = decoded_qrs

    pay_signals = _derive_payment_signals(
        d,
        zb.get("visible_text") or "",
        elems,
        decoded_qrs,
        original_url=original_url,
        final_url=zb.get("final_url"),
        redirect_chain=dedup_chain,
    )
    elems["qr_classifications"] = pay_signals.get("qr_classifications", [])
    # Never reuse a stale Redis-cached capture timestamp when appending to the monotonic evidence_vault chain
    captured_at_raw = now if zb.get("cache_hit") else (zb.get("captured_at") or now)
    captured_at_dt = datetime.fromisoformat(_normalize_utc_iso(captured_at_raw))
    domain_intel = dict(zb.get("domain_intel") or {})
    visible_text = zb.get("visible_text") or ""

    # Populate historical_dns from authentic prior local evidence_vault rows if no external authorised PDNS records exist
    hdns = domain_intel.get("historical_dns") or {}
    if not hdns.get("records"):
        with conn.cursor() as cur_h:
            cur_h.execute(
                """
                SELECT e.domain_intel->>'ip' AS ip,
                       e.domain_intel->'dns_a' AS dns_a,
                       e.domain_intel->'dns_ns' AS dns_ns,
                       e.captured_at
                FROM evidence_vault e
                JOIN indicators i ON i.id = e.indicator_id
                WHERE i.indicator_type = 'domain' AND LOWER(i.normalized_value) = LOWER(%s)
                ORDER BY e.captured_at DESC
                LIMIT 10
                """,
                (d,),
            )
            hist_rows = cur_h.fetchall()
        local_records = []
        for hr in hist_rows:
            if hr.get("ip") or hr.get("dns_a") or hr.get("dns_ns"):
                local_records.append({
                    "ip": hr.get("ip"),
                    "dns_a": hr.get("dns_a") or [],
                    "dns_ns": hr.get("dns_ns") or [],
                    "observed_at": hr["captured_at"].isoformat() if hr.get("captured_at") else None,
                })
        if local_records:
            domain_intel["historical_dns"] = {
                "available": True,
                "source": "local_evidence_history",
                "records": local_records,
            }

    payment_findings = summarize_payment_findings(pay_signals, elems)
    resolved_source = str(zb.get("evidence_source") or evidence_source or "sandboxed_playwright_zone_b")
    resolved_complaint_ref = complaint_reference or zb.get("complaint_reference")
    if not resolved_complaint_ref and indicator_id:
        try:
            with conn.cursor() as cur_c:
                cur_c.execute(
                    """
                    SELECT c.ncrp_complaint_id
                    FROM indicators i
                    JOIN complaints c ON c.id = i.complaint_id
                    WHERE i.id = %s
                    LIMIT 1
                    """,
                    (indicator_id,),
                )
                c_row = cur_c.fetchone()
                if c_row and isinstance(c_row, dict):
                    resolved_complaint_ref = c_row.get("ncrp_complaint_id")
        except Exception:
            resolved_complaint_ref = None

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
        manifest = build_evidence_manifest(
            original_url=original_url,
            final_url=zb.get("final_url"),
            http_status=zb.get("http_status"),
            redirect_history=dedup_chain,
            captured_at=captured_at_dt,
            page_title=zb.get("page_title"),
            visible_text=visible_text,
            screenshot_path=zb.get("screenshot_path"),
            screenshot_sha256=zb.get("screenshot_sha256"),
            html_path=zb.get("html_path"),
            html_sha256=zb.get("html_sha256"),
            payment_findings=payment_findings,
            evidence_source=resolved_source,
            complaint_reference=resolved_complaint_ref,
            capture_failure_reason=zb.get("capture_failure_reason"),
            prev_record_hash=prev_hash,
            record_hash=record_hash,
            site_online=zb.get("site_online"),
        )
        manifest_sha256 = compute_manifest_sha256(manifest)

        cur.execute(
            """
            INSERT INTO evidence_vault (
                indicator_id, original_url, final_url, http_status, redirect_chain,
                capture_failure_reason, page_title, visible_text, detected_elements,
                domain_intel, evidence_source, complaint_reference, payment_findings,
                manifest, manifest_sha256,
                screenshot_path, screenshot_sha256, html_path, html_sha256,
                prev_record_hash, record_hash, captured_at
            )
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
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
                resolved_source,
                resolved_complaint_ref,
                json.dumps(payment_findings, default=str),
                json.dumps(manifest, sort_keys=True, default=str),
                manifest_sha256,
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
        "payment_findings": payment_findings,
        "evidence_source": resolved_source,
        "complaint_reference": resolved_complaint_ref,
        "manifest": manifest,
        "manifest_sha256": manifest_sha256,
        "custody_disclaimer": CHAIN_OF_CUSTODY_DISCLAIMER,
        "screenshot_path": zb.get("screenshot_path"),
        "screenshot_sha256": zb.get("screenshot_sha256"),
        "html_path": zb.get("html_path"),
        "html_sha256": zb.get("html_sha256"),
        "record_hash": record_hash,
        "captured_at": _normalize_utc_iso(captured_at_dt),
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