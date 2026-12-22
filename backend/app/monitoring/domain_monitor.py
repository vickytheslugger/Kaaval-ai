import asyncio
import hashlib
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from backend.app.agents.platforms import SOCIAL_PLATFORM_DOMAINS, is_social_platform_domain
from backend.app.agents.zone_b_client import ZONE_B_URL, fetch_zone_b_raw
from backend.app.cache.redis_client import (
    acquire_monitor_lock,
    get_monitor_state,
    get_redis_status,
    invalidate_zone_b_cache,
    release_monitor_lock,
    set_monitor_state,
)
from backend.app.db.connection import get_db_conn
from backend.app.scoring.payment_intel import extract_payment_intelligence

logger = logging.getLogger("kaaval.monitor")

MONITOR_ENABLED = os.getenv("MONITOR_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
MONITOR_INTERVAL_SECONDS = max(60, int(os.getenv("MONITOR_INTERVAL_SECONDS", "1800")))
DEFAULT_MAX_DOMAINS = max(1, min(100, int(os.getenv("MONITOR_MAX_DOMAINS_PER_CYCLE", "25"))))
DEFAULT_RATE_LIMIT_DELAY_MS = max(0, min(60000, int(os.getenv("MONITOR_RATE_LIMIT_DELAY_MS", "500"))))
DEFAULT_REQUEST_TIMEOUT_SECONDS = max(5, min(120, int(os.getenv("MONITOR_REQUEST_TIMEOUT_SECONDS", "45"))))

_LOCAL_CYCLE_LOCK = threading.Lock()
_CONFIG_WAKEUP_EVENT: Optional[asyncio.Event] = None

_MAX_LIST_ITEMS = 50


def _apex_host(url_or_host: Optional[str]) -> str:
    if not url_or_host:
        return ""
    u = str(url_or_host).strip()
    if "://" in u:
        h = urlparse(u).hostname or ""
    else:
        h = u.split("/")[0].split(":")[0]
    return h.lower().removeprefix("www.")


def _norm_str(val: Optional[str], max_len: int = 240) -> Optional[str]:
    if val is None:
        return None
    cleaned = " ".join(str(val).split()).strip()
    return cleaned[:max_len] if cleaned else None


def _norm_list(items: Optional[List[str]], lower: bool = True, limit: int = _MAX_LIST_ITEMS) -> List[str]:
    out: List[str] = []
    seen = set()
    for raw in items or []:
        if raw is None:
            continue
        s = str(raw).strip()
        if not s:
            continue
        if lower:
            s = s.lower()
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return sorted(out)


def _sha256_norm_text(text: Optional[str]) -> Optional[str]:
    norm = " ".join((text or "").split()).strip()
    if not norm:
        return None
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def build_monitoring_snapshot_state(
    domain: str,
    capture: Dict[str, Any],
    blacklist_status: str = "Not Found",
) -> Dict[str, Any]:
    """
    Build a bounded, canonical snapshot state covering all 11 monitored dimensions:
    DNS records, resolved IPs, nameservers, hosting org, SSL/TLS cert, availability,
    content, payment identifiers, payment gateway, blacklist status, and related domains.
    """
    d_low = _apex_host(domain)
    dom_intel = capture.get("domain_intel") or {}
    elems = capture.get("detected_elements") or {}
    decoded_qrs = capture.get("decoded_qr_payloads") or elems.get("decoded_qr_payloads") or []
    visible_text = capture.get("visible_text") or ""
    redirect_chain = capture.get("redirect_chain") or []
    final_url = capture.get("final_url")

    dns_a = _norm_list(dom_intel.get("dns_a"), lower=True)
    dns_ns = _norm_list(dom_intel.get("dns_ns"), lower=True)
    dns_mx = _norm_list(dom_intel.get("dns_mx"), lower=True)
    primary_ip = _norm_str(dom_intel.get("ip"), max_len=64)
    if primary_ip:
        primary_ip = primary_ip.lower()
    resolved_ips = _norm_list(dns_a + ([primary_ip] if primary_ip else []), lower=True)

    hosting_provider = _norm_str(dom_intel.get("hosting_provider"), max_len=160)
    if hosting_provider and hosting_provider.lower() in ("unknown", "none", "n/a"):
        hosting_provider = None
    asn = _norm_str(dom_intel.get("asn"), max_len=32)
    cdn_proxy = _norm_str(dom_intel.get("cdn_proxy"), max_len=64)
    if cdn_proxy and cdn_proxy.lower() == "none":
        cdn_proxy = None

    ssl_issuer = _norm_str(dom_intel.get("ssl_issuer"), max_len=160)
    ssl_valid_to = _norm_str(dom_intel.get("ssl_valid_to"), max_len=64)

    site_online = bool(capture.get("site_online"))
    http_status = capture.get("http_status")
    failure_reason = _norm_str(capture.get("capture_failure_reason"), max_len=64)
    dns_failed = failure_reason == "DNS resolution failure"

    html_sha256 = _norm_str(capture.get("html_sha256"), max_len=64)
    visible_text_sha256 = _sha256_norm_text(visible_text)
    page_title = _norm_str(capture.get("page_title"), max_len=200)

    pay_intel = capture.get("payment_signals")
    if not pay_intel or "identifiers" not in pay_intel:
        pay_intel = extract_payment_intelligence(
            domain=d_low,
            visible_text=visible_text,
            elems=elems,
            decoded_qrs=decoded_qrs,
            original_url=capture.get("original_url"),
            final_url=final_url,
            redirect_chain=redirect_chain,
        )

    ids = pay_intel.get("identifiers") or {}
    payment_identifiers = {
        "upi_vpas": _norm_list(ids.get("upi_vpas"), lower=True, limit=30),
        "bank_accounts": _norm_list(ids.get("bank_accounts"), lower=False, limit=30),
        "ifsc_codes": _norm_list(ids.get("ifsc_codes"), lower=False, limit=30),
        "crypto_addresses": _norm_list(ids.get("crypto_addresses"), lower=False, limit=30),
        "payment_links": _norm_list(ids.get("payment_links"), lower=False, limit=30),
    }
    payment_gateway = {
        "gateway": _norm_str(pay_intel.get("gateway"), max_len=128) or "Not Identified",
        "gateway_status": _norm_str(pay_intel.get("gateway_status"), max_len=64) or "Not Identified",
        "gateway_domain": _norm_str(pay_intel.get("gateway_domain"), max_len=160),
        "modes": _norm_list(pay_intel.get("modes"), lower=False, limit=20),
    }

    # Related domains discovered in redirects, links, forms, iframes, and QR URLs
    candidate_urls: List[str] = []
    candidate_urls.extend(redirect_chain)
    if final_url:
        candidate_urls.append(final_url)
    candidate_urls.extend(elems.get("href_urls") or [])
    candidate_urls.extend(elems.get("form_actions") or [])
    candidate_urls.extend(elems.get("iframe_urls") or [])
    for qr_cls in (pay_intel.get("qr_classifications") or []):
        if qr_cls.get("extracted_url"):
            candidate_urls.append(qr_cls["extracted_url"])

    related_candidates: List[str] = []
    for u in candidate_urls:
        host = _apex_host(u)
        if host and "." in host and host != d_low and not host.endswith("." + d_low):
            related_candidates.append(host)
    related_domains = _norm_list(related_candidates, lower=True, limit=_MAX_LIST_ITEMS)

    return {
        "domain": d_low,
        "dns_records": {
            "a": dns_a,
            "ns": dns_ns,
            "mx": dns_mx,
        },
        "resolved_ips": resolved_ips,
        "nameservers": dns_ns,
        "hosting_org": {
            "hosting_provider": hosting_provider,
            "asn": asn,
            "cdn_proxy": cdn_proxy,
        },
        "ssl": {
            "issuer": ssl_issuer,
            "valid_to": ssl_valid_to,
        },
        "availability": {
            "site_online": site_online,
            "http_status": http_status,
            "capture_failure_reason": failure_reason,
            "dns_failed": dns_failed,
        },
        "content": {
            "html_sha256": html_sha256,
            "visible_text_sha256": visible_text_sha256,
            "page_title": page_title,
            "final_url": _norm_str(final_url, max_len=300),
        },
        "payment_identifiers": payment_identifiers,
        "payment_gateway": payment_gateway,
        "blacklist_status": _norm_str(blacklist_status, max_len=64) or "Not Found",
        "related_domains": related_domains,
    }


def _baseline_row_to_state(baseline: Dict[str, Any]) -> Dict[str, Any]:
    """Convert an existing baseline DB row (or stored snapshot state) into canonical snapshot state."""
    if baseline.get("previous_snapshot_state"):
        return baseline["previous_snapshot_state"]

    # Build from evidence_vault row fields when no prior monitoring snapshot exists yet
    capture = {
        "site_online": bool(baseline.get("baseline_site_online")),
        "original_url": baseline.get("original_url"),
        "final_url": baseline.get("final_url"),
        "http_status": baseline.get("baseline_http_status"),
        "redirect_chain": baseline.get("redirect_chain") or [],
        "capture_failure_reason": baseline.get("baseline_failure_reason"),
        "page_title": baseline.get("baseline_page_title"),
        "visible_text": baseline.get("baseline_visible_text") or "",
        "html_sha256": baseline.get("baseline_html_sha256"),
        "detected_elements": baseline.get("baseline_detected_elements") or {},
        "domain_intel": baseline.get("baseline_domain_intel") or {},
    }
    return build_monitoring_snapshot_state(
        domain=baseline.get("domain") or "",
        capture=capture,
        blacklist_status=baseline.get("baseline_blacklist_status") or "Not Found",
    )


def compare_monitoring_snapshots(
    previous: Dict[str, Any],
    current: Dict[str, Any],
    error_msg: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Compare previous and current canonical snapshot states.
    Detects meaningful security/infrastructure/payment/content changes while suppressing
    insignificant noise (set ordering, whitespace-only title diffs, CSRF/timestamp HTML churn).
    """
    if error_msg:
        return {
            "drift_detected": False,
            "alert_type": "ERROR",
            "changes": ["probe_error"],
            "changes_detail": [],
            "alerts": [],
            "ignored_noise": [],
            "old_values": previous,
            "new_values": previous,  # Do not overwrite known state with fabricated failure values
            "drift_summary": {
                "changes": ["probe_error"],
                "error": error_msg,
                "failure_reason": error_msg,
                "baseline_http_status": (previous.get("availability") or {}).get("http_status"),
                "live_http_status": None,
                "html_hash_changed": False,
            },
        }

    prev_avail = previous.get("availability") or {}
    curr_avail = current.get("availability") or {}
    prev_dns = previous.get("dns_records") or {}
    curr_dns = current.get("dns_records") or {}
    prev_host = previous.get("hosting_org") or {}
    curr_host = current.get("hosting_org") or {}
    prev_ssl = previous.get("ssl") or {}
    curr_ssl = current.get("ssl") or {}
    prev_cnt = previous.get("content") or {}
    curr_cnt = current.get("content") or {}
    prev_pay_ids = previous.get("payment_identifiers") or {}
    curr_pay_ids = current.get("payment_identifiers") or {}
    prev_gw = previous.get("payment_gateway") or {}
    curr_gw = current.get("payment_gateway") or {}

    changes: List[str] = []
    changes_detail: List[Dict[str, Any]] = []
    alerts: List[Dict[str, Any]] = []
    ignored_noise: List[str] = []

    def _add_change(
        field: str,
        category: str,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        old_val: Any,
        new_val: Any,
        emit_alert: bool = True,
    ) -> None:
        changes.append(field)
        changes_detail.append({
            "field": field,
            "category": category,
            "alert_type": alert_type,
            "severity": severity,
            "title": title,
            "description": description,
            "old": old_val,
            "new": new_val,
        })
        if emit_alert:
            alerts.append({
                "alert_type": alert_type,
                "severity": severity,
                "title": title,
                "description": description,
                "old_value": old_val,
                "new_value": new_val,
            })

    # 1. Website Availability & HTTP Status
    p_online = bool(prev_avail.get("site_online"))
    c_online = bool(curr_avail.get("site_online"))
    p_status = prev_avail.get("http_status")
    c_status = curr_avail.get("http_status")
    p_dns_fail = bool(prev_avail.get("dns_failed"))
    c_dns_fail = bool(curr_avail.get("dns_failed"))

    if p_online and (not c_online or c_status in (404, 410)):
        _add_change(
            "takedown", "Availability", "TAKEDOWN", "High",
            "Target website went offline / taken down",
            f"Availability changed from online (HTTP {p_status}) to offline/unavailable ({curr_avail.get('capture_failure_reason') or f'HTTP {c_status}'}).",
            {"site_online": p_online, "http_status": p_status},
            {"site_online": c_online, "http_status": c_status, "reason": curr_avail.get("capture_failure_reason")},
        )
    elif (not p_online) and c_online:
        _add_change(
            "revival", "Availability", "REVIVAL", "High",
            "Previously offline target website revived",
            f"Target site came back online with HTTP {c_status}.",
            {"site_online": p_online, "http_status": p_status},
            {"site_online": c_online, "http_status": c_status},
        )
    elif p_status != c_status and (p_status is not None or c_status is not None):
        _add_change(
            "http_status_change", "Availability", "HTTP_STATUS_CHANGE", "Medium",
            f"HTTP status changed ({p_status} -> {c_status})",
            f"HTTP response status transitioned from {p_status} to {c_status}.",
            p_status, c_status,
        )

    if p_dns_fail != c_dns_fail:
        _add_change(
            "dns_status_change", "DNS", "DNS_FAILURE" if c_dns_fail else "DNS_RECOVERED", "High",
            "DNS resolution status changed",
            f"DNS failure state changed from {p_dns_fail} to {c_dns_fail}.",
            {"dns_failed": p_dns_fail}, {"dns_failed": c_dns_fail},
        )

    # 2. Resolved IPs & DNS A / MX records (order-insensitive set comparison)
    p_ips = set(previous.get("resolved_ips") or [])
    c_ips = set(current.get("resolved_ips") or [])
    if p_ips != c_ips and (p_ips or c_ips) and not c_dns_fail:
        _add_change(
            "resolved_ips_change", "DNS", "DNS_IP_CHANGE", "High",
            "Resolved IP address(es) changed",
            f"Resolved IP set changed from {sorted(p_ips)} to {sorted(c_ips)}.",
            sorted(p_ips), sorted(c_ips),
        )

    p_mx = set(prev_dns.get("mx") or [])
    c_mx = set(curr_dns.get("mx") or [])
    if p_mx != c_mx and (p_mx or c_mx) and not c_dns_fail:
        _add_change(
            "dns_mx_change", "DNS", "DNS_MX_CHANGE", "Low",
            "MX DNS records changed",
            f"Mail exchanger records changed from {sorted(p_mx)} to {sorted(c_mx)}.",
            sorted(p_mx), sorted(c_mx),
        )

    # 3. Nameservers
    p_ns = set(previous.get("nameservers") or [])
    c_ns = set(current.get("nameservers") or [])
    if p_ns != c_ns and (p_ns or c_ns) and not c_dns_fail:
        _add_change(
            "nameserver_change", "DNS", "NAMESERVER_CHANGE", "Medium",
            "Authoritative nameservers changed",
            f"Nameservers changed from {sorted(p_ns)} to {sorted(c_ns)}.",
            sorted(p_ns), sorted(c_ns),
        )

    # 4. Hosting organisation / ASN
    p_org = prev_host.get("hosting_provider")
    c_org = curr_host.get("hosting_provider")
    p_asn = prev_host.get("asn")
    c_asn = curr_host.get("asn")
    if ((p_org and c_org and p_org.lower() != c_org.lower()) or (p_asn and c_asn and p_asn != c_asn)):
        _add_change(
            "hosting_change", "Infrastructure", "HOSTING_CHANGE", "Medium",
            "Hosting organisation or ASN changed",
            f"Hosting shifted from {p_org or 'Unknown'} ({p_asn or 'N/A'}) to {c_org or 'Unknown'} ({c_asn or 'N/A'}).",
            prev_host, curr_host,
        )

    # 5. SSL/TLS Certificate
    p_iss = prev_ssl.get("issuer")
    c_iss = curr_ssl.get("issuer")
    p_exp = prev_ssl.get("valid_to")
    c_exp = curr_ssl.get("valid_to")
    if (p_iss != c_iss and (p_iss or c_iss)) or (p_exp != c_exp and p_exp is not None and c_exp is not None):
        _add_change(
            "ssl_cert_change", "SSL/TLS", "SSL_CERT_CHANGE", "Medium",
            "SSL/TLS certificate changed",
            f"Certificate changed from ({p_iss}, {p_exp}) to ({c_iss}, {c_exp}).",
            prev_ssl, curr_ssl,
        )

    # 6. Website Content & Title (ignore whitespace/case jitter and dynamic CSRF/nonce HTML noise)
    p_title = prev_cnt.get("page_title") or ""
    c_title = curr_cnt.get("page_title") or ""
    if p_title.lower() != c_title.lower() and (p_title or c_title) and c_online:
        _add_change(
            "title_drift", "Content", "TITLE_DRIFT", "Medium",
            "Page title changed",
            f"Title changed from '{p_title[:80]}' to '{c_title[:80]}'.",
            p_title, c_title,
        )
    elif p_title != c_title and p_title.lower() == c_title.lower():
        ignored_noise.append("title_case_whitespace_only")

    p_vhash = prev_cnt.get("visible_text_sha256")
    c_vhash = curr_cnt.get("visible_text_sha256")
    p_hhash = prev_cnt.get("html_sha256")
    c_hhash = curr_cnt.get("html_sha256")
    html_changed = bool(p_hhash and c_hhash and p_hhash != c_hhash)

    if c_online:
        if p_vhash and c_vhash:
            if p_vhash != c_vhash:
                _add_change(
                    "content_drift", "Content", "CONTENT_DRIFT", "Medium",
                    "Visible webpage content changed",
                    "Normalized visible text digest changed between snapshots.",
                    {"visible_text_sha256": p_vhash},
                    {"visible_text_sha256": c_vhash},
                )
            elif html_changed:
                ignored_noise.append("dynamic_html_token_or_whitespace")
        elif html_changed:
            _add_change(
                "content_drift", "Content", "CONTENT_DRIFT", "Medium",
                "Webpage HTML content changed",
                "HTML digest changed between snapshots.",
                {"html_sha256": p_hhash},
                {"html_sha256": c_hhash},
            )

    p_final_host = _apex_host(prev_cnt.get("final_url"))
    c_final_host = _apex_host(curr_cnt.get("final_url"))
    if p_final_host and c_final_host and p_final_host != c_final_host and c_online:
        _add_change(
            "redirect_destination_change", "Content", "REDIRECT_DRIFT", "High",
            "Final landing domain changed",
            f"Final redirected host changed from '{p_final_host}' to '{c_final_host}'.",
            prev_cnt.get("final_url"), curr_cnt.get("final_url"),
        )

    # 7. Payment Identifiers (UPI VPAs, Bank Accounts, Crypto Wallets, Payment Links)
    pay_id_diffs: Dict[str, Any] = {}
    for k in ("upi_vpas", "bank_accounts", "crypto_addresses", "payment_links"):
        p_set = set(prev_pay_ids.get(k) or [])
        c_set = set(curr_pay_ids.get(k) or [])
        if p_set != c_set and (p_set or c_set):
            pay_id_diffs[k] = {"old": sorted(p_set), "new": sorted(c_set)}
    if pay_id_diffs:
        _add_change(
            "payment_identifiers_change", "Payment", "PAYMENT_IDENTIFIER_CHANGE", "Critical",
            "Payment identifier rotation or addition detected",
            f"Payment identifiers changed across: {', '.join(sorted(pay_id_diffs.keys()))}.",
            {k: v["old"] for k, v in pay_id_diffs.items()},
            {k: v["new"] for k, v in pay_id_diffs.items()},
        )

    # 8. Payment Gateway & Modes
    p_gw_name = prev_gw.get("gateway") or "Not Identified"
    c_gw_name = curr_gw.get("gateway") or "Not Identified"
    p_gw_dom = prev_gw.get("gateway_domain")
    c_gw_dom = curr_gw.get("gateway_domain")
    p_modes = set(prev_gw.get("modes") or [])
    c_modes = set(curr_gw.get("modes") or [])
    if (p_gw_name != c_gw_name or p_gw_dom != c_gw_dom or p_modes != c_modes) and (c_online or p_gw_name != "Not Identified"):
        _add_change(
            "payment_gateway_change", "Payment", "PAYMENT_GATEWAY_CHANGE", "High",
            f"Payment gateway/modes changed ({p_gw_name} -> {c_gw_name})",
            f"Payment gateway or modes updated from {p_gw_name} {sorted(p_modes)} to {c_gw_name} {sorted(c_modes)}.",
            prev_gw, curr_gw,
        )

    # 9. Blacklist Status
    p_bl = previous.get("blacklist_status") or "Not Found"
    c_bl = current.get("blacklist_status") or "Not Found"
    if p_bl != c_bl:
        sev = "Critical" if c_bl in ("Confirmed Blacklisted", "Reported") else "Medium"
        _add_change(
            "blacklist_status_change", "Threat Intel", "BLACKLIST_CHANGE", sev,
            f"Blacklist status changed ({p_bl} -> {c_bl})",
            f"Threat intelligence / blacklist status changed from '{p_bl}' to '{c_bl}'.",
            p_bl, c_bl,
        )

    # 10. Newly Discovered Related Domains
    p_rel = set(previous.get("related_domains") or [])
    c_rel = set(current.get("related_domains") or [])
    newly_discovered = sorted(c_rel - p_rel)
    if newly_discovered:
        _add_change(
            "related_domains_discovered", "Infrastructure", "RELATED_DOMAINS_DISCOVERED", "High",
            f"Discovered {len(newly_discovered)} new related domain(s)",
            f"Newly observed linked/redirect domains: {', '.join(newly_discovered[:10])}.",
            sorted(p_rel), sorted(c_rel),
        )

    drift_detected = len(changes) > 0
    primary = changes_detail[0]["alert_type"] if changes_detail else "STABLE"
    # Prioritize availability/payment/blacklist as primary badge when multiple triggers fire
    priority_order = [
        "TAKEDOWN", "REVIVAL", "PAYMENT_IDENTIFIER_CHANGE", "BLACKLIST_CHANGE",
        "PAYMENT_GATEWAY_CHANGE", "DNS_FAILURE", "DNS_IP_CHANGE", "RELATED_DOMAINS_DISCOVERED",
        "SSL_CERT_CHANGE", "HOSTING_CHANGE", "NAMESERVER_CHANGE", "REDIRECT_DRIFT",
        "CONTENT_DRIFT", "TITLE_DRIFT", "HTTP_STATUS_CHANGE",
    ]
    for p_type in priority_order:
        if any(d["alert_type"] == p_type for d in changes_detail):
            primary = p_type
            break

    summary = {
        "changes": changes,
        "ignored_noise": ignored_noise,
        "failure_reason": curr_avail.get("capture_failure_reason"),
        "baseline_http_status": p_status,
        "live_http_status": c_status,
        "baseline_title": p_title[:160] if p_title else None,
        "live_title": c_title[:160] if c_title else None,
        "html_hash_changed": html_changed,
        "newly_discovered_domains": newly_discovered,
        "alerts_count": len(alerts),
    }

    return {
        "drift_detected": drift_detected,
        "alert_type": primary,
        "changes": changes,
        "changes_detail": changes_detail,
        "alerts": alerts,
        "ignored_noise": ignored_noise,
        "old_values": previous,
        "new_values": current,
        "drift_summary": summary,
    }


def classify_drift(baseline: Dict[str, Any], live: Dict[str, Any], error_msg: Optional[str] = None) -> Tuple[bool, str, Dict[str, Any]]:
    """Backward-compatible wrapper around build_monitoring_snapshot_state + compare_monitoring_snapshots."""
    prev_state = _baseline_row_to_state(baseline)
    curr_state = (
        prev_state
        if error_msg
        else build_monitoring_snapshot_state(
            domain=baseline.get("domain") or "",
            capture=live,
            blacklist_status=live.get("blacklist_status") or prev_state.get("blacklist_status") or "Not Found",
        )
    )
    diff = compare_monitoring_snapshots(prev_state, curr_state, error_msg=error_msg)
    return diff["drift_detected"], diff["alert_type"], diff["drift_summary"]


def _env_default_config() -> Dict[str, Any]:
    return {
        "config_key": "global",
        "enabled": MONITOR_ENABLED,
        "interval_seconds": MONITOR_INTERVAL_SECONDS,
        "max_domains_per_cycle": DEFAULT_MAX_DOMAINS,
        "rate_limit_delay_ms": DEFAULT_RATE_LIMIT_DELAY_MS,
        "request_timeout_seconds": DEFAULT_REQUEST_TIMEOUT_SECONDS,
        "updated_by": "ENV_DEFAULT",
        "updated_at": None,
    }


def get_monitoring_config(conn=None, domain: Optional[str] = None) -> Dict[str, Any]:
    """Read monitoring configuration from PostgreSQL (with optional per-domain override)."""
    owns_conn = conn is None
    if owns_conn:
        try:
            conn = get_db_conn()
        except Exception:
            return _env_default_config()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT config_key, enabled, interval_seconds, max_domains_per_cycle,
                       rate_limit_delay_ms, request_timeout_seconds, updated_by, updated_at
                FROM domain_monitor_config
                WHERE config_key = 'global'
                LIMIT 1
                """
            )
            global_row = cur.fetchone()
            cfg = dict(global_row) if global_row else _env_default_config()

            if domain:
                dom_key = f"domain:{_apex_host(domain)}"
                cur.execute(
                    """
                    SELECT config_key, enabled, interval_seconds, max_domains_per_cycle,
                           rate_limit_delay_ms, request_timeout_seconds, updated_by, updated_at
                    FROM domain_monitor_config
                    WHERE config_key = %s
                    LIMIT 1
                    """,
                    (dom_key,),
                )
                dom_row = cur.fetchone()
                if dom_row:
                    cfg = dict(dom_row)

        if cfg.get("updated_at") and hasattr(cfg["updated_at"], "isoformat"):
            cfg["updated_at"] = cfg["updated_at"].isoformat()
        return cfg
    except Exception as exc:
        logger.debug("Using default monitoring config (DB read skipped: %s)", exc)
        return _env_default_config()
    finally:
        if owns_conn and conn is not None:
            conn.close()


def list_monitoring_configs(conn=None) -> List[Dict[str, Any]]:
    owns_conn = conn is None
    if owns_conn:
        conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT config_key, enabled, interval_seconds, max_domains_per_cycle,
                       rate_limit_delay_ms, request_timeout_seconds, updated_by, updated_at
                FROM domain_monitor_config
                ORDER BY CASE WHEN config_key = 'global' THEN 0 ELSE 1 END, config_key ASC
                """
            )
            rows = []
            for r in cur.fetchall():
                item = dict(r)
                if item.get("updated_at") and hasattr(item["updated_at"], "isoformat"):
                    item["updated_at"] = item["updated_at"].isoformat()
                rows.append(item)
            return rows
    finally:
        if owns_conn and conn is not None:
            conn.close()


def notify_monitor_config_changed() -> None:
    if _CONFIG_WAKEUP_EVENT is not None:
        try:
            _CONFIG_WAKEUP_EVENT.set()
        except Exception:
            pass


def update_monitoring_config(
    enabled: Optional[bool] = None,
    interval_seconds: Optional[int] = None,
    max_domains_per_cycle: Optional[int] = None,
    rate_limit_delay_ms: Optional[int] = None,
    request_timeout_seconds: Optional[int] = None,
    updated_by: str = "ANALYST",
    domain: Optional[str] = None,
    conn=None,
) -> Dict[str, Any]:
    """Validate and persist global or per-domain monitoring configuration in PostgreSQL."""
    current = get_monitoring_config(conn=conn, domain=domain)
    new_enabled = bool(current["enabled"]) if enabled is None else bool(enabled)
    new_interval = int(current["interval_seconds"]) if interval_seconds is None else int(interval_seconds)
    new_max = int(current["max_domains_per_cycle"]) if max_domains_per_cycle is None else int(max_domains_per_cycle)
    new_delay = int(current["rate_limit_delay_ms"]) if rate_limit_delay_ms is None else int(rate_limit_delay_ms)
    new_timeout = int(current["request_timeout_seconds"]) if request_timeout_seconds is None else int(request_timeout_seconds)

    if not (60 <= new_interval <= 604800):
        raise ValueError("interval_seconds must be between 60 and 604800 seconds.")
    if not (1 <= new_max <= 100):
        raise ValueError("max_domains_per_cycle must be between 1 and 100.")
    if not (0 <= new_delay <= 60000):
        raise ValueError("rate_limit_delay_ms must be between 0 and 60000 ms.")
    if not (5 <= new_timeout <= 120):
        raise ValueError("request_timeout_seconds must be between 5 and 120 seconds.")

    cfg_key = f"domain:{_apex_host(domain)}" if domain else "global"
    owns_conn = conn is None
    if owns_conn:
        conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO domain_monitor_config (
                    config_key, enabled, interval_seconds, max_domains_per_cycle,
                    rate_limit_delay_ms, request_timeout_seconds, updated_by, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (config_key) DO UPDATE SET
                    enabled = EXCLUDED.enabled,
                    interval_seconds = EXCLUDED.interval_seconds,
                    max_domains_per_cycle = EXCLUDED.max_domains_per_cycle,
                    rate_limit_delay_ms = EXCLUDED.rate_limit_delay_ms,
                    request_timeout_seconds = EXCLUDED.request_timeout_seconds,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = NOW()
                RETURNING config_key, enabled, interval_seconds, max_domains_per_cycle,
                          rate_limit_delay_ms, request_timeout_seconds, updated_by, updated_at
                """,
                (cfg_key, new_enabled, new_interval, new_max, new_delay, new_timeout, updated_by),
            )
            saved = dict(cur.fetchone())
            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, details)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    updated_by,
                    "MONITOR_CONFIG_UPDATED",
                    "domain_monitor_config",
                    json.dumps({
                        "config_key": cfg_key,
                        "enabled": new_enabled,
                        "interval_seconds": new_interval,
                        "max_domains_per_cycle": new_max,
                        "rate_limit_delay_ms": new_delay,
                        "request_timeout_seconds": new_timeout,
                    }),
                ),
            )
        if owns_conn:
            conn.commit()
    finally:
        if owns_conn:
            conn.close()

    if saved.get("updated_at") and hasattr(saved["updated_at"], "isoformat"):
        saved["updated_at"] = saved["updated_at"].isoformat()
    notify_monitor_config_changed()
    return saved


def record_initial_monitoring_snapshot(
    conn,
    indicator_id: str,
    domain: str,
    zone_b: Dict[str, Any],
    blacklist_status: str = "Not Found",
) -> Optional[str]:
    """Save an initial investigation baseline snapshot in domain_monitor_snapshots (idempotent per evidence_id)."""
    d_low = _apex_host(domain)
    evidence_id = zone_b.get("evidence_id")
    if not d_low:
        return None

    state = build_monitoring_snapshot_state(d_low, zone_b, blacklist_status=blacklist_status)
    avail = state["availability"]
    cnt = state["content"]

    with conn.cursor() as cur:
        if evidence_id:
            cur.execute(
                """
                SELECT id FROM domain_monitor_snapshots
                WHERE LOWER(domain) = LOWER(%s)
                  AND baseline_evidence_id = %s
                  AND snapshot_type = 'initial'
                LIMIT 1
                """,
                (d_low, evidence_id),
            )
            existing = cur.fetchone()
            if existing:
                return str(existing["id"])

        cur.execute(
            """
            INSERT INTO domain_monitor_snapshots (
                indicator_id, domain, baseline_evidence_id, snapshot_type, checked_url,
                baseline_site_online, live_site_online,
                baseline_http_status, live_http_status,
                baseline_html_sha256, live_html_sha256,
                baseline_page_title, live_page_title,
                capture_failure_reason, drift_detected, alert_type,
                drift_summary, old_values, new_values, changes_detail,
                alerts_generated, trigger_source
            )
            VALUES (%s,%s,%s,'initial',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,FALSE,'BASELINE',%s,%s,%s,'[]'::jsonb,0,'investigation')
            RETURNING id
            """,
            (
                indicator_id,
                d_low,
                evidence_id,
                zone_b.get("original_url") or f"https://{d_low}",
                avail["site_online"],
                avail["site_online"],
                avail["http_status"],
                avail["http_status"],
                cnt["html_sha256"],
                cnt["html_sha256"],
                cnt["page_title"],
                cnt["page_title"],
                avail["capture_failure_reason"],
                json.dumps({"changes": [], "snapshot_type": "initial"}),
                json.dumps({}),
                json.dumps(state),
            ),
        )
        return str(cur.fetchone()["id"])


def _select_monitored_domains(
    conn,
    domain_filter: Optional[str] = None,
    limit: int = 25,
    respect_schedule: bool = False,
    global_interval_seconds: int = 1800,
) -> List[Dict[str, Any]]:
    """
    Select previously investigated domains along with their latest previous snapshot state
    (or evidence_vault baseline if no prior snapshot exists yet).
    """
    with conn.cursor() as cur:
        where_parts = ["i.indicator_type = 'domain'"]
        params: List[Any] = []
        if domain_filter:
            target_dom = _apex_host(domain_filter)
            if is_social_platform_domain(target_dom):
                return []
            where_parts.append("LOWER(i.normalized_value) = LOWER(%s)")
            params.append(target_dom)
        else:
            where_parts.append("LOWER(i.normalized_value) != ALL(%s)")
            params.append(sorted(SOCIAL_PLATFORM_DOMAINS))
            where_parts.append("i.correlation_status != 'Whitelisted or Benign'")
            where_parts.append("COALESCE(r.officer_final_category, r.ai_fraud_type, '') != 'Benign/legitimate website'")

        params.append(max(1, min(limit, 100)))
        cur.execute(
            f"""
            SELECT * FROM (
                SELECT DISTINCT ON (LOWER(i.normalized_value))
                    i.id AS indicator_id,
                    LOWER(i.normalized_value) AS domain,
                    e.id AS baseline_evidence_id,
                    e.original_url,
                    e.final_url,
                    e.http_status AS baseline_http_status,
                    e.html_sha256 AS baseline_html_sha256,
                    e.page_title AS baseline_page_title,
                    e.visible_text AS baseline_visible_text,
                    e.redirect_chain AS redirect_chain,
                    e.capture_failure_reason AS baseline_failure_reason,
                    e.detected_elements AS baseline_detected_elements,
                    e.domain_intel AS baseline_domain_intel,
                    (e.http_status IS NOT NULL AND e.capture_failure_reason IS NULL) AS baseline_site_online,
                    COALESCE(b.status, 'Not Found') AS baseline_blacklist_status,
                    r.risk_level,
                    r.officer_verification_status,
                    e.captured_at
                FROM evidence_vault e
                JOIN indicators i ON i.id = e.indicator_id
                LEFT JOIN risk_assessments r ON r.evidence_id = e.id
                LEFT JOIN blacklist_entries b ON LOWER(b.indicator_value) = LOWER(i.normalized_value)
                WHERE {' AND '.join(where_parts)}
                ORDER BY LOWER(i.normalized_value), e.captured_at DESC
            ) latest
            ORDER BY
                CASE latest.risk_level
                    WHEN 'Critical' THEN 1
                    WHEN 'High' THEN 2
                    WHEN 'Medium' THEN 3
                    ELSE 4
                END,
                latest.captured_at DESC
            LIMIT %s
            """,
            tuple(params),
        )
        rows = [dict(r) for r in cur.fetchall()]

        if not rows:
            return []

        # Attach latest monitoring snapshot & per-domain config for each selected domain
        now_utc = datetime.now(timezone.utc)
        filtered: List[Dict[str, Any]] = []
        for row in rows:
            dom = row["domain"]
            cur.execute(
                """
                SELECT id, new_values, checked_at, alert_type
                FROM domain_monitor_snapshots
                WHERE LOWER(domain) = LOWER(%s)
                  AND alert_type != 'ERROR'
                ORDER BY checked_at DESC
                LIMIT 1
                """,
                (dom,),
            )
            prev_snap = cur.fetchone()
            if prev_snap:
                row["previous_snapshot_id"] = str(prev_snap["id"])
                if prev_snap.get("new_values"):
                    row["previous_snapshot_state"] = prev_snap["new_values"]
                row["last_checked_at"] = prev_snap["checked_at"]
            else:
                row["previous_snapshot_id"] = None
                row["last_checked_at"] = None

            if respect_schedule:
                dom_cfg = get_monitoring_config(conn=conn, domain=dom)
                if not dom_cfg.get("enabled", True):
                    continue
                dom_interval = int(dom_cfg.get("interval_seconds") or global_interval_seconds)
                last_chk = row.get("last_checked_at")
                if last_chk is not None:
                    if last_chk.tzinfo is None:
                        last_chk = last_chk.replace(tzinfo=timezone.utc)
                    if (now_utc - last_chk) < timedelta(seconds=dom_interval):
                        continue

            filtered.append(row)

        return filtered


def _lookup_live_blacklist_status(conn, domain: str) -> str:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT status
            FROM blacklist_entries
            WHERE LOWER(indicator_value) = LOWER(%s)
            ORDER BY source_reliability DESC
            LIMIT 1
            """,
            (domain,),
        )
        row = cur.fetchone()
        return row["status"] if row else "Not Found"


def run_monitoring_cycle(
    trigger_source: str = "manual",
    domain: Optional[str] = None,
    limit: Optional[int] = None,
    probe_fn: Optional[Callable[[str, str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Re-check previously investigated domains via Zone B (live, bypassing cache),
    compare against the most recent snapshot, store old/new state, and generate alerts.
    Protected by both local mutex and Redis lock to avoid duplicate concurrent jobs.
    """
    if not _LOCAL_CYCLE_LOCK.acquire(blocking=False):
        return {
            "status": "skipped",
            "reason": "Another monitoring cycle is already running in this worker.",
            "monitored_domains": 0,
            "drift_alerts": 0,
            "results": [],
        }

    lock_token: Optional[str] = None
    conn = None
    try:
        lock_token = acquire_monitor_lock(ttl_seconds=300)
        if lock_token is None:
            return {
                "status": "skipped",
                "reason": "Another monitoring cycle is currently running (Redis lock active).",
                "monitored_domains": 0,
                "drift_alerts": 0,
                "results": [],
            }

        conn = get_db_conn()
        global_cfg = get_monitoring_config(conn=conn)
        if trigger_source == "scheduled" and not global_cfg.get("enabled", True):
            return {
                "status": "skipped",
                "reason": "Periodic monitoring is disabled in database configuration.",
                "monitored_domains": 0,
                "drift_alerts": 0,
                "results": [],
            }

        effective_limit = max(1, min(int(limit or global_cfg.get("max_domains_per_cycle") or DEFAULT_MAX_DOMAINS), 100))
        delay_seconds = max(0.0, min(60.0, float(global_cfg.get("rate_limit_delay_ms", DEFAULT_RATE_LIMIT_DELAY_MS)) / 1000.0))
        global_interval = int(global_cfg.get("interval_seconds") or MONITOR_INTERVAL_SECONDS)

        started_at = datetime.now(timezone.utc).isoformat()
        targets = _select_monitored_domains(
            conn,
            domain_filter=domain,
            limit=effective_limit,
            respect_schedule=(trigger_source == "scheduled" and not domain),
            global_interval_seconds=global_interval,
        )

        results: List[Dict[str, Any]] = []
        total_drift_snapshots = 0
        total_alerts_generated = 0
        fetcher = probe_fn or (lambda d, u: fetch_zone_b_raw(d, u, mobile_emulation=False, force_rescan=True))

        for idx, t in enumerate(targets):
            if idx > 0 and delay_seconds > 0:
                time.sleep(delay_seconds)

            dom = t["domain"]
            url = t["original_url"] or f"https://{dom}"
            live: Dict[str, Any] = {}
            err_msg: Optional[str] = None

            try:
                live = fetcher(dom, url)
                if live.get("ssrf_blocked"):
                    err_msg = "SSRF/Access denied"
                elif live.get("transport_error") or live.get("capture_failure_reason") == "Timeout":
                    err_msg = live.get("capture_failure_reason") or "Zone B probe error"
            except Exception as exc:
                err_msg = str(exc)
                live = {
                    "site_online": False,
                    "http_status": None,
                    "capture_failure_reason": "Timeout" if "timeout" in err_msg.lower() else "Page unavailable",
                    "page_title": None,
                    "html_sha256": None,
                }

            prev_state = _baseline_row_to_state(t)
            if err_msg:
                diff = compare_monitoring_snapshots(prev_state, prev_state, error_msg=err_msg)
            else:
                live_bl = _lookup_live_blacklist_status(conn, dom)
                curr_state = build_monitoring_snapshot_state(dom, live, blacklist_status=live_bl)
                diff = compare_monitoring_snapshots(prev_state, curr_state, error_msg=None)

            drift_detected = diff["drift_detected"]
            alert_type = diff["alert_type"]
            drift_summary = diff["drift_summary"]
            alerts_list = diff["alerts"]

            if drift_detected:
                total_drift_snapshots += 1
                invalidate_zone_b_cache(dom)

            prev_avail = prev_state.get("availability") or {}
            curr_avail = diff["new_values"].get("availability") or {}
            prev_cnt = prev_state.get("content") or {}
            curr_cnt = diff["new_values"].get("content") or {}

            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO domain_monitor_snapshots (
                        indicator_id, domain, baseline_evidence_id, previous_snapshot_id,
                        snapshot_type, checked_url,
                        baseline_site_online, live_site_online,
                        baseline_http_status, live_http_status,
                        baseline_html_sha256, live_html_sha256,
                        baseline_page_title, live_page_title,
                        capture_failure_reason, drift_detected, alert_type,
                        drift_summary, old_values, new_values, changes_detail,
                        alerts_generated, trigger_source
                    )
                    VALUES (%s,%s,%s,%s,'periodic',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id, checked_at
                    """,
                    (
                        t["indicator_id"],
                        dom,
                        t["baseline_evidence_id"],
                        t.get("previous_snapshot_id"),
                        url,
                        bool(prev_avail.get("site_online")),
                        bool(curr_avail.get("site_online")) if not err_msg else False,
                        prev_avail.get("http_status"),
                        curr_avail.get("http_status") if not err_msg else None,
                        prev_cnt.get("html_sha256"),
                        curr_cnt.get("html_sha256") if not err_msg else None,
                        prev_cnt.get("page_title"),
                        curr_cnt.get("page_title") if not err_msg else None,
                        live.get("capture_failure_reason") or err_msg,
                        drift_detected,
                        alert_type,
                        json.dumps(drift_summary),
                        json.dumps(diff["old_values"]),
                        json.dumps(diff["new_values"]),
                        json.dumps(diff["changes_detail"]),
                        len(alerts_list),
                        trigger_source,
                    ),
                )
                inserted = cur.fetchone()
                snap_id = str(inserted["id"])

                for al in alerts_list:
                    cur.execute(
                        """
                        INSERT INTO domain_monitor_alerts (
                            snapshot_id, indicator_id, domain, alert_type, severity,
                            title, description, old_value, new_value
                        )
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (
                            snap_id,
                            t["indicator_id"],
                            dom,
                            al["alert_type"],
                            al["severity"],
                            al["title"],
                            al["description"],
                            json.dumps(al["old_value"]),
                            json.dumps(al["new_value"]),
                        ),
                    )
                    total_alerts_generated += 1

            results.append({
                "snapshot_id": snap_id,
                "domain": dom,
                "checked_url": url,
                "alert_type": alert_type,
                "drift_detected": drift_detected,
                "baseline_http_status": prev_avail.get("http_status"),
                "live_http_status": curr_avail.get("http_status") if not err_msg else None,
                "baseline_site_online": bool(prev_avail.get("site_online")),
                "live_site_online": bool(curr_avail.get("site_online")) if not err_msg else False,
                "content_changed": drift_summary.get("html_hash_changed", False),
                "changes": diff["changes"],
                "changes_detail": diff["changes_detail"],
                "alerts_generated": len(alerts_list),
                "trigger_source": trigger_source,
                "checked_at": inserted["checked_at"].isoformat(),
            })

        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, details)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    f"KAAVAL_MONITOR_{trigger_source.upper()}",
                    "PERIODIC_DRIFT_CHECK",
                    "domain_watchlist",
                    json.dumps({
                        "trigger_source": trigger_source,
                        "monitored_domains": len(results),
                        "drift_alerts": total_drift_snapshots,
                        "alerts_generated": total_alerts_generated,
                    }),
                ),
            )
        conn.commit()

        finished_at = datetime.now(timezone.utc).isoformat()
        state = {
            "status": "completed",
            "trigger_source": trigger_source,
            "started_at": started_at,
            "finished_at": finished_at,
            "monitored_domains": len(results),
            "drift_alerts": total_drift_snapshots,
            "alerts_generated": total_alerts_generated,
        }
        set_monitor_state(state)

        return {
            "status": "completed",
            "trigger_source": trigger_source,
            "monitored_domains": len(results),
            "drift_alerts": total_drift_snapshots,
            "alerts_generated": total_alerts_generated,
            "checked_at": finished_at,
            "results": results,
        }
    finally:
        if conn is not None:
            conn.close()
        release_monitor_lock(lock_token)
        _LOCAL_CYCLE_LOCK.release()


def get_monitoring_status() -> Dict[str, Any]:
    redis_status = get_redis_status()
    last_run = get_monitor_state()

    conn = get_db_conn()
    try:
        cfg = get_monitoring_config(conn=conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_snapshots,
                    COUNT(*) FILTER (WHERE drift_detected = TRUE) AS total_drift_alerts,
                    MAX(checked_at) AS last_snapshot_at
                FROM domain_monitor_snapshots
                """
            )
            agg = cur.fetchone()
            cur.execute(
                """
                SELECT COUNT(DISTINCT domain) AS recent_alert_domains
                FROM (
                    SELECT DISTINCT ON (domain) domain, drift_detected
                    FROM domain_monitor_snapshots
                    ORDER BY domain, checked_at DESC
                ) s
                WHERE drift_detected = TRUE
                """
            )
            active_alerts = cur.fetchone()["recent_alert_domains"]
            cur.execute(
                "SELECT COUNT(*) AS unack_cnt FROM domain_monitor_alerts WHERE acknowledged = FALSE"
            )
            unack_alerts = cur.fetchone()["unack_cnt"]
    finally:
        conn.close()

    return {
        "monitor_enabled": bool(cfg.get("enabled", MONITOR_ENABLED)),
        "interval_seconds": int(cfg.get("interval_seconds", MONITOR_INTERVAL_SECONDS)),
        "max_domains_per_cycle": int(cfg.get("max_domains_per_cycle", DEFAULT_MAX_DOMAINS)),
        "rate_limit_delay_ms": int(cfg.get("rate_limit_delay_ms", DEFAULT_RATE_LIMIT_DELAY_MS)),
        "request_timeout_seconds": int(cfg.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS)),
        "config": cfg,
        "redis": redis_status,
        "last_run": last_run,
        "total_snapshots": int(agg["total_snapshots"] or 0),
        "total_drift_alerts": int(agg["total_drift_alerts"] or 0),
        "active_drift_domains": int(active_alerts or 0),
        "unacknowledged_alerts": int(unack_alerts or 0),
        "last_snapshot_at": agg["last_snapshot_at"].isoformat() if agg["last_snapshot_at"] else None,
    }


def list_monitoring_history(
    domain: Optional[str] = None,
    drift_only: bool = False,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            where_parts = ["1=1"]
            params: List[Any] = []
            if domain:
                where_parts.append("LOWER(domain) = LOWER(%s)")
                params.append(_apex_host(domain))
            if drift_only:
                where_parts.append("drift_detected = TRUE")
            params.append(max(1, min(limit, 200)))
            cur.execute(
                f"""
                SELECT id, domain, snapshot_type, previous_snapshot_id, checked_url,
                       baseline_site_online, live_site_online,
                       baseline_http_status, live_http_status,
                       baseline_html_sha256, live_html_sha256,
                       baseline_page_title, live_page_title, capture_failure_reason,
                       drift_detected, alert_type, drift_summary,
                       old_values, new_values, changes_detail, alerts_generated,
                       trigger_source, checked_at
                FROM domain_monitor_snapshots
                WHERE {' AND '.join(where_parts)}
                ORDER BY checked_at DESC
                LIMIT %s
                """,
                tuple(params),
            )
            return cur.fetchall()
    finally:
        conn.close()


def list_monitoring_alerts(
    domain: Optional[str] = None,
    severity: Optional[str] = None,
    unacknowledged_only: bool = False,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            where_parts = ["1=1"]
            params: List[Any] = []
            if domain:
                where_parts.append("LOWER(domain) = LOWER(%s)")
                params.append(_apex_host(domain))
            if severity:
                where_parts.append("LOWER(severity) = LOWER(%s)")
                params.append(severity.strip())
            if unacknowledged_only:
                where_parts.append("acknowledged = FALSE")
            params.append(max(1, min(limit, 200)))
            cur.execute(
                f"""
                SELECT id, snapshot_id, indicator_id, domain, alert_type, severity,
                       title, description, old_value, new_value,
                       acknowledged, acknowledged_by, acknowledged_at, created_at
                FROM domain_monitor_alerts
                WHERE {' AND '.join(where_parts)}
                ORDER BY created_at DESC
                LIMIT %s
                """,
                tuple(params),
            )
            return cur.fetchall()
    finally:
        conn.close()


def acknowledge_monitoring_alert(alert_id: str, actor_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE domain_monitor_alerts
                SET acknowledged = TRUE,
                    acknowledged_by = %s,
                    acknowledged_at = NOW()
                WHERE id = %s
                RETURNING id, domain, alert_type, severity, acknowledged, acknowledged_by, acknowledged_at
                """,
                (actor_id, alert_id),
            )
            row = cur.fetchone()
            if not row:
                return None
            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (actor_id, "MONITOR_ALERT_ACKNOWLEDGED", "domain_monitor_alert", alert_id, json.dumps({"domain": row["domain"]})),
            )
        conn.commit()
        return dict(row)
    finally:
        conn.close()


def get_domain_operational_statuses(conn, domains: List[str]) -> Dict[str, Dict[str, Any]]:
    """
    Derive 'Under Monitoring' and 'Previously Actioned' lifecycle statuses for normalized domains
    directly from PostgreSQL state (`domain_monitor_config`, `domain_monitor_snapshots`,
    `risk_assessments`, and `audit_log`).
    """
    norm_domains = sorted({_apex_host(d) for d in (domains or []) if _apex_host(d)})
    if not norm_domains:
        return {}

    global_enabled = MONITOR_ENABLED
    per_domain_enabled: Dict[str, bool] = {}
    snap_info: Dict[str, Dict[str, Any]] = {}
    action_info: Dict[str, Dict[str, Any]] = {}

    try:
        with conn.cursor() as cur:
            dom_keys = [f"domain:{d}" for d in norm_domains]
            cur.execute(
                """
                SELECT config_key, enabled
                FROM domain_monitor_config
                WHERE config_key = 'global' OR config_key = ANY(%s)
                """,
                (dom_keys,),
            )
            for row in cur.fetchall() or []:
                ck = str(row.get("config_key") or "")
                if ck == "global":
                    global_enabled = bool(row.get("enabled"))
                elif ck.startswith("domain:"):
                    per_domain_enabled[ck.removeprefix("domain:")] = bool(row.get("enabled"))

            cur.execute(
                """
                SELECT LOWER(domain) AS domain,
                       COUNT(*) AS snap_count,
                       MAX(checked_at) AS last_checked_at,
                       MAX(CASE WHEN alert_type = 'TAKEDOWN' THEN 1 ELSE 0 END) AS has_takedown
                FROM domain_monitor_snapshots
                WHERE LOWER(domain) = ANY(%s)
                GROUP BY LOWER(domain)
                """,
                (norm_domains,),
            )
            for row in cur.fetchall() or []:
                d = str(row.get("domain") or "").lower()
                if d:
                    snap_info[d] = {
                        "snap_count": int(row.get("snap_count") or 0),
                        "last_checked_at": row.get("last_checked_at"),
                        "has_takedown": bool(row.get("has_takedown")),
                        "latest_alert_type": row.get("alert_type"),
                    }

            cur.execute(
                """
                SELECT DISTINCT ON (LOWER(domain))
                       LOWER(domain) AS domain,
                       alert_type,
                       checked_at
                FROM domain_monitor_snapshots
                WHERE LOWER(domain) = ANY(%s)
                ORDER BY LOWER(domain), checked_at DESC
                """,
                (norm_domains,),
            )
            for row in cur.fetchall() or []:
                d = str(row.get("domain") or "").lower()
                if d:
                    entry = snap_info.setdefault(d, {"snap_count": 1, "has_takedown": False})
                    entry["latest_alert_type"] = row.get("alert_type")
                    entry["last_checked_at"] = entry.get("last_checked_at") or row.get("checked_at")

            cur.execute(
                """
                SELECT LOWER(i.normalized_value) AS domain,
                       COUNT(*) FILTER (
                           WHERE r.nodal_approval_status = 'Approved'
                              OR (
                                  r.officer_verification_status IN ('Confirmed', 'Modified')
                                  AND COALESCE(r.action_recommended, '') IN ('Block', 'Freeze', 'Takedown', 'Notice')
                              )
                       ) AS prior_action_count,
                       COUNT(*) FILTER (
                           WHERE r.nodal_approval_status = 'Approved'
                       ) AS nodal_approved_count,
                       COUNT(*) FILTER (
                           WHERE COALESCE(r.action_recommended, '') = 'Monitor'
                             AND COALESCE(r.officer_verification_status, '') NOT IN ('Rejected', 'Benign/False Positive')
                       ) AS monitor_rec_count,
                       COUNT(*) FILTER (
                           WHERE EXISTS (
                               SELECT 1 FROM audit_log al
                               WHERE al.entity_type = 'risk_assessment'
                                 AND al.entity_id = r.id
                                 AND al.action IN ('LEGAL_DOCS_GENERATED', 'NODAL_TAKEDOWN_APPROVAL')
                                 AND (
                                     al.action != 'NODAL_TAKEDOWN_APPROVAL'
                                     OR COALESCE(al.details->>'decision', '') = 'Approved'
                                 )
                           )
                       ) AS legal_audit_count
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                WHERE i.indicator_type = 'domain'
                  AND LOWER(i.normalized_value) = ANY(%s)
                GROUP BY LOWER(i.normalized_value)
                """,
                (norm_domains,),
            )
            for row in cur.fetchall() or []:
                d = str(row.get("domain") or "").lower()
                if d:
                    action_info[d] = {
                        "prior_action_count": int(row.get("prior_action_count") or 0),
                        "nodal_approved_count": int(row.get("nodal_approved_count") or 0),
                        "monitor_rec_count": int(row.get("monitor_rec_count") or 0),
                        "legal_audit_count": int(row.get("legal_audit_count") or 0),
                    }
    except Exception as exc:
        logger.debug("Operational status query skipped/partial: %s", exc)

    results: Dict[str, Dict[str, Any]] = {}
    for d in norm_domains:
        sn = snap_info.get(d, {})
        ac = action_info.get(d, {})
        snap_count = int(sn.get("snap_count") or 0)
        latest_alert = sn.get("latest_alert_type")
        has_takedown = bool(sn.get("has_takedown"))

        dom_enabled = per_domain_enabled[d] if d in per_domain_enabled else global_enabled
        explicit_dom_enabled = bool(d in per_domain_enabled and per_domain_enabled[d])
        has_monitor_rec = int(ac.get("monitor_rec_count") or 0) > 0
        under_monitoring = bool(
            dom_enabled
            and (
                (snap_count > 0 and latest_alert != "TAKEDOWN")
                or explicit_dom_enabled
                or has_monitor_rec
            )
        )

        prior_actions = (
            int(ac.get("prior_action_count") or 0)
            + int(ac.get("legal_audit_count") or 0)
            + (1 if has_takedown else 0)
        )
        previously_actioned = prior_actions > 0

        statuses: List[str] = []
        if under_monitoring:
            statuses.append("Under Monitoring")
        if previously_actioned:
            statuses.append("Previously Actioned")

        last_chk = sn.get("last_checked_at")
        if last_chk and hasattr(last_chk, "isoformat"):
            last_chk = last_chk.isoformat()

        results[d] = {
            "under_monitoring": under_monitoring,
            "previously_actioned": previously_actioned,
            "operational_statuses": statuses,
            "monitor_snapshot_count": snap_count,
            "latest_monitor_alert_type": latest_alert,
            "latest_monitor_checked_at": last_chk,
            "prior_action_count": prior_actions,
            "nodal_approved_count": int(ac.get("nodal_approved_count") or 0),
        }
    return results


async def monitor_scheduler_loop(stop_event: asyncio.Event) -> None:
    """Periodic asyncio worker reading DB config dynamically and running scheduled checks at configured intervals."""
    global _CONFIG_WAKEUP_EVENT
    _CONFIG_WAKEUP_EVENT = asyncio.Event()
    logger.info("Periodic domain monitor scheduler initialized.")

    while not stop_event.is_set():
        cfg = await asyncio.to_thread(get_monitoring_config)
        enabled = bool(cfg.get("enabled", MONITOR_ENABLED))
        interval = max(60, int(cfg.get("interval_seconds", MONITOR_INTERVAL_SECONDS)))

        # Wait for configured interval (or immediate wakeup on config update / stop)
        wait_timeout = interval if enabled else 60
        stop_task = asyncio.create_task(stop_event.wait())
        wake_task = asyncio.create_task(_CONFIG_WAKEUP_EVENT.wait())
        try:
            done, pending = await asyncio.wait(
                {stop_task, wake_task},
                timeout=wait_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
            if stop_event.is_set():
                break
            if wake_task in done:
                _CONFIG_WAKEUP_EVENT.clear()
                continue
        except asyncio.CancelledError:
            stop_task.cancel()
            wake_task.cancel()
            break

        if not enabled:
            continue

        try:
            summary = await asyncio.to_thread(run_monitoring_cycle, "scheduled")
            logger.info(
                "Scheduled monitor cycle finished: status=%s monitored=%s alerts=%s",
                summary.get("status"),
                summary.get("monitored_domains"),
                summary.get("alerts_generated"),
            )
        except Exception as exc:
            logger.warning("Scheduled monitor cycle failed: %s", exc)
