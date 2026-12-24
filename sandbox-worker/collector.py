import asyncio
import base64
import os
import re
import ssl
import socket
import hashlib
import ipaddress
from io import BytesIO
from urllib.parse import urlparse, urljoin
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

import dns.resolver
import httpx
import whois
from bs4 import BeautifulSoup
from PIL import Image
from pyzbar.pyzbar import decode as decode_qr
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from playwright.async_api import async_playwright, TimeoutError as PWTimeout

from ssrf_guard import (
    DNSResolutionError,
    MAX_RESPONSE_BYTES,
    ResponseTooLargeError,
    SSRFBlockedError,
    pinned_http_fetch,
    resolve_and_pin_url,
    resolve_and_validate_redirects_pinned,
)

app = FastAPI(title="Kaaval-AI Zone B — Isolated Intelligence Collection Node")

EVIDENCE_DIR = "/app/evidence_store"
os.makedirs(EVIDENCE_DIR, exist_ok=True)


class CollectRequest(BaseModel):
    url: str
    domain: Optional[str] = None
    mobile_emulation: bool = False


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_url_target(target_url: str) -> Optional[str]:
    try:
        resolve_and_pin_url(target_url)
        return None
    except DNSResolutionError:
        return "DNS_FAIL"
    except SSRFBlockedError as exc:
        return str(exc)


async def resolve_and_validate_redirects(start_url: str, max_hops: int = 10) -> List[str]:
    """Walk HTTP redirects hop-by-hop with DNS pinning and strict SSRF boundary checks."""
    try:
        return await resolve_and_validate_redirects_pinned(start_url, max_hops=max_hops, max_bytes=MAX_RESPONSE_BYTES)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered: {exc}")

def _parse_ssl_time(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(ts_str.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _query_authorised_passive_dns(domain: str) -> Dict[str, Any]:
    """Query an explicitly configured authorised passive DNS source; never fabricates history."""
    pdns_url = (os.getenv("KAAVAL_PASSIVE_DNS_URL") or "").strip()
    pdns_key = (os.getenv("KAAVAL_PASSIVE_DNS_API_KEY") or "").strip()
    if not pdns_url or not pdns_key:
        return {"available": False, "source": None, "records": []}
    try:
        endpoint = pdns_url.rstrip("/") + f"/{domain}"
        with httpx.Client(timeout=4.0) as client:
            resp = client.get(endpoint, headers={"Authorization": f"Bearer {pdns_key}", "X-API-Key": pdns_key})
            if resp.status_code != 200:
                return {"available": False, "source": pdns_url, "records": []}
            data = resp.json()
            records = data.get("records") if isinstance(data, dict) else (data if isinstance(data, list) else [])
            bounded = [r for r in records[:25] if isinstance(r, dict)]
            return {"available": True, "source": "authorised_passive_dns", "records": bounded}
    except Exception:
        return {"available": False, "source": "authorised_passive_dns", "records": []}


def _populate_cert_fields(intel: Dict[str, Any], cert: Dict[str, Any], der_cert: Optional[bytes]) -> None:
    if der_cert:
        intel["ssl_sha256_fingerprint"] = hashlib.sha256(der_cert).hexdigest()
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    intel["ssl_issuer"] = issuer.get("organizationName") or issuer.get("commonName")
    intel["ssl_subject"] = subject.get("commonName") or subject.get("organizationName")
    intel["ssl_valid_from"] = cert.get("notBefore")
    intel["ssl_valid_to"] = cert.get("notAfter")
    intel["ssl_serial_number"] = cert.get("serialNumber")
    san_entries = [v for k, v in cert.get("subjectAltName", []) if k.lower() == "dns"]
    intel["ssl_san"] = list(dict.fromkeys(san_entries))[:25]


def collect_domain_intel(domain: str, response_headers: Dict[str, str], dns_failed: bool = False) -> Dict[str, Any]:
    intel: Dict[str, Any] = {
        "registrar": None,
        "creation_date": None,
        "expiry_date": None,
        "domain_age_days": None,
        "status": None,
        "domain_statuses": [],
        "abuse_email": None,
        "abuse_contact": None,
        "legal_email": None,
        "dns_a": [],
        "dns_aaaa": [],
        "dns_ns": [],
        "dns_mx": [],
        "dns_txt": [],
        "dns_cname": [],
        "dns_records": {"A": [], "AAAA": [], "NS": [], "MX": [], "TXT": [], "CNAME": []},
        "resolved_ips": [],
        "ip": None,
        "asn": None,
        "hosting_provider": "Unknown",
        "hosting_organisation": None,
        "cdn_proxy": "None",
        "ssl_issuer": None,
        "ssl_subject": None,
        "ssl_valid_from": None,
        "ssl_valid_to": None,
        "ssl_serial_number": None,
        "ssl_sha256_fingerprint": None,
        "ssl_san": [],
        "ssl_is_valid": None,
        "ssl_verification_error": None,
        "ssl_days_remaining": None,
        "historical_dns": {"available": False, "source": None, "records": []},
    }
    if not domain or dns_failed:
        return intel

    # 1. DNS A / AAAA / NS / MX / TXT / CNAME
    for rtype, key in [
        ("A", "dns_a"),
        ("AAAA", "dns_aaaa"),
        ("NS", "dns_ns"),
        ("MX", "dns_mx"),
        ("TXT", "dns_txt"),
        ("CNAME", "dns_cname"),
    ]:
        try:
            ans = dns.resolver.resolve(domain, rtype, lifetime=4.0)
            vals = [str(r).strip('"').rstrip(".") for r in ans]
            intel[key] = list(dict.fromkeys(vals))[:25]
            intel["dns_records"][rtype] = intel[key]
        except Exception:
            pass

    intel["resolved_ips"] = list(dict.fromkeys(intel["dns_a"] + intel["dns_aaaa"]))
    if intel["resolved_ips"]:
        intel["ip"] = intel["dns_a"][0] if intel["dns_a"] else intel["resolved_ips"][0]
        try:
            ip_obj = ipaddress.ip_address(intel["ip"])
            if ip_obj.is_global:
                if ip_obj.version == 4:
                    rev = ".".join(reversed(intel["ip"].split(".")))
                    cymru_q = f"{rev}.origin.asn.cymru.com"
                else:
                    nibbles = ip_obj.exploded.replace(":", "")
                    rev = ".".join(reversed(nibbles))
                    cymru_q = f"{rev}.origin6.asn.cymru.com"
                txt_ans = dns.resolver.resolve(cymru_q, "TXT", lifetime=3.0)
                first_txt = str(next(iter(txt_ans))).strip('"')
                parts = [p.strip() for p in first_txt.split("|")]
                if parts and parts[0]:
                    asn_num = parts[0].split()[0]
                    intel["asn"] = f"AS{asn_num}" if not asn_num.upper().startswith("AS") else asn_num.upper()
                    try:
                        as_txt = dns.resolver.resolve(f"AS{asn_num}.asn.cymru.com", "TXT", lifetime=3.0)
                        as_parts = [p.strip() for p in str(next(iter(as_txt))).strip('"').split("|")]
                        if len(as_parts) >= 5 and as_parts[4]:
                            intel["hosting_provider"] = as_parts[4]
                            intel["hosting_organisation"] = as_parts[4]
                    except Exception:
                        pass
        except Exception:
            pass

    # 2. CDN / Proxy Fingerprinting
    srv = response_headers.get("server", "").lower()
    ns_joined = " ".join(intel["dns_ns"]).lower()
    if "cloudflare" in srv or "cloudflare" in ns_joined:
        intel["cdn_proxy"] = "Cloudflare"
    elif "akamai" in srv or "akamai" in ns_joined:
        intel["cdn_proxy"] = "Akamai"
    elif "fastly" in srv:
        intel["cdn_proxy"] = "Fastly"

    # 3. WHOIS Lookup (with status list & abuse contact extraction)
    try:
        w = whois.whois(domain)
        intel["registrar"] = str(w.registrar[0] if isinstance(w.registrar, list) else w.registrar) if w.registrar else None
        cdate = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        edate = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        if isinstance(cdate, datetime):
            intel["creation_date"] = cdate.strftime("%Y-%m-%d")
            intel["domain_age_days"] = max(0, (datetime.now() - cdate.replace(tzinfo=None)).days)
        if isinstance(edate, datetime):
            intel["expiry_date"] = edate.strftime("%Y-%m-%d")
        statuses_raw = w.status if isinstance(w.status, list) else ([w.status] if w.status else [])
        intel["domain_statuses"] = list(dict.fromkeys(str(s).strip() for s in statuses_raw if s))
        intel["status"] = intel["domain_statuses"][0] if intel["domain_statuses"] else None
        emails = w.emails if isinstance(w.emails, list) else ([w.emails] if w.emails else [])
        for em in emails:
            em_s = str(em).strip()
            if "abuse" in em_s.lower() and not intel["abuse_email"]:
                intel["abuse_email"] = em_s
                intel["abuse_contact"] = em_s
            elif not intel["legal_email"]:
                intel["legal_email"] = em_s
        if not intel["abuse_contact"] and intel["legal_email"]:
            intel["abuse_contact"] = intel["legal_email"]
    except Exception:
        pass

    # 4. SSL Certificate Inspection (pinned to validated public IP to honor SSRF boundary)
    try:
        target = resolve_and_pin_url(f"https://{domain}")
        verified_ok = False
        cert: Dict[str, Any] = {}
        der_cert: Optional[bytes] = None
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(4.0)
                s.connect((target.pinned_ip, 443))
                cert = s.getpeercert() or {}
                der_cert = s.getpeercert(binary_form=True)
                verified_ok = True
        except ssl.SSLError as verify_exc:
            intel["ssl_verification_error"] = getattr(verify_exc, "verify_message", None) or str(verify_exc)
            intel["ssl_is_valid"] = False
            # Fallback unverified handshake solely to inspect the presented certificate metadata
            ctx_noverify = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_noverify.check_hostname = False
            ctx_noverify.verify_mode = ssl.CERT_NONE
            with ctx_noverify.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(4.0)
                s.connect((target.pinned_ip, 443))
                der_cert = s.getpeercert(binary_form=True)
            if der_cert:
                import tempfile
                pem = ssl.DER_cert_to_PEM_cert(der_cert)
                tmp_path = None
                try:
                    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                        tf.write(pem)
                        tmp_path = tf.name
                    cert = ssl._ssl._test_decode_cert(tmp_path) or {}
                finally:
                    if tmp_path and os.path.exists(tmp_path):
                        os.unlink(tmp_path)

        if cert or der_cert:
            _populate_cert_fields(intel, cert, der_cert)
            dt_from = _parse_ssl_time(intel["ssl_valid_from"])
            dt_to = _parse_ssl_time(intel["ssl_valid_to"])
            now_utc = datetime.now(timezone.utc)
            if dt_to is not None:
                intel["ssl_days_remaining"] = (dt_to - now_utc).days
                dates_ok = (dt_from is None or dt_from <= now_utc) and (now_utc <= dt_to)
                intel["ssl_is_valid"] = bool(verified_ok and dates_ok)
            elif not verified_ok:
                intel["ssl_is_valid"] = False
    except Exception:
        pass

    # 5. Authorised Historical / Passive DNS (if configured; never fabricated)
    intel["historical_dns"] = _query_authorised_passive_dns(domain)

    return intel

def map_failure_enum(err_msg: str, http_status: Optional[int], visible_text: str) -> Optional[str]:
    low = (err_msg or "").lower()
    txt = (visible_text or "").lower()
    if "err_name_not_resolved" in low or "dns_fail" in low:
        return "DNS resolution failure"
    if "timeout" in low:
        return "Timeout"
    if http_status == 403 or "access denied" in txt:
        return "Access denied"
    if http_status == 404 or http_status == 410:
        return "Page unavailable"
    if any(k in txt for k in ["captcha", "verify you are human", "cf-challenge"]):
        return "CAPTCHA/bot protection"
    if "geo-blocked" in txt or "not available in your country" in txt:
        return "Geo-blocked"
    if "account suspended" in txt:
        return "Account suspended"
    if "domain expired" in txt or "domain has expired" in txt:
        return "Domain expired"
    if err_msg:
        return "Page unavailable"
    return None

@app.get("/health")
def health():
    return {"status": "ok", "zone": "Zone B (Isolated Playwright + OSINT Sandbox)"}

@app.post("/collect")
async def collect_url(req: CollectRequest):
    url = req.url.strip()
    captured_at = datetime.now(timezone.utc).isoformat()

    # SSRF / Private-IP / Cloud Metadata Pre-Flight & Hop-by-Hop Redirect Gate
    pre_block = validate_url_target(url)
    if pre_block and pre_block != "DNS_FAIL":
        raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered: {pre_block}")

    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    target_domain = (req.domain or host).strip().rstrip(".").lower()
    if target_domain:
        dom_block = validate_url_target(f"https://{target_domain}/")
        if dom_block and dom_block != "DNS_FAIL":
            raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered on domain: {dom_block}")

    validated_chain = await resolve_and_validate_redirects(url)
    if validated_chain == ["DNS_FAIL"] or pre_block == "DNS_FAIL":
        return {
            "site_online": False,
            "original_url": url,
            "final_url": None,
            "http_status": None,
            "redirect_chain": [],
            "capture_failure_reason": "DNS resolution failure",
            "page_title": None,
            "visible_text": "",
            "detected_elements": {},
            "decoded_qr_payloads": [],
            "domain_intel": collect_domain_intel(target_domain, {}, dns_failed=True),
            "screenshot_path": None,
            "screenshot_sha256": None,
            "html_path": None,
            "html_sha256": None,
            "captured_at": captured_at,
        }

    redirect_chain: List[str] = list(validated_chain)
    response_headers: Dict[str, str] = {}
    http_status: Optional[int] = None
    final_url: Optional[str] = None
    page_title: Optional[str] = None
    visible_text = ""
    html_content = ""
    screenshot_bytes: Optional[bytes] = None
    decoded_qrs: List[str] = []
    err_msg = ""
    ssrf_block_error: Optional[str] = None

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-blink-features=AutomationControlled",
                "--disable-background-networking",
                "--disable-default-apps",
                "--disable-extensions",
                "--dns-prefetch-disable",
                "--no-first-run",
                "--disable-sync",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--host-resolver-rules=MAP * ~NOTFOUND",
            ],
        )
        ua = (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
            if req.mobile_emulation
            else "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
        viewport = {"width": 390, "height": 844} if req.mobile_emulation else {"width": 1280, "height": 800}

        context = await browser.new_context(
            locale="en-IN",
            accept_downloads=False,  # Strict no-download policy
            user_agent=ua,
            viewport=viewport,
            ignore_https_errors=True,
        )
        page = await context.new_page()

        # Mid-flight connection-boundary SSRF guard: every HTTP/HTTPS request uses pinned DNS + size limits
        async def route_guard(route):
            nonlocal ssrf_block_error
            req_url = route.request.url
            scheme = (urlparse(req_url).scheme or "").lower()
            if scheme in ("about", "data", "blob") and not route.request.is_navigation_request():
                await route.continue_()
                return
            if scheme not in ("http", "https"):
                if route.request.is_navigation_request() and ssrf_block_error is None:
                    ssrf_block_error = f"Blocked URL scheme: {scheme or 'missing'}"
                await route.abort("blockedbyclient")
                return

            try:
                _, status_code, resp_headers, body_bytes = await pinned_http_fetch(
                    req_url,
                    method=route.request.method,
                    request_headers=route.request.headers,
                    max_bytes=MAX_RESPONSE_BYTES,
                )
            except SSRFBlockedError as exc:
                if route.request.is_navigation_request() and ssrf_block_error is None:
                    ssrf_block_error = str(exc)
                await route.abort("blockedbyclient")
                return
            except ResponseTooLargeError as exc:
                if route.request.is_navigation_request() and ssrf_block_error is None:
                    ssrf_block_error = str(exc)
                await route.abort("blockedbyclient")
                return
            except Exception:
                await route.abort("failed")
                return

            if status_code in (301, 302, 303, 307, 308):
                loc = resp_headers.get("location")
                if loc:
                    next_url = urljoin(req_url, loc)
                    if next_url not in redirect_chain:
                        redirect_chain.append(next_url)
                    b_redir = validate_url_target(next_url)
                    if b_redir and b_redir != "DNS_FAIL":
                        if route.request.is_navigation_request() and ssrf_block_error is None:
                            ssrf_block_error = b_redir
                        await route.abort("blockedbyclient")
                        return

            await route.fulfill(status=status_code, headers=resp_headers, body=body_bytes)

        await page.route("**/*", route_guard)
        page.on("response", lambda r: redirect_chain.append(r.url) if r.status in (301, 302, 303, 307, 308) and r.url not in redirect_chain else None)

        try:
            resp = await page.goto(url, wait_until="domcontentloaded", timeout=12000)
            if ssrf_block_error:
                raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered: {ssrf_block_error}")
            await page.wait_for_timeout(1500)
            if ssrf_block_error:
                raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered: {ssrf_block_error}")
            if resp:
                http_status = resp.status
                response_headers = {k.lower(): v for k, v in resp.headers.items()}
            final_url = page.url
            if final_url not in redirect_chain:
                redirect_chain.append(final_url)

            page_title = await page.title()
            html_content = await page.content()
            visible_text = (await page.inner_text("body"))[:4000]
            screenshot_bytes = await page.screenshot(full_page=True)

            # Decode any QR codes embedded in the screenshot or page images
            if screenshot_bytes:
                img = Image.open(BytesIO(screenshot_bytes))
                for qr in decode_qr(img):
                    decoded_qrs.append(qr.data.decode("utf-8", errors="ignore"))
        except HTTPException:
            raise
        except PWTimeout:
            err_msg = "Timeout"
        except Exception as e:
            if ssrf_block_error:
                raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered: {ssrf_block_error}")
            err_msg = str(e)
        finally:
            await context.close()
            await browser.close()

    failure_reason = map_failure_enum(err_msg, http_status, visible_text)
    site_online = screenshot_bytes is not None and failure_reason is None

    # Parse DOM elements passively (never submits forms)
    soup = BeautifulSoup(html_content, "html.parser") if html_content else None
    forms_count = len(soup.find_all("form")) if soup else 0
    has_password = bool(soup.find("input", {"type": "password"})) if soup else False

    form_actions: List[str] = []
    script_urls: List[str] = []
    iframe_urls: List[str] = []
    href_urls: List[str] = []
    card_inputs: List[str] = []
    qr_img_tags_count = 0

    if soup:
        for form in soup.find_all("form"):
            act = (form.get("action") or "").strip()
            if act:
                form_actions.append(urljoin(final_url or url, act))
        for sc in soup.find_all("script", src=True):
            src = (sc.get("src") or "").strip()
            if src:
                script_urls.append(urljoin(final_url or url, src))
        for ifr in soup.find_all("iframe", src=True):
            src = (ifr.get("src") or "").strip()
            if src:
                iframe_urls.append(urljoin(final_url or url, src))
        for a in soup.find_all("a", href=True):
            href = (a.get("href") or "").strip()
            if href and not href.startswith(("#", "javascript:")):
                href_urls.append(href if href.lower().startswith("upi://") else urljoin(final_url or url, href))
        for inp in soup.find_all("input"):
            meta = " ".join([
                str(inp.get("name") or ""),
                str(inp.get("id") or ""),
                str(inp.get("autocomplete") or ""),
                str(inp.get("placeholder") or ""),
            ]).lower()
            if any(k in meta for k in ("card", "cvv", "cvc", "cc-number", "cc-exp", "expiry")):
                card_inputs.append(meta.strip())
        for img_tag in soup.find_all("img"):
            src = (img_tag.get("src") or "").strip()
            img_meta = " ".join([
                src,
                str(img_tag.get("alt") or ""),
                str(img_tag.get("id") or ""),
                " ".join(img_tag.get("class") or []) if isinstance(img_tag.get("class"), list) else str(img_tag.get("class") or ""),
            ]).lower()
            if re.search(r"(?:\bqr\b|qr[-_ ]?code|scan[-_ ]?pay)", img_meta):
                qr_img_tags_count += 1
            if src.lower().startswith("data:image/") and ";base64," in src.lower():
                try:
                    b64_part = src.split(",", 1)[1]
                    qr_img = Image.open(BytesIO(base64.b64decode(b64_part)))
                    for qr in decode_qr(qr_img):
                        val = qr.data.decode("utf-8", errors="ignore").strip()
                        if val:
                            decoded_qrs.append(val)
                except Exception:
                    pass

    dedup_qrs = list(dict.fromkeys(q for q in decoded_qrs if q))
    unreadable_qr_detected = qr_img_tags_count > 0 and len(dedup_qrs) == 0

    low_txt = visible_text.lower()
    has_payment_keywords = bool(re.search(
        r"\b(?:upi|pay\s+now|checkout|payment|usdt|imps|neft|rtgs|ifsc|net\s*banking|credit\s+card|debit\s+card|gift\s+card|voucher|wallet|rs\.?|inr)\b",
        low_txt,
    ))
    detected_elements = {
        "forms_count": forms_count,
        "login_form": has_password or ("login" in low_txt and forms_count > 0),
        "payment_page": has_payment_keywords or bool(card_inputs),
        "qr_image_found": len(dedup_qrs) > 0 or qr_img_tags_count > 0,
        "qr_images_detected_count": max(len(dedup_qrs), qr_img_tags_count),
        "unreadable_qr_detected": unreadable_qr_detected,
        "unreadable_qr_count": qr_img_tags_count if unreadable_qr_detected else 0,
        "suspicious_claims": any(k in low_txt for k in ["urgent", "blocked", "guaranteed", "300%", "expires today", "instant"]),
        "phones_found": re.findall(r"(?:\+91[\-\s]?)?[6-9]\d{9}", visible_text),
        "form_actions": list(dict.fromkeys(form_actions))[:30],
        "script_urls": list(dict.fromkeys(script_urls))[:50],
        "iframe_urls": list(dict.fromkeys(iframe_urls))[:30],
        "href_urls": list(dict.fromkeys(href_urls))[:50],
        "card_inputs": list(dict.fromkeys(card_inputs))[:20],
    }

    # Save SHA-256 hashed artifacts locally
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", target_domain) + "_" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    screenshot_path, screenshot_sha256, html_path, html_sha256 = None, None, None, None

    if screenshot_bytes:
        screenshot_sha256 = _sha256_bytes(screenshot_bytes)
        screenshot_path = f"evidence_store/{safe_name}.png"
        with open(os.path.join(EVIDENCE_DIR, f"{safe_name}.png"), "wb") as f:
            f.write(screenshot_bytes)

    if html_content:
        html_bytes = html_content.encode("utf-8")
        html_sha256 = _sha256_bytes(html_bytes)
        html_path = f"evidence_store/{safe_name}.html"
        with open(os.path.join(EVIDENCE_DIR, f"{safe_name}.html"), "wb") as f:
            f.write(html_bytes)

    return {
        "site_online": site_online,
        "original_url": url,
        "final_url": final_url,
        "http_status": http_status,
        "redirect_chain": redirect_chain,
        "capture_failure_reason": failure_reason,
        "page_title": page_title,
        "visible_text": visible_text,
        "detected_elements": detected_elements,
        "decoded_qr_payloads": dedup_qrs,
        "domain_intel": await asyncio.to_thread(collect_domain_intel, target_domain, response_headers),
        "screenshot_path": screenshot_path,
        "screenshot_sha256": screenshot_sha256,
        "html_path": html_path,
        "html_sha256": html_sha256,
        "captured_at": captured_at,
    }