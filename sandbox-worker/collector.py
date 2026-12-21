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
import whois
from bs4 import BeautifulSoup
from PIL import Image
from pyzbar.pyzbar import decode as decode_qr
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from playwright.async_api import async_playwright, TimeoutError as PWTimeout

app = FastAPI(title="Kaaval-AI Zone B — Isolated Intelligence Collection Node")

EVIDENCE_DIR = "/app/evidence_store"
os.makedirs(EVIDENCE_DIR, exist_ok=True)
ALLOWED_DEMO_HOST = os.getenv("ALLOWED_DEMO_HOST", "mock-scams")

class CollectRequest(BaseModel):
    url: str
    domain: Optional[str] = None
    mobile_emulation: bool = False

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def is_blocked_host(hostname: str) -> Optional[str]:
    if not hostname:
        return "Empty hostname"
    host = hostname.lower().strip("[]")
    if host == ALLOWED_DEMO_HOST:
        return None
    if host in ("localhost", "metadata.google.internal"):
        return f"Blocked internal host: {host}"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return f"Blocked private/metadata IP: {host}"
        return None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                return f"Host {host} resolves to blocked private/metadata IP {ip}"
    except socket.gaierror:
        return "DNS_FAIL"
    return None

def collect_domain_intel(domain: str, response_headers: Dict[str, str], is_demo: bool = False) -> Dict[str, Any]:
    intel: Dict[str, Any] = {
        "registrar": None,
        "creation_date": None,
        "expiry_date": None,
        "domain_age_days": None,
        "status": None,
        "abuse_email": None,
        "legal_email": None,
        "dns_a": [],
        "dns_ns": [],
        "dns_mx": [],
        "ip": None,
        "hosting_provider": "Unknown",
        "cdn_proxy": "None",
        "ssl_issuer": None,
        "ssl_valid_to": None,
    }
    if not domain or is_demo or domain == ALLOWED_DEMO_HOST:
        intel["registrar"] = "Demo Mock Registrar (Offline Mode)"
        intel["domain_age_days"] = 7
        intel["hosting_provider"] = "Isolated Demo Target"
        intel["ip"] = "185.220.101.45"
        if "cloudflare" in response_headers.get("server", "").lower():
            intel["cdn_proxy"] = "Cloudflare"
        return intel

    # 1. DNS A / NS / MX
    for rtype, key in [("A", "dns_a"), ("NS", "dns_ns"), ("MX", "dns_mx")]:
        try:
            ans = dns.resolver.resolve(domain, rtype, lifetime=4.0)
            intel[key] = [str(r).rstrip(".") for r in ans]
        except Exception:
            pass
    if intel["dns_a"]:
        intel["ip"] = intel["dns_a"][0]

    # 2. CDN / Proxy Fingerprinting
    srv = response_headers.get("server", "").lower()
    ns_joined = " ".join(intel["dns_ns"]).lower()
    if "cloudflare" in srv or "cloudflare" in ns_joined:
        intel["cdn_proxy"] = "Cloudflare"
    elif "akamai" in srv or "akamai" in ns_joined:
        intel["cdn_proxy"] = "Akamai"
    elif "fastly" in srv:
        intel["cdn_proxy"] = "Fastly"

    # 3. WHOIS Lookup
    try:
        w = whois.whois(domain)
        intel["registrar"] = str(w.registrar) if w.registrar else None
        cdate = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        edate = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        if isinstance(cdate, datetime):
            intel["creation_date"] = cdate.strftime("%Y-%m-%d")
            intel["domain_age_days"] = max(0, (datetime.now() - cdate.replace(tzinfo=None)).days)
        if isinstance(edate, datetime):
            intel["expiry_date"] = edate.strftime("%Y-%m-%d")
        intel["status"] = str(w.status[0] if isinstance(w.status, list) else w.status) if w.status else None
        emails = w.emails if isinstance(w.emails, list) else ([w.emails] if w.emails else [])
        for em in emails:
            if "abuse" in str(em).lower():
                intel["abuse_email"] = str(em)
            elif not intel["legal_email"]:
                intel["legal_email"] = str(em)
    except Exception:
        pass

    # 4. SSL Certificate Inspection
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(4.0)
            s.connect((domain, 443))
            cert = s.getpeercert()
            issuer = dict(x[0] for x in cert.get("issuer", []))
            intel["ssl_issuer"] = issuer.get("organizationName") or issuer.get("commonName")
            intel["ssl_valid_to"] = cert.get("notAfter")
    except Exception:
        pass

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
    parsed = urlparse(url)
    host = parsed.hostname or ""
    target_domain = (req.domain or host).lower()
    captured_at = datetime.now(timezone.utc).isoformat()

    # SSRF / Private-IP / Cloud Metadata Pre-Flight Gate
    block_reason = is_blocked_host(host)
    if block_reason and block_reason != "DNS_FAIL":
        raise HTTPException(status_code=403, detail=f"SSRF Protection Triggered: {block_reason}")

    if block_reason == "DNS_FAIL":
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
            "domain_intel": collect_domain_intel(target_domain, {}),
            "screenshot_path": None,
            "screenshot_sha256": None,
            "html_path": None,
            "html_sha256": None,
            "captured_at": captured_at,
        }

    redirect_chain: List[str] = [url]
    response_headers: Dict[str, str] = {}
    http_status: Optional[int] = None
    final_url: Optional[str] = None
    page_title: Optional[str] = None
    visible_text = ""
    html_content = ""
    screenshot_bytes: Optional[bytes] = None
    decoded_qrs: List[str] = []
    err_msg = ""

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--disable-blink-features=AutomationControlled"],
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

        # Mid-flight SSRF & private-IP guard on every sub-request and redirect
        async def route_guard(route):
            r_host = urlparse(route.request.url).hostname or ""
            b = is_blocked_host(r_host)
            if b:
                await route.abort("blockedbyclient")
            else:
                await route.continue_()

        await page.route("**/*", route_guard)
        page.on("response", lambda r: redirect_chain.append(r.url) if r.status in (301, 302, 303, 307, 308) else None)

        try:
            resp = await page.goto(url, wait_until="domcontentloaded", timeout=18000)
            await page.wait_for_timeout(1500)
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
        except PWTimeout:
            err_msg = "Timeout"
        except Exception as e:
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
    low_txt = visible_text.lower()
    detected_elements = {
        "forms_count": forms_count,
        "login_form": has_password or ("login" in low_txt and forms_count > 0),
        "payment_page": any(k in low_txt for k in ["upi", "pay", "qr", "usdt", "imps", "fee", "rs"]),
        "qr_image_found": len(decoded_qrs) > 0,
        "suspicious_claims": any(k in low_txt for k in ["urgent", "blocked", "guaranteed", "300%", "expires today", "instant"]),
        "phones_found": re.findall(r"(?:\+91[\-\s]?)?[6-9]\d{9}", visible_text),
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
        "decoded_qr_payloads": list(dict.fromkeys(decoded_qrs)),
        "domain_intel": collect_domain_intel(target_domain, response_headers, is_demo=(host == ALLOWED_DEMO_HOST)),
        "screenshot_path": screenshot_path,
        "screenshot_sha256": screenshot_sha256,
        "html_path": html_path,
        "html_sha256": html_sha256,
        "captured_at": captured_at,
    }