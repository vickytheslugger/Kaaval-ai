import ipaddress
import os
import re
import socket
import struct
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

MAX_URL_LENGTH = 2048
DEFAULT_ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_RESPONSE_BYTES = int(os.getenv("ZONE_B_MAX_RESPONSE_BYTES", str(5 * 1024 * 1024)))
CONNECT_TIMEOUT_SECONDS = float(os.getenv("ZONE_B_CONNECT_TIMEOUT", "5.0"))
READ_TIMEOUT_SECONDS = float(os.getenv("ZONE_B_READ_TIMEOUT", "10.0"))

BLOCKED_METADATA_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
})

BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".internal",
    ".local",
    ".localdomain",
    ".arpa",
)

# Additional special-purpose IPv4/IPv6 ranges beyond ipaddress's standard flags
_EXTRA_BLOCKED_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT & Alibaba Cloud metadata (100.100.100.200)
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_EXTRA_BLOCKED_V6_NETS = (
    ipaddress.ip_network("fc00::/7"),        # Unique Local Addresses (incl. fd00:ec2::254)
    ipaddress.ip_network("fe80::/10"),       # Link-local
    ipaddress.ip_network("fec0::/10"),       # Deprecated site-local
    ipaddress.ip_network("ff00::/8"),        # Multicast
    ipaddress.ip_network("100::/64"),        # Discard-only
)


class SSRFBlockedError(Exception):
    """Raised when a URL, host, IP, redirect, or response violates SSRF policy."""


class DNSResolutionError(Exception):
    """Raised when a hostname cannot be resolved."""


class ResponseTooLargeError(Exception):
    """Raised when a remote HTTP response exceeds MAX_RESPONSE_BYTES."""


@dataclass(frozen=True)
class PinnedTarget:
    url: str
    scheme: str
    host: str
    port: int
    pinned_ip: str
    resolved_ips: Tuple[str, ...]
    path_and_query: str


def _get_allowed_ports() -> set[int]:
    raw = (os.getenv("ZONE_B_ALLOWED_PORTS") or "").strip()
    if not raw:
        return set(DEFAULT_ALLOWED_PORTS)
    ports = set()
    for part in raw.split(","):
        p = part.strip()
        if p.isdigit() and 1 <= int(p) <= 65535:
            ports.add(int(p))
    return ports or set(DEFAULT_ALLOWED_PORTS)


def _get_explicit_demo_host() -> str:
    # No hardcoded security exception; only honored when explicitly configured via env.
    return (os.getenv("ALLOWED_DEMO_HOST") or "").strip().lower()


def is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IPv4/IPv6 address (or embedded IPv4 tunnel address) is non-public/blocked."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        # Check IPv4-mapped (::ffff:0:0/96)
        if ip_obj.ipv4_mapped is not None:
            return is_disallowed_ip(ip_obj.ipv4_mapped)
        # Check 6to4 (2002::/16) embedded IPv4
        if ip_obj.sixtofour is not None and is_disallowed_ip(ip_obj.sixtofour):
            return True
        # Check Teredo (2001::/32) client/server IPv4
        if ip_obj.teredo is not None:
            server_v4, client_v4 = ip_obj.teredo
            if is_disallowed_ip(server_v4) or is_disallowed_ip(client_v4):
                return True
        # Check NAT64 well-known prefix (64:ff9b::/96) embedded IPv4
        if int(ip_obj) >> 32 == 0x0064FF9B0000000000000000:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            if is_disallowed_ip(embedded_v4):
                return True
        if any(ip_obj in net for net in _EXTRA_BLOCKED_V6_NETS):
            return True
    else:
        if any(ip_obj in net for net in _EXTRA_BLOCKED_V4_NETS):
            return True

    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (not ip_obj.is_global)
    )


def _parse_obfuscated_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse standard IPv4/IPv6 as well as integer/hex/octal/shortened IPv4 notations."""
    clean = host.strip("[]")
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Catch decimal integer IPv4 (e.g. 2130706433) or 0x7f000001 or 0177.0.0.1 or 127.1
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", clean):
        try:
            val = int(clean, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            pass
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(struct.unpack("!I", packed)[0])
    except OSError:
        return None


def validate_url_syntax(raw_url: str) -> Tuple[str, str, int, str]:
    """
    Strictly validate URL syntax, scheme, port, and absence of smuggling markers.
    Returns (scheme, host, port, path_and_query).
    """
    if not isinstance(raw_url, str):
        raise SSRFBlockedError("Malformed URL: non-string input")
    url = raw_url.strip()
    if not url or len(url) > MAX_URL_LENGTH:
        raise SSRFBlockedError("Malformed URL: empty or exceeds maximum length")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise SSRFBlockedError("Malformed URL: control characters not allowed")
    if any(ch.isspace() for ch in url):
        raise SSRFBlockedError("Malformed URL: whitespace not allowed")

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Blocked URL scheme: {scheme or 'missing'}")

    netloc = parsed.netloc or ""
    if not netloc or "\\" in netloc or "@" in netloc or parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Malformed URL authority: userinfo or backslash is not permitted")

    try:
        port = parsed.port
    except ValueError:
        raise SSRFBlockedError("Malformed URL: invalid port")

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port not in _get_allowed_ports():
        raise SSRFBlockedError(f"Blocked destination port: {effective_port}")

    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host or "%" in host:
        raise SSRFBlockedError("Malformed URL: missing host or IPv6 zone ID not allowed")

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, host, effective_port, path_and_query


def resolve_and_pin_url(
    raw_url: str,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
) -> PinnedTarget:
    """
    Validate URL syntax, check host/IP rules, resolve DNS once, validate EVERY returned IPv4/IPv6
    address, and return a PinnedTarget bound to the validated public IP.
    """
    scheme, host, port, path_and_query = validate_url_syntax(raw_url)
    demo_host = _get_explicit_demo_host()
    is_explicit_demo = bool(demo_host and host == demo_host and host not in BLOCKED_METADATA_HOSTS)

    if not is_explicit_demo:
        if host in BLOCKED_METADATA_HOSTS or any(host.endswith(sfx) for sfx in BLOCKED_HOST_SUFFIXES):
            raise SSRFBlockedError(f"Blocked internal/metadata host: {host}")

        literal_ip = _parse_obfuscated_ip(host)
        if literal_ip is not None:
            if is_disallowed_ip(literal_ip):
                raise SSRFBlockedError(f"Blocked private/loopback/metadata IP: {literal_ip}")
            ip_str = str(literal_ip)
            return PinnedTarget(
                url=raw_url.strip(),
                scheme=scheme,
                host=host,
                port=port,
                pinned_ip=ip_str,
                resolved_ips=(ip_str,),
                path_and_query=path_and_query,
            )

    try:
        infos = resolver(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DNSResolutionError(f"DNS_FAIL: {exc}") from exc

    resolved_ips: List[str] = []
    for info in infos:
        raw_ip = str(info[4][0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise SSRFBlockedError(f"Host {host} returned invalid address '{raw_ip}'")

        if not is_explicit_demo and is_disallowed_ip(ip_obj):
            raise SSRFBlockedError(f"Host {host} resolves to blocked private/metadata IP {ip_obj}")
        ip_str = str(ip_obj)
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise DNSResolutionError(f"DNS_FAIL: no addresses returned for {host}")

    # Prefer IPv4 when both IPv4 and IPv6 public addresses are returned
    pinned_ip = next((ip for ip in resolved_ips if ":" not in ip), resolved_ips[0])
    return PinnedTarget(
        url=raw_url.strip(),
        scheme=scheme,
        host=host,
        port=port,
        pinned_ip=pinned_ip,
        resolved_ips=tuple(resolved_ips),
        path_and_query=path_and_query,
    )


def build_pinned_connect_url(target: PinnedTarget) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
    """
    Build connection URL targeting the already-validated pinned IP directly so the HTTP client
    cannot perform a second DNS lookup (preventing DNS-rebinding TOCTOU).
    """
    ip_host = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
    default_port = 443 if target.scheme == "https" else 80
    host_header = target.host if target.port == default_port else f"{target.host}:{target.port}"
    connect_url = f"{target.scheme}://{ip_host}:{target.port}{target.path_and_query}"
    headers = {"Host": host_header}
    extensions = {"sni_hostname": target.host} if target.scheme == "https" else {}
    return connect_url, headers, extensions


async def pinned_http_fetch(
    raw_url: str,
    method: str = "GET",
    request_headers: Optional[Dict[str, str]] = None,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
    max_bytes: int = MAX_RESPONSE_BYTES,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Tuple[PinnedTarget, int, Dict[str, str], bytes]:
    """
    Fetch a single HTTP/HTTPS hop (never auto-following redirects) through the pinned IP,
    enforcing connection/read timeouts and streaming response size limits.
    """
    target = resolve_and_pin_url(raw_url, resolver=resolver)
    connect_url, pinned_headers, extensions = build_pinned_connect_url(target)

    merged_headers: Dict[str, str] = {}
    for k, v in (request_headers or {}).items():
        if k.lower() not in ("host", "content-length"):
            merged_headers[k] = v
    merged_headers.update(pinned_headers)

    timeout = httpx.Timeout(
        connect=CONNECT_TIMEOUT_SECONDS,
        read=READ_TIMEOUT_SECONDS,
        write=CONNECT_TIMEOUT_SECONDS,
        pool=CONNECT_TIMEOUT_SECONDS,
    )
    client_kwargs: Dict[str, Any] = {
        "follow_redirects": False,
        "verify": False,
        "timeout": timeout,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        async with client.stream(
            method,
            connect_url,
            headers=merged_headers,
            extensions=extensions,
        ) as resp:
            cl_raw = resp.headers.get("content-length")
            if cl_raw and cl_raw.isdigit() and int(cl_raw) > max_bytes:
                raise ResponseTooLargeError(f"Response Content-Length ({cl_raw}) exceeds limit ({max_bytes} bytes)")

            chunks: List[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ResponseTooLargeError(f"Response body exceeded {max_bytes} byte limit")
                chunks.append(chunk)

            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return target, resp.status_code, resp_headers, b"".join(chunks)


async def resolve_and_validate_redirects_pinned(
    start_url: str,
    max_hops: int = 10,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
    max_bytes: int = MAX_RESPONSE_BYTES,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> List[str]:
    """
    Walk redirects hop-by-hop using pinned DNS connections and revalidate every redirect target.
    Returns redirect chain or ['DNS_FAIL'].
    Raises SSRFBlockedError on any blocked host, scheme, port, private/metadata IP, or redirect.
    """
    chain: List[str] = [start_url.strip()]
    current_url = start_url.strip()

    for _ in range(max_hops):
        try:
            _, status_code, headers, _ = await pinned_http_fetch(
                current_url,
                method="GET",
                resolver=resolver,
                max_bytes=max_bytes,
                transport=transport,
            )
        except DNSResolutionError:
            if len(chain) == 1:
                return ["DNS_FAIL"]
            break
        except ResponseTooLargeError as exc:
            raise SSRFBlockedError(str(exc)) from exc
        except httpx.RequestError:
            break

        if status_code in (301, 302, 303, 307, 308):
            location = headers.get("location")
            if not location:
                break
            next_url = urljoin(current_url, location)
            try:
                resolve_and_pin_url(next_url, resolver=resolver)
            except DNSResolutionError:
                chain.append(next_url)
                break
            chain.append(next_url)
            current_url = next_url
            continue
        break

    return chain
