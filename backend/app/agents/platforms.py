import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

# Canonical social media, messaging, and video/community hosting platforms whose root
# domains must never be risk-scored, monitored, or correlated as suspect domains.
# Specific profiles, channels, invite codes, or phone numbers are tracked instead.
SOCIAL_PLATFORM_DOMAINS = frozenset({
    "facebook.com",
    "fb.com",
    "instagram.com",
    "instagr.am",
    "t.me",
    "telegram.me",
    "telegram.org",
    "wa.me",
    "whatsapp.com",
    "chat.whatsapp.com",
    "api.whatsapp.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "linkedin.com",
    "lnkd.in",
    "threads.net",
    "snapchat.com",
    "discord.gg",
    "discord.com",
    "reddit.com",
    "redd.it",
    "pinterest.com",
    "pin.it",
})

_CANONICAL_PLATFORM_NAMES = {
    "facebook.com": "facebook",
    "fb.com": "facebook",
    "instagram.com": "instagram",
    "instagr.am": "instagram",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "telegram.org": "telegram",
    "wa.me": "whatsapp",
    "whatsapp.com": "whatsapp",
    "chat.whatsapp.com": "whatsapp",
    "api.whatsapp.com": "whatsapp",
    "twitter.com": "x",
    "x.com": "x",
    "youtube.com": "youtube",
    "youtu.be": "youtube",
    "linkedin.com": "linkedin",
    "lnkd.in": "linkedin",
    "threads.net": "threads",
    "snapchat.com": "snapchat",
    "discord.gg": "discord",
    "discord.com": "discord",
    "reddit.com": "reddit",
    "redd.it": "reddit",
    "pinterest.com": "pinterest",
    "pin.it": "pinterest",
}

_FACEBOOK_SKIP = frozenset({
    "watch", "reel", "reels", "share", "sharer", "sharer.php", "photo",
    "photo.php", "video.php", "events", "marketplace", "gaming", "login",
    "help", "policies", "privacy", "l.php",
})
_INSTAGRAM_SKIP = frozenset({
    "p", "reel", "reels", "explore", "accounts", "direct", "tv", "about",
})
_TELEGRAM_SKIP = frozenset({
    "share", "addstickers", "addemoji", "proxy", "socks", "iv", "c", "botapi",
})
_X_SKIP = frozenset({
    "intent", "share", "search", "explore", "home", "hashtag", "i", "settings", "compose",
})


def _extract_host(domain_or_url: Optional[str]) -> str:
    raw = str(domain_or_url or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        host = (urlparse(raw).hostname or "").lower()
    else:
        host = raw.split("/")[0].split("?")[0].split("#")[0].split(":")[0].lower()
    return host.removeprefix("www.")


def is_social_platform_domain(domain_or_url: Optional[str]) -> bool:
    """Return True when a domain/URL belongs to a major social/messaging platform."""
    host = _extract_host(domain_or_url)
    if not host:
        return False
    return any(host == p or host.endswith("." + p) for p in SOCIAL_PLATFORM_DOMAINS)


def canonical_platform_name(domain_or_url: Optional[str]) -> Optional[str]:
    """Return normalized platform key (e.g. 'facebook', 'instagram', 'telegram', 'whatsapp', 'x')."""
    host = _extract_host(domain_or_url)
    if not host:
        return None
    for dom, name in _CANONICAL_PLATFORM_NAMES.items():
        if host == dom or host.endswith("." + dom):
            return name
    return None


def normalize_phone_number(raw_phone: str) -> Optional[str]:
    """Normalize Indian mobile numbers to +91XXXXXXXXXX or international E.164-like +digits."""
    digits = re.sub(r"\D", "", str(raw_phone or ""))
    if not digits:
        return None
    if len(digits) == 10 and digits[0] in "6789":
        return f"+91{digits}"
    if len(digits) == 11 and digits.startswith("0") and digits[1] in "6789":
        return f"+91{digits[1:]}"
    if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
        return f"+{digits}"
    if 8 <= len(digits) <= 15:
        return f"+{digits}"
    return None


def extract_social_profile_from_url(url: str) -> Dict[str, Any]:
    """
    Given a URL on a social/messaging platform, extract the specific profile,
    channel, group invite, or phone number instead of flagging the platform root domain.
    """
    raw = str(url or "").strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").lower().removeprefix("www.")
    platform = canonical_platform_name(host)
    if not platform:
        return {"is_platform": False, "platform": None, "social_handles": [], "phones": []}

    path_parts = [p for p in (parsed.path or "").split("/") if p]
    qs = parse_qs(parsed.query or "")
    handles: List[str] = []
    phones: List[str] = []

    if platform == "whatsapp":
        phone_cand = qs.get("phone", [""])[0] or (path_parts[0] if path_parts and re.fullmatch(r"\+?\d{7,15}", path_parts[0]) else "")
        norm_ph = normalize_phone_number(phone_cand)
        if host.startswith("chat.whatsapp.com") and path_parts:
            if path_parts[0].lower() == "channel" and len(path_parts) > 1:
                handles.append(f"whatsapp_channel:{path_parts[1].lower()}")
            else:
                handles.append(f"whatsapp_group:{path_parts[0].lower()}")
        elif path_parts and path_parts[0].lower() == "channel" and len(path_parts) > 1:
            handles.append(f"whatsapp_channel:{path_parts[1].lower()}")
        elif norm_ph:
            phones.append(norm_ph)
            handles.append(f"whatsapp:{norm_ph}")

    elif platform == "telegram":
        if path_parts:
            p0 = path_parts[0]
            p0_low = p0.lower()
            if p0_low == "s" and len(path_parts) > 1:
                handles.append(f"telegram:@{path_parts[1].lstrip('@').lower()}")
            elif p0_low == "joinchat" and len(path_parts) > 1:
                handles.append(f"telegram:invite/{path_parts[1].lower()}")
            elif p0.startswith("+") and len(p0) > 1:
                handles.append(f"telegram:invite/{p0[1:].lower()}")
            elif p0_low not in _TELEGRAM_SKIP:
                handles.append(f"telegram:@{p0.lstrip('@').lower()}")

    elif platform == "instagram":
        if path_parts:
            p0_low = path_parts[0].lower()
            if p0_low == "stories" and len(path_parts) > 1:
                handles.append(f"instagram:@{path_parts[1].lstrip('@').lower()}")
            elif p0_low not in _INSTAGRAM_SKIP:
                handles.append(f"instagram:@{p0_low.lstrip('@')}")

    elif platform == "facebook":
        if path_parts:
            p0_low = path_parts[0].lower()
            if p0_low == "profile.php" and qs.get("id"):
                handles.append(f"facebook:id={qs['id'][0].strip()}")
            elif p0_low == "groups" and len(path_parts) > 1:
                handles.append(f"facebook:groups/{path_parts[1].lower()}")
            elif p0_low == "pages" and len(path_parts) > 1:
                handles.append(f"facebook:pages/{path_parts[1].lower()}")
            elif p0_low not in _FACEBOOK_SKIP:
                handles.append(f"facebook:{p0_low}")

    elif platform == "x":
        if path_parts:
            p0_low = path_parts[0].lower()
            if p0_low not in _X_SKIP:
                handles.append(f"x:@{p0_low.lstrip('@')}")

    elif platform == "youtube":
        if path_parts:
            p0 = path_parts[0]
            p0_low = p0.lower()
            if p0.startswith("@"):
                handles.append(f"youtube:{p0.lower()}")
            elif p0_low in ("channel", "c", "user") and len(path_parts) > 1:
                handles.append(f"youtube:{p0_low}/{path_parts[1].lower()}")
            elif host == "youtu.be":
                handles.append(f"youtube:video/{p0}")
            elif p0_low not in ("watch", "results", "shorts", "playlist"):
                handles.append(f"youtube:{p0_low}")

    elif platform == "linkedin":
        if len(path_parts) >= 2 and path_parts[0].lower() in ("in", "company"):
            handles.append(f"linkedin:{path_parts[0].lower()}/{path_parts[1].lower()}")
        elif path_parts:
            handles.append(f"linkedin:{path_parts[0].lower()}")

    elif path_parts:
        slug = "/".join(path_parts[:2]).lower()
        handles.append(f"{platform}:{slug}")

    return {
        "is_platform": True,
        "platform": platform,
        "social_handles": list(dict.fromkeys(handles)),
        "phones": list(dict.fromkeys(phones)),
    }


PUBLIC_SUFFIX_AND_HOSTING_APEXES = frozenset({
    # Second-level country/regional suffixes & bare TLDs
    "gov.in", "nic.in", "co.in", "org.in", "net.in", "ac.in", "edu.in", "res.in",
    "mil.in", "gen.in", "firm.in", "ind.in", "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "gov.au", "net.au", "org.au", "com", "org", "net", "edu", "gov",
    "mil", "int", "in",
    # Shared dynamic DNS & free subdomain hosting apex domains (apex itself must not be treated as a target;
    # individual user subdomains under them remain investigable)
    "duckdns.org", "ddns.net", "no-ip.com", "no-ip.org", "noip.com", "hopto.org",
    "zapto.org", "servehttp.com", "dynu.net", "freedns.afraid.org",
    "pages.dev", "weebly.com", "blogspot.com", "sites.google.com", "firebaseapp.com",
    "web.app", "wixsite.com", "netlify.app", "vercel.app", "github.io", "herokuapp.com",
    "workers.dev", "godaddysites.com", "myshopify.com", "framer.app", "gitbook.io",
})

OFFICIAL_GOV_SUFFIXES = (".gov.in", ".nic.in", ".ac.in", ".edu.in", ".res.in", ".mil.in", ".gov", ".mil")

OFFICIAL_GOV_DOMAINS = frozenset({
    "tnpolice.gov.in",
    "parivahan.gov.in",
    "mparivahan.gov.in",
    "uidai.gov.in",
    "cert-in.org.in",
    "incometax.gov.in",
    "epfindia.gov.in",
    "indiapost.gov.in",
    "india.gov.in",
    "cybercrime.gov.in",
    "npci.org.in",
    "rbi.org.in",
    "irctc.co.in",
    "tangedco.org",
    "tnebnet.org",
})


def is_public_suffix_or_hosting_apex(domain_or_url: Optional[str]) -> bool:
    """Return True if host is a bare public suffix (gov.in, co.in) or free DDNS/hosting apex (duckdns.org)."""
    host = _extract_host(domain_or_url)
    if not host:
        return False
    return host in PUBLIC_SUFFIX_AND_HOSTING_APEXES


def is_official_government_domain(domain_or_url: Optional[str]) -> bool:
    """Return True if host is an official government/public-authority domain (never a bare suffix)."""
    host = _extract_host(domain_or_url)
    if not host or host in PUBLIC_SUFFIX_AND_HOSTING_APEXES:
        return False
    if any(host != sfx.lstrip(".") and host.endswith(sfx) for sfx in OFFICIAL_GOV_SUFFIXES):
        return True
    return any(host == gd or host.endswith("." + gd) for gd in OFFICIAL_GOV_DOMAINS)


def is_non_correlatable_domain(domain_or_url: Optional[str]) -> bool:
    """Return True if domain is a social platform, bare public suffix/DDNS apex, or official gov domain."""
    return (
        is_social_platform_domain(domain_or_url)
        or is_public_suffix_or_hosting_apex(domain_or_url)
        or is_official_government_domain(domain_or_url)
    )
