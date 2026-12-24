import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

from backend.app.agents.platforms import (
    is_non_correlatable_domain,
    is_official_government_domain,
    is_public_suffix_or_hosting_apex,
    is_social_platform_domain,
)
from backend.app.intelligence.threat_intel import lookup_threat_intelligence
from backend.app.monitoring.domain_monitor import get_domain_operational_statuses

PROTECTED_BRANDS = [
    "onlinesbi.sbi",
    "sbi.co.in",
    "zerodha.com",
    "bluedart.com",
    "flipkart.com",
    "amazon.in",
    "tangedco.org",
    "hdfcbank.com",
    "icicibank.com",
    "rbi.org.in",
    "npci.org.in",
    "irctc.co.in",
    "tnpolice.gov.in",
    "uidai.gov.in",
    "cert-in.org.in",
    "incometax.gov.in",
    "epfindia.gov.in",
    "indiapost.gov.in",
    "parivahan.gov.in",
    "mparivahan.gov.in",
    "india.gov.in",
    "cybercrime.gov.in",
]

_OFFICIAL_GOV_SUFFIXES = (".gov.in", ".nic.in", ".ac.in", ".edu.in", ".res.in", ".mil.in")

PUBLIC_DNS_PROVIDERS = (
    "cloudflare.com",
    "awsdns",
    "googledomains.com",
    "azure-dns.",
    "domaincontrol.com",
    "registrar-servers.com",
)

_CONFUSABLE_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "$": "s",
    "а": "a",  # Cyrillic а
    "е": "e",  # Cyrillic е
    "о": "o",  # Cyrillic о
    "р": "p",  # Cyrillic р
    "с": "c",  # Cyrillic с
    "х": "x",  # Cyrillic х
    "і": "i",  # Cyrillic і
})


def _normalize_domain_skeleton(label: str) -> str:
    s = (label or "").lower().translate(_CONFUSABLE_MAP)
    s = s.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", s)


def _split_domain_stem(domain: str) -> tuple[str, str]:
    d = (domain or "").lower().strip().removeprefix("www.")
    parts = d.split(".")
    if len(parts) <= 1:
        return d, ""
    # Handle common two-level public suffixes like .co.in / .gov.in / .org.in
    if len(parts) >= 3 and parts[-2] in ("co", "gov", "nic", "org", "ac", "edu", "res", "mil"):
        return parts[-3], ".".join(parts[-2:])
    return parts[-2], parts[-1]


def check_typosquat(domain: str, candidate_domains: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Detect look-alike domains, TLD variations, homoglyph substitutions, and typographical variations
    against PROTECTED_BRANDS and optional peer reported domains.
    """
    d = (domain or "").lower().strip().removeprefix("www.")
    if not d or is_non_correlatable_domain(d):
        return {"is_lookalike": False, "matched_brand": None, "similarity": 0.0, "match_type": None, "tld_variant": False, "edit_distance": None}

    if any(d == brand or d.endswith("." + brand) for brand in PROTECTED_BRANDS) or any(
        d != sfx.lstrip(".") and d.endswith(sfx) for sfx in _OFFICIAL_GOV_SUFFIXES
    ):
        return {"is_lookalike": False, "matched_brand": None, "similarity": 100.0, "match_type": None, "tld_variant": False, "edit_distance": 0}

    base_name = d.split(".")[0]
    d_stem, d_tld = _split_domain_stem(d)
    d_tokens = [tok for tok in re.split(r"[-_.]", d_stem) if tok]
    d_skel = _normalize_domain_skeleton(base_name)
    d_stem_skel = _normalize_domain_skeleton(d_stem)

    best_brand = None
    best_score = 0.0
    best_type: Optional[str] = None
    best_dist: Optional[int] = None
    tld_variant = False

    targets = list(PROTECTED_BRANDS) + [
        c.lower().removeprefix("www.")
        for c in (candidate_domains or [])
        if c and not is_non_correlatable_domain(c)
    ]
    protected_set = set(PROTECTED_BRANDS)
    for brand in targets:
        if d == brand:
            continue
        brand_base = brand.split(".")[0]
        b_stem, b_tld = _split_domain_stem(brand)
        b_skel = _normalize_domain_skeleton(brand_base)
        is_protected_brand = brand in protected_set

        # 1. Exact TLD variation (same stem, different TLD: e.g. sbi-kyc.xyz vs sbi-kyc.top or zerodha.xyz vs zerodha.com)
        if d_stem and b_stem and len(d_stem) >= 4 and (d_stem == b_stem or d_stem_skel == b_skel) and d_tld != b_tld:
            return {
                "is_lookalike": True,
                "matched_brand": brand,
                "similarity": 96.0,
                "match_type": "tld_variation",
                "tld_variant": True,
                "edit_distance": 0 if d_stem == b_stem else 1,
            }

        # 2. Homoglyph / confusable substitution
        if d_skel and b_skel and (len(b_skel) >= 5 or (is_protected_brand and len(b_skel) >= 3)) and (d_skel == b_skel or d_stem_skel == b_skel) and base_name != brand_base:
            return {
                "is_lookalike": True,
                "matched_brand": brand,
                "similarity": 94.0,
                "match_type": "homoglyph",
                "tld_variant": d_tld != b_tld,
                "edit_distance": Levenshtein.distance(d_stem, b_stem),
            }

        # 3. Typographical edit distance (<= 2) and stem similarity (no substring-length partial_ratio FPs)
        dist = Levenshtein.distance(d_stem, b_stem) if (d_stem and b_stem) else 99
        ratio_full = fuzz.ratio(d, brand)
        ratio_stem = fuzz.ratio(d_stem, b_stem) if (d_stem and b_stem) else 0.0
        is_typo = len(b_stem) >= 4 and len(d_stem) >= 4 and 1 <= dist <= 2 and ratio_stem >= 72.0

        brand_token_hit = is_protected_brand and (
            (len(b_stem) >= 4 and b_stem in d_stem)
            or (len(b_stem) >= 3 and b_stem in d_tokens)
        )
        score = max(ratio_full, ratio_stem)
        if brand_token_hit:
            score = max(score, 86.0)
        if is_typo and score < 85.0:
            score = 85.0

        if score > best_score:
            best_score = score
            best_brand = brand
            best_dist = dist
            if is_typo:
                best_type = "typo_variation"
            elif score >= 84.0:
                best_type = "lookalike"

    is_lookalike = best_score >= 84.0 and best_brand is not None
    return {
        "is_lookalike": is_lookalike,
        "matched_brand": best_brand if is_lookalike else None,
        "similarity": round(best_score, 1),
        "match_type": best_type if is_lookalike else None,
        "tld_variant": tld_variant,
        "edit_distance": best_dist if is_lookalike else None,
    }


def find_similar_urls(conn, target_url: str, exclude_complaint_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    """Find structurally similar URLs across complaints using normalized host+path RapidFuzz similarity."""
    if not target_url:
        return []
    norm_target = target_url.strip().lower().rstrip("/")
    parsed_t = urlparse(norm_target if "://" in norm_target else f"https://{norm_target}")
    t_host = (parsed_t.hostname or "").lower().removeprefix("www.")
    if not t_host or is_non_correlatable_domain(t_host):
        return []
    t_path = f"{t_host}{parsed_t.path}".rstrip("/")

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT DISTINCT c.ncrp_complaint_id, i.normalized_value AS url
            FROM indicators i
            JOIN complaints c ON c.id = i.complaint_id
            WHERE i.indicator_type = 'url'
              AND (%s IS NULL OR c.ncrp_complaint_id != %s)
            ORDER BY c.ncrp_complaint_id DESC
            LIMIT 200
            """,
            (exclude_complaint_id, exclude_complaint_id),
        )
        rows = cur.fetchall()

    matches: List[Dict[str, Any]] = []
    for r in rows:
        cand = str(r["url"] or "").strip().lower().rstrip("/")
        if not cand or cand == norm_target:
            continue
        parsed_c = urlparse(cand if "://" in cand else f"https://{cand}")
        c_host = (parsed_c.hostname or "").lower().removeprefix("www.")
        if not c_host or is_non_correlatable_domain(c_host):
            continue
        c_path = f"{c_host}{parsed_c.path}".rstrip("/")
        score = fuzz.ratio(t_path, c_path)
        if score >= 80.0:
            matches.append({
                "ncrp_complaint_id": r["ncrp_complaint_id"],
                "url": r["url"],
                "similarity": round(score, 1),
            })
    matches.sort(key=lambda x: x["similarity"], reverse=True)
    return matches[:limit]


def find_related_complaints(
    conn,
    indicator_type: str,
    normalized_value: str,
    exclude_complaint_id: Optional[str] = None,
) -> List[str]:
    """Return distinct NCRP complaint IDs sharing this normalized indicator."""
    with conn.cursor() as cur:
        if exclude_complaint_id:
            cur.execute(
                """
                SELECT DISTINCT c.ncrp_complaint_id
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                WHERE i.indicator_type = %s
                  AND LOWER(i.normalized_value) = LOWER(%s)
                  AND c.ncrp_complaint_id != %s
                ORDER BY c.ncrp_complaint_id
                """,
                (indicator_type, normalized_value, exclude_complaint_id),
            )
        else:
            cur.execute(
                """
                SELECT DISTINCT c.ncrp_complaint_id
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                WHERE i.indicator_type = %s
                  AND LOWER(i.normalized_value) = LOWER(%s)
                ORDER BY c.ncrp_complaint_id
                """,
                (indicator_type, normalized_value),
            )
        return [r["ncrp_complaint_id"] for r in cur.fetchall()]


def correlate_infrastructure_and_redirects(
    conn,
    domain: str,
    dom_intel: Dict[str, Any],
    redirect_chain: Optional[List[str]] = None,
    final_url: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Correlate a domain against stored evidence across:
    - Common hosting IPs (ip and dns_a)
    - Shared non-generic nameservers (dns_ns)
    - Shared SSL certificate fingerprints (ssl_sha256_fingerprint)
    - Redirect-linked domains
    - TLD / typographical variations among reported domains
    """
    d_low = (domain or "").lower().strip().removeprefix("www.")
    if is_non_correlatable_domain(d_low):
        return {
            "shared_ip_domains": [],
            "shared_nameserver_domains": [],
            "shared_ssl_domains": [],
            "redirect_related_domains": [],
            "domain_similarity": {"is_lookalike": False, "matched_brand": None, "similarity": 0.0, "match_type": None, "tld_variant": False, "edit_distance": None},
        }
    ips: List[str] = list(dict.fromkeys(
        [str(x).strip() for x in (dom_intel.get("dns_a") or []) if x]
        + ([str(dom_intel["ip"]).strip()] if dom_intel.get("ip") else [])
    ))
    nameservers: List[str] = [
        str(ns).strip().lower()
        for ns in (dom_intel.get("dns_ns") or [])
        if ns and not any(pub in str(ns).lower() for pub in PUBLIC_DNS_PROVIDERS)
    ]
    ssl_fp = (dom_intel.get("ssl_sha256_fingerprint") or "").strip().lower()

    redirect_domains: Set[str] = set()
    for u in list(redirect_chain or []) + ([final_url] if final_url else []):
        if not u:
            continue
        h = (urlparse(u).hostname or "").lower().removeprefix("www.")
        if h and h != d_low and "." in h and not is_non_correlatable_domain(h):
            redirect_domains.add(h)

    shared_ip_domains: Set[str] = set()
    shared_ns_domains: Set[str] = set()
    shared_ssl_domains: Set[str] = set()
    peer_domains: List[str] = []

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT DISTINCT ON (LOWER(i.normalized_value))
                LOWER(i.normalized_value) AS domain,
                e.domain_intel,
                e.redirect_chain,
                e.final_url
            FROM evidence_vault e
            JOIN indicators i ON i.id = e.indicator_id
            WHERE i.indicator_type = 'domain'
              AND LOWER(i.normalized_value) != LOWER(%s)
              AND i.correlation_status != 'Whitelisted or Benign'
            ORDER BY LOWER(i.normalized_value), e.captured_at DESC
            LIMIT 500
            """,
            (d_low,),
        )
        rows = cur.fetchall()

    for r in rows:
        peer_dom = (r["domain"] or "").lower().removeprefix("www.")
        if not peer_dom or peer_dom == d_low or is_non_correlatable_domain(peer_dom):
            continue
        peer_domains.append(peer_dom)
        p_intel = r.get("domain_intel") or {}

        p_ips = set(str(x).strip() for x in (p_intel.get("dns_a") or []) if x)
        if p_intel.get("ip"):
            p_ips.add(str(p_intel["ip"]).strip())
        if ips and p_ips.intersection(ips):
            shared_ip_domains.add(peer_dom)

        p_ns = {str(ns).strip().lower() for ns in (p_intel.get("dns_ns") or []) if ns}
        if nameservers and p_ns.intersection(nameservers):
            shared_ns_domains.add(peer_dom)

        p_ssl = (p_intel.get("ssl_sha256_fingerprint") or "").strip().lower()
        if ssl_fp and p_ssl and ssl_fp == p_ssl:
            shared_ssl_domains.add(peer_dom)

        # Reverse redirect linkage: if peer domain redirected to d_low
        for u in list(r.get("redirect_chain") or []) + ([r.get("final_url")] if r.get("final_url") else []):
            if not u:
                continue
            h = (urlparse(u).hostname or "").lower().removeprefix("www.")
            if h == d_low:
                redirect_domains.add(peer_dom)

    domain_similarity = check_typosquat(d_low, candidate_domains=peer_domains)

    return {
        "shared_ip_domains": sorted(shared_ip_domains),
        "shared_nameserver_domains": sorted(shared_ns_domains),
        "shared_ssl_domains": sorted(shared_ssl_domains),
        "redirect_related_domains": sorted(redirect_domains),
        "domain_similarity": domain_similarity,
    }


def correlate_indicator(conn, indicator_type: str, normalized_value: str) -> Dict[str, Any]:
    if indicator_type == "domain" and (
        is_social_platform_domain(normalized_value) or is_public_suffix_or_hosting_apex(normalized_value)
    ):
        excl_status = "Platform Excluded" if is_social_platform_domain(normalized_value) else "Excluded Public Suffix"
        return {
            "correlation_status": excl_status,
            "blacklist_status": "Not Applicable",
            "blacklist_meta": None,
            "threat_matches": [],
            "requires_corroboration": False,
            "prior_hits": 0,
            "related_complaints": [],
            "similar_urls": [],
            "lookalike": {
                "is_lookalike": False,
                "matched_brand": None,
                "similarity": 0.0,
                "match_type": None,
                "tld_variant": False,
                "edit_distance": None,
            },
        }
    if indicator_type == "domain" and is_official_government_domain(normalized_value):
        return {
            "correlation_status": "Whitelisted or Benign",
            "blacklist_status": "Not Found",
            "blacklist_meta": None,
            "threat_matches": [],
            "requires_corroboration": False,
            "prior_hits": 0,
            "related_complaints": [],
            "similar_urls": [],
            "lookalike": {
                "is_lookalike": False,
                "matched_brand": None,
                "similarity": 0.0,
                "match_type": None,
                "tld_variant": False,
                "edit_distance": None,
            },
        }
    threat = lookup_threat_intelligence(conn, normalized_value, indicator_type=indicator_type)

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*) AS hit_count
            FROM indicators
            WHERE indicator_type = %s AND LOWER(normalized_value) = LOWER(%s)
            """,
            (indicator_type, normalized_value),
        )
        prev_hits = cur.fetchone()["hit_count"]

    related_complaints = find_related_complaints(conn, indicator_type, normalized_value)
    similar_urls = (
        find_similar_urls(conn, normalized_value)
        if indicator_type == "url"
        else []
    )

    correlation_status = "New"
    blacklist_status = threat["status"]
    primary_match = threat.get("primary_match")
    blacklist_meta = None

    if threat.get("is_whitelisted"):
        correlation_status = "Whitelisted or Benign"
        wm = threat.get("whitelist_match") or {}
        blacklist_meta = {
            "source": wm.get("source_name"),
            "reliability": wm.get("source_reliability"),
            "reason": wm.get("reason_category"),
            "retrieved_at": wm.get("retrieved_at"),
            "relevant_indicator": wm.get("relevant_indicator"),
            "record_reference": wm.get("record_reference"),
            "related_cases": wm.get("related_cases") or [],
        }
    elif primary_match:
        blacklist_meta = {
            "source": primary_match["source_name"],
            "reliability": primary_match["source_reliability"],
            "reason": primary_match["reason_category"],
            "retrieved_at": primary_match["retrieved_at"],
            "relevant_indicator": primary_match["relevant_indicator"],
            "record_reference": primary_match["record_reference"],
            "related_cases": primary_match["related_cases"],
        }
        if blacklist_status in ("Confirmed Blacklisted", "Reported", "Suspected"):
            correlation_status = "Blacklisted" if blacklist_status != "Suspected" else "Previously Reported"
    elif prev_hits > 0:
        correlation_status = "Previously Reported"

    lookalike_info = check_typosquat(normalized_value) if indicator_type == "domain" else {
        "is_lookalike": False, "matched_brand": None, "similarity": 0.0, "match_type": None, "tld_variant": False, "edit_distance": None
    }

    op_state: Dict[str, Any] = {}
    if indicator_type == "domain" and not threat.get("is_whitelisted"):
        norm_key = normalized_value.strip().lower().removeprefix("www.")
        op_state = get_domain_operational_statuses(conn, [norm_key]).get(norm_key, {})
        if op_state.get("previously_actioned") and correlation_status in ("New", "Previously Reported"):
            correlation_status = "Previously Actioned"
        elif op_state.get("under_monitoring") and correlation_status == "New":
            correlation_status = "Under Monitoring"

    return {
        "correlation_status": correlation_status,
        "blacklist_status": blacklist_status,
        "blacklist_meta": blacklist_meta,
        "threat_matches": threat.get("matches", []),
        "requires_corroboration": threat.get("requires_corroboration", True),
        "prior_hits": prev_hits,
        "related_complaints": related_complaints,
        "similar_urls": similar_urls,
        "lookalike": lookalike_info,
        "under_monitoring": bool(op_state.get("under_monitoring")),
        "previously_actioned": bool(op_state.get("previously_actioned")),
        "operational_statuses": list(op_state.get("operational_statuses") or []),
    }
