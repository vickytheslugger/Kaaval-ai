from typing import Dict, Any, List, Optional
from rapidfuzz import fuzz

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
]

def check_typosquat(domain: str) -> Dict[str, Any]:
    d = domain.lower().strip().removeprefix("www.")
    if any(d == brand or d.endswith("." + brand) for brand in PROTECTED_BRANDS):
        return {"is_lookalike": False, "matched_brand": None, "similarity": 100.0}

    base_name = d.split(".")[0]
    best_brand = None
    best_score = 0.0
    for brand in PROTECTED_BRANDS:
        brand_base = brand.split(".")[0]
        score = max(
            fuzz.ratio(d, brand),
            fuzz.partial_ratio(brand_base, base_name) if len(brand_base) >= 3 else 0.0,
        )
        if score > best_score:
            best_score = score
            best_brand = brand

    is_lookalike = best_score >= 75.0 and not any(d == brand or d.endswith("." + brand) for brand in PROTECTED_BRANDS)
    return {
        "is_lookalike": is_lookalike,
        "matched_brand": best_brand if is_lookalike else None,
        "similarity": round(best_score, 1),
    }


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


def correlate_indicator(conn, indicator_type: str, normalized_value: str) -> Dict[str, Any]:
    with conn.cursor() as cur:
        # 1. Check Blacklist / Whitelist table (Req f)
        cur.execute(
            """
            SELECT status, source_name, source_reliability, reason_category, related_case_ids, listed_at
            FROM blacklist_entries
            WHERE LOWER(indicator_value) = LOWER(%s)
            ORDER BY source_reliability DESC
            LIMIT 1
            """,
            (normalized_value,),
        )
        bl = cur.fetchone()

        # 2. Check previous occurrences in local intel DB (Req c)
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

    correlation_status = "New"
    blacklist_status = "Not Found"
    blacklist_meta = None

    if bl:
        blacklist_status = bl["status"]
        blacklist_meta = {
            "source": bl["source_name"],
            "reliability": float(bl["source_reliability"]),
            "reason": bl["reason_category"],
            "related_cases": bl["related_case_ids"] or [],
        }
        if bl["source_name"] == "TN_Police_Whitelist":
            correlation_status = "Whitelisted or Benign"
        elif bl["status"] in ("Confirmed Blacklisted", "Reported"):
            correlation_status = "Blacklisted"
    elif prev_hits > 0:
        correlation_status = "Previously Reported"

    lookalike_info = check_typosquat(normalized_value) if indicator_type == "domain" else {
        "is_lookalike": False, "matched_brand": None, "similarity": 0.0
    }

    return {
        "correlation_status": correlation_status,
        "blacklist_status": blacklist_status,
        "blacklist_meta": blacklist_meta,
        "prior_hits": prev_hits,
        "related_complaints": related_complaints,
        "lookalike": lookalike_info,
    }