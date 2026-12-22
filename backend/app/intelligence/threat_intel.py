import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import httpx
import yaml

logger = logging.getLogger("kaaval.threat_intel")

RULES_PATH = Path("config/rules.yaml")

THREAT_STATUS_VALUES = (
    "Confirmed Blacklisted",
    "Reported",
    "Suspected",
    "Not Found",
    "Unknown",
)

_STATUS_RANK = {
    "Confirmed Blacklisted": 4,
    "Reported": 3,
    "Suspected": 2,
    "Not Found": 1,
    "Unknown": 0,
}


def normalize_threat_status(raw_status: Optional[str]) -> str:
    if not raw_status:
        return "Unknown"
    low = str(raw_status).strip().lower()
    if low in ("confirmed blacklisted", "confirmed", "blacklisted", "malicious"):
        return "Confirmed Blacklisted"
    if low in ("reported", "listed"):
        return "Reported"
    if low in ("suspected", "suspicious", "pending"):
        return "Suspected"
    if low in ("not found", "clean", "none"):
        return "Not Found"
    return "Unknown"


def load_threat_feed_configs(
    rules_path: Optional[Path | str] = None,
    rules_override: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    if rules_override is not None:
        feeds = rules_override.get("threat_feeds") or []
    else:
        target = Path(rules_path) if rules_path is not None else RULES_PATH
        try:
            with open(target, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            feeds = data.get("threat_feeds") or []
        except Exception as exc:
            logger.warning("Failed to load threat_feeds from %s: %s", target, exc)
            feeds = []

    normalized: List[Dict[str, Any]] = []
    for entry in feeds:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        rel_raw = entry.get("reliability")
        reliability = float(rel_raw) if rel_raw is not None else None
        if reliability is not None:
            reliability = max(0.0, min(1.0, reliability))
        normalized.append({
            "name": str(entry["name"]).strip(),
            "enabled": bool(entry.get("enabled", True)),
            "reliability": reliability,
            "feed_type": str(entry.get("feed_type") or "local_db"),
            "default_status": normalize_threat_status(entry.get("default_status") or "Reported"),
            "reason_category": str(entry.get("reason_category") or "External Threat Feed"),
            "url": entry.get("url"),
            "local_path": entry.get("local_path"),
        })
    return normalized


def _extract_host(val: str) -> str:
    s = (val or "").strip().lower()
    if "://" in s:
        s = (urlparse(s).hostname or "").lower()
    return s.removeprefix("www.")


def lookup_threat_intelligence(
    conn,
    indicator_value: str,
    indicator_type: str = "domain",
    rules_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Query configured intelligence sources in PostgreSQL (`blacklist_entries`) and
    optional local file feeds, preserving complete provenance for every match.
    Note: A blacklist match alone never establishes that a domain is fraudulent.
    """
    norm_val = (indicator_value or "").strip().lower()
    if indicator_type == "domain":
        norm_val = norm_val.removeprefix("www.")
    host_val = _extract_host(norm_val) if indicator_type in ("domain", "url") else norm_val

    feed_configs = load_threat_feed_configs(rules_override=rules_override)
    feed_by_name = {f["name"].lower(): f for f in feed_configs}
    now_iso = datetime.now(timezone.utc).isoformat()

    matches: List[Dict[str, Any]] = []
    whitelist_match: Optional[Dict[str, Any]] = None
    query_failed = False

    candidates = list(dict.fromkeys([x for x in (norm_val, host_val) if x]))
    if not candidates:
        return {
            "status": "Unknown",
            "is_whitelisted": False,
            "matches": [],
            "primary_match": None,
            "requires_corroboration": True,
            "note": "Empty indicator; threat intelligence status is Unknown.",
        }

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, indicator_value, status, source_name, source_reliability,
                       reason_category, related_case_ids, listed_at,
                       COALESCE(to_jsonb(blacklist_entries)->>'record_reference', '') AS record_reference,
                       COALESCE(to_jsonb(blacklist_entries)->>'retrieved_at', '') AS retrieved_at
                FROM blacklist_entries
                WHERE LOWER(indicator_value) = ANY(%s)
                ORDER BY source_reliability DESC NULLS LAST, listed_at DESC
                """,
                (candidates,),
            )
            rows = cur.fetchall()
    except Exception as exc:
        logger.warning("Threat intelligence DB query failed for %s: %s", norm_val, exc)
        rows = []
        query_failed = True

    for row in rows:
        src_name = str(row.get("source_name") or "Unknown_Source")
        feed_cfg = feed_by_name.get(src_name.lower())
        if feed_cfg is not None and not feed_cfg["enabled"]:
            continue

        raw_status = str(row.get("status") or "")
        if src_name == "TN_Police_Whitelist" or raw_status.lower() == "whitelisted":
            whitelist_match = {
                "source_name": src_name,
                "status": "Whitelisted",
                "retrieved_at": row.get("retrieved_at") or (row["listed_at"].isoformat() if row.get("listed_at") else now_iso),
                "reason_category": row.get("reason_category") or "Authorised Whitelist",
                "source_reliability": float(row["source_reliability"]) if row.get("source_reliability") is not None else 1.0,
                "relevant_indicator": row.get("indicator_value") or norm_val,
                "record_reference": row.get("record_reference") or f"blacklist_entries:{row.get('id')}",
                "related_cases": row.get("related_case_ids") or [],
            }
            continue

        norm_status = normalize_threat_status(raw_status)
        if norm_status == "Unknown" and feed_cfg is not None:
            norm_status = feed_cfg["default_status"]

        rel = (
            float(row["source_reliability"])
            if row.get("source_reliability") is not None
            else (feed_cfg["reliability"] if feed_cfg else None)
        )
        retrieved_at = row.get("retrieved_at") or (
            row["listed_at"].isoformat() if hasattr(row.get("listed_at"), "isoformat") else (row.get("listed_at") or now_iso)
        )
        rec_ref = row.get("record_reference") or f"blacklist_entries:{row.get('id')}"

        matches.append({
            "source_name": src_name,
            "status": norm_status,
            "retrieved_at": str(retrieved_at),
            "reason_category": row.get("reason_category") or (feed_cfg["reason_category"] if feed_cfg else "Unspecified"),
            "source_reliability": rel,
            "relevant_indicator": row.get("indicator_value") or norm_val,
            "record_reference": rec_ref,
            "related_cases": row.get("related_case_ids") or [],
        })

    if whitelist_match and not matches:
        return {
            "status": "Not Found",
            "is_whitelisted": True,
            "whitelist_match": whitelist_match,
            "matches": [],
            "primary_match": None,
            "requires_corroboration": False,
            "note": "Matched authorised whitelist.",
        }

    if matches:
        matches.sort(
            key=lambda m: (_STATUS_RANK.get(m["status"], 0), m["source_reliability"] or 0.0),
            reverse=True,
        )
        primary = matches[0]
        return {
            "status": primary["status"],
            "is_whitelisted": False,
            "matches": matches,
            "primary_match": primary,
            "requires_corroboration": True,
            "note": "Blacklist match preserved with provenance; independent technical/content/payment evidence is still required to establish fraud.",
        }

    final_status = "Unknown" if query_failed else "Not Found"
    return {
        "status": final_status,
        "is_whitelisted": False,
        "matches": [],
        "primary_match": None,
        "requires_corroboration": True,
        "note": "Threat intelligence lookup error; status Unknown." if query_failed else "No matches in configured threat feeds.",
    }


def sync_configured_threat_feeds(
    conn,
    rules_override: Optional[Dict[str, Any]] = None,
    fetcher: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """
    Synchronize enabled configurable threat feeds (local_path or HTTP url) into `blacklist_entries`,
    preserving source name, retrieval timestamp, reason/category, reliability, indicator, and record reference.
    """
    feeds = load_threat_feed_configs(rules_override=rules_override)
    synced_sources: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    total_inserted = 0

    for feed in feeds:
        if not feed["enabled"]:
            continue
        src_name = feed["name"]
        feed_url = feed.get("url")
        local_path = feed.get("local_path")
        if not feed_url and not local_path:
            continue

        retrieved_at = datetime.now(timezone.utc)
        raw_text = ""
        ref_base = str(feed_url or local_path)

        try:
            if local_path:
                raw_text = Path(local_path).read_text(encoding="utf-8")
            elif fetcher is not None:
                raw_text = fetcher(str(feed_url))
            else:
                with httpx.Client(timeout=10.0) as client:
                    resp = client.get(str(feed_url))
                    resp.raise_for_status()
                    raw_text = resp.text[:2 * 1024 * 1024]
        except Exception as exc:
            logger.warning("Threat feed sync failed for %s: %s", src_name, exc)
            errors.append({"source_name": src_name, "error": str(exc), "status": "Unknown"})
            continue

        inserted_for_feed = 0
        with conn.cursor() as cur:
            for line_no, line in enumerate(raw_text.splitlines(), start=1):
                entry = line.strip()
                if not entry or entry.startswith("#"):
                    continue
                indicator_val = _extract_host(entry) if entry.startswith(("http://", "https://")) else entry.lower()
                if not indicator_val:
                    continue
                rec_ref = f"{ref_base}#L{line_no}"
                cur.execute(
                    """
                    SELECT id FROM blacklist_entries
                    WHERE LOWER(indicator_value) = LOWER(%s) AND source_name = %s
                    LIMIT 1
                    """,
                    (indicator_val, src_name),
                )
                if cur.fetchone():
                    continue
                cur.execute(
                    """
                    INSERT INTO blacklist_entries (
                        indicator_value, status, source_name, source_reliability,
                        reason_category, record_reference, retrieved_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        indicator_val,
                        feed["default_status"],
                        src_name,
                        feed["reliability"] if feed["reliability"] is not None else 0.80,
                        feed["reason_category"],
                        rec_ref,
                        retrieved_at,
                    ),
                )
                inserted_for_feed += 1
        total_inserted += inserted_for_feed
        synced_sources.append({
            "source_name": src_name,
            "retrieved_at": retrieved_at.isoformat(),
            "indicators_added": inserted_for_feed,
        })

    conn.commit()
    return {
        "synced_sources": synced_sources,
        "total_inserted": total_inserted,
        "errors": errors,
    }
