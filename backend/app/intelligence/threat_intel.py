import csv
import io
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import httpx
import yaml

logger = logging.getLogger("kaaval.threat_intel")

RULES_PATH = Path("config/rules.yaml")
MAX_FEED_BYTES = 10 * 1024 * 1024  # 10 MB bounded read for CSV/JSON feeds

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

_OFFICIAL_FEED_DEFAULTS: Dict[str, Dict[str, Any]] = {
    "URLhaus": {
        "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/",
        "auth_env": "URLHAUS_AUTH_KEY",
        "optional_auth": False,
        "terms": "Free community fair use with abuse.ch Auth-Key (auth.abuse.ch); poll >= 5 min intervals",
    },
    "PhishTank": {
        "url": "https://data.phishtank.com/data/online-valid.csv",
        "auth_env": "PHISHTANK_APP_KEY",
        "optional_auth": True,
        "terms": "Cisco Talos free community data; descriptive User-Agent required; unauthenticated requests are rate-limited (new registration paused)",
    },
    "OpenPhish": {
        "url": "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt",
        "auth_env": None,
        "optional_auth": True,
        "terms": "Free community feed for non-commercial use (openphish.com/terms.html); refreshed every 12h",
    },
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


def _is_url_indicator(val: str) -> bool:
    s = (val or "").strip().lower()
    return s.startswith("http://") or s.startswith("https://")


def normalize_url_for_blacklist(raw_url: str) -> str:
    """Canonicalize a full URL for exact URL-level feed matching without stripping paths."""
    raw = (raw_url or "").strip()
    if not raw:
        return ""
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return raw.lower()
    host = parts.hostname.strip().rstrip(".").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = 443 if scheme == "https" else 80
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def _extract_host(val: str) -> str:
    s = (val or "").strip().lower()
    if "://" in s:
        s = (urlsplit(s).hostname or "").strip().rstrip(".").lower()
    return s.removeprefix("www.")


def _redact_secret(text: str, secret: Optional[str]) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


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
        name = str(entry["name"]).strip()
        defaults = _OFFICIAL_FEED_DEFAULTS.get(name, {})
        rel_raw = entry.get("reliability")
        reliability = float(rel_raw) if rel_raw is not None else None
        if reliability is not None:
            reliability = max(0.0, min(1.0, reliability))

        env_url_var = f"{name.upper().replace(' ', '_')}_FEED_URL"
        configured_url = (os.getenv(env_url_var) or "").strip() or entry.get("url") or defaults.get("url")
        normalized.append({
            "name": name,
            "enabled": bool(entry.get("enabled", True)),
            "reliability": reliability,
            "feed_type": str(entry.get("feed_type") or "local_db"),
            "default_status": normalize_threat_status(entry.get("default_status") or "Reported"),
            "reason_category": str(entry.get("reason_category") or "External Threat Feed"),
            "url": configured_url,
            "local_path": entry.get("local_path"),
            "auth_env": entry.get("auth_env") if "auth_env" in entry else defaults.get("auth_env"),
            "optional_auth": bool(entry.get("optional_auth", defaults.get("optional_auth", True))),
            "terms": str(entry.get("terms") or defaults.get("terms") or ""),
        })
    return normalized


def lookup_threat_intelligence(
    conn,
    indicator_value: str,
    indicator_type: str = "domain",
    rules_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Query configured intelligence sources in PostgreSQL (`blacklist_entries`) preserving complete
    provenance. URL feed entries are matched strictly on canonical full URL so a single bad URL
    never blacklists a shared hosting domain.
    """
    raw_val = (indicator_value or "").strip()
    has_scheme = _is_url_indicator(raw_val)
    norm_url = normalize_url_for_blacklist(raw_val) if has_scheme else ""
    norm_host = _extract_host(raw_val) if indicator_type in ("domain", "url") else raw_val.lower()

    feed_configs = load_threat_feed_configs(rules_override=rules_override)
    feed_by_name = {f["name"].lower(): f for f in feed_configs}
    now_iso = datetime.now(timezone.utc).isoformat()

    matches: List[Dict[str, Any]] = []
    whitelist_match: Optional[Dict[str, Any]] = None
    query_failed = False

    candidates = list(dict.fromkeys([x for x in (norm_url.lower() if norm_url else "", norm_host, raw_val.lower()) if x]))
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
        logger.warning("Threat intelligence DB query failed for %s: %s", raw_val, exc)
        rows = []
        query_failed = True

    for row in rows:
        row_ind = str(row.get("indicator_value") or "").strip()
        if _is_url_indicator(row_ind):
            # URL-level blacklist entries MUST match full URL, never a bare shared host
            if not norm_url or normalize_url_for_blacklist(row_ind).lower() != norm_url.lower():
                continue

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
                "relevant_indicator": row_ind or raw_val,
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
            "relevant_indicator": row_ind or raw_val,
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


def _parse_feed_entries(
    feed: Dict[str, Any],
    raw_text: str,
    ref_base: str,
) -> List[Tuple[str, str, str]]:
    """
    Parse JSON (URLhaus v1), CSV (URLhaus / PhishTank dumps), or newline URL lists (OpenPhish)
    into `(canonical_full_url_or_indicator, record_reference, reason_category)` tuples.
    Never collapses a URL to its host domain.
    """
    results: List[Tuple[str, str, str]] = []
    seen: set[str] = set()
    default_reason = feed.get("reason_category") or "External Threat Feed"
    stripped = (raw_text or "").lstrip()
    if not stripped:
        return results

    # 1. URLhaus JSON API payload
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("urls"), list):
            for idx, item in enumerate(payload["urls"], start=1):
                if not isinstance(item, dict):
                    continue
                raw_u = str(item.get("url") or "").strip()
                if not _is_url_indicator(raw_u):
                    continue
                norm_u = normalize_url_for_blacklist(raw_u)
                key = norm_u.lower()
                if key in seen:
                    continue
                seen.add(key)
                rec_ref = str(item.get("urlhaus_reference") or f"{ref_base}#item={item.get('id') or idx}")
                threat = str(item.get("threat") or "").strip()
                reason = f"{default_reason} ({threat})" if threat else default_reason
                results.append((norm_u, rec_ref, reason))
            return results

    # 2. CSV dumps (PhishTank online-valid.csv or URLhaus CSV exports)
    lines = raw_text.splitlines()
    non_comment = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    if non_comment and "," in non_comment[0] and (
        "phish_id" in non_comment[0].lower()
        or '"url"' in non_comment[0].lower()
        or ",url," in f",{non_comment[0].lower()},"
    ):
        reader = csv.DictReader(io.StringIO("\n".join(non_comment)))
        url_col = next((c for c in (reader.fieldnames or []) if c and c.strip().lower() == "url"), None)
        if url_col:
            ref_col = next(
                (c for c in (reader.fieldnames or []) if c and c.strip().lower() in ("urlhaus_link", "phish_detail_url")),
                None,
            )
            reason_col = next(
                (c for c in (reader.fieldnames or []) if c and c.strip().lower() in ("threat", "target")),
                None,
            )
            for idx, row in enumerate(reader, start=1):
                raw_u = str(row.get(url_col) or "").strip()
                if not _is_url_indicator(raw_u):
                    continue
                norm_u = normalize_url_for_blacklist(raw_u)
                key = norm_u.lower()
                if key in seen:
                    continue
                seen.add(key)
                rec_ref = str(row.get(ref_col) or "").strip() if ref_col else ""
                if not rec_ref:
                    rec_ref = f"{ref_base}#L{idx}"
                extra = str(row.get(reason_col) or "").strip() if reason_col else ""
                reason = f"{default_reason} ({extra})" if extra else default_reason
                results.append((norm_u, rec_ref, reason))
            return results

    # 3. Line-by-line plaintext URL list (OpenPhish feed.txt or local files)
    for line_no, line in enumerate(lines, start=1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        indicator_val = normalize_url_for_blacklist(entry) if _is_url_indicator(entry) else entry.lower()
        if not indicator_val:
            continue
        key = indicator_val.lower()
        if key in seen:
            continue
        seen.add(key)
        results.append((indicator_val, f"{ref_base}#L{line_no}", default_reason))
    return results


def _build_feed_request(feed: Dict[str, Any]) -> Tuple[Optional[str], Dict[str, str], Optional[str], Optional[str]]:
    """
    Build sanitized URL, request headers, unconfigured reason, and raw secret (for redaction)
    per official URLhaus, PhishTank, and OpenPhish documentation.
    """
    feed_url = str(feed.get("url") or "").strip()
    name = feed["name"]
    auth_env = feed.get("auth_env")
    secret = (os.getenv(auth_env) or "").strip() if auth_env else ""
    headers: Dict[str, str] = {}

    if name == "URLhaus":
        if "{AUTH_KEY}" in feed_url:
            if not secret:
                return None, headers, "URLHAUS_AUTH_KEY not configured (free key via https://auth.abuse.ch/ required).", None
            req_url = feed_url.replace("{AUTH_KEY}", secret)
            return req_url, headers, None, secret
        if auth_env and not feed.get("optional_auth", False) and not secret:
            if feed_url.startswith("https://urlhaus"):
                return (
                    None,
                    headers,
                    "URLHAUS_AUTH_KEY not configured (free community Auth-Key via https://auth.abuse.ch/ required).",
                    None,
                )
        if secret:
            headers["Auth-Key"] = secret
        return feed_url, headers, None, secret

    if name == "PhishTank":
        ua = (os.getenv("PHISHTANK_USER_AGENT") or "phishtank/kaaval-ai-cyber-intel").strip()
        headers["User-Agent"] = ua
        if secret and "data.phishtank.com/data/online-valid" in feed_url:
            req_url = feed_url.replace("data.phishtank.com/data/online-valid", f"data.phishtank.com/data/{secret}/online-valid")
            return req_url, headers, None, secret
        return feed_url, headers, None, secret or None

    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    return feed_url, headers, None, secret or None


def _upsert_feed_status(
    conn,
    *,
    feed_name: str,
    enabled: bool,
    feed_type: str,
    status: str,
    last_attempt_at: Optional[datetime],
    last_synced_at: Optional[datetime],
    last_error: Optional[str],
    indicators_total: Optional[int],
    last_inserted: int,
    terms: str,
) -> None:
    """Persist per-feed sync state into `threat_feed_status` if table exists."""
    use_sp = hasattr(conn, "commit") and callable(getattr(conn, "cursor", None))
    try:
        with conn.cursor() as cur:
            if use_sp:
                try:
                    cur.execute("SAVEPOINT kaaval_feed_status")
                except Exception:
                    use_sp = False
            cur.execute(
                """
                INSERT INTO threat_feed_status (
                    feed_name, enabled, feed_type, status, last_attempt_at,
                    last_synced_at, last_error, indicators_total, last_inserted, terms, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, COALESCE(%s, 0), %s, %s, NOW())
                ON CONFLICT (feed_name) DO UPDATE SET
                    enabled = EXCLUDED.enabled,
                    feed_type = EXCLUDED.feed_type,
                    status = EXCLUDED.status,
                    last_attempt_at = EXCLUDED.last_attempt_at,
                    last_synced_at = COALESCE(EXCLUDED.last_synced_at, threat_feed_status.last_synced_at),
                    last_error = EXCLUDED.last_error,
                    indicators_total = COALESCE(EXCLUDED.indicators_total, threat_feed_status.indicators_total),
                    last_inserted = EXCLUDED.last_inserted,
                    terms = EXCLUDED.terms,
                    updated_at = NOW()
                """,
                (
                    feed_name,
                    enabled,
                    feed_type,
                    status,
                    last_attempt_at,
                    last_synced_at,
                    last_error,
                    indicators_total,
                    last_inserted,
                    terms,
                ),
            )
            if use_sp:
                cur.execute("RELEASE SAVEPOINT kaaval_feed_status")
    except Exception:
        if use_sp:
            try:
                with conn.cursor() as cur_rb:
                    cur_rb.execute("ROLLBACK TO SAVEPOINT kaaval_feed_status")
            except Exception:
                pass


def _count_source_entries(conn, source_name: str) -> Optional[int]:
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM blacklist_entries WHERE source_name = %s", (source_name,))
            row = cur.fetchone()
            if isinstance(row, dict) and "cnt" in row:
                return int(row["cnt"])
    except Exception:
        pass
    return None


def list_threat_feed_statuses(
    conn=None,
    rules_override: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Return operational status, auth readiness, last sync timestamp, and last error for every feed."""
    feeds = load_threat_feed_configs(rules_override=rules_override)
    db_status_by_name: Dict[str, Dict[str, Any]] = {}
    counts_by_source: Dict[str, int] = {}

    if conn is not None:
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT feed_name, status, last_attempt_at, last_synced_at,
                           last_error, indicators_total, last_inserted
                    FROM threat_feed_status
                    """
                )
                for row in cur.fetchall() or []:
                    if isinstance(row, dict) and row.get("feed_name"):
                        db_status_by_name[str(row["feed_name"])] = row
        except Exception:
            pass
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT source_name, COUNT(*) AS cnt, MAX(retrieved_at) AS max_retrieved
                    FROM blacklist_entries
                    GROUP BY source_name
                    """
                )
                for row in cur.fetchall() or []:
                    if isinstance(row, dict) and row.get("source_name"):
                        counts_by_source[str(row["source_name"])] = {
                            "cnt": int(row["cnt"] or 0),
                            "max_retrieved": row.get("max_retrieved"),
                        }
        except Exception:
            pass

    out: List[Dict[str, Any]] = []
    for feed in feeds:
        name = feed["name"]
        auth_env = feed.get("auth_env")
        auth_configured = bool((os.getenv(auth_env) or "").strip()) if auth_env else True
        saved = db_status_by_name.get(name, {})
        src_counts = counts_by_source.get(name, {})
        ind_total = src_counts.get("cnt", saved.get("indicators_total") or 0)

        last_synced = saved.get("last_synced_at") or src_counts.get("max_retrieved")
        last_attempt = saved.get("last_attempt_at")
        last_error = saved.get("last_error")

        if not feed["enabled"]:
            status = "disabled"
        elif feed["feed_type"] == "local_db" and not feed.get("url") and not feed.get("local_path"):
            status = "local_only"
        elif auth_env and not feed.get("optional_auth", False) and not auth_configured and not feed.get("local_path"):
            status = "unconfigured"
            if not last_error:
                last_error = f"{auth_env} not set in .env"
        elif saved.get("status"):
            status = str(saved["status"])
        elif last_synced:
            status = "synced"
        else:
            status = "never_synced"

        def _iso(val: Any) -> Optional[str]:
            if val is None:
                return None
            return val.isoformat() if hasattr(val, "isoformat") else str(val)

        out.append({
            "name": name,
            "enabled": feed["enabled"],
            "feed_type": feed["feed_type"],
            "reliability": feed["reliability"],
            "default_status": feed["default_status"],
            "url": feed.get("url"),
            "terms": feed.get("terms") or "",
            "requires_auth": bool(auth_env and not feed.get("optional_auth", False)),
            "optional_auth": bool(auth_env and feed.get("optional_auth", False)),
            "auth_env": auth_env,
            "auth_configured": auth_configured,
            "status": status,
            "last_attempt_at": _iso(last_attempt),
            "last_synced_at": _iso(last_synced),
            "last_error": last_error,
            "indicators_total": int(ind_total or 0),
            "last_inserted": int(saved.get("last_inserted") or 0),
        })
    return out


def sync_configured_threat_feeds(
    conn,
    rules_override: Optional[Dict[str, Any]] = None,
    fetcher: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """
    Synchronize enabled threat feeds (URLhaus, OpenPhish, PhishTank, or local/custom feeds)
    into `blacklist_entries` using full canonical URL matching, and record synced/failed/unconfigured
    state in `threat_feed_status`.
    """
    feeds = load_threat_feed_configs(rules_override=rules_override)
    synced_sources: List[Dict[str, Any]] = []
    unconfigured_feeds: List[Dict[str, str]] = []
    errors: List[Dict[str, str]] = []
    total_inserted = 0

    for feed in feeds:
        src_name = feed["name"]
        terms = feed.get("terms") or ""
        attempt_at = datetime.now(timezone.utc)

        if not feed["enabled"]:
            _upsert_feed_status(
                conn,
                feed_name=src_name,
                enabled=False,
                feed_type=feed["feed_type"],
                status="disabled",
                last_attempt_at=None,
                last_synced_at=None,
                last_error=None,
                indicators_total=_count_source_entries(conn, src_name),
                last_inserted=0,
                terms=terms,
            )
            continue

        feed_url = feed.get("url")
        local_path = feed.get("local_path")
        if not feed_url and not local_path:
            _upsert_feed_status(
                conn,
                feed_name=src_name,
                enabled=True,
                feed_type=feed["feed_type"],
                status="local_only",
                last_attempt_at=None,
                last_synced_at=None,
                last_error=None,
                indicators_total=_count_source_entries(conn, src_name),
                last_inserted=0,
                terms=terms,
            )
            continue

        raw_text = ""
        ref_base = str(feed_url or local_path)
        secret_to_redact: Optional[str] = None

        try:
            if local_path:
                raw_text = Path(local_path).read_text(encoding="utf-8")
            elif fetcher is not None:
                raw_text = fetcher(str(feed_url))
            else:
                req_url, headers, unconf_reason, secret_to_redact = _build_feed_request(feed)
                if unconf_reason or not req_url:
                    msg = unconf_reason or f"{src_name} not configured"
                    unconfigured_feeds.append({"source_name": src_name, "reason": msg, "status": "unconfigured"})
                    _upsert_feed_status(
                        conn,
                        feed_name=src_name,
                        enabled=True,
                        feed_type=feed["feed_type"],
                        status="unconfigured",
                        last_attempt_at=attempt_at,
                        last_synced_at=None,
                        last_error=msg,
                        indicators_total=_count_source_entries(conn, src_name),
                        last_inserted=0,
                        terms=terms,
                    )
                    continue

                with httpx.Client(timeout=15.0, follow_redirects=True) as client:
                    resp = client.get(req_url, headers=headers)
                    if resp.status_code in (401, 403, 429, 509):
                        hint = ""
                        if src_name == "PhishTank" and resp.status_code in (429, 509):
                            hint = " (PhishTank rate-limited without active app key; open registration paused)"
                        elif src_name == "URLhaus" and resp.status_code in (401, 403):
                            hint = " (verify URLHAUS_AUTH_KEY from https://auth.abuse.ch/)"
                        raise RuntimeError(f"HTTP {resp.status_code}{hint}: {resp.text[:160].strip()}")
                    resp.raise_for_status()
                    raw_text = resp.text[:MAX_FEED_BYTES]
        except Exception as exc:
            err_msg = _redact_secret(str(exc), secret_to_redact)
            logger.warning("Threat feed sync failed for %s: %s", src_name, err_msg)
            errors.append({"source_name": src_name, "error": err_msg, "status": "failed"})
            _upsert_feed_status(
                conn,
                feed_name=src_name,
                enabled=True,
                feed_type=feed["feed_type"],
                status="failed",
                last_attempt_at=attempt_at,
                last_synced_at=None,
                last_error=err_msg,
                indicators_total=_count_source_entries(conn, src_name),
                last_inserted=0,
                terms=terms,
            )
            continue

        entries = _parse_feed_entries(feed, raw_text, ref_base)
        inserted_for_feed = 0
        existing_set: set[str] = set()
        used_bulk_lookup = False
        try:
            with conn.cursor() as cur_exist:
                cur_exist.execute(
                    "SELECT LOWER(indicator_value) AS ind FROM blacklist_entries WHERE source_name = %s",
                    (src_name,),
                )
                existing_rows = cur_exist.fetchall() or []
                if getattr(cur_exist, "description", None) is not None or (
                    existing_rows and isinstance(existing_rows[0], dict) and "ind" in existing_rows[0]
                ):
                    existing_set = {str(r["ind"]) for r in existing_rows if isinstance(r, dict) and "ind" in r}
                    used_bulk_lookup = True
        except Exception:
            used_bulk_lookup = False

        new_rows: List[Tuple[Any, ...]] = []
        rel_val = feed["reliability"] if feed["reliability"] is not None else 0.80
        with conn.cursor() as cur:
            for indicator_val, rec_ref, entry_reason in entries:
                key = indicator_val.lower()
                if used_bulk_lookup and key in existing_set:
                    continue
                if not used_bulk_lookup:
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
                existing_set.add(key)
                new_rows.append((
                    indicator_val,
                    feed["default_status"],
                    src_name,
                    rel_val,
                    entry_reason,
                    rec_ref,
                    attempt_at,
                ))

            if new_rows:
                if hasattr(cur, "mogrify"):
                    from psycopg2.extras import execute_values

                    execute_values(
                        cur,
                        """
                        INSERT INTO blacklist_entries (
                            indicator_value, status, source_name, source_reliability,
                            reason_category, record_reference, retrieved_at
                        ) VALUES %s
                        """,
                        new_rows,
                        page_size=500,
                    )
                else:
                    for row_vals in new_rows:
                        cur.execute(
                            """
                            INSERT INTO blacklist_entries (
                                indicator_value, status, source_name, source_reliability,
                                reason_category, record_reference, retrieved_at
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            """,
                            row_vals,
                        )
            inserted_for_feed = len(new_rows)

        total_inserted += inserted_for_feed
        total_for_source = _count_source_entries(conn, src_name)
        synced_sources.append({
            "source_name": src_name,
            "retrieved_at": attempt_at.isoformat(),
            "indicators_added": inserted_for_feed,
            "indicators_parsed": len(entries),
        })
        _upsert_feed_status(
            conn,
            feed_name=src_name,
            enabled=True,
            feed_type=feed["feed_type"],
            status="synced",
            last_attempt_at=attempt_at,
            last_synced_at=attempt_at,
            last_error=None,
            indicators_total=total_for_source if total_for_source is not None else inserted_for_feed,
            last_inserted=inserted_for_feed,
            terms=terms,
        )

    conn.commit()
    return {
        "synced_sources": synced_sources,
        "unconfigured_feeds": unconfigured_feeds,
        "total_inserted": total_inserted,
        "errors": errors,
        "feed_statuses": list_threat_feed_statuses(conn, rules_override=rules_override),
    }
