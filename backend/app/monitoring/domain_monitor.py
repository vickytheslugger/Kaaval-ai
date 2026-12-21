import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from backend.app.agents.zone_b_client import ZONE_B_URL
from backend.app.cache.redis_client import (
    acquire_monitor_lock,
    get_monitor_state,
    get_redis_status,
    invalidate_zone_b_cache,
    release_monitor_lock,
    set_monitor_state,
)
from backend.app.db.connection import get_db_conn

logger = logging.getLogger("kaaval.monitor")

MONITOR_ENABLED = os.getenv("MONITOR_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
MONITOR_INTERVAL_SECONDS = int(os.getenv("MONITOR_INTERVAL_SECONDS", "1800"))


def classify_drift(baseline: Dict[str, Any], live: Dict[str, Any], error_msg: Optional[str] = None) -> Tuple[bool, str, Dict[str, Any]]:
    """Classify domain state changes between stored baseline evidence and live Zone B probe."""
    if error_msg:
        return True, "ERROR", {"changes": ["probe_error"], "error": error_msg}

    base_online = bool(baseline.get("baseline_site_online"))
    live_online = bool(live.get("site_online"))
    base_status = baseline.get("baseline_http_status")
    live_status = live.get("http_status")
    base_hash = baseline.get("baseline_html_sha256")
    live_hash = live.get("html_sha256")
    base_title = " ".join((baseline.get("baseline_page_title") or "").split())
    live_title = " ".join((live.get("page_title") or "").split())
    failure_reason = live.get("capture_failure_reason")

    changes: List[str] = []
    primary = "STABLE"

    if base_online and (not live_online or live_status in (404, 410)):
        changes.append("takedown")
        primary = "TAKEDOWN"
    elif (not base_online) and live_online:
        changes.append("revival")
        primary = "REVIVAL"

    if base_status != live_status and (base_status is not None or live_status is not None):
        changes.append("http_status_change")
        if primary == "STABLE":
            primary = "HTTP_STATUS_CHANGE"

    if base_title != live_title and (base_title or live_title):
        changes.append("title_drift")
        if primary == "STABLE":
            primary = "TITLE_DRIFT"

    if base_hash and live_hash and base_hash != live_hash:
        changes.append("content_drift")
        if primary == "STABLE":
            primary = "CONTENT_DRIFT"

    drift_detected = len(changes) > 0
    summary = {
        "changes": changes,
        "failure_reason": failure_reason,
        "baseline_http_status": base_status,
        "live_http_status": live_status,
        "baseline_title": base_title[:160] if base_title else None,
        "live_title": live_title[:160] if live_title else None,
        "html_hash_changed": bool(base_hash and live_hash and base_hash != live_hash),
    }
    return drift_detected, primary, summary


def _select_monitored_domains(conn, domain_filter: Optional[str] = None, limit: int = 25) -> List[Dict[str, Any]]:
    with conn.cursor() as cur:
        where_parts = ["i.indicator_type = 'domain'"]
        params: List[Any] = []
        if domain_filter:
            where_parts.append("LOWER(i.normalized_value) = LOWER(%s)")
            params.append(domain_filter.strip().removeprefix("www."))
        else:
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
                    e.http_status AS baseline_http_status,
                    e.html_sha256 AS baseline_html_sha256,
                    e.page_title AS baseline_page_title,
                    (e.http_status IS NOT NULL AND e.capture_failure_reason IS NULL) AS baseline_site_online,
                    r.risk_level,
                    r.officer_verification_status,
                    e.captured_at
                FROM evidence_vault e
                JOIN indicators i ON i.id = e.indicator_id
                LEFT JOIN risk_assessments r ON r.evidence_id = e.id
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
        return cur.fetchall()


def run_monitoring_cycle(
    trigger_source: str = "manual",
    domain: Optional[str] = None,
    limit: int = 25,
) -> Dict[str, Any]:
    """Re-check active/flagged domains via Zone B (live, bypassing cache) and record drift snapshots."""
    lock_token = acquire_monitor_lock(ttl_seconds=300)
    if lock_token is None:
        return {
            "status": "skipped",
            "reason": "Another monitoring cycle is currently running (Redis lock active).",
            "monitored_domains": 0,
            "drift_alerts": 0,
            "results": [],
        }

    started_at = datetime.now(timezone.utc).isoformat()
    conn = get_db_conn()
    results: List[Dict[str, Any]] = []
    drift_alerts = 0

    try:
        targets = _select_monitored_domains(conn, domain_filter=domain, limit=limit)

        with httpx.Client(timeout=45.0) as client:
            for t in targets:
                dom = t["domain"]
                url = t["original_url"] or f"https://{dom}"
                live: Dict[str, Any] = {}
                err_msg: Optional[str] = None
                try:
                    resp = client.post(f"{ZONE_B_URL}/collect", json={"url": url, "domain": dom})
                    if resp.status_code == 403:
                        live = {
                            "site_online": False,
                            "http_status": 403,
                            "capture_failure_reason": "Access denied",
                            "page_title": None,
                            "html_sha256": None,
                        }
                    else:
                        resp.raise_for_status()
                        live = resp.json()
                except Exception as exc:
                    err_msg = str(exc)
                    live = {
                        "site_online": False,
                        "http_status": None,
                        "capture_failure_reason": "Timeout" if "timeout" in err_msg.lower() else "Page unavailable",
                        "page_title": None,
                        "html_sha256": None,
                    }

                drift_detected, alert_type, drift_summary = classify_drift(t, live, error_msg=err_msg)
                if drift_detected:
                    drift_alerts += 1
                    invalidate_zone_b_cache(dom)

                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO domain_monitor_snapshots (
                            indicator_id, domain, baseline_evidence_id, checked_url,
                            baseline_site_online, live_site_online,
                            baseline_http_status, live_http_status,
                            baseline_html_sha256, live_html_sha256,
                            baseline_page_title, live_page_title,
                            capture_failure_reason, drift_detected, alert_type,
                            drift_summary, trigger_source
                        )
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        RETURNING id, checked_at
                        """,
                        (
                            t["indicator_id"],
                            dom,
                            t["baseline_evidence_id"],
                            url,
                            bool(t["baseline_site_online"]),
                            bool(live.get("site_online")),
                            t["baseline_http_status"],
                            live.get("http_status"),
                            t["baseline_html_sha256"],
                            live.get("html_sha256"),
                            t["baseline_page_title"],
                            live.get("page_title"),
                            live.get("capture_failure_reason"),
                            drift_detected,
                            alert_type,
                            json.dumps(drift_summary),
                            trigger_source,
                        ),
                    )
                    inserted = cur.fetchone()

                results.append({
                    "snapshot_id": str(inserted["id"]),
                    "domain": dom,
                    "checked_url": url,
                    "alert_type": alert_type,
                    "drift_detected": drift_detected,
                    "baseline_http_status": t["baseline_http_status"],
                    "live_http_status": live.get("http_status"),
                    "baseline_site_online": bool(t["baseline_site_online"]),
                    "live_site_online": bool(live.get("site_online")),
                    "content_changed": drift_summary.get("html_hash_changed", False),
                    "changes": drift_summary.get("changes", []),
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
                        "drift_alerts": drift_alerts,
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
            "drift_alerts": drift_alerts,
        }
        set_monitor_state(state)

        return {
            "status": "completed",
            "trigger_source": trigger_source,
            "monitored_domains": len(results),
            "drift_alerts": drift_alerts,
            "checked_at": finished_at,
            "results": results,
        }
    finally:
        conn.close()
        release_monitor_lock(lock_token)


def get_monitoring_status() -> Dict[str, Any]:
    redis_status = get_redis_status()
    last_run = get_monitor_state()

    conn = get_db_conn()
    try:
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
    finally:
        conn.close()

    return {
        "monitor_enabled": MONITOR_ENABLED,
        "interval_seconds": MONITOR_INTERVAL_SECONDS,
        "redis": redis_status,
        "last_run": last_run,
        "total_snapshots": int(agg["total_snapshots"] or 0),
        "total_drift_alerts": int(agg["total_drift_alerts"] or 0),
        "active_drift_domains": int(active_alerts or 0),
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
                params.append(domain.strip().removeprefix("www."))
            if drift_only:
                where_parts.append("drift_detected = TRUE")
            params.append(max(1, min(limit, 200)))
            cur.execute(
                f"""
                SELECT id, domain, checked_url, baseline_site_online, live_site_online,
                       baseline_http_status, live_http_status, baseline_html_sha256, live_html_sha256,
                       baseline_page_title, live_page_title, capture_failure_reason,
                       drift_detected, alert_type, drift_summary, trigger_source, checked_at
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


async def monitor_scheduler_loop(stop_event: asyncio.Event) -> None:
    """Periodic asyncio worker running domain drift checks at MONITOR_INTERVAL_SECONDS."""
    if not MONITOR_ENABLED or MONITOR_INTERVAL_SECONDS <= 0:
        logger.info("Periodic domain monitor scheduler disabled.")
        return

    logger.info("Periodic domain monitor scheduler started (interval=%ss).", MONITOR_INTERVAL_SECONDS)
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=MONITOR_INTERVAL_SECONDS)
            break
        except asyncio.TimeoutError:
            pass

        try:
            summary = await asyncio.to_thread(run_monitoring_cycle, "scheduled")
            logger.info(
                "Scheduled monitor cycle finished: status=%s monitored=%s alerts=%s",
                summary.get("status"),
                summary.get("monitored_domains"),
                summary.get("drift_alerts"),
            )
        except Exception as exc:
            logger.warning("Scheduled monitor cycle failed: %s", exc)
