import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app import auth, security
from backend.app.main import app
from backend.app.monitoring import domain_monitor


def _make_synthetic_capture(
    domain: str = "synthetic-scam-01.example",
    online: bool = True,
    http_status: int = 200,
    failure_reason: str | None = None,
    title: str = "Verify Account Now",
    visible_text: str = "Pay fee Rs 500 via UPI scammer@okaxis",
    html_sha256: str = "a" * 64,
    dns_a: list[str] | None = None,
    dns_ns: list[str] | None = None,
    dns_mx: list[str] | None = None,
    ip: str | None = "203.0.113.10",
    asn: str | None = "AS64500",
    hosting_provider: str | None = "MockHost Ltd",
    ssl_issuer: str | None = "Let's Encrypt",
    ssl_valid_to: str | None = "2027-03-01",
    decoded_qrs: list[str] | None = None,
    script_urls: list[str] | None = None,
    href_urls: list[str] | None = None,
    redirect_chain: list[str] | None = None,
    final_url: str | None = None,
    transport_error: bool = False,
):
    return {
        "site_online": online,
        "original_url": f"https://{domain}/pay",
        "final_url": final_url or (f"https://{domain}/pay" if online else None),
        "http_status": http_status,
        "redirect_chain": redirect_chain or ([f"https://{domain}/pay"] if online else []),
        "capture_failure_reason": failure_reason,
        "page_title": title,
        "visible_text": visible_text,
        "html_sha256": html_sha256,
        "detected_elements": {
            "payment_page": online,
            "script_urls": script_urls or [],
            "href_urls": href_urls or [],
            "form_actions": [],
            "iframe_urls": [],
        },
        "decoded_qr_payloads": decoded_qrs if decoded_qrs is not None else (["upi://pay?pa=scammer@okaxis&pn=Pay"] if online else []),
        "domain_intel": {
            "dns_a": dns_a if dns_a is not None else ["203.0.113.10", "203.0.113.11"],
            "dns_ns": dns_ns if dns_ns is not None else ["ns1.mockdns.example", "ns2.mockdns.example"],
            "dns_mx": dns_mx if dns_mx is not None else ["mx1.mockdns.example"],
            "ip": ip,
            "asn": asn,
            "hosting_provider": hosting_provider,
            "cdn_proxy": "None",
            "ssl_issuer": ssl_issuer,
            "ssl_valid_to": ssl_valid_to,
        },
        "transport_error": transport_error,
    }


class _InMemoryMonitorDB:
    """In-memory PostgreSQL cursor/connection simulator for deterministic monitoring tests."""

    def __init__(self):
        self.configs = {
            "global": {
                "config_key": "global",
                "enabled": True,
                "interval_seconds": 1800,
                "max_domains_per_cycle": 25,
                "rate_limit_delay_ms": 0,
                "request_timeout_seconds": 45,
                "updated_by": "SYSTEM_INIT",
                "updated_at": datetime.now(timezone.utc),
            }
        }
        self.snapshots = []
        self.alerts = []
        self.audit_logs = []
        self.targets = []
        self.blacklist = {}
        self.committed = False

    def cursor(self):
        return _InMemoryMonitorCursor(self)

    def commit(self):
        self.committed = True

    def close(self):
        pass


class _InMemoryMonitorCursor:
    def __init__(self, db: _InMemoryMonitorDB):
        self.db = db
        self._one = None
        self._all = []

    def execute(self, sql, params=None):
        s = " ".join(str(sql).split())
        params = params or ()
        self._one = None
        self._all = []

        if "FROM domain_monitor_config" in s and "WHERE config_key = 'global'" in s:
            self._one = self.db.configs.get("global")
        elif "FROM domain_monitor_config" in s and "WHERE config_key = %s" in s:
            self._one = self.db.configs.get(params[0])
        elif "FROM domain_monitor_config" in s and "ORDER BY" in s:
            self._all = list(self.db.configs.values())
        elif "INSERT INTO domain_monitor_config" in s:
            key, en, iv, mx, dl, to, ub = params
            row = {
                "config_key": key,
                "enabled": en,
                "interval_seconds": iv,
                "max_domains_per_cycle": mx,
                "rate_limit_delay_ms": dl,
                "request_timeout_seconds": to,
                "updated_by": ub,
                "updated_at": datetime.now(timezone.utc),
            }
            self.db.configs[key] = row
            self._one = row
        elif "SELECT id FROM domain_monitor_snapshots" in s and "snapshot_type = 'initial'" in s:
            dom, ev_id = params
            for snap in self.db.snapshots:
                if snap["domain"].lower() == dom.lower() and snap["baseline_evidence_id"] == ev_id and snap["snapshot_type"] == "initial":
                    self._one = {"id": snap["id"]}
                    break
        elif "INSERT INTO domain_monitor_snapshots" in s and "'initial'" in s:
            snap_id = f"snap-init-{len(self.db.snapshots) + 1}"
            row = {
                "id": snap_id,
                "indicator_id": params[0],
                "domain": params[1],
                "baseline_evidence_id": params[2],
                "snapshot_type": "initial",
                "checked_url": params[3],
                "baseline_site_online": params[4],
                "live_site_online": params[5],
                "baseline_http_status": params[6],
                "live_http_status": params[7],
                "baseline_html_sha256": params[8],
                "live_html_sha256": params[9],
                "baseline_page_title": params[10],
                "live_page_title": params[11],
                "capture_failure_reason": params[12],
                "drift_detected": False,
                "alert_type": "BASELINE",
                "drift_summary": json.loads(params[13]),
                "old_values": json.loads(params[14]),
                "new_values": json.loads(params[15]),
                "changes_detail": [],
                "alerts_generated": 0,
                "trigger_source": "investigation",
                "checked_at": datetime.now(timezone.utc),
            }
            self.db.snapshots.append(row)
            self._one = {"id": snap_id}
        elif "FROM evidence_vault e" in s:
            self._all = list(self.db.targets)
        elif "SELECT id, new_values, checked_at, alert_type FROM domain_monitor_snapshots" in s:
            dom = params[0].lower()
            matching = [
                snap for snap in self.db.snapshots
                if snap["domain"].lower() == dom and snap["alert_type"] != "ERROR"
            ]
            matching.sort(key=lambda x: x["checked_at"], reverse=True)
            self._one = matching[0] if matching else None
        elif "FROM blacklist_entries" in s:
            dom = params[0].lower()
            st = self.db.blacklist.get(dom)
            self._one = {"status": st} if st else None
        elif "INSERT INTO domain_monitor_snapshots" in s and "'periodic'" in s:
            snap_id = f"snap-{len(self.db.snapshots) + 1}"
            now_dt = datetime.now(timezone.utc)
            row = {
                "id": snap_id,
                "indicator_id": params[0],
                "domain": params[1],
                "baseline_evidence_id": params[2],
                "previous_snapshot_id": params[3],
                "snapshot_type": "periodic",
                "checked_url": params[4],
                "baseline_site_online": params[5],
                "live_site_online": params[6],
                "baseline_http_status": params[7],
                "live_http_status": params[8],
                "baseline_html_sha256": params[9],
                "live_html_sha256": params[10],
                "baseline_page_title": params[11],
                "live_page_title": params[12],
                "capture_failure_reason": params[13],
                "drift_detected": params[14],
                "alert_type": params[15],
                "drift_summary": json.loads(params[16]),
                "old_values": json.loads(params[17]),
                "new_values": json.loads(params[18]),
                "changes_detail": json.loads(params[19]),
                "alerts_generated": params[20],
                "trigger_source": params[21],
                "checked_at": now_dt,
            }
            self.db.snapshots.append(row)
            self._one = {"id": snap_id, "checked_at": now_dt}
        elif "INSERT INTO domain_monitor_alerts" in s:
            al_id = f"alert-{len(self.db.alerts) + 1}"
            self.db.alerts.append({
                "id": al_id,
                "snapshot_id": params[0],
                "indicator_id": params[1],
                "domain": params[2],
                "alert_type": params[3],
                "severity": params[4],
                "title": params[5],
                "description": params[6],
                "old_value": json.loads(params[7]),
                "new_value": json.loads(params[8]),
                "acknowledged": False,
                "acknowledged_by": None,
                "acknowledged_at": None,
                "created_at": datetime.now(timezone.utc),
            })
        elif "FROM domain_monitor_snapshots" in s and "ORDER BY checked_at DESC" in s:
            rows = list(self.db.snapshots)
            if "LOWER(domain) = LOWER(%s)" in s:
                dom = params[0].lower()
                rows = [r for r in rows if r["domain"].lower() == dom]
            if "drift_detected = TRUE" in s:
                rows = [r for r in rows if r["drift_detected"]]
            rows.sort(key=lambda x: x["checked_at"], reverse=True)
            self._all = rows[: int(params[-1])]
        elif "FROM domain_monitor_alerts" in s and "ORDER BY created_at DESC" in s:
            rows = list(self.db.alerts)
            if "acknowledged = FALSE" in s:
                rows = [r for r in rows if not r["acknowledged"]]
            rows.sort(key=lambda x: x["created_at"], reverse=True)
            self._all = rows[: int(params[-1])]
        elif "UPDATE domain_monitor_alerts" in s:
            actor_id, al_id = params
            for al in self.db.alerts:
                if al["id"] == al_id:
                    al["acknowledged"] = True
                    al["acknowledged_by"] = actor_id
                    al["acknowledged_at"] = datetime.now(timezone.utc)
                    self._one = al
                    break
        elif "COUNT(*) AS total_snapshots" in s:
            self._one = {
                "total_snapshots": len(self.db.snapshots),
                "total_drift_alerts": sum(1 for x in self.db.snapshots if x["drift_detected"]),
                "last_snapshot_at": self.db.snapshots[-1]["checked_at"] if self.db.snapshots else None,
            }
        elif "recent_alert_domains" in s:
            self._one = {"recent_alert_domains": len({x["domain"] for x in self.db.snapshots if x["drift_detected"]})}
        elif "unack_cnt" in s:
            self._one = {"unack_cnt": sum(1 for a in self.db.alerts if not a["acknowledged"])}
        elif "INSERT INTO audit_log" in s:
            self.db.audit_logs.append(params)

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._all

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestPeriodicDomainMonitoring(unittest.TestCase):
    def setUp(self) -> None:
        self.db = _InMemoryMonitorDB()

    def test_01_initial_snapshot_saved_idempotently(self) -> None:
        zb = _make_synthetic_capture()
        zb["evidence_id"] = "ev-001"
        sid1 = domain_monitor.record_initial_monitoring_snapshot(
            self.db, "ind-001", "synthetic-scam-01.example", zb, blacklist_status="Not Found"
        )
        sid2 = domain_monitor.record_initial_monitoring_snapshot(
            self.db, "ind-001", "synthetic-scam-01.example", zb, blacklist_status="Not Found"
        )
        self.assertEqual(sid1, sid2)
        self.assertEqual(len(self.db.snapshots), 1)
        snap = self.db.snapshots[0]
        self.assertEqual(snap["snapshot_type"], "initial")
        self.assertEqual(snap["alert_type"], "BASELINE")
        self.assertFalse(snap["drift_detected"])
        self.assertEqual(snap["new_values"]["payment_identifiers"]["upi_vpas"], ["scammer@okaxis"])
        self.assertEqual(snap["new_values"]["resolved_ips"], ["203.0.113.10", "203.0.113.11"])

    def test_02_detects_all_11_meaningful_changes_and_stores_old_new_values_and_alerts(self) -> None:
        base_cap = _make_synthetic_capture(
            href_urls=["https://synthetic-scam-01.example/help"],
            script_urls=["https://checkout.razorpay.com/v1/checkout.js"],
        )
        prev_state = domain_monitor.build_monitoring_snapshot_state(
            "synthetic-scam-01.example", base_cap, blacklist_status="Not Found"
        )

        # Mutate all 11 monitored dimensions meaningfully
        new_cap = _make_synthetic_capture(
            online=True,
            http_status=200,
            title="New Instant Loan Offer",
            visible_text="Pay via newmule@ybl or USDT TRC20 TX9kLmPqR881920FakeWalletAddress01",
            html_sha256="b" * 64,
            dns_a=["198.51.100.44"],
            dns_ns=["ns1.bulletproof.example"],
            dns_mx=["mx.bulletproof.example"],
            ip="198.51.100.44",
            asn="AS64599",
            hosting_provider="OffshoreHost Inc",
            ssl_issuer="ZeroSSL",
            ssl_valid_to="2027-06-01",
            decoded_qrs=["upi://pay?pa=newmule@ybl&pn=Loan"],
            script_urls=[],
            href_urls=["https://new-affiliate-lure.example/pay"],
            redirect_chain=["https://synthetic-scam-01.example/pay", "https://mirror-scam-02.example/checkout"],
            final_url="https://mirror-scam-02.example/checkout",
        )
        curr_state = domain_monitor.build_monitoring_snapshot_state(
            "synthetic-scam-01.example", new_cap, blacklist_status="Confirmed Blacklisted"
        )

        diff = domain_monitor.compare_monitoring_snapshots(prev_state, curr_state)
        self.assertTrue(diff["drift_detected"])

        expected_changes = {
            "resolved_ips_change",
            "dns_mx_change",
            "nameserver_change",
            "hosting_change",
            "ssl_cert_change",
            "title_drift",
            "content_drift",
            "redirect_destination_change",
            "payment_identifiers_change",
            "payment_gateway_change",
            "blacklist_status_change",
            "related_domains_discovered",
        }
        self.assertTrue(expected_changes.issubset(set(diff["changes"])), f"Missing from {diff['changes']}")
        self.assertEqual(diff["old_values"], prev_state)
        self.assertEqual(diff["new_values"], curr_state)
        self.assertGreaterEqual(len(diff["alerts"]), 10)
        alert_types = {a["alert_type"] for a in diff["alerts"]}
        self.assertIn("PAYMENT_IDENTIFIER_CHANGE", alert_types)
        self.assertIn("BLACKLIST_CHANGE", alert_types)
        self.assertIn("RELATED_DOMAINS_DISCOVERED", alert_types)
        self.assertIn("SSL_CERT_CHANGE", alert_types)
        self.assertIn("HOSTING_CHANGE", alert_types)
        self.assertIn("NAMESERVER_CHANGE", alert_types)
        self.assertIn("DNS_IP_CHANGE", alert_types)

    def test_03_ignores_insignificant_noise(self) -> None:
        cap1 = _make_synthetic_capture(
            title="Verify Account Now",
            visible_text="Pay Rs 500 via UPI scammer@okaxis",
            html_sha256="1" * 64,
            dns_a=["203.0.113.10", "203.0.113.11"],
            dns_ns=["ns1.mockdns.example", "ns2.mockdns.example"],
            href_urls=["https://cdn-a.example/app.js", "https://cdn-b.example/style.css"],
        )
        # Reordered DNS/NS/links, whitespace/case-only title diff, dynamic HTML hash change with identical visible text
        cap2 = _make_synthetic_capture(
            title="  verify   account now ",
            visible_text="Pay  Rs 500\n via UPI   scammer@okaxis",
            html_sha256="2" * 64,  # CSRF token / timestamp changed in raw HTML only
            dns_a=["203.0.113.11", "203.0.113.10"],
            dns_ns=["ns2.mockdns.example", "ns1.mockdns.example"],
            href_urls=["https://cdn-b.example/style.css", "https://cdn-a.example/app.js"],
        )
        s1 = domain_monitor.build_monitoring_snapshot_state("synthetic-scam-01.example", cap1)
        s2 = domain_monitor.build_monitoring_snapshot_state("synthetic-scam-01.example", cap2)
        diff = domain_monitor.compare_monitoring_snapshots(s1, s2)
        self.assertFalse(diff["drift_detected"])
        self.assertEqual(diff["alert_type"], "STABLE")
        self.assertEqual(diff["alerts"], [])
        self.assertIn("dynamic_html_token_or_whitespace", diff["ignored_noise"])
        self.assertIn("title_case_whitespace_only", diff["ignored_noise"])

    def test_04_handles_timeouts_api_failures_and_dns_failures_without_fabricating_data(self) -> None:
        self.db.targets = [{
            "indicator_id": "ind-001",
            "domain": "synthetic-scam-01.example",
            "baseline_evidence_id": "ev-001",
            "original_url": "https://synthetic-scam-01.example/pay",
            "final_url": "https://synthetic-scam-01.example/pay",
            "baseline_http_status": 200,
            "baseline_html_sha256": "a" * 64,
            "baseline_page_title": "Verify Account Now",
            "baseline_visible_text": "Pay fee Rs 500 via UPI scammer@okaxis",
            "redirect_chain": ["https://synthetic-scam-01.example/pay"],
            "baseline_failure_reason": None,
            "baseline_detected_elements": {},
            "baseline_domain_intel": {"dns_a": ["203.0.113.10"], "ip": "203.0.113.10"},
            "baseline_site_online": True,
            "baseline_blacklist_status": "Not Found",
        }]

        # 1. Timeout / Zone B transport error -> alert_type='ERROR', drift_detected=False, preserves previous known state
        with patch("backend.app.monitoring.domain_monitor.get_db_conn", return_value=self.db), \
             patch("backend.app.monitoring.domain_monitor.acquire_monitor_lock", return_value="tok"), \
             patch("backend.app.monitoring.domain_monitor.release_monitor_lock"), \
             patch("backend.app.monitoring.domain_monitor.set_monitor_state"):
            res_timeout = domain_monitor.run_monitoring_cycle(
                trigger_source="manual",
                probe_fn=lambda d, u: _make_synthetic_capture(
                    domain=d, online=False, http_status=None, failure_reason="Timeout",
                    dns_a=[], dns_ns=[], dns_mx=[], ip=None, ssl_issuer=None, ssl_valid_to=None,
                    transport_error=True,
                ),
            )
        self.assertEqual(res_timeout["status"], "completed")
        self.assertEqual(res_timeout["results"][0]["alert_type"], "ERROR")
        self.assertFalse(res_timeout["results"][0]["drift_detected"])
        self.assertEqual(len(self.db.alerts), 0)
        # Never fabricated DNS IPs on error; preserved previous state in new_values
        self.assertEqual(self.db.snapshots[-1]["new_values"]["resolved_ips"], ["203.0.113.10"])

        # 2. Genuine DNS resolution failure observed -> detected cleanly as TAKEDOWN + DNS_FAILURE
        with patch("backend.app.monitoring.domain_monitor.get_db_conn", return_value=self.db), \
             patch("backend.app.monitoring.domain_monitor.acquire_monitor_lock", return_value="tok"), \
             patch("backend.app.monitoring.domain_monitor.release_monitor_lock"), \
             patch("backend.app.monitoring.domain_monitor.set_monitor_state"), \
             patch("backend.app.monitoring.domain_monitor.invalidate_zone_b_cache"):
            res_dns_fail = domain_monitor.run_monitoring_cycle(
                trigger_source="manual",
                probe_fn=lambda d, u: _make_synthetic_capture(
                    domain=d, online=False, http_status=None, failure_reason="DNS resolution failure",
                    visible_text="", html_sha256=None, title=None,
                    dns_a=[], dns_ns=[], dns_mx=[], ip=None, hosting_provider=None, asn=None,
                    ssl_issuer=None, ssl_valid_to=None,
                ),
            )
        self.assertTrue(res_dns_fail["results"][0]["drift_detected"])
        self.assertEqual(res_dns_fail["results"][0]["alert_type"], "TAKEDOWN")
        self.assertIn("dns_status_change", res_dns_fail["results"][0]["changes"])

    def test_05_prevents_duplicate_jobs_respects_schedule_and_rate_limits(self) -> None:
        # 1. Duplicate job blocked when local lock is held
        self.assertTrue(domain_monitor._LOCAL_CYCLE_LOCK.acquire(blocking=False))
        try:
            skipped = domain_monitor.run_monitoring_cycle(trigger_source="manual")
            self.assertEqual(skipped["status"], "skipped")
        finally:
            domain_monitor._LOCAL_CYCLE_LOCK.release()

        # 2. Scheduled run skipped when disabled in DB config
        domain_monitor.update_monitoring_config(enabled=False, interval_seconds=120, updated_by="Analyst_01", conn=self.db)
        with patch("backend.app.monitoring.domain_monitor.get_db_conn", return_value=self.db), \
             patch("backend.app.monitoring.domain_monitor.acquire_monitor_lock", return_value="tok"), \
             patch("backend.app.monitoring.domain_monitor.release_monitor_lock"):
            disabled_res = domain_monitor.run_monitoring_cycle(trigger_source="scheduled")
        self.assertEqual(disabled_res["status"], "skipped")

        # 3. Rate-limit sleep invoked between multiple domains & interval respected
        domain_monitor.update_monitoring_config(
            enabled=True, interval_seconds=3600, rate_limit_delay_ms=250, updated_by="Analyst_01", conn=self.db
        )
        self.db.targets = [
            {
                "indicator_id": "ind-1", "domain": "synth-a.example", "baseline_evidence_id": "ev-1",
                "original_url": "https://synth-a.example", "baseline_http_status": 200,
                "baseline_site_online": True, "baseline_domain_intel": {}, "baseline_detected_elements": {},
            },
            {
                "indicator_id": "ind-2", "domain": "synth-b.example", "baseline_evidence_id": "ev-2",
                "original_url": "https://synth-b.example", "baseline_http_status": 200,
                "baseline_site_online": True, "baseline_domain_intel": {}, "baseline_detected_elements": {},
            },
        ]
        sleep_calls = []
        with patch("backend.app.monitoring.domain_monitor.get_db_conn", return_value=self.db), \
             patch("backend.app.monitoring.domain_monitor.acquire_monitor_lock", return_value="tok"), \
             patch("backend.app.monitoring.domain_monitor.release_monitor_lock"), \
             patch("backend.app.monitoring.domain_monitor.set_monitor_state"), \
             patch("backend.app.monitoring.domain_monitor.time.sleep", side_effect=lambda s: sleep_calls.append(s)):
            res_batch = domain_monitor.run_monitoring_cycle(
                trigger_source="scheduled",
                probe_fn=lambda d, u: _make_synthetic_capture(domain=d),
            )
        self.assertEqual(res_batch["monitored_domains"], 2)
        self.assertEqual(sleep_calls, [0.25])

        # Immediate second scheduled run skips both domains because interval (3600s) has not elapsed
        with patch("backend.app.monitoring.domain_monitor.get_db_conn", return_value=self.db), \
             patch("backend.app.monitoring.domain_monitor.acquire_monitor_lock", return_value="tok"), \
             patch("backend.app.monitoring.domain_monitor.release_monitor_lock"), \
             patch("backend.app.monitoring.domain_monitor.set_monitor_state"):
            res_immediate = domain_monitor.run_monitoring_cycle(
                trigger_source="scheduled",
                probe_fn=lambda d, u: _make_synthetic_capture(domain=d),
            )
        self.assertEqual(res_immediate["monitored_domains"], 0)

    def test_06_analyst_can_enable_disable_configure_and_view_monitoring_history_via_api(self) -> None:
        analyst_pw = "Analyst#MonitorPass!2026"
        analyst_hash = auth.hash_password(analyst_pw)
        test_secret = "monitoring-test-secret-key-with-more-than-32-chars"

        with patch.dict(
            os.environ,
            {
                "KAAVAL_AUTH_SECRET": test_secret,
                "KAAVAL_ANALYST_PASSWORD_HASH": analyst_hash,
                "KAAVAL_CORS_ORIGINS": "http://127.0.0.1:5173",
                "KAAVAL_RATE_LIMIT_ENABLED": "true",
                "POSTGRES_PASSWORD": "mock-db-password",
            },
            clear=False,
        ):
            security.rate_limiter.reset()
            client = TestClient(app, raise_server_exceptions=False)
            with patch("backend.app.security.get_db_conn", return_value=self.db), \
                 patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None):
                login = client.post("/api/auth/login", json={"username": "analyst_ccw", "password": analyst_pw})
            self.assertEqual(login.status_code, 200)
            tok = login.json()["access_token"]
            hdrs = {"Authorization": f"Bearer {tok}"}

            with patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None), \
                 patch("backend.app.monitoring.domain_monitor.get_db_conn", return_value=self.db), \
                 patch("backend.app.security.get_db_conn", return_value=self.db):
                # Invalid interval (< 60s) rejected cleanly with 400
                r_bad = client.put("/api/monitor/config", json={"enabled": True, "interval_seconds": 10}, headers=hdrs)
                self.assertEqual(r_bad.status_code, 400)

                # Analyst configures monitoring (disable, then re-enable with 900s interval)
                r_dis = client.put("/api/monitor/config", json={"enabled": False, "interval_seconds": 900}, headers=hdrs)
                self.assertEqual(r_dis.status_code, 200)
                self.assertFalse(r_dis.json()["config"]["enabled"])
                self.assertEqual(r_dis.json()["config"]["interval_seconds"], 900)
                self.assertEqual(r_dis.json()["config"]["updated_by"], "Analyst_CCW_TN01")

                r_get_cfg = client.get("/api/monitor/config", headers=hdrs)
                self.assertEqual(r_get_cfg.status_code, 200)
                self.assertFalse(r_get_cfg.json()["active_config"]["enabled"])

                # Seed a snapshot + alert and verify history, alerts, and acknowledge endpoints
                self.db.snapshots.append({
                    "id": "snap-api-1",
                    "domain": "synth-api.example",
                    "snapshot_type": "periodic",
                    "previous_snapshot_id": None,
                    "checked_url": "https://synth-api.example",
                    "baseline_site_online": True,
                    "live_site_online": False,
                    "baseline_http_status": 200,
                    "live_http_status": None,
                    "baseline_html_sha256": "a" * 64,
                    "live_html_sha256": None,
                    "baseline_page_title": "Test",
                    "live_page_title": None,
                    "capture_failure_reason": "DNS resolution failure",
                    "drift_detected": True,
                    "alert_type": "TAKEDOWN",
                    "drift_summary": {"changes": ["takedown"]},
                    "old_values": {"availability": {"site_online": True}},
                    "new_values": {"availability": {"site_online": False}},
                    "changes_detail": [{"field": "takedown", "alert_type": "TAKEDOWN"}],
                    "alerts_generated": 1,
                    "trigger_source": "scheduled",
                    "checked_at": datetime.now(timezone.utc),
                })
                self.db.alerts.append({
                    "id": "alert-api-1",
                    "snapshot_id": "snap-api-1",
                    "indicator_id": "ind-api-1",
                    "domain": "synth-api.example",
                    "alert_type": "TAKEDOWN",
                    "severity": "High",
                    "title": "Target offline",
                    "description": "Site offline",
                    "old_value": True,
                    "new_value": False,
                    "acknowledged": False,
                    "acknowledged_by": None,
                    "acknowledged_at": None,
                    "created_at": datetime.now(timezone.utc),
                })

                r_hist = client.get("/api/monitor/history", headers=hdrs)
                self.assertEqual(r_hist.status_code, 200)
                self.assertEqual(len(r_hist.json()), 1)
                self.assertEqual(r_hist.json()[0]["alert_type"], "TAKEDOWN")

                r_alerts = client.get("/api/monitor/alerts?unacknowledged_only=true", headers=hdrs)
                self.assertEqual(r_alerts.status_code, 200)
                self.assertEqual(len(r_alerts.json()), 1)

                r_ack = client.post("/api/monitor/alerts/alert-api-1/acknowledge", headers=hdrs)
                self.assertEqual(r_ack.status_code, 200)
                self.assertTrue(r_ack.json()["alert"]["acknowledged"])
                self.assertEqual(r_ack.json()["alert"]["acknowledged_by"], "Analyst_CCW_TN01")


if __name__ == "__main__":
    unittest.main()
