import importlib
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.agents import correlator, extractor, platforms
from backend.app.auth import get_current_user
from backend.app.graph.fraud_ring import build_fraud_ring_graph
from backend.app.monitoring.domain_monitor import get_domain_operational_statuses
from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules


class _FakeSocialCursor:
    def __init__(self, db):
        self.db = db
        self._one = None
        self._all = []

    def execute(self, sql, params=None):
        s = " ".join(str(sql).split())
        params = params or ()
        self._one = None
        self._all = []
        if "FROM blacklist_entries" in s:
            self._all = []
        elif "COUNT(*) AS hit_count FROM indicators" in s:
            itype, val = params[0], params[1].lower()
            cnt = sum(1 for r in self.db["indicators"] if r["indicator_type"] == itype and r["norm_val"].lower() == val)
            self._one = {"hit_count": cnt}
        elif "SELECT DISTINCT c.ncrp_complaint_id FROM indicators" in s:
            itype, val = params[0], params[1].lower()
            self._all = [
                {"ncrp_complaint_id": r["ncrp_complaint_id"]}
                for r in self.db["indicators"]
                if r["indicator_type"] == itype and r["norm_val"].lower() == val
            ]
        elif "FROM complaints" in s:
            self._all = list(self.db["complaints"])
        elif "SELECT c.ncrp_complaint_id, i.id AS indicator_id, i.indicator_type" in s:
            self._all = list(self.db["indicators"])
        elif "FROM evidence_vault e" in s:
            self._all = []

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._all

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeSocialConn:
    def __init__(self, db):
        self.db = db

    def cursor(self):
        return _FakeSocialCursor(self.db)

    def close(self):
        pass


class TestPhase1BugRegressions(unittest.TestCase):
    def test_main_imports_cleanly_with_any_typing_and_escape_helper(self) -> None:
        mod = importlib.import_module("backend.app.main")
        self.assertTrue(hasattr(mod, "app"))
        self.assertTrue(hasattr(mod, "_escape_spreadsheet_cell"))
        self.assertEqual(mod._escape_spreadsheet_cell("=CMD()"), "'=CMD()")
        self.assertEqual(mod._escape_spreadsheet_cell(42), 42)

    def test_social_platforms_never_scored_or_correlated_as_suspect_domains(self) -> None:
        text = (
            "Scammer contacted via https://facebook.com/fake.loan.desk, "
            "https://www.instagram.com/quick_cash_tn/, https://t.me/s/vip_task_club, "
            "and https://wa.me/919840123456 before redirecting to https://sbi-kyc-update.top/login"
        )
        items = extractor.extract_indicators(text, use_llm=False)
        domains = {i["normalized_value"] for i in items if i["indicator_type"] == "domain"}
        handles = {i["normalized_value"] for i in items if i["indicator_type"] == "social_handle"}
        phones = {i["normalized_value"] for i in items if i["indicator_type"] == "phone"}

        # Platform domains must NOT be extracted as suspect domains
        for plat in ("facebook.com", "instagram.com", "t.me", "wa.me", "fb.com"):
            self.assertNotIn(plat, domains)
            self.assertTrue(platforms.is_social_platform_domain(plat))
        self.assertIn("sbi-kyc-update.top", domains)

        # Specific profiles, channels, and phone numbers MUST be tracked instead
        self.assertIn("facebook:fake.loan.desk", handles)
        self.assertIn("instagram:@quick_cash_tn", handles)
        self.assertIn("telegram:@vip_task_club", handles)
        self.assertIn("whatsapp:+919840123456", handles)
        self.assertIn("+919840123456", phones)

        # Correlator & Risk engine must never flag/score platform root domains as suspect
        fake_db = {
            "complaints": [
                {"id": "c1", "ncrp_complaint_id": "NCRP-S1", "source_file": "a.csv", "ingested_at": None},
                {"id": "c2", "ncrp_complaint_id": "NCRP-S2", "source_file": "b.csv", "ingested_at": None},
            ],
            "indicators": [
                {"ncrp_complaint_id": "NCRP-S1", "indicator_id": "i1", "indicator_type": "domain", "norm_val": "facebook.com", "correlation_status": "New"},
                {"ncrp_complaint_id": "NCRP-S1", "indicator_id": "i2", "indicator_type": "social_handle", "norm_val": "telegram:@vip_task_club", "correlation_status": "New"},
                {"ncrp_complaint_id": "NCRP-S2", "indicator_id": "i3", "indicator_type": "social_handle", "norm_val": "telegram:@vip_task_club", "correlation_status": "Previously Reported"},
            ],
        }
        conn = _FakeSocialConn(fake_db)
        for plat in ("facebook.com", "instagram.com", "t.me", "wa.me"):
            corr = correlator.correlate_indicator(conn, "domain", plat)
            self.assertEqual(corr["correlation_status"], "Platform Excluded")
            self.assertFalse(corr["lookalike"]["is_lookalike"])

            res = evaluate_dual_risk_in_memory(
                domain=plat,
                narrative=text,
                correlation_status="New",
                blacklist_status="Confirmed Blacklisted",
                is_lookalike=True,
                zone_b={"site_online": True, "detected_elements": {"login_form": True}, "domain_intel": {}},
                rules=load_rules(),
            )
            self.assertTrue(res.get("platform_excluded"))
            self.assertEqual(res["website_risk_pct"], 0.0)
            self.assertEqual(res["payment_risk_pct"], 0.0)
            self.assertEqual(res["risk_level"], "Low")
            self.assertEqual(res["website_red_flags"], [])

        # Repeating Telegram channel still correlates across complaints and links in fraud-ring graph
        tg_corr = correlator.correlate_indicator(conn, "social_handle", "telegram:@vip_task_club")
        self.assertEqual(tg_corr["correlation_status"], "Previously Reported")
        self.assertEqual(tg_corr["related_complaints"], ["NCRP-S1", "NCRP-S2"])

        from unittest.mock import patch
        with patch("backend.app.graph.fraud_ring.get_db_conn", return_value=conn):
            ring = build_fraud_ring_graph(syndicates_only=False, include_transactions=False)
        node_ids = {n["id"] for n in ring["nodes"]}
        self.assertNotIn("domain:facebook.com", node_ids)
        self.assertIn("social_handle:telegram:@vip_task_club", node_ids)
        self.assertTrue(any(c["is_syndicate"] for c in ring["syndicate_clusters"]))

    def test_extraction_obfuscated_spaced_phones_ifsc_crypto_labeled_handles_and_multi_indicator_sentence(self) -> None:
        sentence = (
            "Bro visit www[.]site(dot)top, call 98401 23456 or +91 98402-12345, "
            "pay to scammer@okaxis / A/c 123456789012 IFSC SBIN0001234 or USDT "
            "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE / BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa "
            "/ ETH 0x742d35Cc6634C0532925a3b844Bc454e4438f44e, message Telegram @task_admin01, "
            "Instagram @vip_offers, X @helpdesk_tn and mail help@scam-desk.org."
        )
        items = extractor.extract_indicators(sentence, use_llm=False)
        by_type = {}
        for item in items:
            by_type.setdefault(item["indicator_type"], set()).add(item["normalized_value"])

        self.assertIn("site.top", by_type.get("domain", set()))
        self.assertIn("https://www.site.top", by_type.get("url", set()))
        self.assertIn("+919840123456", by_type.get("phone", set()))
        self.assertIn("+919840212345", by_type.get("phone", set()))
        self.assertIn("scammer@okaxis", by_type.get("upi_id", set()))
        self.assertIn("ACC_123456789012", by_type.get("bank_acc", set()))
        self.assertIn("SBIN0001234", by_type.get("ifsc", set()))
        self.assertIn("TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE", by_type.get("crypto_wallet", set()))
        self.assertIn("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", by_type.get("crypto_wallet", set()))
        self.assertIn("0x742d35cc6634c0532925a3b844bc454e4438f44e", by_type.get("crypto_wallet", set()))
        self.assertIn("telegram:@task_admin01", by_type.get("social_handle", set()))
        self.assertIn("instagram:@vip_offers", by_type.get("social_handle", set()))
        self.assertIn("x:@helpdesk_tn", by_type.get("social_handle", set()))
        self.assertIn("help@scam-desk.org", by_type.get("email", set()))

        # Bare obfuscated domain without www. and bech32 BTC + lowercase IFSC context
        extra = "Try scam-portal(dot)xyz, IFSC: hdfc0001234 and bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        extra_items = extractor.extract_indicators(extra, use_llm=False)
        extra_map = {}
        for item in extra_items:
            extra_map.setdefault(item["indicator_type"], set()).add(item["normalized_value"])
        self.assertIn("scam-portal.xyz", extra_map.get("domain", set()))
        self.assertIn("HDFC0001234", extra_map.get("ifsc", set()))
        self.assertIn("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", extra_map.get("crypto_wallet", set()))

    def test_under_monitoring_and_previously_actioned_statuses_backed_by_db_and_exposed_in_api(self) -> None:
        now = datetime.now(timezone.utc)

        class FakeOpCursor:
            def __init__(self, state):
                self.state = state
                self._one = None
                self._all = []

            def execute(self, sql, params=None):
                s = " ".join(str(sql).split())
                params = params or ()
                self._one = None
                self._all = []

                if "FROM domain_monitor_config" in s:
                    rows = [{"config_key": "global", "enabled": self.state["global_enabled"]}]
                    for dom_key, en in self.state["domain_configs"].items():
                        rows.append({"config_key": f"domain:{dom_key}", "enabled": en})
                    self._all = rows
                elif "COUNT(*) AS snap_count" in s and "FROM domain_monitor_snapshots" in s:
                    doms = set(params[0] or [])
                    rows = []
                    for d in doms:
                        snaps = [sn for sn in self.state["snapshots"] if sn["domain"] == d]
                        if snaps:
                            rows.append({
                                "domain": d,
                                "snap_count": len(snaps),
                                "last_checked_at": max(sn["checked_at"] for sn in snaps),
                                "has_takedown": 1 if any(sn["alert_type"] == "TAKEDOWN" for sn in snaps) else 0,
                            })
                    self._all = rows
                elif "SELECT DISTINCT ON (LOWER(domain)) LOWER(domain) AS domain, alert_type, checked_at FROM domain_monitor_snapshots" in s:
                    doms = set(params[0] or [])
                    rows = []
                    for d in doms:
                        snaps = sorted([sn for sn in self.state["snapshots"] if sn["domain"] == d], key=lambda x: x["checked_at"], reverse=True)
                        if snaps:
                            rows.append({"domain": d, "alert_type": snaps[0]["alert_type"], "checked_at": snaps[0]["checked_at"]})
                    self._all = rows
                elif "AS prior_action_count" in s and "FROM risk_assessments r" in s:
                    doms = set(params[0] or [])
                    rows = []
                    for d in doms:
                        ras = [r for r in self.state["assessments"] if r["domain"] == d]
                        if ras:
                            prior_cnt = sum(
                                1 for r in ras
                                if r.get("nodal_approval_status") == "Approved"
                                or (
                                    r.get("officer_verification_status") in ("Confirmed", "Modified")
                                    and r.get("action_recommended") in ("Block", "Freeze", "Takedown", "Notice")
                                )
                            )
                            nodal_cnt = sum(1 for r in ras if r.get("nodal_approval_status") == "Approved")
                            mon_cnt = sum(
                                1 for r in ras
                                if r.get("action_recommended") == "Monitor"
                                and r.get("officer_verification_status") not in ("Rejected", "Benign/False Positive")
                            )
                            audit_cnt = sum(1 for r in ras if r.get("legal_audit_logged"))
                            rows.append({
                                "domain": d,
                                "prior_action_count": prior_cnt,
                                "nodal_approved_count": nodal_cnt,
                                "monitor_rec_count": mon_cnt,
                                "legal_audit_count": audit_cnt,
                            })
                    self._all = rows
                elif "SELECT * FROM ( SELECT DISTINCT ON (i.normalized_value)" in s:
                    self._all = [dict(r) for r in self.state["assessment_rows"]]
                elif "WHERE r.id = %s" in s:
                    aid = str(params[0])
                    self._one = next((dict(r) for r in self.state["assessment_rows"] if str(r["id"]) == aid), None)
                elif "FROM complaints c LEFT JOIN indicators i ON i.complaint_id = c.id" in s:
                    self._all = [
                        {
                            "id": "comp-1",
                            "ncrp_complaint_id": "NCRP-M1",
                            "raw_narrative": "Visit monitored-scam.top",
                            "source_file": "batch.csv",
                            "ingested_at": now,
                            "language_tag": "English",
                            "indicator_count": 1,
                            "domain_count": 1,
                            "payment_indicator_count": 0,
                            "domains": ["monitored-scam.top"],
                            "primary_assessment_id": "ra-1",
                            "primary_risk_level": "Medium",
                            "primary_verification_status": "Pending",
                        },
                        {
                            "id": "comp-2",
                            "ncrp_complaint_id": "NCRP-A1",
                            "raw_narrative": "Visit actioned-fraud.xyz",
                            "source_file": "batch.csv",
                            "ingested_at": now,
                            "language_tag": "English",
                            "indicator_count": 1,
                            "domain_count": 1,
                            "payment_indicator_count": 0,
                            "domains": ["actioned-fraud.xyz"],
                            "primary_assessment_id": "ra-2",
                            "primary_risk_level": "Critical",
                            "primary_verification_status": "Confirmed",
                        },
                    ]
                elif "SELECT c.ncrp_complaint_id, i.indicator_type, i.normalized_value, i.correlation_status, i.first_seen FROM indicators i" in s:
                    self._all = [
                        {"ncrp_complaint_id": "NCRP-M1", "indicator_type": "domain", "normalized_value": "monitored-scam.top", "correlation_status": "New", "first_seen": now},
                        {"ncrp_complaint_id": "NCRP-A1", "indicator_type": "domain", "normalized_value": "actioned-fraud.xyz", "correlation_status": "Previously Reported", "first_seen": now},
                    ]
                elif "SELECT DISTINCT LOWER(domain) AS domain FROM domain_monitor_snapshots" in s:
                    self._all = [{"domain": sn["domain"]} for sn in self.state["snapshots"]]
                elif "SELECT DISTINCT LOWER(i.normalized_value) AS domain FROM risk_assessments r" in s:
                    self._all = [{"domain": r["domain"]} for r in self.state["assessments"]]
                elif "COUNT(*) AS cnt" in s:
                    self._one = {"cnt": 2}
                elif "COUNT(*) AS hit_count FROM indicators" in s:
                    self._one = {"hit_count": 0}
                elif "FROM blacklist_entries" in s or "FROM indicators" in s:
                    self._all = []

            def fetchone(self):
                return self._one

            def fetchall(self):
                return self._all

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeOpConn:
            def __init__(self, state):
                self.state = state

            def cursor(self):
                return FakeOpCursor(self.state)

            def commit(self):
                pass

            def close(self):
                pass

        state = {
            "global_enabled": True,
            "domain_configs": {},
            "snapshots": [
                {"domain": "monitored-scam.top", "alert_type": "STABLE", "checked_at": now},
            ],
            "assessments": [
                {
                    "domain": "actioned-fraud.xyz",
                    "nodal_approval_status": "Approved",
                    "officer_verification_status": "Confirmed",
                    "action_recommended": "Block",
                    "legal_audit_logged": True,
                }
            ],
            "assessment_rows": [
                {
                    "id": "ra-1",
                    "ncrp_complaint_id": "NCRP-M1",
                    "domain": "monitored-scam.top",
                    "correlation_status": "New",
                    "website_risk_pct": 45.0,
                    "payment_risk_pct": 10.0,
                    "risk_level": "Medium",
                    "ai_website_type": "Suspicious website - category undetermined",
                    "ai_fraud_type": "Suspicious website - category undetermined",
                    "ai_confidence": 0.65,
                    "officer_verification_status": "Pending",
                    "officer_final_category": None,
                    "verified_by": None,
                    "verified_at": None,
                    "nodal_approval_status": "Pending",
                    "nodal_approved_by": None,
                    "nodal_approved_at": None,
                    "action_recommended": "Verify",
                    "agent_trace": [],
                    "http_status": 200,
                    "capture_failure_reason": None,
                    "record_hash": "hash1",
                    "captured_at": now,
                    "site_online": True,
                    "screenshot_path": None,
                    "complaint_uuid": "comp-1",
                },
                {
                    "id": "ra-2",
                    "ncrp_complaint_id": "NCRP-A1",
                    "domain": "actioned-fraud.xyz",
                    "correlation_status": "Previously Reported",
                    "website_risk_pct": 92.0,
                    "payment_risk_pct": 85.0,
                    "risk_level": "Critical",
                    "ai_website_type": "Phishing website",
                    "ai_fraud_type": "Phishing website",
                    "ai_confidence": 0.94,
                    "officer_verification_status": "Confirmed",
                    "officer_final_category": "Phishing website",
                    "verified_by": "Analyst_1",
                    "verified_at": now,
                    "nodal_approval_status": "Approved",
                    "nodal_approved_by": "DIG_TN",
                    "nodal_approved_at": now,
                    "action_recommended": "Block",
                    "agent_trace": [],
                    "http_status": 200,
                    "capture_failure_reason": None,
                    "record_hash": "hash2",
                    "captured_at": now,
                    "site_online": True,
                    "screenshot_path": None,
                    "complaint_uuid": "comp-2",
                },
            ],
        }
        conn = FakeOpConn(state)

        # Direct DB helper derives both statuses accurately from database rows
        op = get_domain_operational_statuses(conn, ["monitored-scam.top", "actioned-fraud.xyz", "fresh-unseen.example"])
        self.assertTrue(op["monitored-scam.top"]["under_monitoring"])
        self.assertFalse(op["monitored-scam.top"]["previously_actioned"])
        self.assertEqual(op["monitored-scam.top"]["operational_statuses"], ["Under Monitoring"])

        self.assertFalse(op["actioned-fraud.xyz"]["under_monitoring"])
        self.assertTrue(op["actioned-fraud.xyz"]["previously_actioned"])
        self.assertEqual(op["actioned-fraud.xyz"]["operational_statuses"], ["Previously Actioned"])

        self.assertFalse(op["fresh-unseen.example"]["under_monitoring"])
        self.assertFalse(op["fresh-unseen.example"]["previously_actioned"])
        self.assertEqual(op["fresh-unseen.example"]["operational_statuses"], [])

        # Correlator reflects DB state when the same domains arrive in future complaints
        corr_mon = correlator.correlate_indicator(conn, "domain", "monitored-scam.top")
        self.assertTrue(corr_mon["under_monitoring"])
        self.assertEqual(corr_mon["correlation_status"], "Under Monitoring")

        corr_act = correlator.correlate_indicator(conn, "domain", "actioned-fraud.xyz")
        self.assertTrue(corr_act["previously_actioned"])
        self.assertEqual(corr_act["correlation_status"], "Previously Actioned")

        # Disabling monitoring in DB dynamically turns off 'Under Monitoring'
        state["domain_configs"]["monitored-scam.top"] = False
        op_disabled = get_domain_operational_statuses(conn, ["monitored-scam.top"])
        self.assertFalse(op_disabled["monitored-scam.top"]["under_monitoring"])
        state["domain_configs"].clear()

        # API endpoints return the DB-backed statuses cleanly
        main_mod = importlib.import_module("backend.app.main")
        fake_user = {
            "sub": "analyst_ccw",
            "officer_id": "Analyst_CCW_TN01",
            "role": "analyst",
            "permissions": [
                "investigations:read",
                "complaints:read",
                "evidence:read",
                "monitoring:read",
            ],
        }
        main_mod.app.dependency_overrides[get_current_user] = lambda: fake_user
        try:
            with patch.object(main_mod, "get_db_conn", return_value=conn):
                client = TestClient(main_mod.app)

                a_res = client.get("/api/assessments")
                self.assertEqual(a_res.status_code, 200)
                a_by_dom = {row["domain"]: row for row in a_res.json()}
                self.assertTrue(a_by_dom["monitored-scam.top"]["under_monitoring"])
                self.assertIn("Under Monitoring", a_by_dom["monitored-scam.top"]["operational_statuses"])
                self.assertTrue(a_by_dom["actioned-fraud.xyz"]["previously_actioned"])
                self.assertIn("Previously Actioned", a_by_dom["actioned-fraud.xyz"]["operational_statuses"])

                d_res = client.get("/api/assessments/ra-2")
                self.assertEqual(d_res.status_code, 200)
                self.assertTrue(d_res.json()["previously_actioned"])
                self.assertEqual(d_res.json()["operational_statuses"], ["Previously Actioned"])

                c_res = client.get("/api/complaints")
                self.assertEqual(c_res.status_code, 200)
                c_by_id = {row["ncrp_complaint_id"]: row for row in c_res.json()}
                self.assertTrue(c_by_id["NCRP-M1"]["under_monitoring"])
                self.assertTrue(c_by_id["NCRP-A1"]["previously_actioned"])

                i_res = client.get("/api/indicators")
                self.assertEqual(i_res.status_code, 200)
                i_by_val = {row["normalized_value"]: row for row in i_res.json()}
                self.assertTrue(i_by_val["monitored-scam.top"]["under_monitoring"])
                self.assertTrue(i_by_val["actioned-fraud.xyz"]["previously_actioned"])

                s_res = client.get("/api/dashboard/stats")
                self.assertEqual(s_res.status_code, 200)
                self.assertEqual(s_res.json()["under_monitoring_domains"], 1)
                self.assertEqual(s_res.json()["previously_actioned_domains"], 1)
        finally:
            main_mod.app.dependency_overrides.clear()


if __name__ == "__main__":
    unittest.main()
