import importlib
import unittest

from backend.app.agents import correlator, extractor, platforms
from backend.app.graph.fraud_ring import build_fraud_ring_graph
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


if __name__ == "__main__":
    unittest.main()
