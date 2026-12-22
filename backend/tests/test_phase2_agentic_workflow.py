import importlib
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend.app.agents.workflow import (
    MAX_EVIDENCE_RETRIES,
    MAX_RELATED_DOMAIN_DEPTH,
    MAX_RELATED_DOMAINS_TOTAL,
    investigation_graph,
    run_agentic_investigation,
)
from backend.app.auth import get_current_user
from backend.app.scoring.risk_engine import classify_fraud_type


class _AgenticFakeCursor:
    def __init__(self, db):
        self.db = db
        self._one = None
        self._all = []

    def execute(self, sql, params=None):
        s = " ".join(str(sql).split())
        params = params or ()
        self._one = None
        self._all = []

        if "SELECT record_hash FROM evidence_vault" in s:
            self._one = None
        elif "INSERT INTO evidence_vault" in s:
            eid = f"ev-{len(self.db['evidence']) + 1}"
            self.db["evidence"].append({"id": eid})
            self._one = {"id": eid}
        elif "INSERT INTO risk_assessments" in s:
            aid = f"ra-{len(self.db['assessments']) + 1}"
            self.db["assessments"][aid] = {
                "id": aid,
                "agent_trace": [],
                "decision_log": [],
            }
            self._one = {"id": aid}
        elif s.startswith("UPDATE risk_assessments SET agent_trace"):
            trace_json, aid = params
            self.db["assessments"][aid]["agent_trace"] = json.loads(trace_json)
        elif s.startswith("UPDATE risk_assessments SET decision_log"):
            dlog_json, aid = params
            self.db["assessments"][aid]["decision_log"] = json.loads(dlog_json)
        elif "INSERT INTO domain_monitor_snapshots" in s:
            self._one = {"id": "snap-1"}
        elif "FROM domain_monitor_snapshots" in s or "FROM domain_monitor_config" in s:
            self._all = []
        elif "SELECT COUNT(DISTINCT" in s:
            self._one = {"cnt": 0, "linked_complaints": 0}
        elif "SELECT EXISTS" in s:
            self._one = {"has_prior_action": False, "has_td": False}
        elif "SELECT complaint_id, normalized_value FROM indicators" in s:
            self._one = None
        elif "FROM evidence_vault e" in s:
            self._all = []
        elif "FROM indicators WHERE complaint_id" in s:
            self._all = []

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._all

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _AgenticFakeConn:
    def __init__(self):
        self.db = {"evidence": [], "assessments": {}}

    def cursor(self):
        return _AgenticFakeCursor(self.db)

    def commit(self):
        pass

    def close(self):
        pass


class TestPhase2AgenticLangGraphWorkflow(unittest.TestCase):
    def test_01_compiled_graph_contains_conditional_nodes_and_edges(self) -> None:
        graph_repr = investigation_graph.get_graph()
        node_names = set(graph_repr.nodes.keys())
        for expected in (
            "TriageAgent",
            "SandboxInvestigatorAgent",
            "GatherMoreEvidence",
            "DeepPaymentAnalysis",
            "CorrelationAgent",
            "InvestigateRelatedDomain",
            "LegalDraftingAgent",
        ):
            self.assertIn(expected, node_names)

        edge_pairs = {(e.source, e.target) for e in graph_repr.edges}
        self.assertIn(("SandboxInvestigatorAgent", "GatherMoreEvidence"), edge_pairs)
        self.assertIn(("SandboxInvestigatorAgent", "DeepPaymentAnalysis"), edge_pairs)
        self.assertIn(("GatherMoreEvidence", "GatherMoreEvidence"), edge_pairs)
        self.assertIn(("CorrelationAgent", "InvestigateRelatedDomain"), edge_pairs)
        self.assertIn(("InvestigateRelatedDomain", "InvestigateRelatedDomain"), edge_pairs)

    def test_02_low_confidence_gathers_more_evidence_and_respects_loop_cap_offline(self) -> None:
        conn = _AgenticFakeConn()
        now_iso = datetime.now(timezone.utc).isoformat()
        call_log = []

        def fake_zone_b(domain, original_url, mobile_emulation=False, force_rescan=False):
            call_log.append((domain, original_url, mobile_emulation, force_rescan))
            # Thin blank desktop page initially; supplemental probe yields low info too so retry loop stops at MAX_EVIDENCE_RETRIES
            return {
                "site_online": True,
                "original_url": original_url,
                "final_url": original_url,
                "http_status": 200,
                "redirect_chain": [original_url],
                "capture_failure_reason": None,
                "page_title": "Portal",
                "visible_text": "Welcome",
                "detected_elements": {"login_form": False, "payment_page": False, "suspicious_claims": False},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": None},
                "captured_at": now_iso,
                "cache_hit": False,
                "cache_ttl_remaining": 0,
            }

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", side_effect=fake_zone_b), \
             patch("backend.app.agents.local_ai.httpx.Client") as mock_client_cls:
            mock_client_cls.return_value.__enter__.return_value.post.side_effect = httpx.ConnectError("Ollama offline")
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id="ind-low-1",
                complaint_id="comp-low-1",
                ncrp_complaint_id="NCRP-P2-LOW",
                domain="opaque-portal.top",
                original_url="https://opaque-portal.top/start/portal",
                narrative="Suspicious link sent to me.",
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=True,
                force_rescan=False,
            )

        gather_decisions = [d for d in assessment["decision_log"] if d["to_node"] == "GatherMoreEvidence"]
        self.assertEqual(len(gather_decisions), MAX_EVIDENCE_RETRIES)
        self.assertTrue(all(d["condition"] == "low_confidence" for d in gather_decisions))
        self.assertEqual(gather_decisions[-1]["attempt"], MAX_EVIDENCE_RETRIES)
        self.assertEqual(gather_decisions[-1]["cap_limit"], MAX_EVIDENCE_RETRIES)
        self.assertEqual(len(assessment["agent_trace"]), 4)
        self.assertEqual(len(call_log), 4)  # desktop + mobile auto-retry + 2 bounded GatherMoreEvidence probes

    def test_03_payment_page_triggers_deeper_payment_analysis_and_related_domain_depth_cap(self) -> None:
        conn = _AgenticFakeConn()
        now_iso = datetime.now(timezone.utc).isoformat()
        visited_calls = []

        def fake_zone_b(domain, original_url, mobile_emulation=False, force_rescan=False):
            visited_calls.append(domain)
            if domain == "hop0-lure.top":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://hop1-checkout.xyz/pay",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://hop1-checkout.xyz/pay"],
                    "capture_failure_reason": None,
                    "page_title": "SBI KYC Instant Fee Payment",
                    "visible_text": "Verify SBI KYC account immediately. Scan & Pay Rs 500 via UPI mule@okaxis or USDT TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE.",
                    "detected_elements": {
                        "login_form": True,
                        "payment_page": True,
                        "payment_links": ["https://hop1-checkout.xyz/pay"],
                        "suspicious_claims": True,
                    },
                    "decoded_qr_payloads": ["upi://pay?pa=mule@okaxis&pn=Merchant"],
                    "domain_intel": {"domain_age_days": 3, "ip": "198.51.100.70", "ssl_issuer": "Let's Encrypt"},
                    "captured_at": now_iso,
                    "cache_hit": False,
                    "cache_ttl_remaining": 0,
                }
            if domain == "hop1-checkout.xyz":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://hop2-collector.site/collect",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://hop2-collector.site/collect"],
                    "capture_failure_reason": None,
                    "page_title": "Checkout Mirror",
                    "visible_text": "Pay fee using upi://pay?pa=collector2@ybl",
                    "detected_elements": {"payment_page": True, "login_form": False, "suspicious_claims": True},
                    "decoded_qr_payloads": [],
                    "domain_intel": {"domain_age_days": 2, "ip": "198.51.100.71"},
                    "captured_at": now_iso,
                    "cache_hit": False,
                    "cache_ttl_remaining": 0,
                }
            if domain == "hop2-collector.site":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://hop3-must-not-run.club/end",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://hop3-must-not-run.club/end"],
                    "capture_failure_reason": None,
                    "page_title": "Relay Page",
                    "visible_text": "Redirecting to final collector",
                    "detected_elements": {"payment_page": True},
                    "decoded_qr_payloads": [],
                    "domain_intel": {"domain_age_days": 1, "ip": "198.51.100.72"},
                    "captured_at": now_iso,
                    "cache_hit": False,
                    "cache_ttl_remaining": 0,
                }
            raise AssertionError(f"Depth limit violated: unexpected Zone B fetch for {domain}")

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", side_effect=fake_zone_b), \
             patch("backend.app.agents.local_ai.httpx.Client") as mock_client_cls:
            mock_client_cls.return_value.__enter__.return_value.post.side_effect = httpx.ConnectError("Ollama offline")
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id="ind-hop-0",
                complaint_id="comp-hop-0",
                ncrp_complaint_id="NCRP-P2-HOPS",
                domain="hop0-lure.top",
                original_url="https://hop0-lure.top/kyc",
                narrative="SBI KYC update fee Rs 500 paid on https://hop0-lure.top/kyc",
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=True,
                force_rescan=True,
            )

        # Deep payment branch executed with reasons logged
        pay_decisions = [d for d in assessment["decision_log"] if d["to_node"] == "DeepPaymentAnalysis"]
        self.assertEqual(len(pay_decisions), 1)
        self.assertEqual(pay_decisions[0]["condition"], "payment_page_found")
        self.assertTrue(assessment["deep_payment_analysis"]["performed"])
        self.assertGreaterEqual(assessment["deep_payment_analysis"]["upi_vpa_count"], 1)

        # Related domains followed up to MAX_RELATED_DOMAIN_DEPTH / MAX_RELATED_DOMAINS_TOTAL only
        rel = assessment["related_domain_investigations"]
        self.assertEqual([r["domain"] for r in rel], ["hop1-checkout.xyz", "hop2-collector.site"])
        self.assertEqual(rel[0]["depth"], 1)
        self.assertEqual(rel[1]["depth"], MAX_RELATED_DOMAIN_DEPTH)
        self.assertNotIn("hop3-must-not-run.club", visited_calls)
        self.assertLessEqual(len(rel), MAX_RELATED_DOMAINS_TOTAL)

        cap_logs = [d for d in assessment["decision_log"] if d["condition"] == "depth_or_loop_cap_reached"]
        self.assertEqual(len(cap_logs), 1)
        self.assertIn("hop3-must-not-run.club", cap_logs[0]["reason"])

        # Persisted in DB and returned via detail API for UI display
        saved_aid = assessment["assessment_id"]
        saved_row = conn.db["assessments"][saved_aid]
        self.assertEqual(saved_row["decision_log"], assessment["decision_log"])

        main_mod = importlib.import_module("backend.app.main")
        fake_user = {
            "sub": "analyst_ccw",
            "officer_id": "Analyst_CCW_TN01",
            "role": "analyst",
            "permissions": ["investigations:read", "evidence:read"],
        }
        orig_cursor = conn.cursor

        class DetailConnWrapper(_AgenticFakeConn):
            def cursor(self):
                inner = orig_cursor()
                orig_exec = inner.execute

                def wrapped_exec(sql, params=None):
                    ns = " ".join(str(sql).split())
                    if "WHERE r.id = %s" in ns:
                        inner._one = {
                            "id": saved_aid,
                            "complaint_uuid": "comp-hop-0",
                            "ncrp_complaint_id": "NCRP-P2-HOPS",
                            "domain": "hop0-lure.top",
                            "correlation_status": "New",
                            "website_risk_pct": assessment["website_risk_pct"],
                            "payment_risk_pct": assessment["payment_risk_pct"],
                            "risk_level": assessment["risk_level"],
                            "agent_trace": assessment["agent_trace"],
                            "decision_log": assessment["decision_log"],
                            "screenshot_path": None,
                        }
                        return
                    return orig_exec(sql, params)

                inner.execute = wrapped_exec
                return inner

        main_mod.app.dependency_overrides[get_current_user] = lambda: fake_user
        try:
            with patch.object(main_mod, "get_db_conn", return_value=DetailConnWrapper()):
                client = TestClient(main_mod.app)
                resp = client.get(f"/api/assessments/{saved_aid}")
                self.assertEqual(resp.status_code, 200)
                body = resp.json()
                self.assertEqual(len(body["decision_log"]), len(assessment["decision_log"]))
                self.assertEqual(len(body["related_domain_investigations"]), 2)
                self.assertTrue(body["deep_payment_analysis"]["performed"])
        finally:
            main_mod.app.dependency_overrides.clear()

    def test_04_workflow_succeeds_with_use_llm_false_when_ollama_disabled(self) -> None:
        conn = _AgenticFakeConn()
        now_iso = datetime.now(timezone.utc).isoformat()
        fake_zb = {
            "site_online": True,
            "original_url": "https://offline-test-site.top",
            "final_url": "https://offline-test-site.top",
            "http_status": 200,
            "redirect_chain": ["https://offline-test-site.top"],
            "capture_failure_reason": None,
            "page_title": "KYC Portal",
            "visible_text": "Update your bank KYC and pay verification fee via UPI pay@okicici",
            "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 4},
            "captured_at": now_iso,
            "cache_hit": False,
            "cache_ttl_remaining": 0,
        }

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", return_value=fake_zb):
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id="ind-off-1",
                complaint_id="comp-off-1",
                ncrp_complaint_id="NCRP-OFF-1",
                domain="offline-test-site.top",
                original_url="https://offline-test-site.top",
                narrative="Bank KYC expired fraud link",
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=False,
                force_rescan=True,
            )

        self.assertGreater(len(assessment["decision_log"]), 0)
        self.assertEqual(assessment["errors"], [])
        self.assertEqual(len(assessment["agent_trace"]), 4)

    def test_05_classify_fraud_type_accepts_use_llm_flag(self) -> None:
        # Offline mode (use_llm=False) returns deterministic fallback without calling Ollama
        with patch("backend.app.scoring.risk_engine.classify_with_local_ollama") as mock_llm:
            wt_off, ft_off, conf_off = classify_fraud_type(
                domain="obscure-portal.example",
                narrative="Suspicious uncategorized message.",
                page_title="Portal",
                visible_text="Enter details",
                is_benign=False,
                is_established_clean=False,
                website_risk_pct=20.0,
                payment_risk_pct=0.0,
                is_lookalike=False,
                blacklist_status="Not Found",
                has_corroborating_evidence=False,
                use_llm=False,
            )
            mock_llm.assert_not_called()
        self.assertEqual(ft_off, "Suspicious website - category undetermined")
        self.assertEqual(wt_off, "Suspicious website - category undetermined")
        self.assertLess(conf_off, 0.7)

        # Online mode (use_llm=True) passes through to local Ollama fallback when needed
        with patch(
            "backend.app.scoring.risk_engine.classify_with_local_ollama",
            return_value={
                "website_type": "Phishing website",
                "fraud_type": "Phishing website",
                "confidence": 0.91,
                "ai_used": True,
                "ai_fallback_used": False,
                "uncertainty": "low",
                "uncertainty_reason": "",
            },
        ) as mock_llm:
            wt_on, ft_on, conf_on = classify_fraud_type(
                domain="obscure-portal.example",
                narrative="Suspicious uncategorized message.",
                page_title="Portal",
                visible_text="Enter details",
                is_benign=False,
                is_established_clean=False,
                website_risk_pct=20.0,
                payment_risk_pct=0.0,
                is_lookalike=False,
                blacklist_status="Not Found",
                has_corroborating_evidence=False,
                use_llm=True,
            )
            mock_llm.assert_called_once()
        self.assertEqual(ft_on, "Phishing website")
        self.assertEqual(wt_on, "Phishing website")
        self.assertAlmostEqual(conf_on, 0.91)


if __name__ == "__main__":
    unittest.main()
