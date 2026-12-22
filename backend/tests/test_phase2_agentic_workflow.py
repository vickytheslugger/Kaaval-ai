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
    gather_more_evidence_node,
    investigation_graph,
    run_agentic_investigation,
)
from backend.app.auth import get_current_user
from backend.app.evidence.vault import verify_evidence_vault_integrity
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

    def test_06_related_domain_captures_saved_to_vault_including_failures_and_hash_chain_intact(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()

        class VaultChainDB:
            def __init__(self):
                self.indicators = {
                    "ind-parent": {
                        "id": "ind-parent",
                        "complaint_id": "comp-parent-1",
                        "indicator_type": "domain",
                        "normalized_value": "hop0-parent.top",
                    }
                }
                self.complaints = {"comp-parent-1": "NCRP-CHAIN-01"}
                self.evidence_rows = []
                self.assessments = {}

        class VaultChainCursor:
            def __init__(self, db):
                self.db = db
                self._one = None
                self._all = []

            def execute(self, sql, params=None):
                s = " ".join(str(sql).split())
                params = params or ()
                self._one = None
                self._all = []

                if "SELECT c.ncrp_complaint_id FROM indicators i JOIN complaints c" in s:
                    ind = self.db.indicators.get(str(params[0]))
                    cid = self.db.complaints.get(ind["complaint_id"]) if ind else None
                    self._one = {"ncrp_complaint_id": cid} if cid else None
                elif "SELECT id FROM indicators WHERE complaint_id = %s AND indicator_type = 'domain'" in s:
                    comp_id, dom = str(params[0]), str(params[1]).lower()
                    hit = next(
                        (v for v in self.db.indicators.values() if v["complaint_id"] == comp_id and v["normalized_value"].lower() == dom),
                        None,
                    )
                    self._one = {"id": hit["id"]} if hit else None
                elif s.startswith("INSERT INTO indicators"):
                    comp_id, raw_val, norm_val = str(params[0]), str(params[1]), str(params[2]).lower()
                    existing = next(
                        (v for v in self.db.indicators.values() if v["complaint_id"] == comp_id and v["normalized_value"].lower() == norm_val),
                        None,
                    )
                    if existing:
                        self._one = {"id": existing["id"]}
                    else:
                        new_id = f"ind-rel-{len(self.db.indicators)}"
                        self.db.indicators[new_id] = {
                            "id": new_id,
                            "complaint_id": comp_id,
                            "indicator_type": "domain",
                            "raw_value": raw_val,
                            "normalized_value": norm_val,
                        }
                        self._one = {"id": new_id}
                elif "SELECT record_hash FROM evidence_vault ORDER BY captured_at DESC" in s:
                    if self.db.evidence_rows:
                        last = sorted(self.db.evidence_rows, key=lambda r: (r["captured_at"], r["id"]), reverse=True)[0]
                        self._one = {"record_hash": last["record_hash"]}
                elif "FROM evidence_vault e JOIN indicators i" in s and "WHERE i.indicator_type = 'domain'" in s:
                    self._all = []
                elif s.startswith("INSERT INTO evidence_vault"):
                    ev_id = f"ev-chain-{len(self.db.evidence_rows) + 1}"
                    row = {
                        "id": ev_id,
                        "indicator_id": str(params[0]),
                        "original_url": params[1],
                        "final_url": params[2],
                        "http_status": params[3],
                        "redirect_chain": json.loads(params[4]),
                        "capture_failure_reason": params[5],
                        "page_title": params[6],
                        "visible_text": params[7],
                        "detected_elements": json.loads(params[8]),
                        "domain_intel": json.loads(params[9]),
                        "evidence_source": params[10],
                        "complaint_reference": params[11],
                        "payment_findings": json.loads(params[12]),
                        "manifest": json.loads(params[13]),
                        "manifest_sha256": params[14],
                        "screenshot_path": params[15],
                        "screenshot_sha256": params[16],
                        "html_path": params[17],
                        "html_sha256": params[18],
                        "prev_record_hash": params[19],
                        "record_hash": params[20],
                        "captured_at": params[21],
                    }
                    self.db.evidence_rows.append(row)
                    self._one = {"id": ev_id}
                elif "FROM evidence_vault ORDER BY captured_at ASC, id ASC" in s:
                    self._all = sorted(self.db.evidence_rows, key=lambda r: (r["captured_at"], r["id"]))
                elif s.startswith("INSERT INTO risk_assessments"):
                    aid = f"ra-chain-{len(self.db.assessments) + 1}"
                    self.db.assessments[aid] = {"id": aid}
                    self._one = {"id": aid}
                elif "INSERT INTO domain_monitor_snapshots" in s:
                    self._one = {"id": "snap-1"}
                elif "SELECT COUNT(DISTINCT" in s:
                    self._one = {"cnt": 0, "linked_complaints": 0}
                elif "SELECT EXISTS" in s:
                    self._one = {"has_prior_action": False, "has_td": False}

            def fetchone(self):
                return self._one

            def fetchall(self):
                return self._all

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class VaultChainConn:
            def __init__(self, db):
                self.db = db

            def cursor(self):
                return VaultChainCursor(self.db)

            def commit(self):
                pass

            def close(self):
                pass

        db = VaultChainDB()
        conn = VaultChainConn(db)

        def fake_zone_b(domain, original_url, mobile_emulation=False, force_rescan=False):
            if domain == "hop0-parent.top":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://hop1-live.xyz/pay",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://hop1-live.xyz/pay"],
                    "capture_failure_reason": None,
                    "page_title": "SBI KYC Fee",
                    "visible_text": "Update SBI KYC and pay Rs 50 via upi://pay?pa=scam@okaxis",
                    "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True},
                    "decoded_qr_payloads": [],
                    "domain_intel": {"domain_age_days": 4},
                    "captured_at": "2026-12-22T08:00:01+00:00",
                }
            if domain == "hop1-live.xyz":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://hop2-failed.site/offline",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://hop2-failed.site/offline"],
                    "capture_failure_reason": None,
                    "page_title": "Gateway Relay",
                    "visible_text": "Redirecting to collector mirror",
                    "detected_elements": {"payment_page": True},
                    "decoded_qr_payloads": [],
                    "domain_intel": {"domain_age_days": 2},
                    "captured_at": "2026-12-22T08:00:02+00:00",
                }
            if domain == "hop2-failed.site":
                # Failed capture for related domain MUST still be vaulted into evidence_vault
                return {
                    "site_online": False,
                    "original_url": original_url,
                    "final_url": None,
                    "http_status": None,
                    "redirect_chain": [original_url],
                    "capture_failure_reason": "Timeout",
                    "page_title": None,
                    "visible_text": "",
                    "detected_elements": {},
                    "decoded_qr_payloads": [],
                    "domain_intel": {},
                    "captured_at": "2026-12-22T08:00:03+00:00",
                }
            return {
                "site_online": False,
                "original_url": original_url,
                "http_status": None,
                "redirect_chain": [original_url],
                "capture_failure_reason": "Page unavailable",
                "captured_at": now_iso,
            }

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", side_effect=fake_zone_b):
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id="ind-parent",
                complaint_id="comp-parent-1",
                ncrp_complaint_id="NCRP-CHAIN-01",
                domain="hop0-parent.top",
                original_url="https://hop0-parent.top/kyc",
                narrative="SBI KYC update fraud on https://hop0-parent.top/kyc",
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=False,
                force_rescan=True,
            )

        # Primary + live related domain + failed related domain = 3 hash-chained vault records
        self.assertEqual(len(db.evidence_rows), 3)
        self.assertEqual(db.evidence_rows[0]["complaint_reference"], "NCRP-CHAIN-01")
        self.assertEqual(db.evidence_rows[1]["complaint_reference"], "NCRP-CHAIN-01")
        self.assertEqual(db.evidence_rows[2]["complaint_reference"], "NCRP-CHAIN-01")
        self.assertEqual(db.evidence_rows[2]["capture_failure_reason"], "Timeout")

        # Related domains have distinct indicator rows linked to the parent complaint
        rel_ind_domains = {v["normalized_value"]: v["complaint_id"] for v in db.indicators.values()}
        self.assertEqual(rel_ind_domains.get("hop1-live.xyz"), "comp-parent-1")
        self.assertEqual(rel_ind_domains.get("hop2-failed.site"), "comp-parent-1")

        # Evidence vault hash chain & manifests verify cleanly
        verify = verify_evidence_vault_integrity(conn)
        self.assertEqual(verify["chain_integrity"], "INTACT")
        self.assertFalse(verify["tamper_detected"])
        self.assertEqual(verify["total_vault_records"], 3)
        self.assertEqual(verify["manifest_verified_records"], 3)
        self.assertEqual(verify["failed_access_records_preserved"], 1)
        self.assertEqual(len(assessment["related_domain_investigations"]), 2)
        self.assertIsNotNone(assessment["related_domain_investigations"][1]["evidence_id"])
        self.assertIsNotNone(assessment["related_domain_investigations"][1]["record_hash"])

    def test_07_gather_more_evidence_raises_confidence_only_on_new_classifier_or_risk_signals(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        conn = _AgenticFakeConn()

        # Case A: Retry adds >400 chars of long generic prose but NO new risk/classifier signals -> confidence stays unchanged & logged
        base_state_no_new = {
            "conn": conn,
            "indicator_id": "ind-gme-1",
            "complaint_id": "comp-gme-1",
            "ncrp_complaint_id": "NCRP-GME-A",
            "domain": "opaque-page.example",
            "original_url": "https://opaque-page.example/portal",
            "narrative": "Check link https://opaque-page.example/portal",
            "correlation_status": "New",
            "blacklist_status": "Not Found",
            "use_llm": False,
            "triage": {"preliminary_confidence": 0.55, "ai_uncertainty": "high"},
            "confidence_score": 0.55,
            "ai_uncertainty": "high",
            "evidence_gather_attempts": 0,
            "loop_iterations": 0,
            "zone_b": {
                "site_online": True,
                "original_url": "https://opaque-page.example/portal",
                "final_url": "https://opaque-page.example/portal",
                "http_status": 200,
                "page_title": "Home",
                "visible_text": "Welcome",
                "detected_elements": {},
                "decoded_qr_payloads": [],
                "domain_intel": {},
                "captured_at": now_iso,
            },
            "agent_trace": [
                {"step": 1, "agent": "TriageAgent", "decision": "pre", "sub_actions": []},
                {"step": 2, "agent": "SandboxInvestigatorAgent", "decision": "init", "sub_actions": []},
            ],
            "decision_log": [],
        }

        long_fluff_zb = {
            "site_online": True,
            "original_url": "https://opaque-page.example/portal",
            "final_url": "https://opaque-page.example/portal",
            "http_status": 200,
            "page_title": "Home",
            "visible_text": "General company information and help center articles. " * 15,
            "detected_elements": {},
            "decoded_qr_payloads": [],
            "domain_intel": {},
            "captured_at": now_iso,
        }
        with patch("backend.app.agents.workflow.fetch_zone_b_raw", return_value=long_fluff_zb):
            out_a = gather_more_evidence_node(base_state_no_new)

        self.assertEqual(out_a["confidence_score"], 0.55)
        self.assertEqual(out_a["ai_uncertainty"], "high")
        dec_a = out_a["decision_log"][-1]
        self.assertFalse(dec_a["details"]["new_evidence_found"])
        self.assertFalse(dec_a["details"]["confidence_changed"])
        self.assertIn("unchanged", dec_a["reason"].lower())

        # Case B: Retry reveals real new classifier & risk evidence (even concise text) -> confidence rises from classifier/risk signals
        rich_evidence_zb = {
            "site_online": True,
            "original_url": "https://opaque-page.example/portal",
            "final_url": "https://opaque-page.example/sbi-kyc",
            "http_status": 200,
            "page_title": "SBI KYC Urgent Update",
            "visible_text": "Update SBI KYC and pay Rs 50 via upi://pay?pa=scam@okaxis",
            "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True},
            "decoded_qr_payloads": ["upi://pay?pa=scam@okaxis"],
            "domain_intel": {"domain_age_days": 3},
            "captured_at": now_iso,
        }
        with patch("backend.app.agents.workflow.fetch_zone_b_raw", return_value=rich_evidence_zb):
            out_b = gather_more_evidence_node(base_state_no_new)

        self.assertGreater(out_b["confidence_score"], 0.85)
        self.assertEqual(out_b["ai_uncertainty"], "low")
        dec_b = out_b["decision_log"][-1]
        self.assertTrue(dec_b["details"]["new_evidence_found"])
        self.assertTrue(dec_b["details"]["confidence_changed"])
        self.assertIn("classifier verdict", dec_b["reason"].lower())

    def test_08_failed_related_domain_never_inherits_parent_risk_and_shows_not_assessed(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        conn = _AgenticFakeConn()

        def fake_zone_b(domain, original_url, mobile_emulation=False, force_rescan=False):
            if domain == "parent-scam.top":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://offline-relay.invalid/pay",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://offline-relay.invalid/pay"],
                    "capture_failure_reason": None,
                    "page_title": "SBI KYC Instant Fee Payment",
                    "visible_text": "Verify SBI KYC and pay Rs 500 via upi://pay?pa=scam@okaxis",
                    "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True},
                    "decoded_qr_payloads": ["upi://pay?pa=scam@okaxis&pn=Test"],
                    "domain_intel": {"domain_age_days": 2},
                    "captured_at": now_iso,
                }
            return {
                "site_online": False,
                "original_url": original_url,
                "final_url": None,
                "http_status": None,
                "redirect_chain": [original_url],
                "capture_failure_reason": "DNS resolution failure",
                "page_title": None,
                "visible_text": "",
                "detected_elements": {},
                "decoded_qr_payloads": [],
                "domain_intel": {},
                "captured_at": now_iso,
            }

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", side_effect=fake_zone_b):
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id="ind-parent-fail-rel",
                complaint_id="comp-parent-fail-rel",
                ncrp_complaint_id="NCRP-REL-FAIL",
                domain="parent-scam.top",
                original_url="https://parent-scam.top/kyc",
                narrative="SBI KYC fraud link https://parent-scam.top/kyc demanded Rs 500 via UPI parent@okaxis and phone 98401 23456.",
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=False,
                force_rescan=True,
            )

        rel = assessment["related_domain_investigations"]
        self.assertEqual(len(rel), 1)
        self.assertEqual(rel[0]["domain"], "offline-relay.invalid")
        self.assertFalse(rel[0]["site_online"])
        self.assertFalse(rel[0]["risk_assessed"])
        self.assertEqual(rel[0]["risk_level"], "Not assessed - capture failed")
        self.assertIsNone(rel[0]["website_risk_pct"])
        self.assertIsNone(rel[0]["payment_risk_pct"])
        rel_dec = [d for d in assessment["decision_log"] if d["to_node"] == "InvestigateRelatedDomain"]
        self.assertEqual(len(rel_dec), 1)
        self.assertIn("Not assessed - capture failed", rel_dec[0]["reason"])

    def test_09_decision_log_entries_appear_in_execution_order(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        conn = _AgenticFakeConn()

        def fake_zone_b(domain, original_url, mobile_emulation=False, force_rescan=False):
            if domain == "order-parent.top":
                return {
                    "site_online": True,
                    "original_url": original_url,
                    "final_url": "https://order-relay.invalid/pay",
                    "http_status": 200,
                    "redirect_chain": [original_url, "https://order-relay.invalid/pay"],
                    "capture_failure_reason": None,
                    "page_title": "SBI KYC Instant Fee Payment",
                    "visible_text": "Verify SBI KYC and pay Rs 500 via upi://pay?pa=scam@okaxis",
                    "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True},
                    "decoded_qr_payloads": ["upi://pay?pa=scam@okaxis&pn=Test"],
                    "domain_intel": {"domain_age_days": 2},
                    "captured_at": now_iso,
                }
            return {
                "site_online": False,
                "original_url": original_url,
                "final_url": None,
                "http_status": None,
                "redirect_chain": [original_url],
                "capture_failure_reason": "DNS resolution failure",
                "captured_at": now_iso,
            }

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", side_effect=fake_zone_b):
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id="ind-order-1",
                complaint_id="comp-order-1",
                ncrp_complaint_id="NCRP-ORDER-01",
                domain="order-parent.top",
                original_url="https://order-parent.top/kyc",
                narrative="SBI KYC fraud link https://order-parent.top/kyc demanded Rs 500 via UPI parent@okaxis.",
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=False,
                force_rescan=True,
            )

        dlog = assessment["decision_log"]
        self.assertEqual([d["seq"] for d in dlog], list(range(1, len(dlog) + 1)))
        timestamps = [d["timestamp"] for d in dlog]
        self.assertEqual(timestamps, sorted(timestamps))

        conditions = [d["condition"] for d in dlog]
        self.assertEqual(
            conditions,
            [
                "initial_triage_complete",
                "confidence_sufficient",
                "payment_page_found",
                "new_related_domain_found",
                "ready_for_legal_staging",
            ],
        )

    def test_10_pipeline_url_resolution_scoped_to_current_complaint(self) -> None:
        from backend.app.main import _resolve_target_url_for_complaint

        class _NoUrlCur:
            def __init__(self):
                self.queries = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                self.queries.append((sql, params))

            def fetchone(self):
                return None

        class _NoUrlConn:
            def __init__(self):
                self.cur = _NoUrlCur()

            def cursor(self):
                return self.cur

        # Case A: Domain indicator itself holds the complaint's exact URL
        conn_a = _NoUrlConn()
        url_a = _resolve_target_url_for_complaint(
            conn_a,
            {
                "complaint_id": "comp-job",
                "indicator_raw_value": "https://shared-portal.example/amazon-job",
                "raw_narrative": "Amazon VIP task https://shared-portal.example/amazon-job",
            },
            "shared-portal.example",
        )
        self.assertEqual(url_a, "https://shared-portal.example/amazon-job")

        # Case B: indicator_raw_value is bare domain, no 'url' row for complaint -> extracts from raw_narrative, never cross-complaint
        conn_b = _NoUrlConn()
        url_b = _resolve_target_url_for_complaint(
            conn_b,
            {
                "complaint_id": "comp-job",
                "indicator_raw_value": "shared-portal.example",
                "raw_narrative": "Amazon VIP task https://shared-portal.example/amazon-job requested Rs 3000.",
            },
            "shared-portal.example",
        )
        self.assertEqual(url_b, "https://shared-portal.example/amazon-job")
        self.assertEqual(len(conn_b.cur.queries), 1)
        self.assertIn("complaint_id = %s", conn_b.cur.queries[0][0])


if __name__ == "__main__":
    unittest.main()
