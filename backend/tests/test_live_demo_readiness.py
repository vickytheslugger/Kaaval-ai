import io
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import openpyxl
from fastapi.testclient import TestClient

os.environ.setdefault("KAAVAL_AUTH_SECRET", "test-only-secret-key-for-unit-suite-32bytes")
os.environ.setdefault("KAAVAL_ANALYST_PASSWORD_HASH", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$00000000000000000000000000000000")
os.environ.setdefault("KAAVAL_NODAL_PASSWORD_HASH", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0$11111111111111111111111111111111")

from backend.app.agents.correlator import check_typosquat
from backend.app.agents.extractor import extract_indicators_with_metadata
from backend.app.agents.workflow import _assess_low_confidence, _discover_related_domains
from backend.app.ingestion.doc_parser import parse_complaint_document, parse_tabular_complaints
from backend.app.main import _LIVE_JOBS, app
from backend.app.scoring.risk_engine import classify_fraud_type_with_metadata


class TestLiveDemoReadiness(unittest.TestCase):
    def test_unfamiliar_csv_and_xlsx_columns_plus_empty_guards(self) -> None:
        csv_bytes = (
            "CaseRef_Custom;StationTicket;ComplainantNotes;Incident_When\n"
            "LV-CSV-01;ST-991;Victim paid via https://fake-task-portal.invalid and 98401 23456;2026-12-01\n"
        ).encode("utf-8")
        rows = parse_tabular_complaints("unfamiliar.csv", csv_bytes)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ncrp_complaint_id"], "LV-CSV-01")
        self.assertIn("fake-task-portal.invalid", rows[0]["raw_narrative"])

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.append(["TicketNumber", "OfficerSummary"])
        ws.append(["TN-EV-XLSX-99", "Tamil கடன் கார்டு KYC https://bank-kyc-help.invalid"])
        buf = io.BytesIO()
        wb.save(buf)
        xrows = parse_tabular_complaints("unfamiliar.xlsx", buf.getvalue())
        self.assertEqual(len(xrows), 1)
        self.assertEqual(xrows[0]["ncrp_complaint_id"], "TN-EV-XLSX-99")
        self.assertIn("bank-kyc-help.invalid", xrows[0]["raw_narrative"])

        with self.assertRaises(ValueError):
            parse_tabular_complaints("empty.csv", b"   \n  ")
        with self.assertRaises(ValueError):
            parse_tabular_complaints("headers_only.csv", b"TicketNumber,OfficerSummary\n")
        with self.assertRaises(ValueError):
            parse_complaint_document("empty.txt", b"   \n  ")

    def test_deobfuscation_and_tamil_unicode_boundary(self) -> None:
        items, _ = extract_indicators_with_metadata(
            "புகார்: hxxps://test\u200b-verify.invalidஎன்ற தளத்தில் ஏமாற்றப்பட்டேன் 98401 23456 "
            "support@help-desk-fix.invalid personal@gmail.com",
            "",
            use_llm=False,
        )
        domains = {i["normalized_value"] for i in items if i["indicator_type"] == "domain"}
        phones = {i["normalized_value"] for i in items if i["indicator_type"] == "phone"}
        self.assertIn("test-verify.invalid", domains)
        self.assertIn("help-desk-fix.invalid", domains)
        self.assertNotIn("gmail.com", domains)
        self.assertIn("+919840123456", phones)

        # Trusted official domain with high confidence must skip redundant capture_failure retries
        retry, _, _ = _assess_low_confidence({
            "domain": "cert-in.org.in",
            "confidence_score": 0.97,
            "zone_b": {"site_online": False, "capture_failure_reason": "Timeout"},
        })
        self.assertFalse(retry)

    def test_lookalike_false_positive_guards(self) -> None:
        for safe_dom in [
            "iana.org",
            "uidai.gov.in",
            "cert-in.org.in",
            "en.wikipedia.org",
        ]:
            res = check_typosquat(safe_dom, candidate_domains=["citizen-subsidy-kyc.invalid", "med-grant-portal.invalid"])
            self.assertFalse(res["is_lookalike"], msg=f"Unexpected lookalike for {safe_dom}: {res}")

        portal_cmp = check_typosquat("daily-earn-portal.invalid", candidate_domains=["med-grant-portal.invalid"])
        self.assertFalse(portal_cmp["is_lookalike"])

        # True lookalikes still detected
        self.assertTrue(check_typosquat("zerodha.xyz")["is_lookalike"])
        self.assertTrue(check_typosquat("on1inesbi.sbi")["is_lookalike"])
        self.assertTrue(check_typosquat("filpkart.com")["is_lookalike"])

    def test_related_domain_filters_third_party_cdns_and_official_page_links(self) -> None:
        cands = _discover_related_domains(
            primary_domain="tnpolice.gov.in",
            zone_b={
                "redirect_chain": ["https://tnpolice.gov.in", "https://auth.wikimedia.org/login"],
                "final_url": "https://tnpolice.gov.in",
                "visible_text": "Links to fonts.googleapis.com and random-unrelated.example and https://suspect-hop.invalid/pay",
                "detected_elements": {"payment_links": ["https://razorpay.com/pay/123"]},
            },
            infra_corr={"shared_ip_domains": ["googleads.g.doubleclick.net", "co-hosted-scam.invalid"]},
            narrative="test",
            visited_domains=[],
            base_depth=0,
        )
        doms = {c["domain"] for c in cands}
        self.assertIn("co-hosted-scam.invalid", doms)
        self.assertNotIn("auth.wikimedia.org", doms)
        self.assertNotIn("googleads.g.doubleclick.net", doms)
        self.assertNotIn("fonts.googleapis.com", doms)
        # Official domain must not harvest third-party body links as related suspect sites
        self.assertNotIn("suspect-hop.invalid", doms)

    def test_general_fraud_themes_and_zero_signal_offline_classification(self) -> None:
        # Zero-signal clean unknown site with Ollama offline should not default to Suspicious
        with patch("backend.app.scoring.risk_engine.classify_with_local_ollama") as mock_llm:
            mock_llm.return_value = {
                "website_type": "Suspicious website - category undetermined",
                "fraud_type": "Suspicious website - category undetermined",
                "confidence": 0.55,
                "uncertainty": "high",
                "uncertainty_reason": "offline",
                "ai_used": False,
                "ai_fallback_used": True,
            }
            res = classify_fraud_type_with_metadata(
                domain="iana.org",
                narrative="Checked informational domain only.",
                page_title="Internet Assigned Numbers Authority",
                visible_text="IANA coordinates DNS root.",
                is_benign=False,
                is_established_clean=False,
                website_risk_pct=0.0,
                payment_risk_pct=0.0,
                is_lookalike=False,
                blacklist_status="Not Found",
                has_corroborating_evidence=False,
                use_llm=True,
            )
            self.assertEqual(res["fraud_type"], "Benign/legitimate website")
            self.assertEqual(res["confidence"], 0.55)
            self.assertEqual(res["ai_uncertainty"], "high")

        # Extortion / morphed photos
        ext = classify_fraud_type_with_metadata(
            domain="extort-example.invalid",
            narrative="Threatened to leak morphed photos and blackmail victim unless paid.",
            page_title="",
            visible_text="",
            is_benign=False,
            is_established_clean=False,
            website_risk_pct=50.0,
            payment_risk_pct=20.0,
            is_lookalike=False,
            blacklist_status="Not Found",
            has_corroborating_evidence=True,
            use_llm=False,
        )
        self.assertEqual(ext["fraud_type"], "Other cyber-fraud website")

        # Tamil "credit card" must not misclassify as Fake loan website
        cc = classify_fraud_type_with_metadata(
            domain="card-update-help.invalid",
            narrative="கடன் கார்டு KYC update OTP stolen for credit card verification.",
            page_title="",
            visible_text="",
            is_benign=False,
            is_established_clean=False,
            website_risk_pct=60.0,
            payment_risk_pct=0.0,
            is_lookalike=False,
            blacklist_status="Not Found",
            has_corroborating_evidence=True,
            use_llm=False,
        )
        self.assertNotEqual(cc["fraud_type"], "Fake loan website")
        self.assertEqual(cc["fraud_type"], "Phishing website")

        # E-commerce non-delivery/discounted & Charitable trust/donation & Tamil job
        ec = classify_fraud_type_with_metadata(
            domain="deal-example.invalid",
            narrative="Sold discounted item at checkout and never shipped after pay pannathuku.",
            page_title="",
            visible_text="",
            is_benign=False,
            is_established_clean=False,
            website_risk_pct=40.0,
            payment_risk_pct=15.0,
            is_lookalike=False,
            blacklist_status="Not Found",
            has_corroborating_evidence=True,
            use_llm=False,
        )
        self.assertEqual(ec["fraud_type"], "Fake e-commerce/shopping website")

        ch = classify_fraud_type_with_metadata(
            domain="temple-trust.invalid",
            narrative="Fake temple charitable trust receipt asked to donate money.",
            page_title="",
            visible_text="",
            is_benign=False,
            is_established_clean=False,
            website_risk_pct=30.0,
            payment_risk_pct=15.0,
            is_lookalike=False,
            blacklist_status="Not Found",
            has_corroborating_evidence=True,
            use_llm=False,
        )
        self.assertEqual(ch["fraud_type"], "Charity/donation scam website")

        tm_job = classify_fraud_type_with_metadata(
            domain="clerk-hire.invalid",
            narrative="தமிழ்: வேலை வாய்ப்பு கட்டணம் செலுத்தி ஏமாற்றப்பட்டேன்.",
            page_title="",
            visible_text="",
            is_benign=False,
            is_established_clean=False,
            website_risk_pct=30.0,
            payment_risk_pct=0.0,
            is_lookalike=False,
            blacklist_status="Not Found",
            has_corroborating_evidence=True,
            use_llm=False,
        )
        self.assertEqual(tm_job["fraud_type"], "Fake job/recruitment website")

    def test_blacklist_index_uses_hash_not_btree_and_no_runtime_seeds(self) -> None:
        mig_py = Path("backend/app/db/migrations.py").read_text(encoding="utf-8")
        self.assertIn("USING HASH (LOWER(indicator_value))", mig_py)
        if Path("db/init.sql").exists():
            init_sql = Path("db/init.sql").read_text(encoding="utf-8")
            self.assertIn("USING HASH (LOWER(indicator_value))", init_sql)
        if Path("datasets").exists():
            self.assertEqual(list(Path("datasets").iterdir()), [Path("datasets/.gitkeep")])

    def test_live_investigate_job_validation_and_tracking(self) -> None:
        from backend.app.auth import ROLE_PERMISSIONS, issue_access_token

        token = issue_access_token({
            "username": "analyst",
            "role": "analyst",
            "officer_id": "TNCCW-TEST",
            "display_name": "Test Analyst",
            "permissions": ROLE_PERMISSIONS["analyst"],
        })
        headers = {"Authorization": f"Bearer {token}"}
        client = TestClient(app)

        # Reject empty text cleanly
        bad = client.post("/api/live/investigate", data={"text": "   "}, headers=headers)
        self.assertEqual(bad.status_code, 400)

        import time

        _LIVE_JOBS.clear()
        with patch("backend.app.main.get_db_conn"), patch(
            "backend.app.main._ingest_complaint_rows"
        ) as mock_ingest, patch(
            "backend.app.main._execute_agentic_pipeline"
        ) as mock_pipe, patch("backend.app.main.record_audit_event_standalone"):
            mock_ingest.return_value = {
                "complaints_processed": 1,
                "new_indicators_inserted": 2,
                "warnings": [],
                "results": [
                    {
                        "ncrp_complaint_id": "LIVE-TEST-01",
                        "language": "English",
                        "warnings": [],
                        "indicators_found": 1,
                        "indicators": [{"type": "domain", "value": "live-test-portal.invalid"}],
                    }
                ],
            }
            mock_pipe.return_value = {
                "domains_evaluated": 1,
                "assessments": [
                    {
                        "domain": "live-test-portal.invalid",
                        "risk_level": "High",
                        "warnings": ["Local Ollama unavailable — used deterministic fallback"],
                    }
                ],
            }

            ok = client.post(
                "/api/live/investigate",
                data={"text": "Scam link https://live-test-portal.invalid requested OTP", "complaint_id": "LIVE-TEST-01"},
                headers=headers,
            )
            self.assertEqual(ok.status_code, 200)
            payload = ok.json()
            self.assertIn("job_id", payload)
            job_data = None
            for _ in range(40):
                job = client.get(f"/api/live/jobs/{payload['job_id']}", headers=headers)
                self.assertEqual(job.status_code, 200)
                job_data = job.json()
                if job_data["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertIsNotNone(job_data)
            self.assertEqual(job_data["status"], "completed", msg=str(job_data))
            self.assertIn("Local Ollama unavailable — used deterministic fallback", job_data["warnings"])


if __name__ == "__main__":
    unittest.main()
