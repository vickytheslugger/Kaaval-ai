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

    def test_public_suffixes_and_official_gov_never_correlated_or_related(self) -> None:
        from unittest.mock import MagicMock
        from backend.app.agents.correlator import correlate_indicator, correlate_infrastructure_and_redirects
        from backend.app.agents.platforms import (
            is_non_correlatable_domain,
            is_official_government_domain,
            is_public_suffix_or_hosting_apex,
        )

        for suffix in ("gov.in", "nic.in", "co.in", "duckdns.org"):
            self.assertTrue(is_public_suffix_or_hosting_apex(suffix))
            self.assertTrue(is_non_correlatable_domain(suffix))

        for gov_dom in ("parivahan.gov.in", "tnpolice.gov.in", "uidai.gov.in"):
            self.assertTrue(is_official_government_domain(gov_dom))
            self.assertTrue(is_non_correlatable_domain(gov_dom))
            self.assertFalse(check_typosquat(gov_dom)["is_lookalike"])

        # Subdomains under dynamic DNS must still be investigable targets
        self.assertFalse(is_public_suffix_or_hosting_apex("fake-challan.duckdns.org"))
        self.assertFalse(is_non_correlatable_domain("fake-challan.duckdns.org"))

        # Extractor never emits bare public suffixes as domain indicators
        ext_items, _ = extract_indicators_with_metadata(
            "Links https://gov.in https://nic.in https://co.in https://duckdns.org "
            "and real suspect https://fake-challan.duckdns.org/pay",
            "",
            use_llm=False,
        )
        doms = {i["normalized_value"] for i in ext_items if i["indicator_type"] == "domain"}
        self.assertEqual(doms, {"fake-challan.duckdns.org"})

        # Related-domain discovery never queues gov.in, nic.in, co.in, duckdns.org, or parivahan.gov.in
        rel = _discover_related_domains(
            primary_domain="fake-challan.duckdns.org",
            zone_b={
                "redirect_chain": ["https://gov.in", "https://parivahan.gov.in"],
                "visible_text": "Official portal https://gov.in https://nic.in https://co.in https://duckdns.org https://next-hop.top",
                "detected_elements": {},
            },
            infra_corr={"shared_ip_domains": ["gov.in", "parivahan.gov.in", "peer-scam.xyz"]},
            narrative="test",
            visited_domains=[],
            base_depth=0,
        )
        rel_doms = {c["domain"] for c in rel}
        self.assertEqual(rel_doms, {"next-hop.top", "peer-scam.xyz"})

        # Correlator never correlates public suffixes or official gov domains
        mock_conn = MagicMock()
        self.assertEqual(correlate_indicator(mock_conn, "domain", "gov.in")["correlation_status"], "Excluded Public Suffix")
        self.assertEqual(correlate_indicator(mock_conn, "domain", "duckdns.org")["correlation_status"], "Excluded Public Suffix")
        self.assertEqual(correlate_indicator(mock_conn, "domain", "parivahan.gov.in")["correlation_status"], "Whitelisted or Benign")
        infra = correlate_infrastructure_and_redirects(mock_conn, "parivahan.gov.in", {"ip": "1.2.3.4"})
        self.assertEqual(infra["shared_ip_domains"], [])

    def test_recent_registration_requires_real_date_and_dynamic_dns_scored_separately(self) -> None:
        from backend.app.scoring.risk_engine import load_rules, score_website_risk

        rules = load_rules()
        # No registration date on dynamic DNS host -> DOM_01 must NOT trigger; DOM_06 MUST trigger
        res_dyn = score_website_risk(
            domain="traffic-fine01.duckdns.org",
            narrative="Victim lost Rs 5000 on dynamic DNS portal.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://traffic-fine01.duckdns.org",
                "final_url": "https://traffic-fine01.duckdns.org",
                "domain_intel": {"domain_age_days": None, "creation_date": None, "ssl_is_valid": True},
                "detected_elements": {},
            },
            corr_sig={},
            rules=rules,
        )
        dyn_ids = {f["rule_id"] for f in res_dyn["flags"]}
        self.assertNotIn("DOM_01", dyn_ids)
        self.assertIn("DOM_06", dyn_ids)

        # Real registration age < 90 days -> DOM_01 triggers cleanly
        res_aged = score_website_risk(
            domain="brand-new-portal.top",
            narrative="Newly created domain.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://brand-new-portal.top",
                "final_url": "https://brand-new-portal.top",
                "domain_intel": {"domain_age_days": 7, "creation_date": "2026-12-17"},
                "detected_elements": {},
            },
            corr_sig={},
            rules=rules,
        )
        self.assertIn("DOM_01", {f["rule_id"] for f in res_aged["flags"]})

    def test_payment_indicators_labeled_by_source_and_page_rules_exclude_complaint_only(self) -> None:
        from backend.app.scoring.payment_intel import extract_payment_intelligence
        from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules

        rules = load_rules()
        pay = extract_payment_intelligence(
            domain="fake-app-lure.ddns.net",
            visible_text="Official Transport App Download APK now.",
            elems={"login_form": False, "payment_page": False},
            decoded_qrs=["upi://pay?pa=qrcollect@ybl&pn=Verify"],
            narrative="Victim transferred Rs 18500 to echallan.fee@okaxis and bank account 401900887766 IFSC ICIC0000009.",
        )
        by_val = {(x["type"], x["value"]): x["sources"] for x in pay["labeled_indicators"]}
        self.assertEqual(by_val[("upi_vpa", "qrcollect@ybl")], ["qr"])
        self.assertEqual(by_val[("upi_vpa", "echallan.fee@okaxis")], ["complaint"])
        self.assertEqual(by_val[("bank_account", "401900887766")], ["complaint"])
        self.assertEqual(by_val[("ifsc", "ICIC0000009")], ["complaint"])

        # Now test live APK page with ZERO payment elements/QRs on the page, VPAs ONLY in complaint
        res = evaluate_dual_risk_in_memory(
            domain="fake-app-lure.ddns.net",
            narrative="Paid Rs 18500 to echallan.fee@okaxis and challan2@ybl and bank account 401900887766 IFSC ICIC0000009.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://fake-app-lure.ddns.net",
                "final_url": "https://fake-app-lure.ddns.net",
                "page_title": "App Download",
                "visible_text": "Download APK for transport services.",
                "detected_elements": {"login_form": False, "payment_page": False},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": None},
            },
            rules=rules,
            use_llm=False,
        )
        pay_ids = {f["rule_id"] for f in res["payment_red_flags"]}
        # Page-based payment rules MUST NOT fire on complaint-only identifiers
        for page_rule in ("PAY_06", "PAY_07", "PAY_08", "PAY_09", "PAY_10", "PAY_13", "PAY_16"):
            self.assertNotIn(page_rule, pay_ids, msg=f"Page rule {page_rule} used complaint-only data")
        # Complaint-derived flags still carry explicit [source=complaint] provenance
        all_ev = " ".join(ev for f in res["payment_red_flags"] for ev in f.get("evidence", []))
        self.assertIn("[source=complaint]", all_ev)

    def test_fake_gov_identity_plus_apk_download_ranks_high_with_explanation(self) -> None:
        from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules

        res = evaluate_dual_risk_in_memory(
            domain="challan-verify09.ddns.net",
            narrative="Fake government traffic challan portal led to Rs 18500 debit via challan.pay@okaxis.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://challan-verify09.ddns.net",
                "final_url": "https://challan-verify09.ddns.net/",
                "page_title": "e-Challan National Informatics Centre",
                "visible_text": "National Informatics Centre Government App. Download APK to pay e-Challan fine.",
                "detected_elements": {"login_form": False, "payment_page": False, "suspicious_claims": True},
                "decoded_qr_payloads": [],
                "domain_intel": {
                    "domain_age_days": None,
                    "ssl_issuer": "Let's Encrypt",
                    "ssl_is_valid": False,
                    "ssl_verification_error": "Hostname mismatch",
                },
            },
            rules=load_rules(),
            use_llm=False,
        )
        web_ids = {f["rule_id"] for f in res["website_red_flags"]}
        self.assertIn("DOM_05", web_ids)
        self.assertIn("DOM_06", web_ids)
        self.assertIn("CNT_01", web_ids)
        self.assertIn("CNT_05", web_ids)
        self.assertNotIn("DOM_01", web_ids)
        self.assertEqual(res["risk_level"], "High")
        self.assertEqual(res["action_recommended"], "Notice")
        exp = res["score_explanation"]
        self.assertTrue(exp["escalation_applied"])
        self.assertIn("CNT_01", exp["escalation_reason"])
        self.assertTrue(exp["website_formula"])

    def test_tls_invalid_cert_populates_metadata_instead_of_unavailable(self) -> None:
        import importlib
        import ssl
        import sys
        import types
        from unittest.mock import MagicMock

        if not Path("sandbox-worker/collector.py").exists():
            self.skipTest("sandbox-worker directory not mounted")
        sb_dir = str(Path("sandbox-worker").resolve())
        if sb_dir not in sys.path:
            sys.path.insert(0, sb_dir)

        stubs: dict[str, types.ModuleType] = {}
        try:
            import dns.resolver  # noqa: F401
        except ImportError:
            dns_mod = types.ModuleType("dns")
            dns_res = types.ModuleType("dns.resolver")
            dns_res.resolve = MagicMock(side_effect=Exception("offline"))
            dns_mod.resolver = dns_res
            stubs.update({"dns": dns_mod, "dns.resolver": dns_res})
        for mod_name in ("whois", "playwright", "playwright.async_api", "pyzbar", "pyzbar.pyzbar", "bs4", "PIL", "PIL.Image"):
            try:
                importlib.import_module(mod_name)
            except ImportError:
                m = types.ModuleType(mod_name)
                if mod_name == "whois":
                    m.whois = MagicMock(side_effect=Exception("offline"))
                elif mod_name == "playwright.async_api":
                    m.async_playwright = MagicMock()
                    m.TimeoutError = TimeoutError
                elif mod_name == "pyzbar.pyzbar":
                    m.decode = MagicMock(return_value=[])
                elif mod_name == "bs4":
                    m.BeautifulSoup = MagicMock()
                stubs[mod_name] = m

        with patch.dict(sys.modules, stubs):
            sb_collector = importlib.import_module("collector")
            sample_decoded = {
                "subject": ((("commonName", "other-host.duckdns.org"),),),
                "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "YE2"),)),
                "serialNumber": "05AABBCCDD",
                "notBefore": "Dec  9 00:00:00 2026 GMT",
                "notAfter": "Mar  9 00:00:00 2027 GMT",
                "subjectAltName": (("DNS", "other-host.duckdns.org"),),
            }

            sock_bad = MagicMock()
            sock_bad.connect.side_effect = ssl.SSLCertVerificationError(10, "Hostname mismatch, certificate is not valid")
            ctx_verify = MagicMock()
            ctx_verify.wrap_socket.return_value.__enter__.return_value = sock_bad

            sock_noverify = MagicMock()
            sock_noverify.getpeercert.return_value = b"FAKE_DER_BYTES"
            ctx_noverify = MagicMock()
            ctx_noverify.wrap_socket.return_value.__enter__.return_value = sock_noverify

            fake_pinned = MagicMock()
            fake_pinned.pinned_ip = "203.0.113.10"

            with patch.object(sb_collector, "resolve_and_pin_url", return_value=fake_pinned), patch.object(
                sb_collector.ssl, "create_default_context", return_value=ctx_verify
            ), patch.object(sb_collector.ssl, "SSLContext", return_value=ctx_noverify), patch.object(
                sb_collector.ssl, "DER_cert_to_PEM_cert", return_value="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            ), patch.object(
                sb_collector.ssl._ssl, "_test_decode_cert", return_value=sample_decoded
            ), patch.object(sb_collector.dns.resolver, "resolve", side_effect=Exception("offline")), patch.object(
                sb_collector.whois, "whois", side_effect=Exception("offline")
            ):
                intel = sb_collector.collect_domain_intel("bad-tls-test.duckdns.org", {})

        self.assertEqual(intel["ssl_issuer"], "Let's Encrypt")
        self.assertEqual(intel["ssl_subject"], "other-host.duckdns.org")
        self.assertFalse(intel["ssl_is_valid"])
        self.assertIn("Hostname mismatch", intel["ssl_verification_error"])
        self.assertIsNotNone(intel["ssl_sha256_fingerprint"])

    def test_sanitize_filename_accepts_spaces_commas_brackets_tamil_and_blocks_traversal(self) -> None:
        from fastapi import HTTPException
        from backend.app.security import sanitize_filename

        for ok_name in (
            "NCRP Complaint 2026.pdf",
            "Case, 123 (Final) [signed].docx",
            "சைபர் புகார் (1), சென்னை.pdf",
            "Report & Summary + Draft's.xlsx",
        ):
            self.assertEqual(sanitize_filename(ok_name), ok_name)

        for bad_name in (
            "../.env",
            "..\\secret.pdf",
            "sub/file.pdf",
            "%2e%2e/x.pdf",
            ".hidden.pdf",
            "bad<name>.pdf",
            "evil;rm.pdf",
            "a\x00b.pdf",
            "",
        ):
            with self.assertRaises(HTTPException, msg=f"Should reject unsafe filename {bad_name!r}") as ctx:
                sanitize_filename(bad_name)
            self.assertEqual(ctx.exception.status_code, 400)

    def test_complaint_risk_scored_separately_even_when_site_fails_to_load(self) -> None:
        from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules

        rules = load_rules()
        offline_case = evaluate_dual_risk_in_memory(
            domain="dead-scam-portal.invalid",
            narrative=(
                "Lost Rs 25,000 after sharing OTP and AnyDesk PIN on fake KYC alert. "
                "Transferred via UPI fraud1@okaxis, mule2@ybl and bank account 401900887766 IFSC ICIC0000009 (UTR 635810249118)."
            ),
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": False,
                "capture_failure_reason": "DNS resolution failure",
                "original_url": "https://dead-scam-portal.invalid",
                "final_url": None,
                "visible_text": "",
                "detected_elements": {},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": None},
            },
            rules=rules,
            use_llm=False,
        )
        self.assertEqual(offline_case["website_risk_pct"], 0.0)
        self.assertGreaterEqual(offline_case["complaint_risk_pct"], 75.0)
        self.assertIn(offline_case["complaint_risk_level"], ("High", "Critical"))
        cmp_ids = {f["rule_id"] for f in offline_case["complaint_red_flags"]}
        self.assertTrue({"CMP_01", "CMP_02", "CMP_03"}.issubset(cmp_ids))
        self.assertIn("complaint_formula", offline_case["score_explanation"])

        benign_case = evaluate_dual_risk_in_memory(
            domain="example.com",
            narrative="Read official cyber safety article on example.com.",
            correlation_status="Whitelisted or Benign",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://example.com",
                "final_url": "https://example.com",
                "visible_text": "Cyber hygiene guide.",
                "detected_elements": {},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": 3000},
            },
            rules=rules,
            use_llm=False,
        )
        self.assertEqual(benign_case["complaint_risk_pct"], 0.0)
        self.assertEqual(benign_case["complaint_risk_level"], "Low")
        self.assertEqual(benign_case["complaint_red_flags"], [])

    def test_pdf_upload_handles_unicode_filename_and_proxy_rate_limit(self) -> None:
        from unittest.mock import MagicMock
        import pymupdf
        from backend.app.auth import ROLE_PERMISSIONS, issue_access_token
        from backend.app.security import rate_limiter

        rate_limiter.reset()
        token = issue_access_token({
            "username": "analyst",
            "role": "analyst",
            "officer_id": "TNCCW-TEST",
            "display_name": "Test Analyst",
            "permissions": ROLE_PERMISSIONS["analyst"],
        })
        headers = {"Authorization": f"Bearer {token}"}
        client = TestClient(app)

        doc = pymupdf.open()
        page = doc.new_page()
        page.insert_text((50, 72), "Complaint Ref TN-PDF-901: Paid Rs 5000 via scam@okaxis after OTP on https://offline-lure.invalid")
        pdf_bytes = doc.tobytes()
        doc.close()

        # Verify 25 sequential PDF uploads with spaces, commas, brackets, and Tamil filename succeed without hitting old 20/min 429
        with patch("backend.app.security.get_redis_client", return_value=None), patch(
            "backend.app.main.get_db_conn"
        ), patch("backend.app.main._ingest_complaint_rows") as mock_ingest, patch(
            "backend.app.main.record_audit_event_standalone"
        ):
            mock_ingest.return_value = {
                "complaints_processed": 1,
                "new_indicators_inserted": 2,
                "warnings": [],
                "results": [{"ncrp_complaint_id": "TN-PDF-901", "language": "English", "warnings": [], "indicators_found": 2, "indicators": []}],
            }
            for idx in range(25):
                r = client.post(
                    "/api/live/investigate",
                    files={"file": (f"புகார் (Case, #{idx}) [Copy].pdf", pdf_bytes, "application/pdf")},
                    data={"use_llm": "false", "auto_scan": "false"},
                    headers={**headers, "X-Real-IP": "198.51.100.42"},
                )
                self.assertEqual(r.status_code, 200, msg=f"Upload #{idx} failed with {r.status_code}: {r.text}")

    def test_already_assessed_resubmit_skips_with_link_and_supports_force_rescan(self) -> None:
        from unittest.mock import MagicMock
        from backend.app import main as main_mod
        from backend.app.auth import ROLE_PERMISSIONS, issue_access_token
        from backend.app.security import rate_limiter

        rate_limiter.reset()
        existing_row = {
            "assessment_id": "11111111-1111-1111-1111-111111111111",
            "ncrp_complaint_id": "TN-EXISTING-01",
            "domain": "repeat-scam.example",
            "website_risk_pct": 85.0,
            "payment_risk_pct": 40.0,
            "risk_level": "Critical",
            "ai_fraud_type": "Fake Loan",
            "officer_verification_status": "Confirmed Fraud",
        }

        cur_mock = MagicMock()
        cur_mock.fetchall.side_effect = [
            [],            # domains query (skipped because NOT EXISTS fails on existing risk_assessment)
            [existing_row], # existing_assessments query
        ]
        conn_mock = MagicMock()
        conn_mock.cursor.return_value.__enter__.return_value = cur_mock

        with patch("backend.app.main.get_db_conn", return_value=conn_mock):
            pipe_res = main_mod._execute_agentic_pipeline(
                force_rescan=False,
                complaint_ids=["TN-EXISTING-01"],
                use_llm=False,
            )

        self.assertEqual(pipe_res["domains_evaluated"], 0)
        self.assertTrue(pipe_res["skipped_already_assessed"])
        self.assertEqual(len(pipe_res["existing_assessments"]), 1)
        self.assertEqual(pipe_res["existing_assessments"][0]["assessment_id"], existing_row["assessment_id"])

        job_id = "test-already-assessed-job"
        with main_mod._LIVE_JOBS_LOCK:
            main_mod._LIVE_JOBS[job_id] = main_mod._new_live_job(job_id, "pasted_text")

        with patch("backend.app.main.get_db_conn", return_value=conn_mock), patch(
            "backend.app.main._ingest_complaint_rows",
            return_value={
                "complaints_processed": 1,
                "new_indicators_inserted": 0,
                "warnings": [],
                "results": [{
                    "ncrp_complaint_id": "TN-EXISTING-01",
                    "language": "English",
                    "warnings": [],
                    "indicators_found": 1,
                    "indicators": [{"type": "domain", "value": "repeat-scam.example"}],
                }],
            },
        ), patch("backend.app.main._execute_agentic_pipeline", return_value=pipe_res):
            main_mod._run_live_investigation_worker(
                job_id,
                [{"ncrp_complaint_id": "TN-EXISTING-01", "raw_narrative": "Visit https://repeat-scam.example", "suspect_details": ""}],
                source_file="pasted_text",
                input_meta={"format": "text"},
                actor_id="TNCCW-TEST",
                actor_role="analyst",
                use_llm=False,
                auto_scan=True,
                force_rescan=False,
            )

        with main_mod._LIVE_JOBS_LOCK:
            finished_job = main_mod._LIVE_JOBS.pop(job_id)

        self.assertEqual(finished_job["status"], "completed")
        self.assertTrue(finished_job["already_assessed"])
        self.assertEqual(finished_job["assessments"][0]["assessment_id"], existing_row["assessment_id"])
        stages = {s["id"]: s for s in finished_job["stages"]}
        for sid in ("sandbox_capture", "conditional_checks", "risk_and_evidence"):
            self.assertEqual(stages[sid]["status"], "skipped")
            self.assertEqual(stages[sid]["message"], "skipped - already assessed")
        for s in finished_job["stages"]:
            self.assertNotIn(s["status"], ("pending", "running"))

        # Verify force_rescan=True forwards to worker & _execute_agentic_pipeline
        token = issue_access_token({
            "username": "analyst",
            "role": "analyst",
            "officer_id": "TNCCW-TEST",
            "display_name": "Test Analyst",
            "permissions": ROLE_PERMISSIONS["analyst"],
        })
        client = TestClient(app)
        with patch("backend.app.security.get_redis_client", return_value=None), patch(
            "backend.app.main.get_db_conn", return_value=conn_mock
        ), patch(
            "backend.app.main._ingest_complaint_rows",
            return_value={
                "complaints_processed": 1,
                "new_indicators_inserted": 0,
                "warnings": [],
                "results": [{
                    "ncrp_complaint_id": "TN-EXISTING-01",
                    "language": "English",
                    "warnings": [],
                    "indicators_found": 1,
                    "indicators": [{"type": "domain", "value": "repeat-scam.example"}],
                }],
            },
        ), patch("backend.app.main._execute_agentic_pipeline") as mock_pipe:
            def _fake_pipe(**kwargs):
                cb = kwargs.get("progress_callback")
                if cb:
                    cb("sandbox_capture", "completed", "Captured", {})
                    cb("risk_and_evidence", "completed", "Scored", {})
                return {
                    "domains_evaluated": 1,
                    "skipped_already_assessed": False,
                    "existing_assessments": [],
                    "assessments": [{**existing_row, "assessment_id": "22222222-2222-2222-2222-222222222222"}],
                }

            mock_pipe.side_effect = _fake_pipe
            r = client.post(
                "/api/live/investigate",
                data={"text": "Visit https://repeat-scam.example", "complaint_id": "TN-EXISTING-01", "use_llm": "false", "auto_scan": "true", "force_rescan": "true"},
                headers={"Authorization": f"Bearer {token}", "X-Real-IP": "198.51.100.77"},
            )
            self.assertEqual(r.status_code, 200)
            jid = r.json()["job_id"]
            import time
            for _ in range(30):
                jr = client.get(f"/api/live/jobs/{jid}", headers={"Authorization": f"Bearer {token}"})
                if jr.json()["status"] != "running":
                    break
                time.sleep(0.05)
            self.assertTrue(mock_pipe.called)
            self.assertTrue(mock_pipe.call_args.kwargs.get("force_rescan"))
            data = jr.json()
            self.assertEqual(data["status"], "completed")
            self.assertFalse(data["already_assessed"])
            for s in data["stages"]:
                self.assertNotIn(s["status"], ("pending", "running"))

    def test_resubmit_deleted_complaint_unarchives_and_reruns(self) -> None:
        from unittest.mock import MagicMock
        from backend.app import main as main_mod

        cur_mock = MagicMock()
        def _fake_fetchone():
            last_sql = str(cur_mock.execute.call_args.args[0]) if cur_mock.execute.call_args else ""
            if "INSERT INTO complaints" in last_sql:
                return {"id": "comp-uuid-del-1"}
            return {"id": "ind-uuid-del-1", "correlation_status": "Extracted"}

        cur_mock.fetchone.side_effect = _fake_fetchone
        conn_mock = MagicMock()
        conn_mock.cursor.return_value.__enter__.return_value = cur_mock

        res = main_mod._ingest_complaint_rows(
            conn_mock,
            [{
                "ncrp_complaint_id": "TN-ARCHIVED-77",
                "raw_narrative": "Paid via https://deleted-resubmit.example",
                "suspect_details": "",
            }],
            source_file="pasted_text",
            actor_id="TNCCW-TEST",
            actor_role="analyst",
            use_llm=False,
            audit_action="LIVE_INVESTIGATION_INTAKE",
        )
        self.assertEqual(res["complaints_processed"], 1)
        executed_sql = "\n".join(str(call.args[0]) for call in cur_mock.execute.call_args_list)
        self.assertIn("DELETE FROM risk_assessments", executed_sql)
        self.assertIn("is_archived = FALSE", executed_sql)
        self.assertIn("archived_at = NULL", executed_sql)
        self.assertIn("UPDATE indicators SET correlation_status = 'Extracted'", executed_sql)

    def test_live_job_never_finishes_with_pending_or_running_stages(self) -> None:
        from unittest.mock import MagicMock
        from backend.app import main as main_mod

        job_id = "test-no-pending-stage"
        with main_mod._LIVE_JOBS_LOCK:
            main_mod._LIVE_JOBS[job_id] = main_mod._new_live_job(job_id, "pasted_text")

        conn_mock = MagicMock()
        with patch("backend.app.main.get_db_conn", return_value=conn_mock), patch(
            "backend.app.main._ingest_complaint_rows",
            return_value={
                "complaints_processed": 1,
                "new_indicators_inserted": 1,
                "warnings": [],
                "results": [{
                    "ncrp_complaint_id": "TN-INVARIANT-01",
                    "language": "English",
                    "warnings": [],
                    "indicators_found": 1,
                    "indicators": [{"type": "domain", "value": "social-only-or-filtered.example"}],
                }],
            },
        ), patch(
            "backend.app.main._execute_agentic_pipeline",
            return_value={
                "domains_evaluated": 0,
                "skipped_already_assessed": False,
                "existing_assessments": [],
                "assessments": [],
            },
        ):
            main_mod._run_live_investigation_worker(
                job_id,
                [{"ncrp_complaint_id": "TN-INVARIANT-01", "raw_narrative": "Link https://social-only-or-filtered.example", "suspect_details": ""}],
                source_file="pasted_text",
                input_meta={"format": "text"},
                actor_id="TNCCW-TEST",
                actor_role="analyst",
                use_llm=False,
                auto_scan=True,
                force_rescan=False,
            )

        with main_mod._LIVE_JOBS_LOCK:
            job = main_mod._LIVE_JOBS.pop(job_id)

        self.assertEqual(job["status"], "completed")
        for st in job["stages"]:
            self.assertNotIn(st["status"], ("pending", "running"), msg=f"Stage left unfinished: {st}")

    def test_cached_zone_b_append_preserves_evidence_vault_chain(self) -> None:
        import json
        from unittest.mock import MagicMock
        from backend.app.agents.zone_b_client import save_zone_b_evidence
        from backend.app.evidence.vault import verify_evidence_vault_integrity

        rows = []

        class ChainCur:
            def __init__(self):
                self._one = None
                self._many = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=()):
                s = " ".join(str(sql).split())
                if "SELECT record_hash FROM evidence_vault ORDER BY captured_at DESC" in s:
                    ordered = sorted(rows, key=lambda r: (r["captured_at"], r["id"]), reverse=True)
                    self._one = {"record_hash": ordered[0]["record_hash"]} if ordered else None
                elif "INSERT INTO evidence_vault" in s:
                    rec_id = f"00000000-0000-0000-0000-00000000000{len(rows) + 1}"
                    rows.append({
                        "id": rec_id,
                        "indicator_id": params[0],
                        "original_url": params[1],
                        "final_url": params[2],
                        "http_status": params[3],
                        "redirect_chain": json.loads(params[4]) if isinstance(params[4], str) else params[4],
                        "capture_failure_reason": params[5],
                        "page_title": params[6],
                        "visible_text": params[7],
                        "detected_elements": json.loads(params[8]) if isinstance(params[8], str) else params[8],
                        "domain_intel": json.loads(params[9]) if isinstance(params[9], str) else params[9],
                        "evidence_source": params[10],
                        "complaint_reference": params[11],
                        "payment_findings": json.loads(params[12]) if isinstance(params[12], str) else params[12],
                        "manifest": json.loads(params[13]) if isinstance(params[13], str) else params[13],
                        "manifest_sha256": params[14],
                        "screenshot_path": params[15],
                        "screenshot_sha256": params[16],
                        "html_path": params[17],
                        "html_sha256": params[18],
                        "prev_record_hash": params[19],
                        "record_hash": params[20],
                        "captured_at": params[21],
                    })
                    self._one = {"id": rec_id}
                elif "FROM evidence_vault ORDER BY captured_at ASC" in s:
                    self._many = sorted(rows, key=lambda r: (r["captured_at"], r["id"]))
                else:
                    self._one = None
                    self._many = []

            def fetchone(self):
                return self._one

            def fetchall(self):
                return list(self._many)

        conn = MagicMock()
        conn.cursor.side_effect = lambda: ChainCur()

        save_zone_b_evidence(
            conn,
            "11111111-1111-1111-1111-111111111111",
            "newer.invalid",
            "https://newer.invalid",
            {
                "site_online": False,
                "capture_failure_reason": "DNS resolution failure",
                "redirect_chain": ["https://newer.invalid"],
                "captured_at": "2026-12-23T12:00:00+00:00",
                "cache_hit": False,
            },
            complaint_reference="TN-NEWER",
        )
        # Cached capture has a stale captured_at from 2020, yet cache_hit=True must append monotonically cleanly
        save_zone_b_evidence(
            conn,
            "22222222-2222-2222-2222-222222222222",
            "cached.invalid",
            "https://cached.invalid",
            {
                "site_online": False,
                "capture_failure_reason": "DNS resolution failure",
                "redirect_chain": ["https://cached.invalid"],
                "captured_at": "2020-01-01T00:00:00+00:00",
                "cache_hit": True,
            },
            complaint_reference="TN-CACHED",
        )
        report = verify_evidence_vault_integrity(conn)
        self.assertEqual(report["chain_integrity"], "INTACT")
        self.assertFalse(report["tamper_detected"])

    def test_frontend_polling_error_and_rescan_controls_present(self) -> None:
        app_jsx = Path("frontend/src/App.jsx").read_text(encoding="utf-8")
        self.assertIn("failLiveJob(`Polling failed (${pollRes.status}):", app_jsx)
        self.assertIn("failLiveJob(`Polling failed:", app_jsx)
        self.assertIn("Polling / Pipeline Error:", app_jsx)
        self.assertIn("forceRescan: true", app_jsx)
        self.assertIn("Re-scan", app_jsx)
        self.assertNotIn("if (!pollRes.ok) break;", app_jsx)

    def test_frontend_toast_notifications_contract(self) -> None:
        app_jsx = Path("frontend/src/App.jsx").read_text(encoding="utf-8")
        index_css = Path("frontend/src/index.css").read_text(encoding="utf-8")
        self.assertIn("toast-viewport", app_jsx)
        self.assertIn('aria-live="polite"', app_jsx)
        self.assertIn('setTimeout(() => dismissToast(id), 4000)', app_jsx)
        self.assertIn('toastType === "success" || toastType === "info"', app_jsx)
        self.assertIn("detail.ncrp_complaint_id || detail.domain || detail.id", app_jsx)
        self.assertIn("verification saved:", app_jsx)
        self.assertNotIn("setBanner(", app_jsx)
        self.assertIn("z-index: 1200;", index_css)
        self.assertIn("right: 18px;", index_css)
        self.assertIn("bottom: 18px;", index_css)

    def test_dashboard_stats_separates_threat_feed_loaded_from_feed_matched_indicators(self) -> None:
        from unittest.mock import MagicMock
        from backend.app.auth import ROLE_PERMISSIONS, issue_access_token
        from backend.app.security import rate_limiter

        overview_jsx = Path("frontend/src/components/WorkflowOverview.jsx").read_text(encoding="utf-8")
        self.assertNotIn("Blacklisted Indicators", overview_jsx)
        self.assertIn("Threat-feed URLs loaded", overview_jsx)
        self.assertIn("Feed-matched Indicators", overview_jsx)
        self.assertIn("stats.threat_feed_urls_loaded", overview_jsx)
        self.assertIn("stats.feed_matched_indicators", overview_jsx)

        rate_limiter.reset()
        token = issue_access_token({
            "username": "analyst",
            "role": "analyst",
            "officer_id": "TNCCW-TEST",
            "display_name": "Test Analyst",
            "permissions": ROLE_PERMISSIONS["analyst"],
        })
        client = TestClient(app)

        cur_mock = MagicMock()

        def _fake_fetchone():
            sql = " ".join(str(cur_mock.execute.call_args.args[0]).split()) if cur_mock.execute.call_args else ""
            if "FROM blacklist_entries" in sql:
                return {"cnt": 1500, "feed_matched_cnt": 3}
            return {"cnt": 0}

        cur_mock.fetchone.side_effect = _fake_fetchone
        cur_mock.fetchall.return_value = []
        conn_mock = MagicMock()
        conn_mock.cursor.return_value.__enter__.return_value = cur_mock

        with patch("backend.app.security.get_redis_client", return_value=None), patch(
            "backend.app.main.get_db_conn", return_value=conn_mock
        ):
            r = client.get("/api/dashboard/stats", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(r.status_code, 200)
        st = r.json()
        self.assertEqual(st["threat_feed_urls_loaded"], 1500)
        self.assertEqual(st["feed_matched_indicators"], 3)
        self.assertEqual(st["blacklisted_indicators"], 1500)

    def test_notice_reflects_failed_capture_and_includes_complaint_financials(self) -> None:
        import tempfile
        from docx import Document
        from backend.app.legal.doc_generator import (
            LEGAL_OUTPUT_DIR,
            generate_bnss_freeze_draft,
            generate_section_63_bsa_certificate,
            generate_section_79_notice_bundle,
            generate_section_94_bnss_notice,
        )

        record = {
            "ncrp_complaint_id": "NCRP-FAILCAP-77",
            "domain": "offline-lure.invalid",
            "original_url": "https://offline-lure.invalid/kyc",
            "final_url": None,
            "http_status": None,
            "capture_failure_reason": "DNS resolution failure",
            "site_online": False,
            "indicator_type": "domain",
            "raw_narrative": "Paid Rs 24,500 after OTP to scammer77@ybl and A/C 309988776655 IFSC SBIN0004321.",
            "linked_upi_ids": ["scammer77@ybl"],
            "linked_bank_accounts": ["309988776655"],
            "linked_ifsc_codes": ["SBIN0004321"],
            "ai_fraud_type": "Phishing website",
            "final_category": "Phishing website",
            "risk_level": "High",
            "website_risk_pct": 12.0,
            "payment_risk_pct": 0.0,
            "complaint_risk_pct": 70.0,
            "website_red_flags": [
                {"rule_id": "DOM_03", "label": "Look-alike or lure domain", "officer_confirmed": True, "evidence": ["domain=offline-lure.invalid"]},
            ],
            "complaint_red_flags": [
                {"rule_id": "CMP_01", "label": "Financial loss reported", "officer_confirmed": None, "evidence": ["reported_amount=Rs 24,500"]},
            ],
            "verified_by": "TNCCW-IO-01",
            "nodal_approved_by": "DIG-TN",
        }
        with tempfile.TemporaryDirectory() as tmp:
            with patch("backend.app.legal.doc_generator.LEGAL_OUTPUT_DIR", Path(tmp)):
                bundle = generate_section_79_notice_bundle(record)
                s63 = generate_section_63_bsa_certificate(record)
                bnss = generate_bnss_freeze_draft(record)
                s94 = generate_section_94_bnss_notice(record)

                for p_path in (bundle["docx_path"], s63, bnss, s94):
                    text = "\n".join(p.text for p in Document(p_path).paragraphs)
                    low = text.lower()
                    self.assertNotIn("technical verification confirms", low)
                    self.assertNotIn("technical inspection confirms", low)
                    self.assertIn("not verified", low)
                    self.assertIn("24,500", text)
                    self.assertIn("scammer77@ybl", text)
                    self.assertIn("309988776655", text)

                s79_text = "\n".join(p.text for p in Document(bundle["docx_path"]).paragraphs)
                self.assertIn("COMPLAINT-REPORTED", s79_text)

    def test_overall_risk_uses_complaint_and_feed_without_feed_only_fp(self) -> None:
        from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules

        rules = load_rules()
        # 1. Money lost + OTP shared + feed match -> must NOT be "Low" (must be High/Critical) and explain why
        combo = evaluate_dual_risk_in_memory(
            domain="shared-lure.pages.dev",
            narrative="Entered OTP on fake KYC link and lost Rs 18,500 to mule@okaxis.",
            correlation_status="New",
            blacklist_status="Reported",
            is_lookalike=False,
            zone_b={
                "site_online": False,
                "original_url": "https://shared-lure.pages.dev/kyc",
                "capture_failure_reason": "DNS resolution failure",
                "detected_elements": {},
                "decoded_qr_payloads": [],
                "domain_intel": {},
            },
            rules=rules,
            use_llm=False,
        )
        self.assertIn(combo["risk_level"], ("High", "Critical"))
        self.assertFalse(combo["blacklist_only_match"])
        self.assertTrue(combo["score_explanation"]["feed_corroborated"])
        self.assertIn("threat-feed match", combo["score_explanation"]["overall_formula"].lower())
        self.assertIn("CMP_01", combo["score_explanation"]["overall_formula"])
        self.assertIn("CMP_02", combo["score_explanation"]["overall_formula"])

        # 2. Threat-feed match ALONE without money lost, OTP, or page/payment flags -> must stay "Low"
        feed_only = evaluate_dual_risk_in_memory(
            domain="neutral-feed-only.example",
            narrative="Citizen submitted URL https://neutral-feed-only.example/x for check.",
            correlation_status="New",
            blacklist_status="Confirmed Blacklisted",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "http_status": 200,
                "original_url": "https://neutral-feed-only.example/x",
                "final_url": "https://neutral-feed-only.example/x",
                "page_title": "Static Page",
                "visible_text": "Hello world.",
                "detected_elements": {"login_form": False, "suspicious_claims": False, "payment_page": False},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": 1500},
            },
            rules=rules,
            use_llm=False,
        )
        self.assertEqual(feed_only["risk_level"], "Low")
        self.assertTrue(feed_only["blacklist_only_match"])
        self.assertIn("alone cannot prove fraud", feed_only["score_explanation"]["overall_formula"])

    def test_non_website_phone_upi_telegram_crypto_cases_scored_and_queued(self) -> None:
        from backend.app import main as main_mod
        from backend.app.agents.workflow import run_complaint_only_investigation

        inserted = []

        class _NWCur:
            def __init__(self):
                self._one = None
                self._many = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=()):
                s = " ".join(str(sql).split())
                if "FROM indicators WHERE id = %s" in s:
                    self._one = {"complaint_id": "comp-nw-1", "normalized_value": "fraud@okaxis"}
                elif "INSERT INTO risk_assessments" in s:
                    self._one = {"id": f"nw-assm-{len(inserted)+1}"}
                    inserted.append((s, params))
                else:
                    self._one = None
                    self._many = []

            def fetchone(self):
                return self._one

            def fetchall(self):
                return list(self._many)

        class _NWConn:
            def cursor(self):
                return _NWCur()

        conn = _NWConn()
        res_upi = run_complaint_only_investigation(
            conn,
            indicator_id="ind-nw-upi",
            complaint_id="comp-nw-1",
            ncrp_complaint_id="TN-NW-UPI-01",
            indicator_type="upi_id",
            target_value="fraud@okaxis",
            narrative="Caller 94441 11223 asked for OTP during screen share and debited Rs 22,000 into fraud@okaxis.",
            correlation_status="New",
        )
        self.assertTrue(res_upi["non_website_case"])
        self.assertGreaterEqual(res_upi["complaint_risk_pct"], 50.0)
        self.assertIn(res_upi["risk_level"], ("High", "Critical"))
        self.assertEqual(res_upi["website_risk_pct"], 0.0)

        res_btc = run_complaint_only_investigation(
            conn,
            indicator_id="ind-nw-btc",
            complaint_id="comp-nw-2",
            ncrp_complaint_id="TN-NW-BTC-02",
            indicator_type="crypto_wallet",
            target_value="bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            narrative="Telegram admin @crypto_vip_mentor defrauded Rs 1,20,000 worth BTC sent to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh.",
            correlation_status="New",
        )
        self.assertGreaterEqual(res_btc["complaint_risk_pct"], 50.0)
        self.assertIn(res_btc["risk_level"], ("High", "Critical"))
        self.assertEqual(len(inserted), 2)

    def test_step4_benign_fp_reduction_and_multilingual_fraud_recall(self) -> None:
        from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules, score_complaint_risk

        rules = load_rules()
        # Benign delivery delay, government downtime query, and Tamil OTP awareness must stay Low (0%)
        benign_cases = [
            (
                "razorpay.com",
                "Paid merchant order via official https://razorpay.com gateway; item delivery delayed by 3 days, requesting courier follow-up.",
                {"domain_age_days": 3000},
                {"visible_text": "Razorpay Checkout Support helpline 18001234567"},
            ),
            (
                "tnesevai.tn.gov.in",
                "Submitted income certificate application on https://www.tnesevai.tn.gov.in; checking portal downtime status.",
                {"domain_age_days": 2000},
                {"visible_text": "Government of Tamil Nadu e-Sevai helpdesk 18004251333"},
            ),
            (
                "rbi.org.in",
                "விழிப்புணர்வு: எந்த வங்கியும் OTP அல்லது PIN கேட்காது. https://rbi.org.in வழிகாட்டுதலை படிக்கவும்.",
                {"domain_age_days": 4000},
                {"visible_text": "Reserve Bank of India Public Awareness"},
            ),
        ]
        for dom, narr, intel, zb_extra in benign_cases:
            res = evaluate_dual_risk_in_memory(
                domain=dom,
                narrative=narr,
                correlation_status="New",
                blacklist_status="Not Found",
                is_lookalike=False,
                zone_b={
                    "site_online": True,
                    "http_status": 200,
                    "original_url": f"https://{dom}",
                    "final_url": f"https://{dom}",
                    "domain_intel": intel,
                    "detected_elements": {},
                    "decoded_qr_payloads": [],
                    **zb_extra,
                },
                rules=rules,
                use_llm=False,
            )
            self.assertEqual(res["complaint_risk_pct"], 0.0, msg=f"Unexpected complaint risk on benign {dom}: {res['complaint_red_flags']}")
            self.assertEqual(res["risk_level"], "Low", msg=f"Unexpected risk level on benign {dom}: {res['score_explanation']}")

        # Real unseen fraud patterns (BEC draining, Tanglish pochu, Tamil debit, loan APK fee) must score >= 50% (High+)
        fraud_narratives = [
            "WhatsApp wa.me/919888777666 impersonated our director and sent urgent vendor invoice draining Rs 85000.",
            "Bro WhatsApp +91 90031 22334 part time YouTube task nu solli Rs 12000 pochu.",
            "உங்கள் வங்கி கணக்கு முடக்கப்பட்டது. OTP பதிவிட்டதும் ரூ 32000 கழிந்தது.",
            "Instant loan APK demanded Rs 3500 processing fee to quickcash99@okicici.",
        ]
        for narr in fraud_narratives:
            cr = score_complaint_risk(narr, rules=rules)
            self.assertGreaterEqual(cr["complaint_risk_pct"], 50.0, msg=f"Recall miss on: {narr} -> {cr}")

        # Inflected English stems & Tanglish loss stems must match cleanly, while bare login_form + feed-only must stay Low
        inflected = [
            "Caller blackmailed Rs 35,000 using morphed images sent to threat99@axl.",
            "Officer impersonator demanded Rs 14,500 customs handling fee via fee@okicici.",
            "Hotel task deposit Rs 36,000 kattinen appo account block pannitanga.",
        ]
        for narr in inflected:
            cr = score_complaint_risk(narr, rules=rules)
            self.assertGreaterEqual(cr["complaint_risk_pct"], 50.0, msg=f"Inflection recall miss on: {narr} -> {cr}")

        from backend.app.scoring.risk_engine import compute_overall_risk
        feed_only_login = compute_overall_risk(
            website_risk_pct=0.0,
            payment_risk_pct=0.0,
            complaint_risk_pct=0.0,
            blacklist_status="Reported",
            web_confirmed_flags=[{"rule_id": "COR_01", "weight": 25.0}],
            pay_confirmed_flags=[],
            complaint_red_flags=[],
            is_benign=False,
            is_established_clean=False,
            is_lookalike=False,
            elems={"login_form": True},
            thresholds=rules["thresholds"],
        )
        self.assertEqual(feed_only_login["risk_level"], "Low")
        self.assertTrue(feed_only_login["blacklist_only_match"])

    def test_approve_takedown_and_generate_legal_use_identical_notice_data(self) -> None:
        import tempfile
        from unittest.mock import MagicMock
        from docx import Document
        from backend.app.auth import ROLE_PERMISSIONS, issue_access_token
        from backend.app.legal import doc_generator
        from backend.app.security import rate_limiter

        rate_limiter.reset()
        nodal_token = issue_access_token({
            "username": "nodal",
            "role": "nodal_officer",
            "officer_id": "TNCCW-NODAL-TEST",
            "display_name": "Test Nodal Officer",
            "permissions": ROLE_PERMISSIONS["nodal_officer"],
        })
        client = TestClient(app)

        assessment_uuid = "11111111-2222-3333-4444-555555555555"
        complaint_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        base_row = {
            "id": assessment_uuid,
            "complaint_uuid": complaint_uuid,
            "ncrp_complaint_id": "NCRP-APPROVE-NOTICE-01",
            "raw_narrative": "Fake challan portal took Rs 48,500 after OTP to echallan99@ybl and A/C 441122334455 IFSC HDFC0001234.",
            "indicator_type": "domain",
            "domain": "challan-notice-test.invalid",
            "original_url": "https://challan-notice-test.invalid",
            "final_url": None,
            "http_status": None,
            "capture_failure_reason": "DNS resolution failure",
            "domain_intel": {"ip": "Unknown"},
            "evidence_source": "sandboxed_playwright_zone_b",
            "complaint_reference": "NCRP-APPROVE-NOTICE-01",
            "payment_findings": {},
            "manifest": {},
            "manifest_sha256": "abc123",
            "screenshot_sha256": None,
            "html_sha256": None,
            "prev_record_hash": "0" * 64,
            "record_hash": "f" * 64,
            "captured_at": "2026-12-25T08:00:00Z",
            "website_risk_pct": 12.0,
            "payment_risk_pct": 0.0,
            "risk_level": "Critical",
            "ai_website_type": "Fake government website",
            "ai_fraud_type": "Phishing website",
            "ai_confidence": 0.91,
            "officer_verification_status": "Confirmed",
            "officer_final_category": "Phishing website",
            "verified_by": "TNCCW-ANALYST",
            "verified_at": "2026-12-25T08:05:00Z",
            "nodal_approval_status": "Approved",
            "nodal_approved_by": "TNCCW-NODAL-TEST",
            "nodal_approved_at": "2026-12-25T08:06:00Z",
            "nodal_remarks": "Approved notice check",
            "payment_modes": ["UPI", "IMPS/NEFT/RTGS"],
            "payment_gateway": "Not Identified",
            "evidence_id": "22222222-3333-4444-5555-666666666666",
            "agent_trace": [
                {
                    "step": 4,
                    "agent": "LegalDraftingAgent",
                    "details": {
                        "overall_pct": 85.0,
                        "complaint_risk_pct": 85.0,
                        "complaint_risk_level": "Critical",
                        "complaint_red_flags": [
                            {"rule_id": "CMP_01", "label": "Financial loss", "officer_confirmed": None, "evidence": ["reported_amount=Rs 48,500"]}
                        ],
                        "score_explanation": {"overall_pct": 85.0, "overall_formula": "Overall Critical (85.0%)"},
                    },
                }
            ],
            "website_red_flags": [],
            "payment_red_flags": [],
            "evidence_attachments": [],
        }
        linked_inds = [
            {"indicator_type": "upi_id", "normalized_value": "echallan99@ybl"},
            {"indicator_type": "bank_acc", "normalized_value": "441122334455"},
            {"indicator_type": "ifsc", "normalized_value": "HDFC0001234"},
        ]

        cur_mock = MagicMock()

        def _fake_fetchone():
            return dict(base_row)

        def _fake_fetchall():
            return [dict(x) for x in linked_inds]

        cur_mock.fetchone.side_effect = _fake_fetchone
        cur_mock.fetchall.side_effect = _fake_fetchall
        conn_mock = MagicMock()
        conn_mock.cursor.return_value.__enter__.return_value = cur_mock

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(doc_generator, "LEGAL_OUTPUT_DIR", Path(tmpdir)), patch(
                "backend.app.security.get_redis_client", return_value=None
            ), patch("backend.app.main.get_db_conn", return_value=conn_mock):
                r_app = client.post(
                    f"/api/assessments/{assessment_uuid}/approve-takedown",
                    headers={"Authorization": f"Bearer {nodal_token}"},
                    json={"decision": "Approved", "remarks": "Approved notice check"},
                )
                self.assertEqual(r_app.status_code, 200, msg=r_app.text)
                app_docx = Path(r_app.json()["section_79_3b_notice"])
                app_txt = "\n".join(p.text for p in Document(str(app_docx)).paragraphs)

                r_gen = client.post(
                    f"/api/assessments/{assessment_uuid}/generate-legal",
                    headers={"Authorization": f"Bearer {nodal_token}"},
                )
                self.assertEqual(r_gen.status_code, 200, msg=r_gen.text)
                gen_docx = Path(r_gen.json()["generated_documents"]["section_79_3b_notice"])
                gen_txt = "\n".join(p.text for p in Document(str(gen_docx)).paragraphs)

        for label, txt in (("approve-takedown", app_txt), ("generate-legal", gen_txt)):
            self.assertNotIn("Not specified in complaint", txt, msg=f"{label} omitted complaint amount")
            self.assertNotIn("Complaint Risk: 0%", txt, msg=f"{label} showed 0% Complaint Risk")
            self.assertIn("48,500", txt, msg=f"{label} missing amount lost")
            self.assertIn("echallan99@ybl", txt, msg=f"{label} missing UPI")
            self.assertIn("441122334455", txt, msg=f"{label} missing bank account")
            self.assertIn("Complaint Risk: 85.0%", txt, msg=f"{label} missing exact Complaint Risk 85.0%")
            self.assertIn("Critical (85.0%)", txt, msg=f"{label} missing Critical (85.0%)")

    def test_structural_transfer_threat_deception_ollama_and_normal_bills(self) -> None:
        from backend.app.agents.local_ai import assess_complaint_semantics_with_ollama
        from backend.app.scoring.risk_engine import load_rules, score_complaint_risk

        rules = load_rules()
        # Rules fallback (Ollama OFF): Tanglish digital arrest + matrimony gift scam score >= 50% (High+)
        tanglish_arrest = score_complaint_risk(
            "Nanba CBI officer nu WhatsApp video call panni digital arrest panrom case settle panna Rs 85,000 anupinen.",
            rules=rules,
            use_llm=False,
        )
        self.assertGreaterEqual(tanglish_arrest["complaint_risk_pct"], 50.0, msg=tanglish_arrest)
        self.assertIn(tanglish_arrest["complaint_risk_level"], ("High", "Critical"))

        matrimony_gift = score_complaint_risk(
            "Met a groom on matrimony profile who claimed he shipped an expensive gold gift parcel from UK; customs clearance agent asked Rs 42,000 fee which I transferred, then both stopped replying.",
            rules=rules,
            use_llm=False,
        )
        self.assertGreaterEqual(matrimony_gift["complaint_risk_pct"], 50.0, msg=matrimony_gift)
        self.assertIn(matrimony_gift["complaint_risk_level"], ("High", "Critical"))

        # Normal bill payments must stay Low (0%) under both Ollama OFF and Ollama ON
        normal_bills = [
            "Paid Rs 1,850 electricity utility bill on official TNEB portal and downloaded receipt.",
            "Cleared hospital diagnostic lab bill of Rs 3,400 via verified counter POS receipt.",
            "Paid Rs 999 monthly broadband invoice cleanly through bank netbanking and got confirmation.",
            "Transferred Rs 1,500 monthly rent share to roommate@oksbi cleanly with confirmation.",
        ]
        for bill in normal_bills:
            cr_off = score_complaint_risk(bill, rules=rules, use_llm=False)
            self.assertEqual(cr_off["complaint_risk_level"], "Low", msg=f"FP on normal bill: {bill} -> {cr_off}")
            self.assertEqual(cr_off["complaint_risk_pct"], 0.0, msg=f"Non-zero score on normal bill: {bill} -> {cr_off}")

        # Local Ollama grounded semantic path (use_llm=True) + hallucination rejection guard
        colloquial_text = "Unfamiliar caller via matrimony persuaded my father to send Rs 55,000 for urgent diplomatic bag release and then vanished."
        mocked_grounded = {
            "money_sent_or_lost": True,
            "amount_or_transfer_quote": "send Rs 55,000",
            "threat_coercion_or_deception": True,
            "context_quote": "urgent diplomatic bag release and then vanished",
            "benign_routine_transaction_or_advisory": False,
            "suggested_fraud_category": "Fake matrimony/dating scam website",
            "confidence": 0.9,
            "summary": "Victim transferred Rs 55,000 under matrimony parcel deception.",
        }
        with patch("backend.app.agents.local_ai._post_ollama_chat_with_retry", return_value=mocked_grounded):
            cr_on = score_complaint_risk(colloquial_text, rules=rules, use_llm=True)
            self.assertTrue(cr_on["ai_complaint_used"])
            self.assertGreaterEqual(cr_on["complaint_risk_pct"], 50.0)

        # Ungrounded hallucinated quotes from Ollama must be dropped
        hallucinated = {
            "money_sent_or_lost": True,
            "amount_or_transfer_quote": "stolen Rs 9,99,999 bitcoins",
            "threat_coercion_or_deception": True,
            "context_quote": "kidnapped by hackers",
            "benign_routine_transaction_or_advisory": False,
            "suggested_fraud_category": "Other cyber-fraud website",
            "confidence": 0.9,
            "summary": "Invented",
        }
        with patch("backend.app.agents.local_ai._post_ollama_chat_with_retry", return_value=hallucinated):
            sem = assess_complaint_semantics_with_ollama("Checked weather update on portal today.")
            self.assertFalse(sem["money_sent_or_lost"])
            self.assertFalse(sem["threat_coercion_or_deception"])

    def test_risk_level_names_match_thresholds_everywhere(self) -> None:
        from backend.app.scoring.risk_engine import _level_from_pct, compute_overall_risk, evaluate_dual_risk_in_memory, load_rules

        cfg = load_rules()
        thr = cfg["thresholds"]
        # Canonical boundaries: <25 Low, 25-49.99 Medium, 50-74.99 High, >=75 Critical
        for pct, expected in (
            (0.0, "Low"),
            (24.99, "Low"),
            (25.0, "Medium"),
            (49.99, "Medium"),
            (50.0, "High"),
            (74.99, "High"),
            (75.0, "Critical"),
            (100.0, "Critical"),
        ):
            self.assertEqual(_level_from_pct(pct, thr), expected)

        # Feed-only cap must keep BOTH risk_level='Low' AND overall_pct < 25.0
        bl_cap = compute_overall_risk(
            website_risk_pct=30.0,
            payment_risk_pct=0.0,
            complaint_risk_pct=0.0,
            blacklist_status="Reported",
            web_confirmed_flags=[{"rule_id": "COR_01", "weight": 30.0}],
            pay_confirmed_flags=[],
            complaint_red_flags=[],
            is_benign=False,
            is_established_clean=False,
            is_lookalike=False,
            elems={},
            thresholds=thr,
        )
        self.assertEqual(bl_cap["risk_level"], "Low")
        self.assertLess(bl_cap["overall_pct"], float(thr["low_max"]))

        # Fake gov + APK compound escalation must elevate BOTH risk_level ('High') AND overall_pct (>= 50.0)
        res = evaluate_dual_risk_in_memory(
            domain="gov-apk-escalation.ddns.net",
            narrative="Checked official website notice link.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://gov-apk-escalation.ddns.net",
                "final_url": "https://gov-apk-escalation.ddns.net/",
                "page_title": "National Informatics Centre Parivahan",
                "visible_text": "National Informatics Centre e-Challan. Download APK now.",
                "detected_elements": {"login_form": False, "payment_page": False, "suspicious_claims": True},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": None},
            },
            rules=cfg,
            use_llm=False,
        )
        ov_pct = res["score_explanation"]["overall_pct"]
        self.assertEqual(res["risk_level"], _level_from_pct(ov_pct, thr))
        self.assertEqual(res["risk_level"], "High")
        self.assertGreaterEqual(ov_pct, float(thr["medium_max"]))

    def test_zero_indicator_complaint_still_scored_and_queued_without_inflating_ioc_count(self) -> None:
        from unittest.mock import MagicMock
        from backend.app import main as main_mod

        cur_mock = MagicMock()
        comp_row = {
            "complaint_id": "comp-z-1",
            "ncrp_complaint_id": "TN-ZERO-IOC-01",
            "raw_narrative": "Met a doctor on matrimony site who sent gold gift parcel; customs asked Rs 46,000 fee which I transferred, then stopped replying.",
        }
        cur_mock.fetchall.side_effect = [
            [],         # domains
            [],         # existing_assessments
            [],         # non_web_rows
            [comp_row], # narrative_only_rows
        ]
        cur_mock.fetchone.return_value = {"id": "ind-z-1"}
        conn_mock = MagicMock()
        conn_mock.cursor.return_value.__enter__.return_value = cur_mock

        fake_nw_res = {
            "assessment_id": "ass-z-1",
            "domain": "TN-ZERO-IOC-01",
            "risk_level": "High",
            "website_risk_pct": 0.0,
            "payment_risk_pct": 0.0,
            "complaint_risk_pct": 65.0,
            "non_website_case": True,
        }
        with patch("backend.app.main.get_db_conn", return_value=conn_mock), patch(
            "backend.app.main.run_complaint_only_investigation", return_value=fake_nw_res
        ) as run_nw, patch("backend.app.main.analyze_transaction_graph"):
            res = main_mod._execute_agentic_pipeline(
                force_rescan=False,
                complaint_ids=["TN-ZERO-IOC-01"],
                use_llm=False,
            )

        self.assertEqual(res["domains_evaluated"], 1)
        run_nw.assert_called_once()
        self.assertEqual(run_nw.call_args.kwargs["indicator_type"], "complaint_report")
        sql_list_complaints = Path("backend/app/main.py").read_text(encoding="utf-8")
        self.assertIn("i.indicator_type != 'complaint_report'", sql_list_complaints)


if __name__ == "__main__":
    unittest.main()
