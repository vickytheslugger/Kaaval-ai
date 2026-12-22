import json
import os
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx

from backend.app.agents import correlator, extractor, local_ai
from backend.app.agents.workflow import run_agentic_investigation
from backend.app.graph.fraud_ring import build_fraud_ring_graph
from backend.app.intelligence.threat_intel import (
    lookup_threat_intelligence,
    sync_configured_threat_feeds,
)
from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules


class _MockIntelDB:
    def __init__(self):
        self.blacklist_rows = []
        self.indicator_rows = []
        self.url_rows = []
        self.evidence_rows = []
        self.complaints = [{"id": "c1", "ncrp_complaint_id": "NCRP-01", "source_file": "a.csv"}]
        self.transactions = []
        self.monitor_snapshots = []

    def cursor(self):
        return _MockIntelCursor(self)

    def commit(self):
        pass

    def close(self):
        pass


class _MockIntelCursor:
    def __init__(self, db: _MockIntelDB):
        self.db = db
        self._one = None
        self._all = []

    def execute(self, sql, params=None):
        s = " ".join(str(sql).split())
        params = params or ()
        self._one = None
        self._all = []

        if "FROM blacklist_entries" in s and "ANY(%s)" in s:
            cands = {c.lower() for c in params[0]}
            self._all = [r for r in self.db.blacklist_rows if r["indicator_value"].lower() in cands]
        elif "SELECT id FROM blacklist_entries" in s:
            val, src = params[0].lower(), params[1]
            self._one = next((r for r in self.db.blacklist_rows if r["indicator_value"].lower() == val and r["source_name"] == src), None)
        elif "INSERT INTO blacklist_entries" in s:
            self.db.blacklist_rows.append({
                "id": f"bl-{len(self.db.blacklist_rows) + 1}",
                "indicator_value": params[0],
                "status": params[1],
                "source_name": params[2],
                "source_reliability": params[3],
                "reason_category": params[4],
                "record_reference": params[5],
                "retrieved_at": params[6],
                "listed_at": params[6],
                "related_case_ids": [],
            })
        elif "COUNT(*) AS hit_count FROM indicators" in s:
            itype, val = params[0], params[1].lower()
            cnt = sum(1 for r in self.db.indicator_rows if r["indicator_type"] == itype and r["norm_val"].lower() == val)
            self._one = {"hit_count": cnt}
        elif "SELECT DISTINCT c.ncrp_complaint_id FROM indicators" in s:
            itype, val = params[0], params[1].lower()
            self._all = [{"ncrp_complaint_id": r["ncrp_complaint_id"]} for r in self.db.indicator_rows if r["indicator_type"] == itype and r["norm_val"].lower() == val]
        elif "WHERE i.indicator_type = 'url'" in s:
            self._all = list(self.db.url_rows)
        elif "FROM evidence_vault e" in s and "ORDER BY LOWER(i.normalized_value)" in s:
            self._all = list(self.db.evidence_rows)
        elif "FROM complaints" in s and "ORDER BY ingested_at" in s:
            self._all = list(self.db.complaints)
        elif "SELECT c.ncrp_complaint_id, i.id AS indicator_id, i.indicator_type" in s:
            self._all = list(self.db.indicator_rows)
        elif "FROM transactions t" in s:
            self._all = list(self.db.transactions)
        elif "INSERT INTO evidence_vault" in s:
            self._one = {"id": "ev-999"}
        elif "SELECT record_hash FROM evidence_vault" in s:
            self._one = None
        elif "INSERT INTO risk_assessments" in s:
            self._one = {"id": "ra-999"}
        elif "INSERT INTO domain_monitor_snapshots" in s:
            self._one = {"id": "snap-999"}
        elif "SELECT COUNT(DISTINCT" in s:
            self._one = {"cnt": 0, "linked_complaints": 0}
        elif "SELECT EXISTS" in s:
            self._one = {"has_prior_action": False, "has_td": False}
        elif "SELECT complaint_id, normalized_value FROM indicators" in s:
            self._one = None

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._all

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestIntelCorrelationAndLocalAI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_rules(Path("config/rules.yaml"))

    # --- A. Domain Intelligence ---
    def test_a1_collector_domain_intel_includes_full_fields_and_non_fabricated_history(self) -> None:
        collector_src = Path("sandbox-worker/collector.py").read_text(encoding="utf-8")
        for expected_field in (
            '"dns_records"',
            '"dns_aaaa"',
            '"dns_txt"',
            '"dns_cname"',
            '"resolved_ips"',
            '"hosting_organisation"',
            '"domain_statuses"',
            '"abuse_contact"',
            '"ssl_valid_from"',
            '"ssl_sha256_fingerprint"',
            '"ssl_is_valid"',
            '"historical_dns"',
        ):
            self.assertIn(expected_field, collector_src)
        # Historical DNS defaults to unavailable when no authorised PDNS env is configured
        self.assertIn('{"available": False, "source": None, "records": []}', collector_src)

    # --- B. Threat Intelligence ---
    def test_b1_threat_intel_provenance_5_statuses_and_feed_sync(self) -> None:
        db = _MockIntelDB()
        now = datetime.now(timezone.utc)
        db.blacklist_rows = [
            {
                "id": "uuid-1",
                "indicator_value": "bad-phish.xyz",
                "status": "Confirmed Blacklisted",
                "source_name": "TN_Police_Internal_Blocklist",
                "source_reliability": 1.0,
                "reason_category": "Banking Phishing",
                "related_case_ids": ["NCRP-101"],
                "record_reference": "tn_internal:case_101",
                "retrieved_at": now.isoformat(),
                "listed_at": now,
            },
            {
                "id": "uuid-2",
                "indicator_value": "reported-only.shop",
                "status": "Reported",
                "source_name": "URLhaus",
                "source_reliability": 0.90,
                "reason_category": "Malware Distribution",
                "related_case_ids": [],
                "record_reference": "https://urlhaus.abuse.ch/url/123",
                "retrieved_at": now.isoformat(),
                "listed_at": now,
            },
            {
                "id": "uuid-3",
                "indicator_value": "suspect-feed.top",
                "status": "Suspected",
                "source_name": "OpenPhish",
                "source_reliability": 0.85,
                "reason_category": "Automated Phishing Feed",
                "related_case_ids": [],
                "record_reference": "openphish#L42",
                "retrieved_at": now.isoformat(),
                "listed_at": now,
            },
        ]

        for val, exp_status, exp_src in (
            ("https://bad-phish.xyz/login", "Confirmed Blacklisted", "TN_Police_Internal_Blocklist"),
            ("reported-only.shop", "Reported", "URLhaus"),
            ("suspect-feed.top", "Suspected", "OpenPhish"),
            ("clean-unknown.example", "Not Found", None),
        ):
            res = lookup_threat_intelligence(db, val, indicator_type="domain", rules_override=self.rules)
            self.assertEqual(res["status"], exp_status)
            self.assertTrue(res["requires_corroboration"])
            if exp_src:
                pm = res["primary_match"]
                self.assertEqual(pm["source_name"], exp_src)
                self.assertTrue(pm["retrieved_at"])
                self.assertTrue(pm["reason_category"])
                self.assertIsNotNone(pm["source_reliability"])
                self.assertTrue(pm["relevant_indicator"])
                self.assertTrue(pm["record_reference"])

        # DB failure must yield 'Unknown' rather than 'Not Found' or 'Confirmed Blacklisted'
        broken_conn = MagicMock()
        broken_conn.cursor.side_effect = RuntimeError("DB offline")
        err_res = lookup_threat_intelligence(broken_conn, "any.example", rules_override=self.rules)
        self.assertEqual(err_res["status"], "Unknown")

        # Sync configurable feed via mocked fetcher
        custom_rules = {
            "threat_feeds": [
                {
                    "name": "OpenPhish",
                    "enabled": True,
                    "reliability": 0.85,
                    "url": "https://mock-feed.local/feed.txt",
                    "default_status": "Suspected",
                    "reason_category": "Automated Phishing Feed",
                }
            ]
        }
        sync_res = sync_configured_threat_feeds(
            db,
            rules_override=custom_rules,
            fetcher=lambda _: "https://synced-phish.xyz/auth\n# comment\nhttps://synced-phish-2.top/pay\n",
        )
        self.assertEqual(sync_res["total_inserted"], 2)
        synced = lookup_threat_intelligence(db, "https://synced-phish.xyz/auth", indicator_type="url", rules_override=custom_rules)
        self.assertEqual(synced["status"], "Suspected")
        self.assertEqual(synced["primary_match"]["record_reference"], "https://mock-feed.local/feed.txt#L1")
        # Full-URL feeds must NEVER blacklist another path or the bare shared host
        self.assertEqual(lookup_threat_intelligence(db, "synced-phish.xyz", indicator_type="domain", rules_override=custom_rules)["status"], "Not Found")
        self.assertEqual(lookup_threat_intelligence(db, "https://synced-phish.xyz/clean", indicator_type="url", rules_override=custom_rules)["status"], "Not Found")

    def test_b3_official_feeds_full_url_matching_json_csv_unconfigured_and_status(self) -> None:
        import os
        from backend.app.intelligence.threat_intel import (
            _parse_feed_entries,
            list_threat_feed_statuses,
            normalize_url_for_blacklist,
        )

        # 1. URL parsing handles official URLhaus JSON, PhishTank CSV, and OpenPhish plaintext with full URLs
        uh_entries = _parse_feed_entries(
            {"name": "URLhaus", "reason_category": "Malware/Phishing URL Feed"},
            '{"query_status":"ok","urls":[{"id":99,"url":"https://shared.workers.dev/drop/payload.exe","urlhaus_reference":"https://urlhaus.abuse.ch/url/99/","threat":"malware_download"}]}',
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
        )
        self.assertEqual(len(uh_entries), 1)
        self.assertEqual(uh_entries[0][0], "https://shared.workers.dev/drop/payload.exe")
        self.assertEqual(uh_entries[0][1], "https://urlhaus.abuse.ch/url/99/")
        self.assertIn("malware_download", uh_entries[0][2])

        pt_csv = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n12345,http://Bad.Example/Portal/Login?x=1,https://phishtank.org/phish_detail.php?phish_id=12345,2026-12-22T00:00:00+00:00,yes,2026-12-22T00:05:00+00:00,yes,Other\n"
        pt_entries = _parse_feed_entries(
            {"name": "PhishTank", "reason_category": "Community Phishing Feed"},
            pt_csv,
            "https://data.phishtank.com/data/online-valid.csv",
        )
        self.assertEqual(pt_entries[0][0], "http://bad.example/Portal/Login?x=1")
        self.assertEqual(pt_entries[0][1], "https://phishtank.org/phish_detail.php?phish_id=12345")

        # 2. Live sync handles unconfigured URLhaus key + PhishTank HTTP 429 + OpenPhish 200 cleanly without leaking keys
        db = _MockIntelDB()
        with patch.dict(os.environ, {"URLHAUS_AUTH_KEY": "", "PHISHTANK_APP_KEY": ""}, clear=False), \
             patch("backend.app.intelligence.threat_intel.httpx.Client") as mock_http_cls:
            def fake_get(url, headers=None):
                resp = MagicMock()
                if "openphish" in url:
                    resp.status_code = 200
                    resp.text = "https://shared-free-host.pages.dev/phish-bank\n"
                    resp.raise_for_status = lambda: None
                    return resp
                if "phishtank" in url:
                    resp.status_code = 429
                    resp.text = "You have exceeded the request rate limit"
                    return resp
                raise AssertionError(f"Unconfigured feed should not be requested: {url}")

            mock_http_cls.return_value.__enter__.return_value.get.side_effect = fake_get
            sync_res = sync_configured_threat_feeds(db, rules_override=self.rules)

        self.assertEqual(sync_res["total_inserted"], 1)
        self.assertEqual([u["source_name"] for u in sync_res["unconfigured_feeds"]], ["URLhaus"])
        self.assertEqual([e["source_name"] for e in sync_res["errors"]], ["PhishTank"])
        self.assertIn("429", sync_res["errors"][0]["error"])

        # Shared host protection: /phish-bank matches, /legit-site and bare shared host do NOT match
        self.assertEqual(
            lookup_threat_intelligence(db, "https://shared-free-host.pages.dev/phish-bank", indicator_type="url", rules_override=self.rules)["status"],
            "Suspected",
        )
        self.assertEqual(
            lookup_threat_intelligence(db, "https://shared-free-host.pages.dev/legit-site", indicator_type="url", rules_override=self.rules)["status"],
            "Not Found",
        )
        self.assertEqual(
            lookup_threat_intelligence(db, "shared-free-host.pages.dev", indicator_type="domain", rules_override=self.rules)["status"],
            "Not Found",
        )

        # list_threat_feed_statuses surfaces unconfigured state clearly
        with patch.dict(os.environ, {"URLHAUS_AUTH_KEY": ""}, clear=False):
            statuses = {f["name"]: f for f in list_threat_feed_statuses(db, rules_override=self.rules)}
        self.assertEqual(statuses["URLhaus"]["status"], "unconfigured")
        self.assertEqual(statuses["TN_Police_Internal_Blocklist"]["status"], "local_only")
        self.assertEqual(normalize_url_for_blacklist("HTTPS://Example.COM:443#frag"), "https://example.com/")

    def test_b2_blacklist_match_alone_never_establishes_fraud(self) -> None:
        clean_site = {
            "site_online": True,
            "original_url": "https://neutral-portal.org/about",
            "final_url": "https://neutral-portal.org/about",
            "page_title": "Community Portal",
            "visible_text": "Welcome to our community notice board.",
            "detected_elements": {"login_form": False, "payment_page": False, "suspicious_claims": False},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 400, "ssl_issuer": "DigiCert"},
        }
        res = evaluate_dual_risk_in_memory(
            domain="neutral-portal.org",
            narrative="Checked the website.",
            correlation_status="Blacklisted",
            blacklist_status="Confirmed Blacklisted",
            is_lookalike=False,
            zone_b=clean_site,
            rules=self.rules,
        )
        self.assertTrue(res["blacklist_only_match"])
        self.assertEqual(res["risk_level"], "Low")
        self.assertEqual(res["action_recommended"], "Verify")
        self.assertEqual(res["ai_fraud_type"], "Suspicious website - category undetermined")
        self.assertEqual(res["ai_uncertainty"], "high")

    # --- C. Correlation ---
    def test_c1_lookalike_tld_typo_homoglyph_and_similar_urls(self) -> None:
        # TLD variation
        tld_res = correlator.check_typosquat("zerodha.xyz")
        self.assertTrue(tld_res["is_lookalike"])
        self.assertEqual(tld_res["match_type"], "tld_variation")

        # Homoglyph substitution (1 -> l, 0 -> o)
        homo_res = correlator.check_typosquat("on1inesbi.sbi")
        self.assertTrue(homo_res["is_lookalike"])
        self.assertEqual(homo_res["match_type"], "homoglyph")

        # Typographical variation (edit distance <= 2)
        typo_res = correlator.check_typosquat("filpkart.com")
        self.assertTrue(typo_res["is_lookalike"])
        self.assertEqual(typo_res["match_type"], "typo_variation")

        # Similar URLs across complaints
        db = _MockIntelDB()
        db.url_rows = [
            {"ncrp_complaint_id": "NCRP-10", "url": "https://sbi-kyc-update.xyz/verify/step1"},
            {"ncrp_complaint_id": "NCRP-11", "url": "https://unrelated.org/blog"},
        ]
        sim_urls = correlator.find_similar_urls(db, "https://sbi-kyc-update.xyz/verify/step2", exclude_complaint_id="NCRP-12")
        self.assertEqual(len(sim_urls), 1)
        self.assertEqual(sim_urls[0]["ncrp_complaint_id"], "NCRP-10")

    def test_c2_shared_ip_nameserver_ssl_redirects_and_fraud_ring_graph(self) -> None:
        db = _MockIntelDB()
        db.complaints = [
            {"id": "c1", "ncrp_complaint_id": "NCRP-A", "source_file": "a.csv"},
            {"id": "c2", "ncrp_complaint_id": "NCRP-B", "source_file": "b.csv"},
        ]
        db.indicator_rows = [
            {"ncrp_complaint_id": "NCRP-A", "indicator_id": "i1", "indicator_type": "domain", "norm_val": "scam-one.xyz", "correlation_status": "New"},
            {"ncrp_complaint_id": "NCRP-B", "indicator_id": "i2", "indicator_type": "domain", "norm_val": "scam-one.top", "correlation_status": "New"},
            {"ncrp_complaint_id": "NCRP-A", "indicator_id": "i3", "indicator_type": "upi_id", "norm_val": "sharedmule@okaxis", "correlation_status": "New"},
            {"ncrp_complaint_id": "NCRP-B", "indicator_id": "i4", "indicator_type": "upi_id", "norm_val": "sharedmule@okaxis", "correlation_status": "New"},
        ]
        db.evidence_rows = [
            {
                "domain": "scam-one.xyz",
                "domain_intel": {
                    "ip": "93.184.216.34",
                    "dns_a": ["93.184.216.34"],
                    "dns_ns": ["ns1.bulletproof-dns.example"],
                    "ssl_sha256_fingerprint": "deadbeef1234567890abcdef12345678",
                    "ssl_issuer": "ZeroSSL",
                },
                "redirect_chain": ["https://scam-one.xyz/start", "https://scam-one.top/pay"],
                "final_url": "https://scam-one.top/pay",
                "risk_level": "High",
                "ai_fraud_type": "Phishing website",
            },
            {
                "domain": "scam-one.top",
                "domain_intel": {
                    "ip": "93.184.216.34",
                    "dns_a": ["93.184.216.34"],
                    "dns_ns": ["ns1.bulletproof-dns.example"],
                    "ssl_sha256_fingerprint": "deadbeef1234567890abcdef12345678",
                    "ssl_issuer": "ZeroSSL",
                },
                "redirect_chain": ["https://scam-one.top/pay"],
                "final_url": "https://scam-one.top/pay",
                "risk_level": "High",
                "ai_fraud_type": "Phishing website",
            },
        ]

        corr = correlator.correlate_infrastructure_and_redirects(
            db,
            domain="scam-one.xyz",
            dom_intel=db.evidence_rows[0]["domain_intel"],
            redirect_chain=db.evidence_rows[0]["redirect_chain"],
            final_url=db.evidence_rows[0]["final_url"],
        )
        self.assertEqual(corr["shared_ip_domains"], ["scam-one.top"])
        self.assertEqual(corr["shared_nameserver_domains"], ["scam-one.top"])
        self.assertEqual(corr["shared_ssl_domains"], ["scam-one.top"])
        self.assertEqual(corr["redirect_related_domains"], ["scam-one.top"])
        self.assertTrue(corr["domain_similarity"]["tld_variant"])

        with patch("backend.app.graph.fraud_ring.get_db_conn", return_value=db):
            graph = build_fraud_ring_graph()
        self.assertEqual(graph["summary"]["syndicate_cluster_count"], 1)
        pivots = {p["pivot_type"] for p in graph["syndicate_clusters"][0]["shared_pivots"]}
        self.assertTrue({"hosting_ip", "nameserver", "ssl_cert", "upi_id"}.issubset(pivots), f"Found pivots: {pivots}")
        relations = {e["relation"] for e in graph["edges"]}
        self.assertTrue(any("REDIRECTS_TO_DOMAIN" in r for r in relations))
        self.assertTrue(any("USES_NAMESERVER" in r for r in relations))
        self.assertTrue(any("USES_SSL_CERT" in r for r in relations))

    # --- D. Local AI & Multilingual Support ---
    def test_d1_blocks_external_llm_endpoints_and_filters_hallucinated_indicators(self) -> None:
        # External LLM URL must be blocked; never transmit sensitive complaint text externally
        self.assertFalse(local_ai.is_local_ollama_endpoint("https://api.openai.com/v1"))
        self.assertTrue(local_ai.is_local_ollama_endpoint("http://127.0.0.1:11434"))
        self.assertTrue(local_ai.is_local_ollama_endpoint("http://localhost:11434"))

        with patch.dict(os.environ, {"OLLAMA_BASE_URL": "https://external-llm.example.com"}, clear=False):
            res = local_ai.extract_with_local_ollama("Complaint text with 9876543210")
            self.assertTrue(res["ai_fallback_used"])
            self.assertFalse(res["ai_used"])
            self.assertIn("Blocked non-local LLM endpoint", res["error"])

        # Anti-hallucination filter drops LLM-invented indicators not present in source text
        source = "Bro Telegram la @real_admin_01 solli Rs 5000 realuser@okaxis ku anupinen."
        mock_ollama_json = json.dumps({
            "urls": ["https://invented-hallucination.xyz"],
            "upi_ids": ["realuser@okaxis", "invented@ybl"],
            "phones": ["9999988888"],
            "social_handles": ["@real_admin_01", "@fake_handle"],
            "emails": [],
            "bank_accounts": ["111122223333"],
        })
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"message": {"content": mock_ollama_json}}
        mock_resp.raise_for_status.return_value = None

        with patch("backend.app.agents.local_ai.httpx.Client") as mock_client_cls:
            mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_resp
            ext_res = local_ai.extract_with_local_ollama(source)

        self.assertTrue(ext_res["ai_used"])
        self.assertEqual(ext_res["hallucinations_filtered"], 5)
        self.assertEqual(ext_res["data"]["upi_ids"], ["realuser@okaxis"])
        self.assertEqual(ext_res["data"]["social_handles"], ["@real_admin_01"])
        self.assertEqual(ext_res["data"]["urls"], [])
        self.assertEqual(ext_res["data"]["phones"], [])

    def test_d2_retry_fallback_multilingual_and_langgraph_workflow(self) -> None:
        # Language detection across English, Tamil, Tanglish
        self.assertEqual(extractor.detect_narrative_language("Bank KYC expired link clicked."), "English")
        self.assertEqual(extractor.detect_narrative_language("வங்கி கணக்கு KYC அப்டேட் செய்ய லிங்க் அனுப்பினார்கள்."), "Tamil")
        self.assertEqual(extractor.detect_narrative_language("Bro Telegram la part-time task nu solli Rs 5000 UPI anupinen return varala."), "Tanglish")

        # Retry succeeds on 2nd attempt after transient timeout
        cls_resp = MagicMock()
        cls_resp.json.return_value = {
            "message": {
                "content": json.dumps({
                    "website_type": "Phishing website",
                    "fraud_type": "Phishing website",
                    "confidence": 0.88,
                    "uncertainty_reason": "",
                })
            }
        }
        cls_resp.raise_for_status.return_value = None

        with patch("backend.app.agents.local_ai.httpx.Client") as mock_client_cls, \
             patch("backend.app.agents.local_ai.time.sleep"):
            post_mock = mock_client_cls.return_value.__enter__.return_value.post
            post_mock.side_effect = [httpx.TimeoutException("transient timeout"), cls_resp]
            out = local_ai.classify_with_local_ollama(
                domain="obscure-site.example",
                narrative="Suspicious link",
                page_title="Portal",
                visible_text="Enter details",
                valid_categories=load_rules(Path("config/rules.yaml"))["fraud_categories"] + ["Phishing website"],
            )
        self.assertTrue(out["ai_used"])
        self.assertEqual(post_mock.call_count, 2)
        self.assertEqual(out["uncertainty"], "low")

        # Full 4-node LangGraph workflow with offline Ollama fallback on Tamil complaint
        db = _MockIntelDB()
        tamil_narrative = "வங்கி KYC உடனே அப்டேட் செய்ய https://sbi-kyc-help.xyz லிங்கை கிளிக் செய்ய சொன்னார்கள். ரூ 15000 போய்விட்டது. UPI: fraud@okaxis"
        fake_zb = {
            "site_online": True,
            "original_url": "https://sbi-kyc-help.xyz",
            "final_url": "https://sbi-kyc-help.xyz/login",
            "http_status": 200,
            "redirect_chain": ["https://sbi-kyc-help.xyz", "https://sbi-kyc-help.xyz/login"],
            "capture_failure_reason": None,
            "page_title": "SBI KYC Update",
            "visible_text": "Verify SBI KYC now. Pay Rs 10 via UPI fraud@okaxis.",
            "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 5, "ip": "198.51.100.88", "ssl_issuer": "Let's Encrypt"},
            "screenshot_path": None,
            "screenshot_sha256": None,
            "html_path": None,
            "html_sha256": None,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "cache_hit": False,
            "cache_ttl_remaining": 0,
        }

        with patch("backend.app.agents.workflow.fetch_zone_b_raw", return_value=fake_zb), \
             patch("backend.app.agents.local_ai.httpx.Client") as mock_client_cls:
            mock_client_cls.return_value.__enter__.return_value.post.side_effect = httpx.ConnectError("Ollama offline")
            assessment = run_agentic_investigation(
                conn=db,
                indicator_id="ind-ta-1",
                complaint_id="comp-ta-1",
                ncrp_complaint_id="NCRP-TA-01",
                domain="sbi-kyc-help.xyz",
                original_url="https://sbi-kyc-help.xyz",
                narrative=tamil_narrative,
                correlation_status="New",
                blacklist_status="Not Found",
                use_llm=True,
                force_rescan=True,
            )

        self.assertEqual(assessment["ai_fraud_type"], "Phishing website")
        self.assertEqual(len(assessment["agent_trace"]), 4)
        self.assertEqual(assessment["agent_trace"][0]["details"]["language"], "Tamil")
        self.assertTrue(assessment["agent_trace"][0]["details"]["ai_fallback_used"])
        self.assertEqual(assessment["errors"], [])

    def test_d3_classification_schema_constrains_enum_categories(self) -> None:
        from backend.app.agents import local_ai

        captured_schemas = []

        def fake_post(messages, json_schema, **kwargs):
            captured_schemas.append(json_schema)
            return {
                "website_type": "Phishing website",
                "fraud_type": "Phishing website",
                "confidence": 0.88,
                "uncertainty_reason": "",
            }

        cats = ["Phishing website", "Benign/legitimate website", "Suspicious website - category undetermined"]
        with patch.object(local_ai, "_post_ollama_chat_with_retry", side_effect=fake_post):
            res = local_ai.classify_with_local_ollama(
                domain="fake-kyc.xyz",
                narrative="Verify KYC",
                page_title="Bank KYC",
                visible_text="Enter OTP",
                valid_categories=cats,
            )
        self.assertTrue(res["ai_used"])
        self.assertEqual(captured_schemas[0]["properties"]["website_type"]["enum"], cats)
        self.assertEqual(captured_schemas[0]["properties"]["fraud_type"]["enum"], cats)


if __name__ == "__main__":
    unittest.main()
