import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app.agents.extractor import extract_indicators, regex_extract
from backend.app.agents.zone_b_client import _derive_payment_signals
from backend.app.scoring.payment_intel import (
    analyze_qr_codes,
    classify_qr_payload,
    decode_and_classify_qr_image,
    extract_payment_intelligence,
)
from backend.app.scoring.risk_engine import (
    evaluate_dual_risk,
    evaluate_dual_risk_in_memory,
    load_rules,
    score_payment_risk,
)


class TestPhase1PaymentIntelAndRiskScoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_rules(Path("config/rules.yaml"))

    # 1. Genuine UPI QR
    def test_01_genuine_upi_qr_classification_and_scoring(self) -> None:
        upi_uri = "upi://pay?pa=ramesh.kyc99@okaxis&pn=SBI%20KYC%20Verification&am=10&cu=INR"
        qr_cls = classify_qr_payload(upi_uri)
        self.assertEqual(qr_cls["qr_type"], "UPI QR")
        self.assertTrue(qr_cls["is_payment_qr"])
        self.assertEqual(qr_cls["extracted_vpa"], "ramesh.kyc99@okaxis")
        self.assertEqual(qr_cls["verification_status"], "Requires Verification")

        # Image decode hook test with genuine UPI QR payload
        decoded_list = decode_and_classify_qr_image(b"PNG_STUB", decoder=lambda _: [upi_uri])
        self.assertEqual(len(decoded_list), 1)
        self.assertEqual(decoded_list[0]["qr_type"], "UPI QR")
        self.assertEqual(decoded_list[0]["extracted_vpa"], "ramesh.kyc99@okaxis")

        # UPI URI without pa must NOT fabricate a VPA
        no_vpa = classify_qr_payload("upi://pay?pn=UnknownShop&am=100")
        self.assertEqual(no_vpa["qr_type"], "UPI QR")
        self.assertIsNone(no_vpa["extracted_vpa"])

        # Full dual-risk evaluation on phishing page with genuine personal UPI QR
        zone_b = {
            "site_online": True,
            "original_url": "https://sbi-kyc-verify.xyz/verify",
            "final_url": "https://sbi-kyc-verify.xyz/verify",
            "redirect_chain": ["https://sbi-kyc-verify.xyz/verify"],
            "page_title": "SBI KYC Urgent Verification",
            "visible_text": "Urgent: SBI KYC expires today. Scan UPI QR to pay Rs 10 fee.",
            "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": True, "qr_image_found": True},
            "decoded_qr_payloads": [upi_uri],
            "domain_intel": {"domain_age_days": 5, "registrar": "Privacy", "ip": "185.220.101.45", "ssl_issuer": "Let's Encrypt"},
        }
        res = evaluate_dual_risk_in_memory(
            domain="sbi-kyc-verify.xyz",
            narrative="Asked to verify SBI KYC and pay Rs 10 via UPI QR.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=True,
            zone_b=zone_b,
            rules=self.rules,
        )
        self.assertIn("UPI", res["payment_intel"]["modes"])
        self.assertIn("UPI QR", res["payment_intel"]["modes"])
        self.assertEqual(res["payment_intel"]["identifiers"]["upi_vpas"], ["ramesh.kyc99@okaxis"])
        self.assertTrue(res["suspicious_payment"])
        self.assertGreater(res["payment_risk_pct"], 40.0)
        self.assertGreater(res["payment_applicable_rules_count"], 0)
        self.assertGreater(res["payment_triggered_rules_count"], 0)
        for flag in res["payment_red_flags"]:
            self.assertTrue(flag["reason"])
            self.assertIsInstance(flag["evidence"], list)
            self.assertGreater(len(flag["evidence"]), 0)

        # Verified merchant UPI QR (with 4-digit merchant category code mc) must not be marked personal UPI
        merchant_qr = classify_qr_payload("upi://pay?pa=mystore@icici&pn=MyStore%20Retail&mc=5411&tr=TXN99&am=250&cu=INR")
        self.assertEqual(merchant_qr["qr_type"], "UPI QR")
        self.assertEqual(merchant_qr["verification_status"], "Verified")
        self.assertTrue(merchant_qr["upi_details"]["is_merchant_qr"])

    # 2. Normal URL QR
    def test_02_normal_url_qr_not_classified_as_upi(self) -> None:
        url_qr = "https://example.org/brochure/2026"
        qr_cls = classify_qr_payload(url_qr)
        self.assertEqual(qr_cls["qr_type"], "Normal URL QR")
        self.assertFalse(qr_cls["is_payment_qr"])
        self.assertIsNone(qr_cls["extracted_vpa"])
        self.assertEqual(qr_cls["extracted_url"], url_qr)

        # Ensure _derive_payment_signals no longer classifies a normal URL QR as UPI!
        sig = _derive_payment_signals(
            domain="example.org",
            visible_text="Scan this QR code to download our product brochure.",
            elems={"qr_image_found": True, "payment_page": False},
            decoded_qrs=[url_qr],
        )
        self.assertEqual(sig["modes"], [])
        self.assertFalse(sig["personal_upi"])
        self.assertFalse(sig["payment_qr_embedded"])
        self.assertEqual(sig["identifiers"]["upi_vpas"], [])

        res = evaluate_dual_risk_in_memory(
            domain="example.org",
            narrative="User scanned brochure QR.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://example.org",
                "final_url": "https://example.org",
                "visible_text": "Scan QR to view brochure.",
                "detected_elements": {"qr_image_found": True, "payment_page": False},
                "decoded_qr_payloads": [url_qr],
                "domain_intel": {"domain_age_days": 500},
            },
            rules=self.rules,
        )
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertEqual(res["payment_applicable_rules_count"], 0)
        self.assertFalse(res["suspicious_payment"])

    # 3. Contact QR
    def test_03_contact_qr_not_classified_as_payment(self) -> None:
        vcard = "BEGIN:VCARD\nVERSION:3.0\nFN:Inspector Support\nTEL:+919876543210\nEMAIL:help@example.org\nEND:VCARD"
        mecard = "MECARD:N:Customer Desk;TEL:9876543210;EMAIL:desk@example.org;;"

        for payload in (vcard, mecard):
            qr_cls = classify_qr_payload(payload)
            self.assertEqual(qr_cls["qr_type"], "Contact QR")
            self.assertFalse(qr_cls["is_payment_qr"])
            self.assertIsNone(qr_cls["extracted_vpa"])

        sig = extract_payment_intelligence(
            domain="example.org",
            visible_text="Scan QR to save our office contact card.",
            elems={"qr_image_found": True},
            decoded_qrs=[vcard],
        )
        self.assertEqual(sig["modes"], [])
        self.assertFalse(sig["personal_upi"])
        self.assertEqual(sig["identifiers"]["upi_vpas"], [])

    # 4. Unreadable QR
    def test_04_unreadable_qr_returns_requires_verification_not_upi(self) -> None:
        # Empty / corrupt image bytes
        decoded = decode_and_classify_qr_image(b"corrupt-non-image-bytes")
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0]["qr_type"], "Unreadable QR")
        self.assertFalse(decoded[0]["is_payment_qr"])
        self.assertIsNone(decoded[0]["extracted_vpa"])
        self.assertEqual(decoded[0]["verification_status"], "Requires Verification")

        # Image with zero decoded payloads via decoder
        decoded_empty = decode_and_classify_qr_image(b"PNG_STUB", decoder=lambda _: [])
        self.assertEqual(decoded_empty[0]["qr_type"], "Unreadable QR")

        # Zone B page where QR tag was found but pyzbar decoded nothing
        zone_b = {
            "site_online": True,
            "original_url": "https://portal.example.in/info",
            "final_url": "https://portal.example.in/info",
            "visible_text": "Scan QR to pay registration fee.",
            "detected_elements": {
                "qr_image_found": True,
                "unreadable_qr_detected": True,
                "unreadable_qr_count": 1,
                "payment_page": True,
            },
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 400},
        }
        res = evaluate_dual_risk_in_memory(
            domain="portal.example.in",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            rules=self.rules,
        )
        pay = res["payment_intel"]
        self.assertEqual(pay["qr_classifications"][0]["qr_type"], "Unreadable QR")
        self.assertEqual(pay["qr_verification_status"], "Requires Verification")
        self.assertNotIn("UPI", pay["modes"])
        self.assertNotIn("UPI QR", pay["modes"])
        self.assertFalse(pay["personal_upi"])
        self.assertEqual(pay["identifiers"]["upi_vpas"], [])
        # Unknown/unreadable info must NOT be counted as confirmed suspicious activity
        self.assertEqual(res["payment_confirmed_flags_count"], 0)
        self.assertEqual(res["confirmed_payment_risk_pct"], 0.0)
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertFalse(res["suspicious_payment"])
        self.assertEqual(res["illegal_gateway_indicator"], "Requires Verification")

    # 5. Unknown QR
    def test_05_unknown_qr_classification_and_non_confirmed_scoring(self) -> None:
        unknown_payload = "INV-2026-BATCH-88412-OPAQUE"
        qr_cls = classify_qr_payload(unknown_payload)
        self.assertEqual(qr_cls["qr_type"], "Unknown QR")
        self.assertFalse(qr_cls["is_payment_qr"])
        self.assertIsNone(qr_cls["extracted_vpa"])
        self.assertEqual(qr_cls["verification_status"], "Unknown")

        sig = extract_payment_intelligence(
            domain="warehouse.example.com",
            visible_text="Package label code.",
            elems={"qr_image_found": True},
            decoded_qrs=[unknown_payload],
        )
        self.assertEqual(sig["qr_verification_status"], "Unknown")
        self.assertEqual(sig["modes"], [])
        self.assertFalse(sig["personal_upi"])
        self.assertEqual(sig["identifiers"]["upi_vpas"], [])

        res = evaluate_dual_risk_in_memory(
            domain="warehouse.example.com",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://warehouse.example.com",
                "final_url": "https://warehouse.example.com",
                "visible_text": "Tracking tag",
                "detected_elements": {"qr_image_found": True},
                "decoded_qr_payloads": [unknown_payload],
                "domain_intel": {"domain_age_days": 500},
            },
            rules=self.rules,
        )
        self.assertEqual(res["payment_confirmed_flags_count"], 0)
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertFalse(res["suspicious_payment"])

    # 6. Recognised payment gateway
    def test_06_recognised_payment_gateway(self) -> None:
        zone_b = {
            "site_online": True,
            "original_url": "https://merch-store.in/checkout",
            "final_url": "https://merch-store.in/checkout",
            "visible_text": "Complete payment securely via Razorpay using Credit Card, Debit Card, or Net Banking.",
            "detected_elements": {
                "payment_page": True,
                "script_urls": ["https://checkout.razorpay.com/v1/checkout.js"],
                "card_inputs": [],
            },
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 300},
        }
        res = evaluate_dual_risk_in_memory(
            domain="merch-store.in",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            rules=self.rules,
        )
        pay = res["payment_intel"]
        self.assertEqual(pay["gateway"], "Razorpay")
        self.assertEqual(pay["gateway_status"], "Recognised")
        self.assertEqual(pay["gateway_domain"], "checkout.razorpay.com")
        self.assertIn("Payment Gateway", pay["modes"])
        self.assertIn("Debit/Credit Card", pay["modes"])
        self.assertIn("Net Banking", pay["modes"])
        self.assertFalse(pay["personal_upi"])
        self.assertEqual(res["payment_confirmed_flags_count"], 0)
        self.assertEqual(res["payment_suspected_flags_count"], 0)
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertEqual(res["illegal_gateway_indicator"], "No")

        # Also test Other Payment QR (gateway URL & BharatQR & crypto)
        self.assertEqual(classify_qr_payload("https://rzp.io/i/demo99")["qr_type"], "Other Payment QR")
        self.assertEqual(classify_qr_payload("00020101021226370014com.npci.upi5204541153033565802IN6304ABCD")["qr_type"], "Other Payment QR")
        self.assertEqual(classify_qr_payload("bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")["qr_type"], "Other Payment QR")

    # 7. Unknown payment gateway
    def test_07_unknown_payment_gateway_requires_verification_not_confirmed(self) -> None:
        zone_b = {
            "site_online": True,
            "original_url": "https://niche-shop.in/checkout",
            "final_url": "https://niche-shop.in/checkout",
            "visible_text": "Checkout: Pay via Net Banking or Wallet using our local payment gateway.",
            "detected_elements": {"payment_page": True, "form_actions": ["https://niche-shop.in/pay"]},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 300},
        }
        res = evaluate_dual_risk_in_memory(
            domain="niche-shop.in",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            rules=self.rules,
        )
        pay = res["payment_intel"]
        self.assertEqual(pay["gateway"], "Unknown")
        self.assertEqual(pay["gateway_status"], "Requires Verification")
        # Must NOT infer personal UPI just because gateway is unknown
        self.assertFalse(pay["personal_upi"])
        # Must NOT count unknown gateway as confirmed suspicious activity
        self.assertEqual(res["payment_confirmed_flags_count"], 0)
        self.assertEqual(res["confirmed_payment_risk_pct"], 0.0)
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertFalse(res["suspicious_payment"])
        self.assertEqual(res["illegal_gateway_indicator"], "Requires Verification")
        # Suspected verification finding is cleanly separated
        self.assertEqual(res["payment_suspected_flags_count"], 1)
        self.assertEqual(res["suspected_payment_flags"][0]["rule_id"], "PAY_07")
        self.assertEqual(res["suspected_payment_flags"][0]["finding_status"], "suspected")

    # 8. Duplicate payment identifiers & duplicate flag prevention
    def test_08_duplicate_payment_identifiers_and_no_duplicate_flags(self) -> None:
        dup_vpa_qr = "upi://pay?pa=scammer99@okaxis&pn=PayNow&am=500"
        zone_b = {
            "site_online": True,
            "original_url": "https://quick-help.shop/pay",
            "final_url": "https://quick-help.shop/pay",
            "visible_text": "Pay Rs 500 to scammer99@okaxis or SCAMMER99@OKAXIS. A/C 9182 7364 5501 (A/C 918273645501) IFSC HDFC0001234.",
            "detected_elements": {"payment_page": True, "qr_image_found": True},
            "decoded_qr_payloads": [dup_vpa_qr, dup_vpa_qr],
            "domain_intel": {"domain_age_days": 10},
        }
        dup_rules = copy.deepcopy(self.rules)
        # Inject a duplicate PAY_16 rule definition in config to confirm rule deduplication works
        dup_rules["payment_red_flags"].append({"id": "PAY_16", "label": "Duplicate rule", "weight": 7})

        res = evaluate_dual_risk_in_memory(
            domain="quick-help.shop",
            narrative="Sent Rs 500 to scammer99@okaxis and account 918273645501.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            rules=dup_rules,
        )
        ids = res["payment_intel"]["identifiers"]
        self.assertEqual(ids["upi_vpas"], ["scammer99@okaxis"])
        self.assertEqual(ids["bank_accounts"], ["918273645501"])
        self.assertGreaterEqual(ids["duplicate_counts"]["upi_vpas_collapsed"], 2)
        self.assertGreaterEqual(ids["duplicate_counts"]["bank_accounts_collapsed"], 1)

        pay_rule_ids = [f["rule_id"] for f in res["payment_red_flags"]]
        web_rule_ids = [f["rule_id"] for f in res["website_red_flags"]]
        # No duplicate flags
        self.assertEqual(len(pay_rule_ids), len(set(pay_rule_ids)))
        self.assertEqual(len(web_rule_ids), len(set(web_rule_ids)))
        # PAY_05 (multiple unrelated UPI IDs/accounts) must NOT fire on duplicates of the same identifier
        self.assertNotIn("PAY_05", pay_rule_ids)

    # 9. Missing payment data
    def test_09_missing_payment_data(self) -> None:
        zone_b = {
            "site_online": True,
            "original_url": "https://info-blog.example.com/news",
            "final_url": "https://info-blog.example.com/news",
            "visible_text": "Community updates and local announcements for users and customers.",
            "detected_elements": {"payment_page": False, "qr_image_found": False, "login_form": False},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 450},
        }
        res = evaluate_dual_risk_in_memory(
            domain="info-blog.example.com",
            narrative="Read an article on this website.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            rules=self.rules,
        )
        pay = res["payment_intel"]
        self.assertFalse(pay["has_payment_context"])
        self.assertEqual(pay["payment_data_status"], "Missing")
        self.assertEqual(pay["modes"], [])
        self.assertEqual(pay["gateway"], "Not Identified")
        self.assertEqual(res["payment_applicable_rules_count"], 0)
        self.assertEqual(res["payment_triggered_rules_count"], 0)
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertFalse(res["suspicious_payment"])
        self.assertEqual(res["illegal_gateway_indicator"], "Not Applicable")

    # 10. Benign payment interface
    def test_10_benign_payment_interface(self) -> None:
        zone_b = {
            "site_online": True,
            "original_url": "https://retail.onlinesbi.sbi/",
            "final_url": "https://retail.onlinesbi.sbi/",
            "visible_text": "State Bank of India Personal Banking. Pay utility bills via Net Banking, Debit Card, or UPI.",
            "detected_elements": {"login_form": True, "payment_page": True, "suspicious_claims": False},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 3870, "registrar": "SBI", "ssl_issuer": "DigiCert EV SSL CA"},
        }
        res = evaluate_dual_risk_in_memory(
            domain="onlinesbi.sbi",
            narrative="Checked my official SBI account.",
            correlation_status="Whitelisted or Benign",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            rules=self.rules,
        )
        self.assertEqual(res["website_risk_pct"], 0.0)
        self.assertEqual(res["payment_risk_pct"], 0.0)
        self.assertEqual(res["risk_level"], "Low")
        self.assertEqual(res["ai_fraud_type"], "Benign/legitimate website")
        self.assertEqual(res["payment_confirmed_flags_count"], 0)
        self.assertEqual(res["payment_suspected_flags_count"], 0)
        self.assertFalse(res["suspicious_payment"])

    # Additional tests: all 11 payment modes, separate scores, configurable weights, extractor, DB persistence
    def test_11_all_payment_modes_detection(self) -> None:
        html = """
        <html><body>
          <script src="https://sdk.cashfree.com/js/v3/cashfree.js"></script>
          <form action="/checkout"><input name="card_number" /><input name="cvv" /></form>
          <a href="https://payments.cashfree.com/links/abc123">Click to pay via payment link</a>
        </body></html>
        """
        text = (
            "Pay via UPI (shop@okicici), IMPS/NEFT/RTGS to Bank Transfer A/C 123456789012 IFSC SBIN0001234, "
            "Net Banking, Visa Credit Card / RuPay Debit Card, Amazon Pay Wallet, "
            "USDT TRC20 wallet TX9kLmPqR881920FakeWalletAddress01, or Amazon Gift Card voucher code."
        )
        intel = extract_payment_intelligence(
            domain="multi-pay.example.com",
            visible_text=text,
            html_content=html,
            decoded_qrs=["upi://pay?pa=shop@okicici&pn=Shop&mc=5411"],
        )
        expected_modes = {
            "UPI",
            "UPI QR",
            "Bank Transfer",
            "IMPS/NEFT/RTGS",
            "Debit/Credit Card",
            "Net Banking",
            "Payment Gateway",
            "Wallet",
            "Cryptocurrency",
            "Gift Cards/Vouchers",
            "Payment Link",
        }
        self.assertTrue(expected_modes.issubset(set(intel["modes"])), f"Missing modes from {intel['modes']}")
        self.assertEqual(intel["gateway"], "Cashfree")

    def test_12_separate_website_and_payment_scores_and_configurable_weights(self) -> None:
        # High website risk (offline phishing domain) with NO payment data -> payment_risk_pct must stay 0.0
        offline_phish = {
            "site_online": False,
            "original_url": "https://sbi-login-alert.xyz",
            "final_url": None,
            "visible_text": "",
            "detected_elements": {},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 3, "registrar": "Privacy", "ssl_issuer": "Let's Encrypt"},
        }
        res_web_only = evaluate_dual_risk_in_memory(
            domain="sbi-login-alert.xyz",
            narrative="Received fake login link.",
            correlation_status="Previously Reported",
            blacklist_status="Confirmed Blacklisted",
            is_lookalike=True,
            zone_b=offline_phish,
            rules=self.rules,
        )
        self.assertGreater(res_web_only["website_risk_pct"], 50.0)
        self.assertEqual(res_web_only["payment_risk_pct"], 0.0)

        # Custom rule weights must dynamically change payment_risk_pct
        custom_rules = copy.deepcopy(self.rules)
        for r in custom_rules["payment_red_flags"]:
            if r["id"] == "PAY_11":
                r["weight"] = 50
        crypto_zone_b = {
            "site_online": True,
            "original_url": "https://coin-double.xyz",
            "final_url": "https://coin-double.xyz",
            "visible_text": "Deposit USDT TRC20 TX9kLmPqR881920FakeWalletAddress01 now.",
            "detected_elements": {"payment_page": True},
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 400},
        }
        base_pay = score_payment_risk("coin-double.xyz", "", crypto_zone_b, rules=self.rules)
        weighted_pay = score_payment_risk("coin-double.xyz", "", crypto_zone_b, rules=custom_rules)
        self.assertGreater(weighted_pay["payment_risk_pct"], base_pay["payment_risk_pct"])

    def test_13_extractor_upi_uri_and_dedup(self) -> None:
        text = "Pay on upi://pay?pa=fraudster%40ybl&pn=Test and again fraudster@ybl, email test@gmail.com"
        rx = regex_extract(text)
        self.assertEqual(rx["upi_ids"], ["fraudster@ybl"])
        self.assertEqual(rx["emails"], ["test@gmail.com"])

        inds = extract_indicators(text, "", use_llm=False)
        upis = [i["normalized_value"] for i in inds if i["indicator_type"] == "upi_id"]
        self.assertEqual(upis, ["fraudster@ybl"])

    def test_14_evaluate_dual_risk_db_persistence(self) -> None:
        executed_queries = []

        class FakeCursor:
            def __init__(self) -> None:
                self._row = {"id": "11111111-1111-1111-1111-111111111111"}

            def execute(self, sql, params=None) -> None:
                executed_queries.append((sql, params))

            def fetchone(self):
                return self._row

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeConn:
            def cursor(self) -> FakeCursor:
                return FakeCursor()

        zone_b = {
            "evidence_id": "22222222-2222-2222-2222-222222222222",
            "site_online": True,
            "original_url": "https://clean-store.in",
            "final_url": "https://clean-store.in",
            "visible_text": "Checkout powered by Stripe",
            "detected_elements": {
                "payment_page": True,
                "script_urls": ["https://js.stripe.com/v3/"],
            },
            "decoded_qr_payloads": [],
            "domain_intel": {"domain_age_days": 500},
        }
        out = evaluate_dual_risk(
            conn=FakeConn(),
            indicator_id="33333333-3333-3333-3333-333333333333",
            domain="clean-store.in",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b=zone_b,
            correlation_signals={
                "shared_ip_count": 0,
                "shared_payment_contact": False,
                "linked_complaint_count": 0,
                "multi_upi_same_complaint": False,
                "flagged_mule_links": [],
                "prior_takedown_or_block": False,
                "prior_payment_identifiers": [],
            },
            rules=self.rules,
        )
        self.assertEqual(out["payment_gateway"], "Stripe")
        self.assertEqual(out["payment_risk_pct"], 0.0)
        self.assertEqual(len(executed_queries), 1)
        sql, params = executed_queries[0]
        self.assertIn("gateway_domain", sql)
        self.assertEqual(params[3], "Stripe")
        self.assertEqual(params[4], "js.stripe.com")
        self.assertEqual(params[8], "No")
        self.assertEqual(json.loads(params[9]), [])

    # 15. QA Remediation Regression Tests (obfuscated [.] URLs, PAY_10, PhonePe PG, PAY_04, PAY_15, PAY_13, PAY_08, VPA handles)
    def test_15_qa_remediation_regressions(self) -> None:
        import pandas as pd

        # 1. Raw ncrp_daily_sample.csv narratives containing https://...[.]... must not crash evaluate_dual_risk_in_memory
        df = pd.read_csv("datasets/ncrp_daily_sample.csv")
        with patch("backend.app.scoring.risk_engine.classify_with_local_ollama", return_value={
            "website_type": "Suspicious website - category undetermined",
            "fraud_type": "Suspicious website - category undetermined",
            "confidence": 0.55,
            "uncertainty": "high",
            "uncertainty_reason": "mock",
            "ai_used": False,
            "ai_fallback_used": True,
        }):
            for _, row in df.iterrows():
                narr = str(row["Crime_Additional_Information"])
                dom_res = evaluate_dual_risk_in_memory(
                    domain="instant-loan-approve.in",
                    narrative=narr,
                    correlation_status="New",
                    blacklist_status="Not Found",
                    is_lookalike=False,
                    zone_b={
                        "site_online": True,
                        "original_url": "https://instant-loan-approve.in",
                        "final_url": "https://instant-loan-approve.in",
                        "visible_text": "Apply instant loan online.",
                        "detected_elements": {},
                        "decoded_qr_payloads": [],
                        "domain_intel": {"domain_age_days": 5},
                    },
                    rules=self.rules,
                )
                self.assertIn("payment_risk_pct", dom_res)

        # 2. upi://pay QR must NOT add 'pay' to external_payment_domains or trigger PAY_10
        upi_sig = extract_payment_intelligence(
            domain="example-shop.in",
            visible_text="Scan UPI QR to pay.",
            elems={"payment_page": True},
            decoded_qrs=["upi://pay?pa=scam99@okaxis&pn=PayNow"],
        )
        self.assertNotIn("pay", upi_sig["external_payment_domains"])

        # 3. PhonePe PG card-only checkout must NOT leak 'UPI' mode
        pp_sig = extract_payment_intelligence(
            domain="legit-merchant.in",
            visible_text="Checkout Credit Card and Net Banking. Powered by PhonePe Payment Gateway.",
            elems={"payment_page": True, "script_urls": ["https://mercury.phonepe.com/web/bundle.js"]},
            decoded_qrs=[],
            narrative="User opened checkout via PhonePe PG for credit card payment.",
        )
        self.assertEqual(pp_sig["gateway"], "PhonePe PG")
        self.assertNotIn("UPI", pp_sig["modes"])

        # 4. Verified merchant QR (paytmqr with mc=5411) must NOT trigger PAY_04
        paytm_res = evaluate_dual_risk_in_memory(
            domain="acmemart.in",
            narrative="Paid at AcmeMart online.",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://acmemart.in/pay",
                "final_url": "https://acmemart.in/pay",
                "visible_text": "Checkout via Paytm PG",
                "detected_elements": {"payment_page": True, "script_urls": ["https://securegw.paytm.in/merchantpgpui/checkout.js"]},
                "decoded_qr_payloads": ["upi://pay?pa=paytmqr281005@paytm&pn=AcmeMart&mc=5411&tr=TXN123"],
                "domain_intel": {"domain_age_days": 900},
            },
            rules=self.rules,
        )
        paytm_ids = {f["rule_id"] for f in paytm_res["payment_red_flags"]}
        self.assertNotIn("PAY_04", paytm_ids)

        # 5. PAY_15 must NOT fire on unchanged VPA + bank account, and MUST fire when prior VPA rotated away
        unchanged = extract_payment_intelligence(
            domain="x.example",
            visible_text="Pay via scam99@okaxis or A/C 918273645501.",
            elems={},
            decoded_qrs=[],
            prior_payment_identifiers=["scam99@okaxis"],
        )
        self.assertFalse(unchanged["repeated_identifier_changes"])
        rotated = extract_payment_intelligence(
            domain="x.example",
            visible_text="Pay via newmule@ybl.",
            elems={},
            decoded_qrs=[],
            prior_payment_identifiers=["oldmule@okaxis"],
        )
        self.assertTrue(rotated["repeated_identifier_changes"])

        # 6. Unknown QR on recognised Razorpay checkout must NOT trigger PAY_13
        rzp_unknown = evaluate_dual_risk_in_memory(
            domain="merch.in",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://merch.in/checkout",
                "final_url": "https://merch.in/checkout",
                "visible_text": "Pay via Razorpay Credit Card.",
                "detected_elements": {"payment_page": True, "script_urls": ["https://checkout.razorpay.com/v1/checkout.js"]},
                "decoded_qr_payloads": ["OPAQUE-INVENTORY-88412"],
                "domain_intel": {"domain_age_days": 400},
            },
            rules=self.rules,
        )
        self.assertNotIn("PAY_13", {f["rule_id"] for f in rzp_unknown["payment_red_flags"]})

        # 7. Advisory/awareness text mentioning 'betting' / 'gambling' must NOT trigger PAY_08
        adv_res = evaluate_dual_risk_in_memory(
            domain="cyber-portal.example",
            narrative="",
            correlation_status="New",
            blacklist_status="Not Found",
            is_lookalike=False,
            zone_b={
                "site_online": True,
                "original_url": "https://cyber-portal.example/pay",
                "final_url": "https://cyber-portal.example/pay",
                "visible_text": "Cyber safety advisory: beware of illegal gambling and betting scams. Pay fee via Razorpay.",
                "detected_elements": {"payment_page": True, "script_urls": ["https://checkout.razorpay.com/v1/checkout.js"]},
                "decoded_qr_payloads": [],
                "domain_intel": {"domain_age_days": 400},
            },
            rules=self.rules,
        )
        self.assertNotIn("PAY_08", {f["rule_id"] for f in adv_res["payment_red_flags"]})

        # 8. Non-PSP admin handles (root@bastion, test@localhost) must NOT be extracted as upi_id
        ext = regex_extract("ssh root@bastion or http://test@localhost and genuine fraud99@okaxis and upi://pay?pa=mule@custombank")
        self.assertNotIn("root@bastion", ext["upi_ids"])
        self.assertNotIn("test@localhost", ext["upi_ids"])
        self.assertIn("fraud99@okaxis", ext["upi_ids"])
        self.assertIn("mule@custombank", ext["upi_ids"])


if __name__ == "__main__":
    unittest.main()
