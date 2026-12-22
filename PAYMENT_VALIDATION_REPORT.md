# Kaaval-AI — Application Security Validation Report: QR Classification & Payment Scoring

**Audit Date:** 2026-12-21  
**Role:** Independent Application Security Tester  
**Scope:** Security & correctness review of the Phase 1 payment intelligence and risk scoring changes across `backend/app/scoring/payment_intel.py`, `backend/app/scoring/risk_engine.py`, `backend/app/agents/zone_b_client.py`, `backend/app/agents/extractor.py`, `backend/app/agents/workflow.py`, `sandbox-worker/collector.py`, and `backend/tests/test_payment_intel_and_risk.py`.  
**Constraint Compliance:** No source code or project files were modified. All tests were executed against the existing codebase via `unittest` and non-mutating Python stdin harnesses.

---

## 1. Executive Summary & Overall Verdict

The Phase 1 refactor substantially improved QR and payment handling compared to the legacy `_derive_payment_signals()` implementation: normal URL QRs, contact QRs, unreadable QRs, and unknown QRs are no longer blindly labelled as UPI; missing or unknown payment gateways no longer imply `personal_upi=True`; duplicate VPAs/accounts/rules are deduplicated; all 16 `PAY_*` rules (`PAY_01`–`PAY_16`) are now implemented; and `confirmed` vs. `suspected` findings are cleanly separated.

However, **independent adversarial testing identified 7 concrete defects (5 Medium, 2 Low)** — including **two confirmed `confirmed`-severity false positives (`PAY_10` on every `upi://pay` URI and `PAY_04` on verified PSP-aggregator merchant QRs)**, narrative/gateway keyword leakage into `"UPI"` mode, non-PSP `@handle` over-extraction in `extractor.py`, `PAY_15` false positives on unchanged VPAs, `PAY_08` keyword false positives on legitimate pages, and an unreachable `PAY_09` branch.

---

## 2. Verification Matrix (8 Required Security & Correctness Properties)

| # | Security / Correctness Requirement | Verdict | Observed Evidence |
| :-: | :--- | :---: | :--- |
| **1** | **A normal QR is never automatically labelled UPI** | **PARTIAL PASS** | `Normal URL QR` and `Contact QR` are classified non-payment (`is_payment_qr=False`, `modes=[]`), including when paired with Razorpay (`0` flags). **Gap:** If the victim's *narrative* mentions `"UPI"`, `payment_intel.py` leaks `"UPI"` into `modes` on a non-payment Normal URL QR page (Test C2). |
| **2** | **UPI is identified only through valid decoded payment evidence** | **PARTIAL PASS** | Unreadable QRs, emails, and `@handles` are excluded from UPI in `payment_intel.py`. **Gaps:** (a) `"PhonePe Payment Gateway"` matches `\bphonepe\b` in `has_upi_text` and adds `"UPI"` without UPI evidence (Test C1); (b) narrative `"UPI"` text adds `"UPI"` mode to the target website (Test C2); (c) `extractor.py:regex_extract()` extracts arbitrary `user@word` strings (e.g., `root@bastion`, `test@localhost`) as `upi_ids` (Test E). |
| **3** | **Unknown QR content remains unknown** | **PARTIAL PASS** | Standalone `classify_qr_payload()` and `analyze_qr_codes()` preserve `Unknown QR` (`verification_status="Unknown"`, `is_payment_qr=False`, `payment_data_status="Missing"`). **Gap:** If an `Unknown QR` appears on a page with `payment_page=True` (even with `Razorpay`), `risk_engine.py:678-685, 767-775` triggers `PAY_13` (`suspected`) and flips `illegal_gateway_indicator` from `"No"` to `"Requires Verification"` (Test D). |
| **4** | **Missing gateway information does not imply personal payment** | **PASS** | `gateway="Not Identified"` and `gateway="Unknown"` both keep `personal_upi=False` and `personal_upi_confidence="none"`, and unknown gateways never create `confirmed` suspicious flags (`payment_risk_pct=0.0%`). |
| **5** | **Duplicate identifiers do not inflate risk** | **PARTIAL PASS** | Identical VPAs (across case, `upi://` URI, page text, multiple QRs, and `prior_payment_identifiers`), duplicate bank accounts, and duplicate `rules.yaml` entries are collapsed with identical scores and flag counts (Tests `test_08`, H). **Gap:** `PAY_15` (`repeated_identifier_changes`) falsely triggers when an *unchanged* VPA in `prior_payment_identifiers` co-occurs with a bank account on the page (Test F). |
| **6** | **Benign payment gateways do not automatically receive suspicious flags** | **PARTIAL PASS** | Clean Razorpay, Stripe, Cashfree, PayU, and BillDesk pages (and Razorpay + `Normal URL QR`) score `0.0%` / `0` flags. **Gaps:** Verified merchant UPI QRs using aggregator VPAs (`paytmqr281005@paytm`) trigger `PAY_04` + `PAY_10` (`14.29%`, `suspicious_payment=True`, Test B2); `Unknown QR` on a Razorpay checkout triggers `PAY_13` (`suspected`, Test D); anti-gambling awareness text + Razorpay triggers `PAY_08` (Test K). |
| **7** | **Scoring is deterministic** | **PASS** | 10 repeated evaluations of `evaluate_dual_risk_in_memory()` produced bit-for-bit identical outputs (`website_risk_pct=25.93%`, `payment_risk_pct=50.42%`, Test L). |
| **8** | **Explanations match the actual triggered rules** | **PARTIAL PASS** | Flag `reason` and `evidence` fields accurately reflect rule logic for most rules, **except** `PAY_10` emits bogus `external_payment_domain=pay` from `upi://pay` URIs (Tests B1, B2), `PAY_04` claims domain mismatch on verified PSP merchant QRs (Test B2), `PAY_15` claims identifier changes when VPA did not change (Test F), and `PAY_09` is unreachable for all recognised gateways. |

---

## 3. Executed Test Results

### A. Existing Unit Test Suite (`backend/tests/test_payment_intel_and_risk.py`)
- **Command:** `backend\.venv\Scripts\python.exe -m unittest discover -s backend/tests -v`
- **Result:** **14 / 14 PASSED** in `17.466s` (Exit Code `0`).
  - `test_01` through `test_14` all passed (`OK`).
  - **Note on coverage:** `test_payment_intel_and_risk.py` did not assert `PAY_10` absence on `upi://pay` URIs, did not test verified aggregator VPAs (`paytmqr...`) in `evaluate_dual_risk_in_memory`, did not test `PhonePe PG` or victim-narrative `"UPI"` leakage, did not test `PAY_15` with unchanged prior VPAs + bank accounts, and did not test `extractor.py` against non-PSP `user@hostname` strings.

### B. Independent Adversarial AppSec Tests (Executed via `backend\.venv\Scripts\python.exe -`)

| Test ID | Scenario Tested | Result | Observed Output |
| :-: | :--- | :---: | :--- |
| **A1** | `Normal URL QR` (`https://newshop.example/catalog`) + `Razorpay` + `payment_page=True` | **PASS** | `payment_flags_count=0`, `flags=[]` |
| **B1** | `upi://pay?pa=shop.example@icici&pn=ShopExample&mc=5411&tr=T1` on `shop.example.in` | **FAIL** | `external_payment_domains=['pay']`; triggered `PAY_10 [confirmed]` (`external_payment_domain=pay`) and `PAY_07 [suspected]` |
| **B2** | Verified merchant QR (`upi://pay?pa=paytmqr281005@paytm&pn=AcmeMart&mc=5411&tr=ORD99`) on `acmemart.in` | **FAIL** | `payment_risk_pct=14.29%`, `suspicious_payment=True`; triggered `PAY_04 [confirmed]`, `PAY_10 [confirmed]`, `PAY_07 [suspected]` |
| **C1** | Card checkout powered by `PhonePe PG` (`mercury.phonepe.com`) without UPI evidence | **FAIL** | `modes=['UPI', 'Debit/Credit Card', 'Payment Gateway', 'Payment Link']` (false `"UPI"` mode) |
| **C2** | Non-payment site (`news-article.org`) with `Normal URL QR` + narrative mentioning `"UPI"` | **FAIL** | `modes=['UPI']`, `has_payment_context=True` (narrative leaked `"UPI"` onto non-payment site) |
| **D** | `Unknown QR` (`PKG-TRACKING-CODE-9911`) on `Razorpay` checkout page (`parcel-store.in`) | **FAIL** | Triggered `PAY_13 [suspected]`; `illegal_gateway_indicator='Requires Verification'` |
| **E** | `extractor.py:regex_extract()` with non-PSP handles (`root@bastion`, `test@localhost`) | **FAIL** | `upi_ids=['root@bastion', 'test@localhost']` |
| **F** | Unchanged VPA (`shop@okaxis` in `prior_payment_identifiers`) + bank account on page | **FAIL** | Triggered `PAY_15 [confirmed]` (`evidence=['prior_identifiers=1']`) despite unchanged VPA |
| **G** | Generic 29-char alphanumeric (`1TrackingParcelRefABCDE123456`) in `classify_qr_payload()` | **PASS** | Classified as `Unknown QR` (contains non-Base58 `'l'`) |
| **H** | Duplicate identical VPA (`fraud@okaxis`, `FRAUD@OKAXIS`, duplicate QRs, `prior_payment_identifiers`) | **PASS** | Identical scores & counts: `once=(25.2%, 5 flags)` vs `many=(25.2%, 5 flags)`, `repeated_identifier_changes=False` |
| **I** | Offline site with narrative-only UPI VPA (`scammer@okicici`) | **PASS** | Extracted `scammer@okicici`, `payment_risk_pct=9.09%`, flags `['PAY_02', 'PAY_16']` |
| **J** | Mixed `UPI` + `USDT TRC20` scam | **PASS** | `PAY_11` triggered alongside `['PAY_01', 'PAY_07', 'PAY_11', 'PAY_16']` |
| **K** | Anti-gambling awareness NGO (`cyberhelp-ngo.org`) mentioning `"betting"`/`"casino"` + `Razorpay` | **FAIL** | Triggered `PAY_08 [confirmed]` (`prohibited_gambling=True`) |
| **L** | Determinism across 10 consecutive runs of `evaluate_dual_risk_in_memory()` | **PASS** | All 10 dicts identical (`web=25.93%`, `pay=50.42%`) |

*(Note: `sandbox-worker/collector.py` was inspected statically and compiled with `compileall`, as `dns`/`pyzbar`/`playwright` live inside the Docker container image and Docker Desktop daemon is offline on the host.)*

---

## 4. Defects, False Positives & False Negatives (With File References)

### Defect 1 — **Medium (False Positive & Explanation Mismatch):** `upi://pay` URI Mis-parsed as External Domain `"pay"` (`PAY_10`)
- **Location:** `backend/app/scoring/payment_intel.py:989-1000` (`extract_payment_intelligence`), `backend/app/scoring/risk_engine.py:745-747` (`score_payment_risk` `PAY_10`).
- **Root Cause:** `payment_links` intentionally includes `upi://pay?...` URIs (`payment_intel.py:813`). When building `external_payment_domains`, `payment_intel.py:991` iterates over `payment_links + form_actions + iframe_urls` and calls `_apex_host(u)`. `urlparse("upi://pay?pa=...").hostname` returns `"pay"`, which is appended to `external_payment_domains` as `["pay"]`.
- **Impact:** **Every** site containing a `upi://pay` link or `UPI QR` automatically triggers `PAY_10` (`confirmed`, weight `8.0`) with the false explanation `"Payment form or checkout link is hosted on a separate unrecognised external domain."` and `evidence=['external_payment_domain=pay']`.

### Defect 2 — **Medium (False Positive):** Verified Merchant PSP-Aggregator UPI QRs Flagged by `PAY_04`
- **Location:** `backend/app/scoring/risk_engine.py:627-631, 709-711` (`mismatched_vpas` / `PAY_04`).
- **Root Cause:** `mismatched_vpas` checks only whether `brand_stem` appears in the VPA local-part, ignoring `MERCHANT_VPA_PREFIXES` (e.g., `paytmqr`, `bharatpe`, `razorpay`, `cashfree`, `sbimops`) and ignoring verified merchant QR metadata (`qr_verification_status == "Verified"` / `is_merchant_qr == True` with matching `pn`).
- **Impact:** A legitimate merchant (`acmemart.in`) displaying a verified merchant QR (`upi://pay?pa=paytmqr281005@paytm&pn=AcmeMart&mc=5411&tr=ORD99`) triggers `PAY_04` (`confirmed`, weight `9.0`) and is marked `suspicious_payment=True` (`14.29%` combined with Defect 1).

### Defect 3 — **Medium (False Positive):** `"UPI"` Mode Leaked by `PhonePe PG` Keyword & Victim Narrative
- **Location:** `backend/app/scoring/payment_intel.py:748, 867-871` (`has_upi_text`, `combined_all_text`).
- **Root Cause:**
  1. `has_upi_text` searches `low_all` for `\bphonepe\b` and `\bpaytm\s+upi\b`. A card-only integration of `PhonePe PG` (`mercury.phonepe.com` / `"PhonePe Payment Gateway"`) matches `\bphonepe\b` and adds `"UPI"` to `modes` without any UPI VPA/QR.
  2. Because `low_all` concatenates `narrative` with `visible_text`, a victim narrative mentioning `"UPI"` (e.g., `"I used UPI on another app before visiting example.org"`) forces `has_upi=True`, `modes=["UPI"]`, and `has_payment_context=True` onto a website that has zero payment elements and only a `Normal URL QR`.
- **Impact:** Violates strict evidence-only UPI identification and pollutes non-payment websites with `"UPI"` mode.

### Defect 4 — **Medium (False Positive):** Non-PSP `@handle` Strings Extracted as `upi_id` in `extractor.py`
- **Location:** `backend/app/agents/extractor.py:62-66, 153-155` (`regex_extract`, `extract_indicators`); `backend/app/scoring/payment_intel.py:160-171` (`is_valid_upi_vpa`).
- **Root Cause:** `is_valid_upi_vpa()` only validates syntax (`^[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}$` with at least one letter after `@`). Unlike `payment_intel._extract_vpas_from_text()` (which checks `handle in KNOWN_UPI_PSP_HANDLES or has_upi_ctx`), `extractor.py` passes all non-email `@word` matches through `is_valid_upi_vpa()`.
- **Impact:** Strings such as `root@bastion` or `test@localhost` are stored in PostgreSQL `indicators` as `indicator_type='upi_id'`, inflating `multi_upi_same_complaint` (`PAY_05`) and `prior_payment_identifiers` (`PAY_15`).

### Defect 5 — **Medium (False Positive):** `PAY_15` Triggers When an Unchanged VPA Co-occurs With Another Identifier
- **Location:** `backend/app/scoring/payment_intel.py:1016-1020` (`repeated_identifier_changes`), `backend/app/scoring/risk_engine.py:780-782`.
- **Root Cause:** `repeated_identifier_changes` evaluates `len(combined_across_history) >= 2 and bool(prior_ids_norm)`. If a domain has `shop@okaxis` + `ACC_123456789012` today and had the **exact same** `shop@okaxis` in `prior_payment_identifiers`, `combined_across_history` has 2 elements even though the VPA never changed.
- **Impact:** Falsely triggers `PAY_15` (`confirmed`, weight `8.0`: *"Repeated changes in payment identifiers"*) without any identifier rotation.

### Defect 6 — **Low (False Positive / Status Escalation):** `Unknown QR` on Recognised-Gateway Checkout Triggers `PAY_13` (`suspected`)
- **Location:** `backend/app/scoring/risk_engine.py:678-685, 767-775, 800-805`.
- **Root Cause:** When `qr_summary["unknown_qr_count"] > 0` (e.g., a parcel tracking QR or Wi-Fi QR) appears on a page with `payment_page=True` and `Razorpay`, `PAY_13` becomes applicable and fires as `suspected`, which causes `illegal_gateway_indicator` (`L803`) to become `"Requires Verification"` even though `gateway_status == "Recognised"`.

### Defect 7 — **Low (False Positive & Dead Logic):** `PAY_08` Keyword False Positive & `PAY_09` Unreachability
- **Location:** `backend/app/scoring/risk_engine.py:620, 735-744`.
- **False Positive (`PAY_08`):** `is_gambling` uses raw word matching (`betting`, `casino`, `gambling`, `rummy`, `aviator`, `slot\d*`) on `combined_claim_text`. An NGO/news page saying *"Report illegal betting and casino apps"* with a `Razorpay` donation link triggers `PAY_08` (`confirmed`, weight `10.0`).
- **False Negative / Dead Rule (`PAY_09`):** `PAY_09` checks `gateway_domain and not is_standard_gw_host and gateway_domain != d_low ...`. However, `_detect_payment_gateway()` only populates `gateway_domain` from `OFFICIAL_BRAND_GATEWAY_DOMAINS` (where `gateway_domain == d_low`) or `RECOGNISED_PAYMENT_GATEWAYS` (all of which match `is_standard_gw_host`). Thus `PAY_09` can never trigger from `extract_payment_intelligence()`.

### Additional False-Negative Conditions Observed by Code Inspection
1. **Non-base64 `<img>` QR codes off-screen or broken:** `sandbox-worker/collector.py:378-381, 446-455` decodes QRs from the full-page screenshot and `data:image/...;base64,...` `<img>` tags, but does not fetch external `<img src="https://.../qr.png">` assets directly if an image is hidden via CSS (`display:none`), lazy-loaded below trigger, or blocked by hotlink headers—resulting in `unreadable_qr_detected=True` rather than decoded payload inspection.
2. **Zone B HTML not forwarded to `score_payment_risk`:** `collector.py` saves `html_content` to disk and passes summarized arrays (`form_actions`, `script_urls`, `iframe_urls`, `href_urls`, `card_inputs`), while `zone_b_client.py` does not pass `html_content` into `extract_payment_intelligence()`. Any inline `<script>` gateway snippet (without an external `src` URL) or `<input>` not matching card-field keywords is invisible to `payment_intel.py` unless keywords appear in `visible_text`.
3. **Strict `_BTC_ADDR_RE` in `classify_qr_payload`:** Any arbitrary 26–35 character Base58 string starting with `1` or `3` (e.g., `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`-shaped opaque IDs without `bitcoin:` prefix) will match `_BTC_ADDR_RE.fullmatch(s)` (`payment_intel.py:141, 300`) and be classified as `Other Payment QR` instead of `Unknown QR`.
4. **Legacy unused stub (`backend/app/agents/zone_b_stub.py`):** Still contains the old `personal_upi: not is_crypto`, `Unidentified Custom Checkout`, and `qr_embedded` simulator; unused by `workflow.py`, though any caller invoking it directly would bypass `payment_intel.py`.

---

## 5. Reproduction Commands

```powershell
# 1. Run the existing 14-test payment & risk unit suite (14/14 PASS)
backend\.venv\Scripts\python.exe -m unittest discover -s backend/tests -v

# 2. Reproduce Defect 1 (PAY_10 external_payment_domain=pay) & Defect 2 (PAY_04 on verified merchant QR)
backend\.venv\Scripts\python.exe -c "from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules; r=evaluate_dual_risk_in_memory('acmemart.in','','New','Not Found',False,{'site_online':True,'original_url':'https://acmemart.in','final_url':'https://acmemart.in','visible_text':'Order via verified merchant QR','decoded_qr_payloads':['upi://pay?pa=paytmqr281005@paytm&pn=AcmeMart&mc=5411&tr=ORD99'],'detected_elements':{'qr_image_found':True,'payment_page':True},'domain_intel':{'domain_age_days':400}},rules=load_rules()); print(r['payment_risk_pct'], [(f['rule_id'], f['evidence']) for f in r['payment_red_flags']])"

# 3. Reproduce Defect 3 (PhonePe PG & narrative UPI mode leakage)
backend\.venv\Scripts\python.exe -c "from backend.app.scoring.payment_intel import extract_payment_intelligence; print('PhonePePG:', extract_payment_intelligence('m.in','Pay by Card via PhonePe Payment Gateway',elems={'script_urls':['https://mercury.phonepe.com/web/bundle.js'],'payment_page':True})['modes']); print('NarrLeak:', extract_payment_intelligence('n.org','Scan QR for PDF',decoded_qrs=['https://n.org/a.pdf'],narrative='Used UPI elsewhere')['modes'])"

# 4. Reproduce Defect 4 (extractor.py non-PSP handle false UPI)
backend\.venv\Scripts\python.exe -c "from backend.app.agents.extractor import regex_extract; print(regex_extract('root@bastion and test@localhost'))"

# 5. Reproduce Defect 5 (PAY_15 unchanged VPA false positive)
backend\.venv\Scripts\python.exe -c "from backend.app.scoring.risk_engine import evaluate_dual_risk_in_memory, load_rules; r=evaluate_dual_risk_in_memory('s.in','Pay shop@okaxis or A/C 123456789012','New','Not Found',False,{'site_online':True,'original_url':'https://s.in','final_url':'https://s.in','visible_text':'Pay shop@okaxis or A/C 123456789012','decoded_qr_payloads':[],'detected_elements':{'payment_page':True},'domain_intel':{'domain_age_days':400}},correlation_signals={'prior_payment_identifiers':['shop@okaxis']},rules=load_rules()); print([f['rule_id'] for f in r['payment_red_flags']])"
```
