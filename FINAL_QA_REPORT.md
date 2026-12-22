# Kaaval-AI — Final Independent QA & Security Review Report

**Review Date:** 2026-12-22  
**Role:** Final Independent QA Engineer & Security Reviewer  
**Scope:** End-to-end validation across Areas A–J, complete test suite execution, live infrastructure/Ollama/Zone B checks, quantitative metric measurement, and code review of the current Git diff (`22` modified tracked files: `+5737 / -1928` lines, plus new modules in `backend/app/evidence/`, `backend/app/intelligence/`, `backend/app/scoring/payment_intel.py`, `backend/app/security.py`, `backend/app/agents/local_ai.py`, `sandbox-worker/ssrf_guard.py`, `frontend/src/components/`, and `backend/tests/`).  
**Constraint Compliance:** No source code was modified, no tests were deleted or skipped, and no database rows were altered.

---

## 1. Executive Summary & Deployment Readiness Verdict

**Overall QA Verdict:** **CONDITIONAL NO-GO for Production / Unattended Deployment** (Core architecture, unit tests, and frontend build pass in mocked/isolated runs, **but** 1 runtime startup blocker, 1 high-severity data-crash defect on obfuscated `[.]` complaint URLs, 1 high-severity evidence hash-chain deletion flaw, and several medium security/payment-scoring defects remain open).

---

## 2. Tests Passed, Tests Failed & Build Results

### A. Tests Passed

| Suite / Command | Result | Scope & Timing |
| :--- | :---: | :--- |
| `backend\.venv\Scripts\python.exe -m unittest discover -s backend/tests -v` | **42 / 42 PASS** | `640.884s` across 5 modules: `test_domain_monitoring.py` (6), `test_evidence_verification_notices.py` (5), `test_intel_correlation_ai.py` (7), `test_payment_intel_and_risk.py` (14), and `test_security_hardening.py` (10) (all mocked DB/Redis/HTTP). |
| `backend\.venv\Scripts\python.exe -m compileall -q backend sandbox-worker benchmarks datasets` | **PASS** | Exit code `0` (all Python files compile cleanly). |
| `backend\.venv\Scripts\python.exe -m pip check` | **PASS** | Exit code `0` (`No broken requirements found.`). |
| `docker compose config --quiet` | **PASS** | Exit code `0` (`VALID`). |
| Live Zone B `/health` & SSRF probes (`http://127.0.0.1:8001`) | **5 / 6 PASS** | `/health` returned `200`; `169.254.169.254`, `127.0.0.1:8000`, `[::1]`, `2130706433`, and `file:///etc/passwd` all returned HTTP `403 SSRF Protection Triggered`. |
| Live Ollama `qwen3.5:4b` extraction (`extract_with_local_ollama`) | **3 / 3 PASS** | Executed live on EN (`20.64s`, `4` indicators), Tamil (`9.10s`, `5` indicators), and Tanglish (`10.01s`, `4` indicators) with `0` hallucinations dropped. |
| Frontend `npm run lint` (`oxlint`) | **PASS (warnings)** | Exit code `0`: `0` errors, `7` React Hook / `set-state-in-effect` warnings across 7 files (`394ms`). |

### B. Tests & Runtime Checks Failed

| Check / Command | Result | Observed Failure |
| :--- | :---: | :--- |
| Zone A Backend Startup (`uvicorn backend.app.main:app --host 127.0.0.1 --port 8000`) | **FAIL (Exit 1)** | Fails in `lifespan()` -> `validate_security_configuration()` -> `RuntimeError: KAAVAL_AUTH_SECRET environment variable is required and must not use a hardcoded default.` because workspace `.env` lacks `KAAVAL_AUTH_SECRET`. |
| Raw `ncrp_daily_sample.csv` Scoring (`evaluate_dual_risk_in_memory`) | **3 / 8 CRASH** | `instant-loan-approve.in`, `bluedart-refund-desk.site`, and `flipkart-bigsale-offer.shop` raise `ValueError: Invalid IPv6 URL` in `payment_intel.py:154` (`_apex_host`) due to un-deobfuscated `https://...[.]...` URLs in `narrative`. |
| Live Ollama Classification (`classify_with_local_ollama`) | **FALLBACK** | `qwen3.5:4b` returned out-of-taxonomy category `"Phishing/KYC scam"` (`12.18s`), triggering fallback to `"Suspicious website - category undetermined"` (`confidence=0.55`, `uncertainty="high"`). |
| Live Zone B Trailing-Dot SSRF Probe (`http://127.0.0.1./`) | **FAIL (HTTP 200)** | Returned HTTP `200` (`capture_failure_reason: "DNS resolution failure"`) instead of HTTP `403 SSRF Protection Triggered`. |
| Legacy Benchmark Scripts (`benchmarks/run_eval.py`, `benchmarks/test_real_world.py`) | **FAIL (ConnectError)** | Both fail with `httpx.ConnectError: [WinError 10061]` (Zone A `:8000` down, and scripts lack `/api/auth/login` Bearer auth). |
| Adversarial AppSec & Payment Harnesses (executed in prior phase & verified against diff) | **Multiple FAILs** | Confirmed open defects in `PAY_10` (`upi://pay` -> `external_payment_domain=pay`), `PAY_04` (verified `paytmqr` merchant QRs), `PhonePe PG` / narrative `"UPI"` mode leak, `extractor.py` non-PSP handles, `PAY_15` unchanged VPA, `PAY_13` Unknown QR, `PAY_08` keyword FP, `/api/auth/roles` public enum, `POST /api/rules` weak validation, CSV NUL >8192B, ingest audit actor, and `delete_complaint` chain break. |

### C. Build Results

- **Frontend Production Build (`cd frontend; npm run build`):** **PASS** (`vite v8.4.3`, `20` modules transformed, `dist/index.html` `0.45 kB`, `dist/assets/index-BQ8ngdte.css` `12.70 kB`, `dist/assets/index-BWHUyCNv.js` `309.22 kB`, built in `478ms`).
- **Docker Images / Containers (`docker ps -a`):** `kaaval_postgres`, `kaaval_redis`, `kaaval_mock_scams`, `kaaval_zone_b_sandbox` are built and `Up`. Zone A and Frontend have no Dockerfiles or Compose services.

---

## 3. Validation Across Areas A–J

| Area | Scope Validated | Status | Evidence & Gaps Observed |
| :--- | :--- | :---: | :--- |
| **A. Complaint Ingestion** | XLSX, CSV, duplicates, missing values, multi-indicators, Tamil/Tanglish | **PASS (offline/code)** | `pd.read_csv` & `pd.read_excel` validated on `ncrp_daily_sample.csv`/`.xlsx` (`8` rows, identical shapes). Empty `Acknowledgement_No`/narrative rows filtered (`1/3` valid); duplicate URLs collapsed; `idx_indicators_unique_comp_type_val` added to `migrations.py`. **Gap:** `POST /api/ingest/ncrp` & `/letter` log hardcoded agent actors (`agent_1_extractor`, `agent_1_letter_intake`) instead of `current_user["officer_id"]`. |
| **B. Indicator Extraction** | URLs, domains, phones, emails, social, Telegram, WhatsApp, payment IDs | **PASS (with minor FP)** | Verified regex extraction of `wa.me`, `chat.whatsapp.com`, `t.me`, `@scam_channel_99`, `+919876543210`, `help@scam-portal.xyz`, `upi://pay?pa=mule88@ybl`, `fraud99@okaxis`, and `ACC_918273645501`. Live Ollama `qwen3.5:4b` succeeded on EN, Tamil, and Tanglish with `0` hallucinations. **Gap:** `regex_extract` still extracts non-PSP handles (`root@bastion`, `test@localhost`) as `upi_id`. |
| **C. Intelligence** | Domain enrichment, blacklists, repeated/lookalike domains, infra correlation | **PASS (mocked/static)** | `collector.py` collects `A/AAAA/NS/MX/TXT/CNAME`, Cymru ASN (v4+v6), WHOIS abuse contact, and SSL fingerprints (`ssl_sha256_fingerprint`), plus local `historical_dns`. `threat_intel.py` enforces provenance & blacklist non-sufficiency (`test_intel_correlation_ai.py` 6/6 PASS). `correlator.py` & `fraud_ring.py` correlate IP, NS, SSL fingerprint, redirects, TLD/typo/homoglyph variants. |
| **D. Investigation** | Availability, redirects, HTTP status, screenshots, evidence hashes, failed access | **PASS (mocked + live SSRF)** | `evidence/vault.py` & `zone_b_client.py` build deterministic `manifest` + `manifest_sha256` and chain `record_hash` (`prev_record_hash`), preserving failed-access records and detecting DB/manifest/disk tampering (`test_a` PASS). **Gap:** `delete_complaint()` hard-deletes `evidence_vault` rows, breaking chain linkage; relative `evidence_store/` paths fixed via `BASE_DIR`. |
| **E. Payment Intelligence** | UPI QR, Normal QR, gateways, methods, suspicious indicators, explanations | **PARTIAL PASS** | `payment_intel.py` distinguishes 6 QR types, 11+ payment modes, and 21+ gateways; `test_payment_intel_and_risk.py` passed `14/14`. **Open Defects:** (1) `ValueError: Invalid IPv6 URL` crash on raw `[.]` URLs in `narrative`; (2) `upi://pay` emits `external_payment_domain=pay` triggering `PAY_10`; (3) verified `paytmqr` merchant QRs trigger `PAY_04`; (4) `PhonePe PG` & victim narrative leak `"UPI"` mode; (5) `PAY_15` triggers on unchanged VPA + bank acc; (6) `Unknown QR` on Razorpay triggers `PAY_13`; (7) `PAY_08` keyword FP. |
| **F. Human Workflow** | Analyst review, category modification, Nodal approval, notice restrictions | **PASS (mocked)** | `test_evidence_verification_notices.py` (`test_b`, `test_c`) verified Analyst `Confirmed`/`Modified`/`Rejected`/`Requires Further Examination`/`Benign/False Positive` states, per-flag web+payment confirmation, attachment hashing, auto-reset of Nodal approval on category/status change, and strict two-stage `403` gating before `/generate-legal`. |
| **G. Monitoring** | Snapshots, change detection, alerts, failed scheduled checks | **PASS (mocked)** | `test_domain_monitoring.py` (`6/6` PASS) verified idempotent initial snapshots, 11-signal diff detection, noise suppression, non-fabrication on timeout/DNS/API errors (`alert_type='ERROR'`), local+Redis locks, and `PUT /api/monitor/config` + alert acknowledgement. |
| **H. Outputs** | CSV, XLSX, DOCX, PDF | **PARTIAL PASS** | `doc_generator.py` generates both `.docx` and PyMuPDF `.pdf` with `ncrp_complaint_id`-scoped filenames, category justification templates, and `DRAFT FOR AUTHORISED LEGAL REVIEW` banners (`test_d` PASS). **Gaps:** `_build_consolidated_export` lacks CSV/XLSX formula-injection escaping (CWE-1236) and uses `DISTINCT ON (i.normalized_value)` hiding multi-complaint rows on shared domains; `datasets/Kaaval_AI_24Col_Consolidated_Report.csv` in git working tree is currently empty (1-byte BOM). |
| **I. Security** | Auth, RBAC, SSRF, evidence access, upload restrictions | **PARTIAL PASS** | `test_security_hardening.py` (`10/10` PASS); `collector.py` SSL socket connect was fixed to pin `resolve_and_pin_url`. **Open Gaps:** `delete_complaint` hash-chain break (High); missing rate limits on exports/vault-verify/graphs + Redis `zadd` pipeline bug (Medium); weak `POST /api/rules` schema validation (Medium); NUL-byte upload check stops at 8192 bytes (Medium); unattributed ingest audit actor (Medium); public `/api/auth/roles` + `localStorage` tokens (Medium); trailing-dot SSRF `http://127.0.0.1./` returns `200` (Low); Chromium `--no-sandbox` & no WebSocket route guard (Low). |
| **J. Deployment** | Backend startup, Frontend build, DB init, Ollama, sandbox, monitor, Compose | **BLOCKED (Zone A)** | Postgres (`5432`), Redis (`6379`), Zone B (`8001`), Vite (`5173`), and Ollama (`11434`, `qwen3.5:4b`) are running; `npm run build` passes; `docker compose config` is valid. **Blockers:** Zone A (`:8000`) fails startup because `.env` lacks `KAAVAL_AUTH_SECRET` & `*_PASSWORD_HASH`; live Postgres lacks newly added columns/tables (`domain_monitor_config`, `domain_monitor_alerts`, `manifest_sha256`) until `uvicorn` starts and runs `ensure_schema_migrations()`; Zone A & Frontend lack Dockerfiles/Compose services. |

---

## 4. Measured Metrics (Observed Only — Never Fabricated)

| Metric | Measured Value | Sample / Methodology & Honest Caveats |
| :--- | :---: | :--- |
| **Unit Test Pass Rate** | **42 / 42 (100.0%)** | `unittest discover -s backend/tests` (`640.884s`; mocked DB/Redis/HTTP). |
| **Raw NCRP Narrative Crash Rate** | **3 / 8 (37.5%)** | `ncrp_daily_sample.csv` passed un-deobfuscated into `evaluate_dual_risk_in_memory()` raised `ValueError: Invalid IPv6 URL` on `3` rows with `https://...[.]...`. |
| **Precision (Malicious vs. Benign)** | **1.000 (100.0%)** | `TP=13, FP=0` across 20-case labeled fixture (`8` `ncrp_daily_sample.csv` + `10` `real_world_audit_batch.csv` + `2` `adversarial_check.csv`) with **deobfuscated** narratives and synthetic/offline Zone B inputs. |
| **Recall (Malicious Detection)** | **1.000 (100.0%)** | `TP=13, FN=0` on the same 20-case deobfuscated fixture. |
| **Benign False-Positive Rate (FPR)** | **0.000 (0.0%)** | `FP=0, TN=7` across 7 benign domains (`onlinesbi.sbi`, `tangedco.org`, `tnpolice.gov.in`, `zoho.com`, `irctc.co.in`, `sbi.co.in` x2 including `ADV_CONFUSED_VICTIM_01`). *(Note: Edge-case false positives still exist on benign `PhonePe PG` / `paytmqr` / awareness-keyword payment pages as shown in Section 6.)* |
| **Classification Accuracy** | **8 / 8 (100.0%)** | Exact fraud-category match on `benchmarks/run_eval.py`'s `EXPECTED_LABELS` 8-domain fixture (deobfuscated narratives, synthetic Zone B captures). |
| **Live Ollama (`qwen3.5:4b`) Extraction** | **3 / 3 (100% grounded)** | Live calls on EN (`20.64s`), Tamil (`9.10s`), Tanglish (`10.01s`): `ai_used=True`, `0` hallucinations dropped. |
| **Live Ollama (`qwen3.5:4b`) Classification** | **0 / 1 (fallback)** | Returned out-of-taxonomy `"Phishing/KYC scam"` (`12.18s`), safely rejected by taxonomy guard -> deterministic fallback. |
| **QR Detection Accuracy** | **10 / 10 (100.0%)** | `classify_qr_payload()` across 10 labeled payloads (`UPI QR` x2, `Normal URL QR` x2, `Contact QR` x2, `Other Payment QR` x2, `Unknown QR` x1, `Unreadable QR` x1). |
| **Risk Scoring Consistency** | **100% Deterministic** | 5 repeated runs x 3 profiles (`sbi-kyc-verify.xyz`, `legit-store.in`, `onlinesbi.sbi`) yielded identical `(website_risk_pct, payment_risk_pct, risk_level, ai_fraud_type)`. |

---

## 5. Git Diff Code Review Findings (Uncommitted Working Tree)

1. **`backend/app/scoring/payment_intel.py:154` (`_apex_host`) & `L811` (`extract_payment_intelligence`):**
   - **High Bug:** `combined_all_text` includes raw `narrative` without `deobfuscate_text()`. Regex `https?://[^\s,;|\"'<>()]+` captures `https://instant-loan-approve[.]in` and passes it to `urlparse()`, raising `ValueError: Invalid IPv6 URL` in Python 3.14 (`3/8` crash rate on `ncrp_daily_sample.csv`).
   - **Medium Bug (`L991`):** `payment_links` includes `upi://pay?...`; `_apex_host("upi://pay?...")` returns `"pay"` into `external_payment_domains`, triggering `PAY_10` (`confirmed`) on every `upi://pay` QR/link.
   - **Medium Bug (`L748, L867`):** `has_upi_text` searches `low_all` (including victim `narrative`) for `\bphonepe\b`, leaking `"UPI"` mode onto card-only `PhonePe PG` sites and non-payment sites.
   - **Medium Bug (`L1017`):** `repeated_identifier_changes` evaluates `len(combined_across_history) >= 2 and bool(prior_ids_norm)`, firing `PAY_15` when an unchanged VPA co-occurs with a bank account.
2. **`backend/app/scoring/risk_engine.py`:**
   - **Medium Bug (`L627, L709`):** `PAY_04` flags verified merchant aggregator VPAs (`paytmqr281005@paytm` with `mc=5411`, `pn=AcmeMart`) as `confirmed`.
   - **Low Bug (`L620, L678, L743`):** `PAY_13` (`suspected`) fires on `Unknown QR` on Razorpay checkout (`illegal_gateway_indicator='Requires Verification'`); `PAY_08` fires on awareness text containing `"betting"`/`"casino"`; `PAY_09` is unreachable for `RECOGNISED_PAYMENT_GATEWAYS`.
   - **Config Drift (`config/rules.yaml` vs `risk_engine.py` & `App.jsx`):** `9 / 21` `fraud_categories` still differ between `config/rules.yaml` and `VALID_21_CATEGORIES` / `FRAUD_CATEGORIES`.
3. **`backend/app/agents/extractor.py:62-66`:** `is_valid_upi_vpa()` permits non-PSP handles (`root@bastion`, `test@localhost`) as `upi_id`.
4. **`backend/app/agents/local_ai.py:217-266`:** `classify_with_local_ollama()` passes `valid_categories` only in prompt text (not JSON Schema `enum`), causing `qwen3.5:4b` to emit out-of-taxonomy strings and fall back.
5. **`backend/app/main.py`:**
   - **High (`L1940`):** `delete_complaint()` hard-deletes `evidence_vault` rows, breaking `prev_record_hash` chain linkage.
   - **Medium:** `POST /api/ingest/ncrp` (`L310`) & `/letter` (`L649`) log hardcoded `agent_1_*` actors; `POST /api/rules` (`L1228`) accepts broken `thresholds` (`200`); `GET /api/export/consolidated`, `/api/download/report`, `/api/vault/verify-chain`, `/api/graph/*` lack `rate_limit`; CSV/XLSX export lacks formula-injection escaping; `GET /api/auth/roles` is unauthenticated; `DISTINCT ON (i.normalized_value)` hides multi-complaint rows on shared domains.
6. **`backend/app/security.py`:** Redis `SlidingWindowRateLimiter.check()` (`L113`) runs `zadd` before checking `count > max_requests`; `_validate_file_signature()` (`L205`) checks NUL bytes only in `data[:8192]`.
7. **`sandbox-worker/collector.py` & `ssrf_guard.py`:** Good improvement—`collect_domain_intel()` now pins SSL connect via `resolve_and_pin_url()`, **but** `collect_url()` still accepts unvalidated `req.domain` for DNS/WHOIS, and `ssrf_guard.py` does not `.rstrip(".")` (`http://127.0.0.1./` returns HTTP `200` `DNS_FAIL` live on `:8001`).
8. **`datasets/Kaaval_AI_24Col_Consolidated_Report.csv`:** Unintentionally truncated to a 1-byte UTF-8 BOM in the working tree.

---

## 6. Security Findings Summary

| Severity | Finding | Primary File(s) |
| :---: | :--- | :--- |
| **High** | Hard-deleting `evidence_vault` rows in `delete_complaint()` breaks `prev_record_hash` cryptographic chain (`TAMPERED`) | `backend/app/main.py:1940` |
| **High** | Un-deobfuscated `[.]` URLs in complaint narratives crash `extract_payment_intelligence()` / `evaluate_dual_risk()` (`ValueError: Invalid IPv6 URL`) | `backend/app/scoring/payment_intel.py:154, 811` |
| **Medium** | Missing `rate_limit` on export/report/vault-verify/graph endpoints + Redis `zadd`-before-check bug | `backend/app/main.py`, `backend/app/security.py:113` |
| **Medium** | Weak `POST /api/rules` schema validation allows corrupting `config/rules.yaml` (`500` DoS) | `backend/app/main.py:1228` |
| **Medium** | Partial upload NUL-byte check (`[:8192]`) & CSV/XLSX formula injection (CWE-1236) | `backend/app/security.py:205`, `backend/app/main.py:1430` |
| **Medium** | Hardcoded `agent_1_*` audit actors on NCRP/letter ingest instead of `current_user["officer_id"]` | `backend/app/main.py:310, 649` |
| **Medium** | Unauthenticated `GET /api/auth/roles` username/config enumeration & `localStorage` token storage | `backend/app/main.py:116`, `frontend/src/App.jsx:76` |
| **Medium** | Payment scoring false positives (`PAY_10` on `upi://pay`, `PAY_04` on `paytmqr`, `PAY_15` unchanged VPA, `"UPI"` leakage, non-PSP `upi_id`) | `payment_intel.py`, `risk_engine.py`, `extractor.py` |
| **Low** | Trailing-dot SSRF normalization gap (`http://127.0.0.1./` -> HTTP `200` live) & unvalidated `req.domain` in DNS/WHOIS | `sandbox-worker/ssrf_guard.py:173`, `collector.py` |
| **Low** | Chromium `--no-sandbox` & no WebSocket route interception; `rules.yaml` taxonomy mismatch (`9/21` categories); `.env` BOM/unmigrated secrets | `collector.py`, `config/rules.yaml`, `.env` |

---

## 7. Remaining Blockers & Deployment Status

### Current Deployment Status
- **Docker Compose Infrastructure:** `kaaval_postgres` (`5432`), `kaaval_redis` (`6379`), `kaaval_mock_scams`, and `kaaval_zone_b_sandbox` (`8001`) are **UP** (`docker compose config` valid).
- **Ollama (`11434`):** **UP** with `qwen3.5:4b` loaded.
- **Frontend (`5173`):** **UP** and production `vite build` passes (`478ms`).
- **Zone A Backend (`8000`):** **DOWN / BLOCKED** on startup.

### Remaining Blockers Before Production / Live Demo
1. **Configure `.env` Secrets (Startup Blocker):** Generate and set `KAAVAL_AUTH_SECRET` (>= 32 bytes) and Argon2id `KAAVAL_*_PASSWORD_HASH` entries in `.env` (replacing BOM and weak local dev DB/Redis passwords), then start Zone A so `ensure_schema_migrations()` creates `domain_monitor_config`, `domain_monitor_alerts`, and new `evidence_vault`/`risk_assessments`/`blacklist_entries` columns in PostgreSQL.
2. **Fix `payment_intel.py` `[.]` URL Crash (Reliability Blocker):** Deobfuscate text / guard `urlparse()` in `_apex_host()` so obfuscated `https://...[.]...` complaint narratives do not crash `evaluate_dual_risk()` (`37.5%` crash rate on `ncrp_daily_sample.csv`).
3. **Fix Payment False Positives & High-Severity Audit/Chain Gaps:** Exclude `upi://` from `external_payment_domains`, exempt verified PSP merchant QRs from `PAY_04`, archive rather than hard-delete `evidence_vault` rows in `delete_complaint()`, and strip trailing dots in `ssrf_guard.py`.
4. **Update `benchmarks/run_eval.py` & `benchmarks/test_real_world.py`:** Add `/api/auth/login` authentication and prevent `test_real_world.py` from overwriting `datasets/real_world_audit_batch.csv` when feeds fail; add Zone A & Frontend Dockerfiles if one-command `docker compose up` is required.
