# Kaaval-AI — Final Local Deployment Rehearsal & Hackathon Readiness Report

**Rehearsal Date:** 2026-12-22  
**Classification:** **Ready with known limitations.**  
**Scope:** Clean local deployment verification across environment setup, dependencies, database initialization, Docker Compose, Zone A backend, Vite frontend, Ollama (`qwen3.5:4b`), Zone B Playwright sandbox (`mock-scams:9090`), monitoring worker, full 11-step controlled workflow, and secret-leakage checks.  
**Constraint Compliance:** No source code was modified; the existing `kaaval_intel` database was not modified; all rehearsal writes ran against an ephemeral `kaaval_rehearsal` database and isolated `mock-scams` / `.invalid` targets and were cleaned up afterward.

---

## 1. Final Classification: **Ready with known limitations.**

Kaaval-AI's full stack (`PostgreSQL 18`, `Redis 8.6`, `Zone B Playwright Sandbox`, `mock-scams`, `Ollama qwen3.5:4b`, `Zone A FastAPI/Uvicorn`, and `React/Vite UI`) runs locally, passes all `42/42` unit tests and production frontend build checks, exposes no secrets in server logs or the frontend JS bundle, and **successfully completed the entire 11-step controlled E2E workflow live** when required auth environment variables were supplied.

However, **out-of-the-box clean setup currently requires manual `.env` security configuration** (`.env` in the workspace lacks `KAAVAL_AUTH_SECRET` and `KAAVAL_*_PASSWORD_HASH`, causing `uvicorn` to fail closed until configured), and several known functional/security bugs (notably an unhandled `ValueError: Invalid IPv6 URL` on un-deobfuscated `https://...[.]...` complaint narratives) remain unpatched.

---

## 2. Clean Deployment Checklist Results

| Component / Check | Status | Rehearsal Evidence & Observations |
| :--- | :---: | :--- |
| **Environment Variables** | **ACTION REQUIRED** | `.env.example` documents `KAAVAL_AUTH_SECRET`, `KAAVAL_*_PASSWORD_HASH`, `POSTGRES_PASSWORD`, etc. However, the existing workspace `.env` lacks `KAAVAL_AUTH_SECRET` and `KAAVAL_*_PASSWORD_HASH` (and contains a UTF-8 BOM + dev passwords), and `README.md` Quick Start Step 1 still says only *"set local Postgres/Redis credentials"*. |
| **Dependencies** | **PASS** | `backend\.venv\Scripts\python.exe -m pip check` -> `No broken requirements found.` (`argon2-cffi`, `pymupdf`, `python-docx`, `langgraph`, `psycopg2-binary`, `redis`, `fastapi`, `uvicorn` present). Optional host tools `tesseract` and `soffice` are not on host `PATH`. |
| **Database Initialisation** | **PASS (fresh DB)** | Created clean `kaaval_rehearsal` DB in PostgreSQL `18` (`127.0.0.1:5432`), applied `db/init.sql` (all 11 tables/indexes created cleanly), and ran `ensure_schema_migrations()` at Uvicorn startup. *(Note: pre-existing `kaaval_intel` still has 9 tables until `uvicorn` starts against it.)* |
| **Docker Compose Configuration** | **PASS (infra + Zone B)** | `docker compose config --quiet` -> `VALID`. Containers `kaaval_postgres` (`5432`), `kaaval_redis` (`6379`), `kaaval_mock_scams`, and `kaaval_zone_b_sandbox` (`8001`) are running and healthy. Zone A and Frontend run on host (no Compose services). |
| **Backend Startup** | **PASS (with env vars) / FAIL (default `.env`)** | With workspace `.env` as-is: `uvicorn` exits `1` (`RuntimeError: KAAVAL_AUTH_SECRET environment variable is required`). With `KAAVAL_AUTH_SECRET` + `KAAVAL_*_PASSWORD_HASH` supplied at runtime: `uvicorn` started cleanly on `:8009` and `GET /health` returned `200`. |
| **Frontend Startup / Build** | **PASS** | Vite dev server (`127.0.0.1:5173`) returned `200`. `cd frontend; npm run build` succeeded in `478ms`; `npm run lint` (`oxlint`) exited `0` (`0` errors, `7` warnings). |
| **Ollama Connectivity** | **PASS** | `127.0.0.1:11434/api/tags` returned `200` with `qwen3.5:4b` loaded. Live `POST /api/ingest/ncrp?use_llm=true` completed multilingual extraction with Ollama. |
| **Browser Sandbox Connectivity** | **PASS** | `GET http://127.0.0.1:8001/health` returned `200`. `POST http://127.0.0.1:8001/collect` on `http://mock-scams:9090/redirect-sbi` followed the `302` redirect to `/sbi-kyc`, captured screenshot + HTML, and decoded `qr-sbi.png` (`upi://pay?pa=ramesh.kyc99@okaxis...`) via `pyzbar`. |
| **Monitoring Worker** | **PASS** | `monitor_scheduler_loop` started in FastAPI lifespan; `PUT /api/monitor/config` (`interval_seconds=600`), `POST /api/monitor/run`, and `GET /api/monitor/history` (`2` snapshots: `initial` + `periodic`) all returned `200`. |
| **API Health Checks** | **PASS** | `GET /health` -> `200 {'status': 'ok', 'zone': 'Zone A (Offline Core)'}`; unauthenticated `GET /api/assessments` -> `401`. |
| **Synthetic Demo Data Loading** | **PASS (with caveat)** | Synthetic NCRP CSV (`REHEARSAL_2026_01`) uploaded and processed (`200`, `5` indicators extracted). Note: `datasets/ncrp_daily_sample.csv` rows with un-deobfuscated `https://...[.]...` crash `payment_intel.py` (`ValueError: Invalid IPv6 URL`) unless deobfuscated first. |

---

## 3. Controlled End-to-End Workflow Rehearsal Results

Executed live against real `uvicorn` (`127.0.0.1:8009`), PostgreSQL (`kaaval_rehearsal`), Redis (`127.0.0.1:6379`), Zone B (`127.0.0.1:8001`), and Ollama (`127.0.0.1:11434`) using synthetic complaint `REHEARSAL_2026_01` and controlled targets (`mock-scams:9090`, `rehearsal-sbi-kyc.invalid`):

| Stage | Endpoint / Action Exercised | Observed Result |
| :--- | :--- | :---: |
| **1. Synthetic NCRP Upload** | `POST /api/ingest/ncrp?use_llm=true` (`analyst_ccw`) | **PASS (`200`)** — `complaints_processed: 1`, `new_indicators_inserted: 5`. |
| **2. Indicator Extraction** | Regex + live Ollama `qwen3.5:4b` | **PASS** — Extracted `2` URLs, `1` domain (`rehearsal-sbi-kyc.invalid`), `1` UPI (`ramesh.kyc99@okaxis`), `1` phone (`+919840123456`). *(Single-label `mock-scams` URL kept as `url`, skipped as `domain` per `extractor.py` `.` check.)* |
| **3. Intelligence Correlation** | `POST /api/pipeline/run?use_llm=true` (`CorrelationAgent`) | **PASS (`200`)** — Lookalike detected (`rehearsal-sbi-kyc.invalid` matched `sbi.co.in`, similarity `100.0%`). |
| **4. Website Investigation** | Zone B `POST /collect` on `mock-scams:9090/redirect-sbi` & `rehearsal-sbi-kyc.invalid` | **PASS (`200`)** — `mock-scams` followed `302 -> /sbi-kyc`, captured screenshot (`fafcb92e...`), decoded QR (`ramesh.kyc99@okaxis`); `.invalid` recorded `DNS resolution failure`. |
| **5. Payment Analysis** | `extract_payment_intelligence()` + `score_payment_risk()` | **PASS** — Detected `UPI` mode and triggered `PAY_02`, `PAY_04`, `PAY_16`. |
| **6. Risk Assessment** | `LegalDraftingAgent` (`evaluate_dual_risk`) | **PASS (`200`)** — `website_risk_pct: 13.33%`, `payment_risk_pct: 18.82%`, `ai_fraud_type: Phishing website`, `risk_level: Low`. |
| **7. Evidence Preservation** | `evidence_vault` manifest + `GET /api/vault/verify-chain` | **PASS (`200`)** — `manifest_sha256: ad1ed21e...`, `record_hash: 3a555ca0...`, `chain_integrity: INTACT`, `failed_access_records_preserved: 1`. |
| **8. Analyst Verification** | `POST /api/assessments/{id}/verify` (`analyst_ccw`) | **PASS (`200`)** — `verification_status: Modified`, `verified_by: Analyst_CCW_TN01`; pre-Nodal `generate-legal` blocked (`403`). |
| **9. Nodal Approval** | `POST /api/assessments/{id}/approve-takedown` (`dig_nodal_tn`) | **PASS (`200`)** — Analyst blocked (`403`); Nodal Officer approved (`DIG_Nodal_CyberCrime_TN`), `auto_submitted: false`, `auto_blocking_initiated: false`. |
| **10. DOCX / PDF Drafts & Export** | `POST /generate-legal`, `GET /api/download/legal/*.docx|.pdf`, `GET /api/export/consolidated` | **PASS (`200`)** — Generated & downloaded both `.docx` and `.pdf` (`%PDF-`) notices (`DRAFT FOR AUTHORISED LEGAL REVIEW`) and 24-column XLSX/CSV export. |
| **11. Monitoring Config & Cycle** | `PUT /api/monitor/config` + `POST /api/monitor/run` + `GET /api/monitor/history` | **PASS (`200`)** — Updated interval to `600s`, executed monitoring run (`STABLE`), verified `2` snapshots (`initial` + `periodic`). |

---

## 4. Sensitive Information Exposure Check

- **Backend Server Logs:** Captured full Uvicorn stdout/stderr during the E2E rehearsal and checked against `auth_secret`, all 4 plaintext role passwords, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD` -> **0 secret leaks** (`SERVER LOG SECRET LEAKS: []`). Static scan of `backend/app/**/*.py` found no `logger.*` or `print()` calls emitting passwords, secrets, tokens, or Authorization/CSRF headers.
- **Public Frontend Bundle (`frontend/dist/assets/index-BWHUyCNv.js`):** Scanned for legacy hardcoded passwords (`kaaval-analyst-2026`, `kaaval-io-2026`, `kaaval-nodal-2026`, `kaaval_local_dev_2026`), `kaaval-local-station-secret`, `KAAVAL_AUTH_SECRET`, and `POSTGRES_PASSWORD` -> **0 hits** (`secret_hits: []`).
- **Residual Exposure Note:** `GET /api/auth/roles` remains unauthenticated (`200`), returning station role names, usernames (`admin_ccw`, `analyst_ccw`, `io_chennai_01`, `dig_nodal_tn`), officer IDs, and `configured` status (no passwords/hashes).

---

## 5. Remaining Issues Listed Honestly

1. **Out-of-Box `.env` & Documentation Gap (Demo Setup Blocker):** Starting Zone A with the repo's current `.env` fails closed (`KAAVAL_AUTH_SECRET` missing). Operators must set `KAAVAL_AUTH_SECRET` (>=32 chars) and `KAAVAL_*_PASSWORD_HASH` before launching Uvicorn, and `README.md` Quick Start should explicitly reference those variables.
2. **Obfuscated `[.]` URL Crash (`payment_intel.py:154, 811` — High):** Passing narratives containing `https://...[.]...` (present in `3/8` rows of `datasets/ncrp_daily_sample.csv`) into `evaluate_dual_risk()` crashes with `ValueError: Invalid IPv6 URL`.
3. **Evidence Vault Hash-Chain Breakage on Delete (`main.py:1940` — High):** `delete_complaint()` hard-deletes `evidence_vault` rows, breaking `prev_record_hash` linkage for subsequent records.
4. **Payment Scoring & Extraction False Positives (Medium):**
   - `upi://pay` URIs emit `external_payment_domain=pay`, falsely triggering `PAY_10`.
   - Verified merchant QRs using aggregator VPAs (`paytmqr...`) falsely trigger `PAY_04`.
   - `PhonePe PG` script/text and victim narratives mentioning `"UPI"` leak `"UPI"` mode onto non-UPI pages.
   - `extractor.py` extracts non-PSP handles (`root@bastion`, `test@localhost`) as `upi_id`, and skips single-label Docker hostnames like `mock-scams` as `domain` indicators.
   - `PAY_15` triggers when an unchanged VPA co-occurs with a bank account; `PAY_13` (`suspected`) fires on `Unknown QR` on Razorpay checkout; `PAY_08` matches `"betting"`/`"casino"` on awareness text.
5. **Security & Operational Gaps (Medium / Low):**
   - Missing `rate_limit(...)` on `/api/export/consolidated`, `/api/download/report`, `/api/vault/verify-chain`, and `/api/graph/*`; Redis rate-limiter runs `zadd` before checking quota.
   - Weak `POST /api/rules` validation (accepts malformed `thresholds`); CSV/XLSX exports lack formula-injection escaping (CWE-1236) and `DISTINCT ON (i.normalized_value)` collapses multi-complaint domains.
   - `POST /api/ingest/ncrp` and `/letter` log hardcoded `agent_1_*` actors instead of `current_user["officer_id"]`.
   - Live Zone B returned HTTP `200` (`DNS resolution failure`) for trailing-dot `http://127.0.0.1./` instead of `403`.
   - `benchmarks/run_eval.py` and `benchmarks/test_real_world.py` have not been updated for `/api/auth/login` Bearer tokens; live `qwen3.5:4b` classification emitted an out-of-taxonomy label in 1/1 live test (safely caught by fallback).
