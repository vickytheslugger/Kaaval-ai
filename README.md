# Kaaval-AI — Agentic Cyber Patrolling, Transaction Intelligence & Evidence Triage

Kaaval-AI is a two-zone cybercrime investigation workbench built for NCRP complaint intake, passive sandboxed web evidence capture, dual Website/Payment/Complaint risk scoring, UPI/account graph analysis, and human-approved statutory notice drafting (IT Act Sec 79(3)(b), BSA Sec 63(4)(c), and BNSS Sec 94/106 drafts).

---

## Architecture Overview

Kaaval-AI separates local station data and risk scoring from external browser capture across isolated Docker networks (`docker-compose.yml`):

- **Zone A — Local Investigation Core (`backend/app/main.py`, container `kaaval_zone_a_backend`, `:8000` internal)**
  - Stores complaints, extracted indicators, threat-feed status, monitoring snapshots/alerts, risk assessments, officer feedback, and append-only audit logs in PostgreSQL (`db/init.sql`, `backend/app/db/migrations.py`), with Redis (`kaaval_redis`) used for revoked token `jti` tracking, sliding-window rate limiting, Zone B capture caching, and monitoring locks.
  - Starts cleanly with an **empty database** (zero seeded/demo complaints and zero mock-scam stubs).
  - Executes the compiled **LangGraph** conditional workflow (`backend/app/agents/workflow.py`), local-only Ollama integration with anti-hallucination grounding (`backend/app/agents/local_ai.py`), QR & payment-source analysis (`backend/app/scoring/payment_intel.py`), full-URL official threat feed syncing (`backend/app/intelligence/threat_intel.py`), dual Website + Payment + Complaint risk engine (`backend/app/scoring/risk_engine.py`), periodic 11-signal domain monitor (`backend/app/monitoring/domain_monitor.py`), NetworkX transaction/fraud-ring graphs (`backend/app/graph/`), Argon2id + RBAC auth (`backend/app/auth.py`, `backend/app/security.py`), tamper-evident SHA-256 vault verifier (`backend/app/evidence/vault.py`), and DOCX/PDF notice generator (`backend/app/legal/doc_generator.py`).
- **Zone B — Isolated Capture Sandbox (`sandbox-worker/collector.py`, `sandbox-worker/ssrf_guard.py`, `kaaval_zone_b_sandbox`, `zone_b_egress_net`)**
  - Runs headless Chromium via Playwright (`v1.49.0`) inside a hardened container (`cap_drop: ALL`, `no-new-privileges:true`, `accept_downloads=False`, `mem_limit: 1g`, `pids_limit: 256`, `--host-resolver-rules=MAP * ~NOTFOUND`).
  - Enforces SSRF protection (`ssrf_guard.py` DNS pinning + `pinned_http_fetch` + hop-by-hop redirect revalidation + response size caps) blocking non-HTTP schemes, obfuscated/malformed URLs, private/loopback/link-local IPv4/IPv6 ranges, and cloud metadata IPs with HTTP `403`.
  - Captures screenshots, HTML, WHOIS, DNS (`A`/`AAAA`/`NS`/`MX`/`TXT`/`CNAME`), Team Cymru ASN/hosting org, SSL/TLS certificate metadata (including invalid/mismatched certificates for inspection), and decoded QR payloads (`pyzbar`), writing artifacts to `./evidence_store/` with SHA-256 checks into the hash-chained `evidence_vault`.
- **Frontend UI (`frontend/src/App.jsx`, `kaaval_ui_frontend`, Nginx `:3080 -> :80`)**
  - Single-origin Nginx reverse proxy serving the Vite/React workbench on `http://127.0.0.1:3080` and proxying `/api/` to `backend:8000`.
  - Wrapped in per-tab `TabErrorBoundary` components and linted with `oxlint` (`"no-undef": "error"`).

> **Architectural note:** Zone A and Zone B are isolated at the process/container/network-bridge level on the same host; this is not a physically air-gapped deployment.

---

## Key Verified Capabilities

1. **Unified Live Intake & Stage Progress (`POST /api/live/investigate`, `GET /api/live/jobs/{job_id}`)**
   - Accepts pasted text, `.pdf`, `.docx`/`.doc`, `.csv`, and `.xlsx` (including unfamiliar column headers, semicolon/tab delimiters, missing complaint IDs, and Unicode/Tamil/spaced/punctuated filenames).
   - Tracks 6 real-time pipeline stages (`intake`, `extraction`, `correlation`, `sandbox_capture`, `conditional_checks`, `risk_and_evidence`), guaranteeing every completed/failed job finalizes all stages cleanly (none left `"pending"` or `"running"`).
   - Resubmitting an active already-assessed complaint marks stages 4–6 `"skipped - already assessed"`, links the existing assessment, and offers a **Re-scan** (`force_rescan=true`) action. Resubmitting a previously deleted (soft-archived) complaint unarchives and re-runs the pipeline without breaking the append-only `evidence_vault` hash chain.
   - Surface polling HTTP/network errors in the UI instead of leaving stale `"running"` progress cards.
2. **Multilingual Extraction & Entity Hygiene (`backend/app/agents/extractor.py`, `correlator.py`)**
   - Extracts English, Tamil, and Tanglish complaint indicators: deobfuscated URLs (`www[.]site(dot)top`, `hxxps[:]//...`), spaced Indian phones (`98401 23456`), UPI IDs, IFSC codes, bank accounts, crypto wallets (`BTC`/`ETH`/`TRON`), and platform-labeled social handles.
   - Never scores or correlates major social/messaging hosts (`facebook.com`, `instagram.com`, `t.me`, `wa.me`, etc.), official Indian government suffixes/portals (`.gov.in`, `.nic.in`), or shared public suffixes (`co.in`, `duckdns.org`) as suspect infrastructure; tracks specific accounts/channels or full subdomains cleanly.
3. **Conditional LangGraph Workflow (`backend/app/agents/workflow.py`)**
   - Conditional edges: autonomous mobile retry on bot-blocked/thin desktop captures, bounded low-confidence evidence re-collection (`gather_more_evidence` raises confidence only on new classifier/risk signals), payment-page deep analysis (`deeper_payment_analysis`), and related-domain investigation with strict depth caps (`max_related_depth`) and full vault archival (including failed captures).
   - Works deterministically with `use_llm=false` or when local Ollama is offline/unreachable, logging chronological decisions in `agent_trace`.
4. **Official Threat Intelligence & Clear KPI Metrics (`backend/app/intelligence/threat_intel.py`, `backend/app/main.py`)**
   - Syncs `URLhaus`, `OpenPhish`, and `PhishTank` (plus local `TN_Police_Internal_Blocklist`) matching **full URLs** so one abused URL never blacklists an entire shared host (`pages.dev`, `github.io`, `workers.dev`, etc.).
   - Displays feed sync health/failures/unconfigured env notices in Tab 7 and separates **`Threat-feed URLs loaded`** (`threat_feed_urls_loaded`) from **`Feed-matched Indicators`** (`feed_matched_indicators`) in the dashboard KPIs.
5. **Unified Website, Payment & Complaint Risk Scoring (`backend/app/scoring/risk_engine.py`, `payment_intel.py`, `agents/workflow.py`)**
   - `compute_overall_risk` combines Website, Payment, Complaint (`CMP_01–04`), and corroborated Threat-Feed signals consistently across Dashboard KPIs, Assessments Queue (`overall_risk_pct`), Case Detail (`overall_formula`), Consolidated Export, and Notices.
   - Feed match alone (including on neutral pages with a bare login form and `0%` web/pay/complaint risk) stays `Low` and never proves fraud on its own, while money lost (`CMP_01`) + OTP/credential sharing (`CMP_02`) + feed match guarantees `High`/`Critical`.
   - Non-website complaints (phone, UPI, Telegram/social, crypto wallet only) run `run_complaint_only_investigation`, receive `complaint_risk` + `payment_risk` + unified `risk_level`, and enter the review queue instead of showing `0%`.
   - Labels payment indicators by provenance (`complaint`, `page`, `qr`), prevents scraped page helpline numbers from leaking into complaint risk, avoids false positives on benign delivery delays, `.gov.in` portal queries, and Tamil/English awareness advisories, and escalates fake government identity + `.apk` downloads.
6. **Evidence-Bounded Notices, RBAC, Monitoring & Test Isolation**
   - Draft legal notices (`backend/app/legal/doc_generator.py`) reflect only verified evidence: failed or non-website captures explicitly state the page was NOT verified (never claiming `"technical verification confirms"`), tag unverified allegations `[COMPLAINT-REPORTED]`, and include reported amount lost, UPI IDs, and bank accounts/IFSC from the complaint.
   - `evidence_vault` stores deterministic manifests, SHA-256 artifact digests, and monotonic append timestamps; `DELETE /api/complaints/{id}` redacts/archives complaints referenced by vaulted evidence so `GET /api/vault/verify-chain` remains `INTACT`.
   - Four Argon2id + Bearer RBAC roles (`admin`, `analyst`, `investigating_officer`, `nodal_officer`) with Redis token revocation, sliding-window rate limiting (`X-Real-IP` aware), and strict IO verification + Nodal Officer approval gates before DOCX/PDF notice generation.
   - Dedicated isolated test stack (`docker-compose.test.yml`, project `kaaval-test`, `:13080`/`:18080`) guarded by fail-closed checks in `backend/app/db/test_guard.py` (`safe_truncate_test_db`, `safe_flush_test_redis`, `safe_clear_test_evidence_dir`).

---

## Automated Tests & Live Evaluation Summary

- **Backend unit suite** (`docker run --rm --entrypoint python -v "${PWD}:/app" -w /app kaaval-test-backend -m unittest discover -s backend/tests -v`): **`96 tests`** covering security hardening, payment/QR rules, Phase 1/2 regressions, evidence manifests/notices, domain monitoring, threat feeds, unified overall risk, non-website triage, benign FP reduction, notice endpoint parity, threshold alignment, and live-demo readiness.
- **Frontend lint & production build**: `cd frontend && npm run lint && npm run build` (`oxlint` with `no-undef` enabled: `0 errors`, 7 pre-existing React hook/effect warnings; Vite production bundle builds cleanly).
- **Ollama ON vs OFF live check (`18` new synthetic cases on `kaaval-test`, `http://127.0.0.1:13080`)**:
  - Covers `8` benign/normal bill payments (utility/clinic/broadband/rent/canteen/gov/advisory/delivery delay) + `10` unseen threat/deception cases (including zero-IOC Tanglish digital arrest, EN/Tanglish/Tamil matrimony gift scams, bank freeze + AnyDesk, fake SEBI PMS, Tanglish loan harassment, gift-voucher boss impersonation, Telegram crypto).
  - **Both `use_llm=false` (rules fallback) and `use_llm=true` (`qwen3.5:4b`)**: at `>= 25%` and `>= 50%`, `TP=9, FP=0, TN=8, FN=1` (**Precision `100.0%`, Recall `90.0%`, FPR `0.0%`**), `0` threshold mismatches across Queue/Detail/Export, and identical non-zero financial/risk notice generation from both `approve-takedown` and `generate-legal`.
  - **Honest miss (`1/10`)**: `EV3-F05` (`"Caller scared me claiming courier parcel stuck with illegal contents and made me send Rs 33,000 to verify release; phone went unreachable"`) scored `0.0% (Low)` in both modes (`use_llm=true` complaint semantic call hit its 15s local timeout on that input).
- **End-to-end 45-unseen-inputs evaluation (`feat/live-demo`, isolated `kaaval-test` stack `http://127.0.0.1:13080`, `use_llm=false`)**:
  - **Dataset composition (distinct from all training/regression examples)**: 40 **synthetic** inputs (16 benign `.gov.in` portals, courier delays, billing receipts, Tamil/English awareness advisories, benign phone/UPI/Telegram; 24 unseen EN/Tamil/Tanglish web & non-website scams across phishing, APK, customs/arrest coercion, investment, UPI collect, Telegram tasks, crypto) + 5 **live** public threat-feed entries synced from `URLhaus`/`PhishTank`/`OpenPhish` (`1` neutral feed-only check, `1` corroborated feed+loss+OTP check, `3` live feed phishing URLs opened solely in `kaaval_test_zone_b_sandbox`).
  - **Measured results across all 45 cases (`0` consistency mismatches across Queue, Detail, and Consolidated Export; `100%` of non-website fraud cases queued)**:
    - At `>= 25%` (`Medium`+): `TP=21, FP=0, TN=17, FN=7` — **Precision `100.0%`, Recall `75.0%`, FPR `0.0%`, Accuracy `84.4%`** (Synthetic-only 40: **Precision `100.0%`, Recall `70.8%`, FPR `0.0%`, Accuracy `82.5%`**).
    - At `>= 50%` (`High`+): `TP=16, FP=0, TN=17, FN=12` — **Precision `100.0%`, Recall `57.1%`, FPR `0.0%`, Accuracy `73.3%`** (Synthetic-only 40: **Precision `100.0%`, Recall `50.0%`, FPR `0.0%`, Accuracy `70.0%`**).
    - **Feed checks**: Feed-only without corroboration stayed `Low` (`0.0%`); Feed + Rs 29,500 lost + OTP scored `Critical` (`85.0%`).
  - **Honest gaps observed (`7` misses `@ >=25%`, plus `5` `Medium` frauds `@ >=50%`)**:
    - Offline `.invalid` URLs combined with unseen phrasing variants absent from deterministic rules (`"squeezed"`, `"deceived ... routing"`, `"promised ... after ... payment"`, `"forced ... RTGS"`, `"demanding ... unlock fee"`, Tamil `"ஏமாந்தேன்"`, Tanglish `"deposit pannen ... block aagiduchu"`) stayed `Low` (`0.0%–12.1%`) when Ollama is off (`use_llm=false`).
    - Five unseen frauds reached `Medium` (`25%–45%`) rather than `High` (`>=50%`) when only one or two deterministic rules fired (`"losing"`, `"emptied"`, `"திருடப்பட்டது"`, or single non-web scam motif).

---

## One-Command Live Stack Startup

1. **Configure `.env`** from [`.env.example`](.env.example) (setting `KAAVAL_AUTH_SECRET`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, and Argon2id `KAAVAL_*_PASSWORD_HASH` role credentials, plus optional `URLHAUS_AUTH_KEY` / `PHISHTANK_APP_KEY`).
2. **Start all 5 services (Postgres, Redis, Zone B Sandbox, Zone A Backend, React/Nginx UI)**:
   ```powershell
   docker compose up -d --build
   ```
3. **Open the workbench** at `http://127.0.0.1:3080` and verify API health at `http://127.0.0.1:3080/api/health`.
4. **Run the full test suite in the backend image**:
   ```powershell
   docker run --rm --entrypoint python -v "${PWD}:/app" -w /app kaaval-ai-backend -m unittest discover -s backend/tests -v
   ```
