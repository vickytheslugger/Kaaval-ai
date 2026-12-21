# Kaaval-AI — Agentic Cyber Patrolling, Transaction Intelligence & Evidence Triage

Kaaval-AI is a two-zone cybercrime investigation workbench built for NCRP complaint triage, passive web evidence capture, dual Website + Payment risk scoring, UPI/account graph analysis, and human-approved statutory notice drafting (IT Act Sec 79(3)(b), BSA Sec 63(4)(c), and BNSS Sec 106/107 drafts).

---

## Architecture Overview

Kaaval-AI uses a **two-zone architecture** that separates local investigation data and decision-making from live external web capture:

- **Zone A — Local Investigation Core (`backend/app/main.py`, `:8000`)**
  - Stores complaints, indicators, risk assessments, officer feedback, and append-only audit logs in PostgreSQL (`db/init.sql`), with Redis provisioned for session/cache infrastructure (`docker-compose.yml`).
  - Runs the 4-node **LangGraph** investigation workflow (`backend/app/agents/workflow.py`), dual Website/Payment risk engine (`backend/app/scoring/risk_engine.py`), NetworkX transaction graph (`backend/app/graph/transaction_intel.py`), RBAC auth (`backend/app/auth.py`), and DOCX legal pack generator (`backend/app/legal/doc_generator.py`).
  - Optionally calls a local Ollama instance (`qwen3.5:4b`) for contextual extraction/classification, with deterministic regex and rule-based fallbacks when Ollama is unavailable.
- **Zone B — Isolated Capture Sandbox (`sandbox-worker/collector.py`, `:8001`, Docker `zone_b_egress_net`)**
  - Runs headless Chromium via Playwright (`v1.49.0`) inside an unprivileged container (`cap_drop: ALL`, `no-new-privileges:true`, `accept_downloads=False`, `mem_limit: 1g`, `pids_limit: 256`).
  - Enforces pre-flight and hop-by-hop HTTP `3xx` redirect SSRF protection (`resolve_and_validate_redirects` + Playwright `route.fetch(max_redirects=0)`) blocking loopback, private, link-local, and cloud-metadata IP targets with HTTP `403`.
  - Collects screenshots, HTML source, WHOIS, DNS (`A`/`NS`/`MX`), SSL issuer/expiry, CDN hints, and embedded UPI QR codes (`pyzbar`), writing artifacts to `./evidence_store/` with SHA-256 verification back into Zone A's hash-chained `evidence_vault`.

> **Architectural note:** Zone A and Zone B are isolated at the process/container/network-bridge level on the same workstation; this is **not** a physically air-gapped deployment.

---

## LangGraph 4-Agent Orchestration

Every domain evaluation in `/api/pipeline/run` and auto-scanned `/api/ingest/letter` executes a compiled `langgraph.graph.StateGraph` (`backend/app/agents/workflow.py`):

1. **`TriageAgent`**: Detects language hint (English / Tamil / Tanglish), extracts/verifies multilingual indicators, and separates victim narrative fraud context (`extract_narrative_fraud_context`) from target domain classification (`classify_fraud_type`). Trusted official Indian bank and government domains (`sbi.co.in`, `onlinesbi.sbi`, `tnpolice.gov.in`, `tangedco.org`, `irctc.co.in`, `rbi.org.in`, `npci.org.in`, `.gov.in`, `.nic.in`, `.sbi`) are protected against false phishing verdicts caused by victim loss narratives.
2. **`SandboxInvestigatorAgent`**: Calls Zone B desktop capture (`fetch_zone_b_raw(..., mobile_emulation=False)`). If desktop capture hits HTTP `403`/`406`/`429`, Access Denied, a blank body (`< 40` chars), or bot/mobile-cloaking markers (excluding SSRF blocks and NXDOMAIN), it autonomously retries with a mobile Android Chrome `en-IN` (`390x844`) profile (`mobile_emulation=True`), selects the richer response, and persists the hash-chained evidence record.
3. **`CorrelationAgent`**: Evaluates lookalike/typosquat similarity (`check_typosquat`), blacklist/whitelist matches, shared hosting IP clusters across `evidence_vault`, repeated UPI/phone/bank-account identifiers across NCRP complaints, and flagged NetworkX mule links.
4. **`LegalDraftingAgent`**: Runs dual Website & Payment risk scoring (`evaluate_dual_risk`), assigns one of 21 categories, stages statutory notice draft inputs pending human officer confirmation, and persists the 4-step `agent_trace` JSONB timeline to `risk_assessments.agent_trace` for inspection in Tab 1 of the React UI.

---

## Role-Based Access Control (RBAC)

`backend/app/auth.py` implements HMAC-SHA256 Bearer token authentication (`POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/roles`) with three seeded station accounts:

| Role | Seeded Username | Default Station Passcode | Authorised Mutating Actions |
| :--- | :--- | :--- | :--- |
| `analyst` | `analyst_ccw` | `kaaval-analyst-2026` | Ingest NCRP files, complaint letters, UPI logs; run LangGraph Zone B pipeline; run drift check (`POST /api/ingest/*`, `/api/pipeline/run`, `/api/monitor/check-drift`) |
| `investigating_officer` | `io_chennai_01` | `kaaval-io-2026` | All `analyst` actions + verify assessments & confirm/reject red flags (`/verify`) + generate Sec 63(4)(c) BSA & BNSS freeze drafts (`/generate-legal`) |
| `nodal_officer` (DIG) | `dig_nodal_tn` | `kaaval-nodal-2026` | All `investigating_officer` actions + final Sec 79(3)(b) takedown approval (`/approve-takedown`), policy YAML updates (`POST /api/rules`), and complaint deletion (`DELETE /api/complaints/*`) |

Unauthenticated mutating calls return `401 Unauthorized`; insufficient-role calls return `403 Forbidden`. Passcodes can be overridden via `KAAVAL_ANALYST_PASSWORD`, `KAAVAL_IO_PASSWORD`, `KAAVAL_NODAL_PASSWORD`, and `KAAVAL_AUTH_SECRET`.

---

## Requirement Traceability Table (a)–(p)

| Req | Capability | Status | Exact Codebase Paths |
| :--- | :--- | :--- | :--- |
| **(a)** | Daily NCRP complaint ingestion (`.xlsx`/`.csv`) & citizen complaint letters (`.pdf`/`.docx`/`.doc`/`.txt`) with deduplication | **Done** | `backend/app/main.py`, `backend/app/ingestion/doc_parser.py`, `db/init.sql` |
| **(b)** | Multilingual indicator extraction (URLs, domains, UPI IDs, phones, handles, emails, bank accounts) across EN/Tamil/Tanglish | **Done** *(OCR for scanned PDFs requires optional local Tesseract `eng+tam`; Ollama `qwen3.5:4b` falls back to regex)* | `backend/app/agents/extractor.py`, `backend/app/ingestion/doc_parser.py` |
| **(c)** | Local cross-complaint correlation & brand lookalike/typosquat detection | **Done** | `backend/app/agents/correlator.py`, `backend/app/agents/workflow.py` |
| **(d)** | Isolated web capture with failure-mode enumeration, SSRF redirect protection & autonomous mobile retry | **Done** | `sandbox-worker/collector.py`, `backend/app/agents/zone_b_client.py`, `backend/app/agents/workflow.py` |
| **(e)** | Domain intelligence & passive fingerprinting (WHOIS, DNS A/NS/MX, SSL cert, CDN, QR decode) | **Done** | `sandbox-worker/collector.py` |
| **(f)** | Local & authorised blacklist / whitelist matching | **Partial** *(Local PostgreSQL `blacklist_entries` table & `TN_Police_Whitelist`/`URLhaus` seeded entries work; external threat feed URLs in `rules.yaml` are not auto-polled by a background sync job)* | `db/init.sql`, `backend/app/agents/correlator.py`, `config/rules.yaml` |
| **(g)** | Payment signal detection & directed account-to-account mule graph analysis (NetworkX) | **Done** | `backend/app/agents/zone_b_client.py`, `backend/app/graph/transaction_intel.py`, `frontend/src/App.jsx` |
| **(h)** | Dual red-flag risk scoring (Website Risk % and Payment Risk % with configurable weights) | **Done** | `backend/app/scoring/risk_engine.py`, `config/rules.yaml` |
| **(i)** | Website & fraud-type classification across 21 categories with trusted official domain protection | **Done** | `backend/app/scoring/risk_engine.py`, `config/rules.yaml` |
| **(j)** | Weighted risk levels (`Low`/`Medium`/`High`/`Critical`) & prioritized officer queue | **Done** | `backend/app/scoring/risk_engine.py`, `backend/app/main.py`, `frontend/src/App.jsx` |
| **(k)** | Human-in-the-loop officer review, per-flag confirm/reject & feedback logging without unverified retraining | **Done** | `backend/app/main.py`, `db/init.sql`, `frontend/src/App.jsx` |
| **(l)** | Recommended action & role-gated approval (`Monitor`/`Verify`/`Block`/`Notice` + RBAC) | **Done** | `backend/app/auth.py`, `backend/app/main.py`, `frontend/src/App.jsx` |
| **(m)** | 24-column consolidated report export (`.xlsx` & `.csv`) | **Done** | `backend/app/main.py` (`/api/export/consolidated`, `/api/download/report`) |
| **(n)** | Tamper-evident SHA-256 evidence vault & full payload + `prev_record_hash` chain verification | **Done** | `backend/app/agents/zone_b_client.py`, `backend/app/main.py` (`/api/vault/verify-chain`) |
| **(o)** | Statutory legal pack generation (Sec 79(3)(b) IT Act, Sec 63(4)(c) BSA Part A & B, BNSS Sec 106/107 draft) gated by IO verification & Nodal approval | **Done** | `backend/app/legal/doc_generator.py`, `backend/app/main.py` |
| **(p)** | Periodic domain monitoring & content/HTTP hash drift detection | **Partial** *(`/api/monitor/check-drift` is implemented as an on-demand endpoint referencing `DEMO_TARGET_MAP`, currently empty in production mode, without an active cron scheduler)* | `backend/app/main.py` (`/api/monitor/check-drift`), `backend/app/agents/zone_b_client.py` |

---

## Evaluation Methodology & Honest Limitations

- **Benchmark scripts**:
  - `benchmarks/run_eval.py` evaluates against an 8-domain expected-label fixture (`EXPECTED_LABELS`), SSRF blocking (`169.254.169.254`), HITL gate (`403`), hash-chain check, NetworkX latency, and 24-column export.
  - `benchmarks/test_real_world.py` fetches up to 5 live phishing URLs from OpenPhish/phishunt.io paired with 5 benign domains (`tangedco.org`, `tnpolice.gov.in`, `zoho.com`, `irctc.co.in`, `sbi.co.in`) wrapped in synthetic complaint narratives (`EN`/`TA`/`TANGLISH`).
  - These scripts are small-sample functional/regression checks — **not** a large-scale statistical benchmark on real production NCRP datasets.
- **Known limitations**:
  - Scanned image-only PDFs require Tesseract OCR (`eng+tam`) installed on the host workstation; otherwise `doc_parser.py` rejects image-only PDFs with an explicit error.
  - Legacy binary `.doc` parsing falls back to UTF-16LE/ASCII extraction if LibreOffice (`soffice`) or MS Word COM is absent.
  - `backend/app/agents/zone_b_stub.py` is retained as a legacy offline simulation stub and is not invoked by the live LangGraph pipeline.

---

## Local Setup & Running

1. **Configure environment** (copy `.env.example` to `.env` and set local Postgres/Redis credentials):
   ```powershell
   copy .env.example .env
   ```
2. **Start infrastructure & Zone B sandbox**:
   ```powershell
   docker compose up -d --build
   ```
3. **Start Zone A API (FastAPI + LangGraph)**:
   ```powershell
   backend\.venv\Scripts\uvicorn.exe backend.app.main:app --reload --host 127.0.0.1 --port 8000
   ```
4. **Start React UI**:
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
5. **Production frontend build check**:
   ```powershell
   cd frontend
   npm run build
   ```
