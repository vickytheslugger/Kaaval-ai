# Kaaval-AI — Senior Architect & Cybersecurity Codebase Audit

**Audit Scope:** Read-only inspection of repository structure, FastAPI Zone A backend, Playwright Zone B sandbox, LangGraph agents, PostgreSQL schema, Redis cache, React UI, Docker deployment, and live runtime probes.  
**Audit Date:** 2026-12-21  

---

## 1. Repository & Architecture Overview

Kaaval-AI implements a **two-zone architecture** separating offline/local investigation (Zone A) from external web capture (Zone B):

- **Zone A (Local Investigation Core, Host Uvicorn `:8000`)**:
  - `backend/app/main.py` (1,346 lines): FastAPI app, lifespan schema migration + background monitor scheduler (`lifespan`), RBAC endpoints, NCRP/letter/transaction ingestion, LangGraph pipeline trigger, officer verification, legal DOCX generation, 24-column export, hash-chain verifier, and monitoring routes.
  - `backend/app/auth.py`: HMAC-SHA256 Bearer token issuance/verification (`issue_access_token`, `decode_access_token`, `require_roles`) with 3 seeded roles (`analyst`, `investigating_officer`, `nodal_officer`).
  - `backend/app/agents/`:
    - `workflow.py`: 4-node LangGraph `StateGraph` (`TriageAgent` -> `SandboxInvestigatorAgent` -> `CorrelationAgent` -> `LegalDraftingAgent`).
    - `extractor.py`: Multilingual (`EN` / `Tamil` / `Tanglish`) regex + optional Ollama (`qwen3.5:4b`) indicator extractor (`deobfuscate_text`, `regex_extract`, `llm_extract`, `extract_indicators`).
    - `correlator.py`: Blacklist/whitelist DB lookup + `rapidfuzz` lookalike detection (`correlate_indicator`, `check_typosquat`).
    - `zone_b_client.py`: Zone B HTTP client with Redis caching, cross-zone SHA-256 artifact verification, payment signal derivation, and canonical SHA-256 hash-chain persistence (`fetch_zone_b_raw`, `save_zone_b_evidence`, `compute_evidence_record_hash`).
    - `zone_b_stub.py`: Legacy offline simulator (unused by live pipeline).
  - `backend/app/scoring/risk_engine.py`: Rule-based + optional Ollama risk engine (`evaluate_dual_risk`, `classify_fraud_type`, `compute_correlation_signals`, `is_trusted_official_domain`, `extract_narrative_fraud_context`).
  - `backend/app/ingestion/doc_parser.py`: `.pdf` (`pymupdf` + optional Tesseract `eng+tam`), `.docx` (`python-docx`), `.doc` (PK/RTF/LibreOffice/Word COM/UTF-16LE fallback), and `.txt` parser.
  - `backend/app/graph/`: `transaction_intel.py` (directed NetworkX UPI/bank flow graph) and `fraud_ring.py` (undirected multi-complaint syndicate cluster graph).
  - `backend/app/legal/doc_generator.py`: DOCX generator for Sec 79(3)(b) IT Act, Sec 63(4)(c) BSA Part A & B, Sec 94 BNSS, and Sec 106 BNSS freeze draft.
  - `backend/app/cache/redis_client.py`: Zone B capture caching (`kaaval:zoneb:v1:*`) and distributed monitor lock (`kaaval:monitor:lock`).
  - `backend/app/monitoring/domain_monitor.py`: Periodic `asyncio` scheduler + on-demand drift checker (`monitor_scheduler_loop`, `run_monitoring_cycle`, `classify_drift`).
  - `backend/app/db/connection.py` & `backend/app/db/migrations.py`: `psycopg2` connection factory and idempotent startup schema migrations.
- **Zone B (Isolated Capture Node, Docker `:8001` on `zone_b_egress_net`)**:
  - `sandbox-worker/collector.py`: FastAPI + Playwright (`v1.49.0`) Chromium collector with `accept_downloads=False`, pre-flight + hop-by-hop redirect SSRF guard (`resolve_and_validate_redirects`, `route_guard` using `route.fetch(max_redirects=0)`), DNS/Cymru ASN/WHOIS/SSL inspection (`collect_domain_intel`), and `pyzbar` QR decoding.
  - `sandbox-worker/mock_scam_server.py`: Isolated mock scam target (`mock-scams:9090`) for offline testing.
- **Frontend (`frontend/src/`)**:
  - React 19 + Vite 8 SPA (`App.jsx` 1,441 lines, `index.css` 184 lines; `App.css` is unused boilerplate). 5 tabs: Officer Review & Legal Pack, Fraud-Ring & Mule Graph, Zero-Code Policy Editor (`rules.yaml`), Ingest NCRP & UPI Files, and Domain Monitoring & Drift.
- **Database (`db/init.sql` + `migrations.py`)**:
  - 9 PostgreSQL tables observed live: `complaints` (1 row), `indicators` (7), `transactions` (0), `blacklist_entries` (3), `evidence_vault` (1), `risk_assessments` (1), `officer_feedback` (2), `audit_log` (37), `domain_monitor_snapshots` (0).

---

## 2. Prioritized Findings: Security Issues, Bugs & Incomplete Functionality

### P0 — Critical Security & Data Integrity Issues

1. **Unauthenticated PII Read, Evidence & Legal Download Endpoints (`backend/app/main.py`)**
   - **Locations**: `GET /api/indicators` (`L308`), `GET /api/graph/transactions` (`L332`), `GET /api/graph/fraud-ring` (`L337`), `GET /api/assessments` (`L606`), `GET /api/assessments/{assessment_id}` (`L1028`), `GET /api/export/consolidated` (`L902`), `GET /api/download/report` (`L1105`), `GET /api/download/legal/{filename}` (`L1097`), `GET /api/rules` (`L1060`), `GET /api/monitor/history` (`L1214`), and `app.mount("/evidence", StaticFiles(...))` (`L996`).
   - **Impact**: Any unauthenticated caller can read full victim complaint narratives (`raw_narrative`), suspect details, captured HTML/screenshots, financial transaction graphs, and download generated statutory notices/certificates.

2. **Permissive Wildcard CORS (`backend/app/main.py:56-61`)**
   - **Location**: `app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])`.
   - **Impact**: Any third-party website open in an officer's browser can issue cross-origin requests to `http://127.0.0.1:8000` and read unauthenticated case data.

3. **Spoofable Actor Identity in Verification, Policy Update & Complaint Deletion (`backend/app/main.py`)**
   - **Locations**:
     - `verify_assessment` (`L694, L711, L726`): writes client-supplied `review.officer_id` to `risk_assessments.verified_by`, `officer_feedback.officer_id`, and `audit_log.actor` instead of `current_user["officer_id"]`.
     - `update_rules_yaml` (`L1090`): logs client-supplied `req.officer_id` in `audit_log`.
     - `delete_complaint` (`L1235, L1240`): accepts query param `deleted_by`, overriding `current_user["officer_id"]`.
   - **Impact**: Compromises non-repudiation of statutory verification (`Sec 63 BSA`), YAML policy changes, and deletion audit trails.

4. **Hardcoded Default Auth Secrets, Passcodes & Non-Persistent Token Revocation (`backend/app/auth.py`, `frontend/src/App.jsx`, `backend/app/db/connection.py`)**
   - **Locations**:
     - `auth.py:12` (`AUTH_SECRET` fallback `"kaaval-local-station-secret-2026"`), `auth.py:22-45` (hardcoded default passcodes), `connection.py:14` (hardcoded Postgres fallback password).
     - `auth.py:15`: `_REVOKED_JTIS: set[str] = set()` is process-local memory; Uvicorn restarts or multi-worker setups invalidate logout revocations.
     - `App.jsx:35-39, 715-718`: Default passwords for all 3 roles (including Nodal Officer DIG) are embedded and auto-filled in frontend source code.

5. **Hash-Chain Breakage on Complaint Deletion (`backend/app/main.py:1298-1303`)**
   - **Location**: `delete_complaint()` executes `DELETE FROM evidence_vault WHERE indicator_id = ANY(...)`.
   - **Impact**: Deleting any non-terminal complaint removes its `evidence_vault` row while the next row's `prev_record_hash` still references the deleted `record_hash`, causing `GET /api/vault/verify-chain` (`L1136`) to report `TAMPERED` (`Broken prev_record_hash linkage`) for all subsequent records.

6. **Legal Document Filename Overwrite Collision (`backend/app/legal/doc_generator.py:34, 64, 82, 173`)**
   - **Locations**: Output paths use only `record['domain'].replace('.', '_')` (e.g., `Sec79_3b_Notice_{domain}.docx`), omitting `ncrp_complaint_id` and `assessment_id`.
   - **Impact**: Two complaints referencing the same domain overwrite each other's generated `.docx` notices and BSA certificates. Additionally, regenerating via `/api/assessments/{id}/generate-legal` (`main.py:805`) omits the `Nodal Approver` string appended by `approve_sec79_takedown` (`main.py:891`).

---

### P1 — Functional Bugs & Incomplete Logic

7. **Unused / Unimplemented Red-Flag Rules Inflate Risk Denominator (`config/rules.yaml` vs `backend/app/scoring/risk_engine.py`)**
   - **Website**: `COR_03` (`Previous blocking/takedown action on related infra`, weight `9`) is counted in `web_applicable_weight` (`L363`) but has no `elif rid == "COR_03"` branch (`L366-411`), reducing maximum achievable `website_risk_pct`.
   - **Payment**: `PAY_03`, `PAY_06`, `PAY_08`, `PAY_09`, `PAY_10`, `PAY_14`, `PAY_15` (total weight `58`) are summed into `pay_applicable_weight` (`L438`) but have no evaluation branches (`L440-457`). Max achievable `payment_risk_pct` is capped artificially low.

8. **Taxonomy Mismatch Between `rules.yaml` and Code (`config/rules.yaml:6-27` vs `risk_engine.py:13-35`, `App.jsx:5-27`)**
   - `config/rules.yaml` lists `"Fake website"`, `"Impersonation website"`, `"Fake service-provider website"`, `"Fraudulent payment website"`, etc., while `risk_engine.py` (`VALID_21_CATEGORIES`) and `App.jsx` (`FRAUD_CATEGORIES`) use a different 21-item list (`"Tech-support scam website"`, `"Lottery/prize/reward scam website"`, etc.). Editing `fraud_categories` in Tab 3 (`rules.yaml`) has zero effect.

9. **Ollama Integration Drift & Offline State (`backend/app/scoring/risk_engine.py:10-11, 169-174`)**
   - `risk_engine.py` hardcodes `OLLAMA_URL = "http://127.0.0.1:11434/api/generate"` and `OLLAMA_MODEL = "qwen3.5:4b"` without `load_dotenv()` / `os.getenv(...)` (unlike `extractor.py:10-13`), and omits `"think": False` (which `extractor.py:97` uses to avoid `qwen3.5:4b` thinking timeouts).
   - **Runtime observation**: During this audit, `http://127.0.0.1:11434/api/tags` failed with `[WinError 10061]` (Ollama service not running). Thus `llm_extract` and `_llm_classify_fallback` have NOT been verified live.

10. **Queue & Export Collapse Multiple Complaints per Domain (`backend/app/main.py:613, 910`)**
    - `list_assessments()` and `export_24_column_consolidated()` both use `SELECT DISTINCT ON (i.normalized_value)`, hiding additional complaints/assessments that target the same domain (e.g., shared free-hosting domains like `pages.dev` or `herokuapp.com`).
    - Similarly, `_execute_agentic_pipeline()` (`L374-380`) with `force_rescan=False` and `complaint_id=None` skips a new complaint's domain if *any* earlier complaint already assessed that domain, even if the URL path differs.

11. **Missing Threat Feed Sync & Unseeded Fresh `blacklist_entries` (`config/rules.yaml:62-66`, `db/init.sql`)**
    - `config/rules.yaml` defines `threat_feeds` (`TN_Police_Internal_Blocklist`, `URLhaus`, `PhishTank`, `OpenPhish`), but no worker syncs external feeds, and `db/init.sql` does not seed `blacklist_entries` on a fresh database initialization.

12. **Zone B Residual SSRF & Monitoring Gaps (`sandbox-worker/collector.py`, `backend/app/monitoring/domain_monitor.py`)**
    - **DNS Rebinding (TOCTOU)**: `collector.py` resolves DNS in `is_blocked_host()`, then `httpx` and Chromium resolve DNS independently afterwards.
    - **Monitor Bypass**: `domain_monitor.py:159` calls Zone B `/collect` directly without `fetch_zone_b_raw()` (so no mobile retry on 403/cloaked sites and no cross-zone SHA-256 verification).
    - **Relative Paths**: `verify_evidence_chain()` (`main.py:1175`) checks `evidence_store/...` relative to process CWD (`kaaval-ai/`), which breaks if Uvicorn is launched from `backend/`.

---

### P2 — Code Hygiene, Deployment & Testing Gaps

13. **Schema Migration Split (`db/init.sql` vs `backend/app/db/migrations.py`)**
    - `idx_indicators_unique_comp_type_val` exists in `db/init.sql:25` but is missing from `ensure_schema_migrations()` (`migrations.py`), so pre-existing Docker volumes do not receive the unique index automatically on startup.
14. **Benchmark Scripts Out of Sync with RBAC (`benchmarks/run_eval.py`, `benchmarks/test_real_world.py`)**
    - Neither script authenticates via `/api/auth/login`, so both fail with `401` on mutating endpoints (`POST /api/ingest/ncrp`, `POST /api/pipeline/run`, `POST /api/monitor/check-drift`).
15. **Containerization Gap (`docker-compose.yml`)**
    - `docker-compose.yml` runs Postgres, Redis, `mock-scams`, and `zone_b_sandbox`; Zone A (`uvicorn`) and Frontend (`vite`) have no Dockerfiles or compose services and require manual host startup.
16. **Minor Code Hygiene & UI Polish**:
    - `backend/app/main.py` contains mid-file duplicate imports (`L326-349`, `L632-641`, `L992-993`) and puts all concerns in a 1,346-line file (`backend/app/api/` and `backend/app/schemas/` do not exist/are unused).
    - `backend/app/agents/zone_b_stub.py` still uses the legacy `evidence_vault` hash formula and omits `captured_at` on insert.
    - `frontend/src/App.css` is unused Vite template CSS; `frontend/index.html` still has `<title>frontend</title>`.
    - `extractor.py:139` skips single-label hostnames (`if dom and "." in dom:`), which ignores Docker service names like `mock-scams` during local testing.
    - `README.md:68` is stale regarding `/api/monitor/check-drift` (now delegates to `domain_monitor.py` with an `asyncio` scheduler and `domain_monitor_snapshots` table).
