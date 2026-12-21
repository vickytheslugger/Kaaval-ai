# Kaaval-AI — Prioritized Implementation & Hardening Plan

This plan sequences concrete engineering fixes to resolve the security, correctness, and completeness gaps identified in `CODEBASE_AUDIT.md` and `REQUIREMENT_COVERAGE.md` without breaking existing workflows.

---

## Phase 1 — Security & Integrity Hardening (Must Fix Before Demo / Judging)

1. **Protect Read, Evidence & Legal Download Endpoints + Restrict CORS (`backend/app/main.py`)**
   - Add `Depends(require_roles("analyst", "investigating_officer", "nodal_officer"))` to `GET /api/assessments`, `GET /api/assessments/{id}`, `GET /api/indicators`, `GET /api/graph/transactions`, `GET /api/graph/fraud-ring`, `GET /api/export/consolidated`, `GET /api/download/report`, `GET /api/download/legal/{filename}`, `GET /api/monitor/history`, `GET /api/rules`, and replace unauthenticated `StaticFiles` `/evidence` with an authenticated `FileResponse` endpoint (`GET /api/evidence/{filename}`).
   - Update `frontend/src/App.jsx` to fetch authenticated evidence images/downloads via Bearer headers (`fetch` -> `Blob` URL) or short-lived signed download tokens.
   - Restrict `CORSMiddleware` `allow_origins` to explicit local Vite/UI origins via `KAAVAL_CORS_ORIGINS` env var (default `http://127.0.0.1:5173,http://localhost:5173`).

2. **Enforce Server-Derived Actor Identity & Persistent Redis Revocation (`backend/app/main.py`, `backend/app/auth.py`)**
   - Replace client-supplied `review.officer_id`, `req.officer_id`, and `deleted_by` in `verify_assessment()`, `update_rules_yaml()`, and `delete_complaint()` with `current_user["officer_id"]` and also log `current_user["role"]` in `audit_log`.
   - Persist revoked JWT/HMAC `jti`s in `kaaval_redis` (`SETEX kaaval:auth:revoked:<jti> <remaining_ttl> 1`) with in-memory fallback when Redis is unavailable.
   - Remove hardcoded passcodes from `frontend/src/App.jsx` auto-fill presets (or gate demo quick-fill behind `import.meta.env.DEV`).

3. **Fix Legal Document Filename Collisions & Nodal Signature Consistency (`backend/app/legal/doc_generator.py`, `backend/app/main.py`)**
   - Include `ncrp_complaint_id` (sanitized) in generated filenames: e.g., `Sec79_3b_Notice_{safe_cid}_{safe_domain}.docx`, `Sec63_BSA_Certificate_{safe_cid}_{safe_domain}.docx`, `Sec94_BNSS_Notice_{safe_cid}_{safe_domain}.docx`, `BNSS_Freeze_Draft_{safe_cid}_{safe_domain}.docx`.
   - Ensure `generate_legal_pack()` appends `Nodal Approver: {rec['nodal_approved_by']}` identically to `approve_sec79_takedown()` when `nodal_approval_status == "Approved"`.

4. **Fix Evidence Vault Soft-Delete / Chain Continuity (`backend/app/main.py`, `backend/app/db/migrations.py`)**
   - Preserve `evidence_vault` hash-chain continuity during `delete_complaint()`: either mark complaints/evidence as `is_archived` (preserving cryptographic chain rows) or disallow hard-deleting `evidence_vault` rows when downstream chained rows exist.
   - Resolve `evidence_store/` paths against a project-root `BASE_DIR` constant instead of process CWD.

---

## Phase 2 — Scoring, Taxonomy & Threat-Feed Completeness

5. **Reconcile `config/rules.yaml` with `risk_engine.py` & `App.jsx`**
   - Implement evaluators or remove/mark inactive flags for `COR_03` and `PAY_03, PAY_06, PAY_08, PAY_09, PAY_10, PAY_14, PAY_15` in `backend/app/scoring/risk_engine.py` so the risk denominator accurately reflects implemented rules.
   - Load `VALID_21_CATEGORIES` in `risk_engine.py` and serve it from `/api/rules` to `App.jsx` so Tab 3 YAML edits stay in sync with both AI classification and officer dropdowns.
   - Update `_llm_classify_fallback()` in `risk_engine.py` to load `OLLAMA_BASE_URL` / `OLLAMA_MODEL` via `os.getenv` and pass `"think": False` to `/api/chat` (matching `extractor.py`).

6. **Seed `blacklist_entries` on Fresh DB & Add Local Threat-Feed Sync (`db/init.sql`, `backend/app/db/migrations.py`)**
   - Seed baseline `TN_Police_Whitelist` (official Indian bank/gov domains) and sample threat entries idempotently in `migrations.py` / `init.sql`.
   - Add a `POST /api/threat-feeds/sync` (or background task) reading `config/rules.yaml:threat_feeds` (`URLhaus` / `OpenPhish`) into `blacklist_entries` when enabled and reachable.

7. **Fix Multi-Complaint Queue & Export Visibility (`backend/app/main.py`)**
   - Replace `SELECT DISTINCT ON (i.normalized_value)` in `list_assessments()`, `_execute_agentic_pipeline()`, and `export_24_column_consolidated()` with per-`(complaint_id, normalized_value)` or explicit `latest_only` filter so separate complaints targeting shared free-hosting domains are never hidden.

---

## Phase 3 — Zone B, Monitoring & Local AI Verification

8. **Harden Zone B DNS Pinning & Monitoring Client Reuse (`sandbox-worker/collector.py`, `backend/app/monitoring/domain_monitor.py`)**
   - Pin resolved public IPs in `resolve_and_validate_redirects` / Chromium (`--host-resolver-rules` or custom transport) to eliminate DNS-rebinding TOCTOU between `is_blocked_host()` and Chromium's socket connection.
   - Route `domain_monitor.py` probes through `fetch_zone_b_raw(..., force_rescan=True)` so drift monitoring inherits cross-zone SHA-256 verification and autonomous mobile retry on 403/cloaked domains.

9. **Ensure `migrations.py` Parity & Full Containerization (`backend/app/db/migrations.py`, `docker-compose.yml`)**
   - Add `CREATE UNIQUE INDEX IF NOT EXISTS idx_indicators_unique_comp_type_val ON indicators(complaint_id, indicator_type, normalized_value);` to `migrations.py`.
   - Add Zone A backend (`Dockerfile.backend`) and Frontend (`frontend/Dockerfile`) services (or documented compose profile) so the entire stack starts with one command.

10. **Execute Missing Live Integration & Benchmark Tests**
    - Start local Ollama (`ollama serve` with `qwen3.5:4b`) and run `POST /api/ingest/ncrp?use_llm=true`, `POST /api/ingest/letter` (`.pdf`, `.docx`, `.doc`), `.xlsx` upload, live `qr-sbi.png` decoding, live WHOIS/ASN capture, multi-complaint `GET /api/graph/fraud-ring` with `upi_transactions_sample.csv`, `POST /api/monitor/run`, and `GET /api/export/consolidated`.
    - Update `benchmarks/run_eval.py` and `benchmarks/test_real_world.py` to authenticate via `/api/auth/login` and pass Bearer tokens, then execute both benchmarks to record verified baseline metrics.
