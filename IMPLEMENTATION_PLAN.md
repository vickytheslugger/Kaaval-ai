# Kaaval-AI — Prioritized Implementation & Remediation Plan

**Updated:** 2026-12-22 (Post-`FINAL_QA_REPORT.md` Remediation Pass)

This plan tracks resolved security, correctness, and workflow hardening items as well as the remaining deployment/runtime actions before unattended production rollout.

---

## Phase 1 — Security, Integrity & Startup Hardening

1. **RBAC, Strict Auth & Protected Reads/Downloads (`backend/app/auth.py`, `backend/app/main.py`, `frontend/src/App.jsx`) — RESOLVED**
   - Fail-closed `KAAVAL_AUTH_SECRET`, Argon2id password hashes (`*_PASSWORD_HASH`), Redis-backed `jti` revocation (`kaaval:auth:revoked:<jti>`) with in-memory fallback, strict `KAAVAL_CORS_ORIGINS` allowlist, security headers, CSRF double-submit protection, and authenticated `/api/auth/roles`.
   - Server-derived `current_user["officer_id"]` enforced across complaint ingest (`agent_1_*` removed), verification, policy updates, and deletion audit trails.
2. **Evidence Vault Hash-Chain Preservation & Export Safety (`backend/app/main.py`, `db/init.sql`, `backend/app/db/migrations.py`, `backend/app/evidence/vault.py`) — RESOLVED**
   - `evidence_vault` extended with deterministic `manifest` + `manifest_sha256`, `evidence_source`, `complaint_reference`, `payment_findings`, and failed-access preservation.
   - `delete_complaint()` now archives/redacts `complaints` (`is_archived = TRUE`) and sets `evidence_vault.indicator_id` FK to `ON DELETE RESTRICT`, preserving `prev_record_hash` and `record_hash` chain integrity (`INTACT`).
   - `_build_consolidated_export()` escapes spreadsheet formulas (CWE-1236) and uses `DISTINCT ON (c.id, i.normalized_value)` so multiple complaints targeting shared hosts are retained.
3. **API Rate Limits, Rules Schema Validation & Full Upload Checks (`backend/app/main.py`, `backend/app/security.py`) — RESOLVED**
   - Added rate limits to export, consolidated report, vault verify, graph, and roles endpoints; fixed Redis sliding-window `zrem` cleanup on rejections; enforced full-payload NUL checks on text/CSV/JSON uploads and strict schema validation in `POST /api/rules`.

---

## Phase 2 — Payment Scoring, Extraction, Domain/Threat Intel & Legal Outputs

4. **Obfuscated `[.]` URL Crash & Payment False Positives (`payment_intel.py`, `risk_engine.py`, `extractor.py`) — RESOLVED**
   - Fixed `ValueError: Invalid IPv6 URL` crash in `_apex_host()` / `extract_payment_intelligence()` via URL deobfuscation and `urlparse()` exception guard.
   - Fixed `PAY_10` (`upi://pay` exclusion from `external_payment_domains`), `PhonePe PG` UPI leakage, `PAY_15` true identifier rotation, `PAY_04` verified merchant QR exemption, `PAY_13` recognised-gateway `Unknown QR` suppression, `PAY_08` advisory exemption, `PAY_09` denominator accuracy, and non-PSP VPA rejection (`root@bastion`, `test@localhost`).
   - Reconciled all 21 `fraud_categories` between `config/rules.yaml`, `risk_engine.py`, and `App.jsx`.
5. **Local AI Structured Taxonomy Guard & Dual-Format Notices (`local_ai.py`, `doc_generator.py`) — RESOLVED**
   - Enforced JSON Schema `enum` categories in `classify_with_local_ollama()`.
   - Enforced two-stage verification + Nodal Officer approval before generating DOCX/PDF (`pymupdf`) statutory drafts (`DRAFT FOR AUTHORISED LEGAL REVIEW` banner, non-auto-submission).

---

## Phase 3 — Zone B SSRF, Benchmarks & Remaining Unresolved Deployment Items

6. **Zone B SSRF Hardening (`sandbox-worker/ssrf_guard.py`, `sandbox-worker/collector.py`) — RESOLVED (Unit-Tested; Live Docker Container Rebuild Needed)**
   - Stripped trailing dots (`http://127.0.0.1./`) in `validate_url_syntax()` and validated `req.domain` in `collect_url()`.
   - **Remaining:** Rebuild/restart `kaaval_zone_b_sandbox` container so running container picks up updated `ssrf_guard.py` / `collector.py`.
7. **Benchmark Authentication & Overwrite Safety (`benchmarks/run_eval.py`, `benchmarks/test_real_world.py`) — RESOLVED (Code Updated; Pending Live Execution)**
   - Added `/api/auth/login` env-var auth and prevented `test_real_world.py` from overwriting `datasets/real_world_audit_batch.csv` when external feeds are unreachable.
8. **Remaining Unresolved Deployment & Non-Blocker Items (Do Not Mark Production-Ready Until Completed):**
   - **Local `.env` Secrets Provisioning:** `.env` still requires operator-generated `KAAVAL_AUTH_SECRET` (>= 32 bytes) and Argon2id `KAAVAL_*_PASSWORD_HASH` entries before Zone A `uvicorn` will boot (`load_dotenv(encoding="utf-8-sig")` now handles UTF-8 BOM safely).
   - **Live DB Migration & Live Smoke Suite:** Run `uvicorn backend.app.main:app` against live PostgreSQL once `.env` secrets are provisioned so `ensure_schema_migrations()` applies all new columns/tables (`complaints.is_archived`, `evidence_vault` manifest columns, `domain_monitor_config`, `domain_monitor_alerts`), then re-run `benchmarks/run_eval.py` and `benchmarks/test_real_world.py` live.
   - **Zone A / Frontend Dockerfiles & Compose Services:** Still host-managed outside `docker-compose.yml` if single-command containerization is required.
   - **Low-Priority Sandbox / UI Items:** Playwright Chromium `--no-sandbox` / WebSocket (`ws://`/`wss://`) route interception hardening, `client-side localStorage` token storage vs HttpOnly cookie migration for multi-origin deployments, and `7` `oxlint` React hook/effect warnings in `frontend/src/App.jsx`.
