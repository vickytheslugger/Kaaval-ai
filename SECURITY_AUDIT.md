# Kaaval-AI — Security Audit & Hardening Report

**Audit & Hardening Date:** 2026-12-21  
**Scope:** Zone A FastAPI backend (`backend/app/auth.py`, `backend/app/security.py`, `backend/app/main.py`, `backend/app/db/connection.py`, `backend/app/legal/doc_generator.py`, `backend/app/monitoring/domain_monitor.py`), Zone B Sandbox (`sandbox-worker/ssrf_guard.py`, `sandbox-worker/collector.py`, `sandbox-worker/Dockerfile`), and Frontend Auth/Download Integration (`frontend/src/App.jsx`).

---

## 1. Audited Weaknesses & Remediations

| Area | Weakness Identified | Fix Implemented | File(s) |
| :--- | :--- | :--- | :--- |
| **Authentication** | Hardcoded HMAC signing fallback (`kaaval-local-station-secret-2026`), hardcoded default role passcodes (`kaaval-analyst-2026`, `kaaval-io-2026`, `kaaval-nodal-2026`), hardcoded DB fallback password (`kaaval_local_dev_2026`), and hardcoded frontend preset passwords | Removed all hardcoded production secrets, passwords, and DB fallbacks. `KAAVAL_AUTH_SECRET` (>= 32 bytes) and `POSTGRES_PASSWORD` now fail closed if unset. Unconfigured roles remain disabled. Removed hardcoded passcodes from `App.jsx`. | `backend/app/auth.py`, `backend/app/db/connection.py`, `frontend/src/App.jsx` |
| **Password Hashing** | Static shared salt PBKDF2 (`_PBKDF2_SALT = b"kaaval-ai-station-rbac-v1"`) | Upgraded to per-password salted **Argon2id** (`argon2-cffi`, `time_cost=3`, `memory_cost=65536`, `parallelism=4`). | `backend/app/auth.py`, `backend/requirements.txt` |
| **Token Revocation** | Process-local in-memory `_REVOKED_JTIS` set lost on restart/workers | Persisted revoked token `jti` entries in Redis (`kaaval:auth:revoked:<jti>`) with TTL and bounded in-memory fallback. | `backend/app/auth.py` |
| **Unauthenticated PII & Evidence** | `GET /api/assessments`, `/api/assessments/{id}`, `/api/indicators`, `/api/graph/*`, `/api/export/consolidated`, `/api/download/*`, `/api/rules`, `/api/monitor/*`, `/api/dashboard/stats`, `/api/vault/verify-chain`, and `StaticFiles("/evidence")` were publicly accessible | Enforced Bearer authentication + granular `require_permissions(...)` across all sensitive endpoints. Replaced static `/evidence` mount with authenticated `GET /api/evidence/{filename}` and updated `App.jsx` to fetch images/downloads via Bearer headers. | `backend/app/main.py`, `frontend/src/App.jsx` |
| **RBAC & Actor Spoofing** | Missing `admin` role; `verify_assessment`, `update_rules_yaml`, and `delete_complaint` recorded client-supplied `officer_id`/`deleted_by` instead of authenticated token identity | Added `admin` role and fine-grained `ROLE_PERMISSIONS` covering complaints, investigations, evidence, exports, assessment modifications, approvals, notices, and monitoring configuration. Enforced server-derived `current_user["officer_id"]` in DB writes and `audit_log`. | `backend/app/auth.py`, `backend/app/main.py` |
| **CORS, Headers & CSRF** | Wildcard `allow_origins=["*"]`, `allow_methods=["*"]`, `allow_headers=["*"]`; missing security headers; no CSRF check | Restricted CORS to `KAAVAL_CORS_ORIGINS` (never `*`) with explicit methods/headers and `allow_credentials=False`. Added `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, and CSP (`sandbox` on HTML evidence). Added `validate_csrf_request` checking `Origin`/`Referer` allowlist and `X-CSRF-Token` against token claims. | `backend/app/security.py`, `backend/app/main.py` |
| **Rate Limiting & Uploads** | No rate limiting on `/api/auth/login` or expensive/mutating endpoints; `/api/ingest/ncrp` & `/api/ingest/transactions` read unbounded bytes without file signature checks | Added sliding-window `rate_limit` dependency (Redis-backed with in-memory fallback) returning HTTP `429` + `Retry-After`. Added `read_and_validate_upload` enforcing `MAX_UPLOAD_BYTES`, extension allowlists, filename sanitization, and magic-byte signature validation. | `backend/app/security.py`, `backend/app/main.py` |
| **Path Traversal** | `doc_generator.py` and file endpoints relied on basic string/basename checks and relative CWD paths | Added `safe_resolve_under_dir` resolving canonical paths relative to `BASE_DIR` (`EVIDENCE_DIR`, `LEGAL_DIR`, `DATASETS_DIR`, `RULES_FILE`) and rejecting traversal, separators, NUL bytes, and unexpected extensions. | `backend/app/security.py`, `backend/app/legal/doc_generator.py`, `backend/app/main.py` |
| **SSRF & Browser Sandbox** | Hardcoded `mock-scams` bypass; DNS rebinding TOCTOU between `is_blocked_host()` and `httpx`/Chromium `route.fetch()`; non-HTTP schemes allowed via `route.continue_()`; no response size cap; domain monitor bypassed `fetch_zone_b_raw()` | Extracted `sandbox-worker/ssrf_guard.py`: blocks non-HTTP/HTTPS schemes, malformed/userinfo/backslash/obfuscated-IP URLs, disallowed ports, IPv4/IPv6 private/loopback/link-local/multicast/reserved/6to4/Teredo/NAT64/mapped ranges, and cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`). Pins resolved public IP at the HTTP connection boundary (`Host` + TLS `sni_hostname`), revalidates all 3xx redirects, enforces timeouts and `MAX_RESPONSE_BYTES`, disables Chromium's native DNS (`--host-resolver-rules=MAP * ~NOTFOUND`) and WebRTC UDP, and routes `domain_monitor.py` through `fetch_zone_b_raw`. | `sandbox-worker/ssrf_guard.py`, `sandbox-worker/collector.py`, `sandbox-worker/Dockerfile`, `backend/app/monitoring/domain_monitor.py` |

---

## 2. Role-Based Access Control (RBAC) Matrix

| Permission / Capability | `admin` | `analyst` | `investigating_officer` | `nodal_officer` |
| :--- | :---: | :---: | :---: | :---: |
| `complaints:read` (`GET /api/indicators`) | Yes | Yes | Yes | Yes |
| `complaints:write` (`POST /api/ingest/*`) | No | Yes | Yes | Yes |
| `complaints:delete` (`DELETE /api/complaints/*`) | Yes | No | No | Yes |
| `investigations:read` (`GET /api/assessments*`, `/api/graph/*`, `/api/dashboard/stats`) | Yes | Yes | Yes | Yes |
| `investigations:run` (`POST /api/pipeline/run`) | No | Yes | Yes | Yes |
| `evidence:read` (`GET /api/evidence/{filename}`) | Yes | Yes | Yes | Yes |
| `evidence:verify` (`GET /api/vault/verify-chain`) | Yes | Yes | Yes | Yes |
| `exports:read` (`GET /api/export/consolidated`, `/api/download/report`) | Yes | Yes | Yes | Yes |
| `assessments:modify` (`POST /api/assessments/{id}/verify`) | No | No | Yes | Yes |
| `notices:generate` (`POST /api/assessments/{id}/generate-legal`, `GET /api/download/legal/*`) | No | No | Yes | Yes |
| `approvals:manage` (`POST /api/assessments/{id}/approve-takedown`) | No | No | No | Yes |
| `monitoring:read` (`GET /api/rules`, `/api/monitor/status`, `/api/monitor/history`, `/api/monitor/config`, `/api/monitor/alerts`) | Yes | Yes | Yes | Yes |
| `monitoring:configure` (`PUT /api/monitor/config`, `POST /api/monitor/run`, `POST /api/monitor/check-drift`, `POST /api/monitor/alerts/{id}/acknowledge`) | Yes | Yes | No | Yes |
| `policy:configure` (`POST /api/rules`) | Yes | No | No | Yes |

---

## 3. Environment Variable Migration Guide

Before starting Zone A or Zone B in any environment, configure the following variables (see [`.env.example`](.env.example)):

1. **Required Signing Secret (`KAAVAL_AUTH_SECRET`)**:
   - Must be at least 32 bytes. Generate with:
     ```bash
     python -c "import secrets; print(secrets.token_urlsafe(48))"
     ```
   - *(Local ephemeral-only dev override: `KAAVAL_ALLOW_EPHEMERAL_DEV_SECRET=true` generates a random per-process key at runtime—never a static string—and must NOT be used in production.)*
2. **Required Database Password (`POSTGRES_PASSWORD`)**:
   - `backend/app/db/connection.py` no longer falls back to a hardcoded password. Ensure `POSTGRES_PASSWORD` (and `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_DB`) are set in `.env`.
3. **Role Passwords (Argon2id Hashes Preferred)**:
   - Unconfigured roles are disabled by default. Set `*_PASSWORD_HASH` (generated via `python -c "from backend.app.auth import hash_password; print(hash_password('...'))"`) for the roles you want active:
     - `KAAVAL_ADMIN_PASSWORD_HASH` (or `KAAVAL_ADMIN_PASSWORD` for dev hashing at startup)
     - `KAAVAL_ANALYST_PASSWORD_HASH` (or `KAAVAL_ANALYST_PASSWORD`)
     - `KAAVAL_IO_PASSWORD_HASH` (or `KAAVAL_IO_PASSWORD`)
     - `KAAVAL_NODAL_PASSWORD_HASH` (or `KAAVAL_NODAL_PASSWORD`)
4. **API & CORS Configuration**:
   - `KAAVAL_CORS_ORIGINS` (default `http://127.0.0.1:5173,http://localhost:5173`)
   - `KAAVAL_MAX_UPLOAD_BYTES` (default `15728640`, i.e., 15 MB)
   - `KAAVAL_RATE_LIMIT_ENABLED` (default `true`)
5. **Zone B SSRF & Sandbox Limits**:
   - `ZONE_B_MAX_RESPONSE_BYTES` (default `5242880`, i.e., 5 MB)
   - `ZONE_B_CONNECT_TIMEOUT` (default `5.0`)
   - `ZONE_B_READ_TIMEOUT` (default `10.0`)
   - `ZONE_B_ALLOWED_PORTS` (default `80,443,8080,8443`)
   - `ALLOWED_DEMO_HOST` (empty by default; only set in isolated Docker Compose demo environments)

---

## 4. Verification Summary

- Verified via `backend/tests/test_security_hardening.py` (mocked DB/Redis/HTTP transports; zero real internal or external network calls) and `backend/tests/test_payment_intel_and_risk.py`.
- Verified frontend production bundle compilation via `npm --prefix frontend run build`.
