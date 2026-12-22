# Kaaval-AI — Independent Security Validation Report

**Audit Date:** 2026-12-21  
**Role:** Independent Application Security Tester  
**Scope:** End-to-end security review and local mock-controlled testing of Zone A (`backend/app/auth.py`, `backend/app/security.py`, `backend/app/main.py`, `backend/app/db/connection.py`, `backend/app/legal/doc_generator.py`, `backend/app/cache/redis_client.py`), Zone B (`sandbox-worker/ssrf_guard.py`, `sandbox-worker/collector.py`, `sandbox-worker/Dockerfile`, `docker-compose.yml`), and Frontend (`frontend/src/App.jsx`).  
**Constraint Compliance:** No source code was modified. All tests used local automated test harnesses and controlled mocks with zero external traffic or real private infrastructure access.

---

## 1. Executive Summary

The recent security hardening changes resolved major baseline P0 issues—removing hardcoded auth/DB secrets, adopting Argon2id password hashing, enforcing Bearer + granular permission checks across sensitive endpoints, adding CSRF/Origin checks, restricting CORS, adding sliding-window rate limiting, validating upload magic bytes, canonicalizing file paths against traversal, and introducing IP-pinned SSRF protection in `sandbox-worker/ssrf_guard.py`.

**However, passing the existing test suite (`24/24` tests in `backend/tests/`) does NOT mean the application is secure.** Independent inspection and adversarial testing identified **10 security defects (2 High, 5 Medium, 3 Low)**, including an unpinned/unvalidated TLS socket SSRF bypass in Zone B's `collect_domain_intel()`, hash-chain corruption on complaint deletion, missing rate limits on heavy export/vault-hashing endpoints, a Redis rate-limiter quota-extension bug, incomplete `rules.yaml` validation allowing pipeline DoS, and unattributed complaint ingestion audit logs.

---

## 2. Control-by-Control Validation Matrix (Controls 1–19)

| # | Security Control | Validation Status | Observed Evidence & Residual Gaps |
| :-: | :--- | :---: | :--- |
| **1** | **Authentication enforcement** | **PASS (with gap)** | All 27 sensitive GET/POST/DELETE endpoints return `401` when unauthenticated; missing/short `KAAVAL_AUTH_SECRET` fails closed (`RuntimeError`); logout revokes token `jti` in Redis + memory; forged tokens fail (`401`). **Gap:** `GET /api/auth/roles` is public (`200`), and `App.jsx` stores Bearer/CSRF tokens in `localStorage`. |
| **2** | **Password hashing** | **PASS (with minor gap)** | Upgraded from static-salt PBKDF2 to per-password salted **Argon2id** (`time_cost=3, memory_cost=65536, parallelism=4`). Legacy hardcoded passwords return `401`; unconfigured roles stay disabled. **Gap:** Unknown/unconfigured usernames skip `verify_password()`, creating a login timing difference. |
| **3** | **Role-based authorisation** | **PASS (with defects)** | `require_permissions(...)` enforces granular permissions across `admin`, `analyst`, `investigating_officer`, and `nodal_officer`; `verify_assessment`, `update_rules_yaml`, and `delete_complaint` now use server-derived `current_user["officer_id"]`. **Gap:** `ingest_ncrp_file` and `ingest_complaint_letter` still log hardcoded agent strings in `audit_log`; `delete_complaint` breaks `evidence_vault` hash chains. |
| **4** | **Unauthenticated access to protected endpoints** | **PASS** | All 27 sensitive endpoints tested returned HTTP `401` without a Bearer token. (`GET /health` and `GET /api/auth/roles` are intentionally unauthenticated.) |
| **5** | **Analyst vs. nodal officer permissions** | **PASS** | Tested `analyst` blocked (`403`) from `verify`, `approve-takedown`, `generate-legal`, `GET /api/download/legal/*`, `POST /api/rules`, `POST /api/monitor/run`, and `DELETE /api/complaints/*`, while `nodal_officer` is permitted (`200`). `admin` is blocked from `POST /api/pipeline/run`, `verify`, `approve-takedown`, and legal notices (`403`). |
| **6** | **Evidence file access restrictions** | **PASS** | Legacy unauthenticated `StaticFiles("/evidence")` mount was removed; `GET /api/evidence/{filename}` requires `evidence:read`, resolves strictly inside `EVIDENCE_DIR` for `.png/.jpg/.jpeg/.html`, and serves `.html` with `Content-Security-Policy: sandbox; default-src 'none'`. |
| **7** | **Export permissions** | **PASS (with CWE-1236 gap)** | `GET /api/export/consolidated` and `GET /api/download/report` require `exports:read` (`401` unauthenticated). **Gap:** Exports include full victim narratives/URLs for `analyst` without rate limiting and lack CSV/Excel formula-injection sanitization. |
| **8** | **File-upload validation** | **PARTIAL PASS** | Extension allowlists, filename regex sanitization, `MAX_UPLOAD_BYTES` (`15 MB` -> `413`), and magic-byte header checks (`.pdf`, `.xlsx`, `.docx`, `.doc`, `.csv`, `.txt`) are enforced. **Gaps:** `.csv`/`.txt` NUL-byte check inspects only first `8192` bytes (NUL bytes past offset 8192 returned `200`); `.doc` allows arbitrary ASCII text; `.xlsx` lacks decompression/zip-bomb limits. |
| **9** | **Directory traversal handling** | **PASS** | `sanitize_filename()` + `safe_resolve_under_dir()` reject `..`, `/`, `\`, `\x00`, invalid chars, and symlink escapes via `.resolve().relative_to(base_resolved)`. Note: `doc_generator.py` still overwrites same-domain `.docx` files across complaints. |
| **10** | **CORS configuration** | **PASS** | Wildcard `*` removed; `get_allowed_cors_origins()` restricts to `KAAVAL_CORS_ORIGINS` (`http://127.0.0.1:5173,http://localhost:5173`), `allow_credentials=False`, explicit methods/headers; `evil.example` and `Origin: null` receive no ACAO header and fail CSRF (`403`). |
| **11** | **Sensitive endpoint rate limiting** | **PARTIAL PASS** | `SlidingWindowRateLimiter` enforces `429` + `Retry-After` on login (`10/60s`), ingest, pipeline, verify, legal, approval, rules, monitor, and delete. **Gaps:** Heavy read/disk endpoints (`/api/export/consolidated`, `/api/download/report`, `/api/vault/verify-chain`, `/api/graph/*`) have **no** rate limit; Redis pipeline runs `zadd` before checking limit; login is not throttled per username. |
| **12** | **Secret management** | **PASS (runtime config gap)** | Code fails closed if `KAAVAL_AUTH_SECRET` (<32 bytes) or `POSTGRES_PASSWORD` is missing; hardcoded frontend passwords removed. **Gap:** Workspace `.env` has not yet been updated with `KAAVAL_AUTH_SECRET` or `*_PASSWORD_HASH` and retains weak local dev passwords + UTF-8 BOM. |
| **13** | **IPv4 SSRF protection** | **PARTIAL PASS** | `ssrf_guard.py` blocks `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, obfuscated decimal/hex/octal/shortened IPv4 (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`), metadata hosts, userinfo `@`, `\`, and non-HTTP schemes/ports. **Gaps:** Trailing-dot `127.0.0.1.` falls through to `DNS_FAIL` instead of `403`; **`collect_domain_intel()` bypasses `ssrf_guard` on port 443**. |
| **14** | **IPv6 SSRF protection** | **PASS** | Blocks `::1`, `::`, `fc00::/7` (incl. `fd00:ec2::254`), `fe80::/10`, `ff00::/8`, `::ffff:0:0/96` (both dotted and hex-mapped `::ffff:7f00:1`, `::ffff:a9fe:a9fe`), `2002::/16` (6to4), `2001::/32` (Teredo), `64:ff9b::/96` (NAT64), `::127.0.0.1`, and zone IDs (`%eth0`). |
| **15** | **Private & loopback destination blocking** | **PARTIAL PASS** | Blocked across `resolve_and_pin_url()`, `pinned_http_fetch()`, and `route_guard()`. **Gap:** `collect_domain_intel()` (`collector.py:185-196`) accepts unvalidated `req.domain` and calls `s.connect((domain, 443))` directly without IP validation. |
| **16** | **Redirect destination validation** | **PASS** | `resolve_and_validate_redirects_pinned()` uses `follow_redirects=False` and revalidates every `3xx` `Location` target via `resolve_and_pin_url()`; `route_guard` revalidates `3xx` redirects in Playwright (`302 -> 169.254.169.254` blocked with `SSRFBlockedError` / `403`). |
| **17** | **DNS rebinding protections** | **PARTIAL PASS** | `pinned_http_fetch()` resolves DNS once and connects directly to the pinned public IP with `Host` and TLS `sni_hostname` preserved (verified with rebinding mock resolver). **Gap:** `collect_domain_intel()` performs a separate, unpinned `s.connect((domain, 443))` after capture, remaining vulnerable to DNS rebinding on port 443. |
| **18** | **Connection timeouts** | **PASS** | `pinned_http_fetch` enforces `CONNECT_TIMEOUT_SECONDS` (`5.0s`) and `READ_TIMEOUT_SECONDS` (`10.0s`) + `MAX_RESPONSE_BYTES` (`5 MB`); Playwright `page.goto` enforces `18000ms` timeout; DNS/WHOIS/SSL helpers use `3–4s` timeouts. |
| **19** | **Browser sandbox restrictions** | **PARTIAL PASS** | Docker container runs with `cap_drop: ALL`, `no-new-privileges: true`, `mem_limit: 1g`, `pids_limit: 256` on isolated `zone_b_egress_net`; Playwright enforces `accept_downloads=False`, `--host-resolver-rules=MAP * ~NOTFOUND`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and `route_guard` interception. **Gaps:** Chromium runs with `--no-sandbox`; `page.route("**/*")` does not explicitly intercept `ws://`/`wss://` to raw IP literals via `route_web_socket`. |

---

## 3. Executed Automated Test Suites

| Suite / Command | Result | Scope & Conditions |
| :--- | :---: | :--- |
| `backend\.venv\Scripts\python.exe -m unittest discover -s backend/tests -v` | **24 / 24 PASS** (`18.687s`) | `test_security_hardening.py` (10 tests) + `test_payment_intel_and_risk.py` (14 tests) using mocked DB/Redis/HTTP transports. |
| Independent Adversarial Security Suite (`backend\.venv\Scripts\python.exe -` stdin harness) | **17 PASS / 5 FAIL** | Tested all 27 unauthenticated endpoints (`401`), forged privilege-escalation JWT/HMAC token (`401`), RBAC boundaries, malformed `rules.yaml` (`FAIL`), CSV NUL bytes past 8192 (`FAIL`), IPv4/IPv6/obfuscated/trailing-dot SSRF edge cases, `collector.py` `s.connect` (`FAIL`), `/api/auth/roles` enumeration (`FAIL`), CSRF cookie/origin rejection, and ingest `audit_log` actor (`FAIL`). |
| Targeted Follow-up Verification (`backend\.venv\Scripts\python.exe -` stdin harness) | **Executed** | Verified `http://127.0.0.1./` and `http://metadata.google.internal./` return `DNSResolutionError` (`DNS_FAIL`) instead of `SSRFBlockedError`; verified `POST /api/ingest/ncrp` logs `audit_log.actor = 'agent_1_extractor'`; verified Redis rate-limiter pipeline runs `zadd` on rejected (`429`) requests. |

---

## 4. Security Findings (Classified by Severity)

### Finding 1 — **High:** Unpinned & Unvalidated SSRF / DNS Rebinding Bypass on Port 443 in `collect_domain_intel()`
- **File Path:** `sandbox-worker/collector.py` (`L185-196`, `L203-219`, `L480`)
- **Relevant Function:** `collect_domain_intel()`, `collect_url()`
- **Reproduction Method:**
  1. Send `POST /collect` with `{"url": "https://example.com", "domain": "127.0.0.1"}` (or an internal service hostname / `169.254.169.254`), OR
  2. Supply a domain whose DNS returns a public IP during `resolve_and_validate_redirects` / `route_guard` and rebinds to `127.0.0.1` / `10.0.0.5` before `collect_domain_intel()` executes.
  3. `collect_url()` sets `target_domain = (req.domain or host).lower()` without validating `req.domain` through `ssrf_guard.resolve_and_pin_url()`, and `collect_domain_intel()` executes `s.connect((domain, 443))` using a raw unpinned `socket.socket()`.
- **Security Impact:** Allows an attacker who controls `req.domain` or DNS TTL=0 rebinding to bypass `ssrf_guard` and initiate arbitrary DNS, WHOIS, and TLS/TCP connections to internal/loopback port 443 services from Zone B.
- **Recommended Correction:**
  - Validate `req.domain` via `ssrf_guard.resolve_and_pin_url()` (or reject mismatched `req.domain` not matching the validated `url` hostname).
  - Pass the already-pinned IP from `PinnedTarget` into `collect_domain_intel()` and connect to `(pinned_ip, 443)` with `server_hostname=domain` (never resolving `(domain, 443)` a second time).

---

### Finding 2 — **High:** Hard-Deleting `evidence_vault` Rows Breaks Cryptographic Hash Chain
- **File Path:** `backend/app/main.py` (`L1414-1495`)
- **Relevant Function:** `delete_complaint()`
- **Reproduction Method:**
  1. Ingest and scan two complaints (`C1` and `C2`) so `evidence_vault` contains chained rows `E1 -> E2` (`E2.prev_record_hash == E1.record_hash`).
  2. As `admin` or `nodal_officer`, call `DELETE /api/complaints/C1`.
  3. `delete_complaint()` executes `DELETE FROM evidence_vault WHERE indicator_id = ANY(%s::uuid[])`, removing `E1` while `E2.prev_record_hash` still points to `E1.record_hash`.
  4. Call `GET /api/vault/verify-chain` -> returns `chain_integrity: "TAMPERED"` (`Broken prev_record_hash linkage`).
- **Security Impact:** Destroys cryptographic non-repudiation of subsequent Section 63(4)(c) BSA evidence records in the vault, invalidating forensic chain verification across unrelated cases.
- **Recommended Correction:** Replace hard deletion of `evidence_vault` rows with soft-archival (`is_archived = TRUE` on `complaints` / `risk_assessments`) while retaining `evidence_vault` rows intact, or disallow deleting complaints that have downstream chained `evidence_vault` records.

---

### Finding 3 — **Medium:** Missing Rate Limits on Heavy Export/Verify Endpoints & Redis Pipeline `zadd` Bug
- **File Path:** `backend/app/main.py` (`L420-436`, `L1101-1104`, `L1269-1275`), `backend/app/security.py` (`L106-135`, `L138-153`)
- **Relevant Function:** `export_24_column_consolidated()`, `download_consolidated_xlsx()`, `verify_evidence_chain()`, `SlidingWindowRateLimiter.check()`, `rate_limit()`
- **Reproduction Method:**
  1. Call `GET /api/export/consolidated`, `GET /api/download/report`, or `GET /api/vault/verify-chain` repeatedly with a valid `analyst` token — no `429` is ever returned.
  2. Under Redis mode, inspect `SlidingWindowRateLimiter.check()` (`security.py:113-118`): `pipe.zadd(...)` executes unconditionally before `if int(count) > max_requests:`. Verified via mock Redis pipeline (`pipeline_calls: ['zremrangebyscore', 'zadd', 'zcard', 'expire', 'execute']`).
- **Security Impact:** An authenticated low-privilege user (`analyst`) can trigger repeated full-table exports with disk writes and full `evidence_store/` SHA-256 rehashing (CPU/disk DoS). Under Redis, repeated blocked login/API requests extend the sliding window, locking out legitimate users behind shared NATs/proxies.
- **Recommended Correction:**
  - Add `rate_limit(...)` to `/api/export/consolidated`, `/api/download/report`, `/api/vault/verify-chain`, and `/api/graph/*`.
  - In Redis mode, check `zcard` before `zadd` (or use an atomic Lua script that only inserts when `count < max_requests`), and add per-username throttling on `/api/auth/login`.

---

### Finding 4 — **Medium:** Weak `POST /api/rules` Schema Validation Allows Scoring Pipeline DoS
- **File Path:** `backend/app/main.py` (`L1222-1248`)
- **Relevant Function:** `update_rules_yaml()`
- **Reproduction Method:**
  - Send `POST /api/rules` as `nodal_officer`/`admin` with `{"raw_yaml": "thresholds: broken_string\n"}`.
  - Observed HTTP `200` (`{"status": "updated", "thresholds": "broken_string", ...}`).
- **Security Impact:** Overwrites `config/rules.yaml` with structurally invalid configuration (missing `low_max`/`medium_max`/`high_max`, `website_red_flags`, `payment_red_flags`), causing `evaluate_dual_risk()` (`risk_engine.py`) to crash with `TypeError`/`KeyError` (`500`) across all investigations and monitoring runs.
- **Recommended Correction:** Validate `parsed` against a strict Pydantic model enforcing `thresholds` numeric keys (`low_max < medium_max < high_max`), non-empty `website_red_flags` / `payment_red_flags` lists with valid `id` and numeric `weight`, and `fraud_categories` before writing `RULES_FILE`.

---

### Finding 5 — **Medium:** Incomplete Upload Signature Validation & CSV/XLSX Formula Injection
- **File Path:** `backend/app/security.py` (`L194-213`), `backend/app/main.py` (`L183-189`, `L1058-1094`)
- **Relevant Function:** `_validate_file_signature()`, `_build_consolidated_export()`
- **Reproduction Method:**
  1. Upload a `.csv` with NUL bytes placed after byte `8192` (`b"col1,col2\n" + b"a,b\n"*2200 + b"\x00\x00evil\n"`) to `POST /api/ingest/ncrp?use_llm=false` -> observed HTTP `200` (not `400`).
  2. Ingest a complaint whose `ncrp_complaint_id` or `url` begins with `=cmd|'/C calc'!A0` or `@SUM(...)`, then call `GET /api/export/consolidated`. `_build_consolidated_export()` writes the unescaped string directly into `.csv` and `.xlsx`.
- **Security Impact:** Partial NUL-byte/binary checks allow malformed data past offset `8192`, unbounded `.xlsx` decompression in `pd.read_excel()` risks memory exhaustion, and exported reports are vulnerable to Spreadsheet Formula Injection (CWE-1236) when opened in Excel.
- **Recommended Correction:** Scan the full uploaded buffer for NUL bytes and UTF-8/Latin-1 validity on `.csv`/`.txt`, enforce ZIP uncompressed-size checks on `.xlsx`/`.docx` before `openpyxl`/`pandas` parsing, and prefix cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` with `'` in `_build_consolidated_export()`.

---

### Finding 6 — **Medium:** Ingest Endpoints Log Hardcoded Agent Names Instead of Authenticated Officer Identity
- **File Path:** `backend/app/main.py` (`L302-319`, `L641-658`)
- **Relevant Function:** `ingest_ncrp_file()`, `ingest_complaint_letter()`
- **Reproduction Method:**
  - Call `POST /api/ingest/ncrp?use_llm=false` as `analyst_ccw` (`Analyst_CCW_TN01`).
  - Observed `audit_log` insert used `actor = 'agent_1_extractor'` instead of `Analyst_CCW_TN01` (and `ingest_complaint_letter` uses `'agent_1_letter_intake'`).
- **Security Impact:** Violates audit non-repudiation: when `ON CONFLICT (ncrp_complaint_id) DO UPDATE` overwrites an existing complaint's narrative/suspect fields, the `audit_log` fails to record which authenticated user performed the modification.
- **Recommended Correction:** Write `current_user["officer_id"]` (plus `current_user["role"]` in `details`) to `audit_log` in both `ingest_ncrp_file()` and `ingest_complaint_letter()`.

---

### Finding 7 — **Medium:** Unauthenticated Role/Username Enumeration (`GET /api/auth/roles`) & Frontend `localStorage` Token Storage
- **File Path:** `backend/app/main.py` (`L116-118`), `backend/app/auth.py` (`L213-221`, `L340-350`), `frontend/src/App.jsx` (`L76-80`, `L164-166`)
- **Relevant Function:** `get_station_roles()`, `list_public_roles()`, `authenticate_station_user()`
- **Reproduction Method:**
  - Call `GET /api/auth/roles` without any `Authorization` header -> returns HTTP `200` with all 4 station usernames (`admin_ccw`, `analyst_ccw`, `io_chennai_01`, `dig_nodal_tn`), officer IDs, permissions, and `configured` status.
  - Inspect `frontend/src/App.jsx:76-77, 164-166` -> stores `kaaval_auth_token` and `kaaval_csrf_token` in `localStorage`.
- **Security Impact:** Gives unauthenticated attackers an exact list of active station usernames and roles for targeted credential brute-forcing, while `localStorage` exposes session tokens to any XSS vulnerability on the frontend origin.
- **Recommended Correction:** Restrict `GET /api/auth/roles` to authenticated users (or remove `username`, `officer_id`, and `configured` from public output), run a dummy Argon2id verification on unknown/unconfigured accounts to eliminate timing leakage, and migrate session tokens to `HttpOnly; SameSite=Strict` cookies (paired with the existing `X-CSRF-Token` validation).

---

### Finding 8 — **Low:** Trailing-Dot Hostnames Bypass Literal/Metadata Blocklists (`DNS_FAIL` vs `403`) & `ALLOWED_DEMO_HOST` Risk
- **File Path:** `sandbox-worker/ssrf_guard.py` (`L173`, `L193-209`)
- **Relevant Function:** `validate_url_syntax()`, `resolve_and_pin_url()`
- **Reproduction Method:**
  - Call `ssrf_guard.resolve_and_pin_url("http://127.0.0.1./")` or `ssrf_guard.resolve_and_pin_url("http://metadata.google.internal./")`.
  - Observed `DNSResolutionError: DNS_FAIL` instead of `SSRFBlockedError` (`403`).
- **Security Impact:** Trailing-dot targets bypass `BLOCKED_METADATA_HOSTS` and `_parse_obfuscated_ip()`, causing inconsistent error handling (`200` offline payload vs `403` SSRF block). Additionally, if `ALLOWED_DEMO_HOST` is misconfigured to an IP literal (`127.0.0.1`), `host not in BLOCKED_METADATA_HOSTS` does not reject non-metadata private IPs.
- **Recommended Correction:** Normalize `host = host.rstrip(".")` in `validate_url_syntax()` before blocklist/IP checks, and reject `is_explicit_demo` whenever `_parse_obfuscated_ip(demo_host)` is non-None.

---

### Finding 9 — **Low:** Browser Sandbox Weaknesses (`--no-sandbox` & WebSocket Interception Gap)
- **File Path:** `sandbox-worker/collector.py` (`L251-263`, `L279-325`)
- **Relevant Function:** `collect_url()`, `route_guard()`
- **Reproduction Method:**
  - Static inspection of `collector.py:254`: Chromium launches with `--no-sandbox`, and `page.route("**/*", route_guard)` intercepts HTTP/HTTPS requests without registering `page.route_web_socket`.
- **Security Impact:** If a malicious site exploits a Chromium renderer vulnerability, `--no-sandbox` removes Chromium's internal OS/seccomp layer (leaving only Docker's `cap_drop: ALL` and `zone_b_egress_net`). Additionally, `ws://` / `wss://` connections to raw IP literals are not intercepted by `page.route` (though `zone_b_egress_net` isolates Zone B from Zone A's `zone_a_offline_net`).
- **Recommended Correction:** Use a custom Chromium seccomp profile or user-namespace sandbox in Docker instead of `--no-sandbox` where supported, and register `page.route_web_socket("**/*", ...)` to abort all `ws://`/`wss://` targets (or validate them via `ssrf_guard`).

---

### Finding 10 — **Low:** Unmigrated Workspace `.env`, Legal Filename Collisions & Unvalidated Review Strings
- **File Path:** `.env`, `backend/app/legal/doc_generator.py` (`L17-23`), `backend/app/main.py` (`L667-676`)
- **Relevant Function:** `_safe_legal_out_path()`, `OfficerReviewRequest`
- **Reproduction Method:**
  - Inspect `.env` (missing `KAAVAL_AUTH_SECRET` and `KAAVAL_*_PASSWORD_HASH`; contains UTF-8 BOM and `kaaval_local_dev_2026`).
  - Inspect `_safe_legal_out_path()` (`doc_generator.py:17`): filenames omit `ncrp_complaint_id`, causing multi-complaint overwrites on shared domains.
  - Inspect `OfficerReviewRequest`: `verification_status` and `final_category` accept arbitrary strings (`str`) without enum/taxonomy validation.
- **Recommended Correction:** Populate `.env` from `.env.example` with strong random `KAAVAL_AUTH_SECRET` + Argon2id hashes (without UTF-8 BOM), include sanitized `ncrp_complaint_id` in `_safe_legal_out_path()`, and constrain `OfficerReviewRequest` fields via `Literal`/taxonomy validation.
