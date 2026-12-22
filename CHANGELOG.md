# Changelog

All notable changes to Kaaval-AI are documented in this file.

## [Final QA Remediation] - 2026-12-22

### Fixed
- **High — Obfuscated `[.]` URL Crash (`backend/app/scoring/payment_intel.py`, `backend/app/scoring/risk_engine.py`)**:
  - Added `_deobfuscate_urls()` normalization (`hxxp[s]://`, `[.]`, `(.)`, `[dot]`) across narrative/page inputs and guarded `urlparse()` with `ValueError` handling inside `_apex_host()`, eliminating `ValueError: Invalid IPv6 URL` crashes on obfuscated NCRP complaint narratives (`datasets/ncrp_daily_sample.csv`).
- **High — Evidence Hash-Chain Preservation on Complaint Deletion (`backend/app/main.py`, `db/init.sql`, `backend/app/db/migrations.py`, `backend/app/graph/fraud_ring.py`)**:
  - Added `is_archived` / `archived_at` columns on `complaints`, updated `evidence_vault.indicator_id` FK from `ON DELETE CASCADE` to `ON DELETE RESTRICT`, and updated `delete_complaint()` to archive and redact `complaints` PII while preserving hash-chained `evidence_vault` records and filtering archived complaints from active API/export/graph/stats queries.
- **Medium/Low — Payment Intelligence, Extractor & Local AI False Positives (`payment_intel.py`, `risk_engine.py`, `extractor.py`, `config/rules.yaml`, `local_ai.py`)**:
  - Excluded `upi://` and non-HTTP(S) schemes from `external_payment_domains` (`PAY_10`).
  - Prevented `"PhonePe PG"` / card-only checkout mentions from leaking `"UPI"` mode; fixed `PAY_15` (`repeated_identifier_changes`) to trigger only on true identifier rotation across prior history; exempted verified merchant QR VPAs (`mc=` / `paytmqr`) from `PAY_04`; prevented `Unknown QR` on recognised Razorpay checkouts from triggering `PAY_13`; excluded advisory/awareness gambling warnings from `PAY_08`; restricted `PAY_09` applicability to mismatched non-standard gateway hosts.
  - Restricted un-schemed raw UPI VPA extraction (`extractor.py`) to `KNOWN_UPI_PSP_HANDLES` and rejected system host handles (`localhost`, `bastion`, etc.).
  - Synchronized all 21 categories in `config/rules.yaml` with `VALID_21_CATEGORIES` and enforced JSON Schema `enum` constraints in `classify_with_local_ollama()`.
- **Medium/Low — API Security, Validation, Rate Limiting, Exports & Zone B SSRF (`main.py`, `security.py`, `auth.py`, `connection.py`, `redis_client.py`, `ssrf_guard.py`, `collector.py`, `benchmarks/`)**:
  - Authenticated `GET /api/auth/roles` with rate limiting; replaced hardcoded `agent_1_*` audit actors on ingest routes with `current_user["officer_id"]`; added strict numeric/list validation in `POST /api/rules`; added rate limits on export, download, graph, and vault-verification routes; fixed Redis `SlidingWindowRateLimiter` to `zrem` rejected attempts; checked full-file NUL bytes across uploads; added CWE-1236 formula-injection escaping and per-complaint deduplication (`DISTINCT ON (c.id, i.normalized_value)`) in `_build_consolidated_export()`.
  - Stripped trailing dots in `ssrf_guard.py` (`validate_url_syntax`) blocking `http://127.0.0.1./` bypasses and validated `req.domain` in `sandbox-worker/collector.py`.
  - Updated `load_dotenv(encoding="utf-8-sig")` across config loaders and added env-based auth + dataset overwrite guard in `benchmarks/run_eval.py` and `benchmarks/test_real_world.py`.
- **Regression Tests**: Added targeted regression coverage in `test_payment_intel_and_risk.py` (`test_15`), `test_security_hardening.py` (`test_e1`), `test_evidence_verification_notices.py` (`test_f`), and `test_intel_correlation_ai.py` (`test_d3`).

## [Frontend Cybercrime Investigation Workbench Polish] - 2026-12-21

### Added
- **Real Database Dashboard Metrics & Complaint/Detail Endpoints (`backend/app/main.py`)**:
  - Extended `GET /api/dashboard/stats` with real DB counts for `extracted_indicators`, `unique_domains`, `previously_reported_domains`, `blacklisted_indicators`, `pending_verification`, and `monitoring_alerts`.
  - Added `GET /api/complaints` returning per-complaint indicator/domain aggregates and primary assessment drill-down IDs, and enriched `GET /api/assessments` and `GET /api/assessments/{id}` with verification metadata, `threat_intel` provenance, and `linked_indicators`.
- **Polished Investigation UI (`frontend/src/App.jsx`, `frontend/src/index.css`, `frontend/src/components/`)**:
  - Added `WorkflowOverview.jsx` (5-step non-technical workflow guide + 8 real DB KPI cards), `CaseDetailPanel.jsx` (evidence & failed-access viewer, screenshot zoom modal, manifest/vault integrity check, supplemental evidence upload, domain & threat intelligence provenance, payment & QR classification cards, individual website/payment red-flag explanations, analyst verification, nodal approval, and DOCX/PDF draft downloads), `ComplaintsAndIndicatorsTab.jsx` (complaint & extracted indicator explorer with search/filters/sorting and case drill-down), and `MonitoringAndReportsTab.jsx` (alert acknowledgement, Old->New drift history, consolidated preview, and vault audit report).
  - Preserved the dark Cyber Crime Wing design system with typed loading, empty, success, and error banners and responsive mobile/desktop breakpoints.

## [Evidence Preservation, Human Verification, Nodal Approval & Section 79(3)(b) Notices Upgrade] - 2026-12-21

### Added
- **Evidence Preservation & Tamper Detection (`backend/app/evidence/vault.py`, `backend/app/agents/zone_b_client.py`, `db/init.sql`, `backend/app/db/migrations.py`)**:
  - Extended `evidence_vault` and capture persistence to store `evidence_source`, `complaint_reference`, `payment_findings`, deterministic `manifest`, and `manifest_sha256` alongside `original_url`, `final_url`, `http_status`, `redirect_chain`, UTC `captured_at`, `page_title`, `visible_text`, `screenshot_path`/`screenshot_sha256`, `html_path`/`html_sha256`, and failed-access records.
  - Added `verify_evidence_vault_integrity()` detecting broken hash-chain linkage, DB payload/manifest tampering, column-vs-manifest divergence, and missing or modified on-disk artifacts while maintaining backward compatibility for pre-manifest records and stating explicitly that screenshot hashing alone does not establish a complete legal chain of custody.
  - Added `POST /api/assessments/{assessment_id}/evidence` and `GET /api/assessments/{assessment_id}/evidence-manifest` with restricted access (`evidence:attach` / `evidence:read`), file-signature validation (`.png`, `.jpg`, `.jpeg`, `.pdf`, `.txt`, `.json`), and audit logging (`EVIDENCE_ATTACHED`, `EVIDENCE_REVIEWED`, `EVIDENCE_MANIFEST_REVIEWED`, `EVIDENCE_CHAIN_VERIFIED`).
- **Human Verification & Nodal Approval Enforcement (`backend/app/auth.py`, `backend/app/main.py`, `frontend/src/App.jsx`)**:
  - Enabled analysts (`assessments:modify`, `evidence:attach`) to accept (`Confirmed`), reject (`Rejected`), modify (`Modified`), flag for review (`Requires Further Examination`), or clear (`Benign/False Positive`) assessments, confirm/reject individual website and payment red flags, add remarks, and attach evidence.
  - Enforced strict two-stage gating on `POST /api/assessments/{assessment_id}/generate-legal` requiring both human verification (`Confirmed`/`Modified`) and Nodal Officer approval (`Approved`), validated `Approved`/`Rejected` decisions strictly on `/approve-takedown`, and automatically reset stale Nodal approvals when a verification state changes away from verified/category changes.
- **Section 79(3)(b) Draft Notices & PDF Support (`backend/app/legal/doc_generator.py`, `backend/app/main.py`)**:
  - Added category-specific statutory justification templates, full evidence manifest/flag references, reviewer/approver metadata, and explicit non-auto-submission DRAFT status banners across all generated notices.
  - Added offline PDF generation via PyMuPDF (`pymupdf`) alongside `.docx` outputs across Section 79(3)(b), Section 63(4)(c) BSA, Section 94 BNSS, and Section 106 BNSS drafts, and enabled authenticated `.pdf` downloads on `GET /api/download/legal/{filename}`.
- **Tests (`backend/tests/test_evidence_verification_notices.py`, `backend/tests/test_security_hardening.py`)**:
  - Added tests for deterministic manifests, failed-access preservation, tamper detection, analyst verification & flag/attachment workflows, Nodal approval bypass prevention, invalid workflow state blocking, and Section 79(3)(b) DOCX + PDF generation.

## [Intelligence, Correlation & Local AI Upgrade] - 2026-12-21

### Added
- **Domain Intelligence (`sandbox-worker/collector.py`, `backend/app/agents/zone_b_client.py`)**:
  - Extended `collect_domain_intel()` to collect `AAAA`, `TXT`, and `CNAME` DNS records alongside `A`/`NS`/`MX`, `resolved_ips`, `domain_statuses`, `abuse_contact`, `hosting_organisation` (with IPv6 Team Cymru fallback), full SSL/TLS certificate metadata (`ssl_valid_from`, `ssl_valid_to`, `ssl_subject`, `ssl_serial_number`, `ssl_sha256_fingerprint`, `ssl_san`, `ssl_is_valid`, `ssl_days_remaining`), and optional authorised passive DNS (`KAAVAL_PASSIVE_DNS_URL` / `KAAVAL_PASSIVE_DNS_API_KEY`).
  - Added authentic local `historical_dns` lookup in `save_zone_b_evidence()` from prior `evidence_vault` rows without ever fabricating historical DNS data.
- **Configurable Threat Intelligence (`backend/app/intelligence/threat_intel.py`, `config/rules.yaml`, `db/init.sql`, `backend/app/db/migrations.py`, `backend/app/main.py`)**:
  - Added `lookup_threat_intelligence()` and `sync_configured_threat_feeds()` preserving `source_name`, `retrieved_at`, `reason_category`, `source_reliability`, `relevant_indicator`, and `record_reference` across `Confirmed Blacklisted`, `Reported`, `Suspected`, `Not Found`, and `Unknown`.
  - Enforced in `backend/app/scoring/risk_engine.py` that a blacklist match alone never establishes fraud or elevates risk without corroborating technical, content, or payment evidence.
  - Added `POST /api/threat-feeds/sync` and `GET /api/threat-intel/lookup` endpoints.
- **Enhanced Infrastructure & Domain Correlation (`backend/app/agents/correlator.py`, `backend/app/graph/fraud_ring.py`)**:
  - Enhanced `check_typosquat()` with TLD variation detection, homoglyph/confusable normalization, and Levenshtein typographical variations, plus `find_similar_urls()` and `correlate_infrastructure_and_redirects()` across common IPs, shared non-generic nameservers, shared SSL certificate fingerprints, and redirect-linked domains.
  - Extended `build_fraud_ring_graph()` with `nameserver` (`USES_NAMESERVER`), `ssl_cert` (`USES_SSL_CERT`), `REDIRECTS_TO_DOMAIN`, and peer `TLD_VARIATION`/`TYPO_VARIATION` edges.
- **Hardened Local AI & Multilingual Support (`backend/app/agents/local_ai.py`, `backend/app/agents/extractor.py`, `backend/app/scoring/risk_engine.py`, `backend/app/agents/workflow.py`)**:
  - Added local-only Ollama endpoint verification (`is_local_ollama_endpoint`), input sanitization, Pydantic structured schemas, retry/backoff handling, deterministic fallback, confidence/uncertainty reporting, and anti-hallucination grounding (`filter_grounded_indicators`).
  - Expanded English, Tamil, and Tanglish narrative language detection and deterministic fraud/loss pattern coverage.
- **Tests (`backend/tests/test_intel_correlation_ai.py`)**: Added comprehensive mocked tests for domain intel, threat intel provenance & blacklist non-sufficiency, 10-dimension correlation, and local AI grounding/fallback.

## [Periodic Monitoring Upgrade] - 2026-12-21

### Added
- **Database Schema & Migrations (`db/init.sql`, `backend/app/db/migrations.py`)**:
  - Added `domain_monitor_config` table storing global and per-domain monitoring configuration (`enabled`, `interval_seconds`, `max_domains_per_cycle`, `rate_limit_delay_ms`, `request_timeout_seconds`, `updated_by`, `updated_at`) with idempotent `'global'` seeding.
  - Added `domain_monitor_alerts` table for persistent, severity-classified change alerts with acknowledgement tracking.
  - Extended `domain_monitor_snapshots` with `snapshot_type`, `previous_snapshot_id`, `old_values`, `new_values`, `changes_detail`, and `alerts_generated`.
- **11-Signal Monitoring & Noise-Resistant Diff Engine (`backend/app/monitoring/domain_monitor.py`)**:
  - `build_monitoring_snapshot_state()` captures DNS records (`A`, `NS`, `MX`), resolved IPs, nameservers, hosting organisation/ASN/CDN, SSL/TLS certificate issuer & expiry, website availability & HTTP status, normalized webpage content/title, deduplicated payment identifiers, payment gateway/modes, blacklist status, and discovered related external domains.
  - `compare_monitoring_snapshots()` detects meaningful transitions (`TAKEDOWN`, `REVIVAL`, `DNS_IP_CHANGE`, `NAMESERVER_CHANGE`, `HOSTING_CHANGE`, `SSL_CERT_CHANGE`, `CONTENT_DRIFT`, `TITLE_DRIFT`, `REDIRECT_DRIFT`, `PAYMENT_IDENTIFIER_CHANGE`, `PAYMENT_GATEWAY_CHANGE`, `BLACKLIST_CHANGE`, `RELATED_DOMAINS_DISCOVERED`) while suppressing insignificant noise (set reordering, case/whitespace title jitter, dynamic HTML tokens/nonces when visible text is unchanged).
  - Added `record_initial_monitoring_snapshot()` invoked at the end of `LegalDraftingAgent` in `backend/app/agents/workflow.py` to save an initial investigation baseline snapshot.
  - Added resilient error handling for timeouts, DNS failures, and Zone B API failures (`transport_error` flag in `backend/app/agents/zone_b_client.py`) without fabricating historical data or triggering false takedown alerts.
  - Added duplicate-job protection (local mutex + Redis lock + per-domain interval checks in scheduled runs) and inter-domain rate-limit delays.
- **Monitoring Configuration, History & Alerts APIs (`backend/app/main.py`, `backend/app/auth.py`, `frontend/src/App.jsx`)**:
  - Added `GET /api/monitor/config`, `PUT`/`POST /api/monitor/config`, `GET /api/monitor/alerts`, and `POST /api/monitor/alerts/{alert_id}/acknowledge`.
  - Granted `monitoring:configure` to `analyst` (alongside `admin` and `nodal_officer`) while keeping `policy:configure` (`POST /api/rules`) restricted to `admin` and `nodal_officer`.
  - Added monitoring enable/disable and interval configuration controls in `frontend/src/App.jsx` Tab 5.
- **Synthetic Monitoring Test Suite (`backend/tests/test_domain_monitoring.py`)**: Added mocked/synthetic tests covering initial snapshots, DB config & interval bounds, all 11 monitored signal diffs, noise suppression, timeout/DNS/API failures, duplicate job lock prevention, rate-limit delays, and analyst API permissions.

## [Security Hardening] - 2026-12-21

### Security
- **Authentication & Secret Management (`backend/app/auth.py`, `backend/app/db/connection.py`, `.env.example`)**:
  - Removed all hardcoded default signing secrets, role passwords, and database fallback passwords; `KAAVAL_AUTH_SECRET` (>= 32 bytes) and `POSTGRES_PASSWORD` fail closed when missing.
  - Replaced static-salt PBKDF2 with per-password **Argon2id** (`argon2-cffi`) hashing and enabled environment-based `*_PASSWORD_HASH` / `*_PASSWORD` credential configuration (unconfigured roles are disabled).
  - Persisted token revocation (`jti`) in Redis with TTL and bounded in-memory fallback.
- **Granular RBAC & Anti-Spoofing (`backend/app/auth.py`, `backend/app/main.py`)**:
  - Added `admin` role alongside `analyst`, `investigating_officer`, and `nodal_officer` with `require_permissions(...)` enforced across complaints, investigations, evidence, exports, assessment modifications, approvals, legal notices, and monitoring configuration.
  - Removed public `/evidence` `StaticFiles` mount and protected all sensitive read, export, download, monitoring, and evidence endpoints; enforced server-derived `current_user["officer_id"]` in verification, policy update, and deletion audit trails.
- **API Hardening (`backend/app/security.py`, `backend/app/main.py`, `backend/app/legal/doc_generator.py`)**:
  - Restricted CORS to explicit `KAAVAL_CORS_ORIGINS`, added security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, and `Content-Security-Policy` including `sandbox` on HTML evidence), and added `Origin`/`Referer` + `X-CSRF-Token` validation on state-changing requests.
  - Added sliding-window rate limiting (HTTP `429` + `Retry-After`) on login, ingestion, pipeline, verification, approval, legal, policy, monitoring, and deletion routes.
  - Added chunked upload size caps, filename sanitization, magic-byte file signature checks, canonical `safe_resolve_under_dir` path-traversal checks, and expanded `audit_log` coverage for auth, exports, evidence access, downloads, pipeline runs, and monitoring runs.
- **SSRF & Sandbox Boundary (`sandbox-worker/ssrf_guard.py`, `sandbox-worker/collector.py`, `sandbox-worker/Dockerfile`, `backend/app/monitoring/domain_monitor.py`)**:
  - Removed hardcoded `mock-scams` bypass; enforced HTTP/HTTPS scheme allowlist, web port allowlist, malformed/obfuscated-IP URL rejection, IPv4/IPv6 private/loopback/link-local/multicast/reserved/tunnel/metadata blocking, DNS-pinning at the HTTP connection boundary (mitigating DNS rebinding TOCTOU), hop-by-hop redirect revalidation, timeouts, response size limits, and Chromium `--host-resolver-rules=MAP * ~NOTFOUND` + WebRTC UDP blocking.
  - Routed `domain_monitor.py` probes through `fetch_zone_b_raw`.
- **Frontend Auth & Download Wiring (`frontend/src/App.jsx`)**:
  - Removed hardcoded default passwords from `App.jsx`, added `admin` preset, added `X-CSRF-Token` + `Authorization: Bearer` headers on protected API requests, and switched screenshot previews and XLSX/DOCX downloads to authenticated `fetch` Blob flows.

## [Phase 1] - 2026-12-21

### Fixed
- **QR-to-UPI False Classification Bug**: Removed the faulty assumption in `backend/app/agents/zone_b_client.py` (`_derive_payment_signals`) that automatically marked any detected QR image or payload as a UPI payment and inferred `personal_upi=True` whenever no payment gateway was recognised.
- **Unimplemented Risk Rules & Denominator Distortion**: Implemented evaluators for all 16 `PAY_*` rules (`PAY_01`–`PAY_16`) and `COR_03` in `backend/app/scoring/risk_engine.py`, and computed rule applicability per case so inapplicable rules do not artificially deflate risk scores.
- **False-Positive Payment Keyword Detection in Zone B**: Replaced the `"rs"` substring check in `sandbox-worker/collector.py` with word-boundary payment regexes and added DOM extraction for form actions, script hosts, iframe hosts, href links, card input hints, data-URI QR fallback decoding, and unreadable QR detection.

### Added
- **Dedicated Payment & QR Intelligence Module (`backend/app/scoring/payment_intel.py`)**:
  - QR payload and image classification distinguishing `UPI QR`, `Normal URL QR`, `Contact QR`, `Other Payment QR`, `Unreadable QR`, and `Unknown QR`.
  - Strict `upi://` URI parsing (`parse_upi_uri`) and VPA validation (`is_valid_upi_vpa`) that extracts a UPI VPA only when genuinely present.
  - Expanded payment detection across UPI, Bank Transfer, IMPS/NEFT/RTGS, Debit/Credit Card, Net Banking, Recognised Payment Gateways (Razorpay, Cashfree, PayU, CCAvenue, BillDesk, PhonePe PG, Paytm PG, Stripe, PayPal, Juspay, Instamojo, Easebuzz, SBI ePay, HDFC SmartGateway, ICICI Eazypay, etc.), Wallets, Cryptocurrency, Gift Cards/Vouchers, Payment Links, and QR Payments.
  - Returns `Unknown` / `Requires Verification` rather than fabricating personal UPI or confirmed suspicious indicators when evidence is insufficient.
  - Identifier normalization and deduplication for UPI VPAs, bank accounts, IFSC codes, crypto addresses, and payment links.
- **Upgraded Dual Risk Scoring (`backend/app/scoring/risk_engine.py`)**:
  - Separate `score_website_risk()`, `score_payment_risk()`, and DB-independent `evaluate_dual_risk_in_memory()` while maintaining separate `website_risk_pct` and `payment_risk_pct` scores.
  - Configurable weighted rules from `config/rules.yaml` with duplicate-flag prevention (`seen_rule_ids`), per-flag explanations (`reason`), concrete `evidence` links, and explicit applicable vs. triggered rule counts.
  - Clear distinction between `confirmed` and `suspected` findings (`confirmed_payment_risk_pct`, `suspected_payment_risk_pct`, `confirmed_payment_flags`, `suspected_payment_flags`), ensuring unknown information is never counted as confirmed suspicious activity.
  - Populated `gateway_domain` in `risk_assessments` persistence and added rule counts and gateway status to `LegalDraftingAgent` trace details in `backend/app/agents/workflow.py`.
- **UPI URI Extraction (`backend/app/agents/extractor.py`)**: Added `upi://` URI parsing (including URL-encoded `@`) and strict VPA validation to `regex_extract` and `extract_indicators`.
- **Phase 1 Automated Test Suite (`backend/tests/test_payment_intel_and_risk.py`)**: Added unit and regression tests covering Genuine UPI QR, Normal URL QR, Contact QR, Unreadable QR, Unknown QR, Recognised payment gateway, Unknown payment gateway, Duplicate payment identifiers, Missing payment data, Benign payment interface, all 11 payment modes, separate website/payment scores, configurable rule weights, extractor UPI URI parsing, and mock DB persistence.
