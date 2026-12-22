# Kaaval-AI — Baseline QA & DevSecOps Test Report

**Audit Date:** 2026-12-21  
**Scope:** Read-only baseline QA & DevSecOps verification (no source code modified, no tests deleted/skipped, no DB modifications).  
**Environment:** Windows host, Python `3.14.3` (`backend\.venv`), Node `v24.14.0`, `npm 11.11.0`, Docker `29.9.1` / Docker Compose `v5.6.0`.

---

## 1. Repository Configuration Inventory

| Category | Status / Tooling | Details & File Paths |
| :--- | :--- | :--- |
| **Test Framework** | **None configured** | No `pytest`, `unittest` suite, `vitest`, or `jest` installed or configured (`pyproject.toml`, `pytest.ini`, `vitest.config.*` absent). |
| **Existing Unit Tests** | **0 unit test files** | No `test_*.py` or `*.test.*` / `*.spec.*` files exist in `backend/` or `frontend/`. |
| **Integration / Benchmark Scripts** | **2 ad-hoc scripts** | `benchmarks/run_eval.py` and `benchmarks/test_real_world.py` (live HTTP scripts targeting `http://127.0.0.1:8000` and `http://127.0.0.1:8001`; neither authenticates via `/api/auth/login`). |
| **Linting Tools** | **Frontend only (`oxlint`)** | `frontend/package.json` (`"lint": "oxlint"`) + `frontend/.oxlintrc.json` (`oxlint ^1.97.0`). Backend has no Python linter (`ruff`/`flake8`/`pylint` absent). |
| **Type Checking Tools** | **None configured** | Frontend uses `.jsx`/`.js` (no `tsconfig.json`, no `typescript`/`tsc` binary; `@types/react` & `@types/react-dom` are devDependencies only). Backend has no `mypy` or `pyright`. |
| **Build Commands** | **Frontend Vite build** | `cd frontend; npm run build` (`vite build` via Vite `8.4.3`, outputs `frontend/dist/`). Backend has no build step (`python -m compileall` checks bytecode compilation). |
| **Docker Configuration** | **Partial (`docker-compose.yml`)** | `docker-compose.yml` defines 4 services: `postgres` (`postgres:18-alpine`), `redis` (`redis:8.6-alpine`), `mock-scams`, and `zone_b_sandbox` (`sandbox-worker/Dockerfile`), on `zone_a_offline_net` and `zone_b_egress_net`. Zone A backend and Frontend have no Dockerfiles or Compose services. |
| **Database Setup** | **PostgreSQL 18 + startup migrations** | `db/init.sql` creates 9 tables (`complaints`, `indicators`, `blacklist_entries`, `transactions`, `evidence_vault`, `risk_assessments`, `officer_feedback`, `audit_log`, `domain_monitor_snapshots`). `backend/app/db/migrations.py` (`ensure_schema_migrations()`) runs on FastAPI lifespan startup via `backend/app/db/connection.py`. |

---

## 2. Build, Lint & Runtime Status Summary

| Check | Status | Summary |
| :--- | :--- | :--- |
| **Python Syntax & AST (`compileall` / `ast.parse`)** | **PASS** | Exit code `0` across `backend/`, `sandbox-worker/`, `benchmarks/`, `datasets/`. |
| **Backend Dependency Integrity (`pip check`)** | **PASS** | Exit code `0` (`No broken requirements found.`). |
| **Backend Module Imports (`backend.app.*`)** | **PASS** | All 16 modules in `backend/app/` import cleanly under `backend\.venv`. |
| **Frontend Linting (`npm run lint` / `oxlint`)** | **PASS (with warnings)** | Exit code `0`: **0 errors, 5 warnings** across 3 files in `frontend/src/`. |
| **Frontend Production Build (`npm run build`)** | **PASS** | Exit code `0`: Vite `8.4.3` transformed 16 modules and built `frontend/dist/` in `170ms`. |
| **Docker Compose Static Validation (`docker compose config`)** | **PASS** | Exit code `0` (`docker compose config --quiet` valid). |
| **Docker Engine Daemon (`docker ps -a`)** | **FAIL** | Exit code `1`: Docker Desktop Linux Engine daemon not running (`//./pipe/dockerDesktopLinuxEngine` not found). |
| **Backend Startup (`uvicorn backend.app.main:app`)** | **FAIL** | Exit code `1`: Lifespan fails during `ensure_schema_migrations()` with `psycopg2.OperationalError` (PostgreSQL port `5432` unreachable). |
| **Stateless FastAPI Route Checks (`TestClient` without lifespan)** | **PASS** | `/api/auth/roles` (`200`), `/api/auth/login` (`200`), `/api/auth/me` (`200`), unauthenticated `POST /api/ingest/ncrp` (`401`), `GET /api/rules` (`200` — unauthenticated PII/config exposure confirmed). |
| **Isolated Pure-Python Smoke Assertions** | **PASS** | Verified regex/deobfuscation, trusted domain protection (7 official domains), `evaluate_dual_risk` (with mocked DB cursor), `classify_drift`, auth token lifecycle/revocation, evidence SHA-256 determinism, and `doc_parser` (`.txt`, `.docx`, `.pdf`). |
| **Sandbox Worker Host Imports (`collector`, `mock_scam_server`)** | **FAIL (expected container env)** | Fails in `backend\.venv` with `ModuleNotFoundError: No module named 'dns'` / `'qrcode'` because worker dependencies are installed only inside `sandbox-worker/Dockerfile`. |
| **Benchmark Integration Suites (`run_eval.py`, `test_real_world.py`)** | **FAIL** | Both fail immediately with `httpx.ConnectError: [WinError 10061]` because Zone A (`:8000`) and Zone B (`:8001`) are offline (and both scripts also lack RBAC login headers). |

---

## 3. Detailed Findings Across Checks (1–8)

### 1. Python / JavaScript Syntax and Import Errors
- **Python syntax:** No syntax errors in any `.py` file (`compileall` and `ast.parse` both exited `0`).
- **Backend imports:** All 16 `backend.app.*` modules and both `benchmarks.*` scripts import cleanly in `backend\.venv`.
- **Sandbox worker imports on host:** Importing `sandbox-worker/collector.py` and `sandbox-worker/mock_scam_server.py` using `backend\.venv` raises `ModuleNotFoundError` for `dns` (`dnspython`) and `qrcode` (`qrcode[pil]`), which are only specified in `sandbox-worker/Dockerfile`.
- **JavaScript / React (`oxlint`):** 0 syntax/error diagnostics, **5 warnings** in `frontend/src/App.jsx`:
  - `eslint(no-unused-vars)` at `src/App.jsx:177:14` (unused catch parameter `e`).
  - `react(set-state-in-effect)` at `src/App.jsx:242:5` (`loadCore()` inside `useEffect`).
  - `react(set-state-in-effect)` at `src/App.jsx:250:26` (`loadGraph` inside `useEffect`).
  - `react-hooks/exhaustive-deps` at `src/App.jsx:243:6` (missing `loadCore`).
  - `react-hooks/exhaustive-deps` at `src/App.jsx:253:6` (missing `driftOnly`, `syndicatesOnly`).

### 2. Dependency Issues
- `backend\.venv\Scripts\python.exe -m pip check` reported `No broken requirements found.`
- **Unused declared dependencies:** `backend/requirements.txt` includes `sqlalchemy[asyncio]`, `asyncpg`, and `langchain-ollama`, which are not imported anywhere in `backend/app/`.
- **Optional host-only runtime dependencies absent from `backend\.venv` / host PATH:**
  - `pythoncom` / `win32com` (`pywin32`) for legacy binary `.doc` Word COM extraction (`backend/app/ingestion/doc_parser.py`) — not installed (falls back to UTF-16LE/ASCII extraction).
  - `soffice` (LibreOffice) and `tesseract` (OCR `eng+tam`) are not on host `PATH` (`Get-Command` returned nothing).
  - `ollama.exe` is installed at `C:\Users\massv\AppData\Local\Programs\Ollama\ollama.exe`, but port `11434` is closed (daemon not running).
- **Empty package directories:** `backend/app/api/` and `backend/app/schemas/` exist in the tree as completely empty directories.

### 3. Existing Test Failures
- **No automated unit test suite exists** (0 passing unit tests, 0 failing unit tests).
- **Integration benchmarks (`benchmarks/run_eval.py`, `benchmarks/test_real_world.py`):**
  - Both fail with `httpx.ConnectError: [WinError 10061]` against `http://127.0.0.1:8000` (Zone A offline).
  - Even with Zone A running, both scripts call protected endpoints (`POST /api/ingest/ncrp`, `POST /api/pipeline/run`, `POST /api/monitor/check-drift`) without authenticating via `POST /api/auth/login`, so they would fail with HTTP `401 Unauthorized` (as documented in `CODEBASE_AUDIT.md` item 14).
  - **Side-effect defect in `benchmarks/test_real_world.py`:** Running `test_real_world.py` overwrites `datasets/real_world_audit_batch.csv` in place with `5` benign rows when OpenPhish/phishunt feeds are unreachable before it even connects to Zone A. (Restored to `HEAD` after observing this during baseline execution.)

### 4. Frontend Build Failures
- **None.** `cd frontend; npm run build` succeeded cleanly (`dist/index.html` `0.45 kB`, `dist/assets/index-D1GYmKdF.css` `8.15 kB`, `dist/assets/index-CTuPb_gF.js` `262.00 kB`, built in `170ms`).
- Minor hygiene note observed in `CODEBASE_AUDIT.md` and file tree: `frontend/src/App.css` is unused Vite boilerplate, and `frontend/index.html` retains default `<title>frontend</title>`.

### 5. Backend Startup Failures
- **Uvicorn startup fails immediately (`exit code 1`)**:
  - `backend/app/main.py:35` (`lifespan`) calls `ensure_schema_migrations()` synchronously before accepting requests.
  - `backend/app/db/connection.py:9` attempts `psycopg2.connect(host="127.0.0.1", port=5432, ...)` and raises `psycopg2.OperationalError: connection to server at "127.0.0.1", port 5432 failed: Connection refused (0x0000274D/10061)`.
- **All required runtime ports closed on host (`127.0.0.1`):**
  - `5432` (PostgreSQL): CLOSED
  - `6379` (Redis): CLOSED
  - `8000` (Zone A FastAPI): CLOSED
  - `8001` (Zone B Sandbox): CLOSED
  - `5173` (Vite Dev Server): CLOSED
  - `11434` (Ollama): CLOSED
- **Working-directory fragility:** `backend/app/scoring/risk_engine.py:9` (`Path("config/rules.yaml")`), `backend/app/main.py:996` (`evidence_store`), `backend/app/legal/doc_generator.py:5` (`templates/generated`), and `backend/app/main.py:1107` (`datasets/Kaaval_AI_24Col_Consolidated_Report.xlsx`) all use relative paths. All 4 resolve `True` from repo root (`kaaval-ai/`) and `False` from `kaaval-ai/backend/`.

### 6. Docker Compose Configuration
- `docker compose config --quiet` exited `0` (YAML syntax and `.env` variable interpolation are valid).
- **Daemon offline:** Running `docker ps -a` failed (`open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.`). Note: Inside a restricted sandbox, `docker` also encountered `Access is denied` reading `C:\Users\massv\.docker\config.json` and lacked the `docker compose` CLI plugin; outside the sandbox, `Docker Compose version v5.6.0` was found and `docker compose config` validated, while the Docker Desktop Linux Engine remained stopped.
- **Missing full-stack containerization:** `docker-compose.yml` only covers `postgres`, `redis`, `mock-scams`, and `zone_b_sandbox`; Zone A (`uvicorn`) and Frontend (`vite`) have no Dockerfiles or services.

### 7. Missing Environment Variables & Config File Issues
- **UTF-8 BOM in `.env` and `.env.example`:** Both files begin with UTF-8 BOM (`\ufeff`) before `POSTGRES_USER` (`\ufeffPOSTGRES_USER`). Both `python-dotenv` (`dotenv_values`) and `docker compose config` currently strip/handle the BOM (`POSTGRES_USER: kaaval_admin`), though raw line-based shell parsers would fail on the first key.
- **Variables present in `.env.example` but missing in `.env`** (code currently falls back to defaults):
  - `REDIS_HOST` (default `127.0.0.1`)
  - `REDIS_PORT` (default `6379`)
  - `REDIS_DB` (default `0`)
  - `REDIS_CACHE_TTL_SECONDS` (default `21600`)
  - `REDIS_OFFLINE_CACHE_TTL_SECONDS` (default `1800`)
  - `MONITOR_ENABLED` (default `true`)
  - `MONITOR_INTERVAL_SECONDS` (default `1800`)
- **Undocumented environment variables used in code (missing from both `.env` and `.env.example`):**
  - `KAAVAL_AUTH_SECRET`, `KAAVAL_TOKEN_TTL_SECONDS`, `KAAVAL_ANALYST_PASSWORD`, `KAAVAL_IO_PASSWORD`, `KAAVAL_NODAL_PASSWORD` (`backend/app/auth.py`)
  - `ZONE_B_URL` (`backend/app/agents/zone_b_client.py`)
  - `ALLOWED_DEMO_HOST` (`sandbox-worker/collector.py`, set in `docker-compose.yml` only)

### 8. Broken Imports and Configuration References
- **Taxonomy mismatch (`config/rules.yaml` vs `backend/app/scoring/risk_engine.py` & `frontend/src/App.jsx`):**
  - Both define 21 categories, but **9 categories differ** between `config/rules.yaml:6-27` and `VALID_21_CATEGORIES` (`risk_engine.py:13-35`) / `FRAUD_CATEGORIES` (`App.jsx:5-27`):
    - *In YAML only:* `Fake service-provider website`, `Fake social-media/login page`, `Fake website`, `Fraudulent payment website`, `Gambling/betting-related website`, `Illegal content website`, `Impersonation website`, `Malware/malicious download website`, `Scam/fraud landing page`.
    - *In Code/UI only:* `Charity/donation scam website`, `Fake courier/delivery website`, `Fake hotel/travel/ticket-booking website`, `Fake matrimony/dating scam website`, `Illegal gambling/betting/gaming website`, `Impersonation/brand-abuse website`, `Lottery/prize/reward scam website`, `Malware/APK-distribution website`, `Tech-support scam website`.
- **Unimplemented `rules.yaml` rules counted in denominator (`risk_engine.py`):**
  - Website rule `COR_03` (`weight: 9`, count `0` in `risk_engine.py`).
  - Payment rules `PAY_03` (`weight: 9`), `PAY_14` (`weight: 7`), `PAY_15` (`weight: 8`) have `0` references in `risk_engine.py`; `PAY_06` (`9`), `PAY_08` (`10`), `PAY_09` (`8`), `PAY_10` (`8`) appear only in the offline-skip check and have no evaluation branch (`58` total payment denominator weight unimplemented).
- **Hardcoded Ollama config in `risk_engine.py:10-11`:** `OLLAMA_URL = "http://127.0.0.1:11434/api/generate"` and `OLLAMA_MODEL = "qwen3.5:4b"` ignore `.env` (`OLLAMA_BASE_URL` / `OLLAMA_MODEL`) and omit `"think": False` (unlike `extractor.py`).
- **Schema / Seed drift (`db/init.sql` vs `backend/app/db/migrations.py`):**
  - `idx_indicators_unique_comp_type_val` is defined in `db/init.sql:25` but absent from `migrations.py`.
  - `blacklist_entries` has no seed data in `db/init.sql` or `migrations.py`.
- **Known P0 security/integrity bugs confirmed by inspection (`CODEBASE_AUDIT.md` & `main.py`):**
  - `GET /api/rules` returned `200` unauthenticated during `TestClient` verification; `app.mount("/evidence", StaticFiles(...))` and read/download endpoints lack RBAC; `CORSMiddleware` uses `allow_origins=["*"]`.
  - `verify_assessment`, `update_rules_yaml`, and `delete_complaint` trust client-supplied actor IDs; `delete_complaint` hard-deletes `evidence_vault` rows (breaking `prev_record_hash` chain); `doc_generator.py` uses domain-only filenames without `ncrp_complaint_id`.

---

## 4. Command Execution Log

| # | Command Executed | Exit Code | Observed Result |
| :--- | :--- | :---: | :--- |
| 1 | `backend\.venv\Scripts\python.exe --version; backend\.venv\Scripts\pip.exe list; node -v; npm -v` | `0` | Python `3.14.3`, 74 pip packages listed, Node `v24.14.0`, npm `11.11.0`. |
| 2 | `docker --version; docker compose version; docker compose config --quiet; docker ps -a` (sandboxed) | `1` | `docker: unknown command: docker compose`; daemon pipe inaccessible in sandbox. |
| 3 | `docker compose version; docker compose config --quiet; docker ps -a` (unsandboxed) | `1` | `Docker Compose version v5.6.0`; `docker compose config: VALID`; `docker ps -a` failed (`//./pipe/dockerDesktopLinuxEngine` not found). |
| 4 | `cd frontend; npm run lint; npm run build` | `0` | `oxlint`: 0 errors, 5 warnings (`287ms`); `vite build`: 16 modules, `dist/` built in `170ms`. |
| 5 | `backend\.venv\Scripts\python.exe -m compileall -q backend sandbox-worker benchmarks datasets` | `0` | All Python files compiled cleanly (`compileall exit: 0`). |
| 6 | `backend\.venv\Scripts\python.exe -m pip check` | `0` | `No broken requirements found.` |
| 7 | `backend\.venv\Scripts\python.exe -c "..."` (import all 16 `backend.app.*` modules) | `0` | `OK:` for all 16 modules. |
| 8 | `backend\.venv\Scripts\python.exe -c "..."` (import `collector`, `mock_scam_server` from `sandbox-worker`) | `0` (script printed `FAIL`) | `collector`: `ModuleNotFoundError: No module named 'dns'`; `mock_scam_server`: `ModuleNotFoundError: No module named 'qrcode'`. |
| 9 | Host TCP socket probe (`127.0.0.1` ports `5432, 6379, 8000, 8001, 5173, 11434`, unsandboxed) | `0` | All 6 ports `CLOSED (timed out)`. |
| 10 | `backend\.venv\Scripts\python.exe -c "..."` (`TestClient(app)` with `lifespan`) | `0` (caught exception) | Traceback in `ensure_schema_migrations()` -> `psycopg2.OperationalError` (port `5432` Connection refused). |
| 11 | `backend\.venv\Scripts\uvicorn.exe backend.app.main:app --host 127.0.0.1 --port 8000` | `1` | `Application startup failed. Exiting.` (`psycopg2.OperationalError` on `127.0.0.1:5432`). |
| 12 | `backend\.venv\Scripts\python.exe -c "..."` (`TestClient(app)` without lifespan) | `0` | `/api/auth/roles` -> `200`, `/api/auth/login` -> `200`, `/api/auth/me` -> `200`, `POST /api/ingest/ncrp` (unauth) -> `401`, `GET /api/rules` (unauth) -> `200`. |
| 13 | `backend\.venv\Scripts\python.exe -c "..."` (compare `config/rules.yaml` vs `VALID_21_CATEGORIES`) | `0` | 21 items each; 9 items in YAML not in Code, 9 items in Code not in YAML. |
| 14 | Isolated Python module smoke tests (via stdin to `backend\.venv\Scripts\python.exe -`) | `0` | All 7 assertion groups passed (`regex_extract`, `is_trusted_official_domain`, `evaluate_dual_risk` mocked DB, `classify_drift`, `auth`, `compute_evidence_record_hash`, `doc_parser`). |
| 15 | `backend\.venv\Scripts\python.exe benchmarks\run_eval.py` | `1` | `httpx.ConnectError: [WinError 10061]` connecting to `http://127.0.0.1:8000/api/assessments`. |
| 16 | `backend\.venv\Scripts\python.exe benchmarks\test_real_world.py` | `1` | `httpx.ConnectError: [WinError 10061]` connecting to `http://127.0.0.1:8000/api/ingest/ncrp?use_llm=true` (and overwrote `datasets/real_world_audit_batch.csv`; restored to `HEAD` afterward). |
| 17 | Env var & BOM check across `docker-compose.yml`, `.env`, `.env.example` | `0` | Detected `\ufeffPOSTGRES_USER` UTF-8 BOM in `.env` and `.env.example`, and 7 `.env.example` keys omitted from `.env`. |
| 18 | Rule-ID coverage check (`config/rules.yaml` vs `risk_engine.py`) | `0` | Confirmed `COR_03`, `PAY_03`, `PAY_14`, `PAY_15` (`count=0`) and `PAY_06`, `PAY_08`, `PAY_09`, `PAY_10` (only in offline-skip tuple). |
| 19 | AST parse & third-party import scan (`backend/app`, `sandbox-worker`, `benchmarks`, `datasets`) | `0` | AST parse `OK` for all Python files; verified backend third-party imports match `.venv` except optional `pythoncom`/`win32com`. |
| 20 | `Get-Command ollama, tesseract, soffice, pytest, ruff, mypy` | `1` | Only `ollama.exe` found (`C:\Users\massv\AppData\Local\Programs\Ollama\ollama.exe`). |

---

## 5. Passing vs Failing Tests Summary

### Passing Checks & Smoke Assertions
- **Frontend Build (`vite build`):** Passed (`170ms`).
- **Frontend Lint (`oxlint`):** Passed with `0` errors (`5` warnings).
- **Python Compilation & AST (`compileall`, `ast.parse`):** Passed across all `.py` files.
- **Python Dependency Check (`pip check`):** Passed (`No broken requirements found.`).
- **Backend Imports (`backend.app.*`, `benchmarks.*`):** Passed (all 16 app modules + 2 benchmark modules).
- **Docker Compose Config (`docker compose config --quiet`):** Passed.
- **Stateless API Routes (`TestClient` without lifespan):** Passed for `/api/auth/roles`, `/api/auth/login`, `/api/auth/me`, unauthenticated `401` on `POST /api/ingest/ncrp`.
- **Isolated Pure-Python Smoke Assertions (no DB):** Passed for `regex_extract` / `deobfuscate_text`, `is_trusted_official_domain` (7 domains), `evaluate_dual_risk` (mocked DB cursor -> `74.07` web / `36.3` pay / `High` / `Phishing website`), `classify_drift` (`TAKEDOWN` & `REVIVAL`), `auth` token issue/decode/revoke, `compute_evidence_record_hash` determinism, and `parse_complaint_document` (`.txt`, `.docx`, `.pdf`).

### Failing Tests / Checks
- **Docker Daemon Connection (`docker ps -a`):** Failed (Docker Desktop Linux Engine not running).
- **Zone A FastAPI Backend Startup (`uvicorn backend.app.main:app`):** Failed (`psycopg2.OperationalError` on `127.0.0.1:5432`).
- **Benchmark Suite 1 (`benchmarks/run_eval.py`):** Failed (`httpx.ConnectError: [WinError 10061]` on `:8000`; also lacks auth).
- **Benchmark Suite 2 (`benchmarks/test_real_world.py`):** Failed (`httpx.ConnectError: [WinError 10061]` on `:8000`; also lacks auth and mutates `datasets/real_world_audit_batch.csv`).
- **Sandbox Worker Host Imports (`collector.py`, `mock_scam_server.py`):** Failed in `backend\.venv` (`ModuleNotFoundError: 'dns'`, `'qrcode'`).
- **Unit Test Suite / Type Checker / Backend Linter:** Absent (no `pytest`, `vitest`, `mypy`, `tsc`, or `ruff` configured).

---

## 6. Commands Required to Reproduce Failures

```powershell
# 1. Reproduce Docker Engine daemon offline failure
docker ps -a

# 2. Reproduce Zone A FastAPI backend startup failure (PostgreSQL port 5432 unreachable)
backend\.venv\Scripts\uvicorn.exe backend.app.main:app --host 127.0.0.1 --port 8000

# 3. Reproduce benchmark integration failures (Zone A offline + missing auth)
backend\.venv\Scripts\python.exe benchmarks\run_eval.py
backend\.venv\Scripts\python.exe benchmarks\test_real_world.py

# 4. Reproduce sandbox-worker dependency mismatch on host Python venv
backend\.venv\Scripts\python.exe -c "import sys; sys.path.insert(0, 'sandbox-worker'); import collector"
backend\.venv\Scripts\python.exe -c "import sys; sys.path.insert(0, 'sandbox-worker'); import mock_scam_server"

# 5. Reproduce frontend lint warnings (5 warnings, 0 errors)
cd frontend
npm run lint

# 6. Reproduce rules.yaml vs risk_engine.py category & unimplemented rule mismatches
backend\.venv\Scripts\python.exe -c "import yaml; from backend.app.scoring.risk_engine import VALID_21_CATEGORIES; r=yaml.safe_load(open('config/rules.yaml')); print('Diff YAML-Code:', set(r['fraud_categories']) - set(VALID_21_CATEGORIES))"
```
