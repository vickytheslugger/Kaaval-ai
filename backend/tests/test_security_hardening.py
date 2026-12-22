import asyncio
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

# Allow importing sandbox-worker/ssrf_guard.py cleanly in tests
_SANDBOX_DIR = str(Path(__file__).resolve().parents[2] / "sandbox-worker")
if _SANDBOX_DIR not in sys.path:
    sys.path.insert(0, _SANDBOX_DIR)

import ssrf_guard  # noqa: E402
from backend.app import auth, security  # noqa: E402
from backend.app.db import connection as db_conn  # noqa: E402
from backend.app.main import app  # noqa: E402


class _MockDBCursor:
    def __init__(self, audit_log_sink, row_overrides=None):
        self._audit_sink = audit_log_sink
        self._row_overrides = row_overrides or {}
        self._last_sql = ""
        self.rowcount = 1

    def execute(self, sql, params=None):
        self._last_sql = " ".join(str(sql).split())
        if "INSERT INTO audit_log" in self._last_sql:
            self._audit_sink.append((self._last_sql, params))
        if "UPDATE risk_assessments" in self._last_sql:
            self._audit_sink.append(("UPDATE_RISK_ASSESSMENT", params))

    def fetchone(self):
        if "FROM risk_assessments" in self._last_sql:
            return {
                "id": "11111111-1111-1111-1111-111111111111",
                "ai_fraud_type": "Phishing website",
                "website_red_flags": [{"rule_id": "DOM_01", "officer_confirmed": None}],
                "officer_verification_status": "Confirmed",
                "officer_final_category": "Phishing website",
                "nodal_approval_status": "Pending",
                "verified_by": "SI_CyberCrime_Chennai_01",
                "domain": "phish.example",
                "ncrp_complaint_id": "NCRP-TEST-01",
                "original_url": "https://phish.example",
                "final_url": "https://phish.example",
                "domain_intel": {},
                "payment_modes": [],
                "payment_gateway": "Not Identified",
                "payment_risk_pct": 0.0,
                "website_risk_pct": 60.0,
                "risk_level": "High",
                "complaint_uuid": "22222222-2222-2222-2222-222222222222",
            }
        if "SELECT id, ncrp_complaint_id, source_file FROM complaints" in self._last_sql:
            return {"id": "22222222-2222-2222-2222-222222222222", "ncrp_complaint_id": "NCRP-TEST-01", "source_file": "test.csv"}
        if "SELECT COUNT(*)" in self._last_sql:
            return {"cnt": 1}
        return self._row_overrides.get("fetchone", {"id": "11111111-1111-1111-1111-111111111111"})

    def fetchall(self):
        return []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _MockDBConn:
    def __init__(self, audit_log_sink):
        self._audit_sink = audit_log_sink
        self.committed = False

    def cursor(self):
        return _MockDBCursor(self._audit_sink)

    def commit(self):
        self.committed = True

    def close(self):
        pass


class TestSecurityHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.test_secret = "test-only-random-auth-secret-at-least-48-characters-long"
        cls.admin_pw = "Admin#StrongPass!2026"
        cls.analyst_pw = "Analyst#StrongPass!2026"
        cls.io_pw = "IO#StrongPass!2026"
        cls.nodal_pw = "Nodal#StrongPass!2026"

        cls.admin_hash = auth.hash_password(cls.admin_pw)
        cls.analyst_hash = auth.hash_password(cls.analyst_pw)
        cls.io_hash = auth.hash_password(cls.io_pw)
        cls.nodal_hash = auth.hash_password(cls.nodal_pw)

    def setUp(self) -> None:
        security.rate_limiter.reset()
        auth._REVOKED_JTIS_MEMORY.clear()
        self.env_patch = patch.dict(
            os.environ,
            {
                "KAAVAL_AUTH_SECRET": self.test_secret,
                "KAAVAL_ADMIN_PASSWORD_HASH": self.admin_hash,
                "KAAVAL_ANALYST_PASSWORD_HASH": self.analyst_hash,
                "KAAVAL_IO_PASSWORD_HASH": self.io_hash,
                "KAAVAL_NODAL_PASSWORD_HASH": self.nodal_hash,
                "KAAVAL_CORS_ORIGINS": "http://127.0.0.1:5173,http://localhost:5173",
                "KAAVAL_RATE_LIMIT_ENABLED": "true",
                "POSTGRES_PASSWORD": "mock-test-db-password",
            },
            clear=False,
        )
        self.env_patch.start()
        self.audit_events = []
        self.client = TestClient(app, raise_server_exceptions=False)

    def tearDown(self) -> None:
        self.env_patch.stop()

    def _login(self, username: str, password: str):
        with patch("backend.app.security.get_db_conn", side_effect=lambda: _MockDBConn(self.audit_events)), \
             patch("backend.app.auth.get_redis_client", return_value=None), \
             patch("backend.app.security.get_redis_client", return_value=None):
            resp = self.client.post("/api/auth/login", json={"username": username, "password": password})
        return resp

    # --- A. Authentication Tests ---
    def test_a1_missing_secrets_and_db_password_fail_closed(self) -> None:
        with patch.dict(os.environ, {"KAAVAL_AUTH_SECRET": "", "KAAVAL_ALLOW_EPHEMERAL_DEV_SECRET": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                auth.get_auth_secret()

        with patch.dict(os.environ, {"KAAVAL_AUTH_SECRET": "too-short"}, clear=False):
            with self.assertRaises(RuntimeError):
                auth.get_auth_secret()

        with patch.dict(os.environ, {"POSTGRES_PASSWORD": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                db_conn.get_db_conn()

    def test_a2_argon2id_hashing_and_no_hardcoded_passwords(self) -> None:
        self.assertTrue(self.admin_hash.startswith("$argon2id$"))
        self.assertTrue(auth.verify_password(self.admin_pw, self.admin_hash))
        self.assertFalse(auth.verify_password("wrong-password", self.admin_hash))

        # Hardcoded legacy passwords must be rejected
        for legacy_user, legacy_pw in (
            ("analyst_ccw", "kaaval-analyst-2026"),
            ("io_chennai_01", "kaaval-io-2026"),
            ("dig_nodal_tn", "kaaval-nodal-2026"),
        ):
            r = self._login(legacy_user, legacy_pw)
            self.assertEqual(r.status_code, 401)

        # Unconfigured role fails closed
        with patch.dict(os.environ, {"KAAVAL_ADMIN_PASSWORD_HASH": "", "KAAVAL_ADMIN_PASSWORD": ""}, clear=False):
            r = self._login("admin_ccw", self.admin_pw)
            self.assertEqual(r.status_code, 401)

    def test_a3_sensitive_endpoints_require_authentication_and_logout_revokes_token(self) -> None:
        protected_gets = [
            "/api/indicators",
            "/api/assessments",
            "/api/assessments/11111111-1111-1111-1111-111111111111",
            "/api/graph/transactions",
            "/api/graph/fraud-ring",
            "/api/export/consolidated",
            "/api/download/report",
            "/api/download/legal/test.docx",
            "/api/evidence/test.png",
            "/api/rules",
            "/api/monitor/status",
            "/api/monitor/history",
            "/api/dashboard/stats",
            "/api/vault/verify-chain",
        ]
        for path in protected_gets:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 401, f"Expected 401 for unauthenticated GET {path}, got {resp.status_code}")

        # Login, verify /api/auth/me works, then logout and ensure token is revoked
        login_resp = self._login("analyst_ccw", self.analyst_pw)
        self.assertEqual(login_resp.status_code, 200)
        token = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        with patch("backend.app.auth.get_redis_client", return_value=None):
            self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 200)
            with patch("backend.app.security.get_db_conn", side_effect=lambda: _MockDBConn(self.audit_events)):
                logout_resp = self.client.post("/api/auth/logout", headers=headers)
            self.assertEqual(logout_resp.status_code, 200)
            self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 401)

    # --- B. Role-Based Access Control Tests ---
    def test_b1_rbac_enforces_admin_analyst_and_nodal_officer_permissions(self) -> None:
        tok_admin = self._login("admin_ccw", self.admin_pw).json()["access_token"]
        tok_analyst = self._login("analyst_ccw", self.analyst_pw).json()["access_token"]
        tok_nodal = self._login("dig_nodal_tn", self.nodal_pw).json()["access_token"]

        h_admin = {"Authorization": f"Bearer {tok_admin}"}
        h_analyst = {"Authorization": f"Bearer {tok_analyst}"}
        h_nodal = {"Authorization": f"Bearer {tok_nodal}"}

        with patch("backend.app.auth.get_redis_client", return_value=None), \
             patch("backend.app.security.get_redis_client", return_value=None), \
             patch("backend.app.main.get_db_conn", side_effect=lambda: _MockDBConn(self.audit_events)), \
             patch("backend.app.security.get_db_conn", side_effect=lambda: _MockDBConn(self.audit_events)):

            # 1. Complaint records: analyst cannot delete (403); admin & nodal can delete
            self.assertEqual(self.client.delete("/api/complaints/NCRP-TEST-01", headers=h_analyst).status_code, 403)
            del_admin = self.client.delete("/api/complaints/NCRP-TEST-01?deleted_by=SPOOFED_USER", headers=h_admin)
            self.assertEqual(del_admin.status_code, 200)
            # Server-derived actor identity must be recorded (not SPOOFED_USER)
            self.assertTrue(any(p[0] == "Admin_CCW_TN01" for _, p in self.audit_events if p and len(p) >= 2 and p[1] == "DELETE_COMPLAINT"))

            # 2. Investigation results: analyst & admin can read; admin cannot run pipeline (403)
            self.assertEqual(self.client.get("/api/assessments", headers=h_analyst).status_code, 200)
            self.assertEqual(self.client.get("/api/assessments", headers=h_admin).status_code, 200)
            self.assertEqual(self.client.post("/api/pipeline/run", headers=h_admin).status_code, 403)

            # 3. Evidence & Exports: analyst, admin, nodal allowed
            self.assertEqual(self.client.get("/api/vault/verify-chain", headers=h_analyst).status_code, 200)
            with tempfile.TemporaryDirectory() as export_tmpdir, \
                 patch("backend.app.main.DATASETS_DIR", Path(export_tmpdir)), \
                 patch("backend.app.main.pd.DataFrame.to_excel"):
                self.assertEqual(self.client.get("/api/export/consolidated", headers=h_analyst).status_code, 200)
                self.assertEqual(self.client.get("/api/export/consolidated", headers=h_admin).status_code, 200)

            # 4. Risk assessment modifications: admin forbidden (403); analyst & nodal allowed with server actor
            verify_body = {"officer_id": "SPOOFED_OFFICER", "verification_status": "Confirmed", "remarks": "ok"}
            self.assertEqual(self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/verify", json=verify_body, headers=h_admin).status_code, 403)
            v_analyst = self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/verify", json=verify_body, headers=h_analyst)
            self.assertEqual(v_analyst.status_code, 200)
            self.assertEqual(v_analyst.json()["verified_by"], "Analyst_CCW_TN01")
            v_nodal = self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/verify", json=verify_body, headers=h_nodal)
            self.assertEqual(v_nodal.status_code, 200)
            self.assertEqual(v_nodal.json()["verified_by"], "DIG_Nodal_CyberCrime_TN")

            # 5. Approvals & Notice generation: analyst & admin forbidden (403); unapproved /generate-legal blocked (403)
            self.assertEqual(self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/approve-takedown", json={"decision": "Approved"}, headers=h_analyst).status_code, 403)
            self.assertEqual(self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/approve-takedown", json={"decision": "Approved"}, headers=h_admin).status_code, 403)
            self.assertEqual(self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/generate-legal", headers=h_nodal).status_code, 403)
            with patch("backend.app.main.generate_section_79_notice", return_value="templates/generated/Sec79_3b_Notice_phish_example.docx"):
                self.assertEqual(self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/approve-takedown", json={"decision": "Approved"}, headers=h_nodal).status_code, 200)

            # 6. Notice generation: analyst & admin forbidden (403)
            self.assertEqual(self.client.post("/api/assessments/11111111-1111-1111-1111-111111111111/generate-legal", headers=h_analyst).status_code, 403)
            self.assertEqual(self.client.get("/api/download/legal/test.docx", headers=h_admin).status_code, 403)

            # 7. Monitoring configuration: analyst, admin & nodal allowed; policy rules (POST /api/rules) still restricted to admin & nodal
            self.assertEqual(self.client.post("/api/rules", json={"raw_yaml": "thresholds:\n  low_max: 25\n", "officer_id": "SPOOF"}, headers=h_analyst).status_code, 403)
            with patch("backend.app.main.run_monitoring_cycle", return_value={"monitored_domains": 0}):
                self.assertEqual(self.client.post("/api/monitor/run", headers=h_analyst).status_code, 200)
                self.assertEqual(self.client.post("/api/monitor/run", headers=h_admin).status_code, 200)
                self.assertEqual(self.client.post("/api/monitor/run", headers=h_nodal).status_code, 200)

    # --- C. API Protection Tests ---
    def test_c1_cors_headers_security_headers_and_csrf(self) -> None:
        # Allowed origin gets exact origin header; unknown origin does NOT get ACAO
        r_ok = self.client.options("/api/auth/login", headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "POST"})
        self.assertEqual(r_ok.headers.get("access-control-allow-origin"), "http://127.0.0.1:5173")

        r_bad_cors = self.client.get("/health", headers={"Origin": "https://evil.example"})
        self.assertIsNone(r_bad_cors.headers.get("access-control-allow-origin"))

        # Security headers present
        self.assertEqual(r_bad_cors.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(r_bad_cors.headers.get("x-frame-options"), "DENY")
        self.assertEqual(r_bad_cors.headers.get("referrer-policy"), "no-referrer")

        # CSRF checks
        login_res = self._login("analyst_ccw", self.analyst_pw).json()
        tok = login_res["access_token"]
        csrf_tok = login_res["csrf_token"]

        with patch("backend.app.auth.get_redis_client", return_value=None), \
             patch("backend.app.security.get_redis_client", return_value=None):
            # Disallowed Origin on POST -> 403
            r_cross = self.client.post(
                "/api/auth/logout",
                headers={"Authorization": f"Bearer {tok}", "Origin": "https://evil.example"},
            )
            self.assertEqual(r_cross.status_code, 403)

            # Allowed Origin without X-CSRF-Token -> 403
            r_no_csrf = self.client.post(
                "/api/auth/logout",
                headers={"Authorization": f"Bearer {tok}", "Origin": "http://127.0.0.1:5173"},
            )
            self.assertEqual(r_no_csrf.status_code, 403)

            # Allowed Origin with valid X-CSRF-Token -> 200
            with patch("backend.app.security.get_db_conn", side_effect=lambda: _MockDBConn(self.audit_events)):
                r_valid_csrf = self.client.post(
                    "/api/auth/logout",
                    headers={"Authorization": f"Bearer {tok}", "Origin": "http://127.0.0.1:5173", "X-CSRF-Token": csrf_tok},
                )
            self.assertEqual(r_valid_csrf.status_code, 200)

    def test_c2_rate_limiting_upload_validation_and_traversal_prevention(self) -> None:
        # Rate limit on login (>10 attempts in 60s)
        for _ in range(10):
            r = self._login("analyst_ccw", "wrong-pass")
            self.assertEqual(r.status_code, 401)
        r_429 = self._login("analyst_ccw", "wrong-pass")
        self.assertEqual(r_429.status_code, 429)
        self.assertIn("retry-after", {k.lower() for k in r_429.headers.keys()})

        security.rate_limiter.reset()
        tok_nodal = self._login("dig_nodal_tn", self.nodal_pw).json()["access_token"]
        h_nodal = {"Authorization": f"Bearer {tok_nodal}"}

        with patch("backend.app.auth.get_redis_client", return_value=None), \
             patch("backend.app.security.get_redis_client", return_value=None):
            # Disallowed extension
            r_ext = self.client.post("/api/ingest/ncrp", files={"file": ("malware.exe", b"MZ...", "application/octet-stream")}, headers=h_nodal)
            self.assertEqual(r_ext.status_code, 400)

            # Magic-byte mismatch (.pdf without %PDF- header)
            r_magic = self.client.post("/api/ingest/letter", files={"file": ("fake.pdf", b"<html>not-a-pdf</html>", "application/pdf")}, headers=h_nodal)
            self.assertEqual(r_magic.status_code, 400)

            # Oversized upload (> MAX_UPLOAD_BYTES)
            with patch("backend.app.security.MAX_UPLOAD_BYTES", 32), \
                 patch("backend.app.security.read_and_validate_upload.__defaults__", (32,)):
                r_big = self.client.post("/api/ingest/ncrp", files={"file": ("big.csv", b"a,b\n" + b"1,2\n" * 30, "text/csv")}, headers=h_nodal)
                self.assertEqual(r_big.status_code, 413)

            # Directory traversal blocked on evidence & legal downloads
            for bad_name in ("..%2F..%2F.env", "..\\..\\.env", "notes.txt", "sub/file.png"):
                self.assertIn(self.client.get(f"/api/evidence/{bad_name}", headers=h_nodal).status_code, (400, 403, 404))
                self.assertIn(self.client.get(f"/api/download/legal/{bad_name}", headers=h_nodal).status_code, (400, 403, 404))

            # HTML evidence served with sandbox CSP
            with tempfile.TemporaryDirectory() as tmpdir:
                ev_dir = Path(tmpdir)
                html_file = ev_dir / "sample_scam.html"
                html_file.write_text("<script>alert(1)</script>", encoding="utf-8")
                with patch("backend.app.main.EVIDENCE_DIR", ev_dir), \
                     patch("backend.app.security.get_db_conn", side_effect=lambda: _MockDBConn(self.audit_events)):
                    r_html = self.client.get("/api/evidence/sample_scam.html", headers=h_nodal)
                self.assertEqual(r_html.status_code, 200)
                self.assertIn("sandbox", r_html.headers.get("content-security-policy", ""))

    # --- D. SSRF & Sandbox Boundary Tests (Mocked, Zero External Traffic) ---
    def test_d1_ssrf_blocks_schemes_private_ipv4_ipv6_metadata_and_malformed_urls(self) -> None:
        blocked_urls = [
            # Schemes
            "file:///etc/passwd",
            "ftp://example.com/file",
            "gopher://127.0.0.1:6379/_INFO",
            "ws://127.0.0.1:8000",
            "javascript:alert(1)",
            # Loopback & Private IPv4
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://172.16.0.10/",
            "http://192.168.1.1/",
            "http://0.0.0.0/",
            "http://100.64.0.1/",
            # Cloud Metadata
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            # IPv6 private, link-local, loopback, multicast, mapped, 6to4, NAT64
            "http://[::1]/",
            "http://[::]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[ff02::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[2002:7f00:0001::1]/",
            "http://[64:ff9b::7f00:1]/",
            # Malformed / Obfuscated / Disallowed Ports
            "",
            "http://google.com@127.0.0.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://127.0.0.1\\@example.com/",
            "http://example.com:22/",
            "http://[::1%eth0]/",
            "https://example.com/\r\nInjected: header",
        ]
        for bad_url in blocked_urls:
            with self.assertRaises(ssrf_guard.SSRFBlockedError, msg=f"URL should be blocked: {bad_url!r}"):
                ssrf_guard.resolve_and_pin_url(bad_url)

    def test_d2_dns_resolution_validation_and_dns_rebinding_pinning(self) -> None:
        # 1. Host resolving to private IP or mixed public+private IP must be blocked
        def mixed_resolver(host, port, *args):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
            ]

        with self.assertRaises(ssrf_guard.SSRFBlockedError):
            ssrf_guard.resolve_and_pin_url("https://mixed-dns.example/login", resolver=mixed_resolver)

        # 2. DNS Rebinding protection: resolver returns public IP on call 1, then 127.0.0.1 on call 2.
        #    pinned_http_fetch must resolve ONCE and connect directly to the pinned public IP!
        dns_calls = {"count": 0}

        def rebinding_resolver(host, port, *args):
            dns_calls["count"] += 1
            if dns_calls["count"] == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        seen_requests = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append((str(request.url), request.headers.get("host"), request.extensions.get("sni_hostname")))
            return httpx.Response(200, text="<html>ok</html>")

        transport = httpx.MockTransport(mock_handler)
        target, status, _, body = asyncio.run(
            ssrf_guard.pinned_http_fetch(
                "https://rebind-target.example/checkout",
                resolver=rebinding_resolver,
                transport=transport,
            )
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"<html>ok</html>")
        self.assertEqual(dns_calls["count"], 1)
        self.assertEqual(target.pinned_ip, "93.184.216.34")
        # Verified at HTTP connection boundary: URL uses pinned IP, Host & SNI preserve original domain
        self.assertEqual(seen_requests[0][0], "https://93.184.216.34/checkout")
        self.assertEqual(seen_requests[0][1], "rebind-target.example")
        self.assertEqual(seen_requests[0][2], "rebind-target.example")

    def test_d3_redirect_attack_and_response_size_limit(self) -> None:
        def public_resolver(host, port, *args):
            if host == "evil.example":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            raise AssertionError(f"Unexpected resolution for {host}")

        def redirect_to_imds(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

        with self.assertRaises(ssrf_guard.SSRFBlockedError):
            asyncio.run(
                ssrf_guard.resolve_and_validate_redirects_pinned(
                    "https://evil.example/start",
                    resolver=public_resolver,
                    transport=httpx.MockTransport(redirect_to_imds),
                )
            )

        # Oversized body must raise ResponseTooLargeError
        def oversized_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"A" * 2048)

        with self.assertRaises(ssrf_guard.ResponseTooLargeError):
            asyncio.run(
                ssrf_guard.pinned_http_fetch(
                    "https://evil.example/big",
                    resolver=public_resolver,
                    max_bytes=512,
                    transport=httpx.MockTransport(oversized_handler),
                )
            )

    def test_d4_collector_sandbox_boundary_has_no_hardcoded_exception(self) -> None:
        collector_src = Path("sandbox-worker/collector.py").read_text(encoding="utf-8")
        guard_src = Path("sandbox-worker/ssrf_guard.py").read_text(encoding="utf-8")
        compose_src = Path("docker-compose.yml").read_text(encoding="utf-8")
        risk_src = Path("backend/app/scoring/risk_engine.py").read_text(encoding="utf-8")

        self.assertNotIn("ALLOWED_DEMO_HOST", collector_src)
        self.assertNotIn("ALLOWED_DEMO_HOST", guard_src)
        self.assertNotIn("ALLOWED_DEMO_HOST", compose_src)
        self.assertNotIn("Demo Mock Registrar", collector_src)
        self.assertNotIn("mock-scams", compose_src)
        self.assertNotIn("/redirect-", risk_src)
        self.assertFalse(Path("backend/app/agents/zone_b_stub.py").exists())
        self.assertFalse(Path("sandbox-worker/mock_scam_server.py").exists())
        self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND", collector_src)
        self.assertIn("pinned_http_fetch", collector_src)

        # Even if ALLOWED_DEMO_HOST is set in env, SSRF guard must still block internal hostnames/ports
        with patch.dict(os.environ, {"ALLOWED_DEMO_HOST": "internal-demo"}):
            with self.assertRaises(ssrf_guard.SSRFBlockedError):
                ssrf_guard.resolve_and_pin_url("http://internal-demo:9090/steal")
            with self.assertRaises(ssrf_guard.SSRFBlockedError):
                ssrf_guard.resolve_and_pin_url("http://127.0.0.1:8001/health")

    def test_e1_qa_remediation_security_and_chain_regressions(self) -> None:
        from fastapi import UploadFile
        import io
        from unittest.mock import MagicMock
        from backend.app.main import _escape_spreadsheet_cell

        # 1. Trailing-dot SSRF bypass blocked
        for bad_trailing in ("http://127.0.0.1./", "http://localhost./", "http://169.254.169.254./latest/"):
            with self.assertRaises(ssrf_guard.SSRFBlockedError):
                ssrf_guard.resolve_and_pin_url(bad_trailing)

        # 2. Public /api/auth/roles requires authentication
        self.assertEqual(self.client.get("/api/auth/roles").status_code, 401)

        # 3. CWE-1236 formula injection escaping
        self.assertEqual(_escape_spreadsheet_cell("=CMD|'/C calc'!A0"), "'=CMD|'/C calc'!A0")
        self.assertEqual(_escape_spreadsheet_cell("+1+1"), "'+1+1")
        self.assertEqual(_escape_spreadsheet_cell("benign.example"), "benign.example")

        # 4. NUL bytes beyond offset 8192 rejected by upload validator
        payload = (b"col1,col2\n" * 950) + b"\x00" + b"trailing\n"
        up = UploadFile(filename="late_nul.csv", file=io.BytesIO(payload))
        with self.assertRaises(Exception) as ctx:
            asyncio.run(security.read_and_validate_upload(up, {".csv"}))
        self.assertEqual(ctx.exception.status_code, 400)

        # 5. Strict rules.yaml schema validation rejects invalid thresholds/weights
        tok_admin = self._login("admin_ccw", self.admin_pw).json()["access_token"]
        h_admin = {"Authorization": f"Bearer {tok_admin}"}
        with patch("backend.app.auth.get_redis_client", return_value=None), \
             patch("backend.app.security.get_redis_client", return_value=None):
            bad_yaml = "thresholds:\n  low_max: 80\n  medium_max: 50\n  high_max: 75\n"
            r_bad = self.client.post("/api/rules", json={"raw_yaml": bad_yaml}, headers=h_admin)
            self.assertEqual(r_bad.status_code, 400)

        # 6. Redis SlidingWindowRateLimiter removes rejected request timestamp (zrem)
        fake_pipe = MagicMock()
        fake_pipe.execute.return_value = [0, 1, 11, True]
        fake_redis = MagicMock()
        fake_redis.pipeline.return_value = fake_pipe
        limiter = security.SlidingWindowRateLimiter()
        with patch("backend.app.security.get_redis_client", return_value=fake_redis):
            allowed, _ = limiter.check("bucket:1.2.3.4", max_requests=10, window_seconds=60)
        self.assertFalse(allowed)
        self.assertTrue(fake_redis.zrem.called)


if __name__ == "__main__":
    unittest.main()
