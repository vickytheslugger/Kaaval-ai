import copy
import json
import os
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pymupdf
from docx import Document
from fastapi.testclient import TestClient

from backend.app import auth  # noqa: E402
from backend.app.agents.zone_b_client import save_zone_b_evidence  # noqa: E402
from backend.app.evidence.vault import (  # noqa: E402
    compute_bytes_sha256,
    compute_manifest_sha256,
    verify_evidence_vault_integrity,
)
from backend.app.main import app  # noqa: E402


class _InMemoryWorkflowDB:
    """Thread-safe in-memory fake DB supporting evidence_vault, risk_assessments, complaints, indicators, and audit_log."""

    def __init__(self) -> None:
        self.evidence_rows = []
        self.assessments = {}
        self.complaints = {}
        self.indicators = {}
        self.audit_logs = []
        self.feedback_rows = []

    def cursor(self):
        return _InMemoryCursor(self)

    def commit(self):
        return None

    def close(self):
        return None


class _InMemoryCursor:
    def __init__(self, db: _InMemoryWorkflowDB) -> None:
        self.db = db
        self._one = None
        self._many = []
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        norm = " ".join(str(sql).split())
        params = params or ()
        self._one = None
        self._many = []
        self.rowcount = 0

        if "SELECT c.ncrp_complaint_id FROM indicators i JOIN complaints c" in norm:
            ind_id = str(params[0])
            ind = self.db.indicators.get(ind_id)
            if ind and ind.get("complaint_id") in self.db.complaints:
                comp = self.db.complaints[ind["complaint_id"]]
                self._one = {"ncrp_complaint_id": comp["ncrp_complaint_id"]}
            return

        if "FROM evidence_vault e JOIN indicators i" in norm and "historical_dns" not in norm:
            self._many = []
            return

        if "SELECT record_hash FROM evidence_vault ORDER BY captured_at DESC" in norm:
            if self.db.evidence_rows:
                ordered = sorted(self.db.evidence_rows, key=lambda r: (r["captured_at"], str(r["id"])), reverse=True)
                self._one = {"record_hash": ordered[0]["record_hash"]}
            return

        if norm.startswith("INSERT INTO evidence_vault"):
            (
                indicator_id, original_url, final_url, http_status, redirect_chain_json,
                capture_failure_reason, page_title, visible_text, detected_elements_json,
                domain_intel_json, evidence_source, complaint_reference, payment_findings_json,
                manifest_json, manifest_sha256, screenshot_path, screenshot_sha256,
                html_path, html_sha256, prev_record_hash, record_hash, captured_at,
            ) = params
            ev_id = str(uuid.uuid4())
            row = {
                "id": ev_id,
                "indicator_id": indicator_id,
                "original_url": original_url,
                "final_url": final_url,
                "http_status": http_status,
                "redirect_chain": json.loads(redirect_chain_json),
                "capture_failure_reason": capture_failure_reason,
                "page_title": page_title,
                "visible_text": visible_text,
                "detected_elements": json.loads(detected_elements_json),
                "domain_intel": json.loads(domain_intel_json),
                "evidence_source": evidence_source,
                "complaint_reference": complaint_reference,
                "payment_findings": json.loads(payment_findings_json),
                "manifest": json.loads(manifest_json),
                "manifest_sha256": manifest_sha256,
                "screenshot_path": screenshot_path,
                "screenshot_sha256": screenshot_sha256,
                "html_path": html_path,
                "html_sha256": html_sha256,
                "prev_record_hash": prev_record_hash,
                "record_hash": record_hash,
                "captured_at": captured_at,
            }
            self.db.evidence_rows.append(row)
            self._one = {"id": ev_id}
            self.rowcount = 1
            return

        if "FROM evidence_vault ORDER BY captured_at ASC" in norm:
            self._many = sorted(self.db.evidence_rows, key=lambda r: (r["captured_at"], str(r["id"])))
            return

        if norm.startswith("SELECT * FROM risk_assessments WHERE id = %s"):
            aid = str(params[0])
            row = self.db.assessments.get(aid)
            self._one = copy.deepcopy(row) if row else None
            return

        if norm.startswith("SELECT id, evidence_attachments FROM risk_assessments WHERE id = %s"):
            aid = str(params[0])
            row = self.db.assessments.get(aid)
            if row:
                self._one = {"id": row["id"], "evidence_attachments": copy.deepcopy(row.get("evidence_attachments") or [])}
            return

        if "FROM risk_assessments r JOIN indicators i ON i.id = r.indicator_id" in norm and "WHERE r.id = %s" in norm:
            aid = str(params[0])
            row = self.db.assessments.get(aid)
            if not row:
                return
            ind = self.db.indicators.get(str(row["indicator_id"]), {})
            comp = self.db.complaints.get(str(ind.get("complaint_id")), {})
            ev = next((e for e in self.db.evidence_rows if str(e["id"]) == str(row.get("evidence_id"))), {})
            merged = copy.deepcopy(row)
            merged.update({
                "assessment_id": row["id"],
                "complaint_uuid": comp.get("id"),
                "ncrp_complaint_id": comp.get("ncrp_complaint_id", "NCRP-2026-9991"),
                "raw_narrative": comp.get("raw_narrative", "Victim lost INR 50,000 on phishing site."),
                "domain": ind.get("normalized_value", "fraud-pay.example"),
                "correlation_status": ind.get("correlation_status", "Correlated"),
                "original_url": ev.get("original_url"),
                "final_url": ev.get("final_url"),
                "http_status": ev.get("http_status"),
                "redirect_chain": ev.get("redirect_chain", []),
                "capture_failure_reason": ev.get("capture_failure_reason"),
                "page_title": ev.get("page_title"),
                "visible_text": ev.get("visible_text"),
                "detected_elements": ev.get("detected_elements", {}),
                "domain_intel": ev.get("domain_intel", {}),
                "evidence_source": ev.get("evidence_source"),
                "complaint_reference": ev.get("complaint_reference"),
                "payment_findings": ev.get("payment_findings", {}),
                "manifest": ev.get("manifest"),
                "manifest_sha256": ev.get("manifest_sha256"),
                "screenshot_path": ev.get("screenshot_path"),
                "screenshot_sha256": ev.get("screenshot_sha256"),
                "html_path": ev.get("html_path"),
                "html_sha256": ev.get("html_sha256"),
                "prev_record_hash": ev.get("prev_record_hash"),
                "record_hash": ev.get("record_hash"),
                "captured_at": ev.get("captured_at"),
            })
            self._one = merged
            return

        if "SELECT indicator_type, normalized_value FROM indicators WHERE complaint_id = %s" in norm:
            comp_id = str(params[0])
            self._many = [
                {"indicator_type": v["indicator_type"], "normalized_value": v["normalized_value"]}
                for v in self.db.indicators.values()
                if str(v.get("complaint_id")) == comp_id and v.get("indicator_type") in ("upi_id", "phone", "bank_acc", "email")
            ]
            return

        if "SELECT indicator_type, normalized_value, correlation_status, first_seen FROM indicators WHERE complaint_id = %s" in norm:
            comp_id = str(params[0])
            self._many = [
                {
                    "indicator_type": v["indicator_type"],
                    "normalized_value": v["normalized_value"],
                    "correlation_status": v.get("correlation_status", "New"),
                    "first_seen": datetime.now(timezone.utc),
                }
                for v in self.db.indicators.values()
                if str(v.get("complaint_id")) == comp_id
            ]
            return

        if norm.startswith("SELECT COUNT(*) AS cnt FROM complaints"):
            self._one = {"cnt": len(self.db.complaints)}
            return

        if norm.startswith("SELECT COUNT(*) AS cnt FROM indicators"):
            self._one = {"cnt": len(self.db.indicators)}
            return

        if "FROM indicators i JOIN complaints c ON c.id = i.complaint_id WHERE i.indicator_type = 'domain'" in norm and "GROUP BY" in norm:
            self._one = {"cnt": sum(1 for v in self.db.indicators.values() if v.get("correlation_status") in ("Correlated", "Previously Reported", "Syndicate"))}
            return

        if "SELECT DISTINCT i.normalized_value FROM indicators i" in norm:
            self._one = {"cnt": len({v["normalized_value"] for v in self.db.indicators.values() if v.get("indicator_type") == "domain"})}
            return

        if "FROM indicators i JOIN complaints c" in norm and "EXISTS ( SELECT 1 FROM blacklist_entries" in norm:
            self._one = {
                "cnt": sum(
                    1
                    for v in self.db.indicators.values()
                    if not (self.db.complaints.get(str(v.get("complaint_id")), {}).get("is_archived"))
                    and v.get("correlation_status") == "Blacklisted"
                )
            }
            return

        if "FROM blacklist_entries" in norm:
            self._one = {"cnt": 1}
            return

        if "risk_level IN ('Critical', 'High')" in norm:
            self._one = {"cnt": sum(1 for a in self.db.assessments.values() if a.get("risk_level") in ("Critical", "High"))}
            return

        if "officer_verification_status IN ('Confirmed', 'Modified')" in norm:
            self._one = {"cnt": sum(1 for a in self.db.assessments.values() if a.get("officer_verification_status") in ("Confirmed", "Modified"))}
            return

        if "officer_verification_status IN ('Pending', 'Requires Further Examination')" in norm:
            self._one = {"cnt": sum(1 for a in self.db.assessments.values() if a.get("officer_verification_status") in ("Pending", "Requires Further Examination"))}
            return

        if norm.startswith("SELECT COUNT(*) AS cnt FROM risk_assessments"):
            self._one = {"cnt": len(self.db.assessments)}
            return

        if "FROM domain_monitor_alerts" in norm:
            self._one = {"cnt": 0}
            return

        if "FROM evidence_vault WHERE screenshot_sha256" in norm:
            self._one = {"cnt": sum(1 for e in self.db.evidence_rows if e.get("screenshot_sha256"))}
            return

        if "FROM transactions WHERE flagged_for_investigation" in norm:
            self._one = {"cnt": 0}
            return

        if "FROM complaints c LEFT JOIN indicators i ON i.complaint_id = c.id" in norm:
            rows = []
            for cid, c in self.db.complaints.items():
                if c.get("is_archived"):
                    continue
                inds = [v for v in self.db.indicators.values() if str(v.get("complaint_id")) == cid]
                doms = [v["normalized_value"] for v in inds if v.get("indicator_type") == "domain"]
                assm = next((a for a in self.db.assessments.values() if str(a["indicator_id"]) in [str(k) for k, v in self.db.indicators.items() if str(v.get("complaint_id")) == cid]), None)
                rows.append({
                    "id": cid,
                    "ncrp_complaint_id": c["ncrp_complaint_id"],
                    "raw_narrative": c["raw_narrative"],
                    "source_file": "letter.txt",
                    "ingested_at": datetime.now(timezone.utc),
                    "language_tag": "EN",
                    "indicator_count": len(inds),
                    "domain_count": len(set(doms)),
                    "payment_indicator_count": sum(1 for v in inds if v.get("indicator_type") in ("upi_id", "bank_acc", "ifsc")),
                    "domains": list(set(doms)),
                    "primary_assessment_id": assm["id"] if assm else None,
                    "primary_risk_level": assm["risk_level"] if assm else None,
                    "primary_verification_status": assm["officer_verification_status"] if assm else None,
                })
            self._many = rows
            return

        if "SELECT id, ncrp_complaint_id, source_file FROM complaints" in norm:
            cid_target = str(params[0])
            for cid, c in self.db.complaints.items():
                if c.get("ncrp_complaint_id") == cid_target and not c.get("is_archived"):
                    self._one = {"id": cid, "ncrp_complaint_id": c["ncrp_complaint_id"], "source_file": "letter.txt"}
                    return
            return

        if "SELECT id FROM indicators WHERE complaint_id = %s" in norm:
            cid = str(params[0])
            self._many = [{"id": k} for k, v in self.db.indicators.items() if str(v.get("complaint_id")) == cid]
            return

        if "SELECT id, indicator_id, screenshot_path, html_path FROM evidence_vault WHERE indicator_id = ANY" in norm:
            target_inds = {str(x) for x in (params[0] or [])}
            self._many = [copy.deepcopy(e) for e in self.db.evidence_rows if str(e.get("indicator_id")) in target_inds]
            return

        if "SELECT id FROM risk_assessments WHERE indicator_id = ANY" in norm:
            target_inds = {str(x) for x in (params[0] or [])}
            self._many = [{"id": aid} for aid, a in self.db.assessments.items() if str(a.get("indicator_id")) in target_inds]
            return

        if "FROM information_schema.columns" in norm:
            self._many = []
            return

        if norm.startswith("DELETE FROM risk_assessments WHERE indicator_id = ANY"):
            target_inds = {str(x) for x in (params[0] or [])}
            for aid in [k for k, a in self.db.assessments.items() if str(a.get("indicator_id")) in target_inds]:
                self.db.assessments.pop(aid, None)
            return

        if norm.startswith("UPDATE indicators SET correlation_status = 'Archived'"):
            cid = str(params[0])
            for k, v in self.db.indicators.items():
                if str(v.get("complaint_id")) == cid:
                    v["correlation_status"] = "Archived"
            return

        if norm.startswith("UPDATE complaints SET is_archived = TRUE"):
            cid = str(params[0])
            if cid in self.db.complaints:
                self.db.complaints[cid]["is_archived"] = True
                self.db.complaints[cid]["raw_narrative"] = "[REDACTED_DELETED_COMPLAINT]"
            return

        if "SELECT c.ncrp_complaint_id, i.indicator_type, i.normalized_value, i.correlation_status, i.first_seen FROM indicators i" in norm:
            self._many = [
                {
                    "ncrp_complaint_id": self.db.complaints.get(str(v.get("complaint_id")), {}).get("ncrp_complaint_id", ""),
                    "indicator_type": v["indicator_type"],
                    "normalized_value": v["normalized_value"],
                    "correlation_status": v.get("correlation_status", "New"),
                    "first_seen": datetime.now(timezone.utc),
                }
                for v in self.db.indicators.values()
            ]
            return

        if "FROM risk_assessments r JOIN indicators i ON i.id = r.indicator_id JOIN complaints c ON c.id = i.complaint_id" in norm and "WHERE r.id = %s" not in norm:
            rows = []
            for aid, r in self.db.assessments.items():
                ind = self.db.indicators.get(str(r["indicator_id"]), {})
                comp = self.db.complaints.get(str(ind.get("complaint_id")), {})
                if comp.get("is_archived"):
                    continue
                ev = next((e for e in self.db.evidence_rows if str(e["id"]) == str(r.get("evidence_id"))), {})
                rows.append({
                    "id": aid,
                    "ncrp_complaint_id": comp.get("ncrp_complaint_id"),
                    "domain": ind.get("normalized_value"),
                    "correlation_status": ind.get("correlation_status"),
                    "website_risk_pct": r["website_risk_pct"],
                    "payment_risk_pct": r["payment_risk_pct"],
                    "risk_level": r["risk_level"],
                    "ai_website_type": r["ai_website_type"],
                    "ai_fraud_type": r["ai_fraud_type"],
                    "ai_confidence": r["ai_confidence"],
                    "officer_verification_status": r["officer_verification_status"],
                    "officer_final_category": r.get("officer_final_category"),
                    "verified_by": r.get("verified_by"),
                    "verified_at": r.get("verified_at"),
                    "nodal_approval_status": r.get("nodal_approval_status"),
                    "nodal_approved_by": r.get("nodal_approved_by"),
                    "nodal_approved_at": r.get("nodal_approved_at"),
                    "action_recommended": r.get("action_recommended"),
                    "agent_trace": r.get("agent_trace", []),
                    "http_status": ev.get("http_status"),
                    "capture_failure_reason": ev.get("capture_failure_reason"),
                    "record_hash": ev.get("record_hash"),
                    "captured_at": ev.get("captured_at"),
                    "site_online": bool(ev.get("http_status") and not ev.get("capture_failure_reason")),
                })
            self._many = rows
            return

        if norm.startswith("UPDATE risk_assessments SET officer_verification_status = %s"):
            (
                v_status, final_cat, remarks, action_rec, web_flags_json, pay_flags_json,
                attach_json, hist_json, verified_by, nodal_status, nodal_by, nodal_at,
                nodal_rem, aid,
            ) = params
            row = self.db.assessments[str(aid)]
            row["officer_verification_status"] = v_status
            row["officer_final_category"] = final_cat
            row["officer_remarks"] = remarks
            row["action_recommended"] = action_rec
            row["website_red_flags"] = json.loads(web_flags_json)
            row["payment_red_flags"] = json.loads(pay_flags_json)
            row["evidence_attachments"] = json.loads(attach_json)
            row["verification_history"] = json.loads(hist_json)
            row["verified_by"] = verified_by
            row["verified_at"] = datetime.now(timezone.utc)
            row["nodal_approval_status"] = nodal_status
            row["nodal_approved_by"] = nodal_by
            row["nodal_approved_at"] = nodal_at
            row["nodal_remarks"] = nodal_rem
            self.rowcount = 1
            return

        if norm.startswith("UPDATE risk_assessments SET evidence_attachments = %s"):
            attach_json, aid = params
            self.db.assessments[str(aid)]["evidence_attachments"] = json.loads(attach_json)
            self.rowcount = 1
            return

        if norm.startswith("UPDATE risk_assessments SET nodal_approval_status = %s"):
            decision, approver, remarks, aid = params
            row = self.db.assessments[str(aid)]
            row["nodal_approval_status"] = decision
            row["nodal_approved_by"] = approver
            row["nodal_approved_at"] = datetime.now(timezone.utc)
            row["nodal_remarks"] = remarks
            self.rowcount = 1
            return

        if norm.startswith("INSERT INTO officer_feedback"):
            self.db.feedback_rows.append(params)
            self.rowcount = 1
            return

        if norm.startswith("INSERT INTO audit_log"):
            self.db.audit_logs.append({
                "actor": params[0],
                "action": params[1],
                "entity_type": params[2],
                "entity_id": params[3],
                "details": json.loads(params[4]) if isinstance(params[4], str) else params[4],
            })
            self.rowcount = 1
            return

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._many


class EvidenceVerificationNoticesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.analyst_pw = "Analyst-Test-Pass!2026"
        cls.io_pw = "IO-Test-Pass!2026"
        cls.nodal_pw = "Nodal-Test-Pass!2026"
        cls.admin_pw = "Admin-Test-Pass!2026"
        cls.auth_env = {
            "KAAVAL_AUTH_SECRET": "test-only-kaaval-32byte-hmac-signing-key-value",
            "KAAVAL_ANALYST_PASSWORD_HASH": auth.hash_password(cls.analyst_pw),
            "KAAVAL_IO_PASSWORD_HASH": auth.hash_password(cls.io_pw),
            "KAAVAL_NODAL_PASSWORD_HASH": auth.hash_password(cls.nodal_pw),
            "KAAVAL_ADMIN_PASSWORD_HASH": auth.hash_password(cls.admin_pw),
            "KAAVAL_RATE_LIMIT_ENABLED": "false",
        }
        cls.client = TestClient(app)

    def _tokens(self):
        if getattr(self.__class__, "_cached_tokens", None):
            return self.__class__._cached_tokens
        dummy_db = _InMemoryWorkflowDB()
        with patch.dict(os.environ, self.auth_env, clear=False), \
             patch("backend.app.auth.get_redis_client", return_value=None), \
             patch("backend.app.security.get_redis_client", return_value=None), \
             patch("backend.app.security.get_db_conn", side_effect=lambda: dummy_db):
            auth._USER_CACHE.clear()
            auth._USER_CACHE_SOURCE.clear()
            toks = {}
            for uname, pw in (
                ("analyst_ccw", self.analyst_pw),
                ("io_chennai_01", self.io_pw),
                ("dig_nodal_tn", self.nodal_pw),
                ("admin_ccw", self.admin_pw),
            ):
                res = self.client.post("/api/auth/login", json={"username": uname, "password": pw})
                self.assertEqual(res.status_code, 200)
                toks[uname] = {"Authorization": f"Bearer {res.json()['access_token']}"}
            self.__class__._cached_tokens = toks
            return toks

    def _seed_case(self, tmp_root: Path):
        ev_dir = tmp_root / "evidence_store"
        ev_dir.mkdir(parents=True, exist_ok=True)
        shot_file = ev_dir / "shot1.png"
        shot_bytes = b"\x89PNG\r\n\x1a\n" + b"FAKE_SCREENSHOT_BYTES"
        shot_file.write_bytes(shot_bytes)
        html_file = ev_dir / "snap1.html"
        html_bytes = b"<html><title>Fake Bank KYC</title><body>Pay via UPI</body></html>"
        html_file.write_bytes(html_bytes)

        db = _InMemoryWorkflowDB()
        comp_id = str(uuid.uuid4())
        ind_id = str(uuid.uuid4())
        db.complaints[comp_id] = {
            "id": comp_id,
            "ncrp_complaint_id": "NCRP-TN-2026-4410",
            "raw_narrative": "Victim tricked on fake KYC update URL.",
        }
        db.indicators[ind_id] = {
            "id": ind_id,
            "complaint_id": comp_id,
            "indicator_type": "domain",
            "normalized_value": "fake-bank-kyc.example",
            "correlation_status": "Correlated",
        }
        upi_ind_id = str(uuid.uuid4())
        db.indicators[upi_ind_id] = {
            "id": upi_ind_id,
            "complaint_id": comp_id,
            "indicator_type": "upi_id",
            "normalized_value": "scammer99@okaxis",
        }

        ev_res = save_zone_b_evidence(
            db,
            ind_id,
            "fake-bank-kyc.example",
            "https://short.example/kyc",
            {
                "site_online": True,
                "final_url": "https://fake-bank-kyc.example/login",
                "http_status": 200,
                "redirect_chain": ["https://short.example/kyc", "https://fake-bank-kyc.example/login"],
                "page_title": "Fake Bank KYC Update",
                "visible_text": "Enter OTP and pay fee to scammer99@okaxis",
                "detected_elements": {"upi_ids": ["scammer99@okaxis"], "forms": 1},
                "decoded_qr_payloads": ["upi://pay?pa=scammer99@okaxis&pn=FakeBank"],
                "domain_intel": {"ip": "198.51.100.42", "registrar": "Example Registrar", "asn": "AS64500"},
                "screenshot_path": "evidence_store/shot1.png",
                "screenshot_sha256": compute_bytes_sha256(shot_bytes),
                "html_path": "evidence_store/snap1.html",
                "html_sha256": compute_bytes_sha256(html_bytes),
                "captured_at": "2026-12-20T10:15:30+05:30",
            },
        )

        # Also record a failed-access attempt chained right after it
        fail_res = save_zone_b_evidence(
            db,
            ind_id,
            "fake-bank-kyc.example",
            "https://offline-mirror.example/pay",
            {
                "site_online": False,
                "final_url": None,
                "http_status": None,
                "redirect_chain": ["https://offline-mirror.example/pay"],
                "capture_failure_reason": "DNS_NXDOMAIN",
                "page_title": None,
                "visible_text": "",
                "detected_elements": {},
                "domain_intel": {},
                "captured_at": "2026-12-20T10:20:00Z",
            },
        )

        aid = str(uuid.uuid4())
        db.assessments[aid] = {
            "id": aid,
            "indicator_id": ind_id,
            "evidence_id": ev_res["evidence_id"],
            "payment_modes": ["UPI", "UPI QR"],
            "payment_gateway": "Direct / Unverified Beneficiary",
            "payment_red_flags": [
                {"rule_id": "PAY_01", "criterion": "Direct unverified VPA in QR", "officer_confirmed": None}
            ],
            "payment_risk_pct": 85.0,
            "website_red_flags": [
                {"rule_id": "WEB_01", "criterion": "Credential & OTP harvesting form", "officer_confirmed": None}
            ],
            "website_risk_pct": 82.0,
            "risk_level": "High",
            "ai_website_type": "Credential Phishing Portal",
            "ai_fraud_type": "Fake Banking KYC",
            "ai_confidence": 0.91,
            "officer_verification_status": "Pending",
            "officer_final_category": None,
            "officer_remarks": "",
            "action_recommended": "Verify",
            "verified_by": None,
            "verified_at": None,
            "evidence_attachments": [],
            "verification_history": [],
            "nodal_approval_status": "Pending",
            "nodal_approved_by": None,
            "nodal_approved_at": None,
            "nodal_remarks": None,
        }
        return db, aid, ev_res, fail_res, ev_dir, shot_file

    def test_a_evidence_manifest_failed_access_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            db, aid, ev_res, fail_res, ev_dir, shot_file = self._seed_case(tmp_root)

            # 1. Verify full metadata preservation + UTC conversion + deterministic manifest
            ev_row = db.evidence_rows[0]
            self.assertEqual(ev_row["original_url"], "https://short.example/kyc")
            self.assertEqual(ev_row["final_url"], "https://fake-bank-kyc.example/login")
            self.assertEqual(ev_row["http_status"], 200)
            self.assertEqual(ev_row["redirect_chain"], ["https://short.example/kyc", "https://fake-bank-kyc.example/login"])
            self.assertEqual(ev_row["complaint_reference"], "NCRP-TN-2026-4410")
            self.assertEqual(ev_row["evidence_source"], "sandboxed_playwright_zone_b")
            self.assertIn("scammer99@okaxis", ev_row["payment_findings"]["upi_ids"])
            self.assertEqual(ev_row["manifest"]["access_timestamp_utc"], "2026-12-20T04:45:30+00:00")
            self.assertEqual(ev_row["manifest"]["access_status"], "CAPTURED")
            self.assertEqual(compute_manifest_sha256(ev_row["manifest"]), ev_row["manifest_sha256"])

            # Failed access record must also be preserved cleanly
            fail_row = db.evidence_rows[1]
            self.assertEqual(fail_row["capture_failure_reason"], "DNS_NXDOMAIN")
            self.assertEqual(fail_row["manifest"]["access_status"], "FAILED_ACCESS")
            self.assertEqual(fail_row["prev_record_hash"], ev_row["record_hash"])

            # Intact verification report + chain-of-custody disclaimer
            clean_report = verify_evidence_vault_integrity(db, evidence_dir=ev_dir, base_dir=tmp_root)
            self.assertEqual(clean_report["chain_integrity"], "INTACT")
            self.assertFalse(clean_report["tamper_detected"])
            self.assertEqual(clean_report["manifest_verified_records"], 2)
            self.assertEqual(clean_report["failed_access_records_preserved"], 1)
            self.assertEqual(clean_report["disk_artifacts_verified"], 2)
            self.assertIn("screenshot hashing alone does NOT establish a complete legal chain of custody", clean_report["custody_disclaimer"])

            # 2. Detect payload tampering in DB
            tampered_db = copy.deepcopy(db)
            tampered_db.evidence_rows[0]["page_title"] = "Tampered Benign Title"
            r_payload = verify_evidence_vault_integrity(tampered_db, evidence_dir=ev_dir, base_dir=tmp_root)
            self.assertEqual(r_payload["chain_integrity"], "TAMPERED")
            self.assertTrue(r_payload["tamper_detected"])
            self.assertTrue(any("Payload SHA-256" in x["reason"] for x in r_payload["tampered_records"]))

            # 3. Detect manifest tampering in DB
            tampered_manifest_db = copy.deepcopy(db)
            tampered_manifest_db.evidence_rows[0]["manifest"]["complaint_reference"] = "FAKE-CASE"
            r_man = verify_evidence_vault_integrity(tampered_manifest_db, evidence_dir=ev_dir, base_dir=tmp_root)
            self.assertEqual(r_man["chain_integrity"], "TAMPERED")
            self.assertTrue(any("manifest SHA-256" in x["reason"] for x in r_man["tampered_records"]))

            # 4. Detect broken hash-chain linkage
            tampered_link_db = copy.deepcopy(db)
            tampered_link_db.evidence_rows[1]["prev_record_hash"] = "f" * 64
            r_link = verify_evidence_vault_integrity(tampered_link_db, evidence_dir=ev_dir, base_dir=tmp_root)
            self.assertEqual(r_link["chain_integrity"], "TAMPERED")
            self.assertTrue(any("Broken prev_record_hash" in x["reason"] for x in r_link["tampered_records"]))

            # 5. Detect on-disk screenshot tampering
            shot_file.write_bytes(b"\x89PNG\r\n\x1a\n" + b"MODIFIED_IMAGE")
            r_disk = verify_evidence_vault_integrity(db, evidence_dir=ev_dir, base_dir=tmp_root)
            self.assertEqual(r_disk["chain_integrity"], "TAMPERED")
            self.assertTrue(any("disk SHA-256 mismatch" in x["reason"] for x in r_disk["tampered_records"]))

    def test_b_human_verification_actions_and_evidence_attachments(self) -> None:
        hdrs = self._tokens()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            db, aid, _, _, ev_dir, _ = self._seed_case(tmp_root)

            with patch.dict(os.environ, self.auth_env, clear=False), \
                 patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None), \
                 patch("backend.app.main.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.security.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.main.EVIDENCE_DIR", ev_dir):
                # Invalid status and empty category on Modified -> 400
                self.assertEqual(
                    self.client.post(f"/api/assessments/{aid}/verify", json={"verification_status": "Bogus"}, headers=hdrs["analyst_ccw"]).status_code,
                    400,
                )
                self.assertEqual(
                    self.client.post(f"/api/assessments/{aid}/verify", json={"verification_status": "Modified", "final_category": "   "}, headers=hdrs["analyst_ccw"]).status_code,
                    400,
                )

                # Analyst marks Requires Further Examination
                r_exam = self.client.post(
                    f"/api/assessments/{aid}/verify",
                    json={"verification_status": "Requires Further Examination", "remarks": "Need bank KYC corroboration"},
                    headers=hdrs["analyst_ccw"],
                )
                self.assertEqual(r_exam.status_code, 200)
                self.assertEqual(db.assessments[aid]["officer_verification_status"], "Requires Further Examination")

                # Analyst rejects classification
                r_rej = self.client.post(
                    f"/api/assessments/{aid}/verify",
                    json={"verification_status": "Rejected", "remarks": "Insufficient link to complaint"},
                    headers=hdrs["analyst_ccw"],
                )
                self.assertEqual(r_rej.status_code, 200)
                self.assertEqual(db.assessments[aid]["officer_verification_status"], "Rejected")

                # Analyst marks Benign/False Positive
                r_benign = self.client.post(
                    f"/api/assessments/{aid}/verify",
                    json={"verification_status": "Benign/False Positive", "remarks": "Legitimate portal", "action_recommended": "Monitor"},
                    headers=hdrs["analyst_ccw"],
                )
                self.assertEqual(r_benign.status_code, 200)
                self.assertEqual(db.assessments[aid]["officer_verification_status"], "Benign/False Positive")

                # Analyst modifies classification, confirms web+payment red flags, adds remarks & inline evidence ref
                r_mod = self.client.post(
                    f"/api/assessments/{aid}/verify",
                    json={
                        "verification_status": "Modified",
                        "final_category": "Phishing / Credential Harvesting",
                        "confirmed_flag_ids": ["WEB_01", "PAY_01"],
                        "remarks": "Confirmed phishing form and direct QR VPA scammer99@okaxis",
                        "action_recommended": "Notice",
                        "attached_evidence": [{"title": "WHOIS Extract", "description": "Newly registered 2 days ago"}],
                    },
                    headers=hdrs["analyst_ccw"],
                )
                self.assertEqual(r_mod.status_code, 200)
                self.assertEqual(db.assessments[aid]["officer_final_category"], "Phishing / Credential Harvesting")
                self.assertTrue(db.assessments[aid]["website_red_flags"][0]["officer_confirmed"])
                self.assertTrue(db.assessments[aid]["payment_red_flags"][0]["officer_confirmed"])
                self.assertEqual(len(db.assessments[aid]["evidence_attachments"]), 1)

                # Analyst attaches PNG evidence file -> saved, hashed, and audit logged
                png_payload = b"\x89PNG\r\n\x1a\n" + b"ANALYST_EVIDENCE"
                r_up = self.client.post(
                    f"/api/assessments/{aid}/evidence",
                    files={"file": ("whois_capture.png", png_payload, "image/png")},
                    data={"description": "Analyst screenshot of payment checkout", "evidence_source": "manual_analyst_capture"},
                    headers=hdrs["analyst_ccw"],
                )
                self.assertEqual(r_up.status_code, 200)
                att = r_up.json()["attachment"]
                self.assertEqual(att["sha256"], compute_bytes_sha256(png_payload))
                self.assertTrue((ev_dir / att["filename"]).is_file())

                # Evidence manifest review endpoint logs audit access & returns disclaimer
                r_man = self.client.get(f"/api/assessments/{aid}/evidence-manifest", headers=hdrs["analyst_ccw"])
                self.assertEqual(r_man.status_code, 200)
                self.assertEqual(r_man.json()["complaint_reference"], "NCRP-TN-2026-4410")
                self.assertIn("custody_disclaimer", r_man.json())
                audit_actions = [a["action"] for a in db.audit_logs]
                self.assertIn("OFFICER_VERIFICATION", audit_actions)
                self.assertIn("EVIDENCE_ATTACHED", audit_actions)
                self.assertIn("EVIDENCE_MANIFEST_REVIEWED", audit_actions)

    def test_c_nodal_approval_bypass_and_invalid_workflow_states(self) -> None:
        hdrs = self._tokens()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            db, aid, _, _, _, _ = self._seed_case(tmp_root)

            with patch.dict(os.environ, self.auth_env, clear=False), \
                 patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None), \
                 patch("backend.app.main.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.security.get_db_conn", side_effect=lambda: db):
                # 1. Pending state blocks direct notice generation & blocks Nodal approval
                self.assertEqual(self.client.post(f"/api/assessments/{aid}/generate-legal", headers=hdrs["nodal_officer" if "nodal_officer" in hdrs else "dig_nodal_tn"]).status_code, 403)
                self.assertEqual(self.client.post(f"/api/assessments/{aid}/approve-takedown", json={"decision": "Approved"}, headers=hdrs["dig_nodal_tn"]).status_code, 403)

                # 2. Invalid workflow states (Requires Further Examination / Benign / Rejected) block Nodal approval & notice generation
                for blocked_state in ("Requires Further Examination", "Benign/False Positive", "Rejected"):
                    db.assessments[aid]["officer_verification_status"] = blocked_state
                    self.assertEqual(self.client.post(f"/api/assessments/{aid}/approve-takedown", json={"decision": "Approved"}, headers=hdrs["dig_nodal_tn"]).status_code, 403)
                    self.assertEqual(self.client.post(f"/api/assessments/{aid}/generate-legal", headers=hdrs["io_chennai_01"]).status_code, 403)

                # 3. Confirmed assessment WITHOUT Nodal Approval still blocks direct notice generation!
                self.client.post(
                    f"/api/assessments/{aid}/verify",
                    json={"verification_status": "Confirmed", "final_category": "Fake Banking KYC", "remarks": "Confirmed"},
                    headers=hdrs["analyst_ccw"],
                )
                r_bypass = self.client.post(f"/api/assessments/{aid}/generate-legal", headers=hdrs["io_chennai_01"])
                self.assertEqual(r_bypass.status_code, 403)
                self.assertIn("Nodal Approval Gate", r_bypass.json()["detail"])

                # 4. Non-Nodal roles cannot approve; invalid decision returns 400; Nodal Reject blocks legal generation
                self.assertEqual(self.client.post(f"/api/assessments/{aid}/approve-takedown", json={"decision": "Approved"}, headers=hdrs["io_chennai_01"]).status_code, 403)
                self.assertEqual(self.client.post(f"/api/assessments/{aid}/approve-takedown", json={"decision": "ForceApprove"}, headers=hdrs["dig_nodal_tn"]).status_code, 400)

                r_rej = self.client.post(f"/api/assessments/{aid}/approve-takedown", json={"decision": "Rejected", "remarks": "Need more logs"}, headers=hdrs["dig_nodal_tn"])
                self.assertEqual(r_rej.status_code, 200)
                self.assertIsNone(r_rej.json()["section_79_3b_notice"])
                self.assertEqual(self.client.post(f"/api/assessments/{aid}/generate-legal", headers=hdrs["io_chennai_01"]).status_code, 403)

                # 5. If previously Approved and Analyst switches status back to Benign, approval is automatically revoked
                with patch("backend.app.legal.doc_generator.LEGAL_OUTPUT_DIR", tmp_root / "legal"):
                    (tmp_root / "legal").mkdir(exist_ok=True)
                    self.assertEqual(self.client.post(f"/api/assessments/{aid}/approve-takedown", json={"decision": "Approved", "remarks": "OK"}, headers=hdrs["dig_nodal_tn"]).status_code, 200)
                self.assertEqual(db.assessments[aid]["nodal_approval_status"], "Approved")
                self.client.post(
                    f"/api/assessments/{aid}/verify",
                    json={"verification_status": "Benign/False Positive", "remarks": "Re-evaluated benign"},
                    headers=hdrs["analyst_ccw"],
                )
                self.assertEqual(db.assessments[aid]["nodal_approval_status"], "Pending")
                self.assertEqual(self.client.post(f"/api/assessments/{aid}/generate-legal", headers=hdrs["dig_nodal_tn"]).status_code, 403)

    def test_d_section_79_notice_docx_and_pdf_generation_and_download(self) -> None:
        hdrs = self._tokens()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            legal_dir = tmp_root / "legal"
            legal_dir.mkdir(parents=True, exist_ok=True)
            db, aid, _, _, _, _ = self._seed_case(tmp_root)

            with patch.dict(os.environ, self.auth_env, clear=False), \
                 patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None), \
                 patch("backend.app.main.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.security.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.main.LEGAL_DIR", legal_dir), \
                 patch("backend.app.legal.doc_generator.LEGAL_OUTPUT_DIR", legal_dir):
                # Analyst verifies + confirms flags
                self.assertEqual(
                    self.client.post(
                        f"/api/assessments/{aid}/verify",
                        json={
                            "verification_status": "Confirmed",
                            "final_category": "Fake Banking KYC Phishing",
                            "confirmed_flag_ids": ["WEB_01", "PAY_01"],
                            "remarks": "Verified OTP harvesting and QR scammer99@okaxis",
                        },
                        headers=hdrs["analyst_ccw"],
                    ).status_code,
                    200,
                )
                # Nodal Officer approves
                r_app = self.client.post(
                    f"/api/assessments/{aid}/approve-takedown",
                    json={"decision": "Approved", "remarks": "Approved for draft issuance review"},
                    headers=hdrs["dig_nodal_tn"],
                )
                self.assertEqual(r_app.status_code, 200)

                # Generate full draft pack (DOCX + PDF)
                r_gen = self.client.post(f"/api/assessments/{aid}/generate-legal", headers=hdrs["io_chennai_01"])
                self.assertEqual(r_gen.status_code, 200)
                body = r_gen.json()
                self.assertEqual(body["draft_status"], "DRAFT FOR AUTHORISED LEGAL REVIEW")
                self.assertFalse(body["auto_submitted"])
                self.assertFalse(body["auto_blocking_initiated"])

                docs = body["generated_documents"]
                docx_path = Path(docs["section_79_3b_notice"])
                pdf_path = Path(docs["section_79_3b_notice_pdf"])
                self.assertTrue(docx_path.is_file())
                self.assertTrue(pdf_path.is_file())
                self.assertTrue(Path(docs["section_63_4c_bsa_certificate_pdf"]).is_file())
                self.assertTrue(Path(docs["section_94_bnss_notice_pdf"]).is_file())
                self.assertTrue(Path(docs["optional_bnss_freeze_draft_pdf"]).is_file())

                # Inspect DOCX content for draft status, justification, URLs, complaint, reviewer & approver
                docx_doc = Document(str(docx_path))
                docx_text = "\n".join(p.text for p in docx_doc.paragraphs)
                self.assertIn("DRAFT FOR AUTHORISED LEGAL REVIEW", docx_text)
                self.assertIn("DOES NOT AUTOMATICALLY SUBMIT NOTICES OR INITIATE BLOCKING", docx_text)
                self.assertIn("NCRP-TN-2026-4410", docx_text)
                self.assertIn("Fake Banking KYC Phishing", docx_text)
                self.assertIn("https://short.example/kyc", docx_text)
                self.assertIn("https://fake-bank-kyc.example/login", docx_text)
                self.assertIn("Section 66C/66D", docx_text)
                self.assertIn("Analyst_CCW_TN01", docx_text)
                self.assertIn("DIG_Nodal_CyberCrime_TN", docx_text)
                self.assertIn("OFFICER-CONFIRMED", docx_text)

                # Inspect PDF content using PyMuPDF
                pdf_bytes = pdf_path.read_bytes()
                self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
                pdf_doc = pymupdf.open(str(pdf_path))
                pdf_text = "\n".join(page.get_text() for page in pdf_doc)
                pdf_doc.close()
                self.assertIn("DRAFT FOR AUTHORISED LEGAL REVIEW", pdf_text)
                self.assertIn("NCRP-TN-2026-4410", pdf_text)
                self.assertIn("fake-bank-kyc.example", pdf_text)
                self.assertIn("DIG_Nodal_CyberCrime_TN", pdf_text)

                # Authenticated download succeeds for both .docx and .pdf; blocked for analyst (403)
                dl_docx = self.client.get(f"/api/download/legal/{docx_path.name}", headers=hdrs["io_chennai_01"])
                dl_pdf = self.client.get(f"/api/download/legal/{pdf_path.name}", headers=hdrs["io_chennai_01"])
                self.assertEqual(dl_docx.status_code, 200)
                self.assertEqual(dl_pdf.status_code, 200)
                self.assertTrue(dl_pdf.content.startswith(b"%PDF-"))
                self.assertEqual(self.client.get(f"/api/download/legal/{pdf_path.name}", headers=hdrs["analyst_ccw"]).status_code, 403)

    def test_e_dashboard_complaints_and_detail_api_contract(self) -> None:
        hdrs = self._tokens()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            db, aid, _, _, ev_dir, _ = self._seed_case(tmp_root)

            with patch.dict(os.environ, self.auth_env, clear=False), \
                 patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None), \
                 patch("backend.app.main.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.security.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.main.EVIDENCE_DIR", ev_dir), \
                 patch("backend.app.main.lookup_threat_intelligence", return_value={"status": "Reported", "matches": [{"source_name": "local_seed", "reason_category": "phishing", "source_reliability": 0.9}]}):
                r_stats = self.client.get("/api/dashboard/stats", headers=hdrs["analyst_ccw"])
                self.assertEqual(r_stats.status_code, 200)
                st = r_stats.json()
                for key in (
                    "total_complaints",
                    "extracted_indicators",
                    "unique_domains",
                    "previously_reported_domains",
                    "blacklisted_indicators",
                    "threat_feed_urls_loaded",
                    "feed_matched_indicators",
                    "critical_high_risk",
                    "pending_verification",
                    "monitoring_alerts",
                ):
                    self.assertIn(key, st)
                self.assertEqual(st["total_complaints"], 1)
                self.assertEqual(st["extracted_indicators"], 2)
                self.assertEqual(st["unique_domains"], 1)
                self.assertEqual(st["pending_verification"], 1)

                r_comp = self.client.get("/api/complaints", headers=hdrs["analyst_ccw"])
                self.assertEqual(r_comp.status_code, 200)
                comp_rows = r_comp.json()
                self.assertEqual(len(comp_rows), 1)
                self.assertEqual(comp_rows[0]["ncrp_complaint_id"], "NCRP-TN-2026-4410")
                self.assertEqual(comp_rows[0]["primary_assessment_id"], aid)

                r_ind = self.client.get("/api/indicators", headers=hdrs["analyst_ccw"])
                self.assertEqual(r_ind.status_code, 200)
                self.assertEqual(len(r_ind.json()), 2)

                r_list = self.client.get("/api/assessments", headers=hdrs["analyst_ccw"])
                self.assertEqual(r_list.status_code, 200)
                self.assertEqual(len(r_list.json()), 1)
                self.assertTrue(r_list.json()[0]["site_online"])

                r_det = self.client.get(f"/api/assessments/{aid}", headers=hdrs["analyst_ccw"])
                self.assertEqual(r_det.status_code, 200)
                det = r_det.json()
                self.assertEqual(det["threat_intel"]["status"], "Reported")
                self.assertEqual(len(det["linked_indicators"]), 2)
                self.assertIn("custody_disclaimer", det)

    def test_f_delete_complaint_preserves_hash_chain_integrity(self) -> None:
        hdrs = self._tokens()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            db, aid, _, _, ev_dir, _ = self._seed_case(tmp_root)

            # Chain currently has 2 records (capture + failed access)
            pre = verify_evidence_vault_integrity(db, evidence_dir=ev_dir, base_dir=tmp_root)
            self.assertEqual(pre["chain_integrity"], "INTACT")
            self.assertEqual(pre["total_vault_records"], 2)

            with patch.dict(os.environ, self.auth_env, clear=False), \
                 patch("backend.app.auth.get_redis_client", return_value=None), \
                 patch("backend.app.security.get_redis_client", return_value=None), \
                 patch("backend.app.main.get_db_conn", side_effect=lambda: db), \
                 patch("backend.app.security.get_db_conn", side_effect=lambda: db):
                r_del = self.client.delete("/api/complaints/NCRP-TN-2026-4410", headers=hdrs["admin_ccw"])
                self.assertEqual(r_del.status_code, 200)
                body = r_del.json()
                self.assertTrue(body["archived_for_chain_integrity"])
                self.assertEqual(body["evidence_preserved_for_chain"], 2)
                self.assertEqual(body["evidence_deleted"], 0)

                # Deleted complaint disappears from active listings & second delete returns 404
                self.assertEqual(self.client.get("/api/complaints", headers=hdrs["analyst_ccw"]).json(), [])
                self.assertEqual(self.client.get("/api/assessments", headers=hdrs["analyst_ccw"]).json(), [])
                self.assertEqual(self.client.delete("/api/complaints/NCRP-TN-2026-4410", headers=hdrs["admin_ccw"]).status_code, 404)

                # Hash-chain integrity remains 100% INTACT!
                post = verify_evidence_vault_integrity(db, evidence_dir=ev_dir, base_dir=tmp_root)
                self.assertEqual(post["chain_integrity"], "INTACT")
                self.assertFalse(post["tamper_detected"])
                self.assertEqual(post["total_vault_records"], 2)


if __name__ == "__main__":
    unittest.main()
