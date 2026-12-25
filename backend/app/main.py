import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import uuid
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env", encoding="utf-8-sig")
import pandas as pd
import yaml
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from backend.app.auth import (
    LoginRequest,
    authenticate_station_user,
    decode_access_token,
    get_current_user,
    issue_access_token,
    list_public_roles,
    require_permissions,
    revoke_token,
    validate_security_configuration,
)
from backend.app.db.connection import get_db_conn
from backend.app.db.migrations import ensure_schema_migrations
from backend.app.agents.extractor import extract_indicators, extract_indicators_with_metadata
from backend.app.agents.platforms import SOCIAL_PLATFORM_DOMAINS, is_social_platform_domain
from backend.app.agents.correlator import correlate_indicator
from backend.app.agents.workflow import run_agentic_investigation, run_complaint_only_investigation
from backend.app.ingestion.doc_parser import (
    extract_ack_id,
    parse_complaint_document,
    parse_tabular_complaints,
)
from backend.app.evidence.vault import (
    CHAIN_OF_CUSTODY_DISCLAIMER,
    compute_bytes_sha256,
    verify_evidence_vault_integrity,
)
from backend.app.intelligence.threat_intel import (
    list_threat_feed_statuses,
    lookup_threat_intelligence,
    sync_configured_threat_feeds,
)
from backend.app.monitoring.domain_monitor import (
    acknowledge_monitoring_alert,
    get_domain_operational_statuses,
    get_monitoring_config,
    get_monitoring_status,
    list_monitoring_alerts,
    list_monitoring_configs,
    list_monitoring_history,
    monitor_scheduler_loop,
    run_monitoring_cycle,
    update_monitoring_config,
)
from backend.app.security import (
    DATASETS_DIR,
    EVIDENCE_DIR,
    LEGAL_DIR,
    RULES_FILE,
    get_allowed_cors_origins,
    rate_limit,
    read_and_validate_upload,
    record_audit_event,
    record_audit_event_standalone,
    safe_resolve_under_dir,
    validate_csrf_request,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_security_configuration()
    ensure_schema_migrations()
    stop_event = asyncio.Event()
    monitor_task = asyncio.create_task(monitor_scheduler_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Kaaval-AI — Zone A Investigation Core",
    version="1.0.0",
    description="Agentic Cyber Patrolling, Transaction Intelligence & Evidence Generation API",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers_and_csrf_middleware(request: Request, call_next):
    try:
        validate_csrf_request(request)
    except HTTPException as exc:
        resp = JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    else:
        resp = await call_next(request)

    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-site"
    if request.url.path.startswith("/api/evidence/") and request.url.path.lower().endswith(".html"):
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    else:
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)


@app.get("/health")
def health_check():
    return {"status": "ok", "zone": "Zone A (Offline Core)"}


@app.get("/api/auth/roles")
def get_station_roles(
    current_user: dict = Depends(get_current_user),
    _: None = Depends(rate_limit("auth_roles", 30, 60)),
):
    return {"roles": list_public_roles()}


@app.post("/api/auth/login")
def login_station_user(
    req: LoginRequest,
    request: Request,
    _: None = Depends(rate_limit("auth_login", 10, 60)),
):
    client_ip = request.client.host if request.client else "unknown"
    try:
        user = authenticate_station_user(req.username, req.password)
    except HTTPException:
        record_audit_event_standalone(
            actor=req.username.strip()[:64] or "unknown",
            action="AUTH_LOGIN_FAILURE",
            entity_type="auth_session",
            details={"ip": client_ip},
        )
        raise

    token = issue_access_token(user)
    claims = decode_access_token(token)
    record_audit_event_standalone(
        actor=user["officer_id"],
        action="AUTH_LOGIN_SUCCESS",
        entity_type="auth_session",
        details={"role": user["role"], "ip": client_ip},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": claims.get("csrf"),
        "user": user,
    }


@app.get("/api/auth/me")
def get_authenticated_user(current_user: dict = Depends(get_current_user)):
    return {"user": current_user}


@app.post("/api/auth/logout")
def logout_station_user(
    authorization: Optional[str] = Header(default=None),
    current_user: dict = Depends(get_current_user),
):
    if authorization and authorization.lower().startswith("bearer "):
        revoke_token(authorization.split(" ", 1)[1].strip())
    record_audit_event_standalone(
        actor=current_user["officer_id"],
        action="AUTH_LOGOUT",
        entity_type="auth_session",
        details={"role": current_user.get("role")},
    )
    return {"status": "logged_out", "username": current_user["sub"]}


def _ingest_complaint_rows(
    conn,
    rows: List[Dict[str, str]],
    *,
    source_file: str,
    actor_id: str,
    actor_role: str,
    use_llm: bool = True,
    audit_action: str = "INGEST_AND_CORRELATE",
    extra_audit_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Ingest normalized complaint rows with indicator extraction, deduplication, and correlation."""
    ingested_complaints = 0
    new_indicators_inserted = 0
    duplicates_skipped = 0
    extracted_summary: List[Dict[str, Any]] = []
    seen_batch_keys = set()
    warnings: List[str] = []

    for rdict in rows:
        ncrp_id = str(rdict.get("ncrp_complaint_id") or "").strip()
        narrative = str(rdict.get("raw_narrative") or "").strip()
        suspect = str(rdict.get("suspect_details") or "").strip()
        if not ncrp_id or not narrative:
            continue

        with conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM risk_assessments
                WHERE indicator_id IN (
                    SELECT i.id
                    FROM indicators i
                    JOIN complaints c ON c.id = i.complaint_id
                    WHERE c.ncrp_complaint_id = %s
                      AND (COALESCE(c.is_archived, FALSE) = TRUE OR i.correlation_status = 'Archived')
                )
                """,
                (ncrp_id,),
            )
            cur.execute(
                """
                INSERT INTO complaints (ncrp_complaint_id, raw_narrative, suspect_details, source_file, is_archived, archived_at)
                VALUES (%s, %s, %s, %s, FALSE, NULL)
                ON CONFLICT (ncrp_complaint_id)
                DO UPDATE SET
                    raw_narrative = EXCLUDED.raw_narrative,
                    suspect_details = EXCLUDED.suspect_details,
                    source_file = EXCLUDED.source_file,
                    is_archived = FALSE,
                    archived_at = NULL
                RETURNING id
                """,
                (ncrp_id, narrative, suspect, source_file),
            )
            complaint_uuid = cur.fetchone()["id"]
            cur.execute(
                "UPDATE indicators SET correlation_status = 'Extracted' WHERE complaint_id = %s AND correlation_status = 'Archived'",
                (complaint_uuid,),
            )
        ingested_complaints += 1

        items, ex_meta = extract_indicators_with_metadata(narrative, suspect, use_llm=use_llm)
        if not use_llm:
            warnings.append("Local Ollama extraction disabled; deterministic multilingual extractor used.")
        elif ex_meta.get("ai_fallback_used"):
            warnings.append(
                f"Local Ollama unavailable ({ex_meta.get('ai_error') or 'offline'}) — deterministic extractor used cleanly."
            )

        row_indicators = []
        row_new_count = 0

        for item in items:
            dedup_key = (str(complaint_uuid), item["indicator_type"], item["normalized_value"].lower())
            if dedup_key in seen_batch_keys:
                duplicates_skipped += 1
                continue
            seen_batch_keys.add(dedup_key)

            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, correlation_status
                    FROM indicators
                    WHERE complaint_id = %s
                      AND indicator_type = %s
                      AND LOWER(normalized_value) = LOWER(%s)
                    LIMIT 1
                    """,
                    (complaint_uuid, item["indicator_type"], item["normalized_value"]),
                )
                existing = cur.fetchone()

            if existing:
                ind_id = existing["id"]
                duplicates_skipped += 1
                with conn.cursor() as cur:
                    cur.execute("UPDATE indicators SET last_seen = NOW() WHERE id = %s", (ind_id,))
                corr = {
                    "correlation_status": existing["correlation_status"],
                    "blacklist_status": "Checked",
                    "lookalike": False,
                }
            else:
                corr = correlate_indicator(conn, item["indicator_type"], item["normalized_value"])
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO indicators (complaint_id, indicator_type, raw_value, normalized_value, correlation_status)
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            complaint_uuid,
                            item["indicator_type"],
                            item["raw_value"],
                            item["normalized_value"],
                            corr["correlation_status"],
                        ),
                    )
                    ind_id = cur.fetchone()["id"]
                new_indicators_inserted += 1
                row_new_count += 1

            row_indicators.append({
                "id": str(ind_id),
                "type": item["indicator_type"],
                "value": item["normalized_value"],
                "correlation_status": corr["correlation_status"],
                "blacklist_status": corr.get("blacklist_status", "Not Found"),
                "lookalike": corr.get("lookalike", False),
            })

        audit_details: Dict[str, Any] = {
            "ncrp_id": ncrp_id,
            "source_file": source_file,
            "indicator_count": len(row_indicators),
            "new_indicators_inserted": row_new_count,
            "language": ex_meta.get("language"),
            "pipeline_stage": "agent_1_extractor",
            "role": actor_role,
        }
        if extra_audit_meta:
            audit_details.update(extra_audit_meta)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (actor_id, audit_action, "complaint", complaint_uuid, json.dumps(audit_details)),
            )

        extracted_summary.append({
            "ncrp_complaint_id": ncrp_id,
            "language": ex_meta.get("language"),
            "indicators_found": len(row_indicators),
            "indicators": row_indicators,
        })

    return {
        "complaints_processed": ingested_complaints,
        "new_indicators_inserted": new_indicators_inserted,
        "duplicates_skipped": duplicates_skipped,
        "warnings": list(dict.fromkeys(warnings)),
        "results": extracted_summary,
    }


@app.post("/api/ingest/ncrp")
async def ingest_ncrp_file(
    file: UploadFile = File(...),
    use_llm: bool = Query(True, description="Enable local Ollama qwen3.5:4b contextual extraction"),
    current_user: dict = Depends(require_permissions("complaints:write")),
    _: None = Depends(rate_limit("ingest", 60, 60)),
):
    filename, raw_bytes = await read_and_validate_upload(file, {".xlsx", ".csv"})

    try:
        rows = parse_tabular_complaints(filename, raw_bytes)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse file: {e}")

    conn = get_db_conn()
    try:
        ingested = _ingest_complaint_rows(
            conn,
            rows,
            source_file=filename,
            actor_id=current_user["officer_id"],
            actor_role=current_user["role"],
            use_llm=use_llm,
            audit_action="INGEST_AND_CORRELATE",
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "file": filename,
        "complaints_processed": ingested["complaints_processed"],
        "new_indicators_inserted": ingested["new_indicators_inserted"],
        "duplicates_skipped": ingested["duplicates_skipped"],
        "warnings": ingested["warnings"],
        "use_llm": use_llm,
        "results": ingested["results"],
    }


class TextIngestRequest(BaseModel):
    text: str
    complaint_id: Optional[str] = None
    use_llm: bool = True
    auto_scan: bool = True


@app.post("/api/ingest/text")
def ingest_pasted_text(
    req: TextIngestRequest,
    current_user: dict = Depends(require_permissions("complaints:write")),
    _: None = Depends(rate_limit("ingest", 60, 60)),
):
    """Ingest pasted cyber complaint text (English, Tamil, or Tanglish) and optionally scan."""
    clean_text = (req.text or "").strip()
    if len(clean_text) < 3:
        raise HTTPException(status_code=400, detail="Complaint text is empty or too short.")

    ncrp_id = (req.complaint_id or "").strip() or extract_ack_id(clean_text)
    conn = get_db_conn()
    try:
        ingested = _ingest_complaint_rows(
            conn,
            [{"ncrp_complaint_id": ncrp_id, "raw_narrative": clean_text, "suspect_details": ""}],
            source_file="pasted_text",
            actor_id=current_user["officer_id"],
            actor_role=current_user["role"],
            use_llm=req.use_llm,
            audit_action="INGEST_COMPLAINT_TEXT",
            extra_audit_meta={"format": "text"},
        )
        conn.commit()
    finally:
        conn.close()

    row_info = (ingested["results"] or [{}])[0]
    row_indicators = row_info.get("indicators") or []
    domain_indicators = [x for x in row_indicators if x["type"] == "domain"]
    scan_res = {"domains_evaluated": 0, "assessments": []}
    if req.auto_scan and domain_indicators:
        scan_res = _execute_agentic_pipeline(force_rescan=False, complaint_id=ncrp_id, use_llm=req.use_llm)

    return {
        "status": "ok",
        "ncrp_complaint_id": ncrp_id,
        "format": "text",
        "language": row_info.get("language"),
        "indicators_found": len(row_indicators),
        "indicators": row_indicators,
        "domains_evaluated": scan_res["domains_evaluated"],
        "assessments": scan_res["assessments"],
        "warnings": list(dict.fromkeys(ingested["warnings"] + [w for a in scan_res["assessments"] for w in (a.get("warnings") or [])])),
    }

@app.post("/api/ingest/transactions")
async def ingest_transactions(
    file: UploadFile = File(...),
    current_user: dict = Depends(require_permissions("complaints:write")),
    _: None = Depends(rate_limit("ingest", 60, 60)),
):
    filename, raw_bytes = await read_and_validate_upload(file, {".csv"})
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV: {e}")

    conn = get_db_conn()
    inserted = 0
    try:
        with conn.cursor() as cur:
            for _, row in df.iterrows():
                ncrp_id = str(row.get("ncrp_complaint_id", "")).strip()
                cur.execute("SELECT id FROM complaints WHERE ncrp_complaint_id = %s", (ncrp_id,))
                comp = cur.fetchone()
                comp_uuid = comp["id"] if comp else None

                cur.execute(
                    """
                    INSERT INTO transactions (complaint_id, txn_ref_id, sender_account, receiver_account, payment_rail, amount_inr, txn_timestamp)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (txn_ref_id) DO NOTHING
                    """,
                    (
                        comp_uuid,
                        str(row["txn_ref_id"]).strip(),
                        str(row["sender_account"]).strip(),
                        str(row["receiver_account"]).strip(),
                        str(row["payment_rail"]).strip(),
                        float(row["amount_inr"]),
                        str(row["txn_timestamp"]).strip(),
                    ),
                )
                inserted += cur.rowcount
        record_audit_event(
            conn,
            actor=current_user["officer_id"],
            action="INGEST_TRANSACTIONS",
            entity_type="transactions",
            details={"filename": filename, "inserted": inserted, "role": current_user["role"]},
        )
        conn.commit()
    finally:
        conn.close()

    return {"transactions_inserted": inserted, "total_rows": len(df)}

@app.get("/api/complaints")
def list_complaints(
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(require_permissions("complaints:read")),
):
    """Return ingested NCRP/station complaints with real indicator and assessment counts."""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT c.id, c.ncrp_complaint_id, c.raw_narrative, c.source_file, c.ingested_at,
                       COALESCE(to_jsonb(c)->>'language_tag', to_jsonb(c)->>'language', 'EN/TA/Tanglish') AS language_tag,
                       COUNT(DISTINCT CASE WHEN i.indicator_type != 'complaint_report' THEN i.id END) AS indicator_count,
                       COUNT(DISTINCT CASE WHEN i.indicator_type = 'domain' THEN i.normalized_value END) AS domain_count,
                       COUNT(DISTINCT CASE WHEN i.indicator_type IN ('upi_id', 'bank_acc', 'ifsc', 'crypto_wallet') THEN i.normalized_value END) AS payment_indicator_count,
                       COALESCE(ARRAY_AGG(DISTINCT i.normalized_value) FILTER (WHERE i.indicator_type = 'domain'), '{}') AS domains,
                       (
                           SELECT r2.id::text
                           FROM risk_assessments r2
                           JOIN indicators i2 ON i2.id = r2.indicator_id
                           WHERE i2.complaint_id = c.id
                           ORDER BY CASE r2.risk_level WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC,
                                    r2.website_risk_pct DESC NULLS LAST, r2.id DESC
                           LIMIT 1
                       ) AS primary_assessment_id,
                       (
                           SELECT r2.risk_level
                           FROM risk_assessments r2
                           JOIN indicators i2 ON i2.id = r2.indicator_id
                           WHERE i2.complaint_id = c.id
                           ORDER BY CASE r2.risk_level WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC,
                                    r2.website_risk_pct DESC NULLS LAST, r2.id DESC
                           LIMIT 1
                       ) AS primary_risk_level,
                       (
                           SELECT r2.officer_verification_status
                           FROM risk_assessments r2
                           JOIN indicators i2 ON i2.id = r2.indicator_id
                           WHERE i2.complaint_id = c.id
                           ORDER BY CASE r2.risk_level WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC,
                                    r2.website_risk_pct DESC NULLS LAST, r2.id DESC
                           LIMIT 1
                       ) AS primary_verification_status,
                       (
                           SELECT r2.agent_trace
                           FROM risk_assessments r2
                           JOIN indicators i2 ON i2.id = r2.indicator_id
                           WHERE i2.complaint_id = c.id
                           ORDER BY CASE r2.risk_level WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC,
                                    r2.website_risk_pct DESC NULLS LAST, r2.id DESC
                           LIMIT 1
                       ) AS primary_agent_trace
                FROM complaints c
                LEFT JOIN indicators i ON i.complaint_id = c.id
                WHERE COALESCE(c.is_archived, FALSE) = FALSE
                GROUP BY c.id
                ORDER BY c.ingested_at DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = [dict(r) for r in cur.fetchall()]
            all_doms = [d for r in rows for d in (r.get("domains") or [])]
            op_map = get_domain_operational_statuses(conn, all_doms)
            from backend.app.scoring.risk_engine import score_complaint_risk
            for r in rows:
                doms = [str(d).lower().removeprefix("www.") for d in (r.get("domains") or []) if d]
                um = any(op_map.get(d, {}).get("under_monitoring") for d in doms)
                pa = any(op_map.get(d, {}).get("previously_actioned") for d in doms)
                ops = []
                if um:
                    ops.append("Under Monitoring")
                if pa:
                    ops.append("Previously Actioned")
                r["under_monitoring"] = um
                r["previously_actioned"] = pa
                r["operational_statuses"] = ops
                ptrace = r.pop("primary_agent_trace", None)
                pld = (ptrace[-1].get("details") or {}) if (isinstance(ptrace, list) and ptrace) else {}
                if "complaint_risk_pct" in pld:
                    r["complaint_risk_pct"] = pld.get("complaint_risk_pct", 0.0)
                    r["complaint_risk_level"] = pld.get("complaint_risk_level", "Low")
                else:
                    cr = score_complaint_risk(r.get("raw_narrative") or "")
                    r["complaint_risk_pct"] = cr["complaint_risk_pct"]
                    r["complaint_risk_level"] = cr["complaint_risk_level"]
            return rows
    finally:
        conn.close()


@app.get("/api/indicators")
def list_indicators(
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(require_permissions("complaints:read")),
):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT c.ncrp_complaint_id, i.indicator_type, i.normalized_value, i.correlation_status, i.first_seen
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                WHERE COALESCE(c.is_archived, FALSE) = FALSE
                  AND i.indicator_type != 'complaint_report'
                ORDER BY i.first_seen DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = [dict(r) for r in cur.fetchall()]
            doms = [
                r["normalized_value"]
                for r in rows
                if r.get("indicator_type") == "domain" and r.get("normalized_value") and not is_social_platform_domain(r["normalized_value"])
            ]
            op_map = get_domain_operational_statuses(conn, doms)
            for r in rows:
                if r.get("indicator_type") == "domain":
                    key = str(r.get("normalized_value") or "").lower().removeprefix("www.")
                    op = op_map.get(key, {})
                    r["under_monitoring"] = bool(op.get("under_monitoring"))
                    r["previously_actioned"] = bool(op.get("previously_actioned"))
                    r["operational_statuses"] = list(op.get("operational_statuses") or [])
                else:
                    r["under_monitoring"] = False
                    r["previously_actioned"] = False
                    r["operational_statuses"] = []
            return rows
    finally:
        conn.close()
from backend.app.graph.transaction_intel import analyze_transaction_graph
from backend.app.graph.fraud_ring import build_fraud_ring_graph

@app.get("/api/graph/transactions")
def get_transaction_graph(
    current_user: dict = Depends(require_permissions("investigations:read")),
    _: None = Depends(rate_limit("graph_read", 60, 60)),
):
    return analyze_transaction_graph()


@app.get("/api/graph/fraud-ring")
def get_fraud_ring_graph(
    syndicates_only: bool = Query(False, description="Return only multi-complaint Syndicate Clusters"),
    include_transactions: bool = Query(True, description="Include uploaded UPI/IMPS transaction edges when present"),
    current_user: dict = Depends(require_permissions("investigations:read")),
    _: None = Depends(rate_limit("graph_read", 60, 60)),
):
    return build_fraud_ring_graph(
        syndicates_only=syndicates_only,
        include_transactions=include_transactions,
    )

def _resolve_target_url_for_complaint(conn, row: Dict[str, Any], dom: str) -> str:
    """Resolve target URL strictly from the current complaint/indicator without leaking other complaints' URLs."""
    ind_raw = (row.get("indicator_raw_value") or "").strip()
    if ind_raw.startswith(("http://", "https://")):
        return ind_raw

    with conn.cursor() as cur_u:
        cur_u.execute(
            """
            SELECT raw_value FROM indicators
            WHERE indicator_type = 'url' AND complaint_id = %s AND raw_value ILIKE %s
            ORDER BY first_seen DESC LIMIT 1
            """,
            (row["complaint_id"], f"%{dom}%"),
        )
        u_row = cur_u.fetchone()
        if u_row and str(u_row["raw_value"]).startswith(("http://", "https://")):
            return str(u_row["raw_value"])

    for match in re.findall(r"https?://[^\s\"'<>]+", row.get("raw_narrative") or ""):
        cleaned = match.rstrip(".,;:!?)")
        if dom.lower() in cleaned.lower():
            return cleaned

    return f"https://{dom}"


def _execute_agentic_pipeline(
    force_rescan: bool = False,
    complaint_id: Optional[str] = None,
    use_llm: bool = True,
    progress_callback: Optional[Callable[[str, str, str, Dict[str, Any]], None]] = None,
    complaint_ids: Optional[List[str]] = None,
):
    """Incremental LangGraph 4-agent pipeline: TriageAgent -> SandboxInvestigatorAgent -> CorrelationAgent -> LegalDraftingAgent."""
    conn = get_db_conn()
    results = []
    try:
        with conn.cursor() as cur:
            where_clauses = [
                "COALESCE(c.is_archived, FALSE) = FALSE",
                "i.indicator_type = 'domain'",
                "LOWER(i.normalized_value) != ALL(%s)",
            ]
            params: List[Any] = [sorted(SOCIAL_PLATFORM_DOMAINS)]

            if complaint_ids:
                where_clauses.append("c.ncrp_complaint_id = ANY(%s)")
                params.append(list(complaint_ids))
            elif complaint_id:
                where_clauses.append("c.ncrp_complaint_id = %s")
                params.append(complaint_id)

            if not force_rescan:
                if complaint_id or complaint_ids:
                    where_clauses.append(
                        "NOT EXISTS (SELECT 1 FROM risk_assessments ra WHERE ra.indicator_id = i.id)"
                    )
                else:
                    where_clauses.append(
                        """NOT EXISTS (
                            SELECT 1 FROM risk_assessments ra
                            JOIN indicators i2 ON i2.id = ra.indicator_id
                            WHERE LOWER(i2.normalized_value) = LOWER(i.normalized_value)
                        )"""
                    )

            query = f"""
                SELECT DISTINCT ON (i.normalized_value)
                    i.id AS indicator_id,
                    i.complaint_id,
                    i.raw_value AS indicator_raw_value,
                    i.normalized_value AS domain,
                    i.correlation_status,
                    c.ncrp_complaint_id,
                    c.raw_narrative
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                WHERE {' AND '.join(where_clauses)}
                ORDER BY i.normalized_value, i.first_seen DESC
            """
            cur.execute(query, tuple(params))
            domains = [d for d in cur.fetchall() if not is_social_platform_domain(d["domain"])]

            existing_assessments: List[Dict[str, Any]] = []
            if not force_rescan and not domains and (complaint_id or complaint_ids):
                c_filter = "c.ncrp_complaint_id = %s" if complaint_id else "c.ncrp_complaint_id = ANY(%s)"
                c_param: Any = complaint_id if complaint_id else list(complaint_ids or [])
                cur.execute(
                    f"""
                    SELECT DISTINCT ON (r.id)
                        r.id::text AS assessment_id,
                        c.ncrp_complaint_id,
                        i.normalized_value AS domain,
                        COALESCE(r.website_risk_pct, 0.0) AS website_risk_pct,
                        COALESCE(r.payment_risk_pct, 0.0) AS payment_risk_pct,
                        r.risk_level,
                        r.ai_fraud_type,
                        r.officer_verification_status
                    FROM risk_assessments r
                    JOIN indicators i ON i.id = r.indicator_id
                    JOIN complaints c ON c.id = i.complaint_id
                    WHERE {c_filter}
                      AND COALESCE(c.is_archived, FALSE) = FALSE
                    ORDER BY r.id, r.website_risk_pct DESC
                    """,
                    (c_param,),
                )
                existing_assessments = [dict(r) for r in (cur.fetchall() or [])]

            non_web_rows: List[Dict[str, Any]] = []
            if not (not force_rescan and existing_assessments):
                nw_clauses = [
                    "COALESCE(c.is_archived, FALSE) = FALSE",
                    "i.indicator_type IN ('upi_id', 'crypto_wallet', 'bank_acc', 'phone', 'social_handle', 'ifsc', 'email')",
                    """NOT EXISTS (
                        SELECT 1 FROM indicators i_dom
                        WHERE i_dom.complaint_id = c.id
                          AND i_dom.indicator_type = 'domain'
                          AND LOWER(i_dom.normalized_value) != ALL(%s)
                    )""",
                ]
                nw_params: List[Any] = [sorted(SOCIAL_PLATFORM_DOMAINS)]
                if complaint_ids:
                    nw_clauses.append("c.ncrp_complaint_id = ANY(%s)")
                    nw_params.append(list(complaint_ids))
                elif complaint_id:
                    nw_clauses.append("c.ncrp_complaint_id = %s")
                    nw_params.append(complaint_id)
                if not force_rescan:
                    nw_clauses.append(
                        """NOT EXISTS (
                            SELECT 1 FROM risk_assessments ra
                            JOIN indicators i_ra ON i_ra.id = ra.indicator_id
                            WHERE i_ra.complaint_id = c.id
                        )"""
                    )
                cur.execute(
                    f"""
                    SELECT DISTINCT ON (c.id)
                        i.id AS indicator_id,
                        i.complaint_id,
                        i.indicator_type,
                        i.raw_value AS indicator_raw_value,
                        i.normalized_value AS target_value,
                        i.correlation_status,
                        c.ncrp_complaint_id,
                        c.raw_narrative
                    FROM complaints c
                    JOIN indicators i ON i.complaint_id = c.id
                    WHERE {' AND '.join(nw_clauses)}
                    ORDER BY c.id,
                        CASE i.indicator_type
                            WHEN 'upi_id' THEN 1
                            WHEN 'crypto_wallet' THEN 2
                            WHEN 'bank_acc' THEN 3
                            WHEN 'phone' THEN 4
                            WHEN 'social_handle' THEN 5
                            WHEN 'ifsc' THEN 6
                            ELSE 7
                        END,
                        i.first_seen ASC
                    """,
                    tuple(nw_params),
                )
                non_web_rows = [dict(r) for r in (cur.fetchall() or [])]

            # Narrative-only targeted complaints (e.g. Tanglish digital arrest or matrimony gift with 0 explicit IOCs)
            narrative_only_rows: List[Dict[str, Any]] = []
            if (complaint_id or complaint_ids) and not (not force_rescan and existing_assessments):
                found_cids = {str(r["complaint_id"]) for r in domains} | {str(r["complaint_id"]) for r in non_web_rows}
                ncrp_list = list(complaint_ids) if complaint_ids else [complaint_id]
                cur.execute(
                    """
                    SELECT c.id AS complaint_id, c.ncrp_complaint_id, c.raw_narrative
                    FROM complaints c
                    WHERE c.ncrp_complaint_id = ANY(%s)
                      AND COALESCE(c.is_archived, FALSE) = FALSE
                      AND NOT EXISTS (
                          SELECT 1 FROM indicators i_other
                          WHERE i_other.complaint_id = c.id
                            AND i_other.indicator_type != 'complaint_report'
                      )
                    """,
                    (ncrp_list,),
                )
                for crow in (cur.fetchall() or []):
                    cid_str = str(crow["complaint_id"])
                    if cid_str in found_cids:
                        continue
                    cur.execute(
                        """
                        INSERT INTO indicators (complaint_id, indicator_type, raw_value, normalized_value, correlation_status)
                        VALUES (%s, 'complaint_report', %s, %s, 'New')
                        ON CONFLICT (complaint_id, indicator_type, normalized_value)
                        DO UPDATE SET last_seen = NOW()
                        RETURNING id
                        """,
                        (crow["complaint_id"], crow["ncrp_complaint_id"], crow["ncrp_complaint_id"]),
                    )
                    ind_id = cur.fetchone()["id"]
                    narrative_only_rows.append({
                        "indicator_id": ind_id,
                        "complaint_id": crow["complaint_id"],
                        "indicator_type": "complaint_report",
                        "indicator_raw_value": crow["ncrp_complaint_id"],
                        "target_value": crow["ncrp_complaint_id"],
                        "correlation_status": "New",
                        "ncrp_complaint_id": crow["ncrp_complaint_id"],
                        "raw_narrative": crow["raw_narrative"],
                    })

        for row in domains:
            dom = row["domain"]
            url = _resolve_target_url_for_complaint(conn, row, dom)
            threat_status = lookup_threat_intelligence(conn, url, indicator_type="url").get("status", "Not Found")
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id=str(row["indicator_id"]),
                complaint_id=str(row["complaint_id"]),
                ncrp_complaint_id=row["ncrp_complaint_id"],
                domain=dom,
                original_url=url,
                narrative=row["raw_narrative"],
                correlation_status=row["correlation_status"],
                blacklist_status=threat_status,
                use_llm=use_llm,
                force_rescan=force_rescan,
                progress_callback=progress_callback,
            )
            results.append(assessment)

        for nw in [*non_web_rows, *narrative_only_rows]:
            t_val = str(nw.get("target_value") or "")
            t_type = str(nw.get("indicator_type") or "phone")
            t_status = lookup_threat_intelligence(conn, t_val, indicator_type=t_type).get("status", "Not Found")
            nw_assessment = run_complaint_only_investigation(
                conn,
                indicator_id=str(nw["indicator_id"]),
                complaint_id=str(nw["complaint_id"]),
                ncrp_complaint_id=nw["ncrp_complaint_id"],
                indicator_type=t_type,
                target_value=t_val,
                narrative=nw.get("raw_narrative") or "",
                correlation_status=nw.get("correlation_status") or "New",
                blacklist_status=t_status,
                use_llm=use_llm,
                progress_callback=progress_callback,
            )
            results.append(nw_assessment)

        conn.commit()
    finally:
        conn.close()

    if results:
        analyze_transaction_graph()
    cache_hits = sum(1 for r in results if r.get("cache_hit"))
    return {
        "domains_evaluated": len(results),
        "incremental_mode": not force_rescan,
        "force_rescan": force_rescan,
        "cache_hits": cache_hits,
        "cache_misses": len(results) - cache_hits,
        "skipped_already_assessed": bool(existing_assessments and not results),
        "existing_assessments": existing_assessments,
        "orchestrator": "LangGraph (TriageAgent -> SandboxInvestigatorAgent -> CorrelationAgent -> LegalDraftingAgent)",
        "assessments": results,
    }


_LIVE_JOBS_LOCK = threading.Lock()
_LIVE_JOBS: Dict[str, Dict[str, Any]] = {}
_LIVE_STAGE_DEFS = [
    ("intake", "1. Intake & Document/Spreadsheet Parsing"),
    ("extraction", "2. Indicator Extraction & Language Detection"),
    ("correlation", "3. Threat Feeds & Prior Complaint Correlation"),
    ("sandbox_capture", "4. Zone B Sandboxed Browser & DNS/WHOIS/SSL"),
    ("conditional_checks", "5. Conditional Deep Payment & Related-Domain Checks"),
    ("risk_and_evidence", "6. Risk Scoring, Evidence Vault & Draft Notices"),
]


def _new_live_job(job_id: str, input_label: str) -> Dict[str, Any]:
    return {
        "job_id": job_id,
        "status": "running",
        "input_label": input_label,
        "started_at": time.monotonic(),
        "elapsed_seconds": 0.0,
        "stages": [
            {"id": sid, "label": slabel, "status": "pending", "message": "Waiting...", "details": {}}
            for sid, slabel in _LIVE_STAGE_DEFS
        ],
        "warnings": [],
        "assessments": [],
        "result": None,
        "error": None,
    }


def _update_live_stage(
    job_id: str,
    stage_id: str,
    status: str,
    message: str,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    with _LIVE_JOBS_LOCK:
        job = _LIVE_JOBS.get(job_id)
        if not job:
            return
        job["elapsed_seconds"] = round(time.monotonic() - job["started_at"], 2)
        for st in job["stages"]:
            if st["id"] == stage_id:
                st["status"] = status
                st["message"] = message
                if details:
                    st["details"] = details
                break
        if len(_LIVE_JOBS) > 100:
            oldest = next(iter(_LIVE_JOBS))
            if oldest != job_id:
                _LIVE_JOBS.pop(oldest, None)


def _run_live_investigation_worker(
    job_id: str,
    rows: List[Dict[str, str]],
    *,
    source_file: str,
    input_meta: Dict[str, Any],
    actor_id: str,
    actor_role: str,
    use_llm: bool,
    auto_scan: bool,
    force_rescan: bool = False,
) -> None:
    all_warnings: List[str] = []
    try:
        _update_live_stage(
            job_id,
            "intake",
            "completed",
            f"Parsed {len(rows)} complaint row(s) from {source_file} ({input_meta.get('format', 'text')}).",
            input_meta,
        )
        _update_live_stage(job_id, "extraction", "running", "Extracting URLs, VPAs, phones, handles, and crypto wallets...")

        conn = get_db_conn()
        try:
            ingested = _ingest_complaint_rows(
                conn,
                rows,
                source_file=source_file,
                actor_id=actor_id,
                actor_role=actor_role,
                use_llm=use_llm,
                audit_action="LIVE_INVESTIGATION_INTAKE",
                extra_audit_meta={"job_id": job_id, "format": input_meta.get("format", "text")},
            )
            conn.commit()
        finally:
            conn.close()

        all_warnings.extend(ingested.get("warnings") or [])
        all_ind_count = sum(r.get("indicators_found", 0) for r in ingested["results"])
        domains = [
            ind for r in ingested["results"] for ind in (r.get("indicators") or []) if ind["type"] == "domain"
        ]
        cids = [r["ncrp_complaint_id"] for r in ingested["results"] if r.get("ncrp_complaint_id")]
        langs = list(dict.fromkeys(r.get("language") or "English" for r in ingested["results"]))

        _update_live_stage(
            job_id,
            "extraction",
            "degraded" if all_warnings else "completed",
            f"Extracted {all_ind_count} indicator(s) ({', '.join(langs)}); {len(domains)} scannable domain(s).",
            {"indicators_found": all_ind_count, "domains_found": len(domains), "languages": langs},
        )
        _update_live_stage(
            job_id,
            "correlation",
            "completed",
            f"Correlated {all_ind_count} indicator(s) against stored cases and official URL feeds.",
        )

        scan_res: Dict[str, Any] = {
            "domains_evaluated": 0,
            "assessments": [],
            "existing_assessments": [],
            "skipped_already_assessed": False,
        }
        actionable_indicators = [
            ind
            for r in ingested["results"]
            for ind in (r.get("indicators") or [])
            if ind["type"] in ("domain", "upi_id", "crypto_wallet", "bank_acc", "phone", "social_handle", "ifsc", "email")
        ]
        if auto_scan and cids:
            def _on_progress(stage: str, status: str, message: str, details: Dict[str, Any]) -> None:
                _update_live_stage(job_id, stage, status, message, details)
                if details.get("warnings"):
                    for w in details["warnings"]:
                        if w not in all_warnings:
                            all_warnings.append(w)

            scan_res = _execute_agentic_pipeline(
                force_rescan=force_rescan,
                use_llm=use_llm,
                progress_callback=_on_progress,
                complaint_ids=cids,
            )
            for a in scan_res.get("assessments") or []:
                for w in a.get("warnings") or []:
                    if w not in all_warnings:
                        all_warnings.append(w)

            if scan_res.get("domains_evaluated", 0) == 0:
                existing_assessments = scan_res.get("existing_assessments") or []
                if scan_res.get("skipped_already_assessed") or existing_assessments:
                    for st_id in ("sandbox_capture", "conditional_checks", "risk_and_evidence"):
                        _update_live_stage(
                            job_id,
                            st_id,
                            "skipped",
                            "skipped - already assessed",
                            {"already_assessed": True, "existing_count": len(existing_assessments)},
                        )
                else:
                    for st_id in ("sandbox_capture", "conditional_checks", "risk_and_evidence"):
                        _update_live_stage(
                            job_id,
                            st_id,
                            "skipped",
                            "No scannable website or non-web indicator required execution.",
                        )
        else:
            skip_msg = (
                "Auto-scan disabled — intake and indicator extraction completed."
                if not auto_scan
                else "No actionable domain, phone, UPI, social, or crypto indicators found."
            )
            _update_live_stage(job_id, "sandbox_capture", "skipped", skip_msg)
            _update_live_stage(job_id, "conditional_checks", "skipped", "No web domain investigation required.")
            _update_live_stage(job_id, "risk_and_evidence", "completed", skip_msg)

        # Ensure every stage is finalized — no live job may ever finish with a pending or running stage.
        already_assessed_flag = bool(
            scan_res.get("domains_evaluated", 0) == 0
            and (scan_res.get("skipped_already_assessed") or scan_res.get("existing_assessments"))
        )
        linked_assessments = scan_res.get("assessments") or scan_res.get("existing_assessments") or []
        with _LIVE_JOBS_LOCK:
            job = _LIVE_JOBS.get(job_id)
            if job:
                for st in job["stages"]:
                    if st["status"] == "running":
                        st["status"] = "completed"
                        if st["id"] == "conditional_checks":
                            st["message"] = "Conditional deep analysis checks completed."
                        elif not st.get("message"):
                            st["message"] = "Stage completed."
                    elif st["status"] == "pending":
                        st["status"] = "skipped"
                        if already_assessed_flag and st["id"] in (
                            "sandbox_capture",
                            "conditional_checks",
                            "risk_and_evidence",
                        ):
                            st["message"] = "skipped - already assessed"
                        elif st["id"] == "conditional_checks":
                            st["message"] = "No conditional deep branches triggered."
                        elif not st.get("message") or st["message"] == "Waiting...":
                            st["message"] = "Skipped (no execution needed)."
                job["status"] = "completed"
                job["warnings"] = list(dict.fromkeys(all_warnings))
                job["assessments"] = linked_assessments
                job["already_assessed"] = already_assessed_flag
                job["force_rescan"] = force_rescan
                job["elapsed_seconds"] = round(time.monotonic() - job["started_at"], 2)
                job["result"] = {
                    "complaints_processed": ingested["complaints_processed"],
                    "new_indicators_inserted": ingested["new_indicators_inserted"],
                    "domains_evaluated": scan_res.get("domains_evaluated", 0),
                    "already_assessed": already_assessed_flag,
                    "ncrp_complaint_ids": cids,
                    "results": ingested["results"],
                }
    except Exception as exc:
        with _LIVE_JOBS_LOCK:
            job = _LIVE_JOBS.get(job_id)
            if job:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["warnings"] = list(dict.fromkeys(all_warnings))
                job["elapsed_seconds"] = round(time.monotonic() - job["started_at"], 2)
                for st in job["stages"]:
                    if st["status"] in ("pending", "running"):
                        st["status"] = "failed"
                        st["message"] = str(exc)


@app.post("/api/live/investigate")
async def start_live_investigation(
    file: Optional[UploadFile] = File(None),
    text: Optional[str] = Form(None),
    complaint_id: Optional[str] = Form(None),
    use_llm: bool = Form(True),
    auto_scan: bool = Form(True),
    force_rescan: bool = Form(False),
    current_user: dict = Depends(require_permissions("complaints:write")),
    _: None = Depends(rate_limit("ingest", 60, 60)),
):
    """Unified live intake + stage-progress job launcher for pasted text, PDF, DOCX, XLSX, or CSV."""
    rows: List[Dict[str, str]] = []
    source_file = "pasted_text"
    input_meta: Dict[str, Any] = {"format": "text"}

    if file is not None:
        filename, raw_bytes = await read_and_validate_upload(
            file, {".pdf", ".docx", ".doc", ".txt", ".csv", ".xlsx"}
        )
        source_file = filename
        ext = os.path.splitext(filename.lower())[1]
        try:
            if ext in (".csv", ".xlsx"):
                rows = parse_tabular_complaints(filename, raw_bytes)
                input_meta = {"format": ext.lstrip("."), "rows": len(rows)}
            else:
                parsed = parse_complaint_document(filename, raw_bytes)
                cid = (complaint_id or "").strip() or parsed["detected_complaint_id"]
                rows = [{"ncrp_complaint_id": cid, "raw_narrative": parsed["text"], "suspect_details": ""}]
                input_meta = {
                    "format": parsed["format"],
                    "pages": parsed["pages"],
                    "ocr_used": parsed["ocr_used"],
                    "chars": len(parsed["text"]),
                }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    else:
        clean_text = (text or "").strip()
        if len(clean_text) < 3:
            raise HTTPException(status_code=400, detail="Provide complaint text or upload a PDF, DOCX, XLSX, or CSV file.")
        cid = (complaint_id or "").strip() or extract_ack_id(clean_text)
        rows = [{"ncrp_complaint_id": cid, "raw_narrative": clean_text, "suspect_details": ""}]
        input_meta = {"format": "text", "chars": len(clean_text)}

    job_id = uuid.uuid4().hex
    job_snapshot = _new_live_job(job_id, source_file)
    with _LIVE_JOBS_LOCK:
        _LIVE_JOBS[job_id] = job_snapshot
        initial_copy = json.loads(json.dumps({k: v for k, v in job_snapshot.items() if k != "started_at"}))

    worker = threading.Thread(
        target=_run_live_investigation_worker,
        args=(job_id, rows),
        kwargs={
            "source_file": source_file,
            "input_meta": input_meta,
            "actor_id": current_user["officer_id"],
            "actor_role": current_user["role"],
            "use_llm": use_llm,
            "auto_scan": auto_scan,
            "force_rescan": force_rescan,
        },
        daemon=True,
    )
    worker.start()
    return initial_copy


@app.get("/api/live/jobs/{job_id}")
def get_live_investigation_status(
    job_id: str,
    current_user: dict = Depends(require_permissions("investigations:read")),
):
    """Return real-time per-stage progress, honest offline warnings, and completed assessments."""
    with _LIVE_JOBS_LOCK:
        job = _LIVE_JOBS.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Live investigation job not found.")
        payload = {k: v for k, v in job.items() if k != "started_at"}
        if payload["status"] == "running":
            payload["elapsed_seconds"] = round(time.monotonic() - job["started_at"], 2)
        return json.loads(json.dumps(payload, default=str))


@app.post("/api/pipeline/run")
def run_enrichment_and_scoring(
    force_rescan: bool = False,
    complaint_id: Optional[str] = None,
    use_llm: bool = True,
    current_user: dict = Depends(require_permissions("investigations:run")),
    _: None = Depends(rate_limit("pipeline", 10, 60)),
):
    res = _execute_agentic_pipeline(force_rescan=force_rescan, complaint_id=complaint_id, use_llm=use_llm)
    record_audit_event_standalone(
        actor=current_user["officer_id"],
        action="PIPELINE_RUN",
        entity_type="investigation_pipeline",
        details={
            "role": current_user["role"],
            "domains_evaluated": res.get("domains_evaluated"),
            "force_rescan": force_rescan,
            "complaint_id": complaint_id,
        },
    )
    return res


@app.post("/api/ingest/letter")
async def ingest_complaint_letter(
    file: UploadFile = File(...),
    use_llm: bool = True,
    auto_scan: bool = True,
    complaint_id: Optional[str] = None,
    current_user: dict = Depends(require_permissions("complaints:write")),
    _: None = Depends(rate_limit("ingest", 60, 60)),
):
    """Ingests a single real citizen complaint letter (.pdf, .docx, .doc, .txt) with zero duplicates."""
    filename, raw_bytes = await read_and_validate_upload(file, {".pdf", ".docx", ".doc", ".txt"})
    try:
        parsed = parse_complaint_document(filename, raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    narrative = parsed["text"]
    ncrp_id = (complaint_id or "").strip() or parsed["detected_complaint_id"]

    conn = get_db_conn()
    row_indicators = []
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO complaints (ncrp_complaint_id, raw_narrative, suspect_details, source_file)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (ncrp_complaint_id)
                DO UPDATE SET raw_narrative = EXCLUDED.raw_narrative, source_file = EXCLUDED.source_file
                RETURNING id
                """,
                (ncrp_id, narrative, "", filename),
            )
            complaint_uuid = cur.fetchone()["id"]

        items = extract_indicators(narrative, "", use_llm=use_llm)
        seen_keys = set()

        for item in items:
            key = (item["indicator_type"], item["normalized_value"].lower())
            if key in seen_keys:
                continue
            seen_keys.add(key)

            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, correlation_status FROM indicators
                    WHERE complaint_id = %s AND indicator_type = %s AND LOWER(normalized_value) = LOWER(%s)
                    LIMIT 1
                    """,
                    (complaint_uuid, item["indicator_type"], item["normalized_value"]),
                )
                existing = cur.fetchone()

            if existing:
                ind_id = existing["id"]
                corr_status = existing["correlation_status"]
                corr = {"correlation_status": corr_status, "blacklist_status": "Checked", "lookalike": False}
            else:
                corr = correlate_indicator(conn, item["indicator_type"], item["normalized_value"])
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO indicators (complaint_id, indicator_type, raw_value, normalized_value, correlation_status)
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            complaint_uuid,
                            item["indicator_type"],
                            item["raw_value"],
                            item["normalized_value"],
                            corr["correlation_status"],
                        ),
                    )
                    ind_id = cur.fetchone()["id"]

            row_indicators.append({
                "id": str(ind_id),
                "type": item["indicator_type"],
                "value": item["normalized_value"],
                "correlation_status": corr["correlation_status"],
                "blacklist_status": corr.get("blacklist_status", "Not Found"),
                "lookalike": corr.get("lookalike", False),
            })

        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    current_user["officer_id"],
                    "INGEST_COMPLAINT_LETTER",
                    "complaint",
                    complaint_uuid,
                    json.dumps({
                        "ncrp_id": ncrp_id,
                        "source_file": filename,
                        "format": parsed["format"],
                        "indicator_count": len(row_indicators),
                        "pipeline_stage": "agent_1_letter_intake",
                        "role": current_user["role"],
                    }),
                ),
            )

        conn.commit()
    finally:
        conn.close()

    domain_indicators = [x for x in row_indicators if x["type"] == "domain"]
    scan_res = {"domains_evaluated": 0, "assessments": []}
    if auto_scan and domain_indicators:
        scan_res = _execute_agentic_pipeline(force_rescan=False, complaint_id=ncrp_id, use_llm=use_llm)

    note = (
        f"Ingested {ncrp_id} ({parsed['format'].upper()}): {len(row_indicators)} indicators found, "
        f"{scan_res['domains_evaluated']} domain(s) live-scanned in Zone B."
        if domain_indicators
        else f"Ingested {ncrp_id} ({parsed['format'].upper()}): {len(row_indicators)} non-web indicator(s) saved (no website/URL present in letter)."
    )

    return {
        "status": "ok",
        "ncrp_complaint_id": ncrp_id,
        "format": parsed["format"],
        "pages": parsed["pages"],
        "ocr_used": parsed["ocr_used"],
        "extracted_chars": len(narrative),
        "narrative_preview": narrative[:350],
        "indicators_found": len(row_indicators),
        "indicators": row_indicators,
        "domains_evaluated": scan_res["domains_evaluated"],
        "assessments": scan_res["assessments"],
        "message": note,
    }

@app.get("/api/assessments")
def list_assessments(current_user: dict = Depends(require_permissions("investigations:read"))):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT * FROM (
                    SELECT DISTINCT ON (c.id, LOWER(i.normalized_value))
                           r.id, c.ncrp_complaint_id, c.raw_narrative, c.ingested_at,
                           i.indicator_type, i.normalized_value AS domain, i.correlation_status,
                           r.website_risk_pct, r.payment_risk_pct, r.risk_level,
                           r.ai_website_type, r.ai_fraud_type, r.ai_confidence,
                           r.officer_verification_status, r.officer_final_category,
                           r.verified_by, r.verified_at,
                           r.nodal_approval_status, r.nodal_approved_by, r.nodal_approved_at,
                           r.action_recommended, r.agent_trace,
                           e.http_status, e.capture_failure_reason, e.record_hash, e.captured_at,
                           (e.http_status IS NOT NULL AND e.capture_failure_reason IS NULL) AS site_online
                    FROM risk_assessments r
                    JOIN indicators i ON i.id = r.indicator_id
                    JOIN complaints c ON c.id = i.complaint_id
                    LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                    WHERE COALESCE(c.is_archived, FALSE) = FALSE
                      AND LOWER(i.normalized_value) != ALL(%s)
                    ORDER BY c.id, LOWER(i.normalized_value), e.captured_at DESC NULLS LAST, r.id DESC
                ) latest
                ORDER BY latest.ingested_at DESC NULLS LAST, latest.website_risk_pct DESC
            """, (sorted(SOCIAL_PLATFORM_DOMAINS),))
            rows = [dict(r) for r in cur.fetchall()]
            op_map = get_domain_operational_statuses(conn, [r.get("domain") for r in rows if r.get("domain")])
            from backend.app.scoring.risk_engine import _level_from_pct, load_rules, score_complaint_risk
            thresholds = load_rules()["thresholds"]
            for r in rows:
                key = str(r.get("domain") or "").lower().removeprefix("www.")
                op = op_map.get(key, {})
                r["under_monitoring"] = bool(op.get("under_monitoring"))
                r["previously_actioned"] = bool(op.get("previously_actioned"))
                r["operational_statuses"] = list(op.get("operational_statuses") or [])
                r["monitor_snapshot_count"] = int(op.get("monitor_snapshot_count") or 0)
                r["latest_monitor_alert_type"] = op.get("latest_monitor_alert_type")
                r["prior_action_count"] = int(op.get("prior_action_count") or 0)
                tr = r.get("agent_trace") if isinstance(r.get("agent_trace"), list) else []
                ld = (tr[-1].get("details") or {}) if tr else {}
                if "complaint_risk_pct" in ld:
                    r["complaint_risk_pct"] = ld.get("complaint_risk_pct", 0.0)
                    r["complaint_risk_level"] = ld.get("complaint_risk_level", "Low")
                else:
                    cr = score_complaint_risk(r.get("raw_narrative") or "")
                    r["complaint_risk_pct"] = cr["complaint_risk_pct"]
                    r["complaint_risk_level"] = cr["complaint_risk_level"]
                se = ld.get("score_explanation") if isinstance(ld.get("score_explanation"), dict) else {}
                ov_pct = float(
                    ld.get("overall_pct")
                    if ld.get("overall_pct") is not None
                    else (
                        se.get("overall_pct")
                        if se.get("overall_pct") is not None
                        else max(
                            float(r.get("website_risk_pct") or 0.0),
                            float(r.get("payment_risk_pct") or 0.0),
                            float(r.get("complaint_risk_pct") or 0.0),
                        )
                    )
                )
                if ld.get("blacklist_only_match"):
                    ov_pct = min(ov_pct, round(max(0.0, float(thresholds["low_max"]) - 0.01), 2))
                r["overall_risk_pct"] = round(ov_pct, 2)
                r["risk_level"] = _level_from_pct(r["overall_risk_pct"], thresholds)
                r.pop("raw_narrative", None)
            return rows
    finally:
        conn.close()
from backend.app.legal.doc_generator import (
    generate_section_79_notice,
    generate_section_63_bsa_certificate,
    generate_section_94_bnss_notice,
    generate_bnss_freeze_draft,
)

ALLOWED_VERIFICATION_STATUSES = {
    "Confirmed",
    "Modified",
    "Rejected",
    "Requires Further Examination",
    "Benign/False Positive",
}
ALLOWED_ACTIONS_RECOMMENDED = {"Monitor", "Verify", "Block", "Notice", "Other"}
VERIFIED_FOR_APPROVAL_STATUSES = {"Confirmed", "Modified"}


class OfficerReviewRequest(BaseModel):
    officer_id: str = "SI_CyberCrime_TN01"
    verification_status: str  # Confirmed | Modified | Rejected | Requires Further Examination | Benign/False Positive
    final_category: Optional[str] = None
    confirmed_flag_ids: List[str] = []
    rejected_flag_ids: List[str] = []
    remarks: str = ""
    action_recommended: str = "Notice"  # Monitor | Verify | Block | Notice | Other
    attached_evidence: List[dict] = []


def _apply_flag_decisions(
    flags: Optional[List[dict]],
    confirmed_ids: List[str],
    rejected_ids: List[str],
    actor_id: str,
    verified_at_iso: str,
) -> List[dict]:
    updated: List[dict] = []
    for raw_flag in flags or []:
        if not isinstance(raw_flag, dict):
            continue
        f = dict(raw_flag)
        fid = f.get("rule_id") or f.get("flag_id") or f.get("id")
        if fid in confirmed_ids:
            f["officer_confirmed"] = True
            f["verified_by"] = actor_id
            f["verified_at"] = verified_at_iso
        elif fid in rejected_ids:
            f["officer_confirmed"] = False
            f["verified_by"] = actor_id
            f["verified_at"] = verified_at_iso
        updated.append(f)
    return updated


@app.post("/api/assessments/{assessment_id}/verify")
def verify_assessment(
    assessment_id: str,
    review: OfficerReviewRequest,
    current_user: dict = Depends(require_permissions("assessments:modify")),
    _: None = Depends(rate_limit("assessment_write", 30, 60)),
):
    if review.verification_status not in ALLOWED_VERIFICATION_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid verification_status '{review.verification_status}'. Allowed: {', '.join(sorted(ALLOWED_VERIFICATION_STATUSES))}.",
        )
    if review.action_recommended not in ALLOWED_ACTIONS_RECOMMENDED:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid action_recommended '{review.action_recommended}'. Allowed: {', '.join(sorted(ALLOWED_ACTIONS_RECOMMENDED))}.",
        )
    if review.verification_status == "Modified" and not (review.final_category or "").strip():
        raise HTTPException(status_code=400, detail="Modifying classification requires a non-empty final_category.")

    actor_id = current_user["officer_id"]
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM risk_assessments WHERE id = %s", (assessment_id,))
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Assessment not found")

            final_cat = (review.final_category or "").strip() or existing.get("ai_fraud_type")
            web_flags = _apply_flag_decisions(
                existing.get("website_red_flags"),
                review.confirmed_flag_ids,
                review.rejected_flag_ids,
                actor_id,
                now_iso,
            )
            pay_flags = _apply_flag_decisions(
                existing.get("payment_red_flags"),
                review.confirmed_flag_ids,
                review.rejected_flag_ids,
                actor_id,
                now_iso,
            )

            attachments = list(existing.get("evidence_attachments") or [])
            for item in review.attached_evidence or []:
                if isinstance(item, dict):
                    attachments.append({
                        "id": str(uuid.uuid4()),
                        "title": str(item.get("title") or item.get("filename") or "Analyst Reference")[:160],
                        "description": str(item.get("description") or "")[:500],
                        "evidence_source": str(item.get("evidence_source") or "analyst_review_reference")[:128],
                        "sha256": item.get("sha256"),
                        "reference_url": item.get("reference_url"),
                        "attached_by": actor_id,
                        "attached_at_utc": now_iso,
                    })

            history = list(existing.get("verification_history") or [])
            history.append({
                "actor": actor_id,
                "role": current_user["role"],
                "previous_status": existing.get("officer_verification_status"),
                "new_status": review.verification_status,
                "previous_category": existing.get("officer_final_category") or existing.get("ai_fraud_type"),
                "new_category": final_cat,
                "confirmed_flag_ids": list(review.confirmed_flag_ids),
                "rejected_flag_ids": list(review.rejected_flag_ids),
                "remarks": review.remarks,
                "timestamp_utc": now_iso,
            })

            # Reset prior Nodal approval whenever assessment moves out of verified state or changes category
            old_cat = existing.get("officer_final_category") or existing.get("ai_fraud_type")
            should_reset_nodal = (
                review.verification_status not in VERIFIED_FOR_APPROVAL_STATUSES
                or (final_cat != old_cat and existing.get("nodal_approval_status") == "Approved")
            )
            nodal_status = "Pending" if should_reset_nodal else (existing.get("nodal_approval_status") or "Pending")
            nodal_by = None if should_reset_nodal else existing.get("nodal_approved_by")
            nodal_at = None if should_reset_nodal else existing.get("nodal_approved_at")
            nodal_rem = None if should_reset_nodal else existing.get("nodal_remarks")

            cur.execute(
                """
                UPDATE risk_assessments
                SET officer_verification_status = %s,
                    officer_final_category = %s,
                    officer_remarks = %s,
                    action_recommended = %s,
                    website_red_flags = %s,
                    payment_red_flags = %s,
                    evidence_attachments = %s,
                    verification_history = %s,
                    verified_by = %s,
                    verified_at = NOW(),
                    nodal_approval_status = %s,
                    nodal_approved_by = %s,
                    nodal_approved_at = %s,
                    nodal_remarks = %s
                WHERE id = %s
                """,
                (
                    review.verification_status,
                    final_cat,
                    review.remarks,
                    review.action_recommended,
                    json.dumps(web_flags),
                    json.dumps(pay_flags),
                    json.dumps(attachments, default=str),
                    json.dumps(history, default=str),
                    actor_id,
                    nodal_status,
                    nodal_by,
                    nodal_at,
                    nodal_rem,
                    assessment_id,
                ),
            )

            # Record in Feedback-Based Learning table (NEVER unverified auto-retraining)
            decision = (
                "False_Positive" if review.verification_status == "Benign/False Positive"
                else ("Modify" if (review.verification_status == "Modified" or (review.final_category and review.final_category != existing.get("ai_fraud_type"))) else review.verification_status)
            )
            cur.execute(
                """
                INSERT INTO officer_feedback (assessment_id, officer_id, decision, original_ai_label, corrected_label, false_positive_rules, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    assessment_id,
                    actor_id,
                    decision,
                    existing.get("ai_fraud_type"),
                    final_cat,
                    review.rejected_flag_ids,
                    review.remarks,
                ),
            )

            record_audit_event(
                conn,
                actor=actor_id,
                action="OFFICER_VERIFICATION",
                entity_type="risk_assessment",
                entity_id=assessment_id,
                details={
                    "previous_status": existing.get("officer_verification_status"),
                    "status": review.verification_status,
                    "final_category": final_cat,
                    "confirmed_flag_ids": review.confirmed_flag_ids,
                    "rejected_flag_ids": review.rejected_flag_ids,
                    "attachments_added": len(review.attached_evidence or []),
                    "nodal_approval_reset": should_reset_nodal,
                    "role": current_user["role"],
                },
            )
        conn.commit()
        return {
            "status": "verified",
            "verification_status": review.verification_status,
            "assessment_id": assessment_id,
            "final_category": final_cat,
            "verified_by": actor_id,
            "confirmed_flag_ids": review.confirmed_flag_ids,
            "rejected_flag_ids": review.rejected_flag_ids,
            "nodal_approval_status": nodal_status,
        }
    finally:
        conn.close()


@app.post("/api/assessments/{assessment_id}/evidence")
async def attach_assessment_evidence(
    assessment_id: str,
    file: UploadFile = File(...),
    description: str = Form(""),
    evidence_source: str = Form("analyst_attachment"),
    current_user: dict = Depends(require_permissions("evidence:attach")),
    _: None = Depends(rate_limit("assessment_write", 30, 60)),
):
    """Attach supporting evidence artifact safely to an assessment with SHA-256 and audit logging."""
    clean_name, data = await read_and_validate_upload(
        file,
        {".png", ".jpg", ".jpeg", ".pdf", ".txt", ".json"},
    )
    sha256 = compute_bytes_sha256(data)
    stored_name = f"att_{assessment_id[:8]}_{uuid.uuid4().hex[:8]}_{clean_name}"
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    target_path = safe_resolve_under_dir(EVIDENCE_DIR, stored_name, {".png", ".jpg", ".jpeg", ".pdf", ".txt", ".json"})

    actor_id = current_user["officer_id"]
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, evidence_attachments FROM risk_assessments WHERE id = %s", (assessment_id,))
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Assessment not found")

            target_path.write_bytes(data)
            attachment_entry = {
                "id": str(uuid.uuid4()),
                "filename": stored_name,
                "original_filename": clean_name,
                "sha256": sha256,
                "size_bytes": len(data),
                "description": description[:500],
                "evidence_source": (evidence_source or "analyst_attachment")[:128],
                "download_url": f"/api/evidence/{stored_name}",
                "attached_by": actor_id,
                "attached_at_utc": now_iso,
            }
            attachments = list(existing.get("evidence_attachments") or [])
            attachments.append(attachment_entry)
            cur.execute(
                "UPDATE risk_assessments SET evidence_attachments = %s WHERE id = %s",
                (json.dumps(attachments, default=str), assessment_id),
            )
            record_audit_event(
                conn,
                actor=actor_id,
                action="EVIDENCE_ATTACHED",
                entity_type="risk_assessment",
                entity_id=assessment_id,
                details={
                    "filename": stored_name,
                    "sha256": sha256,
                    "evidence_source": attachment_entry["evidence_source"],
                    "role": current_user["role"],
                },
            )
        conn.commit()
        return {"status": "attached", "assessment_id": assessment_id, "attachment": attachment_entry}
    finally:
        conn.close()


@app.get("/api/assessments/{assessment_id}/evidence-manifest")
def get_assessment_evidence_manifest(
    assessment_id: str,
    current_user: dict = Depends(require_permissions("evidence:read")),
):
    """Retrieve deterministic evidence manifest, attachments, failed-access preservation status, and audit trail."""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.id AS assessment_id, r.evidence_id, r.evidence_attachments,
                       c.ncrp_complaint_id, i.normalized_value AS domain,
                       e.original_url, e.final_url, e.http_status, e.redirect_chain,
                       e.capture_failure_reason, e.page_title, e.visible_text,
                       e.evidence_source, e.complaint_reference, e.payment_findings,
                       e.manifest, e.manifest_sha256, e.screenshot_path, e.screenshot_sha256,
                       e.html_path, e.html_sha256, e.prev_record_hash, e.record_hash, e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                WHERE r.id = %s
                """,
                (assessment_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Assessment not found")
            record_audit_event(
                conn,
                actor=current_user["officer_id"],
                action="EVIDENCE_MANIFEST_REVIEWED",
                entity_type="risk_assessment",
                entity_id=assessment_id,
                details={"evidence_id": str(row["evidence_id"]) if row.get("evidence_id") else None, "role": current_user["role"]},
            )
        conn.commit()
        data = dict(row)
        data["custody_disclaimer"] = CHAIN_OF_CUSTODY_DISCLAIMER
        return data
    finally:
        conn.close()

class NodalApprovalRequest(BaseModel):
    decision: str = "Approved"  # Approved | Rejected
    remarks: str = ""

_LEGAL_ASSESSMENT_SELECT_SQL = """
                SELECT r.*, c.id AS complaint_uuid, c.ncrp_complaint_id, c.raw_narrative,
                       i.indicator_type, i.normalized_value AS domain,
                       e.original_url, e.final_url, e.http_status, e.capture_failure_reason,
                       e.domain_intel, e.evidence_source, e.complaint_reference, e.payment_findings,
                       e.manifest, e.manifest_sha256, e.screenshot_sha256, e.html_sha256,
                       e.prev_record_hash, e.record_hash, e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                WHERE r.id = %s
                """


def _build_legal_notice_payload(
    conn,
    rec: Dict[str, Any],
    *,
    nodal_status_override: Optional[str] = None,
    nodal_approved_by_override: Optional[str] = None,
    nodal_remarks_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Build identical, evidence-bounded notice payload for both approve-takedown and generate-legal."""
    from backend.app.scoring.risk_engine import _level_from_pct, load_rules, score_complaint_risk

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT indicator_type, normalized_value
            FROM indicators
            WHERE complaint_id = %s
              AND indicator_type IN ('upi_id', 'phone', 'bank_acc', 'ifsc', 'crypto_wallet', 'email')
            ORDER BY first_seen ASC
            """,
            (rec["complaint_uuid"],),
        )
        linked_rows = cur.fetchall()

    dom_intel = rec.get("domain_intel") or {}
    trace_rows = rec.get("agent_trace") if isinstance(rec.get("agent_trace"), list) else []
    last_details = (trace_rows[-1].get("details") or {}) if trace_rows else {}
    score_exp = last_details.get("score_explanation") if isinstance(last_details.get("score_explanation"), dict) else {}

    if "complaint_risk_pct" in last_details:
        cmp_pct = float(last_details.get("complaint_risk_pct") or 0.0)
        cmp_level = last_details.get("complaint_risk_level") or "Low"
        cmp_flags = last_details.get("complaint_red_flags") or []
    else:
        cr = score_complaint_risk(rec.get("raw_narrative") or "")
        cmp_pct = float(cr["complaint_risk_pct"])
        cmp_level = cr["complaint_risk_level"]
        cmp_flags = cr["complaint_red_flags"]

    thresholds = load_rules()["thresholds"]
    ov_pct = float(
        last_details.get("overall_pct")
        if last_details.get("overall_pct") is not None
        else (
            score_exp.get("overall_pct")
            if score_exp.get("overall_pct") is not None
            else max(
                float(rec.get("website_risk_pct") or 0.0),
                float(rec.get("payment_risk_pct") or 0.0),
                cmp_pct,
            )
        )
    )
    if last_details.get("blacklist_only_match"):
        ov_pct = min(ov_pct, round(max(0.0, float(thresholds["low_max"]) - 0.01), 2))
    ov_pct = round(ov_pct, 2)

    payload = dict(rec)
    payload["site_online"] = bool(rec.get("http_status") is not None and not rec.get("capture_failure_reason"))
    payload["final_category"] = rec.get("officer_final_category") or rec.get("ai_fraud_type")
    payload["hosting_ip"] = dom_intel.get("ip")
    payload["registrar"] = dom_intel.get("registrar")
    payload["asn"] = dom_intel.get("asn")
    payload["hosting_provider"] = dom_intel.get("hosting_provider")
    payload["score_explanation"] = score_exp
    payload["overall_risk_pct"] = ov_pct
    payload["risk_level"] = _level_from_pct(ov_pct, thresholds)
    payload["complaint_risk_pct"] = cmp_pct
    payload["complaint_risk_level"] = cmp_level
    payload["complaint_red_flags"] = cmp_flags
    payload["linked_upi_ids"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "upi_id"]
    payload["linked_phones"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "phone"]
    payload["linked_bank_accounts"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "bank_acc"]
    payload["linked_ifsc_codes"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "ifsc"]
    payload["linked_crypto_wallets"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "crypto_wallet"]
    payload["linked_emails"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "email"]
    if nodal_status_override is not None:
        payload["nodal_approval_status"] = nodal_status_override
    if nodal_approved_by_override is not None:
        payload["nodal_approved_by"] = nodal_approved_by_override
    if nodal_remarks_override is not None:
        payload["nodal_remarks"] = nodal_remarks_override
    return payload


@app.post("/api/assessments/{assessment_id}/generate-legal")
def generate_legal_pack(
    assessment_id: str,
    current_user: dict = Depends(require_permissions("notices:generate")),
    _: None = Depends(rate_limit("legal", 30, 60)),
):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(_LEGAL_ASSESSMENT_SELECT_SQL, (assessment_id,))
            rec = cur.fetchone()
            if not rec:
                raise HTTPException(status_code=404, detail="Assessment not found")

            # Enforce Human-in-the-Loop Verification Gate before any statutory draft generation
            if rec.get("officer_verification_status") not in VERIFIED_FOR_APPROVAL_STATUSES:
                raise HTTPException(
                    status_code=403,
                    detail="Human Verification Gate: Assessment must be Confirmed/Modified by an authorised reviewer before generating statutory drafts.",
                )

            # Enforce Nodal Officer Approval Gate before generating enforcement-ready draft notices
            if rec.get("nodal_approval_status") != "Approved":
                raise HTTPException(
                    status_code=403,
                    detail="Nodal Approval Gate: Authorised Nodal Officer (DIG) approval is required before generating final enforcement-ready draft notices.",
                )

            payload = _build_legal_notice_payload(conn, rec)

            sec63_path = generate_section_63_bsa_certificate(payload)
            sec94_path = generate_section_94_bnss_notice(payload)
            bnss_path = generate_bnss_freeze_draft(payload)
            sec79_path = generate_section_79_notice(payload)
            sec79_status = f"Approved by {rec.get('nodal_approved_by')} (Draft Only — Not Auto-Submitted)"

            def _pdf_companion(p: Optional[str]) -> Optional[str]:
                return (os.path.splitext(p)[0] + ".pdf") if p else None

            record_audit_event(
                conn,
                actor=current_user["officer_id"],
                action="LEGAL_DOCS_GENERATED",
                entity_type="risk_assessment",
                entity_id=assessment_id,
                details={
                    "role": current_user["role"],
                    "domain": rec["domain"],
                    "sec79_included": bool(sec79_path),
                    "draft_only": True,
                    "auto_submitted": False,
                },
            )
            conn.commit()

            return {
                "draft_status": "DRAFT FOR AUTHORISED LEGAL REVIEW",
                "auto_submitted": False,
                "auto_blocking_initiated": False,
                "human_in_the_loop_verified_by": rec.get("verified_by"),
                "nodal_approval_status": rec.get("nodal_approval_status") or "Pending",
                "nodal_approved_by": rec.get("nodal_approved_by"),
                "section_79_3b_status": sec79_status,
                "generated_documents": {
                    "section_79_3b_notice": sec79_path,
                    "section_79_3b_notice_pdf": _pdf_companion(sec79_path),
                    "section_63_4c_bsa_certificate": sec63_path,
                    "section_63_4c_bsa_certificate_pdf": _pdf_companion(sec63_path),
                    "section_94_bnss_notice": sec94_path,
                    "section_94_bnss_notice_pdf": _pdf_companion(sec94_path),
                    "optional_bnss_freeze_draft": bnss_path,
                    "optional_bnss_freeze_draft_pdf": _pdf_companion(bnss_path),
                },
            }
    finally:
        conn.close()

@app.post("/api/assessments/{assessment_id}/approve-takedown")
def approve_sec79_takedown(
    assessment_id: str,
    approval: NodalApprovalRequest,
    current_user: dict = Depends(require_permissions("approvals:manage")),
    _: None = Depends(rate_limit("approval", 20, 60)),
):
    """Nodal Officer (DIG) final approval gate for issuing Sec 79(3)(b) IT Act draft notice."""
    if approval.decision not in ("Approved", "Rejected"):
        raise HTTPException(status_code=400, detail="Invalid decision. Must be 'Approved' or 'Rejected'.")
    decision = approval.decision
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(_LEGAL_ASSESSMENT_SELECT_SQL, (assessment_id,))
            rec = cur.fetchone()
            if not rec:
                raise HTTPException(status_code=404, detail="Assessment not found")

            if rec.get("officer_verification_status") not in VERIFIED_FOR_APPROVAL_STATUSES:
                raise HTTPException(
                    status_code=403,
                    detail="Human-in-the-Loop Gate: Reviewer must confirm/modify this assessment before Nodal takedown approval.",
                )

            approver = current_user["officer_id"]
            cur.execute(
                """
                UPDATE risk_assessments
                SET nodal_approval_status = %s,
                    nodal_approved_by = %s,
                    nodal_approved_at = NOW(),
                    nodal_remarks = %s
                WHERE id = %s
                """,
                (decision, approver, approval.remarks, assessment_id),
            )
            record_audit_event(
                conn,
                actor=approver,
                action="NODAL_TAKEDOWN_APPROVAL",
                entity_type="risk_assessment",
                entity_id=assessment_id,
                details={"decision": decision, "remarks": approval.remarks, "role": current_user["role"]},
            )
        conn.commit()

        sec79_path = None
        sec79_pdf_path = None
        if decision == "Approved":
            payload = _build_legal_notice_payload(
                conn,
                rec,
                nodal_status_override="Approved",
                nodal_approved_by_override=approver,
                nodal_remarks_override=approval.remarks,
            )
            sec79_path = generate_section_79_notice(payload)
            sec79_pdf_path = (os.path.splitext(sec79_path)[0] + ".pdf") if sec79_path else None

        return {
            "status": decision,
            "draft_status": "DRAFT FOR AUTHORISED LEGAL REVIEW",
            "auto_submitted": False,
            "auto_blocking_initiated": False,
            "nodal_approved_by": approver,
            "section_79_3b_notice": sec79_path,
            "section_79_3b_notice_pdf": sec79_pdf_path,
        }
    finally:
        conn.close()

def _escape_spreadsheet_cell(val: Any) -> Any:
    """Prevent CSV/Excel formula injection (CWE-1236) on untrusted text fields."""
    if not isinstance(val, str):
        return val
    if val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + val
    return val


def _build_consolidated_export(actor_id: Optional[str] = None, actor_role: Optional[str] = None):
    """Build and persist the 24-column Section C Consolidated Record to XLSX & CSV."""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT DISTINCT ON (c.id, i.normalized_value)
                    c.ncrp_complaint_id,
                    c.raw_narrative,
                    e.original_url,
                    e.final_url,
                    i.indicator_type,
                    i.normalized_value AS domain,
                    r.ai_website_type,
                    COALESCE(r.officer_final_category, r.ai_fraud_type) AS fraud_type,
                    COALESCE(b.status, 'Not Found') AS blacklist_status,
                    COALESCE(b.source_name, 'N/A') AS blacklist_source,
                    e.domain_intel->>'domain_age_days' AS domain_age_days,
                    CONCAT(e.domain_intel->>'hosting_provider', ' (', e.domain_intel->>'ip', ')') AS hosting_ip,
                    r.payment_modes,
                    r.payment_gateway,
                    r.anonymous_payment,
                    r.suspicious_payment,
                    r.payment_red_flags,
                    r.website_red_flags,
                    r.website_risk_pct,
                    r.payment_risk_pct,
                    r.risk_level,
                    r.ai_confidence,
                    r.agent_trace,
                    e.record_hash,
                    r.officer_verification_status,
                    r.officer_remarks,
                    r.action_recommended,
                    e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                LEFT JOIN blacklist_entries b ON (
                    LOWER(b.indicator_value) = LOWER(e.original_url)
                    OR (POSITION('://' IN b.indicator_value) = 0 AND LOWER(b.indicator_value) = LOWER(i.normalized_value))
                )
                WHERE COALESCE(c.is_archived, FALSE) = FALSE
                ORDER BY c.id, i.normalized_value, r.verified_at DESC NULLS LAST
                """
            )
            rows = cur.fetchall()

        records = []
        from backend.app.scoring.risk_engine import _level_from_pct, load_rules, score_complaint_risk
        thresholds = load_rules()["thresholds"]
        for row in rows:
            pay_flags = [f"{f['rule_id']}: {f['label']}" for f in (row["payment_red_flags"] or [])]
            web_flags = [f"{f['rule_id']}: {f['label']}" for f in (row["website_red_flags"] or [])]
            tr = row.get("agent_trace") if isinstance(row.get("agent_trace"), list) else []
            ld = (tr[-1].get("details") or {}) if tr else {}
            if "complaint_risk_pct" in ld:
                cmp_pct = ld.get("complaint_risk_pct", 0.0)
            else:
                cmp_pct = score_complaint_risk(row.get("raw_narrative") or "").get("complaint_risk_pct", 0.0)
            se_exp = ld.get("score_explanation") if isinstance(ld.get("score_explanation"), dict) else {}
            overall_pct = float(
                ld.get("overall_pct")
                if ld.get("overall_pct") is not None
                else (
                    se_exp.get("overall_pct")
                    if se_exp.get("overall_pct") is not None
                    else max(
                        float(row.get("website_risk_pct") or 0.0),
                        float(row.get("payment_risk_pct") or 0.0),
                        float(cmp_pct or 0.0),
                    )
                )
            )
            if ld.get("blacklist_only_match"):
                overall_pct = min(overall_pct, round(max(0.0, float(thresholds["low_max"]) - 0.01), 2))
            overall_pct = round(overall_pct, 2)
            aligned_level = _level_from_pct(overall_pct, thresholds)
            raw_rec = {
                "Complaint ID": row["ncrp_complaint_id"],
                "URL": row["original_url"],
                "Final URL": row["final_url"] or "N/A",
                "Domain": row["domain"],
                "Website Type": row["ai_website_type"],
                "Fraud Type": row["fraud_type"],
                "Blacklist Status": row["blacklist_status"],
                "Blacklist Source": row["blacklist_source"],
                "Domain Age": f"{row['domain_age_days']} days" if row["domain_age_days"] else "Unknown",
                "Hosting/IP": row["hosting_ip"],
                "Payment Mode": ", ".join(row["payment_modes"] or []),
                "Payment Gateway": row["payment_gateway"],
                "Anonymous Transfer": "Yes" if row["anonymous_payment"] else "No",
                "Suspicious Payment Indicator": "Yes" if row["suspicious_payment"] else "No",
                "Payment Red Flags": f"{len(pay_flags)} | " + "; ".join(pay_flags),
                "Website Red Flags": f"{len(web_flags)} | " + "; ".join(web_flags),
                "Red-Flag Percentage": f"Overall: {overall_pct}% (Web: {row['website_risk_pct']}% | Pay: {row['payment_risk_pct']}% | Cmp: {cmp_pct}%)",
                "Risk Level": aligned_level,
                "AI Confidence": row["ai_confidence"],
                "Evidence Available": "Yes" if row["record_hash"] else "No",
                "Human Verification": row["officer_verification_status"],
                "Reviewer Remarks": row["officer_remarks"] or "",
                "Action Recommended": row["action_recommended"],
                "Date/Time": row["captured_at"].isoformat() if row["captured_at"] else "",
            }
            records.append({k: _escape_spreadsheet_cell(v) for k, v in raw_rec.items()})

        df = pd.DataFrame(records)
        DATASETS_DIR.mkdir(parents=True, exist_ok=True)
        xlsx_path = DATASETS_DIR / "Kaaval_AI_24Col_Consolidated_Report.xlsx"
        csv_path = DATASETS_DIR / "Kaaval_AI_24Col_Consolidated_Report.csv"
        df.to_excel(xlsx_path, index=False)
        df.to_csv(csv_path, index=False, encoding="utf-8-sig")

        if actor_id:
            record_audit_event(
                conn,
                actor=actor_id,
                action="CONSOLIDATED_EXPORT",
                entity_type="export",
                details={"role": actor_role, "rows_exported": len(df)},
            )
            conn.commit()

        return {
            "columns_count": len(df.columns),
            "rows_exported": len(df),
            "xlsx_path": str(xlsx_path),
            "csv_path": str(csv_path),
            "records": records[:50],
        }
    finally:
        conn.close()


@app.get("/api/export/consolidated")
def export_24_column_consolidated(
    current_user: dict = Depends(require_permissions("exports:read")),
    _: None = Depends(rate_limit("exports", 20, 60)),
):
    """Exports the exact 24-column Section C Consolidated Record to XLSX & CSV."""
    return _build_consolidated_export(actor_id=current_user["officer_id"], actor_role=current_user["role"])


EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


@app.get("/api/evidence/{filename}")
def get_evidence_artifact(
    filename: str,
    current_user: dict = Depends(require_permissions("evidence:read")),
):
    target = safe_resolve_under_dir(EVIDENCE_DIR, filename, {".png", ".jpg", ".jpeg", ".html", ".pdf", ".txt", ".json"})
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    record_audit_event_standalone(
        actor=current_user["officer_id"],
        action="EVIDENCE_ACCESSED",
        entity_type="evidence_artifact",
        details={"filename": target.name, "role": current_user["role"]},
    )
    ext = target.suffix.lower()
    if ext == ".html":
        return FileResponse(target, media_type="text/html; charset=utf-8")
    if ext in (".pdf", ".txt", ".json"):
        return FileResponse(target, filename=target.name)
    return FileResponse(target)


@app.get("/api/dashboard/stats")
def get_dashboard_stats(current_user: dict = Depends(require_permissions("investigations:read"))):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM complaints WHERE COALESCE(is_archived, FALSE) = FALSE")
            complaints_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM indicators i JOIN complaints c ON c.id = i.complaint_id WHERE COALESCE(c.is_archived, FALSE) = FALSE AND i.indicator_type != 'complaint_report'")
            extracted_indicators_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM (SELECT DISTINCT i.normalized_value FROM indicators i JOIN complaints c ON c.id = i.complaint_id WHERE i.indicator_type = 'domain' AND COALESCE(c.is_archived, FALSE) = FALSE) d")
            unique_domains_cnt = cur.fetchone()["cnt"]
            cur.execute(
                """
                SELECT COUNT(*) AS cnt FROM (
                    SELECT i.normalized_value
                    FROM indicators i
                    JOIN complaints c ON c.id = i.complaint_id
                    WHERE i.indicator_type = 'domain' AND COALESCE(c.is_archived, FALSE) = FALSE
                    GROUP BY i.normalized_value
                    HAVING COUNT(DISTINCT i.complaint_id) > 1
                        OR BOOL_OR(i.correlation_status IN ('Previously Reported', 'Correlated', 'Syndicate', 'Repeated'))
                ) prev_doms
                """
            )
            previously_reported_cnt = cur.fetchone()["cnt"]
            cur.execute(
                """
                SELECT
                    (
                        SELECT COUNT(*) FROM (
                            SELECT DISTINCT LOWER(indicator_value) AS val
                            FROM blacklist_entries
                            WHERE status IN ('Confirmed Blacklisted', 'Reported', 'Suspected', 'blacklisted')
                        ) bl
                    ) AS cnt,
                    (
                        SELECT COUNT(DISTINCT i.id)
                        FROM indicators i
                        JOIN complaints c ON c.id = i.complaint_id
                        WHERE COALESCE(c.is_archived, FALSE) = FALSE
                          AND (
                            i.correlation_status = 'Blacklisted'
                            OR EXISTS (
                              SELECT 1
                              FROM blacklist_entries b
                              WHERE b.status IN ('Confirmed Blacklisted', 'Reported', 'Suspected', 'blacklisted')
                                AND (
                                  i.indicator_type = 'url'
                                  OR (
                                    LEFT(LOWER(b.indicator_value), 7) <> 'http://'
                                    AND LEFT(LOWER(b.indicator_value), 8) <> 'https://'
                                  )
                                )
                                AND (
                                  LOWER(b.indicator_value) = LOWER(i.normalized_value)
                                  OR LOWER(b.indicator_value) = LOWER(i.raw_value)
                                )
                            )
                          )
                    ) AS feed_matched_cnt
                """
            )
            bl_row = cur.fetchone() or {}
            blacklisted_cnt = bl_row.get("cnt", 0)
            feed_matched_cnt = bl_row.get("feed_matched_cnt", 0)
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments r JOIN indicators i ON i.id = r.indicator_id JOIN complaints c ON c.id = i.complaint_id WHERE COALESCE(c.is_archived, FALSE) = FALSE")
            assessments_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments r JOIN indicators i ON i.id = r.indicator_id JOIN complaints c ON c.id = i.complaint_id WHERE r.risk_level IN ('Critical', 'High') AND COALESCE(c.is_archived, FALSE) = FALSE")
            high_risk_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments r JOIN indicators i ON i.id = r.indicator_id JOIN complaints c ON c.id = i.complaint_id WHERE r.officer_verification_status IN ('Confirmed', 'Modified') AND COALESCE(c.is_archived, FALSE) = FALSE")
            verified_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments r JOIN indicators i ON i.id = r.indicator_id JOIN complaints c ON c.id = i.complaint_id WHERE r.officer_verification_status IN ('Pending', 'Requires Further Examination') AND COALESCE(c.is_archived, FALSE) = FALSE")
            pending_verification_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM domain_monitor_alerts WHERE acknowledged = FALSE")
            monitoring_alerts_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM evidence_vault WHERE screenshot_sha256 IS NOT NULL")
            real_screenshots_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM (SELECT DISTINCT receiver_account FROM transactions WHERE flagged_for_investigation = TRUE) m")
            flagged_accounts_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT DISTINCT LOWER(domain) AS domain FROM domain_monitor_snapshots")
            snap_domains = [r.get("domain") for r in (cur.fetchall() or []) if r.get("domain")]
            cur.execute(
                """
                SELECT DISTINCT LOWER(i.normalized_value) AS domain
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                WHERE i.indicator_type = 'domain'
                """
            )
            assessed_domains = [r.get("domain") for r in (cur.fetchall() or []) if r.get("domain")]
            op_all = get_domain_operational_statuses(conn, snap_domains + assessed_domains)
            under_monitoring_cnt = sum(1 for v in op_all.values() if v.get("under_monitoring"))
            previously_actioned_cnt = sum(1 for v in op_all.values() if v.get("previously_actioned"))
        return {
            "total_complaints": complaints_cnt,
            "extracted_indicators": extracted_indicators_cnt,
            "unique_domains": unique_domains_cnt,
            "previously_reported_domains": previously_reported_cnt,
            "blacklisted_indicators": blacklisted_cnt,
            "threat_feed_urls_loaded": blacklisted_cnt,
            "feed_matched_indicators": feed_matched_cnt,
            "domains_assessed": assessments_cnt,
            "critical_high_risk": high_risk_cnt,
            "officer_verified": verified_cnt,
            "pending_verification": pending_verification_cnt,
            "monitoring_alerts": monitoring_alerts_cnt,
            "under_monitoring_domains": under_monitoring_cnt,
            "previously_actioned_domains": previously_actioned_cnt,
            "hashed_screenshots": real_screenshots_cnt,
            "flagged_mule_accounts": flagged_accounts_cnt,
            "zone_a_status": "Online (Offline-First Core)",
            "zone_b_status": "Connected (Sandboxed Playwright)",
        }
    finally:
        conn.close()

@app.get("/api/assessments/{assessment_id}")
def get_assessment_detail(
    assessment_id: str,
    current_user: dict = Depends(require_permissions("investigations:read")),
):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, c.id AS complaint_uuid, c.ncrp_complaint_id, COALESCE(to_jsonb(c)->>'language_tag', to_jsonb(c)->>'language', to_jsonb(c)->>'detected_language', 'EN/TA/Tanglish') AS language_tag, c.raw_narrative,
                       i.indicator_type, i.normalized_value AS domain, i.correlation_status,
                       e.original_url, e.final_url, e.http_status, e.redirect_chain,
                       e.capture_failure_reason, e.page_title, e.visible_text,
                       e.detected_elements, e.domain_intel,
                       e.evidence_source, e.complaint_reference, e.payment_findings,
                       e.manifest, e.manifest_sha256,
                       e.screenshot_path, e.screenshot_sha256,
                       e.html_path, e.html_sha256, e.prev_record_hash, e.record_hash, e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                WHERE r.id = %s
                """,
                (assessment_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Assessment not found")
            data = dict(row)
            data["site_online"] = bool(data.get("http_status") is not None and not data.get("capture_failure_reason"))
            sp = data.get("screenshot_path")
            sp_name = os.path.basename(sp) if sp else None
            resolved_sp = (EVIDENCE_DIR / sp_name).resolve() if sp_name else None
            data["screenshot_url"] = (
                f"/api/evidence/{sp_name}"
                if (resolved_sp and resolved_sp.parent == EVIDENCE_DIR.resolve() and resolved_sp.is_file())
                else None
            )
            data["custody_disclaimer"] = CHAIN_OF_CUSTODY_DISCLAIMER
            try:
                lookup_target = data.get("original_url") or data["domain"]
                lookup_type = "url" if data.get("original_url") else "domain"
                data["threat_intel"] = lookup_threat_intelligence(conn, lookup_target, indicator_type=lookup_type)
            except Exception:
                data["threat_intel"] = {"status": "Unknown", "matches": []}
            norm_dom = str(data.get("domain") or "").lower().removeprefix("www.")
            op = get_domain_operational_statuses(conn, [norm_dom]).get(norm_dom, {})
            data["under_monitoring"] = bool(op.get("under_monitoring"))
            data["previously_actioned"] = bool(op.get("previously_actioned"))
            data["operational_statuses"] = list(op.get("operational_statuses") or [])
            data["monitor_snapshot_count"] = int(op.get("monitor_snapshot_count") or 0)
            data["latest_monitor_alert_type"] = op.get("latest_monitor_alert_type")
            data["latest_monitor_checked_at"] = op.get("latest_monitor_checked_at")
            data["prior_action_count"] = int(op.get("prior_action_count") or 0)
            trace_rows = data.get("agent_trace") if isinstance(data.get("agent_trace"), list) else []
            last_details = (trace_rows[-1].get("details") or {}) if trace_rows else {}
            if not data.get("decision_log"):
                data["decision_log"] = last_details.get("decision_log") or []
            data["related_domain_investigations"] = last_details.get("related_domain_investigations") or []
            data["deep_payment_analysis"] = last_details.get("deep_payment_analysis") or {}
            data["score_explanation"] = last_details.get("score_explanation") or {}
            from backend.app.scoring.risk_engine import _level_from_pct, load_rules, score_complaint_risk
            thresholds = load_rules()["thresholds"]
            if "complaint_risk_pct" in last_details:
                data["complaint_risk_pct"] = last_details.get("complaint_risk_pct", 0.0)
                data["complaint_risk_level"] = last_details.get("complaint_risk_level", "Low")
                data["complaint_red_flags"] = last_details.get("complaint_red_flags") or []
            else:
                cr = score_complaint_risk(data.get("raw_narrative") or "")
                data["complaint_risk_pct"] = cr["complaint_risk_pct"]
                data["complaint_risk_level"] = cr["complaint_risk_level"]
                data["complaint_red_flags"] = cr["complaint_red_flags"]
            se_det = data.get("score_explanation") if isinstance(data.get("score_explanation"), dict) else {}
            ov_det = float(
                last_details.get("overall_pct")
                if last_details.get("overall_pct") is not None
                else (
                    se_det.get("overall_pct")
                    if se_det.get("overall_pct") is not None
                    else max(
                        float(data.get("website_risk_pct") or 0.0),
                        float(data.get("payment_risk_pct") or 0.0),
                        float(data.get("complaint_risk_pct") or 0.0),
                    )
                )
            )
            if last_details.get("blacklist_only_match"):
                ov_det = min(ov_det, round(max(0.0, float(thresholds["low_max"]) - 0.01), 2))
            data["overall_risk_pct"] = round(ov_det, 2)
            data["risk_level"] = _level_from_pct(data["overall_risk_pct"], thresholds)
            data["payment_labeled_indicators"] = (
                last_details.get("payment_labeled_indicators")
                or (data.get("payment_findings") or {}).get("labeled_indicators")
                or []
            )
            data["payment_indicators_by_source"] = (
                last_details.get("payment_indicators_by_source")
                or (data.get("payment_findings") or {}).get("indicators_by_source")
                or {}
            )
            linked_inds = []
            if data.get("complaint_uuid"):
                cur.execute(
                    """
                    SELECT indicator_type, normalized_value, correlation_status, first_seen
                    FROM indicators
                    WHERE complaint_id = %s
                    ORDER BY indicator_type ASC, first_seen ASC
                    """,
                    (data["complaint_uuid"],),
                )
                linked_inds = [dict(r) for r in cur.fetchall()]
            data["linked_indicators"] = linked_inds
            record_audit_event(
                conn,
                actor=current_user["officer_id"],
                action="EVIDENCE_REVIEWED",
                entity_type="risk_assessment",
                entity_id=assessment_id,
                details={"evidence_id": str(data["evidence_id"]) if data.get("evidence_id") else None, "role": current_user["role"]},
            )
            conn.commit()
            return data
    finally:
        conn.close()

@app.get("/api/rules")
def get_rules_yaml(current_user: dict = Depends(require_permissions("monitoring:read"))):
    with open(RULES_FILE, "r", encoding="utf-8") as f:
        raw = f.read()
    return {"raw_yaml": raw, "parsed": yaml.safe_load(raw)}

class RulesUpdateRequest(BaseModel):
    raw_yaml: str
    officer_id: str = "Admin_CyberCrime_TN"

@app.post("/api/rules")
def update_rules_yaml(
    req: RulesUpdateRequest,
    current_user: dict = Depends(require_permissions("policy:configure")),
    _: None = Depends(rate_limit("config_write", 20, 60)),
):
    try:
        parsed = yaml.safe_load(req.raw_yaml)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("thresholds"), dict):
            raise ValueError("Invalid rules.yaml structure: missing thresholds mapping")
        thr = parsed["thresholds"]
        for k in ("low_max", "medium_max", "high_max"):
            if k not in thr or isinstance(thr[k], bool) or not isinstance(thr[k], (int, float)):
                raise ValueError(f"thresholds.{k} must be numeric")
        if not (0 <= float(thr["low_max"]) < float(thr["medium_max"]) < float(thr["high_max"]) <= 100):
            raise ValueError("thresholds must satisfy 0 <= low_max < medium_max < high_max <= 100")

        for rule_section in ("website_red_flags", "payment_red_flags"):
            if rule_section in parsed:
                rules_list = parsed[rule_section]
                if not isinstance(rules_list, list):
                    raise ValueError(f"{rule_section} must be a list")
                for idx, item in enumerate(rules_list):
                    if not isinstance(item, dict) or not str(item.get("id") or "").strip():
                        raise ValueError(f"{rule_section}[{idx}] missing valid 'id'")
                    wt = item.get("weight")
                    if isinstance(wt, bool) or not isinstance(wt, (int, float)) or float(wt) < 0:
                        raise ValueError(f"{rule_section}[{idx}] weight must be numeric >= 0")

        if "fraud_categories" in parsed:
            cats = parsed["fraud_categories"]
            if not isinstance(cats, list) or not cats or not all(isinstance(c, str) and c.strip() for c in cats):
                raise ValueError("fraud_categories must be a non-empty list of strings")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"YAML Validation Failed: {e}")

    with open(RULES_FILE, "w", encoding="utf-8") as f:
        f.write(req.raw_yaml)

    actor_id = current_user["officer_id"]
    conn = get_db_conn()
    try:
        record_audit_event(
            conn,
            actor=actor_id,
            action="RULES_YAML_UPDATED",
            entity_type="config",
            details={"thresholds": parsed["thresholds"], "role": current_user["role"]},
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "updated", "thresholds": parsed["thresholds"], "updated_by": actor_id}

@app.get("/api/download/legal/{filename}")
def download_legal_doc(
    filename: str,
    current_user: dict = Depends(require_permissions("notices:generate")),
):
    path = safe_resolve_under_dir(LEGAL_DIR, filename, {".docx", ".pdf"})
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Document not found")
    record_audit_event_standalone(
        actor=current_user["officer_id"],
        action="LEGAL_DOC_DOWNLOAD",
        entity_type="legal_document",
        details={"filename": path.name, "role": current_user["role"]},
    )
    media_type = (
        "application/pdf"
        if path.suffix.lower() == ".pdf"
        else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    return FileResponse(path, filename=path.name, media_type=media_type)

@app.get("/api/download/report")
def download_consolidated_xlsx(
    current_user: dict = Depends(require_permissions("exports:read")),
    _: None = Depends(rate_limit("exports", 20, 60)),
):
    res = _build_consolidated_export(actor_id=current_user["officer_id"], actor_role=current_user["role"])
    return FileResponse(res["xlsx_path"], filename="Kaaval_AI_24Col_Consolidated_Report.xlsx")

@app.get("/api/vault/verify-chain")
def verify_evidence_chain(
    current_user: dict = Depends(require_permissions("evidence:verify")),
    _: None = Depends(rate_limit("vault_verify", 30, 60)),
):
    """Cryptographically verifies append-only hash-chain, deterministic manifests & on-disk SHA-256 integrity."""
    conn = get_db_conn()
    try:
        report = verify_evidence_vault_integrity(conn)
        record_audit_event(
            conn,
            actor=current_user["officer_id"],
            action="EVIDENCE_CHAIN_VERIFIED",
            entity_type="evidence_vault",
            details={
                "chain_integrity": report["chain_integrity"],
                "total_vault_records": report["total_vault_records"],
                "tamper_detected": report["tamper_detected"],
                "role": current_user["role"],
            },
        )
        conn.commit()
        return report
    finally:
        conn.close()

class MonitorConfigUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    interval_seconds: Optional[int] = None
    max_domains_per_cycle: Optional[int] = None
    rate_limit_delay_ms: Optional[int] = None
    request_timeout_seconds: Optional[int] = None
    domain: Optional[str] = None


@app.get("/api/monitor/config")
def get_monitor_config_endpoint(
    domain: Optional[str] = Query(None),
    current_user: dict = Depends(require_permissions("monitoring:read")),
):
    """Return global (and optional domain-specific) database-backed monitoring configuration."""
    return {
        "active_config": get_monitoring_config(domain=domain),
        "all_configs": list_monitoring_configs(),
    }


@app.put("/api/monitor/config")
@app.post("/api/monitor/config")
def update_monitor_config_endpoint(
    req: MonitorConfigUpdateRequest,
    current_user: dict = Depends(require_permissions("monitoring:configure")),
    _: None = Depends(rate_limit("config_write", 20, 60)),
):
    """Enable, disable, or tune periodic monitoring intervals and limits (Analyst, Admin, Nodal Officer)."""
    try:
        saved = update_monitoring_config(
            enabled=req.enabled,
            interval_seconds=req.interval_seconds,
            max_domains_per_cycle=req.max_domains_per_cycle,
            rate_limit_delay_ms=req.rate_limit_delay_ms,
            request_timeout_seconds=req.request_timeout_seconds,
            updated_by=current_user["officer_id"],
            domain=req.domain,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "updated", "config": saved}


@app.get("/api/monitor/alerts")
def monitoring_alerts(
    domain: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    unacknowledged_only: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
    current_user: dict = Depends(require_permissions("monitoring:read")),
):
    """Return generated monitoring alerts for significant domain, DNS, SSL, payment, and blacklist changes."""
    return list_monitoring_alerts(
        domain=domain,
        severity=severity,
        unacknowledged_only=unacknowledged_only,
        limit=limit,
    )


@app.post("/api/monitor/alerts/{alert_id}/acknowledge")
def acknowledge_alert_endpoint(
    alert_id: str,
    current_user: dict = Depends(require_permissions("monitoring:configure")),
    _: None = Depends(rate_limit("monitor", 30, 60)),
):
    updated = acknowledge_monitoring_alert(alert_id, current_user["officer_id"])
    if not updated:
        raise HTTPException(status_code=404, detail="Monitoring alert not found.")
    return {"status": "acknowledged", "alert": updated}


@app.get("/api/threat-feeds/status")
def threat_feeds_status_endpoint(
    current_user: dict = Depends(require_permissions("investigations:read")),
):
    """Return configured official threat feeds, auth readiness, last sync timestamp, and failure status."""
    conn = get_db_conn()
    try:
        return {"feeds": list_threat_feed_statuses(conn)}
    finally:
        conn.close()


@app.post("/api/threat-feeds/sync")
def sync_threat_feeds_endpoint(
    current_user: dict = Depends(require_permissions("monitoring:configure")),
    _: None = Depends(rate_limit("monitor", 10, 60)),
):
    """Synchronize configured threat intelligence feeds into `blacklist_entries` with full provenance."""
    conn = get_db_conn()
    try:
        res = sync_configured_threat_feeds(conn)
        record_audit_event(
            conn,
            actor=current_user["officer_id"],
            action="THREAT_FEEDS_SYNCED",
            entity_type="threat_intelligence",
            details={"role": current_user["role"], "total_inserted": res["total_inserted"], "errors": res["errors"]},
        )
        conn.commit()
        return res
    finally:
        conn.close()


@app.get("/api/threat-intel/lookup")
def lookup_threat_intel_endpoint(
    indicator: str = Query(..., min_length=1, max_length=255),
    indicator_type: str = Query("domain"),
    current_user: dict = Depends(require_permissions("investigations:read")),
):
    """Lookup configured threat intelligence provenance for an indicator."""
    conn = get_db_conn()
    try:
        return lookup_threat_intelligence(conn, indicator, indicator_type=indicator_type)
    finally:
        conn.close()


@app.post("/api/monitor/run")
def trigger_domain_monitoring(
    domain: Optional[str] = Query(None, description="Optional single domain to re-check"),
    limit: int = Query(25, ge=1, le=100, description="Max active/flagged domains to check"),
    current_user: dict = Depends(require_permissions("monitoring:configure")),
    _: None = Depends(rate_limit("monitor", 10, 60)),
):
    """Run live Zone B drift check on active/flagged domains and store snapshots in PostgreSQL (Req p)."""
    res = run_monitoring_cycle(trigger_source="manual", domain=domain, limit=limit)
    record_audit_event_standalone(
        actor=current_user["officer_id"],
        action="MONITOR_RUN",
        entity_type="domain_monitor",
        details={"role": current_user["role"], "domain": domain, "limit": limit, "monitored_domains": res.get("monitored_domains")},
    )
    return res


@app.get("/api/monitor/status")
def monitoring_status(current_user: dict = Depends(require_permissions("monitoring:read"))):
    """Return Redis cache status, scheduler settings, and aggregate drift counts."""
    return get_monitoring_status()


@app.get("/api/monitor/history")
def monitoring_history(
    domain: Optional[str] = Query(None),
    drift_only: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
    current_user: dict = Depends(require_permissions("monitoring:read")),
):
    """Return historical domain monitoring snapshots and drift alerts."""
    return list_monitoring_history(domain=domain, drift_only=drift_only, limit=limit)


@app.post("/api/monitor/check-drift")
def check_monitored_drift(
    current_user: dict = Depends(require_permissions("monitoring:configure")),
    _: None = Depends(rate_limit("monitor", 10, 60)),
):
    """Legacy alias delegating to the unified domain monitoring worker (Req p)."""
    res = run_monitoring_cycle(trigger_source="manual_legacy")
    record_audit_event_standalone(
        actor=current_user["officer_id"],
        action="MONITOR_RUN",
        entity_type="domain_monitor",
        details={"role": current_user["role"], "legacy": True, "monitored_domains": res.get("monitored_domains")},
    )
    return res


@app.delete("/api/complaints/{ncrp_complaint_id:path}")
def delete_complaint(
    ncrp_complaint_id: str,
    deleted_by: Optional[str] = None,
    current_user: dict = Depends(require_permissions("complaints:delete")),
    _: None = Depends(rate_limit("complaint_delete", 20, 60)),
):
    """Delete or safely archive/redact a complaint without breaking append-only evidence_vault hash chains."""
    actor_id = current_user["officer_id"]

    conn = get_db_conn()
    files_to_remove = []
    ind_ids, ev_ids, assess_ids = [], [], []
    archived_for_chain = False
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, ncrp_complaint_id, source_file FROM complaints WHERE ncrp_complaint_id = %s AND COALESCE(is_archived, FALSE) = FALSE",
                (ncrp_complaint_id,),
            )
            comp = cur.fetchone()
            if not comp:
                raise HTTPException(status_code=404, detail=f"Complaint '{ncrp_complaint_id}' not found.")

            comp_id = comp["id"]

            cur.execute("SELECT id FROM indicators WHERE complaint_id = %s", (comp_id,))
            ind_ids = [str(r["id"]) for r in cur.fetchall()]

            if ind_ids:
                cur.execute(
                    "SELECT id, indicator_id, screenshot_path, html_path FROM evidence_vault WHERE indicator_id = ANY(%s::uuid[])",
                    (ind_ids,),
                )
                for r in cur.fetchall():
                    ev_ids.append(str(r["id"]))

                cur.execute(
                    "SELECT id FROM risk_assessments WHERE indicator_id = ANY(%s::uuid[])",
                    (ind_ids,),
                )
                assess_ids = [str(r["id"]) for r in cur.fetchall()]

            # Clear optional child tables referencing assessments/complaints (never touching evidence_vault!)
            cur.execute(
                """
                SELECT table_name, column_name
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name NOT IN ('complaints', 'indicators', 'evidence_vault', 'risk_assessments', 'audit_log')
                  AND column_name IN ('assessment_id', 'indicator_id', 'complaint_id')
                """
            )
            for ref in cur.fetchall():
                tbl, col = ref["table_name"], ref["column_name"]
                if col == "assessment_id" and assess_ids:
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = ANY(%s::uuid[])', (assess_ids,))
                elif col == "indicator_id" and ind_ids and not ev_ids:
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = ANY(%s::uuid[])', (ind_ids,))
                elif col == "complaint_id":
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = %s', (comp_id,))

            if ind_ids:
                cur.execute("DELETE FROM risk_assessments WHERE indicator_id = ANY(%s::uuid[])", (ind_ids,))

            if ev_ids:
                # Preserve immutable evidence_vault & referenced indicator rows so prev_record_hash chain stays INTACT
                archived_for_chain = True
                cur.execute(
                    "UPDATE indicators SET correlation_status = 'Archived' WHERE complaint_id = %s",
                    (comp_id,),
                )
                cur.execute(
                    """
                    UPDATE complaints
                    SET is_archived = TRUE,
                        archived_at = NOW(),
                        raw_narrative = '[REDACTED_DELETED_COMPLAINT]',
                        suspect_details = ''
                    WHERE id = %s
                    """,
                    (comp_id,),
                )
            else:
                if ind_ids:
                    cur.execute("DELETE FROM indicators WHERE complaint_id = %s", (comp_id,))
                cur.execute("DELETE FROM complaints WHERE id = %s", (comp_id,))

            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    actor_id,
                    "DELETE_COMPLAINT",
                    "complaint",
                    comp_id,
                    json.dumps({
                        "ncrp_complaint_id": ncrp_complaint_id,
                        "source_file": comp.get("source_file"),
                        "indicators_affected": len(ind_ids),
                        "assessments_deleted": len(assess_ids),
                        "evidence_preserved_for_chain": len(ev_ids),
                        "archived_for_chain_integrity": archived_for_chain,
                        "role": current_user["role"],
                    }),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "ok",
        "deleted_complaint_id": ncrp_complaint_id,
        "archived_for_chain_integrity": archived_for_chain,
        "indicators_deleted": 0 if archived_for_chain else len(ind_ids),
        "assessments_deleted": len(assess_ids),
        "evidence_deleted": 0,
        "evidence_preserved_for_chain": len(ev_ids),
        "files_removed": len(files_to_remove),
        "message": (
            f"Archived & redacted complaint {ncrp_complaint_id} while preserving {len(ev_ids)} hash-chained evidence record(s)."
            if archived_for_chain
            else f"Deleted complaint {ncrp_complaint_id} ({len(ind_ids)} indicators, {len(assess_ids)} assessments)."
        ),
    }
