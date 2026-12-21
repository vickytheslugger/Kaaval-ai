import asyncio
from contextlib import asynccontextmanager
import io
import json
from typing import Optional
import pandas as pd
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.app.auth import (
    LoginRequest,
    authenticate_station_user,
    get_current_user,
    issue_access_token,
    list_public_roles,
    require_roles,
    revoke_token,
)
from backend.app.cache.redis_client import get_redis_status
from backend.app.db.connection import get_db_conn
from backend.app.db.migrations import ensure_schema_migrations
from backend.app.agents.extractor import extract_indicators
from backend.app.agents.correlator import correlate_indicator
from backend.app.agents.workflow import run_agentic_investigation
from backend.app.monitoring.domain_monitor import (
    get_monitoring_status,
    list_monitoring_history,
    monitor_scheduler_loop,
    run_monitoring_cycle,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
def health_check():
    try:
        conn = get_db_conn()
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS tables FROM information_schema.tables WHERE table_schema='public';")
            count = cur.fetchone()["tables"]
        conn.close()
        return {
            "status": "ok",
            "zone": "Zone A (Offline Core)",
            "postgres_tables": count,
            "redis": get_redis_status(),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/auth/roles")
def get_station_roles():
    return {"roles": list_public_roles()}

@app.post("/api/auth/login")
def login_station_user(req: LoginRequest):
    user = authenticate_station_user(req.username, req.password)
    token = issue_access_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}

@app.get("/api/auth/me")
def get_authenticated_user(current_user: dict = Depends(get_current_user)):
    return {"user": current_user}

@app.post("/api/auth/logout")
def logout_station_user(authorization: Optional[str] = Header(default=None), current_user: dict = Depends(get_current_user)):
    if authorization and authorization.lower().startswith("bearer "):
        revoke_token(authorization.split(" ", 1)[1].strip())
    return {"status": "logged_out", "username": current_user["sub"]}

@app.post("/api/ingest/ncrp")
async def ingest_ncrp_file(
    file: UploadFile = File(...),
    use_llm: bool = Query(True, description="Enable local Ollama qwen3.5:4b contextual extraction"),
    current_user: dict = Depends(require_roles("analyst", "investigating_officer", "nodal_officer")),
):
    raw_bytes = await file.read()
    filename = file.filename or "upload.csv"

    try:
        if filename.lower().endswith(".xlsx"):
            df = pd.read_excel(io.BytesIO(raw_bytes))
        elif filename.lower().endswith(".csv"):
            df = pd.read_csv(io.BytesIO(raw_bytes))
        else:
            raise HTTPException(status_code=400, detail="Only .xlsx or .csv files are supported.")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse file: {e}")

    conn = get_db_conn()
    ingested_complaints = 0
    new_indicators_inserted = 0
    duplicates_skipped = 0
    extracted_summary = []

    try:
        def _pick_col(row_dict, candidates):
            lower_map = {str(k).strip().lower(): v for k, v in row_dict.items()}
            for c in candidates:
                val = lower_map.get(c.lower())
                if val is not None and str(val).strip() not in ("", "nan", "None", "NaT"):
                    return str(val).strip()
            return ""

        seen_batch_keys = set()

        for _, row in df.iterrows():
            rdict = row.to_dict()
            ncrp_id = _pick_col(rdict, ["Acknowledgement_No", "ncrp_complaint_id", "complaint_id", "ack_no"])
            narrative = _pick_col(rdict, ["Crime_Additional_Information", "raw_narrative", "narrative", "description", "complaint_text"])
            suspect = _pick_col(rdict, ["Suspect_Details", "suspect_details", "suspect"])
            if not ncrp_id or not narrative:
                continue

            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO complaints (ncrp_complaint_id, raw_narrative, suspect_details, source_file)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (ncrp_complaint_id)
                    DO UPDATE SET
                        raw_narrative = EXCLUDED.raw_narrative,
                        suspect_details = EXCLUDED.suspect_details,
                        source_file = EXCLUDED.source_file
                    RETURNING id
                    """,
                    (ncrp_id, narrative, suspect, filename),
                )
                complaint_uuid = cur.fetchone()["id"]
            ingested_complaints += 1

            # Run Agent 1A (Extraction) + Agent 1B (Correlation) with strict deduplication
            items = extract_indicators(narrative, suspect, use_llm=use_llm)
            row_indicators = []
            row_new_count = 0

            for item in items:
                dedup_key = (str(complaint_uuid), item["indicator_type"], item["normalized_value"])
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
                          AND normalized_value = %s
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
                    "blacklist_status": corr["blacklist_status"],
                    "lookalike": corr["lookalike"],
                })

            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        "agent_1_extractor",
                        "INGEST_AND_CORRELATE",
                        "complaint",
                        complaint_uuid,
                        json.dumps({
                            "ncrp_id": ncrp_id,
                            "indicator_count": len(row_indicators),
                            "new_indicators_inserted": row_new_count,
                        }),
                    ),
                )

            extracted_summary.append({
                "ncrp_complaint_id": ncrp_id,
                "indicators_found": len(row_indicators),
                "indicators": row_indicators,
            })

        conn.commit()
    finally:
        conn.close()

    return {
        "file": filename,
        "complaints_processed": ingested_complaints,
        "new_indicators_inserted": new_indicators_inserted,
        "duplicates_skipped": duplicates_skipped,
        "use_llm": use_llm,
        "results": extracted_summary,
    }

@app.post("/api/ingest/transactions")
async def ingest_transactions(
    file: UploadFile = File(...),
    current_user: dict = Depends(require_roles("analyst", "investigating_officer", "nodal_officer")),
):
    raw_bytes = await file.read()
    df = pd.read_csv(io.BytesIO(raw_bytes))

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
        conn.commit()
    finally:
        conn.close()

    return {"transactions_inserted": inserted, "total_rows": len(df)}

@app.get("/api/indicators")
def list_indicators(limit: int = 100):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT c.ncrp_complaint_id, i.indicator_type, i.normalized_value, i.correlation_status, i.first_seen
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                ORDER BY i.first_seen DESC
                LIMIT %s
                """,
                (limit,),
            )
            return cur.fetchall()
    finally:
        conn.close()
from backend.app.graph.transaction_intel import analyze_transaction_graph
from backend.app.graph.fraud_ring import build_fraud_ring_graph
from backend.app.agents.zone_b_client import collect_via_zone_b
from backend.app.agents.correlator import check_typosquat
from backend.app.scoring.risk_engine import evaluate_dual_risk

@app.get("/api/graph/transactions")
def get_transaction_graph():
    return analyze_transaction_graph()


@app.get("/api/graph/fraud-ring")
def get_fraud_ring_graph(
    syndicates_only: bool = Query(False, description="Return only multi-complaint Syndicate Clusters"),
    include_transactions: bool = Query(True, description="Include uploaded UPI/IMPS transaction edges when present"),
):
    return build_fraud_ring_graph(
        syndicates_only=syndicates_only,
        include_transactions=include_transactions,
    )

from fastapi import UploadFile, File, HTTPException
from typing import Optional
from backend.app.ingestion.doc_parser import parse_complaint_document


def _execute_agentic_pipeline(force_rescan: bool = False, complaint_id: Optional[str] = None, use_llm: bool = True):
    """Incremental LangGraph 4-agent pipeline: TriageAgent -> SandboxInvestigatorAgent -> CorrelationAgent -> LegalDraftingAgent."""
    conn = get_db_conn()
    results = []
    try:
        with conn.cursor() as cur:
            where_clauses = [
                "i.indicator_type = 'domain'",
                "i.normalized_value NOT IN ('chat.whatsapp.com', 'fb.com')",
            ]
            params = []

            if complaint_id:
                where_clauses.append("c.ncrp_complaint_id = %s")
                params.append(complaint_id)

            if not force_rescan:
                if complaint_id:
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
                    i.normalized_value AS domain,
                    i.correlation_status,
                    c.ncrp_complaint_id,
                    c.raw_narrative,
                    COALESCE(b.status, 'Not Found') AS blacklist_status
                FROM indicators i
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN blacklist_entries b ON LOWER(b.indicator_value) = LOWER(i.normalized_value)
                WHERE {' AND '.join(where_clauses)}
                ORDER BY i.normalized_value, i.first_seen DESC
            """
            cur.execute(query, tuple(params))
            domains = cur.fetchall()

        for row in domains:
            dom = row["domain"]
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
                if not u_row:
                    cur_u.execute(
                        "SELECT raw_value FROM indicators WHERE indicator_type = 'url' AND raw_value ILIKE %s ORDER BY first_seen DESC LIMIT 1",
                        (f"%{dom}%",),
                    )
                    u_row = cur_u.fetchone()

            url = u_row["raw_value"] if (u_row and u_row["raw_value"].startswith("http")) else f"https://{dom}"
            assessment = run_agentic_investigation(
                conn=conn,
                indicator_id=str(row["indicator_id"]),
                complaint_id=str(row["complaint_id"]),
                ncrp_complaint_id=row["ncrp_complaint_id"],
                domain=dom,
                original_url=url,
                narrative=row["raw_narrative"],
                correlation_status=row["correlation_status"],
                blacklist_status=row["blacklist_status"],
                use_llm=use_llm,
                force_rescan=force_rescan,
            )
            results.append(assessment)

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
        "orchestrator": "LangGraph (TriageAgent -> SandboxInvestigatorAgent -> CorrelationAgent -> LegalDraftingAgent)",
        "assessments": results,
    }


@app.post("/api/pipeline/run")
def run_enrichment_and_scoring(
    force_rescan: bool = False,
    complaint_id: Optional[str] = None,
    use_llm: bool = True,
    current_user: dict = Depends(require_roles("analyst", "investigating_officer", "nodal_officer")),
):
    return _execute_agentic_pipeline(force_rescan=force_rescan, complaint_id=complaint_id, use_llm=use_llm)


@app.post("/api/ingest/letter")
async def ingest_complaint_letter(
    file: UploadFile = File(...),
    use_llm: bool = True,
    auto_scan: bool = True,
    complaint_id: Optional[str] = None,
    current_user: dict = Depends(require_roles("analyst", "investigating_officer", "nodal_officer")),
):
    """Ingests a single real citizen complaint letter (.pdf, .docx, .doc, .txt) with zero duplicates."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded complaint letter is empty.")
    if len(raw_bytes) > 15 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Complaint file exceeds 15 MB limit.")

    filename = file.filename or "complaint_letter.txt"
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
                    "agent_1_letter_intake",
                    "INGEST_COMPLAINT_LETTER",
                    "complaint",
                    complaint_uuid,
                    json.dumps({
                        "ncrp_id": ncrp_id,
                        "source_file": filename,
                        "format": parsed["format"],
                        "indicator_count": len(row_indicators),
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
def list_assessments():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT * FROM (
                    SELECT DISTINCT ON (i.normalized_value)
                           r.id, c.ncrp_complaint_id, i.normalized_value AS domain,
                           r.website_risk_pct, r.payment_risk_pct, r.risk_level,
                           r.ai_website_type, r.ai_fraud_type, r.ai_confidence,
                           r.officer_verification_status, r.nodal_approval_status,
                           r.action_recommended, r.agent_trace,
                           e.http_status, e.capture_failure_reason, e.record_hash,
                           (e.http_status IS NOT NULL AND e.capture_failure_reason IS NULL) AS site_online
                    FROM risk_assessments r
                    JOIN indicators i ON i.id = r.indicator_id
                    JOIN complaints c ON c.id = i.complaint_id
                    LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                    ORDER BY i.normalized_value, e.captured_at DESC NULLS LAST, r.id DESC
                ) latest
                ORDER BY latest.website_risk_pct DESC
            """)
            return cur.fetchall()
    finally:
        conn.close()
import os
from typing import List, Optional
from pydantic import BaseModel
from fastapi.responses import FileResponse
from backend.app.legal.doc_generator import (
    generate_section_79_notice,
    generate_section_63_bsa_certificate,
    generate_section_94_bnss_notice,
    generate_bnss_freeze_draft,
)

class OfficerReviewRequest(BaseModel):
    officer_id: str = "SI_CyberCrime_TN01"
    verification_status: str  # Confirmed | Rejected | Requires Further Examination | Benign/False Positive
    final_category: Optional[str] = None
    confirmed_flag_ids: List[str] = []
    rejected_flag_ids: List[str] = []
    remarks: str = ""
    action_recommended: str = "Notice"  # Monitor | Verify | Block | Notice | Other

@app.post("/api/assessments/{assessment_id}/verify")
def verify_assessment(
    assessment_id: str,
    review: OfficerReviewRequest,
    current_user: dict = Depends(require_roles("investigating_officer", "nodal_officer")),
):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM risk_assessments WHERE id = %s", (assessment_id,))
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Assessment not found")

            final_cat = review.final_category or existing["ai_fraud_type"]

            # Update per-flag officer confirmation booleans
            web_flags = existing["website_red_flags"] or []
            for f in web_flags:
                if f["rule_id"] in review.confirmed_flag_ids:
                    f["officer_confirmed"] = True
                elif f["rule_id"] in review.rejected_flag_ids:
                    f["officer_confirmed"] = False

            cur.execute(
                """
                UPDATE risk_assessments
                SET officer_verification_status = %s,
                    officer_final_category = %s,
                    officer_remarks = %s,
                    action_recommended = %s,
                    website_red_flags = %s,
                    verified_by = %s,
                    verified_at = NOW()
                WHERE id = %s
                """,
                (
                    review.verification_status,
                    final_cat,
                    review.remarks,
                    review.action_recommended,
                    json.dumps(web_flags),
                    review.officer_id,
                    assessment_id,
                ),
            )

            # Record in Feedback-Based Learning table (NEVER unverified auto-retraining)
            decision = (
                "False_Positive" if review.verification_status == "Benign/False Positive"
                else ("Modify" if review.final_category and review.final_category != existing["ai_fraud_type"] else review.verification_status)
            )
            cur.execute(
                """
                INSERT INTO officer_feedback (assessment_id, officer_id, decision, original_ai_label, corrected_label, false_positive_rules, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    assessment_id,
                    review.officer_id,
                    decision,
                    existing["ai_fraud_type"],
                    final_cat,
                    review.rejected_flag_ids,
                    review.remarks,
                ),
            )

            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    review.officer_id,
                    "OFFICER_VERIFICATION",
                    "risk_assessment",
                    assessment_id,
                    json.dumps({"status": review.verification_status, "final_category": final_cat}),
                ),
            )
        conn.commit()
        return {"status": "verified", "assessment_id": assessment_id, "final_category": final_cat}
    finally:
        conn.close()

class NodalApprovalRequest(BaseModel):
    decision: str = "Approved"  # Approved | Rejected
    remarks: str = ""

@app.post("/api/assessments/{assessment_id}/generate-legal")
def generate_legal_pack(
    assessment_id: str,
    current_user: dict = Depends(require_roles("investigating_officer", "nodal_officer")),
):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, c.id AS complaint_uuid, c.ncrp_complaint_id, i.normalized_value AS domain,
                       e.original_url, e.final_url, e.http_status, e.capture_failure_reason,
                       e.domain_intel, e.screenshot_sha256, e.html_sha256,
                       e.prev_record_hash, e.record_hash, e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                WHERE r.id = %s
                """,
                (assessment_id,),
            )
            rec = cur.fetchone()
            if not rec:
                raise HTTPException(status_code=404, detail="Assessment not found")

            # Enforce Human-in-the-Loop Gate (Req o & Section D)
            if rec["officer_verification_status"] != "Confirmed":
                raise HTTPException(
                    status_code=403,
                    detail="Human-in-the-Loop Gate: Investigating Officer must confirm this assessment before generating statutory drafts.",
                )

            cur.execute(
                """
                SELECT indicator_type, normalized_value
                FROM indicators
                WHERE complaint_id = %s
                  AND indicator_type IN ('upi_id', 'phone', 'bank_acc', 'email')
                ORDER BY first_seen ASC
                """,
                (rec["complaint_uuid"],),
            )
            linked_rows = cur.fetchall()

            dom_intel = rec["domain_intel"] or {}
            payload = dict(rec)
            payload["final_category"] = rec["officer_final_category"] or rec["ai_fraud_type"]
            payload["hosting_ip"] = dom_intel.get("ip")
            payload["registrar"] = dom_intel.get("registrar")
            payload["asn"] = dom_intel.get("asn")
            payload["hosting_provider"] = dom_intel.get("hosting_provider")
            payload["linked_upi_ids"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "upi_id"]
            payload["linked_phones"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "phone"]
            payload["linked_bank_accounts"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "bank_acc"]
            payload["linked_emails"] = [r["normalized_value"] for r in linked_rows if r["indicator_type"] == "email"]

            sec63_path = generate_section_63_bsa_certificate(payload)
            sec94_path = generate_section_94_bnss_notice(payload)
            bnss_path = generate_bnss_freeze_draft(payload)
            sec79_path = None
            sec79_status = "Pending Nodal Officer (DIG) Approval"
            if rec.get("nodal_approval_status") == "Approved":
                sec79_path = generate_section_79_notice(payload)
                sec79_status = f"Approved by {rec.get('nodal_approved_by')}"

            return {
                "human_in_the_loop_verified_by": rec["verified_by"],
                "nodal_approval_status": rec.get("nodal_approval_status") or "Pending",
                "section_79_3b_status": sec79_status,
                "generated_documents": {
                    "section_79_3b_notice": sec79_path,
                    "section_63_4c_bsa_certificate": sec63_path,
                    "section_94_bnss_notice": sec94_path,
                    "optional_bnss_freeze_draft": bnss_path,
                },
            }
    finally:
        conn.close()

@app.post("/api/assessments/{assessment_id}/approve-takedown")
def approve_sec79_takedown(
    assessment_id: str,
    approval: NodalApprovalRequest,
    current_user: dict = Depends(require_roles("nodal_officer")),
):
    """Nodal Officer (DIG) final approval gate for issuing Sec 79(3)(b) IT Act takedown notice."""
    decision = approval.decision if approval.decision in ("Approved", "Rejected") else "Approved"
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, c.ncrp_complaint_id, i.normalized_value AS domain,
                       e.original_url, e.final_url, e.http_status, e.capture_failure_reason,
                       e.domain_intel, e.screenshot_sha256, e.html_sha256,
                       e.prev_record_hash, e.record_hash, e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                WHERE r.id = %s
                """,
                (assessment_id,),
            )
            rec = cur.fetchone()
            if not rec:
                raise HTTPException(status_code=404, detail="Assessment not found")

            if rec["officer_verification_status"] != "Confirmed":
                raise HTTPException(
                    status_code=403,
                    detail="Human-in-the-Loop Gate: Investigating Officer must confirm this assessment before Nodal takedown approval.",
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
            cur.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id, details)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    approver,
                    "NODAL_TAKEDOWN_APPROVAL",
                    "risk_assessment",
                    assessment_id,
                    json.dumps({"decision": decision, "remarks": approval.remarks}),
                ),
            )
        conn.commit()

        sec79_path = None
        if decision == "Approved":
            dom_intel = rec["domain_intel"] or {}
            payload = dict(rec)
            payload["final_category"] = rec["officer_final_category"] or rec["ai_fraud_type"]
            payload["hosting_ip"] = dom_intel.get("ip")
            payload["registrar"] = dom_intel.get("registrar")
            payload["verified_by"] = f"{rec['verified_by']} | Nodal Approver: {approver}"
            sec79_path = generate_section_79_notice(payload)

        return {
            "status": decision,
            "nodal_approved_by": approver,
            "section_79_3b_notice": sec79_path,
        }
    finally:
        conn.close()

@app.get("/api/export/consolidated")
def export_24_column_consolidated():
    """Exports the exact 24-column Section C Consolidated Record to XLSX & CSV."""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT DISTINCT ON (i.normalized_value)
                    c.ncrp_complaint_id,
                    e.original_url,
                    e.final_url,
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
                    e.record_hash,
                    r.officer_verification_status,
                    r.officer_remarks,
                    r.action_recommended,
                    e.captured_at
                FROM risk_assessments r
                JOIN indicators i ON i.id = r.indicator_id
                JOIN complaints c ON c.id = i.complaint_id
                LEFT JOIN evidence_vault e ON e.id = r.evidence_id
                LEFT JOIN blacklist_entries b ON LOWER(b.indicator_value) = LOWER(i.normalized_value)
                ORDER BY i.normalized_value, r.verified_at DESC NULLS LAST
                """
            )
            rows = cur.fetchall()

        records = []
        for row in rows:
            pay_flags = [f"{f['rule_id']}: {f['label']}" for f in (row["payment_red_flags"] or [])]
            web_flags = [f"{f['rule_id']}: {f['label']}" for f in (row["website_red_flags"] or [])]
            records.append({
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
                "Red-Flag Percentage": f"Web: {row['website_risk_pct']}% | Pay: {row['payment_risk_pct']}%",
                "Risk Level": row["risk_level"],
                "AI Confidence": row["ai_confidence"],
                "Evidence Available": "Yes" if row["record_hash"] else "No",
                "Human Verification": row["officer_verification_status"],
                "Reviewer Remarks": row["officer_remarks"] or "",
                "Action Recommended": row["action_recommended"],
                "Date/Time": row["captured_at"].isoformat() if row["captured_at"] else "",
            })

        df = pd.DataFrame(records)
        os.makedirs("datasets", exist_ok=True)
        xlsx_path = "datasets/Kaaval_AI_24Col_Consolidated_Report.xlsx"
        csv_path = "datasets/Kaaval_AI_24Col_Consolidated_Report.csv"
        df.to_excel(xlsx_path, index=False)
        df.to_csv(csv_path, index=False, encoding="utf-8-sig")

        return {
            "columns_count": len(df.columns),
            "rows_exported": len(df),
            "xlsx_path": xlsx_path,
            "csv_path": csv_path,
        }
    finally:
        conn.close()
import yaml
from fastapi.staticfiles import StaticFiles

os.makedirs("evidence_store", exist_ok=True)
app.mount("/evidence", StaticFiles(directory="evidence_store"), name="evidence")

@app.get("/api/dashboard/stats")
def get_dashboard_stats():
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM complaints")
            complaints_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments")
            assessments_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments WHERE risk_level IN ('Critical', 'High')")
            high_risk_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM risk_assessments WHERE officer_verification_status = 'Confirmed'")
            verified_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(*) AS cnt FROM evidence_vault WHERE screenshot_sha256 IS NOT NULL")
            real_screenshots_cnt = cur.fetchone()["cnt"]
            cur.execute("SELECT COUNT(DISTINCT receiver_account) AS cnt FROM transactions WHERE flagged_for_investigation = TRUE")
            flagged_accounts_cnt = cur.fetchone()["cnt"]
        return {
            "total_complaints": complaints_cnt,
            "domains_assessed": assessments_cnt,
            "critical_high_risk": high_risk_cnt,
            "officer_verified": verified_cnt,
            "hashed_screenshots": real_screenshots_cnt,
            "flagged_mule_accounts": flagged_accounts_cnt,
            "zone_a_status": "Online (Offline-First Core)",
            "zone_b_status": "Connected (Sandboxed Playwright)",
        }
    finally:
        conn.close()

@app.get("/api/assessments/{assessment_id}")
def get_assessment_detail(assessment_id: str):
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, c.ncrp_complaint_id, COALESCE(to_jsonb(c)->>'language_tag', to_jsonb(c)->>'language', to_jsonb(c)->>'detected_language', 'EN/TA/Tanglish') AS language_tag, c.raw_narrative,
                       i.normalized_value AS domain, i.correlation_status,
                       e.original_url, e.final_url, e.http_status, e.redirect_chain,
                       e.capture_failure_reason, e.page_title, e.visible_text,
                       e.detected_elements, e.domain_intel,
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
            sp = data.get("screenshot_path")
            data["screenshot_url"] = f"/evidence/{os.path.basename(sp)}" if (sp and os.path.exists(sp)) else None
            return data
    finally:
        conn.close()

@app.get("/api/rules")
def get_rules_yaml():
    with open("config/rules.yaml", "r", encoding="utf-8") as f:
        raw = f.read()
    return {"raw_yaml": raw, "parsed": yaml.safe_load(raw)}

class RulesUpdateRequest(BaseModel):
    raw_yaml: str
    officer_id: str = "Admin_CyberCrime_TN"

@app.post("/api/rules")
def update_rules_yaml(
    req: RulesUpdateRequest,
    current_user: dict = Depends(require_roles("nodal_officer")),
):
    try:
        parsed = yaml.safe_load(req.raw_yaml)
        if not isinstance(parsed, dict) or "thresholds" not in parsed:
            raise ValueError("Invalid rules.yaml structure: missing thresholds")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"YAML Validation Failed: {e}")

    with open("config/rules.yaml", "w", encoding="utf-8") as f:
        f.write(req.raw_yaml)

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO audit_log (actor, action, entity_type, details) VALUES (%s, %s, %s, %s)",
                (req.officer_id, "RULES_YAML_UPDATED", "config", json.dumps({"thresholds": parsed["thresholds"]})),
            )
        conn.commit()
    finally:
        conn.close()
    return {"status": "updated", "thresholds": parsed["thresholds"]}

@app.get("/api/download/legal/{filename}")
def download_legal_doc(filename: str):
    safe = os.path.basename(filename)
    path = os.path.join("templates", "generated", safe)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Document not found")
    return FileResponse(path, filename=safe)

@app.get("/api/download/report")
def download_consolidated_xlsx():
    export_24_column_consolidated()
    path = "datasets/Kaaval_AI_24Col_Consolidated_Report.xlsx"
    return FileResponse(path, filename="Kaaval_AI_24Col_Consolidated_Report.xlsx")
@app.get("/api/vault/verify-chain")
def verify_evidence_chain():
    """Cryptographically verifies append-only hash-chain & on-disk SHA-256 integrity (Req n)."""
    import hashlib
    from backend.app.agents.zone_b_client import compute_evidence_record_hash

    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, indicator_id, original_url, final_url, http_status,
                       redirect_chain, capture_failure_reason, page_title,
                       visible_text, detected_elements, domain_intel,
                       screenshot_path, screenshot_sha256, html_path, html_sha256,
                       prev_record_hash, record_hash, captured_at
                FROM evidence_vault
                ORDER BY captured_at ASC, id ASC
            """)
            rows = cur.fetchall()

        chain_valid = True
        disk_files_verified = 0
        tampered_records = []

        for idx, r in enumerate(rows):
            rec_id = str(r["id"])
            if idx > 0 and r["prev_record_hash"] != rows[idx - 1]["record_hash"]:
                chain_valid = False
                tampered_records.append({
                    "id": rec_id,
                    "reason": "Broken prev_record_hash linkage",
                })

            expected_hash = compute_evidence_record_hash(
                prev_record_hash=r["prev_record_hash"],
                indicator_id=str(r["indicator_id"]) if r["indicator_id"] else None,
                original_url=r["original_url"],
                final_url=r["final_url"],
                http_status=r["http_status"],
                redirect_chain=r["redirect_chain"] or [],
                capture_failure_reason=r["capture_failure_reason"],
                page_title=r["page_title"],
                visible_text=r["visible_text"] or "",
                detected_elements=r["detected_elements"] or {},
                domain_intel=r["domain_intel"] or {},
                screenshot_path=r["screenshot_path"],
                screenshot_sha256=r["screenshot_sha256"],
                html_path=r["html_path"],
                html_sha256=r["html_sha256"],
                captured_at=r["captured_at"],
            )
            if expected_hash != r["record_hash"]:
                chain_valid = False
                tampered_records.append({
                    "id": rec_id,
                    "reason": "Payload SHA-256 digest mismatch",
                })

            for path_col, hash_col, label in (
                ("screenshot_path", "screenshot_sha256", "Screenshot"),
                ("html_path", "html_sha256", "HTML"),
            ):
                fp = r[path_col]
                expected_fp_hash = r[hash_col]
                if fp and expected_fp_hash:
                    if not os.path.exists(fp):
                        chain_valid = False
                        tampered_records.append({"id": rec_id, "file": fp, "reason": f"{label} artifact missing on disk"})
                    else:
                        h = hashlib.sha256()
                        with open(fp, "rb") as f:
                            for chunk in iter(lambda: f.read(65536), b""):
                                h.update(chunk)
                        if h.hexdigest() != expected_fp_hash:
                            chain_valid = False
                            tampered_records.append({"id": rec_id, "file": fp, "reason": f"{label} disk SHA-256 mismatch"})
                        elif path_col == "screenshot_path":
                            disk_files_verified += 1

        return {
            "chain_integrity": "INTACT" if chain_valid else "TAMPERED",
            "total_vault_records": len(rows),
            "disk_artifacts_verified": disk_files_verified,
            "tampered_records": tampered_records,
        }
    finally:
        conn.close()

@app.post("/api/monitor/run")
def trigger_domain_monitoring(
    domain: Optional[str] = Query(None, description="Optional single domain to re-check"),
    limit: int = Query(25, ge=1, le=100, description="Max active/flagged domains to check"),
    current_user: dict = Depends(require_roles("analyst", "investigating_officer", "nodal_officer")),
):
    """Run live Zone B drift check on active/flagged domains and store snapshots in PostgreSQL (Req p)."""
    return run_monitoring_cycle(trigger_source="manual", domain=domain, limit=limit)


@app.get("/api/monitor/status")
def monitoring_status():
    """Return Redis cache status, scheduler settings, and aggregate drift counts."""
    return get_monitoring_status()


@app.get("/api/monitor/history")
def monitoring_history(
    domain: Optional[str] = Query(None),
    drift_only: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
):
    """Return historical domain monitoring snapshots and drift alerts."""
    return list_monitoring_history(domain=domain, drift_only=drift_only, limit=limit)


@app.post("/api/monitor/check-drift")
def check_monitored_drift(
    current_user: dict = Depends(require_roles("analyst", "investigating_officer", "nodal_officer")),
):
    """Legacy alias delegating to the unified domain monitoring worker (Req p)."""
    return run_monitoring_cycle(trigger_source="manual_legacy")


@app.delete("/api/complaints/{ncrp_complaint_id:path}")
def delete_complaint(
    ncrp_complaint_id: str,
    deleted_by: Optional[str] = None,
    current_user: dict = Depends(require_roles("nodal_officer")),
):
    """Deletes a complaint and all linked indicators/assessments/evidence while preserving an immutable audit_log entry."""
    import os
    actor_id = deleted_by or current_user["officer_id"]

    conn = get_db_conn()
    files_to_remove = []
    ind_ids, ev_ids, assess_ids = [], [], []
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, ncrp_complaint_id, source_file FROM complaints WHERE ncrp_complaint_id = %s",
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
                    "SELECT * FROM evidence_vault WHERE indicator_id = ANY(%s::uuid[])",
                    (ind_ids,),
                )
                for r in cur.fetchall():
                    ev_ids.append(str(r["id"]))
                    for key in ("screenshot_path", "html_path", "screenshot_file", "html_file"):
                        if r.get(key):
                            files_to_remove.append(r[key])

                cur.execute(
                    "SELECT id FROM risk_assessments WHERE indicator_id = ANY(%s::uuid[])",
                    (ind_ids,),
                )
                assess_ids = [str(r["id"]) for r in cur.fetchall()]

            # Safely clear any optional child tables referencing this complaint/assessment
            cur.execute(
                """
                SELECT table_name, column_name
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name NOT IN ('complaints', 'indicators', 'evidence_vault', 'risk_assessments', 'audit_log')
                  AND column_name IN ('assessment_id', 'evidence_id', 'indicator_id', 'complaint_id')
                """
            )
            for ref in cur.fetchall():
                tbl, col = ref["table_name"], ref["column_name"]
                if col == "assessment_id" and assess_ids:
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = ANY(%s::uuid[])', (assess_ids,))
                elif col == "evidence_id" and ev_ids:
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = ANY(%s::uuid[])', (ev_ids,))
                elif col == "indicator_id" and ind_ids:
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = ANY(%s::uuid[])', (ind_ids,))
                elif col == "complaint_id":
                    cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" = %s', (comp_id,))

            if ind_ids:
                cur.execute("DELETE FROM risk_assessments WHERE indicator_id = ANY(%s::uuid[])", (ind_ids,))
                cur.execute("DELETE FROM evidence_vault WHERE indicator_id = ANY(%s::uuid[])", (ind_ids,))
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
                        "indicators_deleted": len(ind_ids),
                        "assessments_deleted": len(assess_ids),
                        "evidence_deleted": len(ev_ids),
                    }),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    removed_files = 0
    for fp in files_to_remove:
        for candidate in (fp, os.path.join("backend", fp)):
            if os.path.isfile(candidate):
                try:
                    os.remove(candidate)
                    removed_files += 1
                except OSError:
                    pass

    return {
        "status": "ok",
        "deleted_complaint_id": ncrp_complaint_id,
        "indicators_deleted": len(ind_ids),
        "assessments_deleted": len(assess_ids),
        "evidence_deleted": len(ev_ids),
        "files_removed": removed_files,
        "message": f"Deleted complaint {ncrp_complaint_id} ({len(ind_ids)} indicators, {len(assess_ids)} assessments, {removed_files} files).",
    }
