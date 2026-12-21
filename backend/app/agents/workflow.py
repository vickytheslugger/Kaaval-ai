import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

from backend.app.agents.correlator import check_typosquat
from backend.app.agents.extractor import extract_indicators
from backend.app.agents.zone_b_client import fetch_zone_b_raw, save_zone_b_evidence
from backend.app.scoring.risk_engine import (
    classify_fraud_type,
    compute_correlation_signals,
    evaluate_dual_risk,
    extract_narrative_fraud_context,
    is_trusted_official_domain,
)

CLOAK_MARKERS = (
    "access denied",
    "403 forbidden",
    "just a moment",
    "attention required",
    "open on mobile",
    "mobile only",
    "please open in mobile",
    "enable javascript",
    "verify you are human",
)


class InvestigationState(TypedDict, total=False):
    conn: Any
    indicator_id: str
    complaint_id: str
    ncrp_complaint_id: str
    domain: str
    original_url: str
    narrative: str
    correlation_status: str
    blacklist_status: str
    use_llm: bool
    force_rescan: bool
    # Outputs populated across the 4 LangGraph nodes
    triage: Dict[str, Any]
    zone_b: Dict[str, Any]
    correlation_signals: Dict[str, Any]
    is_lookalike: bool
    assessment: Dict[str, Any]
    agent_trace: List[Dict[str, Any]]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _detect_language_hint(text: str) -> str:
    if re.search(r"[\u0B80-\u0BFF]", text or ""):
        return "Tamil / Mixed"
    if re.search(r"\b(?:la|nu|sonnanga|panna|anupinen|varala|aagiduchu|bro|than)\b", text or "", re.IGNORECASE):
        return "Tanglish"
    return "English"


def _needs_mobile_retry(zb: Dict[str, Any]) -> Optional[str]:
    """Determine if a desktop Zone B capture hit 403, blank body, or mobile-only cloaking."""
    if zb.get("ssrf_blocked"):
        return None
    reason = zb.get("capture_failure_reason")
    if reason == "DNS resolution failure":
        return None

    status = zb.get("http_status")
    text = (zb.get("visible_text") or "").strip()
    title = (zb.get("page_title") or "").strip()
    combined_low = f"{title} {text}".lower()

    if status in (403, 406, 429) or reason == "Access denied":
        return f"Desktop returned HTTP {status or '403'} / Access denied"
    if any(marker in combined_low for marker in CLOAK_MARKERS):
        return "Desktop response shows bot-wall or mobile-cloaking markers"
    if zb.get("site_online") and len(text) < 40:
        return f"Desktop rendered blank/minimal page ({len(text)} chars)"
    return None


def triage_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 1: Multilingual indicator extraction + preliminary narrative/domain triage."""
    narrative = state.get("narrative") or ""
    domain = state["domain"]
    use_llm = bool(state.get("use_llm", True))
    conn = state["conn"]
    complaint_id = state.get("complaint_id")

    extracted_items = extract_indicators(narrative, "", use_llm=use_llm)
    if not extracted_items and complaint_id:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT indicator_type, normalized_value FROM indicators WHERE complaint_id = %s",
                (complaint_id,),
            )
            extracted_items = [
                {"indicator_type": r["indicator_type"], "normalized_value": r["normalized_value"]}
                for r in cur.fetchall()
            ]

    lang_hint = _detect_language_hint(narrative)
    narrative_ctx = extract_narrative_fraud_context(narrative)
    wt_pre, ft_pre, conf_pre = classify_fraud_type(
        domain=domain,
        narrative=narrative,
        page_title="",
        visible_text="",
        is_benign=(state.get("correlation_status") == "Whitelisted or Benign"),
        is_established_clean=is_trusted_official_domain(domain),
        website_risk_pct=0.0,
        payment_risk_pct=0.0,
        is_lookalike=False,
        blacklist_status=state.get("blacklist_status") or "Not Found",
    )

    trace = list(state.get("agent_trace") or [])
    trace.append({
        "step": 1,
        "agent": "TriageAgent",
        "status": "completed",
        "timestamp": _now_iso(),
        "decision": (
            f"Triaged {lang_hint} complaint ({len(extracted_items)} indicator(s)); "
            f"narrative context='{narrative_ctx}', preliminary target verdict='{ft_pre}'."
        ),
        "details": {
            "language": lang_hint,
            "indicators_extracted": len(extracted_items),
            "narrative_fraud_context": narrative_ctx,
            "preliminary_website_type": wt_pre,
            "preliminary_fraud_type": ft_pre,
            "preliminary_confidence": conf_pre,
            "llm_enabled": use_llm,
        },
    })

    return {
        "triage": {
            "language": lang_hint,
            "indicators_count": len(extracted_items),
            "narrative_fraud_context": narrative_ctx,
            "preliminary_fraud_type": ft_pre,
        },
        "agent_trace": trace,
    }


def sandbox_investigator_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 2: Zone B capture with autonomous Android Chrome en-IN mobile retry on 403/blank/cloaked desktop responses."""
    conn = state["conn"]
    domain = state["domain"]
    original_url = state["original_url"]
    indicator_id = state["indicator_id"]
    force_rescan = bool(state.get("force_rescan", False))

    desktop_zb = fetch_zone_b_raw(domain, original_url, mobile_emulation=False, force_rescan=force_rescan)
    retry_trigger = _needs_mobile_retry(desktop_zb)
    chosen_zb = desktop_zb
    mobile_retry_used = False
    mobile_outcome = None

    if retry_trigger:
        mobile_retry_used = True
        mobile_zb = fetch_zone_b_raw(domain, original_url, mobile_emulation=True, force_rescan=force_rescan)
        d_len = len((desktop_zb.get("visible_text") or "").strip())
        m_len = len((mobile_zb.get("visible_text") or "").strip())
        mobile_better = (
            not mobile_zb.get("ssrf_blocked")
            and (
                (mobile_zb.get("site_online") and not desktop_zb.get("site_online"))
                or (mobile_zb.get("http_status") == 200 and desktop_zb.get("http_status") in (403, 406, 429))
                or (m_len > d_len + 20)
            )
        )
        if mobile_better:
            chosen_zb = mobile_zb
            mobile_outcome = f"Mobile Android en-IN retry recovered HTTP {mobile_zb.get('http_status')} ({m_len} chars)"
        else:
            mobile_outcome = f"Mobile Android en-IN retry also returned HTTP {mobile_zb.get('http_status') or mobile_zb.get('capture_failure_reason')}"

    persisted_zb = save_zone_b_evidence(conn, indicator_id, domain, original_url, chosen_zb)

    trace = list(state.get("agent_trace") or [])
    if mobile_retry_used:
        decision = f"{retry_trigger}; autonomously retried with Android Chrome en-IN mobile viewport -> {mobile_outcome}."
        status = "retried_mobile"
    elif chosen_zb.get("ssrf_blocked"):
        decision = "Blocked by Zone B SSRF protection (HTTP 403)."
        status = "blocked"
    else:
        cache_tag = " [Redis Cache HIT]" if persisted_zb.get("cache_hit") else " [Live Zone B]"
        decision = (
            f"Captured desktop evidence{cache_tag} (HTTP {persisted_zb.get('http_status')}, "
            f"site_online={persisted_zb.get('site_online')}, "
            f"QR payloads={len(persisted_zb.get('decoded_qr_payloads') or [])})."
        )
        status = "completed"

    trace.append({
        "step": 2,
        "agent": "SandboxInvestigatorAgent",
        "status": status,
        "timestamp": _now_iso(),
        "decision": decision,
        "details": {
            "http_status": persisted_zb.get("http_status"),
            "site_online": persisted_zb.get("site_online"),
            "capture_failure_reason": persisted_zb.get("capture_failure_reason"),
            "mobile_retry_used": mobile_retry_used,
            "mobile_emulation_selected": persisted_zb.get("mobile_emulation", False),
            "cache_hit": persisted_zb.get("cache_hit", False),
            "cache_ttl_remaining": persisted_zb.get("cache_ttl_remaining", 0),
            "evidence_id": persisted_zb.get("evidence_id"),
            "record_hash": persisted_zb.get("record_hash"),
        },
    })

    return {"zone_b": persisted_zb, "agent_trace": trace}


def correlation_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 3: Links hosting IP clusters, repeat UPI/phone handles, blacklist/typosquat matches & mule accounts."""
    conn = state["conn"]
    domain = state["domain"]
    indicator_id = state["indicator_id"]
    zone_b = state["zone_b"]
    dom_intel = zone_b.get("domain_intel") or {}

    typosquat = check_typosquat(domain)
    corr_signals = compute_correlation_signals(conn, indicator_id, dom_intel)

    trace = list(state.get("agent_trace") or [])
    trace.append({
        "step": 3,
        "agent": "CorrelationAgent",
        "status": "completed",
        "timestamp": _now_iso(),
        "decision": (
            f"Blacklist='{state.get('blacklist_status')}', lookalike={typosquat['is_lookalike']}, "
            f"shared_ip_domains={corr_signals['shared_ip_count']}, "
            f"linked_payment_complaints={corr_signals['linked_complaint_count']}, "
            f"flagged_mules={len(corr_signals['flagged_mule_links'])}."
        ),
        "details": {
            "correlation_status": state.get("correlation_status"),
            "blacklist_status": state.get("blacklist_status"),
            "is_lookalike": typosquat["is_lookalike"],
            "matched_brand": typosquat.get("matched_brand"),
            "shared_ip_count": corr_signals["shared_ip_count"],
            "linked_complaint_count": corr_signals["linked_complaint_count"],
            "multi_upi_same_complaint": corr_signals["multi_upi_same_complaint"],
            "flagged_mule_links": corr_signals["flagged_mule_links"],
        },
    })

    return {
        "is_lookalike": bool(typosquat["is_lookalike"]),
        "correlation_signals": corr_signals,
        "agent_trace": trace,
    }


def legal_drafting_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 4: Computes dual risk rationale and stages statutory notice draft inputs pending officer approval."""
    conn = state["conn"]
    trace = list(state.get("agent_trace") or [])

    assessment = evaluate_dual_risk(
        conn=conn,
        indicator_id=state["indicator_id"],
        domain=state["domain"],
        narrative=state.get("narrative") or "",
        correlation_status=state.get("correlation_status") or "New",
        blacklist_status=state.get("blacklist_status") or "Not Found",
        is_lookalike=bool(state.get("is_lookalike")),
        zone_b=state["zone_b"],
        agent_trace=trace,
        correlation_signals=state.get("correlation_signals"),
    )

    trace.append({
        "step": 4,
        "agent": "LegalDraftingAgent",
        "status": "completed",
        "timestamp": _now_iso(),
        "decision": (
            f"Computed Risk={assessment['risk_level']} (Web {assessment['website_risk_pct']}% | "
            f"Pay {assessment['payment_risk_pct']}%), Verdict='{assessment['ai_fraud_type']}', "
            f"Action='{assessment['action_recommended']}'. Statutory drafts staged pending human officer approval."
        ),
        "details": {
            "assessment_id": assessment["assessment_id"],
            "risk_level": assessment["risk_level"],
            "website_risk_pct": assessment["website_risk_pct"],
            "payment_risk_pct": assessment["payment_risk_pct"],
            "ai_fraud_type": assessment["ai_fraud_type"],
            "action_recommended": assessment["action_recommended"],
            "pending_human_approval": True,
            "drafts_ready": [
                "Sec 63(4)(c) BSA Certificate",
                "Sec 94 BNSS Notice (Records/KYC/CDR)",
                "Sec 106 BNSS Freeze Draft",
                "Sec 79(3)(b) Notice (awaiting Nodal Officer approval)",
            ],
        },
    })

    with conn.cursor() as cur:
        cur.execute(
            "UPDATE risk_assessments SET agent_trace = %s WHERE id = %s",
            (json.dumps(trace), assessment["assessment_id"]),
        )

    assessment["agent_trace"] = trace
    assessment["ncrp_complaint_id"] = state.get("ncrp_complaint_id")
    assessment["cache_hit"] = bool((state.get("zone_b") or {}).get("cache_hit", False))
    assessment["cache_ttl_remaining"] = int((state.get("zone_b") or {}).get("cache_ttl_remaining", 0))
    return {"assessment": assessment, "agent_trace": trace}


def build_investigation_graph():
    graph = StateGraph(InvestigationState)
    graph.add_node("TriageAgent", triage_agent_node)
    graph.add_node("SandboxInvestigatorAgent", sandbox_investigator_agent_node)
    graph.add_node("CorrelationAgent", correlation_agent_node)
    graph.add_node("LegalDraftingAgent", legal_drafting_agent_node)

    graph.add_edge(START, "TriageAgent")
    graph.add_edge("TriageAgent", "SandboxInvestigatorAgent")
    graph.add_edge("SandboxInvestigatorAgent", "CorrelationAgent")
    graph.add_edge("CorrelationAgent", "LegalDraftingAgent")
    graph.add_edge("LegalDraftingAgent", END)
    return graph.compile()


investigation_graph = build_investigation_graph()


def run_agentic_investigation(
    conn,
    indicator_id: str,
    complaint_id: str,
    ncrp_complaint_id: str,
    domain: str,
    original_url: str,
    narrative: str,
    correlation_status: str,
    blacklist_status: str,
    use_llm: bool = True,
    force_rescan: bool = False,
) -> Dict[str, Any]:
    """Execute the 4-node LangGraph investigation workflow and return the persisted assessment with agent_trace."""
    final_state = investigation_graph.invoke({
        "conn": conn,
        "indicator_id": indicator_id,
        "complaint_id": complaint_id,
        "ncrp_complaint_id": ncrp_complaint_id,
        "domain": domain,
        "original_url": original_url,
        "narrative": narrative,
        "correlation_status": correlation_status,
        "blacklist_status": blacklist_status,
        "use_llm": use_llm,
        "force_rescan": force_rescan,
        "agent_trace": [],
    })
    return final_state["assessment"]
