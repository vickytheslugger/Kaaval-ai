import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, TypedDict
from urllib.parse import urlparse

from langgraph.graph import END, START, StateGraph

from backend.app.agents.correlator import (
    check_typosquat,
    correlate_infrastructure_and_redirects,
)
from backend.app.agents.extractor import (
    detect_narrative_language,
    extract_indicators_with_metadata,
)
from backend.app.agents.platforms import is_non_correlatable_domain, is_social_platform_domain
from backend.app.agents.zone_b_client import fetch_zone_b_raw, save_zone_b_evidence
from backend.app.monitoring.domain_monitor import record_initial_monitoring_snapshot
from backend.app.scoring.payment_intel import extract_payment_intelligence
from backend.app.scoring.risk_engine import (
    classify_fraud_type_with_metadata,
    compute_correlation_signals,
    compute_overall_risk,
    evaluate_dual_risk,
    evaluate_dual_risk_in_memory,
    extract_narrative_fraud_context,
    is_trusted_official_domain,
    load_rules,
    score_complaint_risk,
    score_payment_risk,
)

logger = logging.getLogger("kaaval.workflow")

# Bounded loop & depth limits for autonomous conditional routing
MAX_EVIDENCE_RETRIES = 2
MAX_PAYMENT_ANALYSIS_PASSES = 1
MAX_RELATED_DOMAIN_DEPTH = 2
MAX_RELATED_DOMAINS_TOTAL = 2
MAX_GRAPH_ITERATIONS = 10
LOW_CONFIDENCE_THRESHOLD = 0.72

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


_PROGRESS_LOCK = threading.Lock()
_PROGRESS_CALLBACKS: Dict[str, Callable[[str, str, str, Dict[str, Any]], None]] = {}


def _emit_progress(
    state: Dict[str, Any],
    stage: str,
    status: str,
    message: str,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    run_id = state.get("progress_run_id")
    if not run_id:
        return
    with _PROGRESS_LOCK:
        cb = _PROGRESS_CALLBACKS.get(str(run_id))
    if cb:
        try:
            cb(stage, status, message, details or {})
        except Exception:
            pass


class InvestigationState(TypedDict, total=False):
    conn: Any
    progress_run_id: Optional[str]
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
    # Triage & confidence tracking
    triage: Dict[str, Any]
    confidence_score: float
    ai_uncertainty: str
    low_confidence_reasons: List[str]
    # Bounded conditional loop counters
    evidence_gather_attempts: int
    deep_payment_attempts: int
    related_domain_depth: int
    loop_iterations: int
    # Investigation artifacts
    zone_b: Dict[str, Any]
    payment_page_detected: bool
    deep_payment_result: Dict[str, Any]
    correlation_signals: Dict[str, Any]
    correlation_details: Dict[str, Any]
    related_domain_queue: List[Dict[str, Any]]
    visited_domains: List[str]
    related_domain_investigations: List[Dict[str, Any]]
    is_lookalike: bool
    assessment: Dict[str, Any]
    agent_trace: List[Dict[str, Any]]
    decision_log: List[Dict[str, Any]]
    errors: List[str]
    warnings: List[str]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _detect_language_hint(text: str) -> str:
    return detect_narrative_language(text)


def _norm_host(domain_or_url: Optional[str]) -> str:
    raw = str(domain_or_url or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        h = (urlparse(raw).hostname or "").lower()
    else:
        h = raw.split("/")[0].split("?")[0].split(":")[0].lower()
    return h.removeprefix("www.")


def _append_decision(
    decision_log: Optional[List[Dict[str, Any]]],
    *,
    edge: str,
    from_node: str,
    to_node: str,
    condition: str,
    reason: str,
    triggered: bool = True,
    attempt: Optional[int] = None,
    cap_limit: Optional[int] = None,
    details: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    entries = list(decision_log or [])
    entries.append({
        "seq": len(entries) + 1,
        "timestamp": _now_iso(),
        "edge": edge,
        "from_node": from_node,
        "to_node": to_node,
        "condition": condition,
        "triggered": triggered,
        "reason": reason,
        "attempt": attempt,
        "cap_limit": cap_limit,
        "details": details or {},
    })
    return entries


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


def _has_payment_page_signals(zb: Dict[str, Any], narrative: str = "") -> tuple[bool, List[str]]:
    """Detect whether a payment page, checkout surface, QR code, or payment URI/wallet was found."""
    elems = zb.get("detected_elements") or {}
    decoded_qrs = zb.get("decoded_qr_payloads") or elems.get("decoded_qr_payloads") or []
    visible_text = (zb.get("visible_text") or "").lower()
    final_url = (zb.get("final_url") or zb.get("original_url") or "").lower()
    reasons: List[str] = []

    if elems.get("payment_page"):
        reasons.append("payment_page_flag")
    if elems.get("payment_links"):
        reasons.append(f"{len(elems['payment_links'])}_payment_links")
    if decoded_qrs or elems.get("qr_images") or elems.get("upi_qr"):
        reasons.append("qr_payload_or_image")
    if any(elems.get(k) for k in ("upi_ids", "bank_accounts", "crypto_wallets")):
        reasons.append("extracted_payment_identifiers")
    if any(tok in final_url for tok in ("/pay", "/checkout", "/deposit", "/recharge", "/upi", "/billing")):
        reasons.append("payment_path_in_url")
    if any(tok in visible_text for tok in ("scan & pay", "upi://", "pay now", "usdt", "trc20", "ifsc")):
        reasons.append("payment_surface_keywords")

    return bool(reasons), reasons


def _assess_low_confidence(state: InvestigationState) -> tuple[bool, List[str], float]:
    """Evaluate capture & classification confidence to decide if GatherMoreEvidence should run."""
    zb = state.get("zone_b") or {}
    triage = state.get("triage") or {}
    conf = float(state.get("confidence_score", triage.get("preliminary_confidence", 0.75)))
    unc = str(state.get("ai_uncertainty") or triage.get("ai_uncertainty") or "medium").lower()
    reasons: List[str] = []

    if zb.get("ssrf_blocked") or zb.get("capture_failure_reason") == "DNS resolution failure":
        return False, [], conf

    if is_trusted_official_domain(state.get("domain")) and conf >= 0.90:
        return False, [], conf

    text_len = len((zb.get("visible_text") or "").strip())
    site_online = bool(zb.get("site_online"))
    elems = zb.get("detected_elements") or {}
    has_rich_dom = bool(elems.get("login_form") or elems.get("payment_page") or elems.get("suspicious_claims"))

    if conf < LOW_CONFIDENCE_THRESHOLD and (not site_online or text_len < 160 or not has_rich_dom):
        reasons.append(f"confidence={conf:.2f} < {LOW_CONFIDENCE_THRESHOLD}")
    if unc == "high" and not has_rich_dom:
        reasons.append("ai_uncertainty=high with thin DOM signals")
    if site_online and text_len < 80 and not has_rich_dom:
        reasons.append(f"thin_visible_text={text_len}_chars")
    if not site_online and zb.get("capture_failure_reason") in ("Timeout", "Access denied", "Page unavailable"):
        reasons.append(f"capture_failure={zb.get('capture_failure_reason')}")

    return bool(reasons), reasons, conf


_BENIGN_INFRA_HOSTS = (
    "google.com",
    "google.co.in",
    "googleapis.com",
    "gstatic.com",
    "doubleclick.net",
    "googlesyndication.com",
    "googletagmanager.com",
    "wikimedia.org",
    "wikipedia.org",
    "w3.org",
    "schema.org",
    "cloudflare.com",
    "apple.com",
    "microsoft.com",
    "iana.org",
    "example.com",
)


def _is_benign_infra_host(host: str) -> bool:
    h = _norm_host(host)
    return any(h == bh or h.endswith("." + bh) for bh in _BENIGN_INFRA_HOSTS)


def _discover_related_domains(
    primary_domain: str,
    zone_b: Dict[str, Any],
    infra_corr: Dict[str, Any],
    narrative: str,
    visited_domains: List[str],
    base_depth: int,
) -> List[Dict[str, Any]]:
    """Collect new, unvisited, non-platform, non-trusted suspect domains for bounded depth-limited follow-up."""
    p_low = _norm_host(primary_domain)
    visited = {_norm_host(d) for d in visited_domains if d}
    if p_low:
        visited.add(p_low)

    candidates: List[Dict[str, Any]] = []
    seen_cand = set()

    def add_cand(raw_dom_or_url: str, source: str) -> None:
        h = _norm_host(raw_dom_or_url)
        if not h or "." not in h or h in visited or h in seen_cand:
            return
        if is_non_correlatable_domain(h) or _is_benign_infra_host(h):
            return
        seen_cand.add(h)
        u = raw_dom_or_url.strip() if "://" in str(raw_dom_or_url or "") else f"https://{h}"
        candidates.append({
            "domain": h,
            "url": u,
            "source": source,
            "depth": base_depth + 1,
        })

    for u in list(zone_b.get("redirect_chain") or []) + ([zone_b.get("final_url")] if zone_b.get("final_url") else []):
        if u:
            add_cand(str(u), "redirect_chain")

    for d in infra_corr.get("redirect_related_domains") or []:
        add_cand(d, "redirect_correlation")
    for d in infra_corr.get("shared_ip_domains") or []:
        add_cand(d, "shared_hosting_ip")
    for d in infra_corr.get("shared_ssl_domains") or []:
        add_cand(d, "shared_ssl_cert")

    elems = zone_b.get("detected_elements") or {}
    for link in elems.get("payment_links") or []:
        if link:
            add_cand(str(link), "payment_link")

    if not is_trusted_official_domain(p_low):
        vis_items, _ = extract_indicators_with_metadata(zone_b.get("visible_text") or "", "", use_llm=False)
        for item in vis_items:
            if item.get("indicator_type") == "domain":
                add_cand(item["normalized_value"], "page_content_link")

    return candidates


def triage_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 1: Multilingual indicator extraction + preliminary triage confidence scoring (Ollama-offline safe)."""
    _emit_progress(state, "extraction", "running", f"Extracting indicators and detecting language for {state['domain']}...")
    narrative = state.get("narrative") or ""
    domain = state["domain"]
    use_llm = bool(state.get("use_llm", True))
    conn = state["conn"]
    complaint_id = state.get("complaint_id")
    warnings = list(state.get("warnings") or [])

    extracted_items, extract_meta = extract_indicators_with_metadata(narrative, "", use_llm=use_llm)
    if extract_meta.get("ai_fallback_used") or not use_llm:
        reason = extract_meta.get("ai_error") or ("disabled by operator" if not use_llm else "local Ollama unreachable")
        warnings.append(f"Ollama offline/disabled ({reason}) — deterministic extraction and rule-based scoring completed without invented LLM results.")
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

    lang_hint = extract_meta.get("language") or _detect_language_hint(narrative)
    narrative_ctx = extract_narrative_fraud_context(narrative)
    cls_meta = classify_fraud_type_with_metadata(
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
        has_corroborating_evidence=False,
        use_llm=use_llm,
    ) if "use_llm" in classify_fraud_type_with_metadata.__code__.co_varnames else classify_fraud_type_with_metadata(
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
        has_corroborating_evidence=False,
    )
    wt_pre = cls_meta["website_type"]
    ft_pre = cls_meta["fraud_type"]
    conf_pre = float(cls_meta["confidence"])

    trace = list(state.get("agent_trace") or [])
    trace.append({
        "step": 1,
        "agent": "TriageAgent",
        "status": "completed_with_fallback" if extract_meta.get("ai_fallback_used") else "completed",
        "timestamp": _now_iso(),
        "decision": (
            f"Triaged {lang_hint} complaint ({len(extracted_items)} indicator(s)); "
            f"narrative context='{narrative_ctx}', preliminary target verdict='{ft_pre}' "
            f"(confidence={conf_pre:.2f}, uncertainty={cls_meta['ai_uncertainty']})."
        ),
        "details": {
            "language": lang_hint,
            "indicators_extracted": len(extracted_items),
            "hallucinations_filtered": extract_meta.get("hallucinations_filtered", 0),
            "narrative_fraud_context": narrative_ctx,
            "preliminary_website_type": wt_pre,
            "preliminary_fraud_type": ft_pre,
            "preliminary_confidence": conf_pre,
            "ai_uncertainty": cls_meta["ai_uncertainty"],
            "ai_uncertainty_reason": cls_meta["ai_uncertainty_reason"],
            "ai_fallback_used": bool(extract_meta.get("ai_fallback_used") or cls_meta.get("ai_fallback_used")),
            "llm_enabled": use_llm,
        },
        "sub_actions": [],
    })

    dlog = _append_decision(
        state.get("decision_log"),
        edge="TriageAgent -> SandboxInvestigatorAgent",
        from_node="TriageAgent",
        to_node="SandboxInvestigatorAgent",
        condition="initial_triage_complete",
        reason=(
            f"Extracted {len(extracted_items)} indicator(s) ({lang_hint}); preliminary verdict '{ft_pre}' "
            f"with confidence={conf_pre:.2f} (ollama_fallback={bool(extract_meta.get('ai_fallback_used') or cls_meta.get('ai_fallback_used'))})."
        ),
    )

    _emit_progress(
        state,
        "extraction",
        "degraded" if (extract_meta.get("ai_fallback_used") or not use_llm) else "completed",
        f"Triaged {lang_hint} text ({len(extracted_items)} indicators; verdict='{ft_pre}', conf={conf_pre:.2f}).",
        {"language": lang_hint, "indicators_count": len(extracted_items)},
    )

    return {
        "triage": {
            "language": lang_hint,
            "indicators_count": len(extracted_items),
            "hallucinations_filtered": extract_meta.get("hallucinations_filtered", 0),
            "narrative_fraud_context": narrative_ctx,
            "preliminary_fraud_type": ft_pre,
            "preliminary_confidence": conf_pre,
            "ai_uncertainty": cls_meta["ai_uncertainty"],
            "ai_fallback_used": bool(extract_meta.get("ai_fallback_used") or cls_meta.get("ai_fallback_used")),
        },
        "confidence_score": conf_pre,
        "ai_uncertainty": cls_meta["ai_uncertainty"],
        "evidence_gather_attempts": 0,
        "deep_payment_attempts": 0,
        "related_domain_depth": 0,
        "loop_iterations": 0,
        "visited_domains": [_norm_host(domain)],
        "related_domain_queue": [],
        "related_domain_investigations": [],
        "deep_payment_result": {},
        "warnings": warnings,
        "agent_trace": trace,
        "decision_log": dlog,
    }


def sandbox_investigator_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 2: Zone B capture with autonomous Android Chrome en-IN mobile retry on 403/blank/cloaked desktop responses."""
    _emit_progress(state, "sandbox_capture", "running", f"Investigating {state['original_url']} inside isolated Zone B sandbox...")
    conn = state["conn"]
    domain = state["domain"]
    original_url = state["original_url"]
    indicator_id = state["indicator_id"]
    force_rescan = bool(state.get("force_rescan", False))
    warnings = list(state.get("warnings") or [])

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
    has_pay, pay_reasons = _has_payment_page_signals(persisted_zb, state.get("narrative") or "")

    if chosen_zb.get("transport_error"):
        warnings.append(
            f"Zone B sandbox or internet unreachable ({persisted_zb.get('capture_failure_reason') or 'connection error'}) — "
            "live browser/DNS/WHOIS data could not be collected and was not invented."
        )
    elif chosen_zb.get("ssrf_blocked"):
        warnings.append("Target URL blocked by Zone B SSRF protection (internal/private destinations never accessed).")
    elif not persisted_zb.get("site_online"):
        warnings.append(
            f"Target site did not load ({persisted_zb.get('capture_failure_reason') or 'unreachable'}) — "
            "HTTP/page content not invented and content rules excluded."
        )

    stage_stat = (
        "degraded"
        if (chosen_zb.get("transport_error") or chosen_zb.get("ssrf_blocked") or not persisted_zb.get("site_online"))
        else "completed"
    )
    _emit_progress(
        state,
        "sandbox_capture",
        stage_stat,
        (
            "Blocked by SSRF protection"
            if chosen_zb.get("ssrf_blocked")
            else (
                f"Capture unavailable ({persisted_zb.get('capture_failure_reason') or 'site dead/offline'}) — saved failed-access record cleanly."
                if not persisted_zb.get("site_online")
                else f"Captured live HTTP {persisted_zb.get('http_status')} page in Zone B sandbox."
            )
        ),
        {"http_status": persisted_zb.get("http_status"), "site_online": bool(persisted_zb.get("site_online"))},
    )

    # Update confidence using captured evidence signals
    conf = float(state.get("confidence_score", 0.7))
    elems = persisted_zb.get("detected_elements") or {}
    if persisted_zb.get("site_online") and (elems.get("login_form") or elems.get("suspicious_claims") or has_pay):
        conf = max(conf, 0.82)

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
            "payment_page_detected": has_pay,
            "payment_triggers": pay_reasons,
            "cache_hit": persisted_zb.get("cache_hit", False),
            "cache_ttl_remaining": persisted_zb.get("cache_ttl_remaining", 0),
            "evidence_id": persisted_zb.get("evidence_id"),
            "record_hash": persisted_zb.get("record_hash"),
        },
        "sub_actions": [],
    })

    dlog = list(state.get("decision_log") or [])
    candidate_state = {
        "zone_b": persisted_zb,
        "confidence_score": conf,
        "ai_uncertainty": state.get("ai_uncertainty"),
        "narrative": state.get("narrative"),
        "triage": state.get("triage"),
    }
    low_conf_now, _, conf_now = _assess_low_confidence(candidate_state)
    attempts_now = int(state.get("evidence_gather_attempts", 0))
    loops_now = int(state.get("loop_iterations", 0))
    if not low_conf_now or attempts_now >= MAX_EVIDENCE_RETRIES or loops_now >= MAX_GRAPH_ITERATIONS:
        next_target = "DeepPaymentAnalysis" if has_pay else "CorrelationAgent"
        dlog = _append_decision(
            dlog,
            edge=(
                "SandboxInvestigatorAgent -> DeepPaymentAnalysis (skip GatherMoreEvidence)"
                if has_pay
                else "SandboxInvestigatorAgent -> CorrelationAgent"
            ),
            from_node="SandboxInvestigatorAgent",
            to_node="GatherMoreEvidence" if has_pay else "CorrelationAgent",
            condition="confidence_sufficient",
            reason=f"Skipped extra evidence retry (confidence={conf_now:.2f}, cap={MAX_EVIDENCE_RETRIES}); proceeding to {next_target}.",
            triggered=False,
        )

    return {
        "zone_b": persisted_zb,
        "payment_page_detected": has_pay,
        "confidence_score": conf,
        "warnings": list(dict.fromkeys(warnings)),
        "agent_trace": trace,
        "decision_log": dlog,
    }


def route_after_sandbox(state: InvestigationState) -> str:
    """Conditional edge router after initial Zone B capture."""
    loops = int(state.get("loop_iterations", 0))
    if loops >= MAX_GRAPH_ITERATIONS:
        return "correlate"

    low_conf, reasons, conf = _assess_low_confidence(state)
    attempts = int(state.get("evidence_gather_attempts", 0))
    if low_conf and attempts < MAX_EVIDENCE_RETRIES:
        return "gather_more_evidence"

    if state.get("payment_page_detected") and int(state.get("deep_payment_attempts", 0)) < MAX_PAYMENT_ANALYSIS_PASSES:
        return "deep_payment"

    return "correlate"


def _ensure_related_domain_indicator(
    conn,
    complaint_id: Optional[str],
    fallback_indicator_id: str,
    rel_url: str,
    rel_dom: str,
) -> str:
    """Resolve or insert an indicators row for a discovered related domain under the parent complaint."""
    if not complaint_id or not rel_dom:
        return fallback_indicator_id
    norm_dom = _norm_host(rel_dom)
    if not norm_dom:
        return fallback_indicator_id
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id FROM indicators
                WHERE complaint_id = %s
                  AND indicator_type = 'domain'
                  AND LOWER(normalized_value) = LOWER(%s)
                LIMIT 1
                """,
                (complaint_id, norm_dom),
            )
            existing = cur.fetchone()
            if existing and isinstance(existing, dict) and existing.get("id"):
                return str(existing["id"])
            cur.execute(
                """
                INSERT INTO indicators (complaint_id, indicator_type, raw_value, normalized_value, correlation_status)
                VALUES (%s, 'domain', %s, %s, 'Correlated')
                ON CONFLICT (complaint_id, indicator_type, normalized_value)
                DO UPDATE SET last_seen = NOW()
                RETURNING id
                """,
                (complaint_id, rel_url or norm_dom, norm_dom),
            )
            inserted = cur.fetchone()
            if inserted and isinstance(inserted, dict) and inserted.get("id"):
                return str(inserted["id"])
    except Exception as exc:
        logger.debug("Fallback to parent indicator_id for related domain %s: %s", norm_dom, exc)
    return fallback_indicator_id


def _detect_new_probe_evidence(prev_zb: Dict[str, Any], probe_zb: Dict[str, Any]) -> tuple[bool, List[str]]:
    """Return True with signal names only when a supplemental retry uncovers concrete new evidence."""
    signals: List[str] = []
    if bool(probe_zb.get("site_online")) and not bool(prev_zb.get("site_online")):
        signals.append("site_now_online")
    prev_status = prev_zb.get("http_status")
    probe_status = probe_zb.get("http_status")
    if probe_status == 200 and prev_status in (403, 404, 406, 429, 500, 502, 503, None):
        signals.append(f"http_recovered_{prev_status}_to_200")

    prev_elems = prev_zb.get("detected_elements") or {}
    probe_elems = probe_zb.get("detected_elements") or {}
    for flag_key in ("login_form", "payment_page", "suspicious_claims", "upi_qr"):
        if bool(probe_elems.get(flag_key)) and not bool(prev_elems.get(flag_key)):
            signals.append(f"new_dom_{flag_key}")

    for list_key in ("upi_ids", "bank_accounts", "ifsc_codes", "crypto_wallets", "payment_links", "qr_images"):
        prev_vals = {str(x).lower() for x in (prev_elems.get(list_key) or [])}
        new_vals = [x for x in (probe_elems.get(list_key) or []) if str(x).lower() not in prev_vals]
        if new_vals:
            signals.append(f"new_{list_key}({len(new_vals)})")

    prev_qrs = {str(x) for x in (prev_zb.get("decoded_qr_payloads") or prev_elems.get("decoded_qr_payloads") or [])}
    probe_qrs = probe_zb.get("decoded_qr_payloads") or probe_elems.get("decoded_qr_payloads") or []
    if any(str(x) not in prev_qrs for x in probe_qrs):
        signals.append("new_decoded_qr")

    prev_intel = prev_zb.get("domain_intel") or {}
    probe_intel = probe_zb.get("domain_intel") or {}
    for intel_key in ("ip", "ssl_issuer", "domain_age_days", "registrar"):
        if probe_intel.get(intel_key) is not None and prev_intel.get(intel_key) is None:
            signals.append(f"new_intel_{intel_key}")

    if probe_zb.get("page_title") and not prev_zb.get("page_title") and bool(probe_zb.get("site_online")):
        signals.append("new_page_title")
    if probe_zb.get("final_url") and probe_zb.get("final_url") != prev_zb.get("final_url") and bool(probe_zb.get("site_online")):
        signals.append("new_final_url")

    return bool(signals), signals


def gather_more_evidence_node(state: InvestigationState) -> InvestigationState:
    """Conditional Node: Gathers supplemental evidence on low confidence / thin capture, capped by MAX_EVIDENCE_RETRIES.

    Only raises confidence when the retry uncovers concrete new evidence, based on classifier/risk signals
    (never on raw text length). When nothing new is found, leaves confidence unchanged and logs that fact.
    """
    _emit_progress(state, "conditional_checks", "running", f"Low confidence ({state.get('confidence_score', 0):.2f}) — probing for additional evidence...")
    conn = state["conn"]
    domain = state["domain"]
    original_url = state["original_url"]
    indicator_id = state["indicator_id"]
    zb = dict(state.get("zone_b") or {})
    attempts = int(state.get("evidence_gather_attempts", 0)) + 1
    loops = int(state.get("loop_iterations", 0)) + 1
    trace = list(state.get("agent_trace") or [])
    dlog = list(state.get("decision_log") or [])
    low_conf, low_reasons, prev_conf = _assess_low_confidence(state)

    probe_notes: List[str] = []
    new_evidence_found = False
    new_signals: List[str] = []
    best_zb = zb

    if not zb.get("ssrf_blocked"):
        # Pass 1 tries mobile viewport (if not already mobile), Pass 2 probes root URL fallback or deep path
        try_mobile = (attempts == 1) and not zb.get("mobile_emulation", False)
        probe_url = original_url
        if not try_mobile and "/" in urlparse(original_url).path.strip("/"):
            parsed = urlparse(original_url)
            probe_url = f"{parsed.scheme or 'https'}://{parsed.netloc or domain}/"

        probe_zb = fetch_zone_b_raw(domain, probe_url, mobile_emulation=try_mobile, force_rescan=True)
        new_evidence_found, new_signals = _detect_new_probe_evidence(zb, probe_zb)
        if probe_zb.get("ssrf_blocked"):
            probe_notes.append(f"Probe to {probe_url} blocked cleanly by Zone B SSRF guard")
            new_evidence_found = False
            new_signals = []
        elif new_evidence_found:
            best_zb = save_zone_b_evidence(
                conn,
                indicator_id,
                domain,
                probe_url,
                probe_zb,
                complaint_reference=state.get("ncrp_complaint_id"),
            )
            probe_notes.append(
                f"Supplemental capture found new evidence ({', '.join(new_signals)}) at {probe_url} (HTTP {best_zb.get('http_status')}, mobile={try_mobile})"
            )
        else:
            probe_notes.append(
                f"Supplemental probe checked {probe_url} (mobile={try_mobile}); HTTP={probe_zb.get('http_status')}, no new evidence found"
            )
    else:
        probe_notes.append("Skipped supplemental probe because target is SSRF-blocked")

    has_pay, pay_reasons = _has_payment_page_signals(best_zb, state.get("narrative") or "")
    new_conf = prev_conf
    new_uncertainty = str(state.get("ai_uncertainty") or "medium")

    if new_evidence_found:
        best_elems = best_zb.get("detected_elements") or {}
        best_intel = best_zb.get("domain_intel") or {}
        age = best_intel.get("domain_age_days")
        risk_eval = evaluate_dual_risk_in_memory(
            domain=domain,
            narrative=state.get("narrative") or "",
            correlation_status=state.get("correlation_status") or "New",
            blacklist_status=state.get("blacklist_status") or "Not Found",
            is_lookalike=bool(check_typosquat(domain).get("is_lookalike")),
            zone_b=best_zb,
            use_llm=bool(state.get("use_llm", True)),
        )
        cls_meta = classify_fraud_type_with_metadata(
            domain=domain,
            narrative=state.get("narrative") or "",
            page_title=best_zb.get("page_title") or "",
            visible_text=best_zb.get("visible_text") or "",
            is_benign=(state.get("correlation_status") == "Whitelisted or Benign"),
            is_established_clean=(is_trusted_official_domain(domain) or (age is not None and age >= 1095)),
            website_risk_pct=float(risk_eval.get("website_risk_pct", 0.0)),
            payment_risk_pct=float(risk_eval.get("payment_risk_pct", 0.0)),
            is_lookalike=bool(check_typosquat(domain).get("is_lookalike")),
            blacklist_status=state.get("blacklist_status") or "Not Found",
            has_corroborating_evidence=bool(
                risk_eval.get("triggered_rules_count", 0) > 0
                or best_elems.get("login_form")
                or best_elems.get("suspicious_claims")
                or has_pay
            ),
            use_llm=bool(state.get("use_llm", True)),
        )
        cls_conf = float(cls_meta.get("confidence", prev_conf))
        cls_unc = str(cls_meta.get("ai_uncertainty") or new_uncertainty)
        has_risk_signal = bool(
            risk_eval.get("triggered_rules_count", 0) > 0
            or best_elems.get("login_form")
            or best_elems.get("suspicious_claims")
            or has_pay
        )
        if cls_conf > prev_conf and (cls_unc != "high" or has_risk_signal):
            new_conf = cls_conf
            new_uncertainty = cls_unc
            probe_notes.append(
                f"Confidence raised from {prev_conf:.2f} to {new_conf:.2f} by classifier verdict '{cls_meta.get('fraud_type')}' and risk signals (rules_triggered={risk_eval.get('triggered_rules_count', 0)}, web={risk_eval.get('website_risk_pct', 0)}%, pay={risk_eval.get('payment_risk_pct', 0)}%)"
            )
        else:
            probe_notes.append(
                f"New capture did not strengthen classifier or risk signals (cls_conf={cls_conf:.2f}, rules_triggered={risk_eval.get('triggered_rules_count', 0)}); confidence kept unchanged at {prev_conf:.2f}"
            )
    else:
        probe_notes.append(f"Nothing new found; confidence kept unchanged at {prev_conf:.2f}")

    reason_txt = (
        f"Low confidence triggered supplemental evidence gather (attempt {attempts}/{MAX_EVIDENCE_RETRIES}: "
        + (", ".join(low_reasons) if low_reasons else "uncertain capture")
        + "). "
        + "; ".join(probe_notes)
    )

    dlog = _append_decision(
        dlog,
        edge="-> GatherMoreEvidence",
        from_node="SandboxInvestigatorAgent" if attempts == 1 else "GatherMoreEvidence",
        to_node="GatherMoreEvidence",
        condition="low_confidence",
        reason=reason_txt,
        triggered=True,
        attempt=attempts,
        cap_limit=MAX_EVIDENCE_RETRIES,
        details={
            "prev_confidence": prev_conf,
            "new_confidence": new_conf,
            "new_evidence_found": new_evidence_found,
            "new_evidence_signals": new_signals,
            "confidence_changed": new_conf != prev_conf,
            "notes": probe_notes,
        },
    )

    # Record into active stage trace while keeping 4 primary stages intact
    target_idx = 2 if len(trace) >= 3 else (len(trace) - 1 if trace else -1)
    if target_idx >= 0:
        subs = list(trace[target_idx].get("sub_actions") or [])
        subs.append({
            "action": "GatherMoreEvidence",
            "attempt": attempts,
            "cap_limit": MAX_EVIDENCE_RETRIES,
            "reason": reason_txt,
            "new_evidence_found": new_evidence_found,
            "prev_confidence": prev_conf,
            "new_confidence": new_conf,
        })
        trace[target_idx]["sub_actions"] = subs
        trace[target_idx]["decision"] = f"{trace[target_idx]['decision']} | [GatherMoreEvidence #{attempts}: conf {prev_conf:.2f}->{new_conf:.2f}]"

    return {
        "zone_b": best_zb,
        "payment_page_detected": has_pay,
        "confidence_score": new_conf,
        "ai_uncertainty": new_uncertainty,
        "evidence_gather_attempts": attempts,
        "loop_iterations": loops,
        "agent_trace": trace,
        "decision_log": dlog,
    }


def route_after_gather_evidence(state: InvestigationState) -> str:
    """Bounded router after GatherMoreEvidence prevents infinite evidence loops."""
    if len(state.get("agent_trace") or []) >= 3:
        # Called post-correlation -> go straight to LegalDraftingAgent
        return "legal_draft"

    loops = int(state.get("loop_iterations", 0))
    attempts = int(state.get("evidence_gather_attempts", 0))
    low_conf, _, _ = _assess_low_confidence(state)

    if low_conf and attempts < MAX_EVIDENCE_RETRIES and loops < MAX_GRAPH_ITERATIONS:
        return "gather_more_evidence"

    if state.get("payment_page_detected") and int(state.get("deep_payment_attempts", 0)) < MAX_PAYMENT_ANALYSIS_PASSES and loops < MAX_GRAPH_ITERATIONS:
        return "deep_payment"

    return "correlate"


def deep_payment_analysis_node(state: InvestigationState) -> InvestigationState:
    """Conditional Node: Runs deeper payment & QR analysis whenever a payment page/surface is detected."""
    _emit_progress(state, "conditional_checks", "running", f"Payment surface detected — extracting UPI, bank, crypto, and QR details for {state['domain']}...")
    domain = state["domain"]
    zb = dict(state.get("zone_b") or {})
    elems = dict(zb.get("detected_elements") or {})
    decoded_qrs = list(zb.get("decoded_qr_payloads") or elems.get("decoded_qr_payloads") or [])
    narrative = state.get("narrative") or ""
    deep_attempts = int(state.get("deep_payment_attempts", 0)) + 1
    loops = int(state.get("loop_iterations", 0)) + 1
    trace = list(state.get("agent_trace") or [])
    dlog = list(state.get("decision_log") or [])

    combined_pay_text = "\n".join(x for x in [zb.get("visible_text") or "", narrative] if x)
    deep_intel = extract_payment_intelligence(
        domain=domain,
        visible_text=combined_pay_text,
        elems=elems,
        decoded_qrs=decoded_qrs,
        original_url=zb.get("original_url") or state.get("original_url"),
        final_url=zb.get("final_url"),
        redirect_chain=zb.get("redirect_chain"),
    )

    ids = deep_intel.get("identifiers") or {}
    vpas = list(ids.get("upi_vpas") or [])
    cryptos = list(ids.get("crypto_addresses") or [])
    pay_links = list(ids.get("payment_links") or [])
    qrs = list(deep_intel.get("qr_classifications") or [])
    gw = deep_intel.get("gateway") or "Not Identified"
    gw_status = deep_intel.get("gateway_status") or "Requires Verification"

    # Persist enriched payment details inside zone_b state for downstream LegalDraftingAgent
    zb["payment_signals"] = deep_intel
    elems["deep_payment_analyzed"] = True
    elems["deep_gateway_status"] = gw_status
    if vpas:
        elems["upi_ids"] = list(dict.fromkeys(list(elems.get("upi_ids") or []) + vpas))
    if cryptos:
        elems["crypto_wallets"] = list(dict.fromkeys(list(elems.get("crypto_wallets") or []) + cryptos))
    zb["detected_elements"] = elems
    zb["deep_payment_analysis"] = {
        "performed": True,
        "attempt": deep_attempts,
        "gateway": gw,
        "gateway_status": gw_status,
        "upi_vpa_count": len(vpas),
        "crypto_count": len(cryptos),
        "payment_links_count": len(pay_links),
        "qr_count": len(qrs),
        "flagged_keywords": deep_intel.get("flagged_keywords") or [],
    }

    _, pay_triggers = _has_payment_page_signals(zb, narrative)
    reason_txt = (
        f"Payment page/surface detected ({', '.join(pay_triggers) or 'payment_elements'}); "
        f"deeper payment inspection identified gateway='{gw}' ({gw_status}), "
        f"VPAs={len(vpas)}, crypto={len(cryptos)}, links={len(pay_links)}, QRs={len(qrs)}."
    )
    dlog = _append_decision(
        dlog,
        edge="SandboxInvestigatorAgent -> DeepPaymentAnalysis",
        from_node="SandboxInvestigatorAgent",
        to_node="DeepPaymentAnalysis",
        condition="payment_page_found",
        reason=reason_txt,
        triggered=True,
        attempt=deep_attempts,
        cap_limit=MAX_PAYMENT_ANALYSIS_PASSES,
        details=zb["deep_payment_analysis"],
    )

    if len(trace) >= 2:
        subs = list(trace[1].get("sub_actions") or [])
        subs.append({
            "action": "DeepPaymentAnalysis",
            "attempt": deep_attempts,
            "cap_limit": MAX_PAYMENT_ANALYSIS_PASSES,
            "reason": reason_txt,
            "gateway": gw,
            "gateway_status": gw_status,
        })
        trace[1]["sub_actions"] = subs
        trace[1]["decision"] = f"{trace[1]['decision']} | [DeepPaymentAnalysis: gw={gw}, status={gw_status}]"

    return {
        "zone_b": zb,
        "deep_payment_attempts": deep_attempts,
        "deep_payment_result": zb["deep_payment_analysis"],
        "loop_iterations": loops,
        "agent_trace": trace,
        "decision_log": dlog,
    }


def correlation_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 3: Infrastructure correlation + discovery of new related suspect domains for bounded follow-up."""
    _emit_progress(state, "correlation", "running", f"Checking threat feeds and prior NCRP infrastructure correlation for {state['domain']}...")
    conn = state["conn"]
    domain = state["domain"]
    indicator_id = state["indicator_id"]
    zone_b = state["zone_b"]
    dom_intel = dict(zone_b.get("domain_intel") or {})
    dom_intel["_domain_name"] = domain
    warnings = list(state.get("warnings") or [])

    typosquat = check_typosquat(domain)
    corr_signals = compute_correlation_signals(conn, indicator_id, dom_intel)
    try:
        infra_corr = correlate_infrastructure_and_redirects(
            conn=conn,
            domain=domain,
            dom_intel=dom_intel,
            redirect_chain=zone_b.get("redirect_chain"),
            final_url=zone_b.get("final_url"),
        )
    except Exception as exc:
        logger.warning("Infrastructure correlation degraded for %s: %s", domain, exc)
        warnings.append(f"Infrastructure correlation degraded: {exc}")
        infra_corr = {}

    is_lookalike = bool(typosquat["is_lookalike"] or (infra_corr.get("domain_similarity") or {}).get("is_lookalike"))
    matched_brand = typosquat.get("matched_brand") or (infra_corr.get("domain_similarity") or {}).get("matched_brand")

    related_candidates = _discover_related_domains(
        primary_domain=domain,
        zone_b=zone_b,
        infra_corr=infra_corr,
        narrative=state.get("narrative") or "",
        visited_domains=list(state.get("visited_domains") or [domain]),
        base_depth=int(state.get("related_domain_depth", 0)),
    )

    trace = list(state.get("agent_trace") or [])
    trace.append({
        "step": 3,
        "agent": "CorrelationAgent",
        "status": "completed",
        "timestamp": _now_iso(),
        "decision": (
            f"Blacklist='{state.get('blacklist_status')}', lookalike={is_lookalike} "
            f"(type={typosquat.get('match_type')}), "
            f"shared_ip_domains={corr_signals['shared_ip_count']}, "
            f"shared_ns_domains={len(infra_corr.get('shared_nameserver_domains') or [])}, "
            f"shared_ssl_domains={len(infra_corr.get('shared_ssl_domains') or [])}, "
            f"redirect_domains={len(infra_corr.get('redirect_related_domains') or [])}, "
            f"linked_payment_complaints={corr_signals['linked_complaint_count']}, "
            f"discovered_related_domains={len(related_candidates)}."
        ),
        "details": {
            "correlation_status": state.get("correlation_status"),
            "blacklist_status": state.get("blacklist_status"),
            "is_lookalike": is_lookalike,
            "match_type": typosquat.get("match_type"),
            "matched_brand": matched_brand,
            "shared_ip_count": corr_signals["shared_ip_count"],
            "shared_nameserver_domains": infra_corr.get("shared_nameserver_domains") or [],
            "shared_ssl_domains": infra_corr.get("shared_ssl_domains") or [],
            "redirect_related_domains": infra_corr.get("redirect_related_domains") or [],
            "linked_complaint_count": corr_signals["linked_complaint_count"],
            "multi_upi_same_complaint": corr_signals["multi_upi_same_complaint"],
            "flagged_mule_links": corr_signals["flagged_mule_links"],
            "discovered_related_domains": [c["domain"] for c in related_candidates],
        },
        "sub_actions": [],
    })

    _emit_progress(
        state,
        "correlation",
        "completed",
        f"Threat status: {state.get('blacklist_status') or 'Not Found'}; related domains discovered: {len(related_candidates)}.",
        {"related_candidates": len(related_candidates)},
    )

    return {
        "is_lookalike": is_lookalike,
        "correlation_signals": corr_signals,
        "correlation_details": infra_corr,
        "related_domain_queue": related_candidates,
        "warnings": warnings,
        "agent_trace": trace,
    }


def route_after_correlation(state: InvestigationState) -> str:
    """Conditional edge router after CorrelationAgent with depth/loop caps."""
    loops = int(state.get("loop_iterations", 0))
    if loops >= MAX_GRAPH_ITERATIONS:
        return "legal_draft"

    queue = list(state.get("related_domain_queue") or [])
    visited = {_norm_host(d) for d in (state.get("visited_domains") or [])}
    pending = [c for c in queue if _norm_host(c.get("domain")) not in visited]
    depth = int(state.get("related_domain_depth", 0))
    done_count = len(state.get("related_domain_investigations") or [])

    if pending and depth < MAX_RELATED_DOMAIN_DEPTH and done_count < MAX_RELATED_DOMAINS_TOTAL:
        return "investigate_related"

    low_conf, _, _ = _assess_low_confidence(state)
    attempts = int(state.get("evidence_gather_attempts", 0))
    if low_conf and attempts < MAX_EVIDENCE_RETRIES:
        return "gather_more_evidence"

    return "legal_draft"


def investigate_related_domain_node(state: InvestigationState) -> InvestigationState:
    """Conditional Node: Bounded Zone B investigation of newly discovered related suspect domain."""
    _emit_progress(state, "conditional_checks", "running", "Following newly discovered related domain within depth cap...")
    queue = list(state.get("related_domain_queue") or [])
    visited = list(state.get("visited_domains") or [])
    visited_set = {_norm_host(d) for d in visited}
    investigated = list(state.get("related_domain_investigations") or [])
    trace = list(state.get("agent_trace") or [])
    dlog = list(state.get("decision_log") or [])
    loops = int(state.get("loop_iterations", 0)) + 1

    next_cand = None
    remaining: List[Dict[str, Any]] = []
    for item in queue:
        h = _norm_host(item.get("domain"))
        if next_cand is None and h and h not in visited_set:
            next_cand = item
            visited.append(h)
            visited_set.add(h)
        elif h and h not in visited_set:
            remaining.append(item)

    if next_cand is None:
        return {"related_domain_queue": remaining, "loop_iterations": loops}

    rel_dom = next_cand["domain"]
    rel_url = next_cand["url"]
    rel_depth = int(next_cand.get("depth", int(state.get("related_domain_depth", 0)) + 1))
    rel_source = next_cand.get("source", "correlation")

    rel_zb = fetch_zone_b_raw(rel_dom, rel_url, mobile_emulation=False, force_rescan=False)
    rel_indicator_id = _ensure_related_domain_indicator(
        conn=state["conn"],
        complaint_id=state.get("complaint_id"),
        fallback_indicator_id=state["indicator_id"],
        rel_url=rel_url,
        rel_dom=rel_dom,
    )
    persisted_rel = save_zone_b_evidence(
        conn=state["conn"],
        indicator_id=rel_indicator_id,
        domain=rel_dom,
        original_url=rel_url,
        zb=rel_zb,
        complaint_reference=state.get("ncrp_complaint_id"),
        evidence_source="sandboxed_playwright_related_domain",
    )
    capture_loaded = bool(persisted_rel.get("site_online")) and not bool(rel_zb.get("ssrf_blocked"))
    if capture_loaded:
        rel_typosquat = check_typosquat(rel_dom)
        rel_risk = evaluate_dual_risk_in_memory(
            domain=rel_dom,
            narrative=state.get("narrative") or "",
            correlation_status="Correlated",
            blacklist_status="Not Found",
            is_lookalike=bool(rel_typosquat.get("is_lookalike")),
            zone_b=persisted_rel,
            use_llm=bool(state.get("use_llm", True)),
        )
        rel_risk_level = rel_risk["risk_level"]
        rel_web_pct: Optional[float] = rel_risk["website_risk_pct"]
        rel_pay_pct: Optional[float] = rel_risk["payment_risk_pct"]
        rel_risk_assessed = True
    else:
        rel_risk_level = "Not assessed - capture failed"
        rel_web_pct = None
        rel_pay_pct = None
        rel_risk_assessed = False

    rel_summary = {
        "domain": rel_dom,
        "url": rel_url,
        "source": rel_source,
        "depth": rel_depth,
        "max_depth": MAX_RELATED_DOMAIN_DEPTH,
        "indicator_id": rel_indicator_id,
        "evidence_id": persisted_rel.get("evidence_id"),
        "record_hash": persisted_rel.get("record_hash"),
        "manifest_sha256": persisted_rel.get("manifest_sha256"),
        "site_online": bool(persisted_rel.get("site_online")),
        "http_status": persisted_rel.get("http_status"),
        "ssrf_blocked": bool(rel_zb.get("ssrf_blocked")),
        "capture_failure_reason": persisted_rel.get("capture_failure_reason"),
        "risk_assessed": rel_risk_assessed,
        "risk_level": rel_risk_level,
        "website_risk_pct": rel_web_pct,
        "payment_risk_pct": rel_pay_pct,
        "ip": (persisted_rel.get("domain_intel") or {}).get("ip"),
        "ssl_issuer": (persisted_rel.get("domain_intel") or {}).get("ssl_issuer"),
    }
    investigated.append(rel_summary)

    # Inspect next-hop domains; enqueue if depth/fan-out budget remains, otherwise record cap reason
    discovered_hops: List[Dict[str, Any]] = []
    for u in list(persisted_rel.get("redirect_chain") or []) + ([persisted_rel.get("final_url")] if persisted_rel.get("final_url") else []):
        nh = _norm_host(str(u))
        if nh and "." in nh and nh not in visited_set and not is_non_correlatable_domain(nh) and not _is_benign_infra_host(nh):
            if not any(h["domain"] == nh for h in discovered_hops):
                discovered_hops.append({"domain": nh, "url": str(u), "source": f"hop_from:{rel_dom}", "depth": rel_depth + 1})

    can_continue = rel_depth < MAX_RELATED_DOMAIN_DEPTH and len(investigated) < MAX_RELATED_DOMAINS_TOTAL and loops < MAX_GRAPH_ITERATIONS
    if can_continue:
        remaining.extend(discovered_hops)

    if rel_zb.get("ssrf_blocked"):
        outcome_txt = "SSRF blocked cleanly; Not assessed - capture failed"
    elif not capture_loaded:
        failure_note = persisted_rel.get("capture_failure_reason") or "capture failed"
        outcome_txt = f"Not assessed - capture failed ({failure_note})"
    else:
        outcome_txt = f"HTTP {rel_zb.get('http_status')}, risk={rel_risk_level} ({rel_web_pct}%/{rel_pay_pct}%)"

    reason_txt = (
        f"New related domain '{rel_dom}' (source={rel_source}) investigated at depth "
        f"{rel_depth}/{MAX_RELATED_DOMAIN_DEPTH}: {outcome_txt}"
    )
    dlog = _append_decision(
        dlog,
        edge="-> InvestigateRelatedDomain",
        from_node="CorrelationAgent" if len(investigated) == 1 else "InvestigateRelatedDomain",
        to_node="InvestigateRelatedDomain",
        condition="new_related_domain_found",
        reason=reason_txt,
        triggered=True,
        attempt=rel_depth,
        cap_limit=MAX_RELATED_DOMAIN_DEPTH,
        details=rel_summary,
    )

    capped_candidates = list(remaining) + ([] if can_continue else discovered_hops)
    if capped_candidates and not can_continue:
        skipped = list(dict.fromkeys(r["domain"] for r in capped_candidates))
        dlog = _append_decision(
            dlog,
            edge="InvestigateRelatedDomain -> LegalDraftingAgent",
            from_node="InvestigateRelatedDomain",
            to_node="LegalDraftingAgent",
            condition="depth_or_loop_cap_reached",
            reason=(
                f"Stopped related-domain expansion at depth {rel_depth}/{MAX_RELATED_DOMAIN_DEPTH} "
                f"(investigated {len(investigated)}/{MAX_RELATED_DOMAINS_TOTAL}); capped remaining: {', '.join(skipped)}."
            ),
            triggered=True,
            attempt=rel_depth,
            cap_limit=MAX_RELATED_DOMAIN_DEPTH,
            details={"skipped_domains": skipped},
        )

    if len(trace) >= 3:
        subs = list(trace[2].get("sub_actions") or [])
        subs.append({
            "action": "InvestigateRelatedDomain",
            "domain": rel_dom,
            "depth": rel_depth,
            "max_depth": MAX_RELATED_DOMAIN_DEPTH,
            "reason": reason_txt,
            "risk_level": rel_risk_level,
        })
        trace[2]["sub_actions"] = subs
        trace[2]["details"]["related_domains_investigated"] = [x["domain"] for x in investigated]
        trace[2]["decision"] = f"{trace[2]['decision']} | [RelatedDomain #{len(investigated)} @ depth {rel_depth}/{MAX_RELATED_DOMAIN_DEPTH}: {rel_dom} -> {rel_risk_level}]"

    return {
        "related_domain_queue": remaining,
        "visited_domains": visited,
        "related_domain_depth": rel_depth,
        "related_domain_investigations": investigated,
        "loop_iterations": loops,
        "agent_trace": trace,
        "decision_log": dlog,
    }


def route_after_related_domain(state: InvestigationState) -> str:
    """Enforce related-domain depth and fan-out caps after InvestigateRelatedDomain."""
    loops = int(state.get("loop_iterations", 0))
    depth = int(state.get("related_domain_depth", 0))
    done_count = len(state.get("related_domain_investigations") or [])
    visited = {_norm_host(d) for d in (state.get("visited_domains") or [])}
    pending = [c for c in (state.get("related_domain_queue") or []) if _norm_host(c.get("domain")) not in visited]

    if (
        pending
        and depth < MAX_RELATED_DOMAIN_DEPTH
        and done_count < MAX_RELATED_DOMAINS_TOTAL
        and loops < MAX_GRAPH_ITERATIONS
    ):
        return "investigate_related"
    return "legal_draft"


def legal_drafting_agent_node(state: InvestigationState) -> InvestigationState:
    """Node 4: Computes dual risk rationale, persists decision_log & agent_trace, and stages statutory drafts."""
    _emit_progress(state, "risk_and_evidence", "running", f"Scoring dual risk and hashing evidence vault record for {state['domain']}...")
    conn = state["conn"]
    trace = list(state.get("agent_trace") or [])
    dlog = list(state.get("decision_log") or [])
    related_inv = list(state.get("related_domain_investigations") or [])
    deep_pay = dict(state.get("deep_payment_result") or {})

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
        use_llm=bool(state.get("use_llm", True)),
    )

    dlog = _append_decision(
        dlog,
        edge="-> LegalDraftingAgent",
        from_node="CorrelationAgent" if not related_inv else "InvestigateRelatedDomain",
        to_node="LegalDraftingAgent",
        condition="ready_for_legal_staging",
        reason=(
            f"Evaluated Risk={assessment['risk_level']} (Web {assessment['website_risk_pct']}% | Pay {assessment['payment_risk_pct']}%); "
            f"evidence_retries={state.get('evidence_gather_attempts', 0)}/{MAX_EVIDENCE_RETRIES}, "
            f"deep_payment_passes={state.get('deep_payment_attempts', 0)}/{MAX_PAYMENT_ANALYSIS_PASSES}, "
            f"related_domains={len(related_inv)}/{MAX_RELATED_DOMAINS_TOTAL} (max_depth={MAX_RELATED_DOMAIN_DEPTH})."
        ),
        triggered=True,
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
            "overall_pct": (assessment.get("score_explanation") or {}).get("overall_pct"),
            "website_risk_pct": assessment["website_risk_pct"],
            "payment_risk_pct": assessment["payment_risk_pct"],
            "website_applicable_rules_count": assessment.get("website_applicable_rules_count"),
            "website_triggered_rules_count": assessment.get("website_triggered_rules_count"),
            "payment_applicable_rules_count": assessment.get("payment_applicable_rules_count"),
            "payment_triggered_rules_count": assessment.get("payment_triggered_rules_count"),
            "payment_gateway": assessment.get("payment_gateway"),
            "payment_gateway_status": assessment.get("payment_gateway_status"),
            "ai_fraud_type": assessment["ai_fraud_type"],
            "ai_confidence": assessment.get("ai_confidence"),
            "ai_uncertainty": assessment.get("ai_uncertainty"),
            "ai_fallback_used": assessment.get("ai_fallback_used"),
            "blacklist_only_match": assessment.get("blacklist_only_match"),
            "complaint_risk_pct": assessment.get("complaint_risk_pct", 0.0),
            "complaint_risk_level": assessment.get("complaint_risk_level", "Low"),
            "complaint_red_flags": assessment.get("complaint_red_flags") or [],
            "score_explanation": assessment.get("score_explanation") or {},
            "payment_labeled_indicators": (assessment.get("payment_intel") or {}).get("labeled_indicators") or [],
            "payment_indicators_by_source": (assessment.get("payment_intel") or {}).get("indicators_by_source") or {},
            "action_recommended": assessment["action_recommended"],
            "evidence_gather_attempts": state.get("evidence_gather_attempts", 0),
            "deep_payment_attempts": state.get("deep_payment_attempts", 0),
            "related_domains_investigated_count": len(related_inv),
            "related_domain_depth_reached": state.get("related_domain_depth", 0),
            "related_domain_investigations": related_inv,
            "deep_payment_analysis": deep_pay,
            "decision_log_count": len(dlog),
            "pending_human_approval": True,
            "drafts_ready": [
                "Sec 63(4)(c) BSA Certificate",
                "Sec 94 BNSS Notice (Records/KYC/CDR)",
                "Sec 106 BNSS Freeze Draft",
                "Sec 79(3)(b) Notice (awaiting Nodal Officer approval)",
            ],
        },
        "sub_actions": [],
    })

    # Attach full decision_log inside LegalDraftingAgent trace details too so legacy DB rows/mocks retain it
    trace[-1]["details"]["decision_log"] = dlog

    with conn.cursor() as cur:
        cur.execute(
            "UPDATE risk_assessments SET agent_trace = %s WHERE id = %s",
            (json.dumps(trace), assessment["assessment_id"]),
        )
        try:
            cur.execute(
                "UPDATE risk_assessments SET decision_log = %s WHERE id = %s",
                (json.dumps(dlog), assessment["assessment_id"]),
            )
        except Exception:
            pass

    initial_snapshot_id = record_initial_monitoring_snapshot(
        conn=conn,
        indicator_id=state["indicator_id"],
        domain=state["domain"],
        zone_b=state["zone_b"],
        blacklist_status=state.get("blacklist_status") or "Not Found",
    )

    assessment["agent_trace"] = trace
    assessment["decision_log"] = dlog
    assessment["related_domain_investigations"] = related_inv
    assessment["deep_payment_analysis"] = deep_pay
    assessment["initial_snapshot_id"] = initial_snapshot_id
    assessment["warnings"] = list(dict.fromkeys(state.get("warnings") or []))
    assessment["errors"] = list(state.get("errors") or [])
    assessment["ncrp_complaint_id"] = state.get("ncrp_complaint_id")
    assessment["cache_hit"] = bool((state.get("zone_b") or {}).get("cache_hit", False))
    assessment["cache_ttl_remaining"] = int((state.get("zone_b") or {}).get("cache_ttl_remaining", 0))
    _emit_progress(
        state,
        "risk_and_evidence",
        "completed",
        f"Completed {assessment['risk_level']} Risk (Web {assessment['website_risk_pct']}% | Pay {assessment['payment_risk_pct']}%) — evidence vaulted.",
        {"assessment_id": assessment.get("assessment_id"), "warnings": assessment["warnings"]},
    )
    return {"assessment": assessment, "agent_trace": trace, "decision_log": dlog}


def build_investigation_graph():
    graph = StateGraph(InvestigationState)
    graph.add_node("TriageAgent", triage_agent_node)
    graph.add_node("SandboxInvestigatorAgent", sandbox_investigator_agent_node)
    graph.add_node("GatherMoreEvidence", gather_more_evidence_node)
    graph.add_node("DeepPaymentAnalysis", deep_payment_analysis_node)
    graph.add_node("CorrelationAgent", correlation_agent_node)
    graph.add_node("InvestigateRelatedDomain", investigate_related_domain_node)
    graph.add_node("LegalDraftingAgent", legal_drafting_agent_node)

    graph.add_edge(START, "TriageAgent")
    graph.add_edge("TriageAgent", "SandboxInvestigatorAgent")
    graph.add_conditional_edges(
        "SandboxInvestigatorAgent",
        route_after_sandbox,
        {
            "gather_more_evidence": "GatherMoreEvidence",
            "deep_payment": "DeepPaymentAnalysis",
            "correlate": "CorrelationAgent",
        },
    )
    graph.add_conditional_edges(
        "GatherMoreEvidence",
        route_after_gather_evidence,
        {
            "gather_more_evidence": "GatherMoreEvidence",
            "deep_payment": "DeepPaymentAnalysis",
            "correlate": "CorrelationAgent",
            "legal_draft": "LegalDraftingAgent",
        },
    )
    graph.add_edge("DeepPaymentAnalysis", "CorrelationAgent")
    graph.add_conditional_edges(
        "CorrelationAgent",
        route_after_correlation,
        {
            "investigate_related": "InvestigateRelatedDomain",
            "gather_more_evidence": "GatherMoreEvidence",
            "legal_draft": "LegalDraftingAgent",
        },
    )
    graph.add_conditional_edges(
        "InvestigateRelatedDomain",
        route_after_related_domain,
        {
            "investigate_related": "InvestigateRelatedDomain",
            "legal_draft": "LegalDraftingAgent",
        },
    )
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
    progress_callback: Optional[Callable[[str, str, str, Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Execute the conditional LangGraph investigation workflow with capped loops and decision logging."""
    run_id: Optional[str] = None
    if progress_callback is not None:
        run_id = uuid.uuid4().hex
        with _PROGRESS_LOCK:
            _PROGRESS_CALLBACKS[run_id] = progress_callback
    try:
        final_state = investigation_graph.invoke(
            {
                "conn": conn,
                "progress_run_id": run_id,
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
                "decision_log": [],
            },
            config={"recursion_limit": 25},
        )
        return final_state["assessment"]
    finally:
        if run_id is not None:
            with _PROGRESS_LOCK:
                _PROGRESS_CALLBACKS.pop(run_id, None)


def run_complaint_only_investigation(
    conn,
    *,
    indicator_id: str,
    complaint_id: str,
    ncrp_complaint_id: str,
    indicator_type: str,
    target_value: str,
    narrative: str,
    correlation_status: str,
    blacklist_status: str = "Not Found",
    use_llm: bool = False,
    progress_callback: Optional[Callable[[str, str, str, Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Score and queue complaints that contain only phone, UPI, Telegram/social, bank, or crypto indicators."""
    if progress_callback:
        progress_callback(
            "sandbox_capture",
            "skipped",
            f"No scannable website in complaint; scoring {indicator_type} indicator ({target_value}) from complaint report.",
            {"non_website_case": True, "indicator_type": indicator_type},
        )
        progress_callback(
            "conditional_checks",
            "skipped",
            "No web domain branches needed for non-website complaint.",
            {"non_website_case": True},
        )
        progress_callback(
            "risk_and_evidence",
            "running",
            f"Scoring complaint & payment risk for {ncrp_complaint_id} ({target_value})...",
            {"non_website_case": True},
        )

    cfg = load_rules()
    thresholds = cfg["thresholds"]
    complaint_res = score_complaint_risk(narrative=narrative, payment_intel=None, rules=cfg, use_llm=use_llm)
    corr_sig = compute_correlation_signals(conn, indicator_id, {})
    pay_res = score_payment_risk(
        domain="",
        narrative=narrative,
        zone_b={"site_online": False, "detected_elements": {}, "decoded_qr_payloads": []},
        is_benign=(correlation_status == "Whitelisted or Benign"),
        is_established_clean=False,
        is_lookalike=False,
        blacklist_status=blacklist_status,
        corr_sig=corr_sig,
        rules=cfg,
    )
    overall_eval = compute_overall_risk(
        website_risk_pct=0.0,
        payment_risk_pct=pay_res["payment_risk_pct"],
        complaint_risk_pct=complaint_res["complaint_risk_pct"],
        blacklist_status=blacklist_status,
        web_confirmed_flags=[],
        pay_confirmed_flags=pay_res["confirmed_flags"],
        complaint_red_flags=complaint_res["complaint_red_flags"],
        is_benign=(correlation_status == "Whitelisted or Benign"),
        is_established_clean=False,
        is_lookalike=False,
        elems={},
        thresholds=thresholds,
    )
    risk_level = overall_eval["risk_level"]
    fraud_context = extract_narrative_fraud_context(narrative)
    llm_cat = complaint_res.get("ai_complaint_category")
    fraud_type = (
        fraud_context
        if fraud_context != "None detected"
        else (llm_cat if (llm_cat and llm_cat not in ("Suspicious website - category undetermined", "Benign/legitimate website")) else "Other cyber-fraud incident")
    )
    ai_website_type = f"No Website ({indicator_type}) — Non-Web Complaint"
    confidence = 0.85 if complaint_res["complaint_red_flags"] else 0.55
    action_rec = (
        "Monitor"
        if risk_level == "Low" and not complaint_res["complaint_red_flags"]
        else ("Notice" if risk_level in ("High", "Critical") and not overall_eval["blacklist_only_match"] else "Verify")
    )

    score_explanation = {
        "website_formula": "0.0% (no website/domain in complaint)",
        "payment_formula": f"{pay_res['confirmed_weight']:.1f} confirmed weight / {pay_res['applicable_weight']:.1f} applicable weight = {pay_res['payment_risk_pct']}%",
        "complaint_formula": complaint_res["complaint_score_breakdown"],
        "overall_pct": overall_eval["overall_pct"],
        "overall_formula": overall_eval["overall_formula"],
        "overall_reasons": overall_eval["overall_reasons"],
        "feed_corroborated": overall_eval["feed_corroborated"],
        "base_risk_level": risk_level,
        "final_risk_level": risk_level,
        "escalation_applied": False,
        "escalation_reason": None,
        "triggered_website_rules": [],
        "triggered_payment_rules": [
            {"rule_id": f["rule_id"], "label": f["label"], "weight": f["weight"], "status": f["finding_status"]}
            for f in pay_res["flags"]
        ],
    }

    dlog = _append_decision(
        [],
        edge="-> ComplaintOnlyTriage",
        from_node="TriageAgent",
        to_node="LegalDraftingAgent",
        condition="no_website_indicator_in_complaint",
        reason=(
            f"No web domain in complaint; evaluated {indicator_type} '{target_value}' using complaint & payment risk "
            f"(Complaint {complaint_res['complaint_risk_pct']}%, Payment {pay_res['payment_risk_pct']}% -> Overall {risk_level})."
        ),
        triggered=True,
    )
    pay_intel = pay_res["payment_intel"]
    trace = [
        {
            "step": 1,
            "agent": "TriageAgent",
            "status": "completed",
            "timestamp": _now_iso(),
            "decision": f"Non-web complaint triaged on {indicator_type}='{target_value}'; fraud context='{fraud_type}'.",
            "details": {"non_website_case": True, "indicator_type": indicator_type},
            "sub_actions": [],
        },
        {
            "step": 4,
            "agent": "LegalDraftingAgent",
            "status": "completed",
            "timestamp": _now_iso(),
            "decision": (
                f"Computed Overall Risk={risk_level} (Complaint {complaint_res['complaint_risk_pct']}% | "
                f"Payment {pay_res['payment_risk_pct']}%), Category='{fraud_type}', Action='{action_rec}'."
            ),
            "details": {
                "non_website_case": True,
                "indicator_type": indicator_type,
                "risk_level": risk_level,
                "overall_pct": overall_eval["overall_pct"],
                "website_risk_pct": 0.0,
                "payment_risk_pct": pay_res["payment_risk_pct"],
                "complaint_risk_pct": complaint_res["complaint_risk_pct"],
                "complaint_risk_level": complaint_res["complaint_risk_level"],
                "complaint_red_flags": complaint_res["complaint_red_flags"],
                "score_explanation": score_explanation,
                "payment_labeled_indicators": pay_intel.get("labeled_indicators") or [],
                "payment_indicators_by_source": pay_intel.get("indicators_by_source") or {},
                "action_recommended": action_rec,
                "ai_fraud_type": fraud_type,
                "ai_confidence": confidence,
                "ai_complaint_used": bool(complaint_res.get("ai_complaint_used")),
                "ai_fallback_used": not bool(complaint_res.get("ai_complaint_used")),
                "decision_log": dlog,
            },
            "sub_actions": [],
        },
    ]

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO risk_assessments (
                indicator_id, evidence_id, payment_modes, payment_gateway, gateway_domain,
                beneficiary_visible, anonymous_payment, suspicious_payment,
                illegal_gateway_indicator, payment_red_flags, payment_risk_pct,
                website_red_flags, applicable_criteria_count, weighted_risk_score,
                website_risk_pct, risk_level, ai_website_type, ai_fraud_type,
                ai_confidence, agent_trace, action_recommended
            )
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING id
            """,
            (
                indicator_id,
                None,
                pay_intel["modes"],
                pay_intel["gateway"],
                pay_intel["gateway_domain"],
                bool(pay_intel["beneficiary_visible"]),
                bool(pay_intel["has_crypto"] or pay_intel["gift_card"]),
                bool(pay_res["suspicious_payment"]),
                pay_res["illegal_gateway_indicator"],
                json.dumps(pay_res["flags"]),
                pay_res["payment_risk_pct"],
                json.dumps([]),
                pay_res["applicable_rules_count"],
                0.0,
                0.0,
                risk_level,
                ai_website_type,
                fraud_type,
                confidence,
                json.dumps(trace),
                action_rec,
            ),
        )
        assessment_id = str(cur.fetchone()["id"])
        trace[-1]["details"]["assessment_id"] = assessment_id
        cur.execute("UPDATE risk_assessments SET agent_trace = %s WHERE id = %s", (json.dumps(trace), assessment_id))

    if progress_callback:
        progress_callback(
            "risk_and_evidence",
            "completed",
            f"Completed {risk_level} Risk (Complaint {complaint_res['complaint_risk_pct']}% | Pay {pay_res['payment_risk_pct']}%) for non-web complaint {ncrp_complaint_id}.",
            {"assessment_id": assessment_id, "non_website_case": True},
        )

    return {
        "assessment_id": assessment_id,
        "domain": target_value,
        "indicator_type": indicator_type,
        "non_website_case": True,
        "ncrp_complaint_id": ncrp_complaint_id,
        "site_online": False,
        "capture_failure_reason": "No website/domain in complaint",
        "website_risk_pct": 0.0,
        "payment_risk_pct": pay_res["payment_risk_pct"],
        "complaint_risk_pct": complaint_res["complaint_risk_pct"],
        "complaint_risk_level": complaint_res["complaint_risk_level"],
        "complaint_red_flags": complaint_res["complaint_red_flags"],
        "score_explanation": score_explanation,
        "risk_level": risk_level,
        "ai_website_type": ai_website_type,
        "ai_fraud_type": fraud_type,
        "ai_confidence": confidence,
        "action_recommended": action_rec,
        "agent_trace": trace,
        "decision_log": dlog,
        "warnings": [],
        "cache_hit": False,
    }
