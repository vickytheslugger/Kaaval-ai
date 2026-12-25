import re
import textwrap
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pymupdf
from docx import Document

from backend.app.evidence.vault import CHAIN_OF_CUSTODY_DISCLAIMER
from backend.app.security import LEGAL_DIR

LEGAL_OUTPUT_DIR = LEGAL_DIR
LEGAL_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

DRAFT_STATUS_LABEL = "DRAFT FOR AUTHORISED LEGAL REVIEW"
DRAFT_LEGAL_BANNER = (
    "STATUS: DRAFT FOR AUTHORISED LEGAL REVIEW ONLY — NOT OFFICIALLY ISSUED. "
    "THIS SYSTEM DOES NOT AUTOMATICALLY SUBMIT NOTICES OR INITIATE BLOCKING ACTIONS."
)

JUSTIFICATION_TEMPLATES: Dict[str, str] = {
    "phishing": (
        "Technical verification confirms the resource deceives users into disclosing sensitive credentials, "
        "KYC records, OTPs, or banking/payment tokens through brand/institution impersonation, constituting "
        "cheating by personation and identity theft offences under Section 66C/66D of the IT Act, 2000 and Section 318/319 BNS, 2023."
    ),
    "investment": (
        "Technical and financial review indicates fraudulent inducement under fabricated trading, high-yield, or "
        "cryptocurrency investment schemes designed to siphon victim funds to mule accounts/VPAs, constituting "
        "cheating and criminal conspiracy offences under Section 66D IT Act, 2000 and Section 318 BNS, 2023."
    ),
    "impersonation": (
        "Verified indicators establish unlawful impersonation of law-enforcement, judicial, or government authorities "
        "('digital arrest' / fabricated summons coercion) to extort victim funds, attracting Section 66D IT Act, 2000 "
        "and Sections 204, 308, 318, and 319 BNS, 2023."
    ),
    "task_job": (
        "Verified indicators show deceptive part-time job, prepaid task, or fake merchant-rating solicitation "
        "structured to extract escalating deposits prior to blocking victim withdrawals under Section 66D IT Act, 2000 "
        "and Section 318 BNS, 2023."
    ),
    "ecommerce": (
        "Technical inspection confirms deceptive online storefront/marketplace activity accepting unrecoverable "
        "electronic payments without legitimate order fulfilment, constituting offences under Section 66D IT Act, 2000 "
        "and Section 318 BNS, 2023."
    ),
    "loan_extortion": (
        "Evidence establishes predatory unlicensed lending / morphed-media extortion or unauthorised contact-harvesting "
        "harassment, attracting Sections 66E/67 IT Act, 2000 and Sections 308/351 BNS, 2023."
    ),
    "sextortion": (
        "Evidence establishes cyber-enabled coercion, blackmail, and unlawful publication threats under Sections 66E/67 "
        "IT Act, 2000 and Section 308 BNS, 2023."
    ),
    "malware": (
        "Technical indicators establish distribution of malicious payloads/APKs intended to compromise victim devices, "
        "intercept SMS/OTP banking telemetry, and perform unauthorised fund transfers under Sections 43/66/66F IT Act, 2000."
    ),
    "default": (
        "Human-verified cyber patrolling and evidentiary analysis indicate the resource facilitates a cognizable "
        "cyber-enabled fraud offence under the Information Technology Act, 2000 and Bharatiya Nyaya Sanhita (BNS), 2023, "
        "warranting expeditious access disablement and forensic log preservation upon Nodal Officer review."
    ),
}


UNVERIFIED_CAPTURE_TEMPLATES: Dict[str, str] = {
    "phishing": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Based strictly on complaint-reported statements and offline case review, the incident involves "
        "suspected credential, KYC, OTP, or banking-token deception under Section 66C/66D of the IT Act, 2000 and Section 318/319 BNS, 2023."
    ),
    "investment": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Based strictly on complaint-reported statements and offline review, the matter involves suspected "
        "fraudulent trading, high-yield, or crypto inducement directing funds to reported accounts/VPAs under Section 66D IT Act, 2000 and Section 318 BNS, 2023."
    ),
    "impersonation": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Complaint-reported allegations describe unlawful impersonation of authorities to extort funds, "
        "attracting Section 66D IT Act, 2000 and Sections 204, 308, 318, and 319 BNS, 2023."
    ),
    "task_job": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Complaint-reported allegations indicate prepaid task or recruitment fraud extracting deposits before blocking withdrawals "
        "under Section 66D IT Act, 2000 and Section 318 BNS, 2023."
    ),
    "ecommerce": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Complaint-reported statements allege non-delivery after electronic payment, potentially constituting offences "
        "under Section 66D IT Act, 2000 and Section 318 BNS, 2023."
    ),
    "loan_extortion": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Complaint-reported allegations indicate unlicensed lending or harassment/extortion under Sections 66E/67 IT Act, 2000 and Sections 308/351 BNS, 2023."
    ),
    "sextortion": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Complaint-reported allegations indicate cyber coercion/blackmail under Sections 66E/67 IT Act, 2000 and Section 308 BNS, 2023."
    ),
    "malware": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Complaint-reported statements allege malicious app/APK distribution and unauthorised debits under Sections 43/66/66F IT Act, 2000."
    ),
    "default": (
        "The target webpage was not verified because live sandbox capture failed/was unavailable. "
        "Human review is based on complaint-reported facts and offline intelligence under the IT Act, 2000 and BNS, 2023; "
        "any action remains subject to corroboration and Nodal Officer approval."
    ),
}


def _is_page_capture_verified(record: dict) -> bool:
    """Return True only when Zone B actually captured a live webpage cleanly."""
    if str(record.get("indicator_type") or "domain").lower() not in ("domain", "url"):
        return False
    if record.get("capture_failure_reason"):
        return False
    if record.get("site_online") is False:
        return False
    status = record.get("http_status")
    if status is None:
        return False
    try:
        if int(status) >= 400:
            return False
    except (TypeError, ValueError):
        return False
    return bool(record.get("screenshot_sha256") or record.get("html_sha256") or record.get("site_online"))


def _extract_complaint_financial_details(record: dict) -> Dict[str, Any]:
    """Collect complaint-reported amounts lost, UPI IDs, bank accounts, and IFSCs for notices."""
    narrative = str(record.get("raw_narrative") or "")
    amounts: List[str] = []
    if record.get("reported_amount_lost"):
        amounts.append(str(record["reported_amount_lost"]).strip())
    for cur_sym, amt in re.findall(r"(?:^|[^\w])(rs\.?|inr|₹|ரூ\.?)\s*([\d,]+(?:\.\d{1,2})?)", narrative, re.IGNORECASE):
        amounts.append(f"{cur_sym.strip()} {amt}".strip())
    for amt, cur_sym in re.findall(r"\b([\d,]+(?:\.\d{1,2})?)\s*(usd|usdt)\b", narrative, re.IGNORECASE):
        amounts.append(f"{amt} {cur_sym.upper()}")
    # Deduplicate case-insensitively while preserving order
    seen_a = set()
    uniq_amounts = []
    for a in amounts:
        k = a.lower()
        if k not in seen_a:
            seen_a.add(k)
            uniq_amounts.append(a)

    pay_ids = (record.get("payment_intel") or {}).get("identifiers") or {}
    if not pay_ids and narrative:
        try:
            from backend.app.scoring.payment_intel import _extract_bank_accounts, _extract_crypto_addresses, _extract_vpas_from_text
            n_vpas, _ = _extract_vpas_from_text(narrative)
            n_banks, n_ifscs, _ = _extract_bank_accounts(narrative)
            n_cryptos, _ = _extract_crypto_addresses(narrative)
        except Exception:
            n_vpas, n_banks, n_ifscs, n_cryptos = [], [], [], []
    else:
        n_vpas, n_banks, n_ifscs, n_cryptos = [], [], [], []

    upis = list(dict.fromkeys([*(record.get("linked_upi_ids") or []), *(pay_ids.get("upi_vpas") or []), *n_vpas]))
    banks = list(dict.fromkeys([*(record.get("linked_bank_accounts") or []), *(pay_ids.get("bank_accounts") or []), *n_banks]))
    ifscs = list(dict.fromkeys([*(record.get("linked_ifsc_codes") or []), *(pay_ids.get("ifsc_codes") or []), *n_ifscs]))
    cryptos = list(dict.fromkeys([*(record.get("linked_crypto_wallets") or []), *(pay_ids.get("crypto_addresses") or []), *n_cryptos]))
    return {
        "amount_lost_text": ", ".join(uniq_amounts) if uniq_amounts else "Not specified in complaint",
        "upi_ids": upis,
        "bank_accounts": banks,
        "ifsc_codes": ifscs,
        "crypto_wallets": cryptos,
    }


def select_justification_template(category: Optional[str], *, page_captured_online: bool = True) -> Tuple[str, str]:
    """Select an evidence-appropriate statutory justification template without overclaiming failed captures."""
    cat = str(category or "").strip().lower()
    templates = JUSTIFICATION_TEMPLATES if page_captured_online else UNVERIFIED_CAPTURE_TEMPLATES
    if any(k in cat for k in ("phish", "credential", "kyc", "banking", "spoof")):
        return "phishing", templates["phishing"]
    if any(k in cat for k in ("invest", "trading", "crypto", "ponzi", "forex", "stock")):
        return "investment", templates["investment"]
    if any(k in cat for k in ("arrest", "impersonat", "cbi", "police", "customs", "fedex")):
        return "impersonation", templates["impersonation"]
    if any(k in cat for k in ("task", "job", "part-time", "work from home", "reward")):
        return "task_job", templates["task_job"]
    if any(k in cat for k in ("ecommerce", "e-commerce", "shopping", "marketplace", "store", "ticket")):
        return "ecommerce", templates["ecommerce"]
    if any(k in cat for k in ("loan", "credit app", "extort")):
        return "loan_extortion", templates["loan_extortion"]
    if any(k in cat for k in ("sextort", "blackmail", "morphed")):
        return "sextortion", templates["sextortion"]
    if any(k in cat for k in ("malware", "apk", "trojan", "spyware")):
        return "malware", templates["malware"]
    return "default", templates["default"]


def _safe_token(value: str, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", str(value or "").strip())
    cleaned = cleaned.strip("._-")
    return cleaned[:80] or fallback


def _safe_legal_out_path(
    prefix: str,
    domain: str,
    complaint_id: Optional[str] = None,
    ext: str = "docx",
) -> str:
    safe_domain = _safe_token(str(domain or "domain").replace(".", "_"), "domain")
    safe_ext = "pdf" if str(ext).lower() == "pdf" else "docx"
    if complaint_id:
        safe_comp = _safe_token(str(complaint_id), "case")
        filename = f"{prefix}_{safe_comp}_{safe_domain}.{safe_ext}"
    else:
        filename = f"{prefix}_{safe_domain}.{safe_ext}"
    resolved_dir = LEGAL_OUTPUT_DIR.resolve()
    target = (resolved_dir / filename).resolve()
    target.relative_to(resolved_dir)
    return str(target)


def _format_confirmed_flags(record: dict, *, page_captured_online: Optional[bool] = None) -> List[str]:
    """Summarize red flags cleanly, marking complaint-only or unverified-page claims honestly."""
    if page_captured_online is None:
        page_captured_online = _is_page_capture_verified(record)
    lines: List[str] = []
    for label, key in (("Web Flag", "website_red_flags"), ("Payment Flag", "payment_red_flags"), ("Complaint Flag", "complaint_red_flags")):
        flags = record.get(key) or []
        for f in flags:
            if not isinstance(f, dict):
                continue
            status = f.get("officer_confirmed")
            if status is False:
                continue
            fid = f.get("rule_id") or f.get("flag_id") or f.get("id") or "FLAG"
            desc = f.get("label") or f.get("criterion") or f.get("description") or f.get("title") or fid
            ev = f.get("evidence") or f.get("matched_evidence") or ""
            is_complaint_claim = key == "complaint_red_flags" or fid.startswith("CNT_") or fid.startswith("CMP_") or (not page_captured_online)
            if key == "complaint_red_flags" or not page_captured_online:
                source_tag = "COMPLAINT-REPORTED"
            elif status is True:
                source_tag = "OFFICER-CONFIRMED"
            else:
                source_tag = "DETECTED (PENDING FLAG-LEVEL TAG)"
            if is_complaint_claim and status is True and not page_captured_online:
                source_tag = "COMPLAINT-REPORTED / REVIEWED (PAGE NOT VERIFIED)"
            entry = f"[{source_tag}] {label} {fid}: {desc}"
            if ev:
                entry += f" | Evidence: {str(ev)[:160]}"
            lines.append(entry)
    return lines


def _render_sections_to_pdf(
    title: str,
    subtitle: str,
    banner: str,
    sections: List[Tuple[Optional[str], List[str]]],
    pdf_path: str,
) -> str:
    """Render structured statutory draft notice sections into a multi-page PDF via PyMuPDF."""
    pdf = pymupdf.open()
    page_w, page_h = 595.0, 842.0
    margin_x = 46.0
    max_y = page_h - 54.0

    def new_page() -> Tuple[Any, float]:
        pg = pdf.new_page(width=page_w, height=page_h)
        # Top draft header stripe on every page
        pg.draw_rect(pymupdf.Rect(margin_x, 22, page_w - margin_x, 38), color=(0.75, 0.25, 0.1), fill=(0.99, 0.94, 0.92), width=0.6)
        pg.insert_text((margin_x + 6, 33), DRAFT_STATUS_LABEL + " — NOT AUTO-SUBMITTED", fontsize=8.0, fontname="hebo", color=(0.65, 0.15, 0.05))
        return pg, 56.0

    page, y = new_page()

    def ensure_space(needed: float) -> None:
        nonlocal page, y
        if y + needed > max_y:
            page, y = new_page()

    def draw_wrapped(text: str, fontsize: float = 9.5, fontname: str = "helv", color=(0.1, 0.12, 0.16), indent: float = 0.0, width_chars: int = 90) -> None:
        nonlocal y
        wrapped = textwrap.wrap(str(text or ""), width=max(30, width_chars)) or [""]
        line_h = fontsize * 1.42
        for ln in wrapped:
            ensure_space(line_h + 2)
            page.insert_text((margin_x + indent, y), ln, fontsize=fontsize, fontname=fontname, color=color)
            y += line_h
        y += 3.0

    draw_wrapped(title, fontsize=12.5, fontname="hebo", color=(0.05, 0.15, 0.35), width_chars=70)
    if subtitle:
        draw_wrapped(subtitle, fontsize=9.8, fontname="hebo", color=(0.15, 0.2, 0.28), width_chars=82)
    draw_wrapped(banner, fontsize=8.5, fontname="hebo", color=(0.65, 0.15, 0.05), width_chars=92)
    y += 4.0

    for heading, paragraphs in sections:
        if heading:
            ensure_space(26.0)
            y += 4.0
            draw_wrapped(heading, fontsize=10.5, fontname="hebo", color=(0.06, 0.2, 0.42), width_chars=78)
        for p in paragraphs:
            draw_wrapped(p, fontsize=9.3, fontname="helv", color=(0.1, 0.12, 0.15), width_chars=92)

    total_pages = len(pdf)
    for idx in range(total_pages):
        pg = pdf[idx]
        pg.insert_text(
            (margin_x, page_h - 24),
            f"Kaaval-AI Statutory Draft Utility | {DRAFT_STATUS_LABEL} | Page {idx + 1} of {total_pages}",
            fontsize=7.8,
            fontname="helv",
            color=(0.45, 0.48, 0.54),
        )

    pdf.save(pdf_path)
    pdf.close()
    return pdf_path


def _write_docx_and_pdf(
    *,
    prefix: str,
    domain: str,
    complaint_id: Optional[str],
    title: str,
    subtitle: str,
    sections: List[Tuple[Optional[str], List[str]]],
    output_format: str = "docx",
) -> Tuple[str, str]:
    """Write both .docx and .pdf statutory draft documents and return (requested_path, pdf_path)."""
    docx_path = _safe_legal_out_path(prefix, domain, complaint_id=complaint_id, ext="docx")
    pdf_path = _safe_legal_out_path(prefix, domain, complaint_id=complaint_id, ext="pdf")

    doc = Document()
    doc.add_heading(title, level=1)
    if subtitle:
        doc.add_paragraph(subtitle)
    doc.add_paragraph(DRAFT_LEGAL_BANNER)

    for heading, paragraphs in sections:
        if heading:
            doc.add_heading(heading, level=2)
        for p in paragraphs:
            doc.add_paragraph(p)

    doc.save(docx_path)
    _render_sections_to_pdf(title, subtitle, DRAFT_LEGAL_BANNER, sections, pdf_path)
    return (pdf_path if str(output_format).lower() == "pdf" else docx_path), pdf_path


def generate_section_79_notice_bundle(record: dict) -> Dict[str, Any]:
    """Generate both DOCX and PDF drafts of a Section 79(3)(b) IT Act notice grounded strictly in verified evidence."""
    now_utc = datetime.now(timezone.utc)
    complaint_id = record.get("ncrp_complaint_id") or record.get("complaint_reference") or "NCRP-UNSPECIFIED"
    domain = record.get("domain") or "unknown.invalid"
    human_category = record.get("final_category") or record.get("officer_final_category") or record.get("ai_fraud_type") or "Cyber Fraud"
    ai_category = record.get("ai_fraud_type") or human_category
    page_captured_online = _is_page_capture_verified(record)
    template_key, justification_text = select_justification_template(human_category, page_captured_online=page_captured_online)
    fin = _extract_complaint_financial_details(record)

    verification_status = record.get("officer_verification_status") or "Confirmed"
    reviewer = record.get("verified_by") or "Authorised Reviewer"
    reviewed_at = record.get("verified_at") or "Recorded in audit log"
    approver = record.get("nodal_approved_by") or "Pending Nodal Officer Signature"
    approved_at = record.get("nodal_approved_at") or "Recorded upon approval"
    approval_status = record.get("nodal_approval_status") or "Approved"

    flag_lines = _format_confirmed_flags(record, page_captured_online=page_captured_online)
    attachments = record.get("evidence_attachments") or []
    attachment_refs = [
        f"• Attached Evidence: {a.get('filename') or a.get('title') or 'attachment'} "
        f"(SHA-256: {a.get('sha256') or 'N/A'}, Source: {a.get('evidence_source') or 'Analyst Upload'})"
        for a in attachments
        if isinstance(a, dict)
    ]

    capture_outcome_str = (
        f"HTTP {record.get('http_status')} — Page captured in isolated sandbox"
        if page_captured_online
        else f"Page was NOT verified (capture failed / unavailable: {record.get('capture_failure_reason') or 'No live webpage captured'}; claims from complaint are complaint-reported)"
    )
    overall_reason = (record.get("score_explanation") or {}).get("overall_formula")

    sections: List[Tuple[Optional[str], List[str]]] = [
        (
            None,
            [
                f"Draft Status: {DRAFT_STATUS_LABEL} (Requires physical/digital signature prior to dispatch; never auto-submitted)",
                f"Notice Ref (Draft): CCW/TN/S79/{complaint_id}/{now_utc.strftime('%Y%m%d')}",
                f"Complaint Reference: {complaint_id}",
                f"Generated At (UTC): {now_utc.strftime('%d-%m-%Y %H:%M UTC')}",
            ],
        ),
        (
            "1. Human-Verified Classification & Evidence-Bounded Justification",
            [
                f"• Human-Verified Fraud Classification: {human_category} (Verification Status: {verification_status})",
                f"• Initial AI Classification Baseline: {ai_category} (Confidence: {record.get('ai_confidence', 'N/A')})",
                f"• Webpage Verification Status: {capture_outcome_str}",
                f"• Justification Basis [{template_key}]: {justification_text}",
                (
                    f"Whereas complaint {complaint_id} was examined and reviewed as '{human_category}', actual knowledge "
                    f"is framed strictly on the verified records below as a DRAFT notice under Section 79(3)(b) "
                    f"of the Information Technology Act, 2000 for authorised legal review prior to any formal intermediary communication."
                ),
            ],
        ),
        (
            "2. Target Resource, Complaint Financial Details & Infrastructure",
            [
                f"• Target Identifier / Domain: {domain}",
                f"• Original Reported URL: {record.get('original_url') or 'N/A'}",
                f"• Final Redirected URL: {record.get('final_url') or 'N/A'}",
                f"• HTTP Status / Capture Outcome: {capture_outcome_str}",
                f"• Hosting IP / ASN / Provider: {record.get('hosting_ip') or 'Unknown'} / {record.get('asn') or record.get('hosting_provider') or 'Unknown'}",
                f"• Domain Registrar: {record.get('registrar') or 'Unknown'}",
                f"• Overall Risk Assessment: {record.get('risk_level') or 'N/A'}" + (f" ({record.get('overall_risk_pct')}%)" if record.get("overall_risk_pct") is not None else "") + f" — Website Risk: {record.get('website_risk_pct', 0)}% | Payment Risk: {record.get('payment_risk_pct', 0)}% | Complaint Risk: {record.get('complaint_risk_pct', 0)}%",
                *([f"• Risk Basis: {overall_reason}"] if overall_reason else []),
                f"• Complaint-Reported Amount Lost: {fin['amount_lost_text']}",
                f"• Complaint-Reported UPI ID(s): {', '.join(fin['upi_ids']) if fin['upi_ids'] else 'None recorded'}",
                f"• Complaint-Reported Bank Account(s): {', '.join(fin['bank_accounts']) if fin['bank_accounts'] else 'None recorded'}" + (f" (IFSC: {', '.join(fin['ifsc_codes'])})" if fin["ifsc_codes"] else ""),
                f"• Payment Modes / Gateway: {', '.join(record.get('payment_modes') or ['Not Identified'])} ({record.get('payment_gateway') or 'Not Identified'})",
            ],
        ),
        (
            "3. Supporting Evidence References & Cryptographic Manifest",
            [
                f"• Evidence Vault ID: {record.get('evidence_id') or 'N/A'} | Source: {record.get('evidence_source') or 'complaint_record' if not page_captured_online else 'sandboxed_playwright_zone_b'}",
                f"• Evidence Access Timestamp (UTC): {record.get('captured_at') or 'N/A'}",
                f"• Screenshot SHA-256: {record.get('screenshot_sha256') or 'N/A (Page not verified)'}",
                f"• HTML Snapshot SHA-256: {record.get('html_sha256') or 'N/A (Page not verified)'}",
                f"• Evidence Record Chain Hash: {record.get('record_hash') or 'N/A'}",
                f"• Deterministic Manifest SHA-256: {record.get('manifest_sha256') or 'N/A'}",
                *(flag_lines or ["• Red Flags / Allegations: Refer to complaint-reported details and assessment matrix."]),
                *attachment_refs,
                f"• Evidentiary Note: {CHAIN_OF_CUSTODY_DISCLAIMER}",
            ],
        ),
        (
            "4. Reviewer, Approver & Draft Governance Controls",
            [
                f"• Human Reviewer / Investigating Officer: {reviewer} (Reviewed At: {reviewed_at})",
                f"• Reviewer Remarks: {record.get('officer_remarks') or 'Verified during NCRP cyber patrolling.'}",
                f"• Nodal Approver (Authorised Officer): {approver} | Status: {approval_status} (Approved At: {approved_at})",
                f"• Nodal Approval Remarks: {record.get('nodal_remarks') or 'Approved for statutory legal drafting.'}",
                "• Statutory Direction (Draft): Upon authorised legal sign-off, direct the intermediary under Section 79(3)(b) IT Act, 2000 to disable access while preserving subscriber registration, IP access, and billing logs without alteration.",
                "• Safeguard Statement: This file is an unissued DRAFT for authorised legal review. No automated notice transmission or network blocking action has been initiated.",
            ],
        ),
    ]

    docx_path, pdf_path = _write_docx_and_pdf(
        prefix="Sec79_3b_Notice",
        domain=domain,
        complaint_id=complaint_id,
        title="OFFICE OF THE SUPERINTENDENT OF POLICE — CYBER CRIME WING",
        subtitle="DRAFT NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000",
        sections=sections,
        output_format="docx",
    )
    return {
        "docx_path": docx_path,
        "pdf_path": pdf_path,
        "draft_status": DRAFT_STATUS_LABEL,
        "justification_template_key": template_key,
        "auto_submitted": False,
        "auto_blocking_initiated": False,
    }


def generate_section_79_notice(record: dict, output_format: str = "docx") -> str:
    """Generate a Section 79(3)(b) draft notice (writing both DOCX and PDF) and return the requested path."""
    bundle = generate_section_79_notice_bundle(record)
    if str(output_format).lower() == "pdf":
        return bundle["pdf_path"]
    return bundle["docx_path"]


def generate_section_63_bsa_certificate(record: dict, output_format: str = "docx") -> str:
    complaint_id = record.get("ncrp_complaint_id") or record.get("complaint_reference") or "NCRP-UNSPECIFIED"
    domain = record.get("domain") or "unknown.invalid"
    page_captured_online = _is_page_capture_verified(record)
    fin = _extract_complaint_financial_details(record)
    capture_note = (
        f"HTTP {record.get('http_status')} — Webpage captured cleanly"
        if page_captured_online
        else f"Page was NOT verified (capture failed / unavailable: {record.get('capture_failure_reason') or 'No live webpage captured'}; only local complaint records and failure telemetry are certified)"
    )
    sections: List[Tuple[Optional[str], List[str]]] = [
        (
            "PART A — DECLARATION BY OFFICER IN CHARGE OF WORKSTATION",
            [
                (
                    f"I, {record.get('verified_by') or 'Authorised Cyber Patrolling Officer'}, Cyber Crime Wing, do hereby certify "
                    f"that the electronic record(s) described below were produced from the local Kaaval-AI Investigation "
                    f"Workstation (Workstation ID: CCW-TN-NODE-01) during the regular course of lawful cyber patrolling."
                ),
                f"• Draft Status: {DRAFT_STATUS_LABEL}",
                f"• Case / Complaint Reference: {complaint_id}",
                f"• Target URL / Domain: {record.get('original_url') or 'N/A'} ({domain})",
                f"• Final Redirected URL: {record.get('final_url') or 'N/A'}",
                f"• Capture Verification Status: {capture_note}",
                f"• Capture Timestamp (UTC): {record.get('captured_at') or 'N/A'}",
                f"• Evidence Source: {record.get('evidence_source') or ('sandboxed_playwright_zone_b' if page_captured_online else 'complaint_record')}",
                f"• Complaint-Reported Amount Lost: {fin['amount_lost_text']}",
                f"• Complaint-Reported UPI ID(s): {', '.join(fin['upi_ids']) if fin['upi_ids'] else 'None recorded'}",
                f"• Complaint-Reported Bank Account(s): {', '.join(fin['bank_accounts']) if fin['bank_accounts'] else 'None recorded'}",
                "• Device Condition: The computer workstation and isolated sandbox container were operating properly at all material times.",
                "Signature of Officer in Charge: ______________________",
            ],
        ),
        (
            "PART B — TECHNICAL & CRYPTOGRAPHIC INTEGRITY VERIFICATION",
            [
                "The following SHA-256 cryptographic hashes were generated at passive evidence capture and chained in the append-only Evidence Vault:",
                f"• Screenshot SHA-256 Hash: {record.get('screenshot_sha256') or 'N/A (Site Offline)'}",
                f"• HTML Source SHA-256 Hash: {record.get('html_sha256') or 'N/A (Site Offline)'}",
                f"• Chained Vault Record Hash: {record.get('record_hash') or 'N/A'}",
                f"• Previous Vault Chain Hash: {record.get('prev_record_hash') or 'N/A'}",
                f"• Deterministic Manifest SHA-256: {record.get('manifest_sha256') or 'N/A'}",
                f"• Integrity Scope Caveat: {CHAIN_OF_CUSTODY_DISCLAIMER}",
                "Signature of Technical / Forensic Analyst: ______________________",
            ],
        ),
    ]
    out_path, _ = _write_docx_and_pdf(
        prefix="Sec63_BSA_Certificate",
        domain=domain,
        complaint_id=complaint_id,
        title="CERTIFICATE UNDER SECTION 63(4)(c) OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023",
        subtitle="(As prescribed in the Schedule to the Bharatiya Sakshya Adhiniyam, 2023 — Draft for Legal Sign-Off)",
        sections=sections,
        output_format=output_format,
    )
    return out_path


def generate_bnss_freeze_draft(record: dict, output_format: str = "docx") -> str:
    complaint_id = record.get("ncrp_complaint_id") or record.get("complaint_reference") or "NCRP-UNSPECIFIED"
    domain = record.get("domain") or "unknown.invalid"
    page_captured_online = _is_page_capture_verified(record)
    fin = _extract_complaint_financial_details(record)
    cap_msg = (
        f"Verified HTTP {record.get('http_status')}"
        if page_captured_online
        else f"Page was NOT verified ({record.get('capture_failure_reason') or 'No live webpage captured'}; financial claims are complaint-reported)"
    )
    sections: List[Tuple[Optional[str], List[str]]] = [
        (
            "1. Statutory Context & Non-Auto-Execution Notice",
            [
                f"Draft Status: {DRAFT_STATUS_LABEL}",
                "Reference: Investigation under Sections 106 / 107 of the Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023 (Subject to Legal Validation)",
                f"Complaint Reference: {complaint_id} | Target Identifier: {domain}",
                f"Page Verification Status: {cap_msg}",
                (
                    "Note: This draft is generated strictly as an investigative aid following "
                    "NCRP complaint review and Nodal Officer approval; it requires formal legal validation and Magistrate/Authorised Officer approval prior to dispatch."
                ),
            ],
        ),
        (
            "2. Complaint Financial Details, Payment & Verification Summary",
            [
                f"• Overall Risk Level: {record.get('risk_level') or 'N/A'} (Website: {record.get('website_risk_pct', 0)}% | Payment: {record.get('payment_risk_pct', 0)}% | Complaint: {record.get('complaint_risk_pct', 0)}%)",
                f"• Complaint-Reported Amount Lost: {fin['amount_lost_text']}",
                f"• Complaint-Reported UPI ID(s): {', '.join(fin['upi_ids']) if fin['upi_ids'] else 'None recorded'}",
                f"• Complaint-Reported Bank Account(s): {', '.join(fin['bank_accounts']) if fin['bank_accounts'] else 'None recorded'}" + (f" (IFSC: {', '.join(fin['ifsc_codes'])})" if fin["ifsc_codes"] else ""),
                f"• Identified Payment Modes: {', '.join(record.get('payment_modes') or ['Not Identified'])}",
                f"• Payment Risk Score: {record.get('payment_risk_pct', 0)}%",
                f"• Human-Verified Category: {record.get('final_category') or record.get('ai_fraud_type') or 'Under Review'}",
                f"• Reviewer: {record.get('verified_by') or 'N/A'} | Nodal Approver: {record.get('nodal_approved_by') or 'N/A'}",
                f"• Officer Remarks: {record.get('officer_remarks') or 'Complaint-reported fraud transfer under NCRP investigation.'}",
                "Authorised Investigating Officer: ______________________",
            ],
        ),
    ]
    out_path, _ = _write_docx_and_pdf(
        prefix="BNSS_Freeze_Draft",
        domain=domain,
        complaint_id=complaint_id,
        title="SECTION 106 BNSS, 2023 — DRAFT REQUEST FOR ACCOUNT DEBIT FREEZE / LIEN MARKING",
        subtitle="Cyber Crime Wing — Authorised Legal Review Draft",
        sections=sections,
        output_format=output_format,
    )
    return out_path


def generate_section_94_bnss_notice(record: dict, output_format: str = "docx") -> str:
    """Generate a Section 94 BNSS 2023 Notice draft (DOCX + PDF) for Production of Records."""
    now_utc = datetime.now(timezone.utc)
    complaint_id = record.get("ncrp_complaint_id") or record.get("complaint_reference") or "NCRP-UNSPECIFIED"
    domain = record.get("domain") or "unknown.invalid"
    human_category = record.get("final_category") or record.get("officer_final_category") or record.get("ai_fraud_type") or "Cyber Fraud"
    page_captured_online = _is_page_capture_verified(record)
    fin = _extract_complaint_financial_details(record)
    cap_msg = (
        f"Verified HTTP {record.get('http_status')}"
        if page_captured_online
        else f"Page was NOT verified ({record.get('capture_failure_reason') or 'No live webpage captured'}; claims below reflect complaint-reported details)"
    )

    case_lines = [
        f"Draft Status: {DRAFT_STATUS_LABEL}",
        f"Notice Ref: CCW/TN/S94/{complaint_id}/{now_utc.strftime('%Y%m%d')}",
        f"Date (UTC): {now_utc.strftime('%d-%m-%Y %H:%M UTC')}",
        f"Page Verification Status: {cap_msg}",
        (
            f"Whereas an investigation is being conducted in connection with NCRP Cyber Crime Complaint ({complaint_id}) "
            f"concerning verified classification '{human_category}' (Overall Risk Level: {record.get('risk_level') or 'N/A'} | "
            f"Web Risk: {record.get('website_risk_pct', 0)}% | Payment Risk: {record.get('payment_risk_pct', 0)}% | Complaint Risk: {record.get('complaint_risk_pct', 0)}%), "
            f"production of the electronic records below is drafted under Section 94 BNSS, 2023."
        ),
        f"• Target Domain / Original URL: {domain} ({record.get('original_url') or 'N/A'})",
        f"• Final Redirected URL: {record.get('final_url') or 'N/A'}",
        f"• Hosting IP / Registrar / ASN: {record.get('hosting_ip') or 'Unknown'} / {record.get('registrar') or 'Unknown'} / {record.get('asn') or record.get('hosting_provider') or 'Unknown'}",
        f"• Complaint-Reported Amount Lost: {fin['amount_lost_text']}",
        f"• Complaint-Reported UPI ID(s) / VPAs: {', '.join(fin['upi_ids']) if fin['upi_ids'] else 'None recorded'}",
        f"• Complaint-Reported Bank Account(s): {', '.join(fin['bank_accounts']) if fin['bank_accounts'] else 'None recorded'}" + (f" (IFSC: {', '.join(fin['ifsc_codes'])})" if fin["ifsc_codes"] else ""),
        f"• Payment Modes / Gateway: {', '.join(record.get('payment_modes') or ['Not Identified'])} ({record.get('payment_gateway') or 'Not Identified'})",
    ]
    if record.get("linked_phones"):
        case_lines.append(f"• Linked Mobile Number(s): {', '.join(record['linked_phones'])}")
    if record.get("linked_emails"):
        case_lines.append(f"• Linked Email(s): {', '.join(record['linked_emails'])}")
    case_lines.append(f"• Evidence Vault Chain Hash: {record.get('record_hash') or 'N/A'} | Manifest SHA-256: {record.get('manifest_sha256') or 'N/A'}")

    sections: List[Tuple[Optional[str], List[str]]] = [
        ("1. Case & Technical Reference", case_lines),
        (
            "2. Schedule of Records Required to be Produced (Sec 94 BNSS, 2023)",
            [
                "The Nodal Officer / Authorised Representative of the concerned Intermediary, Bank, Payment Aggregator, Domain Registrar, or Telecom Service Provider is directed upon authorised issuance to furnish certified copies within 48 hours:",
                "A. KYC & Subscriber Onboarding Records: AOF, verified OVD/PAN, onboarding selfie/video-KYC, registered phone/email, merchant profile.",
                "B. Complete Bank / Wallet / Payment Gateway Statements: Full statement with UTR/RRN references, remitter & beneficiary VPA/accounts, IFSC codes, and settlement bank details.",
                "C. IP Access, Login & Device Telemetry Logs: Source IP/port/UTC timestamps for registration, logins, transactions, User-Agent, and Device ID/IMEI logs.",
                "D. Telecom CDR, SDR, CAF & Cell-ID Tower Logs for linked mobile number(s).",
                "E. Domain Registration & DNS Audit Trail: Registrant billing details, payment instrument, nameserver edits, and control-panel access logs.",
            ],
        ),
        (
            "3. Statutory Compliance, Approval Metadata & Confidentiality",
            [
                "Note: Draft strictly for production and preservation of investigative records under Section 94 BNSS, 2023 (distinct from debit freeze/lien under Section 106 BNSS, 2023). Treat strictly confidential.",
                f"Investigating Reviewer: {record.get('verified_by') or 'Investigating Officer'} | Nodal Approver: {record.get('nodal_approved_by') or 'N/A'}",
                f"Investigating Officer Remarks: {record.get('officer_remarks') or 'Verified during NCRP cyber patrolling.'}",
                "Official Seal / Signature: ______________________",
            ],
        ),
    ]

    out_path, _ = _write_docx_and_pdf(
        prefix="Sec94_BNSS_Notice",
        domain=domain,
        complaint_id=complaint_id,
        title="OFFICE OF THE SUPERINTENDENT OF POLICE — CYBER CRIME WING",
        subtitle="DRAFT NOTICE / SUMMONS UNDER SECTION 94 OF THE BHARATIYA NAGARIK SURAKSHA SANHITA (BNSS), 2023",
        sections=sections,
        output_format=output_format,
    )
    return out_path
