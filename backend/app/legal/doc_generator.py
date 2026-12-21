import os
from datetime import datetime, timezone
from docx import Document

os.makedirs("templates/generated", exist_ok=True)

def generate_section_79_notice(record: dict) -> str:
    doc = Document()
    doc.add_heading("OFFICE OF THE SUPERINTENDENT OF POLICE — CYBER CRIME WING", level=1)
    doc.add_paragraph("NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000")
    doc.add_paragraph(f"Notice Ref: CCW/TN/{record['ncrp_complaint_id']}/{datetime.now(timezone.utc).strftime('%Y%m%d')}")
    doc.add_paragraph(f"Date: {datetime.now(timezone.utc).strftime('%d-%m-%Y %H:%M UTC')}")

    doc.add_heading("1. Notification of Unlawful Digital Resource", level=2)
    doc.add_paragraph(
        f"Whereas an official complaint ({record['ncrp_complaint_id']}) has been registered on the National Cyber Crime "
        f"Reporting Portal (NCRP), and upon technical verification by an authorised Cyber Patrolling Officer, the following "
        f"online resource has been found to be used for committing a cognizable offence ({record['final_category']}):"
    )
    doc.add_paragraph(f"• Target Domain / URL: {record['domain']} ({record['original_url']})")
    doc.add_paragraph(f"• Final Redirected URL: {record.get('final_url') or 'N/A'}")
    doc.add_paragraph(f"• Hosting IP / Registrar: {record.get('hosting_ip') or 'Unknown'} / {record.get('registrar') or 'Unknown'}")
    doc.add_paragraph(f"• Verified Risk Assessment: {record['risk_level']} (Website Risk: {record['website_risk_pct']}% | Payment Risk: {record['payment_risk_pct']}%)")

    doc.add_heading("2. Statutory Direction & Evidence Preservation", level=2)
    doc.add_paragraph(
        "You are hereby notified with actual knowledge under Section 79(3)(b) of the Information Technology Act, 2000 "
        "to expeditiously remove or disable access to the aforesaid unlawful resource, while strictly preserving all "
        "subscriber registration logs, IP access logs, and payment records without vitiating digital evidence."
    )
    doc.add_paragraph(f"Officer Remarks: {record.get('officer_remarks') or 'Verified during daily NCRP cyber patrolling.'}")
    doc.add_paragraph(f"\nAuthorised Signatory: {record.get('verified_by') or 'Cyber Patrolling Officer'}\nCyber Crime Wing, Tamil Nadu Police")

    out_path = f"templates/generated/Sec79_3b_Notice_{record['domain'].replace('.', '_')}.docx"
    doc.save(out_path)
    return out_path

def generate_section_63_bsa_certificate(record: dict) -> str:
    doc = Document()
    doc.add_heading("CERTIFICATE UNDER SECTION 63(4)(c) OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023", level=1)
    doc.add_paragraph("(As prescribed in the Schedule to the Bharatiya Sakshya Adhiniyam, 2023)")

    doc.add_heading("PART A — DECLARATION BY OFFICER IN CHARGE OF WORKSTATION", level=2)
    doc.add_paragraph(
        f"I, {record.get('verified_by') or 'Authorised Cyber Patrolling Officer'}, Cyber Crime Wing, do hereby certify "
        f"that the electronic record(s) described below were captured and produced from the local Kaaval-AI Investigation "
        f"Workstation (Workstation ID: CCW-TN-NODE-01) during the regular course of lawful cyber patrolling."
    )
    doc.add_paragraph(f"• Case Reference: {record['ncrp_complaint_id']}")
    doc.add_paragraph(f"• Target URL / Domain: {record['original_url']} ({record['domain']})")
    doc.add_paragraph(f"• Capture Timestamp (UTC): {record.get('captured_at')}")
    doc.add_paragraph(f"• Capture Status / HTTP Code: {record.get('http_status') or record.get('capture_failure_reason')}")
    doc.add_paragraph("• Device Condition: The computer workstation and isolated sandbox container were operating properly at all material times.")
    doc.add_paragraph("\nSignature of Officer in Charge: ______________________")

    doc.add_heading("PART B — TECHNICAL & CRYPTOGRAPHIC INTEGRITY VERIFICATION", level=2)
    doc.add_paragraph("The following SHA-256 cryptographic hashes were generated at the exact moment of passive evidence capture and chained in the append-only Evidence Vault:")
    doc.add_paragraph(f"• Screenshot SHA-256 Hash: {record.get('screenshot_sha256') or 'N/A (Site Offline)'}")
    doc.add_paragraph(f"• HTML Source SHA-256 Hash: {record.get('html_sha256') or 'N/A (Site Offline)'}")
    doc.add_paragraph(f"• Chained Vault Record Hash: {record.get('record_hash')}")
    doc.add_paragraph(f"• Previous Vault Chain Hash: {record.get('prev_record_hash')}")
    doc.add_paragraph("\nSignature of Technical / Forensic Analyst: ______________________")

    out_path = f"templates/generated/Sec63_BSA_Certificate_{record['domain'].replace('.', '_')}.docx"
    doc.save(out_path)
    return out_path

def generate_bnss_freeze_draft(record: dict) -> str:
    doc = Document()
    doc.add_heading("SECTION 106 BNSS, 2023 — DRAFT REQUEST FOR ACCOUNT DEBIT FREEZE / LIEN MARKING", level=1)
    doc.add_paragraph("Reference: Investigation under Sections 106 / 107 of the Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023 (Subject to Legal Validation)")
    doc.add_paragraph(f"Complaint ID: {record['ncrp_complaint_id']} | Target Scam Domain: {record['domain']}")
    doc.add_paragraph(
        "Note: This draft is generated strictly as an investigative aid following NetworkX transaction pattern analysis "
        "and requires formal legal validation and Magistrate/Authorized Officer approval prior to dispatch to NPCI/Nodal Bank."
    )
    doc.add_paragraph(f"• Identified Payment Modes: {', '.join(record.get('payment_modes') or ['UPI'])}")
    doc.add_paragraph(f"• Payment Risk Score: {record['payment_risk_pct']}%")
    doc.add_paragraph(f"• Officer Remarks: {record.get('officer_remarks') or 'Suspected mule beneficiary linked to NCRP fraud complaint.'}")
    doc.add_paragraph("\nAuthorised Investigating Officer: ______________________")

    out_path = f"templates/generated/BNSS_Freeze_Draft_{record['domain'].replace('.', '_')}.docx"
    doc.save(out_path)
    return out_path


def generate_section_94_bnss_notice(record: dict) -> str:
    """Generate a Section 94 BNSS 2023 Notice for Production of Records (KYC, Bank Statements, IP & CDR Logs)."""
    doc = Document()
    now_utc = datetime.now(timezone.utc)
    safe_domain = record["domain"].replace(".", "_")

    doc.add_heading("OFFICE OF THE SUPERINTENDENT OF POLICE — CYBER CRIME WING", level=1)
    doc.add_paragraph(
        "NOTICE / SUMMONS UNDER SECTION 94 OF THE BHARATIYA NAGARIK SURAKSHA SANHITA (BNSS), 2023"
    )
    doc.add_paragraph(
        "(Notice to Produce Documents, Electronic Records, KYC, Bank Statements, IP Access & CDR/SDR Logs)"
    )
    doc.add_paragraph(f"Notice Ref: CCW/TN/S94/{record['ncrp_complaint_id']}/{now_utc.strftime('%Y%m%d')}")
    doc.add_paragraph(f"Date (UTC): {now_utc.strftime('%d-%m-%Y %H:%M UTC')}")

    doc.add_heading("1. Case & Technical Reference", level=2)
    doc.add_paragraph(
        f"Whereas an investigation is being conducted in connection with NCRP Cyber Crime Complaint "
        f"({record['ncrp_complaint_id']}) concerning suspected cognizable cyber-fraud offences classified under "
        f"'{record['final_category']}' (Verified Risk Level: {record['risk_level']} | "
        f"Web Risk: {record['website_risk_pct']}% | Payment Risk: {record['payment_risk_pct']}%), "
        f"the production of the electronic records and documents specified in Section 2 below is necessary "
        f"and desirable for the purposes of the said investigation under Section 94 of the Bharatiya Nagarik "
        f"Suraksha Sanhita (BNSS), 2023."
    )
    doc.add_paragraph(f"• Target Domain / Original URL: {record['domain']} ({record.get('original_url') or 'N/A'})")
    doc.add_paragraph(f"• Final Redirected URL: {record.get('final_url') or 'N/A'}")
    doc.add_paragraph(
        f"• Hosting IP / Registrar / ASN: {record.get('hosting_ip') or 'Unknown'} / "
        f"{record.get('registrar') or 'Unknown'} / {record.get('asn') or record.get('hosting_provider') or 'Unknown'}"
    )
    doc.add_paragraph(
        f"• Payment Modes / Gateway: {', '.join(record.get('payment_modes') or ['Not Identified'])} "
        f"({record.get('payment_gateway') or 'Not Identified'})"
    )
    if record.get("linked_upi_ids"):
        doc.add_paragraph(f"• Linked UPI IDs / VPAs: {', '.join(record['linked_upi_ids'])}")
    if record.get("linked_bank_accounts"):
        doc.add_paragraph(f"• Linked Bank Account(s): {', '.join(record['linked_bank_accounts'])}")
    if record.get("linked_phones"):
        doc.add_paragraph(f"• Linked Mobile Number(s): {', '.join(record['linked_phones'])}")
    if record.get("linked_emails"):
        doc.add_paragraph(f"• Linked Email(s): {', '.join(record['linked_emails'])}")
    doc.add_paragraph(f"• Evidence Vault Chain Hash: {record.get('record_hash') or 'N/A'}")

    doc.add_heading("2. Schedule of Records Required to be Produced (Sec 94 BNSS, 2023)", level=2)
    doc.add_paragraph(
        "The Nodal Officer / Authorised Representative of the concerned Intermediary, Bank, Payment Aggregator, "
        "Domain Registrar, or Telecom Service Provider is hereby directed to furnish certified copies of the "
        "following records (with an accompanying Section 63(4)(c) BSA, 2023 certificate where applicable) within 48 hours:"
    )
    doc.add_paragraph(
        "A. KYC & Subscriber Onboarding Records: Complete Account Opening Form (AOF), verified Aadhaar/PAN/OVD "
        "documents, video-KYC / live selfie capture, registered mobile number, email ID, and merchant onboarding profile."
    )
    doc.add_paragraph(
        "B. Complete Bank / Wallet / Payment Gateway Statements: Full transaction statement from account opening till date, "
        "including UTR/RRN references, remitter & beneficiary VPA/account numbers, IFSC codes, and settlement bank details."
    )
    doc.add_paragraph(
        "C. IP Access, Login & Device Telemetry Logs: Source IP addresses with port numbers and UTC timestamps for "
        "account registration, logins, and disputed transactions, along with User-Agent, Device ID / IMEI, and session logs."
    )
    doc.add_paragraph(
        "D. Telecom CDR, SDR, CAF & Cell-ID Tower Logs: Call Detail Records (CDR), Subscriber Detail Records (SDR), "
        "Customer Application Form (CAF), IMEI history, and cell-site tower location logs for the linked mobile number(s)."
    )
    doc.add_paragraph(
        "E. Domain Registration & DNS Audit Trail: Registrant billing details, payment instrument used for domain purchase, "
        "nameserver modification logs, and control-panel access IP logs."
    )

    doc.add_heading("3. Statutory Compliance & Confidentiality", level=2)
    doc.add_paragraph(
        "Note: This notice is issued strictly for the production and preservation of investigative records under "
        "Section 94 BNSS, 2023 (distinct from any debit freeze/lien direction under Section 106 BNSS, 2023). "
        "Please treat this requisition as strictly confidential and do not notify or tip off the suspect account/domain holder. "
        "Failure to comply without lawful excuse may attract proceedings under applicable provisions of the BNS/BNSS, 2023."
    )
    doc.add_paragraph(f"Investigating Officer Remarks: {record.get('officer_remarks') or 'Verified during NCRP cyber patrolling.'}")
    doc.add_paragraph(
        f"\nIssued By: {record.get('verified_by') or 'Investigating Officer'}\n"
        "Cyber Crime Wing, Tamil Nadu Police\nOfficial Seal / Signature: ______________________"
    )

    out_path = f"templates/generated/Sec94_BNSS_Notice_{safe_domain}.docx"
    doc.save(out_path)
    return out_path