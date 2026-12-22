import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.app.security import BASE_DIR, EVIDENCE_DIR

CHAIN_OF_CUSTODY_DISCLAIMER = (
    "Cryptographic SHA-256 hashing of screenshots, HTML snapshots, and deterministic evidence manifests "
    "detects post-capture tampering and verifies artifact integrity, but screenshot hashing alone does NOT "
    "establish a complete legal chain of custody without contemporaneous acquisition logs, custodian identity, "
    "storage/access audit trails, and statutory Section 63(4)(c) BSA certification."
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_utc_iso(ts: Any) -> str:
    """Normalize a datetime or ISO-8601 string into canonical UTC ISO format."""
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
    else:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def compute_bytes_sha256(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_file_sha256(path: Path) -> str:
    """Stream-compute SHA-256 digest for a file on disk."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_evidence_record_hash(
    prev_record_hash: str,
    indicator_id: Optional[str],
    original_url: str,
    final_url: Optional[str],
    http_status: Optional[int],
    redirect_chain: Any,
    capture_failure_reason: Optional[str],
    page_title: Optional[str],
    visible_text: Optional[str],
    detected_elements: Any,
    domain_intel: Any,
    screenshot_path: Optional[str],
    screenshot_sha256: Optional[str],
    html_path: Optional[str],
    html_sha256: Optional[str],
    captured_at: Any,
) -> str:
    """Compute canonical SHA-256 payload digest for an evidence_vault record chained to prev_record_hash."""
    payload = {
        "prev_record_hash": prev_record_hash,
        "indicator_id": str(indicator_id) if indicator_id is not None else None,
        "original_url": original_url or "",
        "final_url": final_url,
        "http_status": http_status,
        "redirect_chain": redirect_chain or [],
        "capture_failure_reason": capture_failure_reason,
        "page_title": page_title,
        "visible_text": visible_text or "",
        "detected_elements": detected_elements or {},
        "domain_intel": domain_intel or {},
        "screenshot_path": screenshot_path,
        "screenshot_sha256": screenshot_sha256,
        "html_path": html_path,
        "html_sha256": html_sha256,
        "captured_at": normalize_utc_iso(captured_at),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def summarize_payment_findings(
    pay_signals: Optional[Dict[str, Any]],
    detected_elements: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a deterministic payment-findings summary for evidence preservation."""
    sig = pay_signals or {}
    elems = detected_elements or {}
    return {
        "payment_modes": list(sig.get("payment_modes") or []),
        "payment_gateway": sig.get("payment_gateway") or "Not Identified",
        "gateway_domain": sig.get("gateway_domain"),
        "upi_ids": sorted(set(elems.get("upi_ids") or sig.get("upi_ids") or [])),
        "bank_accounts": sorted(set(elems.get("bank_accounts") or sig.get("bank_accounts") or [])),
        "ifsc_codes": sorted(set(elems.get("ifsc_codes") or sig.get("ifsc_codes") or [])),
        "crypto_wallets": sorted(set(elems.get("crypto_wallets") or sig.get("crypto_wallets") or [])),
        "wallets": sorted(set(elems.get("wallets") or sig.get("wallets") or [])),
        "payment_links": sorted(set(elems.get("payment_links") or sig.get("payment_links") or [])),
        "qr_classifications": list(sig.get("qr_classifications") or elems.get("qr_classifications") or []),
    }


def build_evidence_manifest(
    *,
    original_url: str,
    final_url: Optional[str],
    http_status: Optional[int],
    redirect_history: Optional[List[str]],
    captured_at: Any,
    page_title: Optional[str],
    visible_text: Optional[str],
    screenshot_path: Optional[str],
    screenshot_sha256: Optional[str],
    html_path: Optional[str],
    html_sha256: Optional[str],
    payment_findings: Optional[Dict[str, Any]],
    evidence_source: str,
    complaint_reference: Optional[str],
    capture_failure_reason: Optional[str],
    prev_record_hash: str,
    record_hash: str,
    site_online: Optional[bool] = None,
) -> Dict[str, Any]:
    """Construct a deterministic manifest preserving acquisition metadata, artifacts, and caveats."""
    text = visible_text or ""
    failed = bool(capture_failure_reason) or (site_online is False and http_status is None)
    return {
        "manifest_version": "1.0",
        "original_url": original_url or "",
        "final_url": final_url,
        "http_status": http_status,
        "redirect_history": list(redirect_history or []),
        "access_timestamp_utc": normalize_utc_iso(captured_at),
        "access_status": "FAILED_ACCESS" if failed else "CAPTURED",
        "capture_failure_reason": capture_failure_reason,
        "page_title": page_title,
        "extracted_content": {
            "text_length": len(text),
            "visible_text_sha256": compute_bytes_sha256(text.encode("utf-8")),
            "excerpt": text[:500],
        },
        "artifacts": {
            "screenshot": {
                "path": screenshot_path,
                "sha256": screenshot_sha256,
            },
            "html": {
                "path": html_path,
                "sha256": html_sha256,
            },
        },
        "payment_findings": payment_findings or {},
        "evidence_source": evidence_source or "sandboxed_playwright_zone_b",
        "complaint_reference": complaint_reference,
        "prev_record_hash": prev_record_hash,
        "record_hash": record_hash,
        "custody_disclaimer": CHAIN_OF_CUSTODY_DISCLAIMER,
    }


def compute_manifest_sha256(manifest: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a deterministic evidence manifest."""
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolve_disk_artifact(fp: str, evidence_dir: Path, base_dir: Path) -> Optional[Path]:
    """Safely resolve a stored relative artifact path strictly inside evidence_dir."""
    if not fp or os.path.isabs(fp):
        return None
    ev_resolved = evidence_dir.resolve()
    candidates = [
        (base_dir / fp).resolve(),
        (ev_resolved / Path(fp).name).resolve() if Path(fp).parent.name == ev_resolved.name else None,
    ]
    for cand in candidates:
        if cand is not None and cand.parent == ev_resolved:
            return cand
    return None


def verify_evidence_vault_integrity(
    conn,
    evidence_dir: Path = EVIDENCE_DIR,
    base_dir: Path = BASE_DIR,
) -> Dict[str, Any]:
    """
    Verify hash-chain linkage, payload record hashes, deterministic manifests, and on-disk artifact digests.

    Detects post-capture tampering across database records, manifests, and saved screenshot/HTML files,
    while maintaining backward compatibility with legacy vault records that predate manifest columns.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, indicator_id, original_url, final_url, http_status,
                   redirect_chain, capture_failure_reason, page_title,
                   visible_text, detected_elements, domain_intel,
                   evidence_source, complaint_reference, payment_findings,
                   manifest, manifest_sha256,
                   screenshot_path, screenshot_sha256, html_path, html_sha256,
                   prev_record_hash, record_hash, captured_at
            FROM evidence_vault
            ORDER BY captured_at ASC, id ASC
            """
        )
        rows = cur.fetchall()

    chain_valid = True
    disk_files_verified = 0
    manifest_verified_records = 0
    legacy_records_without_manifest = 0
    failed_access_records_preserved = 0
    tampered_records: List[Dict[str, Any]] = []

    for idx, row in enumerate(rows):
        r = dict(row)
        rec_id = str(r["id"])
        if r.get("capture_failure_reason"):
            failed_access_records_preserved += 1

        prev_hash = str(r.get("prev_record_hash") or "")
        if idx == 0 and not _HEX64_RE.match(prev_hash):
            chain_valid = False
            tampered_records.append({"id": rec_id, "reason": "Malformed genesis prev_record_hash"})
        elif idx > 0 and prev_hash != rows[idx - 1]["record_hash"]:
            chain_valid = False
            tampered_records.append({"id": rec_id, "reason": "Broken prev_record_hash linkage"})

        expected_hash = compute_evidence_record_hash(
            prev_record_hash=prev_hash,
            indicator_id=str(r["indicator_id"]) if r.get("indicator_id") else None,
            original_url=r.get("original_url") or "",
            final_url=r.get("final_url"),
            http_status=r.get("http_status"),
            redirect_chain=r.get("redirect_chain") or [],
            capture_failure_reason=r.get("capture_failure_reason"),
            page_title=r.get("page_title"),
            visible_text=r.get("visible_text") or "",
            detected_elements=r.get("detected_elements") or {},
            domain_intel=r.get("domain_intel") or {},
            screenshot_path=r.get("screenshot_path"),
            screenshot_sha256=r.get("screenshot_sha256"),
            html_path=r.get("html_path"),
            html_sha256=r.get("html_sha256"),
            captured_at=r.get("captured_at"),
        )
        if expected_hash != r.get("record_hash"):
            chain_valid = False
            tampered_records.append({"id": rec_id, "reason": "Payload SHA-256 digest mismatch"})

        manifest = r.get("manifest")
        manifest_sha256 = (r.get("manifest_sha256") or "").strip() if r.get("manifest_sha256") else None
        if manifest and manifest_sha256:
            recomputed_manifest_hash = compute_manifest_sha256(manifest)
            if recomputed_manifest_hash != manifest_sha256:
                chain_valid = False
                tampered_records.append({"id": rec_id, "reason": "Evidence manifest SHA-256 mismatch"})
            else:
                # Cross-check manifest fields against vault columns
                text_val = r.get("visible_text") or ""
                expected_text_hash = compute_bytes_sha256(text_val.encode("utf-8"))
                m_artifacts = manifest.get("artifacts") or {}
                m_text_hash = (manifest.get("extracted_content") or {}).get("visible_text_sha256")
                mismatch_fields: List[str] = []
                if manifest.get("original_url") != (r.get("original_url") or ""):
                    mismatch_fields.append("original_url")
                if manifest.get("final_url") != r.get("final_url"):
                    mismatch_fields.append("final_url")
                if manifest.get("http_status") != r.get("http_status"):
                    mismatch_fields.append("http_status")
                if manifest.get("record_hash") != r.get("record_hash"):
                    mismatch_fields.append("record_hash")
                if (m_artifacts.get("screenshot") or {}).get("sha256") != r.get("screenshot_sha256"):
                    mismatch_fields.append("screenshot_sha256")
                if (m_artifacts.get("html") or {}).get("sha256") != r.get("html_sha256"):
                    mismatch_fields.append("html_sha256")
                if m_text_hash and m_text_hash != expected_text_hash:
                    mismatch_fields.append("visible_text_sha256")
                if mismatch_fields:
                    chain_valid = False
                    tampered_records.append({
                        "id": rec_id,
                        "reason": "Manifest metadata diverges from stored vault record",
                        "fields": mismatch_fields,
                    })
                else:
                    manifest_verified_records += 1
        elif manifest or manifest_sha256:
            chain_valid = False
            tampered_records.append({"id": rec_id, "reason": "Incomplete evidence manifest or missing manifest digest"})
        else:
            legacy_records_without_manifest += 1

        for path_col, hash_col, label in (
            ("screenshot_path", "screenshot_sha256", "Screenshot"),
            ("html_path", "html_sha256", "HTML"),
        ):
            fp = r.get(path_col)
            expected_fp_hash = r.get(hash_col)
            if fp and expected_fp_hash:
                resolved_fp = _resolve_disk_artifact(fp, evidence_dir, base_dir)
                if resolved_fp is None or not resolved_fp.is_file():
                    chain_valid = False
                    tampered_records.append({"id": rec_id, "file": fp, "reason": f"{label} artifact missing on disk"})
                else:
                    actual_fp_hash = compute_file_sha256(resolved_fp)
                    if actual_fp_hash != expected_fp_hash:
                        chain_valid = False
                        tampered_records.append({"id": rec_id, "file": fp, "reason": f"{label} disk SHA-256 mismatch"})
                    else:
                        disk_files_verified += 1

    return {
        "chain_integrity": "INTACT" if chain_valid else "TAMPERED",
        "tamper_detected": not chain_valid,
        "total_vault_records": len(rows),
        "manifest_verified_records": manifest_verified_records,
        "legacy_records_without_manifest": legacy_records_without_manifest,
        "failed_access_records_preserved": failed_access_records_preserved,
        "disk_artifacts_verified": disk_files_verified,
        "tampered_records": tampered_records,
        "custody_disclaimer": CHAIN_OF_CUSTODY_DISCLAIMER,
    }
