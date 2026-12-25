import { useState } from "react";

function badgeClass(status) {
  const s = String(status || "Pending");
  if (s.startsWith("Requires")) return "Requires";
  if (s.startsWith("Benign")) return "Benign";
  return s;
}

function fmtDate(val) {
  if (!val) return "Not recorded";
  const d = new Date(val);
  return Number.isNaN(d.getTime()) ? String(val) : d.toUTCString();
}

function renderListOrFallback(arr, empty = "None observed") {
  if (!Array.isArray(arr) || arr.length === 0) return empty;
  return arr.join(", ");
}

export function CaseDetailPanel({
  detail,
  detailLoading,
  busy,
  screenshotBlobUrl,
  canVerifyDrafts,
  canAttachEvidence,
  canGenerateNotices,
  isNodalOfficer,
  canDeleteComplaint,
  canVerifyVault,
  officerId,
  setOfficerId,
  verifyStatus,
  setVerifyStatus,
  finalCat,
  setFinalCat,
  actionRec,
  setActionRec,
  remarks,
  setRemarks,
  nodalRemarks,
  setNodalRemarks,
  confirmedFlags,
  setConfirmedFlags,
  legalDocs,
  fraudCategories,
  onDeleteComplaint,
  onVerify,
  onNodalApproval,
  onGenerateLegal,
  onDownloadAuthFile,
  onAttachEvidence,
  onVerifyVaultChain,
}) {
  const [subSection, setSubSection] = useState("all");
  const [zoomOpen, setZoomOpen] = useState(false);
  const [showTextExcerpt, setShowTextExcerpt] = useState(false);
  const [attachFile, setAttachFile] = useState(null);
  const [attachDesc, setAttachDesc] = useState("");
  const [vaultCheck, setVaultCheck] = useState(null);

  if (detailLoading) {
    return (
      <div className="card">
        <div className="loading-box">Loading forensic record, domain telemetry, payment intelligence, and evidence hashes...</div>
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="card">
        <div className="empty-state">
          Select an investigation from the left queue to inspect its captured evidence, domain &amp; payment intelligence, red-flag explanations, and statutory draft workflow.
        </div>
      </div>
    );
  }

  const domIntel = detail.domain_intel || {};
  const payFindings = detail.payment_findings || {};
  const elems = detail.detected_elements || {};
  const qrList = payFindings.qr_classifications || elems.qr_classifications || [];
  const webFlags = Array.isArray(detail.website_red_flags) ? detail.website_red_flags : [];
  const payFlags = Array.isArray(detail.payment_red_flags) ? detail.payment_red_flags : [];
  const cmpFlags = Array.isArray(detail.complaint_red_flags) ? detail.complaint_red_flags : [];
  const threatIntel = detail.threat_intel || { status: "Unknown", matches: [] };
  const redirectHistory = Array.isArray(detail.redirect_chain) ? detail.redirect_chain : [];
  const attachments = Array.isArray(detail.evidence_attachments) ? detail.evidence_attachments : [];
  const linkedIndicators = Array.isArray(detail.linked_indicators) ? detail.linked_indicators : [];
  const histDns = domIntel.historical_dns || {};

  const vStatus = detail.officer_verification_status || "Pending";
  const isHumanVerified = ["Confirmed", "Modified"].includes(vStatus);
  const isNodalApproved = detail.nodal_approval_status === "Approved";

  const showSection = (name) => subSection === "all" || subSection === name;

  async function handleVaultCheckClick() {
    const res = await onVerifyVaultChain();
    if (res) setVaultCheck(res);
  }

  async function handleAttachSubmit(e) {
    e.preventDefault();
    if (!attachFile) return;
    const ok = await onAttachEvidence(detail.id, attachFile, attachDesc);
    if (ok) {
      setAttachFile(null);
      setAttachDesc("");
    }
  }

  return (
    <div className="card">
      {/* Header & Status Badges */}
      <div className="row" style={{ alignItems: "flex-start" }}>
        <div>
          <h2 style={{ marginBottom: 4, fontSize: 17 }}>{detail.domain}</h2>
          <div style={{ fontSize: 12, color: "#94a3b8", display: "flex", flexWrap: "wrap", gap: 8 }}>
            <span>Complaint: <strong style={{ color: "#e2e8f0" }}>{detail.ncrp_complaint_id}</strong></span>
            <span>Language: <strong style={{ color: "#e2e8f0" }}>{detail.language_tag || "Unknown"}</strong></span>
            <span>Correlation: <strong style={{ color: "#fde047" }}>{detail.correlation_status || "New"}</strong></span>
          </div>
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <span className={`badge ${detail.risk_level}`} style={{ fontSize: 12, padding: "4px 10px" }}>
            {detail.risk_level} Risk ({detail.overall_risk_pct ?? Math.max(detail.website_risk_pct || 0, detail.payment_risk_pct || 0, detail.complaint_risk_pct || 0)}% | Web {detail.website_risk_pct}% | Pay {detail.payment_risk_pct}% | Complaint {detail.complaint_risk_pct ?? 0}%)
          </span>
          <span className={`badge ${detail.complaint_risk_level || "Low"}`}>
            Complaint Risk: {detail.complaint_risk_level || "Low"} ({detail.complaint_risk_pct ?? 0}%)
          </span>
          <span className={`badge ${badgeClass(vStatus)}`}>Review: {vStatus}</span>
          <span className={`badge ${badgeClass(detail.nodal_approval_status || "Pending")}`}>
            Nodal: {detail.nodal_approval_status || "Pending"}
          </span>
          {detail.under_monitoring && (
            <span className="badge UNDER_MONITORING">
              Under Monitoring{detail.monitor_snapshot_count ? ` (${detail.monitor_snapshot_count})` : ""}
            </span>
          )}
          {detail.previously_actioned && (
            <span className="badge PREVIOUSLY_ACTIONED">
              Previously Actioned{detail.prior_action_count ? ` (${detail.prior_action_count})` : ""}
            </span>
          )}
        </div>
      </div>

      {/* Section Jump Filter Pills */}
      <div className="subnav-pills">
        {[
          ["all", "Full Case View"],
          ["evidence", "Evidence & Chain"],
          ["intel", "Domain & Threat Intel"],
          ["payment", "Payment & QR"],
          ["flags", `Red Flags (${webFlags.length + payFlags.length + cmpFlags.length})`],
          ["verify", "Verify, Approve & Notices"],
        ].map(([k, lbl]) => (
          <button
            key={k}
            type="button"
            className={`subnav-btn ${subSection === k ? "active" : ""}`}
            onClick={() => setSubSection(k)}
          >
            {lbl}
          </button>
        ))}
      </div>

      {/* Complaint Narrative & Linked Indicators */}
      {showSection("evidence") && (
        <>
          <div className="row" style={{ marginTop: 10 }}>
            <h3 style={{ margin: 0, border: "none", padding: 0 }}>Complaint Narrative &amp; Extracted Indicators</h3>
            <button
              type="button"
              className="btn danger sm"
              disabled={busy || !canDeleteComplaint}
              title={!canDeleteComplaint ? "Restricted to Admin or Nodal Officer (DIG)" : "Delete complaint and linked evidence"}
              onClick={() => onDeleteComplaint(detail.ncrp_complaint_id)}
            >
              Delete Complaint
            </button>
          </div>
          <div style={{ background: "#020617", padding: 10, borderRadius: 8, fontSize: 13, border: "1px solid #1e293b", marginTop: 6 }}>
            {detail.raw_narrative || "No narrative recorded."}
          </div>
          {linkedIndicators.length > 0 && (
            <div className="trace-meta" style={{ marginTop: 8 }}>
              {linkedIndicators.map((ind, idx) => (
                <span key={`${ind.indicator_type}-${ind.normalized_value}-${idx}`} className="trace-chip">
                  <strong>{String(ind.indicator_type).toUpperCase()}:</strong> {ind.normalized_value} ({ind.correlation_status || "New"})
                </span>
              ))}
            </div>
          )}

          {/* Evidence Viewer & Manifest */}
          <h3>Preserved Evidence &amp; Cryptographic Integrity</h3>
          <div className="intel-grid">
            <div className="intel-cell">
              <div className="k">Original URL</div>
              <div className="v">{detail.original_url || "Not recorded"}</div>
            </div>
            <div className="intel-cell">
              <div className="k">Final Redirected URL</div>
              <div className="v">{detail.final_url || (detail.capture_failure_reason ? "Capture failed / offline" : "Same as original / N/A")}</div>
            </div>
            <div className="intel-cell">
              <div className="k">HTTP Status &amp; Outcome</div>
              <div className="v">
                {detail.indicator_type && detail.indicator_type !== "domain" && detail.indicator_type !== "url" && !detail.original_url ? (
                  <span className="badge pending">NO WEBSITE IN COMPLAINT ({String(detail.indicator_type).toUpperCase()})</span>
                ) : (
                  <>
                    {detail.http_status ?? "No HTTP Response"}{" "}
                    <span className={`badge ${detail.capture_failure_reason ? "FAILED_ACCESS" : "CAPTURED"}`}>
                      {detail.capture_failure_reason ? `FAILED (${detail.capture_failure_reason})` : "CAPTURED"}
                    </span>
                  </>
                )}
              </div>
            </div>
            <div className="intel-cell">
              <div className="k">Access Timestamp (UTC)</div>
              <div className="v">{fmtDate(detail.captured_at)}</div>
            </div>
            <div className="intel-cell">
              <div className="k">Page Title</div>
              <div className="v">{detail.page_title || "Unavailable"}</div>
            </div>
            <div className="intel-cell">
              <div className="k">Evidence Source &amp; Ref</div>
              <div className="v">{detail.evidence_source || "sandboxed_playwright_zone_b"} ({detail.complaint_reference || detail.ncrp_complaint_id})</div>
            </div>
          </div>

          {redirectHistory.length > 0 && (
            <div style={{ marginTop: 8, fontSize: 12, background: "#020617", border: "1px solid #1e293b", borderRadius: 8, padding: "8px 10px" }}>
              <strong style={{ color: "#94a3b8", fontSize: 11 }}>REDIRECT HISTORY ({redirectHistory.length} hop(s)):</strong>
              <div style={{ marginTop: 4, color: "#cbd5e1", wordBreak: "break-all" }}>
                {redirectHistory.join("  ->  ")}
              </div>
            </div>
          )}

          {detail.capture_failure_reason ? (
            <div className="offline-banner">
              <strong>Failed Access Record Preserved:</strong> Target failed passive capture with reason <code>{detail.capture_failure_reason}</code>.
              Uncertainty is preserved honestly (content rules excluded from website risk denominator) while metadata and hashes remain vaulted.
            </div>
          ) : (
            <div className="screenshot-box">
              {screenshotBlobUrl ? (
                <>
                  <img
                    src={screenshotBlobUrl}
                    alt={`Screenshot of ${detail.domain}`}
                    title="Click to enlarge screenshot"
                    onClick={() => setZoomOpen(true)}
                  />
                  <div style={{ marginTop: 6, display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                    <span style={{ fontSize: 11, color: "#94a3b8" }}>Click screenshot to enlarge in forensic viewer</span>
                    <button type="button" className="btn secondary sm" onClick={() => setZoomOpen(true)}>
                      Enlarge Preview
                    </button>
                  </div>
                </>
              ) : (
                <p style={{ fontSize: 12, color: "#94a3b8" }}>No screenshot artifact available on disk for this record.</p>
              )}
            </div>
          )}

          <div className="screenshot-box" style={{ marginTop: 8 }}>
            <div className="row" style={{ marginBottom: 6 }}>
              <strong style={{ fontSize: 12, color: "#cbd5e1" }}>Hash-Linked Vault &amp; Manifest Verification</strong>
              <button
                type="button"
                className="btn secondary sm"
                disabled={busy || !canVerifyVault}
                onClick={handleVaultCheckClick}
              >
                Verify Vault Chain Integrity
              </button>
            </div>
            <div className="hash">Screenshot SHA-256: {detail.screenshot_sha256 || "N/A"}</div>
            <div className="hash">HTML Snapshot SHA-256: {detail.html_sha256 || "N/A"}</div>
            <div className="hash">Vault Record SHA-256: {detail.record_hash || "N/A"}</div>
            <div className="hash">Previous Chain Hash: {detail.prev_record_hash || "N/A"}</div>
            <div className="hash">Manifest SHA-256: {detail.manifest_sha256 || "Legacy record (pre-manifest)"}</div>

            {vaultCheck && (
              <div style={{ marginTop: 8, padding: 8, borderRadius: 6, background: "#0f172a", border: "1px solid #334155", fontSize: 12 }}>
                <span className={`badge ${vaultCheck.chain_integrity}`}>{vaultCheck.chain_integrity}</span>{" "}
                Records: {vaultCheck.total_vault_records} • Manifests Verified: {vaultCheck.manifest_verified_records} • Failed Access Preserved: {vaultCheck.failed_access_records_preserved} • Disk Artifacts: {vaultCheck.disk_artifacts_verified}
                {vaultCheck.tampered_records?.length > 0 && (
                  <div style={{ color: "#fca5a5", marginTop: 4 }}>
                    Tamper alerts: {vaultCheck.tampered_records.map((t) => `${t.id}: ${t.reason}`).join("; ")}
                  </div>
                )}
              </div>
            )}

            <div className="disclaimer-box">
              <strong>Evidentiary Scope Note:</strong>{" "}
              {detail.custody_disclaimer ||
                "Screenshot and manifest SHA-256 hashing verifies post-capture artifact integrity, but screenshot hashing alone does NOT establish a complete legal chain of custody."}
            </div>

            {detail.visible_text && (
              <div style={{ marginTop: 8 }}>
                <button
                  type="button"
                  className="btn secondary sm"
                  onClick={() => setShowTextExcerpt((v) => !v)}
                >
                  {showTextExcerpt ? "Hide Extracted Visible Text" : `Inspect Extracted Visible Text (${detail.visible_text.length} chars)`}
                </button>
                {showTextExcerpt && (
                  <pre
                    style={{
                      marginTop: 6,
                      maxHeight: 180,
                      overflow: "auto",
                      background: "#0f172a",
                      padding: 10,
                      borderRadius: 6,
                      fontSize: 11.5,
                      whiteSpace: "pre-wrap",
                      color: "#cbd5e1",
                    }}
                  >
                    {detail.visible_text.slice(0, 4000)}
                  </pre>
                )}
              </div>
            )}
          </div>

          {/* Supplemental Evidence Attachments */}
          <div style={{ marginTop: 10, padding: 10, borderRadius: 8, background: "#020617", border: "1px solid #1e293b" }}>
            <div className="row" style={{ marginBottom: 6 }}>
              <strong style={{ fontSize: 12, color: "#cbd5e1" }}>Attached Supporting Evidence ({attachments.length})</strong>
            </div>
            {attachments.length > 0 ? (
              <div className="flag-list" style={{ marginBottom: 8 }}>
                {attachments.map((att, idx) => (
                  <div key={att.id || idx} className="flag-item" style={{ justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <strong>{att.original_filename || att.filename || att.title}</strong>
                      <div style={{ fontSize: 11, color: "#94a3b8" }}>
                        Source: {att.evidence_source || "analyst_attachment"} • By: {att.attached_by || "Officer"} • {fmtDate(att.attached_at_utc)}
                      </div>
                      {att.sha256 && <div className="hash">SHA-256: {att.sha256}</div>}
                      {att.description && <div style={{ color: "#cbd5e1", marginTop: 2 }}>{att.description}</div>}
                    </div>
                    {att.download_url && (
                      <button
                        type="button"
                        className="btn secondary sm"
                        onClick={() => onDownloadAuthFile(att.download_url, att.original_filename || att.filename)}
                      >
                        Download
                      </button>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <p style={{ fontSize: 11.5, color: "#94a3b8", marginBottom: 8 }}>No supplemental analyst attachments uploaded yet.</p>
            )}

            <form className="auth-controls" onSubmit={handleAttachSubmit}>
              <input
                type="file"
                className="input"
                style={{ flex: "1 1 200px" }}
                accept=".png,.jpg,.jpeg,.pdf,.txt,.json"
                disabled={busy || !canAttachEvidence}
                onChange={(e) => setAttachFile(e.target.files?.[0] || null)}
              />
              <input
                type="text"
                className="input"
                style={{ flex: "1 1 200px" }}
                placeholder="Attachment note (WHOIS, bank slip, etc.)"
                disabled={busy || !canAttachEvidence}
                value={attachDesc}
                onChange={(e) => setAttachDesc(e.target.value)}
              />
              <button type="submit" className="btn secondary sm" disabled={busy || !canAttachEvidence || !attachFile}>
                Attach Evidence File
              </button>
            </form>
          </div>
        </>
      )}

      {/* Domain & Threat Intelligence */}
      {showSection("intel") && (
        <>
          <h3>Domain, Infrastructure &amp; SSL Intelligence</h3>
          <div className="intel-grid">
            <div className="intel-cell"><div className="k">Registrar</div><div className="v">{domIntel.registrar || "Unknown / Unavailable"}</div></div>
            <div className="intel-cell"><div className="k">Registered / Age</div><div className="v">{domIntel.creation_date || domIntel.registration_date || "Unknown"} ({domIntel.domain_age_days ?? "?"} days)</div></div>
            <div className="intel-cell"><div className="k">Expiry Date</div><div className="v">{domIntel.expiration_date || domIntel.expiry_date || "Unknown"}</div></div>
            <div className="intel-cell"><div className="k">Domain Status</div><div className="v">{renderListOrFallback(domIntel.domain_statuses, "Unknown")}</div></div>
            <div className="intel-cell"><div className="k">Abuse Contact</div><div className="v">{domIntel.abuse_contact || "Unavailable"}</div></div>
            <div className="intel-cell"><div className="k">Resolved IP(s)</div><div className="v">{renderListOrFallback(domIntel.resolved_ips, domIntel.ip || "Unresolved")}</div></div>
            <div className="intel-cell"><div className="k">Hosting Org / ASN</div><div className="v">{domIntel.hosting_organisation || domIntel.hosting_provider || "Unknown"} ({domIntel.asn || "ASN ?"})</div></div>
            <div className="intel-cell"><div className="k">CDN / Proxy</div><div className="v">{domIntel.cdn_proxy || "None detected"}</div></div>
            <div className="intel-cell"><div className="k">Nameservers (NS)</div><div className="v">{renderListOrFallback(domIntel.dns_ns)}</div></div>
            <div className="intel-cell"><div className="k">MX / AAAA / TXT</div><div className="v">MX: {renderListOrFallback(domIntel.dns_mx, "None")} • AAAA: {renderListOrFallback(domIntel.dns_aaaa, "None")}</div></div>
            <div className="intel-cell">
              <div className="k">SSL Issuer &amp; Validity</div>
              <div className="v">
                {domIntel.ssl_issuer || (domIntel.ssl_verification_error ? "Certificate present (untrusted)" : "No TLS / Unavailable")}
                {domIntel.ssl_is_valid !== undefined && domIntel.ssl_is_valid !== null
                  ? ` (${domIntel.ssl_is_valid ? "Valid" : `Invalid${domIntel.ssl_verification_error ? `: ${domIntel.ssl_verification_error}` : ""}`})`
                  : ""}
                {domIntel.ssl_subject ? ` • CN: ${domIntel.ssl_subject}` : ""}
              </div>
            </div>
            <div className="intel-cell">
              <div className="k">Historical DNS</div>
              <div className="v">
                {histDns.available ? `${histDns.records?.length || 0} record(s) (${histDns.source})` : "Not available from local/authorised sources"}
              </div>
            </div>
          </div>

          <div className="disclaimer-box" style={{ marginTop: 8 }}>
            <div className="row">
              <div>
                <strong>Threat Intelligence Status: </strong>
                <span className={`badge ${badgeClass(threatIntel.status || "Unknown")}`}>{threatIntel.status || "Unknown"}</span>
                {threatIntel.matches?.length > 0 && (
                  <span style={{ marginLeft: 8 }}>
                    {threatIntel.matches.map((m, i) => (
                      <span key={i} className="trace-chip" style={{ marginRight: 4 }}>
                        {m.source_name}: {m.reason_category || m.status} (rel {m.source_reliability ?? "?"})
                      </span>
                    ))}
                  </span>
                )}
              </div>
            </div>
            <div style={{ marginTop: 4, fontSize: 11, color: "#94a3b8" }}>
              Rule: A blacklist/threat-feed match alone never establishes fraud; corroborating technical, content, or payment evidence is required.
            </div>
          </div>
        </>
      )}

      {/* Payment Intelligence & QR Classification */}
      {showSection("payment") && (
        <>
          <h3>Payment Intelligence &amp; QR Classification</h3>
          <div className="intel-grid">
            <div className="intel-cell"><div className="k">Payment Modes</div><div className="v">{renderListOrFallback(detail.payment_modes, "Not Identified")}</div></div>
            <div className="intel-cell"><div className="k">Payment Gateway</div><div className="v">{detail.payment_gateway || "Not Identified"} {detail.gateway_domain ? `(${detail.gateway_domain})` : ""}</div></div>
            <div className="intel-cell"><div className="k">Gateway Verification</div><div className="v">{detail.illegal_gateway_indicator || "Requires Verification"}</div></div>
            <div className="intel-cell"><div className="k">Payment Risk Score</div><div className="v" style={{ color: "#fbbf24" }}>{detail.payment_risk_pct ?? 0}%</div></div>
            <div className="intel-cell"><div className="k">Beneficiary / Anonymous</div><div className="v">Beneficiary Visible: {detail.beneficiary_visible ? "Yes" : "No"} • Anonymous: {detail.anonymous_payment ? "Yes" : "No"}</div></div>
            <div className="intel-cell"><div className="k">UPI / Bank / Crypto</div><div className="v">VPAs: {renderListOrFallback(payFindings.upi_ids || elems.upi_ids, "None")} • Banks: {renderListOrFallback(payFindings.bank_accounts || elems.bank_accounts, "None")} • Crypto: {renderListOrFallback(payFindings.crypto_wallets || elems.crypto_wallets, "None")}</div></div>
          </div>

          {Array.isArray(detail.payment_labeled_indicators) && detail.payment_labeled_indicators.length > 0 && (
            <div className="disclaimer-box" style={{ marginTop: 8 }}>
              <strong style={{ fontSize: 12 }}>Payment Indicators by Evidence Source:</strong>
              <div className="trace-meta" style={{ marginTop: 6 }}>
                {detail.payment_labeled_indicators.map((item, idx) => (
                  <span key={`${item.type}-${item.value}-${idx}`} className="trace-chip">
                    {item.type}: {item.value}{" "}
                    <strong style={{ color: "#38bdf8" }}>[{(item.sources || []).join(" + ")}]</strong>
                  </span>
                ))}
              </div>
            </div>
          )}

          {qrList.length > 0 && (
            <div className="qr-grid">
              {qrList.map((qr, idx) => (
                <div key={idx} className="qr-card">
                  <div className="row">
                    <strong>QR #{idx + 1}</strong>
                    <span className={`badge ${qr.classification === "UPI_QR" ? "High" : "pending"}`}>
                      {qr.classification || "UNKNOWN_QR"}
                    </span>
                  </div>
                  <div style={{ fontSize: 11, color: "#cbd5e1", marginTop: 4, wordBreak: "break-all" }}>
                    {qr.vpa ? `Extracted VPA: ${qr.vpa}` : qr.reason || qr.raw_payload || "Requires manual examination"}
                  </div>
                </div>
              ))}
            </div>
          )}

          {detail.detected_elements?.decoded_qr_payloads?.length > 0 && qrList.length === 0 && (
            <div className="qr-banner">
              <strong>Decoded QR Payloads:</strong> <code>{detail.detected_elements.decoded_qr_payloads.join(" | ")}</code>
            </div>
          )}
        </>
      )}

      {/* Website, Payment & Complaint Risk Assessment + Individual Red Flags */}
      {showSection("flags") && (
        <>
          <h3>
            Website, Payment &amp; Complaint Risk Assessment — Individual Red Flags ({webFlags.length + payFlags.length + cmpFlags.length})
          </h3>
          <div className="intel-grid" style={{ marginBottom: 8 }}>
            <div className="intel-cell">
              <div className="k">Website Risk Score</div>
              <div className="v" style={{ color: "#f87171" }}>
                {detail.website_risk_pct ?? 0}%
                {detail.capture_failure_reason ? " (page failed to load)" : ""}
              </div>
            </div>
            <div className="intel-cell"><div className="k">Payment Risk Score</div><div className="v" style={{ color: "#fbbf24" }}>{detail.payment_risk_pct ?? 0}%</div></div>
            <div className="intel-cell">
              <div className="k">Complaint Risk Score (Report)</div>
              <div className="v" style={{ color: "#38bdf8" }}>
                {detail.complaint_risk_pct ?? 0}% ({detail.complaint_risk_level || "Low"})
              </div>
            </div>
            <div className="intel-cell"><div className="k">Applicable / Triggered</div><div className="v">{detail.applicable_criteria_count ?? 0} applicable • {webFlags.length + payFlags.length} web/pay + {cmpFlags.length} complaint</div></div>
            <div className="intel-cell"><div className="k">AI Baseline (Advisory)</div><div className="v">{detail.ai_fraud_type || "Undetermined"} ({Math.round((detail.ai_confidence || 0) * 100)}% conf)</div></div>
          </div>

          {detail.score_explanation?.website_formula && (
            <div className="disclaimer-box" style={{ marginBottom: 8 }}>
              {detail.score_explanation.overall_formula && (
                <div style={{ fontSize: 12, marginBottom: 4, color: "#e2e8f0" }}>
                  <strong>Overall Risk Basis:</strong> {detail.score_explanation.overall_formula}
                </div>
              )}
              <div style={{ fontSize: 12 }}>
                <strong>Score Breakdown:</strong> Website ({detail.score_explanation.website_formula}) • Payment ({detail.score_explanation.payment_formula})
                {detail.score_explanation.complaint_formula ? ` • Complaint (${detail.score_explanation.complaint_formula})` : ""}
              </div>
              {detail.score_explanation.escalation_applied && (
                <div style={{ color: "#fca5a5", fontSize: 12, marginTop: 4 }}>
                  {detail.score_explanation.escalation_reason}
                </div>
              )}
            </div>
          )}

          {webFlags.length === 0 && payFlags.length === 0 && cmpFlags.length === 0 ? (
            <div className="empty-state">No automated website, payment, or complaint red flags triggered for this record.</div>
          ) : (
            <div className="flag-list">
              {[
                ...webFlags.map((f) => ({ ...f, _group: "Website" })),
                ...payFlags.map((f) => ({ ...f, _group: "Payment" })),
                ...cmpFlags.map((f) => ({ ...f, _group: "Complaint" })),
              ].map((f, idx) => {
                const fid = f.rule_id || f.flag_id || f.id || `FLAG_${idx}`;
                const statusLabel =
                  f.officer_confirmed === true
                    ? "Officer Confirmed"
                    : f.officer_confirmed === false
                      ? "Officer Rejected"
                      : f.confidence === "Confirmed"
                        ? "Confirmed Finding"
                        : "Suspected / Unreviewed";
                return (
                  <label key={`${f._group}-${fid}-${idx}`} className="flag-item">
                    <input
                      type="checkbox"
                      checked={confirmedFlags[fid] ?? true}
                      onChange={(e) => setConfirmedFlags({ ...confirmedFlags, [fid]: e.target.checked })}
                    />
                    <div style={{ flex: 1 }}>
                      <div className="row">
                        <span>
                          <span className="trace-chip" style={{ marginRight: 6 }}>{f._group}</span>
                          <strong>[{fid}] {f.label || f.criterion || fid}</strong>{" "}
                          <span style={{ color: "#94a3b8" }}>(wt {f.weight ?? "?"})</span>
                        </span>
                        <span className={`badge ${f.officer_confirmed === true ? "Confirmed" : f.officer_confirmed === false ? "Rejected" : "pending"}`}>
                          {statusLabel}
                        </span>
                      </div>
                      <div style={{ color: "#cbd5e1", marginTop: 4 }}>{f.reason || f.description || "Triggered by risk engine rule"}</div>
                      {f.evidence && (
                        <div style={{ color: "#7dd3fc", fontSize: 11, marginTop: 3, wordBreak: "break-all" }}>
                          Evidence: {typeof f.evidence === "string" ? f.evidence : JSON.stringify(f.evidence)}
                        </div>
                      )}
                    </div>
                  </label>
                );
              })}
            </div>
          )}

          <h3>LangGraph Agentic Workflow &amp; Decision Log</h3>
          {(() => {
            const traceList = Array.isArray(detail.agent_trace) ? detail.agent_trace : [];
            const lastDetails = traceList.length > 0 ? (traceList[traceList.length - 1]?.details || {}) : {};
            const decisionLog = Array.isArray(detail.decision_log) && detail.decision_log.length > 0
              ? detail.decision_log
              : (Array.isArray(lastDetails.decision_log) ? lastDetails.decision_log : []);
            const relatedDomains = Array.isArray(detail.related_domain_investigations) && detail.related_domain_investigations.length > 0
              ? detail.related_domain_investigations
              : (Array.isArray(lastDetails.related_domain_investigations) ? lastDetails.related_domain_investigations : []);
            const deepPayment = (detail.deep_payment_analysis && detail.deep_payment_analysis.performed)
              ? detail.deep_payment_analysis
              : (lastDetails.deep_payment_analysis || {});

            return (
              <>
                {deepPayment?.performed && (
                  <div className="disclaimer-box" style={{ marginBottom: 10 }}>
                    <strong>Deep Payment Analysis Triggered (Pass {deepPayment.attempt ?? 1}):</strong>{" "}
                    Gateway=<code>{deepPayment.gateway || "Not Identified"}</code> ({deepPayment.gateway_status || "Unknown"}) •
                    VPAs: {deepPayment.upi_vpa_count ?? 0} • Crypto: {deepPayment.crypto_count ?? 0} •
                    Payment Links: {deepPayment.payment_links_count ?? 0} • QRs: {deepPayment.qr_count ?? 0}
                  </div>
                )}

                {relatedDomains.length > 0 && (
                  <div style={{ marginBottom: 10, padding: 10, borderRadius: 8, background: "#020617", border: "1px solid #1e293b" }}>
                    <strong style={{ fontSize: 12, color: "#7dd3fc" }}>
                      Related Suspect Domains Investigated (Depth-Limited: {relatedDomains.length})
                    </strong>
                    <div className="qr-grid" style={{ marginTop: 6 }}>
                      {relatedDomains.map((rd, idx) => {
                        const captureFailed = Boolean(
                          rd.ssrf_blocked
                          || !rd.site_online
                          || rd.risk_level === "Not assessed - capture failed"
                          || rd.website_risk_pct == null
                          || rd.payment_risk_pct == null
                        );
                        const badgeClass = captureFailed ? "FAILED_ACCESS" : (rd.risk_level || "pending");
                        const badgeText = rd.ssrf_blocked
                          ? "Not assessed - capture failed (SSRF Blocked)"
                          : captureFailed
                          ? "Not assessed - capture failed"
                          : `${rd.risk_level || "Low"} (${rd.website_risk_pct}%/${rd.payment_risk_pct}%)`;
                        return (
                          <div key={`${rd.domain}-${idx}`} className="qr-card">
                            <div className="row">
                              <strong>{rd.domain}</strong>
                              <span className={`badge ${badgeClass}`}>{badgeText}</span>
                            </div>
                            <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 4 }}>
                              Source: {rd.source} • Depth: {rd.depth}/{rd.max_depth ?? 2} • HTTP: {rd.http_status ?? "Offline"}
                              {rd.capture_failure_reason ? ` • ${rd.capture_failure_reason}` : ""}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {decisionLog.length > 0 && (
                  <div style={{ marginBottom: 12, padding: 10, borderRadius: 8, background: "#020617", border: "1px solid #1e293b" }}>
                    <strong style={{ fontSize: 12, color: "#cbd5e1" }}>
                      Conditional Routing Decisions ({decisionLog.length})
                    </strong>
                    <div className="trace-timeline" style={{ marginTop: 6 }}>
                      {decisionLog.map((dec, idx) => (
                        <div
                          key={dec.seq || idx}
                          className={`decision-item ${dec.condition === "depth_or_loop_cap_reached" ? "capped" : dec.triggered ? "triggered" : "skipped"}`}
                        >
                          <div className="row">
                            <strong style={{ fontSize: 11.5 }}>{dec.edge || `${dec.from_node} -> ${dec.to_node}`}</strong>
                            <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                              {dec.attempt != null && dec.cap_limit != null && (
                                <span className="trace-chip">Pass {dec.attempt}/{dec.cap_limit}</span>
                              )}
                              <span className={`badge ${dec.condition === "depth_or_loop_cap_reached" ? "Requires" : dec.triggered ? "CAPTURED" : "pending"}`}>
                                {dec.condition}
                              </span>
                            </div>
                          </div>
                          <div style={{ fontSize: 11.5, color: "#cbd5e1", marginTop: 3 }}>{dec.reason}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {traceList.length > 0 ? (
                  <div className="trace-timeline">
                    {traceList.map((step, i) => (
                      <div key={i} className={`trace-step ${step.status || "completed"}`}>
                        <div className="row">
                          <strong>Step {step.step ?? i + 1}: {step.agent}</strong>
                          <span className={`badge ${step.status === "retried_mobile" ? "Medium" : step.status === "blocked" ? "Critical" : "verified"}`}>
                            {step.status || "completed"}
                          </span>
                        </div>
                        <div style={{ color: "#e2e8f0", marginTop: 4 }}>{step.decision}</div>
                        {Array.isArray(step.sub_actions) && step.sub_actions.length > 0 && (
                          <div className="trace-meta" style={{ marginTop: 6 }}>
                            {step.sub_actions.map((sa, sIdx) => (
                              <span key={sIdx} className="trace-chip">
                                ↳ {sa.action}: {sa.reason}
                              </span>
                            ))}
                          </div>
                        )}
                        {step.details && (
                          <div className="trace-meta">
                            {Object.entries(step.details)
                              .filter(([, v]) => v !== null && v !== undefined && typeof v !== "object")
                              .slice(0, 6)
                              .map(([k, v]) => (
                                <span key={k} className="trace-chip">{k}: {String(v)}</span>
                              ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="empty-state" style={{ padding: 12 }}>
                    No LangGraph agent trace recorded for this pre-upgrade assessment.
                  </div>
                )}
              </>
            );
          })()}
        </>
      )}

      {/* Human Verification, Nodal Approval & Legal Draft Pack */}
      {showSection("verify") && (
        <>
          <h3>Analyst / Officer Verification &amp; Classification Review</h3>
          <div className="form-grid">
            <div>
              <label style={{ fontSize: 11, color: "#94a3b8" }}>Reviewer Officer ID</label>
              <input className="input" value={officerId} onChange={(e) => setOfficerId(e.target.value)} />
            </div>
            <div>
              <label style={{ fontSize: 11, color: "#94a3b8" }}>Verification Decision</label>
              <select value={verifyStatus} onChange={(e) => setVerifyStatus(e.target.value)}>
                <option value="Confirmed">Confirmed (Accept Classification)</option>
                <option value="Modified">Modified (Update Classification)</option>
                <option value="Requires Further Examination">Requires Further Examination</option>
                <option value="Rejected">Rejected</option>
                <option value="Benign/False Positive">Benign / False Positive</option>
              </select>
            </div>
            <div>
              <label style={{ fontSize: 11, color: "#94a3b8" }}>Verified Fraud Category (21 Official Types)</label>
              <select value={finalCat} onChange={(e) => setFinalCat(e.target.value)}>
                {fraudCategories.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
            <div>
              <label style={{ fontSize: 11, color: "#94a3b8" }}>Recommended Action</label>
              <select value={actionRec} onChange={(e) => setActionRec(e.target.value)}>
                <option>Notice</option>
                <option>Block</option>
                <option>Verify</option>
                <option>Monitor</option>
                <option>Other</option>
              </select>
            </div>
          </div>
          <div style={{ marginTop: 8 }}>
            <label style={{ fontSize: 11, color: "#94a3b8" }}>Reviewer Remarks</label>
            <input
              className="input"
              value={remarks}
              onChange={(e) => setRemarks(e.target.value)}
              placeholder="Document verification reasoning, red-flag checks, or examination notes..."
            />
          </div>

          <div className="notice-links">
            <button
              className="btn success"
              disabled={busy || !canVerifyDrafts}
              title={!canVerifyDrafts ? "Requires Analyst, Investigating Officer, or Nodal Officer role" : "Save verification"}
              onClick={onVerify}
            >
              Save Verification Decision
            </button>
          </div>

          {/* Nodal Officer Approval Gate */}
          <div style={{ marginTop: 12, padding: 12, borderRadius: 10, background: "#020617", border: "1px solid #1e293b" }}>
            <div className="row" style={{ marginBottom: 6 }}>
              <strong style={{ fontSize: 12.5, color: "#e2e8f0" }}>
                Nodal Officer (DIG) Approval Gate — Required Before Final Legal Drafts
              </strong>
              <span className={`badge ${badgeClass(detail.nodal_approval_status || "Pending")}`}>
                {detail.nodal_approval_status || "Pending"}
                {detail.nodal_approved_by ? ` (${detail.nodal_approved_by})` : ""}
              </span>
            </div>
            {!isHumanVerified && (
              <div style={{ fontSize: 11.5, color: "#fde047", marginBottom: 8 }}>
                Gate locked: Complete Human Verification as Confirmed or Modified before Nodal approval can proceed.
              </div>
            )}
            <div className="auth-controls">
              <input
                className="input"
                style={{ flex: 1 }}
                value={nodalRemarks}
                onChange={(e) => setNodalRemarks(e.target.value)}
                placeholder="Nodal Officer approval or rejection remarks..."
              />
              <button
                type="button"
                className="btn success"
                disabled={busy || !isNodalOfficer || !isHumanVerified}
                title={!isNodalOfficer ? "Restricted to Nodal Officer (DIG)" : "Approve draft notice generation"}
                onClick={() => onNodalApproval("Approved")}
              >
                Approve Takedown Draft
              </button>
              <button
                type="button"
                className="btn danger"
                disabled={busy || !isNodalOfficer || !isHumanVerified}
                title={!isNodalOfficer ? "Restricted to Nodal Officer (DIG)" : "Reject approval"}
                onClick={() => onNodalApproval("Rejected")}
              >
                Reject
              </button>
            </div>
          </div>

          {/* Enforcement-Ready Draft Notice Generator */}
          <div style={{ marginTop: 12, padding: 12, borderRadius: 10, background: "#020617", border: "1px solid #1e293b" }}>
            <div className="row">
              <div>
                <strong style={{ fontSize: 12.5, color: "#e2e8f0" }}>Statutory Draft Notices (DOCX &amp; PDF)</strong>
                <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 2 }}>
                  Generated files remain unissued DRAFTS for authorised legal review. No automatic submission or blocking action is initiated.
                </div>
              </div>
              <button
                className="btn"
                disabled={busy || !canGenerateNotices || !isHumanVerified || !isNodalApproved}
                onClick={onGenerateLegal}
                title={
                  !canGenerateNotices
                    ? "Requires Investigating Officer or Nodal Officer role"
                    : !isHumanVerified || !isNodalApproved
                      ? "Unlocked only after Human Verification AND Nodal Officer Approval"
                      : "Generate DOCX & PDF drafts"
                }
              >
                Generate Draft Legal Pack (DOCX &amp; PDF)
              </button>
            </div>

            {legalDocs && (
              <div className="notice-links" style={{ marginTop: 10 }}>
                {[
                  ["section_79_3b_notice", "Sec 79(3)(b) Notice Draft (.docx)"],
                  ["section_79_3b_notice_pdf", "Sec 79(3)(b) Notice Draft (.pdf)"],
                  ["section_63_4c_bsa_certificate", "Sec 63(4)(c) BSA (.docx)"],
                  ["section_63_4c_bsa_certificate_pdf", "Sec 63(4)(c) BSA (.pdf)"],
                  ["section_94_bnss_notice", "Sec 94 BNSS (.docx)"],
                  ["section_94_bnss_notice_pdf", "Sec 94 BNSS (.pdf)"],
                  ["optional_bnss_freeze_draft", "Sec 106 BNSS Draft (.docx)"],
                  ["optional_bnss_freeze_draft_pdf", "Sec 106 BNSS Draft (.pdf)"],
                ].map(([key, label]) => {
                  const fullPath = legalDocs[key];
                  if (!fullPath) return null;
                  const fn = fullPath.split(/[\\/]/).pop();
                  return (
                    <button
                      key={key}
                      type="button"
                      className="btn secondary sm"
                      onClick={() => onDownloadAuthFile(`/api/download/legal/${encodeURIComponent(fn)}`, fn)}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}

      {/* Full Screenshot Modal */}
      {zoomOpen && screenshotBlobUrl && (
        <div className="modal-backdrop" onClick={() => setZoomOpen(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="row">
              <div>
                <strong>Forensic Evidence Screenshot — {detail.domain}</strong>
                <div className="hash">SHA-256: {detail.screenshot_sha256 || "N/A"}</div>
              </div>
              <button type="button" className="btn secondary sm" onClick={() => setZoomOpen(false)}>
                Close Preview
              </button>
            </div>
            <img src={screenshotBlobUrl} alt={`Enlarged screenshot of ${detail.domain}`} />
          </div>
        </div>
      )}
    </div>
  );
}
