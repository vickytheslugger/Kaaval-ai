import { useEffect, useState } from "react";

const API = "http://127.0.0.1:8000";

const FRAUD_CATEGORIES = [
  "Phishing website",
  "Fake banking/financial website",
  "Fake e-commerce/shopping website",
  "Fake job/recruitment website",
  "Fake investment/trading website",
  "Cryptocurrency/virtual-asset scam website",
  "Fake loan website",
  "Fake customer-care/support website",
  "Fake government website",
  "Fake courier/delivery website",
  "Fake hotel/travel/ticket-booking website",
  "Fake matrimony/dating scam website",
  "Tech-support scam website",
  "Lottery/prize/reward scam website",
  "Charity/donation scam website",
  "Impersonation/brand-abuse website",
  "Malware/APK-distribution website",
  "Illegal gambling/betting/gaming website",
  "Other cyber-fraud website",
  "Suspicious website - category undetermined",
  "Benign/legitimate website",
];

function RiskBar({ label, pct, color }) {
  return (
    <div className="bar-wrap">
      <div className="row">
        <span>{label}</span>
        <strong>{pct}%</strong>
      </div>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${Math.min(100, pct)}%`, background: color }} />
      </div>
    </div>
  );
}

export default function App() {
  const [tab, setTab] = useState("review");
  const [stats, setStats] = useState(null);
  const [assessments, setAssessments] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [graph, setGraph] = useState(null);
  const [rulesYaml, setRulesYaml] = useState("");
  const [banner, setBanner] = useState("");
  const [busy, setBusy] = useState(false);

  // Officer review form state
  const [officerId, setOfficerId] = useState("SI_CyberCrime_Chennai_01");
  const [verifyStatus, setVerifyStatus] = useState("Confirmed");
  const [finalCat, setFinalCat] = useState("");
  const [actionRec, setActionRec] = useState("Notice");
  const [remarks, setRemarks] = useState("");
  const [confirmedFlags, setConfirmedFlags] = useState({});
  const [legalDocs, setLegalDocs] = useState(null);

  // Upload state
  const [ncrpFile, setNcrpFile] = useState(null);
  const [letterFile, setLetterFile] = useState(null);
  const [letterText, setLetterText] = useState("");
  const [manualComplaintId, setManualComplaintId] = useState("");
  const [autoScanLetter, setAutoScanLetter] = useState(true);
  const [txnFile, setTxnFile] = useState(null);
  const [useLlm, setUseLlm] = useState(true);

  async function loadCore() {
    try {
      const [sRes, aRes] = await Promise.all([
        fetch(`${API}/api/dashboard/stats`),
        fetch(`${API}/api/assessments`),
      ]);
      const sData = await sRes.json();
      const aData = await aRes.json();
      setStats(sData);
      setAssessments(aData);
      if (aData.length === 0) {
        setSelectedId(null);
        setDetail(null);
      } else if (!selectedId || !aData.some((x) => x.id === selectedId)) {
        setSelectedId(aData[0].id);
      } else {
        loadDetail(selectedId);
      }
    } catch (e) {
      setBanner("Cannot reach Zone A FastAPI on http://127.0.0.1:8000 — start Uvicorn first.");
    }
  }

  async function loadDetail(id) {
    if (!id) return;
    setLegalDocs(null);
    try {
      const res = await fetch(`${API}/api/assessments/${id}`);
      if (!res.ok) {
        const errText = await res.text();
        setBanner(`Inspector API Error (${res.status}): ${errText}`);
        return;
      }
      const d = await res.json();
      setDetail(d);
    } catch (e) {
      setBanner(`Failed to load assessment detail: ${e.message}`);
    }
    setFinalCat(d.officer_final_category || d.ai_fraud_type || "");
    setVerifyStatus(
      d.officer_verification_status && d.officer_verification_status !== "Pending"
        ? d.officer_verification_status
        : "Confirmed"
    );
    setActionRec(d.action_recommended || "Notice");
    setRemarks(d.officer_remarks || "");
    const initFlags = {};
    (d.website_red_flags || []).forEach((f) => {
      initFlags[f.rule_id] = f.officer_confirmed !== false;
    });
    setConfirmedFlags(initFlags);
  }

  async function loadGraph() {
    const res = await fetch(`${API}/api/graph/transactions`);
    setGraph(await res.json());
  }

  async function loadRules() {
    const res = await fetch(`${API}/api/rules`);
    const data = await res.json();
    setRulesYaml(data.raw_yaml || "");
  }

  useEffect(() => {
    loadCore();
  }, []);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
  }, [selectedId]);

  useEffect(() => {
    if (tab === "graph") loadGraph();
    if (tab === "rules") loadRules();
  }, [tab]);

  async function handleRunPipeline() {
    setBusy(true);
    setBanner("Running Zone A -> Zone B sandboxed capture, SHA-256 verification & dual risk scoring...");
    try {
      const res = await fetch(`${API}/api/pipeline/run`, { method: "POST" });
      const data = await res.json();
      setBanner(`Pipeline complete: ${data.domains_evaluated} domains evaluated across Zone A & Zone B.`);
      await loadCore();
      if (selectedId) await loadDetail(selectedId);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify() {
    if (!detail) return;
    setBusy(true);
    const confirmedIds = Object.entries(confirmedFlags).filter(([, v]) => v).map(([k]) => k);
    const rejectedIds = Object.entries(confirmedFlags).filter(([, v]) => !v).map(([k]) => k);
    try {
      const res = await fetch(`${API}/api/assessments/${detail.id}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          officer_id: officerId,
          verification_status: verifyStatus,
          final_category: finalCat,
          confirmed_flag_ids: confirmedIds,
          rejected_flag_ids: rejectedIds,
          remarks,
          action_recommended: actionRec,
        }),
      });
      const data = await res.json();
      setBanner(`Officer decision logged (${data.status}) -> ${data.final_category}`);
      await loadCore();
      await loadDetail(detail.id);
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateLegal() {
    if (!detail) return;
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/assessments/${detail.id}/generate-legal`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Gate Blocked: ${data.detail}`);
      } else {
        setLegalDocs(data.generated_documents);
        setBanner(`Statutory Legal Pack generated & signed for ${detail.domain}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveRules() {
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/rules`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_yaml: rulesYaml, officer_id: officerId }),
      });
      const data = await res.json();
      if (!res.ok) setBanner(`YAML Error: ${data.detail}`);
      else setBanner("config/rules.yaml saved & audit-logged! Click 'Run Zone B Pipeline' to re-score.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteComplaint(ncrpId, e) {
    if (e) e.stopPropagation();
    if (!ncrpId) return;
    const confirmed = window.confirm(
      `Permanently delete complaint ${ncrpId} along with its indicators, assessments, and captured evidence files?\n\n(An immutable DELETE_COMPLAINT record will remain in audit_log.)`
    );
    if (!confirmed) return;

    setBusy(true);
    setBanner(`Deleting complaint ${ncrpId}...`);
    try {
      const safeId = String(ncrpId).split("/").map(encodeURIComponent).join("/");
      const res = await fetch(`${API}/api/complaints/${safeId}?deleted_by=officer_ui`, {
        method: "DELETE",
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Delete failed: ${data.detail || res.statusText}`);
      } else {
        setBanner(data.message || `Deleted complaint ${ncrpId}.`);
        setSelectedId(null);
        setDetail(null);
        await loadCore();
      }
    } catch (err) {
      setBanner(`Delete error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleUpload(endpoint, fileObj, label) {
    if (!fileObj) return;
    setBusy(true);
    setBanner(`Uploading ${label} (${fileObj.name})...`);
    try {
      const fd = new FormData();
      fd.append("file", fileObj);
      const res = await fetch(`${API}${endpoint}`, { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Error (${label}): ${data.detail || JSON.stringify(data).slice(0, 180)}`);
      } else {
        setBanner(data.message || `${label} ingested: ${JSON.stringify(data).slice(0, 180)}...`);
        await loadCore();
      }
    } finally {
      setBusy(false);
    }
  }

  // Layout coordinates for SVG Mule Transaction Graph
  const renderGraphSvg = () => {
    if (!graph || !graph.nodes?.length) return <p style={{ padding: 16 }}>No transactions loaded yet.</p>;
    const origins = graph.nodes.filter((n) => n.in_degree === 0);
    const mules = graph.nodes.filter((n) => n.in_degree > 0 && n.flagged_for_investigation);
    const exits = graph.nodes.filter((n) => n.in_degree > 0 && !n.flagged_for_investigation);

    const pos = {};
    origins.forEach((n, i) => (pos[n.id] = { x: 130, y: 70 + i * 78 }));
    mules.forEach((n, i) => (pos[n.id] = { x: 500, y: 110 + i * 130 }));
    exits.forEach((n, i) => (pos[n.id] = { x: 870, y: 90 + i * 100 }));
    const height = Math.max(420, Math.max(origins.length, mules.length, exits.length) * 95 + 80);

    return (
      <div className="graph-wrap">
        <svg width="1040" height={height} viewBox={`0 0 1040 ${height}`}>
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
            </marker>
          </defs>
          {graph.edges.map((e, idx) => {
            const s = pos[e.source];
            const t = pos[e.target];
            if (!s || !t) return null;
            const mx = (s.x + t.x) / 2;
            const my = (s.y + t.y) / 2 - 6;
            return (
              <g key={idx}>
                <line x1={s.x + 85} y1={s.y} x2={t.x - 95} y2={t.y} stroke="#475569" strokeWidth="2" markerEnd="url(#arrow)" />
                <text x={mx} y={my} fill="#94a3b8" fontSize="11" textAnchor="middle">
                  Rs {e.amount_inr.toLocaleString("en-IN")} ({e.payment_rail})
                </text>
              </g>
            );
          })}
          {graph.nodes.map((n) => {
            const p = pos[n.id];
            if (!p) return null;
            const stroke = n.flagged_for_investigation ? "#ef4444" : n.in_degree === 0 ? "#38bdf8" : "#f59e0b";
            const fill = n.flagged_for_investigation ? "#2a0e14" : "#0f172a";
            return (
              <g key={n.id} transform={`translate(${p.x - 90}, ${p.y - 26})`}>
                <rect width="180" height="52" rx="10" fill={fill} stroke={stroke} strokeWidth={n.flagged_for_investigation ? 2.5 : 1.5} />
                <text x="90" y="21" fill="#f8fafc" fontSize="11" fontWeight="700" textAnchor="middle">
                  {n.id.length > 22 ? n.id.slice(0, 20) + ".." : n.id}
                </text>
                <text x="90" y="38" fill={stroke} fontSize="10" textAnchor="middle">
                  {n.flagged_for_investigation ? `INVESTIGATE • In: Rs ${n.total_in_inr.toLocaleString("en-IN")}` : n.role}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    );
  };

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <h1>KAAVAL-AI — Cyber Patrolling & Forensic Command Center</h1>
          <span>Tamil Nadu Police Cyber Crime Wing • Local Offline Core + Sandboxed Capture • Pure EN / Tamil / Tanglish</span>
        </div>
        <div className="zone-pills">
          <span className="pill">Zone A: Offline Core</span>
          <span className="pill blue">Zone B: Sandboxed Playwright</span>
          <button className="btn" disabled={busy} onClick={handleRunPipeline}>
            {busy ? "Running..." : "Run Zone B Pipeline"}
          </button>
          <a className="btn secondary" href={`${API}/api/download/report`} style={{ textDecoration: "none" }}>
            Export 24-Col XLSX
          </a>
        </div>
      </header>

      {banner && <div className="alert-msg">{banner}</div>}

      {stats && (
        <section className="kpi-grid">
          <div className="kpi"><div className="label">NCRP Complaints</div><div className="val">{stats.total_complaints}</div></div>
          <div className="kpi"><div className="label">Domains Assessed</div><div className="val cyan">{stats.domains_assessed}</div></div>
          <div className="kpi"><div className="label">Critical / High Risk</div><div className="val crit">{stats.critical_high_risk}</div></div>
          <div className="kpi"><div className="label">Officer Verified</div><div className="val ok">{stats.officer_verified}</div></div>
          <div className="kpi"><div className="label">SHA-256 Vault Records</div><div className="val">{stats.hashed_screenshots}</div></div>
          <div className="kpi"><div className="label">Mule Accounts Flagged</div><div className="val crit">{stats.flagged_mule_accounts}</div></div>
        </section>
      )}

      <nav className="tabs">
        <button className={`tab ${tab === "review" ? "active" : ""}`} onClick={() => setTab("review")}>
          1. Officer Review & Legal Pack
        </button>
        <button className={`tab ${tab === "graph" ? "active" : ""}`} onClick={() => setTab("graph")}>
          2. Mule Transaction Graph (NetworkX)
        </button>
        <button className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => setTab("rules")}>
          3. Zero-Code Policy Editor (rules.yaml)
        </button>
        <button className={`tab ${tab === "ingest" ? "active" : ""}`} onClick={() => setTab("ingest")}>
          4. Ingest NCRP & UPI Files
        </button>
      </nav>

      {tab === "review" && (
        <div className="split">
          <div className="card">
            <h2>Prioritized Cyber Patrolling Queue ({assessments.length})</h2>
            {assessments.map((a) => (
              <div
                key={a.id}
                className={`queue-item ${selectedId === a.id ? "selected" : ""}`}
                onClick={() => setSelectedId(a.id)}
              >
                <div className="row">
                  <strong style={{ fontSize: 13 }}>{a.domain}</strong>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span className={`badge ${a.risk_level}`}>{a.risk_level}</span>
                    <button
                      type="button"
                      title="Delete complaint"
                      disabled={busy}
                      onClick={(e) => handleDeleteComplaint(a.ncrp_complaint_id, e)}
                      style={{
                        background: "transparent",
                        border: "1px solid #ef444466",
                        color: "#f87171",
                        borderRadius: 6,
                        padding: "1px 6px",
                        fontSize: 11,
                        cursor: "pointer",
                        lineHeight: 1.4,
                      }}
                    >
                      ?
                    </button>
                  </div>
                </div>
                <div className="row" style={{ marginTop: 4, fontSize: 11, color: "#94a3b8" }}>
                  <span>{a.ncrp_complaint_id} • {a.ai_fraud_type}</span>
                  <span className={`badge ${a.officer_verification_status === "Confirmed" ? "verified" : "pending"}`}>
                    {a.officer_verification_status}
                  </span>
                </div>
                <div className="bars">
                  <RiskBar label="Website Risk" pct={a.website_risk_pct} color="#ef4444" />
                  <RiskBar label="Payment Risk" pct={a.payment_risk_pct} color="#f59e0b" />
                </div>
              </div>
            ))}
          </div>

          <div className="card">
            {!detail ? (
              <p>Select a domain from the queue to inspect forensic evidence.</p>
            ) : (
              <>
                <div className="row">
                  <div>
                    <h2 style={{ marginBottom: 2 }}>{detail.domain}</h2>
                    <span style={{ fontSize: 12, color: "#94a3b8" }}>
                      {detail.ncrp_complaint_id} • Language: <strong>{detail.language_tag}</strong> • Correlation: <strong>{detail.correlation_status}</strong>
                    </span>
                  </div>
                  <span className={`badge ${detail.risk_level}`} style={{ fontSize: 13, padding: "5px 12px" }}>
                    {detail.risk_level} (Web {detail.website_risk_pct}% | Pay {detail.payment_risk_pct}%)
                  </span>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, marginTop: 8 }}>
                  <h3 style={{ margin: 0 }}>NCRP Complaint Narrative</h3>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      handleDeleteComplaint(
                        detail.ncrp_complaint_id || assessments.find((x) => x.id === selectedId)?.ncrp_complaint_id
                      )
                    }
                    style={{
                      background: "#7f1d1d",
                      border: "1px solid #ef4444",
                      color: "#fecaca",
                      borderRadius: 6,
                      padding: "5px 10px",
                      fontSize: 12,
                      fontWeight: 600,
                      cursor: "pointer",
                    }}
                  >
                    Delete Complaint
                  </button>
                </div>
                <div style={{ background: "#020617", padding: 10, borderRadius: 8, fontSize: 13, border: "1px solid #1e293b" }}>
                  {detail.raw_narrative}
                </div>

                {detail.capture_failure_reason ? (
                  <div className="offline-banner">
                    <strong>Offline / Capture Failure Logged (Req d):</strong> {detail.capture_failure_reason}. Content checks dropped from risk denominator; domain/correlation evidence preserved.
                  </div>
                ) : (
                  <>
                    <h3>Zone B Forensic Screenshot & SHA-256 Chain</h3>
                    <div className="screenshot-box">
                      {detail.screenshot_url ? (
                        <img
                          src={`${API}${detail.screenshot_url}`}
                          alt={detail.domain}
                          onError={(e) => {
                            e.currentTarget.style.display = "none";
                          }}
                        />
                      ) : (
                        <p style={{ fontSize: 12, color: "#94a3b8" }}>No screenshot artifact available.</p>
                      )}
                      <div style={{ marginTop: 8 }}>
                        <div className="hash">Screenshot SHA-256: {detail.screenshot_sha256 || "N/A"}</div>
                        <div className="hash">Vault Chain Hash: {detail.record_hash}</div>
                      </div>
                    </div>
                  </>
                )}

                {detail.detected_elements?.decoded_qr_payloads?.length > 0 && (
                  <div className="qr-banner">
                    <strong>Decoded Embedded UPI QR Payload (pyzbar):</strong>{" "}
                    <code>{detail.detected_elements.decoded_qr_payloads.join(" | ")}</code>
                  </div>
                )}

                <h3>Domain, Hosting & Payment Telemetry</h3>
                <div className="intel-grid">
                  <div className="intel-cell"><div className="k">Registrar</div><div className="v">{detail.domain_intel?.registrar || "Unknown"}</div></div>
                  <div className="intel-cell"><div className="k">Domain Age</div><div className="v">{detail.domain_intel?.domain_age_days ?? "Unknown"} days</div></div>
                  <div className="intel-cell"><div className="k">Hosting IP / CDN</div><div className="v">{detail.domain_intel?.ip || "N/A"} ({detail.domain_intel?.cdn_proxy || "None"})</div></div>
                  <div className="intel-cell"><div className="k">Payment Modes</div><div className="v">{(detail.payment_modes || []).join(", ") || "None"}</div></div>
                  <div className="intel-cell"><div className="k">AI Fraud Type</div><div className="v">{detail.ai_fraud_type} ({Math.round((detail.ai_confidence || 0) * 100)}%)</div></div>
                  <div className="intel-cell"><div className="k">Final URL</div><div className="v">{detail.final_url || "Offline"}</div></div>
                </div>

                <h3>Triggered Red Flags — Confirm / Reject per Indicator</h3>
                <div className="flag-list">
                  {[...(detail.website_red_flags || []), ...(detail.payment_red_flags || [])].map((f) => (
                    <label key={f.rule_id} className="flag-item">
                      <input
                        type="checkbox"
                        checked={confirmedFlags[f.rule_id] ?? true}
                        onChange={(e) => setConfirmedFlags({ ...confirmedFlags, [f.rule_id]: e.target.checked })}
                      />
                      <div>
                        <strong>[{f.rule_id}] {f.label}</strong> <span style={{ color: "#94a3b8" }}>(wt {f.weight})</span>
                        <div style={{ color: "#cbd5e1", marginTop: 2 }}>{f.reason}</div>
                      </div>
                    </label>
                  ))}
                </div>

                <h3>Human-in-the-Loop Officer Verification & Statutory Notices</h3>
                <div className="form-grid">
                  <div>
                    <label style={{ fontSize: 11, color: "#94a3b8" }}>Officer ID</label>
                    <input className="input" value={officerId} onChange={(e) => setOfficerId(e.target.value)} />
                  </div>
                  <div>
                    <label style={{ fontSize: 11, color: "#94a3b8" }}>Verification Status</label>
                    <select value={verifyStatus} onChange={(e) => setVerifyStatus(e.target.value)}>
                      <option>Confirmed</option>
                      <option>Requires Further Examination</option>
                      <option>Rejected</option>
                      <option>Benign/False Positive</option>
                    </select>
                  </div>
                  <div>
                    <label style={{ fontSize: 11, color: "#94a3b8" }}>Final Fraud Category (21 Official Types)</label>
                    <select value={finalCat} onChange={(e) => setFinalCat(e.target.value)}>
                      {FRAUD_CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
                    </select>
                  </div>
                  <div>
                    <label style={{ fontSize: 11, color: "#94a3b8" }}>Action Recommended</label>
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
                  <label style={{ fontSize: 11, color: "#94a3b8" }}>Officer Remarks</label>
                  <input className="input" value={remarks} onChange={(e) => setRemarks(e.target.value)} placeholder="Enter verification notes for statutory record..." />
                </div>

                <div className="notice-links">
                  <button className="btn success" disabled={busy} onClick={handleVerify}>
                    Save Officer Verification
                  </button>
                  <button
                    className="btn"
                    disabled={busy || detail.officer_verification_status !== "Confirmed"}
                    onClick={handleGenerateLegal}
                    title="Unlocked only after Officer confirms this assessment"
                  >
                    Generate Statutory Legal Pack (Sec 79 + Sec 63 BSA + BNSS)
                  </button>
                </div>

                {legalDocs && (
                  <div className="notice-links" style={{ marginTop: 12 }}>
                    <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.section_79_3b_notice.split("/").pop()}`}>
                      Download Sec 79(3)(b) Notice (.docx)
                    </a>
                    <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.section_63_4c_bsa_certificate.split("/").pop()}`}>
                      Download Sec 63(4)(c) BSA Part A & B (.docx)
                    </a>
                    <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.optional_bnss_freeze_draft.split("/").pop()}`}>
                      Download BNSS Freeze Draft (.docx)
                    </a>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {tab === "graph" && (
        <div className="card">
          <div className="row" style={{ marginBottom: 10 }}>
            <div>
              <h2>Mule-Account & Repeated Beneficiary Transaction Graph (NetworkX)</h2>
              <span style={{ fontSize: 12, color: "#fde047" }}>
                {graph?.summary?.disclaimer || "Pattern triggers officer investigation only; does not label any account holder as a criminal."}
              </span>
            </div>
            <button className="btn secondary" onClick={loadGraph}>Refresh Graph</button>
          </div>
          {renderGraphSvg()}
          <h3>Investigative Alerts ({graph?.investigative_alerts?.length || 0})</h3>
          <div className="intel-grid">
            {(graph?.investigative_alerts || []).map((al) => (
              <div key={al.account} className="intel-cell" style={{ borderColor: "#ef4444" }}>
                <div className="v" style={{ color: "#fca5a5" }}>{al.account}</div>
                <div className="k" style={{ marginTop: 4 }}>
                  In: Rs {al.total_in_inr.toLocaleString("en-IN")} ({al.in_degree} senders) • Out: Rs {al.total_out_inr.toLocaleString("en-IN")}
                </div>
                <ul style={{ marginLeft: 16, marginTop: 6, fontSize: 11, color: "#cbd5e1" }}>
                  {al.triggers.map((t, i) => <li key={i}>{t}</li>)}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "rules" && (
        <div className="card">
          <div className="row" style={{ marginBottom: 10 }}>
            <div>
              <h2>Zero-Code Risk Policy Editor (config/rules.yaml — Section D)</h2>
              <span style={{ fontSize: 12, color: "#94a3b8" }}>
                Edit red-flag weights or thresholds live without writing code. Every change is audit-logged in PostgreSQL.
              </span>
            </div>
            <button className="btn success" disabled={busy} onClick={handleSaveRules}>Save & Audit-Log YAML</button>
          </div>
          <textarea className="yaml" value={rulesYaml} onChange={(e) => setRulesYaml(e.target.value)} />
        </div>
      )}

      {tab === "ingest" && (
        <div className="form-grid">
          <div className="card" style={{ border: "1px solid #38bdf8" }}>
            <h2>Upload Real Citizen Complaint Letter (.pdf / .docx / .doc / .txt)</h2>
            <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 12 }}>
              Production Station Intake: Extracts URLs, domains, UPI IDs & phones from PDF/Word letters (English, Tamil, Tanglish) and runs live Zone B evidence capture with zero duplicates.
            </p>
            <input
              type="text"
              className="input"
              placeholder="Optional NCRP / CSR / Station Ref ID (auto-detected from letter if blank)"
              value={manualComplaintId}
              onChange={(e) => setManualComplaintId(e.target.value)}
              style={{ marginBottom: 10 }}
            />
            <input
              type="file"
              className="input"
              accept=".pdf,.docx,.doc,.txt"
              onChange={(e) => setLetterFile(e.target.files?.[0] || null)}
            />
            <textarea
              className="input"
              rows={4}
              placeholder="Or paste raw complaint letter text directly (English / Tamil / Tanglish) if not uploading a file..."
              value={letterText}
              onChange={(e) => setLetterText(e.target.value)}
              style={{ marginTop: 10, resize: "vertical", fontFamily: "inherit" }}
            />
            <label style={{ display: "flex", gap: 8, marginTop: 10, fontSize: 13 }}>
              <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
              Enable local Ollama qwen3.5:4b indicator extraction
            </label>
            <label style={{ display: "flex", gap: 8, marginTop: 6, fontSize: 13 }}>
              <input type="checkbox" checked={autoScanLetter} onChange={(e) => setAutoScanLetter(e.target.checked)} />
              Auto-run live Zone B scan immediately on upload (incremental ? zero duplicates)
            </label>
            <button
              className="btn"
              style={{ marginTop: 12 }}
              disabled={busy || (!letterFile && !letterText.trim())}
              onClick={() => {
                const payloadFile =
                  letterFile ||
                  new File([letterText.trim()], "pasted_complaint_letter.txt", { type: "text/plain" });
                const cidParam = manualComplaintId.trim()
                  ? `&complaint_id=${encodeURIComponent(manualComplaintId.trim())}`
                  : "";
                handleUpload(
                  `/api/ingest/letter?use_llm=${useLlm}&auto_scan=${autoScanLetter}${cidParam}`,
                  payloadFile,
                  "Real Citizen Complaint Letter"
                );
              }}
            >
              Ingest & Investigate Complaint Letter
            </button>
          </div>

          <div className="card">
            <h2>Upload NCRP Complaint Export (.xlsx / .csv)</h2>
            <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 12 }}>
              Extracts URLs, domains, UPI IDs, phones & social handles across Pure English, Pure Tamil & Pure Tanglish using Regex + Ollama qwen3.5:4b.
            </p>
            <input type="file" className="input" accept=".xlsx,.csv" onChange={(e) => setNcrpFile(e.target.files?.[0])} />
            <label style={{ display: "flex", gap: 8, marginTop: 10, fontSize: 13 }}>
              <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
              Enable local Ollama qwen3.5:4b structured extraction
            </label>
            <button
              className="btn"
              style={{ marginTop: 12 }}
              disabled={busy || !ncrpFile}
              onClick={() => handleUpload(`/api/ingest/ncrp?use_llm=${useLlm}`, ncrpFile, "NCRP Complaints")}
            >
              Ingest NCRP File
            </button>
          </div>

          <div className="card">
            <h2>Upload UPI / IMPS Transaction Log (.csv)</h2>
            <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 12 }}>
              Feeds the NetworkX directed account-to-account graph to flag repeated beneficiaries and fan-in/fan-out patterns for officer review.
            </p>
            <input type="file" className="input" accept=".csv" onChange={(e) => setTxnFile(e.target.files?.[0])} />
            <button
              className="btn"
              style={{ marginTop: 12 }}
              disabled={busy || !txnFile}
              onClick={() => handleUpload("/api/ingest/transactions", txnFile, "UPI Transaction Log")}
            >
              Ingest Transaction Log
            </button>
          </div>
        </div>
      )}
    </div>
  );
}