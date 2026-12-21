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

const ROLE_LABELS = {
  analyst: "Analyst",
  investigating_officer: "Investigating Officer",
  nodal_officer: "Nodal Officer (DIG)",
};

const STATION_PRESETS = [
  { username: "analyst_ccw", label: "Cyber Analyst (Ingest & Scan)", defaultPass: "kaaval-analyst-2026" },
  { username: "io_chennai_01", label: "Investigating Officer (Verify & BNSS/BSA)", defaultPass: "kaaval-io-2026" },
  { username: "dig_nodal_tn", label: "Nodal Officer DIG (Sec 79 Approval & Delete)", defaultPass: "kaaval-nodal-2026" },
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
  const [fraudRing, setFraudRing] = useState(null);
  const [graphView, setGraphView] = useState("fraud_ring");
  const [syndicatesOnly, setSyndicatesOnly] = useState(false);
  const [selectedCluster, setSelectedCluster] = useState(null);
  const [monitorStatus, setMonitorStatus] = useState(null);
  const [monitorHistory, setMonitorHistory] = useState([]);
  const [driftOnly, setDriftOnly] = useState(false);
  const [rulesYaml, setRulesYaml] = useState("");
  const [banner, setBanner] = useState("");
  const [busy, setBusy] = useState(false);

  // Auth / RBAC session state
  const [authToken, setAuthToken] = useState(() => localStorage.getItem("kaaval_auth_token") || "");
  const [authUser, setAuthUser] = useState(() => {
    try {
      const raw = localStorage.getItem("kaaval_auth_user");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  });
  const [loginUsername, setLoginUsername] = useState("io_chennai_01");
  const [loginPassword, setLoginPassword] = useState("kaaval-io-2026");

  // Officer review form state
  const [officerId, setOfficerId] = useState(() => authUser?.officer_id || "SI_CyberCrime_Chennai_01");
  const [verifyStatus, setVerifyStatus] = useState("Confirmed");
  const [finalCat, setFinalCat] = useState("");
  const [actionRec, setActionRec] = useState("Notice");
  const [remarks, setRemarks] = useState("");
  const [confirmedFlags, setConfirmedFlags] = useState({});
  const [legalDocs, setLegalDocs] = useState(null);
  const [nodalRemarks, setNodalRemarks] = useState("");

  // Upload state
  const [ncrpFile, setNcrpFile] = useState(null);
  const [letterFile, setLetterFile] = useState(null);
  const [letterText, setLetterText] = useState("");
  const [manualComplaintId, setManualComplaintId] = useState("");
  const [autoScanLetter, setAutoScanLetter] = useState(true);
  const [txnFile, setTxnFile] = useState(null);
  const [useLlm, setUseLlm] = useState(true);

  const userRole = authUser?.role || null;
  const canIngestScan = ["analyst", "investigating_officer", "nodal_officer"].includes(userRole);
  const canVerifyDrafts = ["investigating_officer", "nodal_officer"].includes(userRole);
  const isNodalOfficer = userRole === "nodal_officer";

  function authHeaders(extra = {}) {
    return authToken ? { ...extra, Authorization: `Bearer ${authToken}` } : { ...extra };
  }

  async function handleLogin(e) {
    if (e) e.preventDefault();
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: loginUsername, password: loginPassword }),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Auth Error: ${data.detail || "Invalid credentials"}`);
        return;
      }
      localStorage.setItem("kaaval_auth_token", data.access_token);
      localStorage.setItem("kaaval_auth_user", JSON.stringify(data.user));
      setAuthToken(data.access_token);
      setAuthUser(data.user);
      setOfficerId(data.user.officer_id);
      setBanner(`Signed in as ${data.user.display_name} (${ROLE_LABELS[data.user.role] || data.user.role}).`);
    } catch (err) {
      setBanner(`Login failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    if (authToken) {
      try {
        await fetch(`${API}/api/auth/logout`, { method: "POST", headers: authHeaders() });
      } catch {
        // Ignore network errors on logout
      }
    }
    localStorage.removeItem("kaaval_auth_token");
    localStorage.removeItem("kaaval_auth_user");
    setAuthToken("");
    setAuthUser(null);
    setBanner("Signed out of station session.");
  }

  async function loadCore() {
    try {
      const [sRes, aRes, mRes] = await Promise.all([
        fetch(`${API}/api/dashboard/stats`),
        fetch(`${API}/api/assessments`),
        fetch(`${API}/api/monitor/status`),
      ]);
      const sData = await sRes.json();
      const aData = await aRes.json();
      const mData = mRes.ok ? await mRes.json() : null;
      setStats(sData);
      setAssessments(aData);
      if (mData) setMonitorStatus(mData);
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
      setFinalCat(d.officer_final_category || d.ai_fraud_type || "");
      setVerifyStatus(
        d.officer_verification_status && d.officer_verification_status !== "Pending"
          ? d.officer_verification_status
          : "Confirmed"
      );
      setActionRec(d.action_recommended || "Notice");
      setRemarks(d.officer_remarks || "");
      setNodalRemarks(d.nodal_remarks || "");
      const initFlags = {};
      (d.website_red_flags || []).forEach((f) => {
        initFlags[f.rule_id] = f.officer_confirmed !== false;
      });
      setConfirmedFlags(initFlags);
    } catch (e) {
      setBanner(`Failed to load assessment detail: ${e.message}`);
    }
  }

  async function loadGraph(onlySyndicates = syndicatesOnly) {
    const [txRes, ringRes] = await Promise.all([
      fetch(`${API}/api/graph/transactions`),
      fetch(`${API}/api/graph/fraud-ring?syndicates_only=${onlySyndicates}`),
    ]);
    setGraph(await txRes.json());
    setFraudRing(await ringRes.json());
  }

  async function loadMonitor(onlyDrift = driftOnly) {
    try {
      const [stRes, hiRes] = await Promise.all([
        fetch(`${API}/api/monitor/status`),
        fetch(`${API}/api/monitor/history?drift_only=${onlyDrift}&limit=50`),
      ]);
      if (stRes.ok) setMonitorStatus(await stRes.json());
      if (hiRes.ok) setMonitorHistory(await hiRes.json());
    } catch (e) {
      setBanner(`Monitoring load failed: ${e.message}`);
    }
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
    if (tab === "graph") loadGraph(syndicatesOnly);
    if (tab === "rules") loadRules();
    if (tab === "monitor") loadMonitor(driftOnly);
  }, [tab]);

  async function handleRunPipeline() {
    setBusy(true);
    setBanner("Running LangGraph 4-agent workflow (Triage -> SandboxInvestigator -> Correlation -> LegalDrafting)...");
    try {
      const res = await fetch(`${API}/api/pipeline/run`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Access Denied (${res.status}): ${data.detail}`);
        return;
      }
      setBanner(`LangGraph pipeline complete: ${data.domains_evaluated} domains evaluated across 4 agents (Redis cache hits: ${data.cache_hits || 0}).`);
      await loadCore();
      if (selectedId) await loadDetail(selectedId);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunMonitor() {
    setBusy(true);
    setBanner("Running live Zone B drift check on active/flagged domains...");
    try {
      const res = await fetch(`${API}/api/monitor/run`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Monitor Blocked (${res.status}): ${data.detail}`);
        return;
      }
      setBanner(
        data.status === "skipped"
          ? data.reason
          : `Monitoring complete: ${data.monitored_domains} domain(s) checked, ${data.drift_alerts} drift alert(s) detected.`
      );
      await loadMonitor(driftOnly);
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
        headers: authHeaders({ "Content-Type": "application/json" }),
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
      if (!res.ok) {
        setBanner(`Access Denied (${res.status}): ${data.detail}`);
        return;
      }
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
      const res = await fetch(`${API}/api/assessments/${detail.id}/generate-legal`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Gate Blocked (${res.status}): ${data.detail}`);
      } else {
        setLegalDocs(data.generated_documents);
        setBanner(
          data.generated_documents?.section_79_3b_notice
            ? `Full Statutory Legal Pack generated for ${detail.domain}.`
            : `BNSS & Sec 63 BSA drafts generated for ${detail.domain} (${data.section_79_3b_status}).`
        );
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleNodalApproval(decision = "Approved") {
    if (!detail) return;
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/assessments/${detail.id}/approve-takedown`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ decision, remarks: nodalRemarks }),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Nodal Approval Blocked (${res.status}): ${data.detail}`);
        return;
      }
      if (data.section_79_3b_notice) {
        setLegalDocs((prev) => ({ ...(prev || {}), section_79_3b_notice: data.section_79_3b_notice }));
      }
      setBanner(`Nodal Officer (${data.nodal_approved_by}) ${data.status} Sec 79(3)(b) takedown for ${detail.domain}.`);
      await loadCore();
      await loadDetail(detail.id);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveRules() {
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/rules`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ raw_yaml: rulesYaml, officer_id: officerId }),
      });
      const data = await res.json();
      if (!res.ok) setBanner(`YAML Error (${res.status}): ${data.detail}`);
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
      const res = await fetch(`${API}/api/complaints/${safeId}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Delete failed (${res.status}): ${data.detail || res.statusText}`);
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
      const res = await fetch(`${API}${endpoint}`, {
        method: "POST",
        headers: authHeaders(),
        body: fd,
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner(`Error (${label}, ${res.status}): ${data.detail || JSON.stringify(data).slice(0, 180)}`);
      } else {
        setBanner(data.message || `${label} ingested: ${JSON.stringify(data).slice(0, 180)}...`);
        await loadCore();
      }
    } finally {
      setBusy(false);
    }
  }

  const NODE_COLORS = {
    complaint: "#38bdf8",
    domain: "#f97316",
    hosting_ip: "#a855f7",
    registrar_asn: "#14b8a6",
    upi_id: "#ec4899",
    phone: "#22c55e",
    bank_acc: "#eab308",
  };

  const renderFraudRingSvg = () => {
    if (!fraudRing || !fraudRing.nodes?.length) {
      return <p style={{ padding: 16, color: "#94a3b8" }}>No ingested complaints or indicators yet.</p>;
    }

    const clustersMap = new Map();
    fraudRing.nodes.forEach((n) => {
      const key = n.cluster_id || "CASE-00";
      if (!clustersMap.has(key)) clustersMap.set(key, []);
      clustersMap.get(key).push(n);
    });

    const orderedClusters = Array.from(clustersMap.entries()).sort((a, b) => {
      const aSyn = a[1].some((x) => x.is_syndicate) ? 1 : 0;
      const bSyn = b[1].some((x) => x.is_syndicate) ? 1 : 0;
      if (aSyn !== bSyn) return bSyn - aSyn;
      return b[1].length - a[1].length;
    });

    const pos = {};
    const clusterBoxes = [];
    let yCursor = 24;

    orderedClusters.forEach(([cid, cnodes]) => {
      const compNodes = cnodes.filter((n) => n.node_type === "complaint");
      const domNodes = cnodes.filter((n) => n.node_type === "domain");
      const infraNodes = cnodes.filter((n) => ["hosting_ip", "registrar_asn"].includes(n.node_type));
      const payNodes = cnodes.filter((n) => ["upi_id", "phone", "bank_acc"].includes(n.node_type));

      const maxRows = Math.max(compNodes.length, domNodes.length, infraNodes.length, payNodes.length, 1);
      const boxHeight = Math.max(88, maxRows * 58 + 38);
      const isSyn = cnodes.some((n) => n.is_syndicate);

      clusterBoxes.push({
        cid,
        isSyn,
        y: yCursor,
        height: boxHeight,
        complaintCount: compNodes.length,
      });

      const placeCol = (arr, x) => {
        arr.forEach((n, idx) => {
          pos[n.id] = { x, y: yCursor + 46 + idx * 54 };
        });
      };
      placeCol(compNodes, 130);
      placeCol(domNodes, 410);
      placeCol(infraNodes, 700);
      placeCol(payNodes, 960);

      yCursor += boxHeight + 18;
    });

    const svgHeight = Math.max(360, yCursor + 12);

    return (
      <div className="graph-wrap">
        <svg width="1100" height={svgHeight} viewBox={`0 0 1100 ${svgHeight}`}>
          {clusterBoxes.map((b) => {
            const highlighted = selectedCluster === b.cid;
            if (!b.isSyn && !highlighted) return null;
            return (
              <g key={b.cid}>
                <rect
                  x="16"
                  y={b.y}
                  width="1068"
                  height={b.height}
                  rx="12"
                  fill={highlighted ? "rgba(239,68,68,0.09)" : "rgba(239,68,68,0.04)"}
                  stroke={highlighted ? "#f87171" : "#ef4444"}
                  strokeWidth={highlighted ? 2 : 1.2}
                  strokeDasharray="6 4"
                />
                <text x="28" y={b.y + 18} fill="#fca5a5" fontSize="11" fontWeight="700">
                  {b.cid} • SYNDICATE CLUSTER ({b.complaintCount} Linked Complaints)
                </text>
              </g>
            );
          })}

          {fraudRing.edges.map((e, idx) => {
            const s = pos[e.source];
            const t = pos[e.target];
            if (!s || !t) return null;
            return (
              <line
                key={idx}
                x1={s.x}
                y1={s.y}
                x2={t.x}
                y2={t.y}
                stroke={e.is_syndicate ? "#ef444488" : "#47556988"}
                strokeWidth={e.is_syndicate ? 2 : 1.3}
              />
            );
          })}

          {fraudRing.nodes.map((n) => {
            const p = pos[n.id];
            if (!p) return null;
            const color = NODE_COLORS[n.node_type] || "#94a3b8";
            const stroke = n.is_shared_pivot ? "#ef4444" : color;
            const lbl = String(n.label || n.id);
            return (
              <g key={n.id} transform={`translate(${p.x - 102}, ${p.y - 20})`}>
                <title>{`${n.node_type}: ${lbl}${n.is_shared_pivot ? " (SHARED PIVOT)" : ""}`}</title>
                <rect
                  width="204"
                  height="40"
                  rx="8"
                  fill={n.is_shared_pivot ? "#2a0e14" : "#0f172a"}
                  stroke={stroke}
                  strokeWidth={n.is_shared_pivot ? 2.4 : 1.4}
                />
                <text x="102" y="16" fill="#f8fafc" fontSize="11" fontWeight="700" textAnchor="middle">
                  {lbl.length > 26 ? lbl.slice(0, 24) + ".." : lbl}
                </text>
                <text x="102" y="31" fill={color} fontSize="9.5" textAnchor="middle">
                  {n.node_type.toUpperCase()}
                  {n.is_shared_pivot ? ` • PIVOT (${n.degree})` : ""}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    );
  };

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
          <button
            type="button"
            className={`pill ${
              !monitorStatus?.redis?.connected
                ? "red"
                : monitorStatus?.active_drift_domains > 0
                  ? "amber"
                  : ""
            }`}
            style={{ cursor: "pointer" }}
            onClick={() => setTab("monitor")}
            title="View Redis cache & periodic domain monitoring status"
          >
            {monitorStatus?.redis?.connected
              ? `Redis: OK (${monitorStatus.redis.cached_zone_b_keys} cached) • Monitor: ${monitorStatus.active_drift_domains || 0} alert(s)`
              : "Redis: Offline • Monitor"}
          </button>
          <button
            className="btn"
            disabled={busy || !canIngestScan}
            title={!canIngestScan ? "Sign in to run the LangGraph investigation pipeline" : "Run 4-agent LangGraph scan"}
            onClick={handleRunPipeline}
          >
            {busy ? "Running..." : "Run Zone B Pipeline"}
          </button>
          <a className="btn secondary" href={`${API}/api/download/report`} style={{ textDecoration: "none" }}>
            Export 24-Col XLSX
          </a>
        </div>
      </header>

      <section className="auth-bar">
        {authUser ? (
          <>
            <div className="auth-controls">
              <span className={`role-pill ${authUser.role}`}>{ROLE_LABELS[authUser.role] || authUser.role}</span>
              <strong>{authUser.display_name}</strong>
              <span style={{ color: "#94a3b8" }}>ID: {authUser.officer_id}</span>
              <span style={{ color: "#64748b" }}>• Permissions: {(authUser.permissions || []).join(", ")}</span>
            </div>
            <div className="auth-controls">
              <button type="button" className="btn secondary" style={{ padding: "5px 10px", fontSize: 12 }} onClick={handleLogout}>
                Sign Out / Switch Role
              </button>
            </div>
          </>
        ) : (
          <form className="auth-controls" style={{ width: "100%", justifyContent: "space-between" }} onSubmit={handleLogin}>
            <div className="auth-controls">
              <strong style={{ color: "#fde047" }}>Station RBAC Sign-In Required for Actions:</strong>
              <select
                value={loginUsername}
                onChange={(e) => {
                  const preset = STATION_PRESETS.find((p) => p.username === e.target.value);
                  setLoginUsername(e.target.value);
                  if (preset) setLoginPassword(preset.defaultPass);
                }}
              >
                {STATION_PRESETS.map((p) => (
                  <option key={p.username} value={p.username}>{p.label}</option>
                ))}
              </select>
              <input
                type="password"
                className="input"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                placeholder="Station passcode"
              />
              <button type="submit" className="btn success" disabled={busy} style={{ padding: "6px 12px", fontSize: 12 }}>
                Sign In
              </button>
            </div>
            <span style={{ color: "#94a3b8", fontSize: 11 }}>
              Seeded roles: analyst_ccw | io_chennai_01 | dig_nodal_tn
            </span>
          </form>
        )}
      </section>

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
          2. Fraud-Ring & Mule Graph (NetworkX)
        </button>
        <button className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => setTab("rules")}>
          3. Zero-Code Policy Editor (rules.yaml)
        </button>
        <button className={`tab ${tab === "ingest" ? "active" : ""}`} onClick={() => setTab("ingest")}>
          4. Ingest NCRP & UPI Files
        </button>
        <button className={`tab ${tab === "monitor" ? "active" : ""}`} onClick={() => setTab("monitor")}>
          5. Domain Monitoring & Drift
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
                      title={isNodalOfficer ? "Delete complaint (Nodal Officer)" : "Delete restricted to Nodal Officer (DIG)"}
                      disabled={busy || !isNodalOfficer}
                      onClick={(e) => handleDeleteComplaint(a.ncrp_complaint_id, e)}
                      style={{
                        background: "transparent",
                        border: "1px solid #ef444466",
                        color: "#f87171",
                        borderRadius: 6,
                        padding: "1px 6px",
                        fontSize: 11,
                        cursor: isNodalOfficer ? "pointer" : "not-allowed",
                        lineHeight: 1.4,
                        opacity: isNodalOfficer ? 1 : 0.4,
                      }}
                    >
                      ×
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
                    disabled={busy || !isNodalOfficer}
                    title={!isNodalOfficer ? "Restricted to Nodal Officer (DIG)" : "Delete complaint and linked evidence"}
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
                      cursor: isNodalOfficer ? "pointer" : "not-allowed",
                      opacity: isNodalOfficer ? 1 : 0.45,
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

                <h3>LangGraph 4-Agent Decision Trace</h3>
                {Array.isArray(detail.agent_trace) && detail.agent_trace.length > 0 ? (
                  <div className="trace-timeline">
                    {detail.agent_trace.map((step, i) => (
                      <div key={i} className={`trace-step ${step.status || "completed"}`}>
                        <div className="row">
                          <strong>Step {step.step ?? i + 1}: {step.agent}</strong>
                          <span className={`badge ${step.status === "retried_mobile" ? "Medium" : step.status === "blocked" ? "Critical" : "verified"}`}>
                            {step.status || "completed"}
                          </span>
                        </div>
                        <div style={{ color: "#e2e8f0", marginTop: 4 }}>{step.decision}</div>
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
                  <div style={{ fontSize: 12, color: "#94a3b8", padding: "6px 0" }}>
                    No LangGraph trace recorded for this pre-upgrade assessment. Run the LangGraph pipeline on a new domain to inspect the 4-agent trace.
                  </div>
                )}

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
                  <button
                    className="btn success"
                    disabled={busy || !canVerifyDrafts}
                    title={!canVerifyDrafts ? "Requires Investigating Officer or Nodal Officer role" : "Save verification"}
                    onClick={handleVerify}
                  >
                    Save Officer Verification
                  </button>
                  <button
                    className="btn"
                    disabled={busy || !canVerifyDrafts || detail.officer_verification_status !== "Confirmed"}
                    onClick={handleGenerateLegal}
                    title={!canVerifyDrafts ? "Requires Investigating Officer or Nodal Officer role" : "Unlocked only after Officer confirms this assessment"}
                  >
                    Generate Sec 94/106 BNSS & Sec 63 BSA Drafts
                  </button>
                </div>

                <div style={{ marginTop: 12, padding: 10, borderRadius: 8, background: "#020617", border: "1px solid #1e293b" }}>
                  <div className="row" style={{ marginBottom: 6 }}>
                    <strong style={{ fontSize: 12, color: "#cbd5e1" }}>
                      Nodal Officer (DIG) Sec 79(3)(b) Takedown Approval
                    </strong>
                    <span className={`badge ${detail.nodal_approval_status === "Approved" ? "verified" : "pending"}`}>
                      {detail.nodal_approval_status || "Pending"}
                      {detail.nodal_approved_by ? ` (${detail.nodal_approved_by})` : ""}
                    </span>
                  </div>
                  <div className="auth-controls">
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      value={nodalRemarks}
                      onChange={(e) => setNodalRemarks(e.target.value)}
                      placeholder="Nodal Officer (DIG) takedown order remarks..."
                    />
                    <button
                      type="button"
                      className="btn success"
                      disabled={busy || !isNodalOfficer || detail.officer_verification_status !== "Confirmed"}
                      title={!isNodalOfficer ? "Restricted to Nodal Officer (DIG)" : "Approve final Sec 79(3)(b) takedown notice"}
                      onClick={() => handleNodalApproval("Approved")}
                    >
                      Approve Sec 79(3)(b) Takedown
                    </button>
                  </div>
                </div>

                {legalDocs && (
                  <div className="notice-links" style={{ marginTop: 12 }}>
                    {legalDocs.section_79_3b_notice && (
                      <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.section_79_3b_notice.split("/").pop()}`}>
                        Download Sec 79(3)(b) Notice (.docx)
                      </a>
                    )}
                    {legalDocs.section_63_4c_bsa_certificate && (
                      <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.section_63_4c_bsa_certificate.split("/").pop()}`}>
                        Download Sec 63(4)(c) BSA Part A & B (.docx)
                      </a>
                    )}
                    {legalDocs.section_94_bnss_notice && (
                      <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.section_94_bnss_notice.split("/").pop()}`}>
                        Download Sec 94 BNSS Notice (Records/KYC/CDR) (.docx)
                      </a>
                    )}
                    {legalDocs.optional_bnss_freeze_draft && (
                      <a className="btn secondary" href={`${API}/api/download/legal/${legalDocs.optional_bnss_freeze_draft.split("/").pop()}`}>
                        Download Sec 106 BNSS Freeze Draft (.docx)
                      </a>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {tab === "graph" && (
        <div className="card">
          <div className="row" style={{ marginBottom: 10, flexWrap: "wrap" }}>
            <div>
              <h2>Unified Fraud-Ring & Infrastructure Correlation (NetworkX)</h2>
              <span style={{ fontSize: 12, color: "#fde047" }}>
                {(graphView === "fraud_ring" ? fraudRing?.summary?.disclaimer : graph?.summary?.disclaimer) ||
                  "Pattern triggers officer investigation only; does not label any individual or account holder as a criminal."}
              </span>
            </div>
            <div className="subtabs">
              <button
                type="button"
                className={`btn ${graphView === "fraud_ring" ? "" : "secondary"}`}
                onClick={() => setGraphView("fraud_ring")}
              >
                Unified Fraud-Ring (Auto-Correlated)
              </button>
              <button
                type="button"
                className={`btn ${graphView === "transactions" ? "" : "secondary"}`}
                onClick={() => setGraphView("transactions")}
              >
                UPI / Bank Transaction Flow
              </button>
              <button type="button" className="btn secondary" onClick={() => loadGraph(syndicatesOnly)}>
                Refresh
              </button>
            </div>
          </div>

          {graphView === "fraud_ring" ? (
            <>
              <div className="row" style={{ marginBottom: 8, flexWrap: "wrap" }}>
                <div className="legend-row">
                  {Object.entries(NODE_COLORS).map(([k, col]) => (
                    <span key={k} className="legend-item">
                      <span className="legend-dot" style={{ background: col }} />
                      {k.toUpperCase()}
                    </span>
                  ))}
                  <span className="legend-item">
                    <span className="legend-dot" style={{ background: "#ef4444", border: "1px solid #fca5a5" }} />
                    SHARED PIVOT
                  </span>
                </div>
                <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={syndicatesOnly}
                    onChange={(e) => {
                      const val = e.target.checked;
                      setSyndicatesOnly(val);
                      loadGraph(val);
                    }}
                  />
                  Syndicate Clusters Only (2+ Complaints)
                </label>
              </div>

              {fraudRing?.summary && (
                <div className="intel-grid" style={{ marginBottom: 10 }}>
                  <div className="intel-cell"><div className="k">Complaints Mapped</div><div className="v">{fraudRing.summary.total_complaints}</div></div>
                  <div className="intel-cell"><div className="k">Syndicate Clusters</div><div className="v" style={{ color: "#f87171" }}>{fraudRing.summary.syndicate_cluster_count}</div></div>
                  <div className="intel-cell"><div className="k">Complaints in Syndicates</div><div className="v">{fraudRing.summary.complaints_in_syndicates}</div></div>
                  <div className="intel-cell"><div className="k">Shared Pivots</div><div className="v" style={{ color: "#fbbf24" }}>{fraudRing.summary.shared_pivots_count}</div></div>
                </div>
              )}

              {renderFraudRingSvg()}

              <h3>Syndicate Clusters ({fraudRing?.syndicate_clusters?.length || 0})</h3>
              {!fraudRing?.syndicate_clusters?.length ? (
                <p style={{ fontSize: 12, color: "#94a3b8", marginTop: 6 }}>
                  No multi-complaint Syndicate Clusters detected yet. When 2+ complaints share a Hosting IP, Registrar+ASN, UPI ID, Phone, Bank Account, or Domain, clusters appear here automatically.
                </p>
              ) : (
                <div className="cluster-grid">
                  {fraudRing.syndicate_clusters.map((cl) => (
                    <div
                      key={cl.cluster_id}
                      className={`cluster-card ${selectedCluster === cl.cluster_id ? "selected" : ""}`}
                      style={{ cursor: "pointer" }}
                      onClick={() => setSelectedCluster(selectedCluster === cl.cluster_id ? null : cl.cluster_id)}
                    >
                      <div className="row">
                        <strong style={{ color: "#fca5a5" }}>{cl.label} ({cl.cluster_id})</strong>
                        <span className={`badge ${cl.severity}`}>{cl.severity} • {cl.complaint_count} Complaints</span>
                      </div>
                      <div style={{ fontSize: 12, color: "#cbd5e1", marginTop: 6 }}>{cl.explanation}</div>
                      <div className="trace-meta" style={{ marginTop: 8 }}>
                        {cl.complaint_ids.map((cid) => (
                          <span key={cid} className="trace-chip" style={{ borderColor: "#38bdf866" }}>Case: {cid}</span>
                        ))}
                        {cl.domains.map((dom) => (
                          <span key={dom} className="trace-chip" style={{ borderColor: "#f9731666" }}>{dom}</span>
                        ))}
                      </div>
                      <div className="trace-meta" style={{ marginTop: 6 }}>
                        {cl.shared_pivots.map((p) => (
                          <span key={p.node_id} className="trace-chip" style={{ borderColor: "#ef444488", color: "#fecaca" }}>
                            {p.pivot_type}: {p.value} ({p.linked_complaints.length} cases)
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <>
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
            </>
          )}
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
            <button
              className="btn success"
              disabled={busy || !isNodalOfficer}
              title={!isNodalOfficer ? "Restricted to Nodal Officer (DIG)" : "Save rules.yaml"}
              onClick={handleSaveRules}
            >
              Save & Audit-Log YAML
            </button>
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
              Auto-run live Zone B scan immediately on upload (incremental — zero duplicates)
            </label>
            <button
              className="btn"
              style={{ marginTop: 12 }}
              disabled={busy || !canIngestScan || (!letterFile && !letterText.trim())}
              title={!canIngestScan ? "Sign in to ingest complaint letters" : "Ingest & investigate"}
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
              disabled={busy || !canIngestScan || !ncrpFile}
              title={!canIngestScan ? "Sign in to ingest NCRP files" : "Ingest NCRP file"}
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
              disabled={busy || !canIngestScan || !txnFile}
              title={!canIngestScan ? "Sign in to ingest transaction logs" : "Ingest transaction log"}
              onClick={() => handleUpload("/api/ingest/transactions", txnFile, "UPI Transaction Log")}
            >
              Ingest Transaction Log
            </button>
          </div>
        </div>
      )}

      {tab === "monitor" && (
        <div className="card">
          <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
            <div>
              <h2>kaaval_redis Cache & Periodic Domain Drift Monitoring (Req p)</h2>
              <span style={{ fontSize: 12, color: "#94a3b8" }}>
                Caches Zone B WHOIS/capture results in Redis and re-checks active/flagged domains for takedown, revival, HTTP status changes, and content/title drift.
              </span>
            </div>
            <div className="subtabs">
              <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={driftOnly}
                  onChange={(e) => {
                    const val = e.target.checked;
                    setDriftOnly(val);
                    loadMonitor(val);
                  }}
                />
                Drift Alerts Only
              </label>
              <button type="button" className="btn secondary" onClick={() => loadMonitor(driftOnly)}>
                Refresh
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy || !canIngestScan}
                title={!canIngestScan ? "Sign in as Analyst / IO / Nodal Officer to run monitor" : "Run live drift check now"}
                onClick={handleRunMonitor}
              >
                {busy ? "Checking..." : "Run Monitor Now"}
              </button>
            </div>
          </div>

          <div className="intel-grid" style={{ marginBottom: 14 }}>
            <div className="intel-cell">
              <div className="k">Redis Cache Status</div>
              <div className="v" style={{ color: monitorStatus?.redis?.connected ? "#4ade80" : "#f87171" }}>
                {monitorStatus?.redis?.connected ? "Connected" : "Offline"} ({monitorStatus?.redis?.host}:{monitorStatus?.redis?.port})
              </div>
            </div>
            <div className="intel-cell">
              <div className="k">Zone B Cached Keys / TTL</div>
              <div className="v">
                {monitorStatus?.redis?.cached_zone_b_keys ?? 0} keys (DB size {monitorStatus?.redis?.dbsize ?? 0}) • TTL {monitorStatus?.redis?.ttl_seconds ?? 21600}s
              </div>
            </div>
            <div className="intel-cell">
              <div className="k">Background Scheduler</div>
              <div className="v">
                {monitorStatus?.monitor_enabled ? `Active (every ${monitorStatus?.interval_seconds}s)` : "Disabled"}
              </div>
            </div>
            <div className="intel-cell">
              <div className="k">Snapshots / Drift Alerts</div>
              <div className="v">
                {monitorStatus?.total_snapshots ?? 0} snapshots •{" "}
                <span style={{ color: (monitorStatus?.total_drift_alerts || 0) > 0 ? "#fbbf24" : "#4ade80" }}>
                  {monitorStatus?.total_drift_alerts ?? 0} drift alerts
                </span>
              </div>
            </div>
          </div>

          <h3>Domain Monitoring Snapshot History ({monitorHistory.length})</h3>
          {!monitorHistory.length ? (
            <p style={{ fontSize: 12, color: "#94a3b8", marginTop: 8 }}>
              No monitoring snapshots recorded yet. Click "Run Monitor Now" to check active domains.
            </p>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table className="monitor-table">
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Alert</th>
                    <th>Online (Base -&gt; Live)</th>
                    <th>HTTP (Base -&gt; Live)</th>
                    <th>Title / Content Drift</th>
                    <th>Trigger</th>
                    <th>Checked At</th>
                  </tr>
                </thead>
                <tbody>
                  {monitorHistory.map((row) => (
                    <tr key={row.id}>
                      <td><strong>{row.domain}</strong></td>
                      <td><span className={`badge ${row.alert_type}`}>{row.alert_type}</span></td>
                      <td>{String(row.baseline_site_online)} -&gt; {String(row.live_site_online)}</td>
                      <td>{row.baseline_http_status ?? "N/A"} -&gt; {row.live_http_status ?? "Offline"}</td>
                      <td>
                        {row.drift_summary?.html_hash_changed ? "HTML changed" : "HTML stable"}
                        {row.drift_summary?.changes?.includes("title_drift") ? " • Title changed" : ""}
                        {row.capture_failure_reason ? ` • ${row.capture_failure_reason}` : ""}
                      </td>
                      <td>{row.trigger_source}</td>
                      <td>{row.checked_at ? new Date(row.checked_at).toLocaleString() : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}