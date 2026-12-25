import { Component, useEffect, useMemo, useRef, useState } from "react";
import { CaseDetailPanel } from "./components/CaseDetailPanel";
import { ComplaintsAndIndicatorsTab } from "./components/ComplaintsAndIndicatorsTab";
import { MonitoringTab, ReportsAndExportsTab } from "./components/MonitoringAndReportsTab";
import { KpiDashboard, WorkflowStepper } from "./components/WorkflowOverview";

class TabErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error(`[TabErrorBoundary:${this.props.tabName || "tab"}]`, error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <div
          className="card"
          role="alert"
          style={{
            border: "1px solid rgba(239,68,68,0.5)",
            background: "rgba(127,29,29,0.22)",
          }}
        >
          <h2 style={{ color: "#fca5a5", marginTop: 0 }}>
            Tab Render Error ({this.props.tabName || "Active Tab"})
          </h2>
          <p style={{ fontSize: 13, color: "#fecaca" }}>
            This section encountered a runtime UI error and was isolated so the rest of the workspace remains usable:{" "}
            <code>{this.state.error?.message || String(this.state.error)}</code>
          </p>
          <div style={{ display: "flex", gap: 10, marginTop: 12 }}>
            <button
              type="button"
              className="btn sm"
              onClick={() => this.setState({ error: null })}
            >
              Retry Tab
            </button>
            {this.props.tabName !== "review" && typeof this.props.onReturnReview === "function" && (
              <button
                type="button"
                className="btn secondary sm"
                onClick={this.props.onReturnReview}
              >
                Return to Case Review
              </button>
            )}
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

const API = import.meta.env?.VITE_API_URL ?? "http://127.0.0.1:8000";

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
  admin: "Admin",
  analyst: "Analyst",
  investigating_officer: "Investigating Officer",
  nodal_officer: "Nodal Officer (DIG)",
};

const STATION_PRESETS = [
  { username: "analyst_ccw", label: "Cyber Analyst (Ingest, Scan & Verify)" },
  { username: "io_chennai_01", label: "Investigating Officer (Verify & Legal Drafts)" },
  { username: "dig_nodal_tn", label: "Nodal Officer DIG (Approve Takedowns & Delete)" },
  { username: "admin_ccw", label: "Admin (Policy, Monitoring & Complaints)" },
];

function RiskBar({ label, pct, color }) {
  return (
    <div className="bar-wrap">
      <div className="row">
        <span>{label}</span>
        <strong>{pct ?? 0}%</strong>
      </div>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${Math.min(100, Number(pct || 0))}%`, background: color }} />
      </div>
    </div>
  );
}

function badgeStatusClass(status) {
  const s = String(status || "Pending");
  if (s.startsWith("Requires")) return "Requires";
  if (s.startsWith("Benign")) return "Benign";
  return s;
}

export default function App() {
  const [tab, setTab] = useState("review");
  const [stats, setStats] = useState(null);
  const [assessments, setAssessments] = useState([]);
  const [complaints, setComplaints] = useState([]);
  const [indicators, setIndicators] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const detailReqSeqRef = useRef(0);
  const liveSubmitLockRef = useRef(false);
  const lastLiveInputRef = useRef(null);

  const [loadingCore, setLoadingCore] = useState(false);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [loadingComplaints, setLoadingComplaints] = useState(false);

  // Queue search, filters & sort
  const [queueSearch, setQueueSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [verifyFilter, setVerifyFilter] = useState("ALL");
  const [onlineFilter, setOnlineFilter] = useState("ALL");
  const [lifecycleFilter, setLifecycleFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("web_risk_desc");

  // Graph & Cluster state
  const [graph, setGraph] = useState(null);
  const [fraudRing, setFraudRing] = useState(null);
  const [graphView, setGraphView] = useState("fraud_ring");
  const [syndicatesOnly, setSyndicatesOnly] = useState(false);
  const [selectedCluster, setSelectedCluster] = useState(null);

  // Monitoring & Reports state
  const [monitorStatus, setMonitorStatus] = useState(null);
  const [monitorHistory, setMonitorHistory] = useState([]);
  const [monitorAlerts, setMonitorAlerts] = useState([]);
  const [monitorCfgEnabled, setMonitorCfgEnabled] = useState(true);
  const [monitorCfgInterval, setMonitorCfgInterval] = useState(1800);
  const [driftOnly, setDriftOnly] = useState(false);
  const [vaultReport, setVaultReport] = useState(null);
  const [consolidatedPreview, setConsolidatedPreview] = useState(null);

  // Policy, Threat Feeds & Toast Notifications
  const [rulesYaml, setRulesYaml] = useState("");
  const [threatFeeds, setThreatFeeds] = useState([]);
  const [liveJob, setLiveJob] = useState(null);
  const [toasts, setToasts] = useState([]); // [{ id, type: "info"|"success"|"warning"|"error", text }]
  const toastSeqRef = useRef(0);
  const toastTimersRef = useRef(new Map());
  const [busy, setBusy] = useState(false);

  // Auth / RBAC session state
  const [authToken, setAuthToken] = useState(() => localStorage.getItem("kaaval_auth_token") || "");
  const [csrfToken, setCsrfToken] = useState(() => localStorage.getItem("kaaval_csrf_token") || "");
  const [authUser, setAuthUser] = useState(() => {
    try {
      const raw = localStorage.getItem("kaaval_auth_user");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  });
  const [loginUsername, setLoginUsername] = useState("analyst_ccw");
  const [loginPassword, setLoginPassword] = useState("");
  const [screenshotBlobUrl, setScreenshotBlobUrl] = useState("");

  // Officer review form state
  const [officerId, setOfficerId] = useState(() => authUser?.officer_id || "Analyst_CCW_TN01");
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
  const userPerms = authUser?.permissions || [];
  const hasPerm = (perm) => userPerms.includes(perm);
  const canIngestScan = userPerms.includes("complaints:write") || ["analyst", "investigating_officer", "nodal_officer"].includes(userRole);
  const canVerifyDrafts = userPerms.includes("assessments:modify") || ["analyst", "investigating_officer", "nodal_officer"].includes(userRole);
  const canAttachEvidence = userPerms.includes("evidence:attach") || canVerifyDrafts;
  const canGenerateNotices = userPerms.includes("notices:generate") || ["investigating_officer", "nodal_officer"].includes(userRole);
  const isNodalOfficer = userPerms.includes("approvals:manage") || userRole === "nodal_officer";
  const canConfigureMonitoring = userPerms.includes("monitoring:configure") || ["analyst", "admin", "nodal_officer"].includes(userRole);
  const canConfigurePolicy = userPerms.includes("policy:configure") || ["admin", "nodal_officer"].includes(userRole);
  const canDeleteComplaint = userPerms.includes("complaints:delete") || ["admin", "nodal_officer"].includes(userRole);
  const canVerifyVault = userPerms.includes("evidence:verify") || Boolean(userRole);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((t) => clearTimeout(t));
      timers.clear();
    };
  }, []);

  function dismissToast(id) {
    const timer = toastTimersRef.current.get(id);
    if (timer) {
      clearTimeout(timer);
      toastTimersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }

  function notify(text, type = "info") {
    if (!text) return;
    const toastType = ["info", "success", "warning", "error"].includes(type) ? type : "info";
    const id = ++toastSeqRef.current;
    setToasts((prev) => [...prev.slice(-4), { id, type: toastType, text: String(text) }]);
    if (toastType === "success" || toastType === "info") {
      const timer = setTimeout(() => dismissToast(id), 4000);
      toastTimersRef.current.set(id, timer);
    }
  }

  function authHeaders(extra = {}) {
    const hdrs = { ...extra };
    if (authToken) hdrs.Authorization = `Bearer ${authToken}`;
    if (csrfToken) hdrs["X-CSRF-Token"] = csrfToken;
    return hdrs;
  }

  async function downloadAuthenticatedFile(urlPath, fallbackFilename) {
    if (!authToken) {
      notify("Sign in required before exporting or downloading case documents.", "warning");
      return;
    }
    try {
      const res = await fetch(`${API}${urlPath}`, { headers: authHeaders() });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: res.statusText }));
        notify(`Download blocked (${res.status}): ${err.detail || res.statusText}`, "error");
        return;
      }
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = fallbackFilename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(objUrl);
      notify(`Downloaded ${fallbackFilename}.`, "success");
    } catch (err) {
      notify(`Download failed: ${err.message}`, "error");
    }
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
        notify(`Sign-in failed (${res.status}): ${data.detail || "Invalid credentials"}`, "error");
        return;
      }
      localStorage.setItem("kaaval_auth_token", data.access_token);
      if (data.csrf_token) localStorage.setItem("kaaval_csrf_token", data.csrf_token);
      localStorage.setItem("kaaval_auth_user", JSON.stringify(data.user));
      setAuthToken(data.access_token);
      setCsrfToken(data.csrf_token || "");
      setAuthUser(data.user);
      setOfficerId(data.user.officer_id);
      setLoginPassword("");
      notify(`Signed in as ${data.user.display_name} (${ROLE_LABELS[data.user.role] || data.user.role}).`, "success");
    } catch (err) {
      notify(`Login error: ${err.message}`, "error");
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
    localStorage.removeItem("kaaval_csrf_token");
    localStorage.removeItem("kaaval_auth_user");
    setAuthToken("");
    setCsrfToken("");
    setAuthUser(null);
    setStats(null);
    setAssessments([]);
    setComplaints([]);
    setIndicators([]);
    setDetail(null);
    notify("Signed out of station session.", "info");
  }

  async function loadCore(preferredId = null) {
    if (!authToken) return;
    setLoadingCore(true);
    try {
      const [sRes, aRes, mRes, fRes] = await Promise.all([
        fetch(`${API}/api/dashboard/stats`, { headers: authHeaders() }),
        fetch(`${API}/api/assessments`, { headers: authHeaders() }),
        fetch(`${API}/api/monitor/status`, { headers: authHeaders() }),
        fetch(`${API}/api/threat-feeds/status`, { headers: authHeaders() }),
      ]);
      if (sRes.status === 401 || aRes.status === 401) {
        notify("Session expired or invalid. Please sign in again.", "warning");
        return;
      }
      const sData = sRes.ok ? await sRes.json() : null;
      const aData = aRes.ok ? await aRes.json() : [];
      const mData = mRes.ok ? await mRes.json() : null;
      const fData = fRes.ok ? await fRes.json() : null;
      if (sData) setStats(sData);
      const list = Array.isArray(aData) ? aData : [];
      setAssessments(list);
      if (mData) setMonitorStatus(mData);
      if (fData && Array.isArray(fData.feeds)) setThreatFeeds(fData.feeds);
      if (list.length === 0) {
        detailReqSeqRef.current += 1;
        setSelectedId(null);
        setDetail(null);
      } else {
        const targetId =
          preferredId && list.some((x) => x.id === preferredId)
            ? preferredId
            : selectedId && list.some((x) => x.id === selectedId)
              ? selectedId
              : list[0].id;
        if (targetId !== selectedId) {
          setSelectedId(targetId);
        } else {
          loadDetail(targetId);
        }
      }
    } catch {
      notify(`Cannot reach Zone A FastAPI on ${API} — verify Uvicorn is running.`, "error");
    } finally {
      setLoadingCore(false);
    }
  }

  async function loadComplaintsAndIndicators() {
    if (!authToken) return;
    setLoadingComplaints(true);
    try {
      const [cRes, iRes] = await Promise.all([
        fetch(`${API}/api/complaints?limit=200`, { headers: authHeaders() }),
        fetch(`${API}/api/indicators?limit=300`, { headers: authHeaders() }),
      ]);
      if (cRes.ok) setComplaints(await cRes.json());
      if (iRes.ok) setIndicators(await iRes.json());
    } catch (e) {
      notify(`Failed to load complaints/indicators: ${e.message}`, "error");
    } finally {
      setLoadingComplaints(false);
    }
  }

  async function loadDetail(id) {
    if (!id || !authToken) return;
    const reqSeq = ++detailReqSeqRef.current;
    setDetail((prev) => (prev && prev.id === id ? prev : null));
    setLoadingDetail(true);
    setLegalDocs(null);
    try {
      const res = await fetch(`${API}/api/assessments/${id}`, { headers: authHeaders() });
      if (reqSeq !== detailReqSeqRef.current) return;
      if (!res.ok) {
        const errText = await res.text();
        notify(`Inspector API Error (${res.status}): ${errText}`, "error");
        return;
      }
      const d = await res.json();
      if (reqSeq !== detailReqSeqRef.current) return;
      setDetail(d);
      setFinalCat(d.officer_final_category || d.ai_fraud_type || FRAUD_CATEGORIES[0]);
      setVerifyStatus(
        d.officer_verification_status && d.officer_verification_status !== "Pending"
          ? d.officer_verification_status
          : "Confirmed"
      );
      setActionRec(d.action_recommended || "Notice");
      setRemarks(d.officer_remarks || "");
      setNodalRemarks(d.nodal_remarks || "");
      const initFlags = {};
      [...(d.website_red_flags || []), ...(d.payment_red_flags || [])].forEach((f) => {
        const fid = f.rule_id || f.flag_id || f.id;
        if (fid) initFlags[fid] = f.officer_confirmed !== false;
      });
      setConfirmedFlags(initFlags);
    } catch (e) {
      if (reqSeq === detailReqSeqRef.current) {
        notify(`Failed to load assessment detail: ${e.message}`, "error");
      }
    } finally {
      if (reqSeq === detailReqSeqRef.current) {
        setLoadingDetail(false);
      }
    }
  }

  async function loadGraph(onlySyndicates = syndicatesOnly) {
    if (!authToken) return;
    try {
      const [txRes, ringRes] = await Promise.all([
        fetch(`${API}/api/graph/transactions`, { headers: authHeaders() }),
        fetch(`${API}/api/graph/fraud-ring?syndicates_only=${onlySyndicates}`, { headers: authHeaders() }),
      ]);
      if (txRes.ok) setGraph(await txRes.json());
      if (ringRes.ok) setFraudRing(await ringRes.json());
    } catch (e) {
      notify(`Graph load error: ${e.message}`, "error");
    }
  }

  async function loadMonitor(onlyDrift = driftOnly) {
    if (!authToken) return;
    try {
      const [stRes, hiRes, alRes] = await Promise.all([
        fetch(`${API}/api/monitor/status`, { headers: authHeaders() }),
        fetch(`${API}/api/monitor/history?drift_only=${onlyDrift}&limit=50`, { headers: authHeaders() }),
        fetch(`${API}/api/monitor/alerts?limit=50`, { headers: authHeaders() }),
      ]);
      if (stRes.ok) {
        const stData = await stRes.json();
        setMonitorStatus(stData);
        setMonitorCfgEnabled(Boolean(stData.monitor_enabled));
        setMonitorCfgInterval(Number(stData.interval_seconds || 1800));
      }
      if (hiRes.ok) setMonitorHistory(await hiRes.json());
      if (alRes.ok) setMonitorAlerts(await alRes.json());
    } catch (e) {
      notify(`Monitoring load failed: ${e.message}`, "error");
    }
  }

  async function loadRules() {
    if (!authToken) return;
    const [rRes, fRes] = await Promise.all([
      fetch(`${API}/api/rules`, { headers: authHeaders() }),
      fetch(`${API}/api/threat-feeds/status`, { headers: authHeaders() }),
    ]);
    if (rRes.ok) {
      const data = await rRes.json();
      setRulesYaml(data.raw_yaml || "");
    }
    if (fRes.ok) {
      const fData = await fRes.json();
      if (Array.isArray(fData.feeds)) setThreatFeeds(fData.feeds);
    }
  }

  useEffect(() => {
    if (authToken) loadCore();
  }, [authToken]);

  useEffect(() => {
    if (selectedId && authToken) loadDetail(selectedId);
  }, [selectedId, authToken]);

  useEffect(() => {
    let cancelled = false;
    let objectUrl = "";
    if (!detail?.screenshot_url || !authToken) {
      setScreenshotBlobUrl("");
      return undefined;
    }
    fetch(`${API}${detail.screenshot_url}`, { headers: authHeaders() })
      .then((res) => (res.ok ? res.blob() : null))
      .then((blob) => {
        if (cancelled || !blob) return;
        objectUrl = URL.createObjectURL(blob);
        setScreenshotBlobUrl(objectUrl);
      })
      .catch(() => setScreenshotBlobUrl(""));
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [detail?.screenshot_url, authToken]);

  useEffect(() => {
    if (!authToken) return;
    if (tab === "complaints") loadComplaintsAndIndicators();
    if (tab === "graph") loadGraph(syndicatesOnly);
    if (tab === "rules") loadRules();
    if (tab === "monitor") loadMonitor(driftOnly);
    if (tab === "reports" && !vaultReport) handleVerifyVaultChain(true);
  }, [tab, authToken]);

  const filteredQueue = useMemo(() => {
    const q = queueSearch.trim().toLowerCase();
    const filtered = (assessments || []).filter((a) => {
      if (riskFilter !== "ALL" && a.risk_level !== riskFilter) return false;
      if (verifyFilter !== "ALL" && (a.officer_verification_status || "Pending") !== verifyFilter) return false;
      if (onlineFilter === "ONLINE" && !a.site_online) return false;
      if (onlineFilter === "OFFLINE" && a.site_online) return false;
      if (lifecycleFilter === "UNDER_MONITORING" && !a.under_monitoring) return false;
      if (lifecycleFilter === "PREVIOUSLY_ACTIONED" && !a.previously_actioned) return false;
      if (!q) return true;
      return (
        String(a.domain || "").toLowerCase().includes(q) ||
        String(a.ncrp_complaint_id || "").toLowerCase().includes(q) ||
        String(a.ai_fraud_type || "").toLowerCase().includes(q) ||
        String(a.officer_final_category || "").toLowerCase().includes(q)
      );
    });
    return [...filtered].sort((a, b) => {
      if (sortBy === "cmp_risk_desc") return (b.complaint_risk_pct || 0) - (a.complaint_risk_pct || 0);
      if (sortBy === "pay_risk_desc") return (b.payment_risk_pct || 0) - (a.payment_risk_pct || 0);
      if (sortBy === "domain_asc") return String(a.domain || "").localeCompare(String(b.domain || ""));
      if (sortBy === "captured_desc") return new Date(b.captured_at || 0) - new Date(a.captured_at || 0);
      return (b.website_risk_pct || 0) - (a.website_risk_pct || 0);
    });
  }, [assessments, queueSearch, riskFilter, verifyFilter, onlineFilter, lifecycleFilter, sortBy]);

  async function handleRunPipeline() {
    setBusy(true);
    notify("Running 4-agent LangGraph investigation pipeline (Triage -> Sandbox Capture -> Correlation -> Drafting)...", "info");
    try {
      const res = await fetch(`${API}/api/pipeline/run`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Pipeline blocked (${res.status}): ${data.detail}`, "error");
        return;
      }
      notify(`Pipeline complete: ${data.domains_evaluated} domains evaluated (Redis cache hits: ${data.cache_hits || 0}).`, "success");
      await loadCore();
      if (selectedId) await loadDetail(selectedId);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunMonitor() {
    setBusy(true);
    notify("Running live Zone B drift check on active/flagged domains...", "info");
    try {
      const res = await fetch(`${API}/api/monitor/run`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Monitor blocked (${res.status}): ${data.detail}`, "error");
        return;
      }
      notify(
        data.status === "skipped"
          ? data.reason
          : `Monitoring complete: ${data.monitored_domains} domain(s) checked, ${data.drift_alerts} drift alert(s) detected.`,
        "success"
      );
      await loadCore();
      await loadMonitor(driftOnly);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveMonitorConfig() {
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/monitor/config`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled: monitorCfgEnabled,
          interval_seconds: Number(monitorCfgInterval),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Monitor Config Error (${res.status}): ${data.detail}`, "error");
        return;
      }
      notify(`Monitoring config saved: enabled=${data.config.enabled}, interval=${data.config.interval_seconds}s.`, "success");
      await loadMonitor(driftOnly);
    } finally {
      setBusy(false);
    }
  }

  async function handleAcknowledgeAlert(alertId) {
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/monitor/alerts/${alertId}/acknowledge`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Acknowledge failed (${res.status}): ${data.detail}`, "error");
        return;
      }
      notify("Monitoring alert acknowledged and logged.", "success");
      await loadCore();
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
        notify(`Verification blocked (${res.status}): ${data.detail || res.statusText}`, "error");
        return;
      }
      const caseRef = detail.ncrp_complaint_id || detail.domain || detail.id;
      const savedDecision = data.verification_status || verifyStatus;
      const savedCategory = data.final_category ? ` -> ${data.final_category}` : "";
      notify(`Case ${caseRef} verification saved: ${savedDecision}${savedCategory}`, "success");
      await loadCore();
      await loadDetail(detail.id);
    } catch (err) {
      notify(`Verification save failed: ${err.message}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleAttachEvidence(assessmentId, fileObj, desc) {
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append("file", fileObj);
      fd.append("description", desc || "");
      fd.append("evidence_source", "analyst_attachment");
      const res = await fetch(`${API}/api/assessments/${assessmentId}/evidence`, {
        method: "POST",
        headers: authHeaders(),
        body: fd,
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Attachment failed (${res.status}): ${data.detail}`, "error");
        return false;
      }
      notify(`Evidence attached: ${data.attachment?.original_filename} (SHA-256 verified).`, "success");
      await loadDetail(assessmentId);
      return true;
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyVaultChain(silent = false) {
    if (!authToken) return null;
    try {
      const res = await fetch(`${API}/api/vault/verify-chain`, { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) {
        if (!silent) notify(`Vault verification failed (${res.status}): ${data.detail}`, "error");
        return null;
      }
      setVaultReport(data);
      if (!silent) {
        notify(
          `Vault integrity: ${data.chain_integrity} (${data.total_vault_records} records checked, ${data.manifest_verified_records} manifests verified).`,
          data.chain_integrity === "INTACT" ? "success" : "error"
        );
      }
      return data;
    } catch (err) {
      if (!silent) notify(`Vault check error: ${err.message}`, "error");
      return null;
    }
  }

  async function handleLoadConsolidatedPreview() {
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/export/consolidated`, { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) {
        notify(`Export preview failed (${res.status}): ${data.detail}`, "error");
        return;
      }
      setConsolidatedPreview(data);
      notify(`Consolidated 24-column dataset refreshed (${data.rows_exported} domain(s)).`, "success");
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
        notify(`Legal Draft Gate Blocked (${res.status}): ${data.detail}`, "error");
      } else {
        setLegalDocs(data.generated_documents);
        notify(`Draft Statutory Legal Pack (DOCX & PDF) generated for ${detail.domain} — for authorised legal review.`, "success");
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
        notify(`Nodal Approval Blocked (${res.status}): ${data.detail}`, "error");
        return;
      }
      if (data.section_79_3b_notice || data.section_79_3b_notice_pdf) {
        setLegalDocs((prev) => ({
          ...(prev || {}),
          section_79_3b_notice: data.section_79_3b_notice,
          section_79_3b_notice_pdf: data.section_79_3b_notice_pdf,
        }));
      }
      const caseRef = detail.ncrp_complaint_id || detail.domain || detail.id;
      notify(`Case ${caseRef} nodal decision saved: ${data.status} (by ${data.nodal_approved_by}).`, "success");
      await loadCore();
      await loadDetail(detail.id);
    } catch (err) {
      notify(`Nodal decision error: ${err.message}`, "error");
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
      if (!res.ok) notify(`YAML Validation Error (${res.status}): ${data.detail}`, "error");
      else notify("config/rules.yaml saved and audit-logged. Run Zone B Pipeline to re-score domains.", "success");
    } finally {
      setBusy(false);
    }
  }

  async function handleSyncThreatFeeds() {
    setBusy(true);
    try {
      const res = await fetch(`${API}/api/threat-feeds/sync`, {
        method: "POST",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Feed Sync Failed (${res.status}): ${data.detail || "Unable to sync"}`, "error");
        return;
      }
      if (Array.isArray(data.feed_statuses)) setThreatFeeds(data.feed_statuses);
      const errCount = (data.errors || []).length;
      const unconfCount = (data.unconfigured_feeds || []).length;
      const msg = `Synced +${data.total_inserted || 0} full URL(s) from official feeds.${unconfCount ? ` Unconfigured: ${unconfCount}.` : ""}${errCount ? ` Failures: ${errCount}.` : ""}`;
      notify(msg, errCount > 0 || unconfCount > 0 ? "warning" : "success");
      await loadCore();
    } catch (e) {
      notify(`Threat feed sync error: ${e.message}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteComplaint(ncrpId, e) {
    if (e) e.stopPropagation();
    if (!ncrpId) return;
    const confirmed = window.confirm(
      `Permanently delete complaint ${ncrpId} along with its indicators, assessments, and captured evidence files?\n\n(An immutable DELETE_COMPLAINT record remains in audit_log.)`
    );
    if (!confirmed) return;

    setBusy(true);
    notify(`Deleting complaint ${ncrpId}...`, "info");
    try {
      const safeId = String(ncrpId).split("/").map(encodeURIComponent).join("/");
      const res = await fetch(`${API}/api/complaints/${safeId}`, {
        method: "DELETE",
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        notify(`Delete failed (${res.status}): ${data.detail || res.statusText}`, "error");
      } else {
        notify(data.message || `Deleted complaint ${ncrpId}.`, "success");
        setSelectedId(null);
        setDetail(null);
        await loadCore();
        if (tab === "complaints") await loadComplaintsAndIndicators();
      }
    } catch (err) {
      notify(`Delete error: ${err.message}`, "error");
    } finally {
      setBusy(false);
    }
  }

  async function handleLiveInvestigate({ fileObj = null, rawText = "", complaintId = "", autoScan = true, forceRescan = false }) {
    if (liveSubmitLockRef.current) return;
    liveSubmitLockRef.current = true;
    lastLiveInputRef.current = { fileObj, rawText, complaintId, autoScan };
    setBusy(true);
    setLiveJob(null);
    const failLiveJob = (errMsg) => {
      setLiveJob((prev) => {
        if (!prev) {
          return {
            job_id: "error",
            status: "failed",
            input_label: fileObj ? fileObj.name : complaintId || "Submitted Input",
            error: errMsg,
            elapsed_seconds: 0,
            stages: [],
            assessments: [],
            warnings: [errMsg],
          };
        }
        return {
          ...prev,
          status: "failed",
          error: errMsg,
          stages: (prev.stages || []).map((st) =>
            st.status === "pending" || st.status === "running"
              ? { ...st, status: "failed", message: errMsg }
              : st
          ),
        };
      });
      notify(errMsg, "error");
    };
    try {
      const fd = new FormData();
      if (fileObj) fd.append("file", fileObj);
      else fd.append("text", rawText);
      if (complaintId) fd.append("complaint_id", complaintId);
      fd.append("use_llm", String(useLlm));
      fd.append("auto_scan", String(autoScan));
      fd.append("force_rescan", String(forceRescan));

      let startRes = await fetch(`${API}/api/live/investigate`, {
        method: "POST",
        headers: authHeaders(),
        body: fd,
      });
      if (startRes.status === 429) {
        const retrySecs = Math.min(Number(startRes.headers.get("Retry-After") || "2"), 5);
        await new Promise((r) => setTimeout(r, retrySecs * 1000));
        startRes = await fetch(`${API}/api/live/investigate`, {
          method: "POST",
          headers: authHeaders(),
          body: fd,
        });
      }
      const startData = await startRes.json();
      if (!startRes.ok) {
        failLiveJob(`Intake failed (${startRes.status}): ${startData.detail || startRes.statusText}`);
        return;
      }
      setLiveJob(startData);

      let latest = startData;
      let pollCount = 0;
      while (latest.status === "running") {
        if (pollCount >= 600) {
          failLiveJob("Polling failed: investigation status check timed out.");
          return;
        }
        pollCount += 1;
        await new Promise((r) => setTimeout(r, 350));
        let pollRes;
        let pollBody = null;
        try {
          pollRes = await fetch(`${API}/api/live/jobs/${latest.job_id}`, { headers: authHeaders() });
          const rawBody = await pollRes.text();
          try {
            pollBody = rawBody ? JSON.parse(rawBody) : null;
          } catch {
            pollBody = null;
          }
        } catch (pollErr) {
          failLiveJob(`Polling failed: ${pollErr.message || "Network error while checking job status."}`);
          return;
        }
        if (!pollRes.ok || !pollBody) {
          const detail = pollBody?.detail || pollRes.statusText || "Unable to fetch live job status";
          failLiveJob(`Polling failed (${pollRes.status}): ${detail}`);
          return;
        }
        latest = pollBody;
        setLiveJob(latest);
      }

      if (latest.status === "failed") {
        notify(`Investigation failed: ${latest.error || "Unknown error"}`, "error");
      } else if (latest.already_assessed) {
        const linkedCount = latest.assessments?.length || 0;
        notify(
          `Already assessed (${linkedCount} existing result(s) linked). Open Case Review or click Re-scan.`,
          "info"
        );
        const preferredId = latest.assessments?.[0]?.assessment_id || null;
        await loadCore(preferredId);
        if (preferredId) setSelectedId(preferredId);
      } else {
        const evalCount = latest.result?.domains_evaluated || 0;
        const warnCount = (latest.warnings || []).length;
        notify(
          `Processed ${latest.result?.complaints_processed || 1} complaint(s) (${evalCount} domain(s) scanned) in ${latest.elapsed_seconds ?? 0}s.`,
          warnCount > 0 ? "warning" : "success"
        );
        const preferredId = latest.assessments?.[0]?.assessment_id || null;
        await loadCore(preferredId);
        if (preferredId) {
          setSelectedId(preferredId);
          setTab("review");
        }
      }
    } catch (err) {
      failLiveJob(`Live investigation error: ${err.message}`);
    } finally {
      liveSubmitLockRef.current = false;
      setBusy(false);
    }
  }

  async function handleUpload(endpoint, fileObj, label) {
    if (!fileObj) return;
    setBusy(true);
    notify(`Uploading ${label} (${fileObj.name})...`, "info");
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
        notify(`Upload failed (${label}, ${res.status}): ${data.detail || JSON.stringify(data).slice(0, 180)}`, "error");
      } else {
        notify(data.message || `${label} ingested successfully.`, "success");
        await loadCore();
      }
    } finally {
      setBusy(false);
    }
  }

  function handleInspectAssessment(assessmentId) {
    setSelectedId(assessmentId);
    setTab("review");
  }

  function handleInspectDomain(domain) {
    const match = (assessments || []).find((a) => String(a.domain).toLowerCase() === String(domain).toLowerCase());
    if (match) {
      handleInspectAssessment(match.id);
    } else {
      notify(`No domain assessment found yet for ${domain}.`, "warning");
    }
  }

  const NODE_COLORS = {
    complaint: "#38bdf8",
    domain: "#f97316",
    hosting_ip: "#a855f7",
    registrar_asn: "#14b8a6",
    nameserver: "#06b6d4",
    ssl_cert: "#f43f5e",
    upi_id: "#ec4899",
    phone: "#22c55e",
    bank_acc: "#eab308",
    social_handle: "#e879f9",
  };

  const renderFraudRingSvg = () => {
    if (!fraudRing || !fraudRing.nodes?.length) {
      return <div className="empty-state">No ingested complaints or correlated indicators yet.</div>;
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
      const infraNodes = cnodes.filter((n) => ["hosting_ip", "registrar_asn", "nameserver", "ssl_cert"].includes(n.node_type));
      const payNodes = cnodes.filter((n) => ["upi_id", "phone", "bank_acc"].includes(n.node_type));

      const maxRows = Math.max(compNodes.length, domNodes.length, infraNodes.length, payNodes.length, 1);
      const boxHeight = Math.max(88, maxRows * 58 + 38);
      const isSyn = cnodes.some((n) => n.is_syndicate);

      clusterBoxes.push({ cid, isSyn, y: yCursor, height: boxHeight, complaintCount: compNodes.length });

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
              <g
                key={n.id}
                transform={`translate(${p.x - 102}, ${p.y - 20})`}
                style={{ cursor: n.node_type === "domain" ? "pointer" : "default" }}
                onClick={() => {
                  if (n.node_type === "domain") handleInspectDomain(lbl);
                }}
              >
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

  const renderGraphSvg = () => {
    if (!graph || !graph.nodes?.length) return <div className="empty-state">No UPI / bank transaction logs ingested yet.</div>;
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
            return (
              <g key={idx}>
                <line x1={s.x + 85} y1={s.y} x2={t.x - 95} y2={t.y} stroke="#475569" strokeWidth="2" markerEnd="url(#arrow)" />
                <text x={(s.x + t.x) / 2} y={(s.y + t.y) / 2 - 6} fill="#94a3b8" fontSize="11" textAnchor="middle">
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
          <h1>KAAVAL-AI — Cybercrime Patrolling &amp; Evidentiary Investigation Workbench</h1>
          <span>Tamil Nadu Police Cyber Crime Wing • Offline Local Core (Zone A) + Sandboxed Capture (Zone B) • EN / Tamil / Tanglish</span>
        </div>
        <div className="zone-pills">
          <span className="pill">Zone A: Offline Core</span>
          <span className="pill blue">Zone B: Sandboxed Playwright</span>
          <button
            type="button"
            className={`pill ${!monitorStatus?.redis?.connected ? "red" : monitorStatus?.active_drift_domains > 0 ? "amber" : ""}`}
            style={{ cursor: "pointer" }}
            onClick={() => setTab("monitor")}
          >
            {monitorStatus?.redis?.connected
              ? `Redis OK • Monitor: ${monitorStatus.active_drift_domains || 0} alert(s)`
              : "Monitor & Alerts"}
          </button>
          <button
            className="btn"
            disabled={busy || !canIngestScan}
            title={!canIngestScan ? "Sign in to run investigation pipeline" : "Run 4-agent LangGraph scan"}
            onClick={handleRunPipeline}
          >
            {busy ? "Working..." : "Run Zone B Pipeline"}
          </button>
          <button
            type="button"
            className="btn secondary"
            disabled={!authToken}
            onClick={() => downloadAuthenticatedFile("/api/download/report", "Kaaval_AI_24Col_Consolidated_Report.xlsx")}
          >
            Export 24-Col XLSX
          </button>
        </div>
      </header>

      <section className="auth-bar">
        {authUser ? (
          <>
            <div className="auth-controls">
              <span className={`role-pill ${authUser.role}`}>{ROLE_LABELS[authUser.role] || authUser.role}</span>
              <strong>{authUser.display_name}</strong>
              <span style={{ color: "#94a3b8" }}>ID: {authUser.officer_id}</span>
              <span style={{ color: "#64748b" }}>• {(authUser.permissions || []).length} permissions active</span>
            </div>
            <div className="auth-controls">
              <button type="button" className="btn secondary sm" onClick={loadCore} disabled={loadingCore}>
                {loadingCore ? "Syncing..." : "Refresh Data"}
              </button>
              <button type="button" className="btn secondary sm" onClick={handleLogout}>
                Sign Out / Switch Role
              </button>
            </div>
          </>
        ) : (
          <form className="auth-controls" style={{ width: "100%", justifyContent: "space-between" }} onSubmit={handleLogin}>
            <div className="auth-controls">
              <strong style={{ color: "#fde047" }}>Station RBAC Sign-In:</strong>
              <select
                value={loginUsername}
                onChange={(e) => {
                  setLoginUsername(e.target.value);
                  setLoginPassword("");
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
              <button type="submit" className="btn success sm" disabled={busy}>
                Sign In
              </button>
            </div>
            <span style={{ color: "#94a3b8", fontSize: 11 }}>
              RBAC Roles: analyst_ccw | io_chennai_01 | dig_nodal_tn | admin_ccw
            </span>
          </form>
        )}
      </section>

      <div className="toast-viewport" aria-live="polite" aria-atomic="false" aria-label="Notifications">
        {toasts.map((t) => {
          const isUrgent = t.type === "error" || t.type === "warning";
          return (
            <div
              key={t.id}
              className={`toast-item ${t.type}`}
              role={isUrgent ? "alert" : "status"}
              aria-live={isUrgent ? "assertive" : "polite"}
            >
              <span className="toast-text">{t.text}</span>
              <button
                type="button"
                className="btn secondary sm toast-dismiss"
                onClick={() => dismissToast(t.id)}
                aria-label="Dismiss notification"
              >
                Dismiss
              </button>
            </div>
          );
        })}
      </div>

      {!authToken ? (
        <div className="card">
          <h2>Sign In to Access Station Investigation Workbench</h2>
          <p style={{ fontSize: 13, color: "#94a3b8", marginBottom: 12 }}>
            Kaaval-AI protects citizen complaint records, SHA-256 evidence artifacts, verification gates, and draft statutory notices behind role-based access control.
          </p>
          <WorkflowStepper detail={null} />
        </div>
      ) : (
        <>
          <KpiDashboard stats={stats} loading={loadingCore} />
          <WorkflowStepper detail={detail} />

          <nav className="tabs">
            <button className={`tab ${tab === "review" ? "active" : ""}`} onClick={() => setTab("review")}>
              1. Case Investigation &amp; Review ({assessments.length})
            </button>
            <button className={`tab ${tab === "complaints" ? "active" : ""}`} onClick={() => setTab("complaints")}>
              2. Complaints &amp; Indicators
            </button>
            <button className={`tab ${tab === "graph" ? "active" : ""}`} onClick={() => setTab("graph")}>
              3. Fraud-Ring &amp; Mule Graph
            </button>
            <button className={`tab ${tab === "monitor" ? "active" : ""}`} onClick={() => setTab("monitor")}>
              4. Monitoring &amp; Alerts
            </button>
            <button className={`tab ${tab === "reports" ? "active" : ""}`} onClick={() => setTab("reports")}>
              5. Reports &amp; Exports
            </button>
            <button className={`tab ${tab === "ingest" ? "active" : ""}`} onClick={() => setTab("ingest")}>
              6. Complaint Intake
            </button>
            <button className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => setTab("rules")}>
              7. Risk Policy &amp; Threat Feeds
              {threatFeeds.some((f) => f.status === "failed" || f.status === "unconfigured") && (
                <span className="badge FAILED" style={{ marginLeft: 6 }}>
                  {threatFeeds.filter((f) => f.status === "failed" || f.status === "unconfigured").length} Attention
                </span>
              )}
            </button>
          </nav>

          <TabErrorBoundary key={tab} tabName={tab} onReturnReview={() => setTab("review")}>
          {tab === "review" && (
            <div className="split">
              <div className="card">
                <div className="row" style={{ marginBottom: 8 }}>
                  <h2 style={{ margin: 0 }}>Patrolling Queue ({filteredQueue.length} / {assessments.length})</h2>
                  {(queueSearch || riskFilter !== "ALL" || verifyFilter !== "ALL" || onlineFilter !== "ALL" || lifecycleFilter !== "ALL") && (
                    <button
                      type="button"
                      className="btn secondary sm"
                      onClick={() => {
                        setQueueSearch("");
                        setRiskFilter("ALL");
                        setVerifyFilter("ALL");
                        setOnlineFilter("ALL");
                        setLifecycleFilter("ALL");
                      }}
                    >
                      Clear Filters
                    </button>
                  )}
                </div>

                <div className="filter-bar">
                  <input
                    type="text"
                    className="input full"
                    placeholder="Search domain, NCRP ID, or category..."
                    value={queueSearch}
                    onChange={(e) => setQueueSearch(e.target.value)}
                  />
                  <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)}>
                    <option value="ALL">All Risk Levels</option>
                    <option value="Critical">Critical Risk</option>
                    <option value="High">High Risk</option>
                    <option value="Medium">Medium Risk</option>
                    <option value="Low">Low Risk</option>
                  </select>
                  <select value={verifyFilter} onChange={(e) => setVerifyFilter(e.target.value)}>
                    <option value="ALL">All Review States</option>
                    <option value="Pending">Pending Review</option>
                    <option value="Confirmed">Confirmed</option>
                    <option value="Modified">Modified</option>
                    <option value="Requires Further Examination">Requires Examination</option>
                    <option value="Rejected">Rejected</option>
                    <option value="Benign/False Positive">Benign / False Positive</option>
                  </select>
                  <select value={onlineFilter} onChange={(e) => setOnlineFilter(e.target.value)}>
                    <option value="ALL">All Availability</option>
                    <option value="ONLINE">Site Online / Captured</option>
                    <option value="OFFLINE">Failed Access / Offline</option>
                  </select>
                  <select value={lifecycleFilter} onChange={(e) => setLifecycleFilter(e.target.value)}>
                    <option value="ALL">All Domain Statuses</option>
                    <option value="UNDER_MONITORING">Under Monitoring</option>
                    <option value="PREVIOUSLY_ACTIONED">Previously Actioned</option>
                  </select>
                  <select value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
                    <option value="web_risk_desc">Sort: Website Risk ↓</option>
                    <option value="cmp_risk_desc">Sort: Complaint Risk ↓</option>
                    <option value="pay_risk_desc">Sort: Payment Risk ↓</option>
                    <option value="captured_desc">Sort: Latest Capture ↓</option>
                    <option value="domain_asc">Sort: Domain A-Z</option>
                  </select>
                </div>

                {loadingCore && assessments.length === 0 ? (
                  <div className="loading-box">Loading prioritized domain assessments...</div>
                ) : filteredQueue.length === 0 ? (
                  <div className="empty-state">
                    {assessments.length === 0
                      ? "No assessments processed yet. Ingest complaints and click Run Zone B Pipeline."
                      : "No investigated domains match your active filters."}
                  </div>
                ) : (
                  <div className="queue-scroll">
                    {filteredQueue.map((a) => (
                      <div
                        key={a.id}
                        className={`queue-item ${selectedId === a.id ? "selected" : ""}`}
                        onClick={() => setSelectedId(a.id)}
                      >
                        <div className="row">
                          <strong style={{ fontSize: 13 }}>{a.domain}</strong>
                          <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                            <span className={`badge ${a.risk_level}`}>{a.risk_level} ({a.overall_risk_pct ?? Math.max(a.website_risk_pct || 0, a.payment_risk_pct || 0, a.complaint_risk_pct || 0)}%)</span>
                            <button
                              type="button"
                              className="btn danger sm"
                              style={{ padding: "1px 6px", fontSize: 11 }}
                              title={canDeleteComplaint ? "Delete complaint" : "Delete restricted to Admin or Nodal Officer"}
                              disabled={busy || !canDeleteComplaint}
                              onClick={(e) => handleDeleteComplaint(a.ncrp_complaint_id, e)}
                            >
                              ×
                            </button>
                          </div>
                        </div>
                        <div className="row" style={{ marginTop: 4, fontSize: 11, color: "#94a3b8" }}>
                          <span>{a.ncrp_complaint_id} • {a.officer_final_category || a.ai_fraud_type}</span>
                        </div>
                        <div style={{ display: "flex", gap: 5, flexWrap: "wrap", marginTop: 5 }}>
                          <span className={`badge ${badgeStatusClass(a.officer_verification_status)}`}>
                            {a.officer_verification_status || "Pending"}
                          </span>
                          <span className={`badge ${badgeStatusClass(a.nodal_approval_status || "Pending")}`}>
                            Nodal: {a.nodal_approval_status || "Pending"}
                          </span>
                          <span className={`badge ${a.site_online ? "CAPTURED" : "FAILED_ACCESS"}`}>
                            {a.site_online
                              ? `HTTP ${a.http_status}`
                              : (a.indicator_type && a.indicator_type !== "domain"
                                ? `No website (${a.indicator_type})`
                                : (a.capture_failure_reason || "Offline"))}
                          </span>
                          {a.under_monitoring && (
                            <span className="badge UNDER_MONITORING">Under Monitoring</span>
                          )}
                          {a.previously_actioned && (
                            <span className="badge PREVIOUSLY_ACTIONED">Previously Actioned</span>
                          )}
                        </div>
                        <div className="bars">
                          <RiskBar label="Website Risk" pct={a.website_risk_pct} color="#ef4444" />
                          <RiskBar label="Payment Risk" pct={a.payment_risk_pct} color="#f59e0b" />
                          <RiskBar label="Complaint Risk" pct={a.complaint_risk_pct ?? 0} color="#38bdf8" />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <CaseDetailPanel
                detail={detail && detail.id === selectedId ? detail : null}
                detailLoading={loadingDetail}
                busy={busy}
                screenshotBlobUrl={screenshotBlobUrl}
                canVerifyDrafts={canVerifyDrafts}
                canAttachEvidence={canAttachEvidence}
                canGenerateNotices={canGenerateNotices}
                isNodalOfficer={isNodalOfficer}
                canDeleteComplaint={canDeleteComplaint}
                canVerifyVault={canVerifyVault}
                officerId={officerId}
                setOfficerId={setOfficerId}
                verifyStatus={verifyStatus}
                setVerifyStatus={setVerifyStatus}
                finalCat={finalCat}
                setFinalCat={setFinalCat}
                actionRec={actionRec}
                setActionRec={setActionRec}
                remarks={remarks}
                setRemarks={setRemarks}
                nodalRemarks={nodalRemarks}
                setNodalRemarks={setNodalRemarks}
                confirmedFlags={confirmedFlags}
                setConfirmedFlags={setConfirmedFlags}
                legalDocs={legalDocs}
                fraudCategories={FRAUD_CATEGORIES}
                onDeleteComplaint={handleDeleteComplaint}
                onVerify={handleVerify}
                onNodalApproval={handleNodalApproval}
                onGenerateLegal={handleGenerateLegal}
                onDownloadAuthFile={downloadAuthenticatedFile}
                onAttachEvidence={handleAttachEvidence}
                onVerifyVaultChain={() => handleVerifyVaultChain(false)}
              />
            </div>
          )}

          {tab === "complaints" && (
            <ComplaintsAndIndicatorsTab
              complaints={complaints}
              indicators={indicators}
              assessments={assessments}
              loading={loadingComplaints}
              busy={busy}
              canDeleteComplaint={canDeleteComplaint}
              onRefresh={loadComplaintsAndIndicators}
              onInspectAssessment={handleInspectAssessment}
              onDeleteComplaint={handleDeleteComplaint}
            />
          )}

          {tab === "graph" && (
            <div className="card">
              <div className="row" style={{ marginBottom: 10 }}>
                <div>
                  <h2>Unified Fraud-Ring &amp; Infrastructure Correlation (NetworkX)</h2>
                  <span style={{ fontSize: 12, color: "#fde047" }}>
                    {(graphView === "fraud_ring" ? fraudRing?.summary?.disclaimer : graph?.summary?.disclaimer) ||
                      "Investigative correlation graph only; human verification required before legal action."}
                  </span>
                </div>
                <div className="subtabs">
                  <button type="button" className={`btn sm ${graphView === "fraud_ring" ? "" : "secondary"}`} onClick={() => setGraphView("fraud_ring")}>
                    Unified Fraud-Ring
                  </button>
                  <button type="button" className={`btn sm ${graphView === "transactions" ? "" : "secondary"}`} onClick={() => setGraphView("transactions")}>
                    UPI / Bank Transaction Flow
                  </button>
                  <button type="button" className="btn secondary sm" onClick={() => loadGraph(syndicatesOnly)}>
                    Refresh
                  </button>
                </div>
              </div>

              {graphView === "fraud_ring" ? (
                <>
                  <div className="row" style={{ marginBottom: 8 }}>
                    <div className="legend-row">
                      {Object.entries(NODE_COLORS).map(([k, col]) => (
                        <span key={k} className="legend-item">
                          <span className="legend-dot" style={{ background: col }} />
                          {k.toUpperCase()}
                        </span>
                      ))}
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
                    <div className="empty-state">
                      No multi-complaint syndicate clusters detected yet. Click any domain node above to inspect its case.
                    </div>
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
                            <span className={`badge ${cl.severity}`}>{cl.severity} • {cl.complaint_count} Cases</span>
                          </div>
                          <div style={{ fontSize: 12, color: "#cbd5e1", marginTop: 6 }}>{cl.explanation}</div>
                          <div className="trace-meta" style={{ marginTop: 8 }}>
                            {cl.domains.map((dom) => (
                              <button
                                key={dom}
                                type="button"
                                className="trace-chip"
                                style={{ borderColor: "#f9731666", cursor: "pointer" }}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleInspectDomain(dom);
                                }}
                              >
                                Inspect: {dom}
                              </button>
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

          {tab === "monitor" && (
            <MonitoringTab
              monitorStatus={monitorStatus}
              monitorHistory={monitorHistory}
              monitorAlerts={monitorAlerts}
              monitorCfgEnabled={monitorCfgEnabled}
              setMonitorCfgEnabled={setMonitorCfgEnabled}
              monitorCfgInterval={monitorCfgInterval}
              setMonitorCfgInterval={setMonitorCfgInterval}
              driftOnly={driftOnly}
              setDriftOnly={setDriftOnly}
              busy={busy}
              canConfigureMonitoring={canConfigureMonitoring}
              onRefresh={loadMonitor}
              onRunMonitor={handleRunMonitor}
              onSaveConfig={handleSaveMonitorConfig}
              onAcknowledgeAlert={handleAcknowledgeAlert}
              onInspectDomain={handleInspectDomain}
            />
          )}

          {tab === "reports" && (
            <ReportsAndExportsTab
              assessments={assessments}
              vaultReport={vaultReport}
              consolidatedPreview={consolidatedPreview}
              busy={busy}
              authToken={authToken}
              canVerifyVault={canVerifyVault}
              onDownloadXlsx={() => downloadAuthenticatedFile("/api/download/report", "Kaaval_AI_24Col_Consolidated_Report.xlsx")}
              onLoadConsolidatedPreview={handleLoadConsolidatedPreview}
              onVerifyVaultChain={() => handleVerifyVaultChain(false)}
              onInspectAssessment={handleInspectAssessment}
            />
          )}

          {tab === "ingest" && (
            <div style={{ display: "grid", gap: 14 }}>
              <div className="form-grid">
                <div className="card" style={{ border: "1px solid #38bdf8" }}>
                  <h2>Live Complaint Intake (Text / PDF / DOCX / XLSX / CSV)</h2>
                  <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 12 }}>
                    Paste raw English, Tamil, or Tanglish text or upload any complaint letter or spreadsheet (including unfamiliar columns) to watch live stage progress.
                  </p>
                  <input
                    type="text"
                    className="input"
                    placeholder="Optional NCRP / CSR / Station Ref ID (auto-detected if blank)"
                    value={manualComplaintId}
                    onChange={(e) => setManualComplaintId(e.target.value)}
                    style={{ marginBottom: 10 }}
                  />
                  <input
                    type="file"
                    className="input"
                    accept=".pdf,.docx,.doc,.txt,.csv,.xlsx"
                    onChange={(e) => setLetterFile(e.target.files?.[0] || null)}
                  />
                  <textarea
                    className="input"
                    rows={4}
                    placeholder="Or paste raw complaint text (English / Tamil / Tanglish)..."
                    value={letterText}
                    onChange={(e) => setLetterText(e.target.value)}
                    style={{ marginTop: 10, resize: "vertical" }}
                  />
                  <label style={{ display: "flex", gap: 8, marginTop: 10, fontSize: 12.5 }}>
                    <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
                    Enable local Ollama assistance (falls back cleanly when offline)
                  </label>
                  <label style={{ display: "flex", gap: 8, marginTop: 6, fontSize: 12.5 }}>
                    <input type="checkbox" checked={autoScanLetter} onChange={(e) => setAutoScanLetter(e.target.checked)} />
                    Auto-run live Zone B capture immediately
                  </label>
                  <button
                    className="btn"
                    style={{ marginTop: 12 }}
                    disabled={busy || !canIngestScan || (!letterFile && !letterText.trim())}
                    onClick={() =>
                      handleLiveInvestigate({
                        fileObj: letterFile,
                        rawText: letterText.trim(),
                        complaintId: manualComplaintId.trim(),
                        autoScan: autoScanLetter,
                      })
                    }
                  >
                    {busy ? "Processing..." : "Run Live Investigation"}
                  </button>
                </div>

                <div className="card">
                  <h2>Batch Spreadsheet Intake (.xlsx / .csv)</h2>
                  <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 12 }}>
                    Batch-ingests spreadsheets including unfamiliar column headers, semicolon/tab delimiters, and missing IDs.
                  </p>
                  <input type="file" className="input" accept=".xlsx,.csv" onChange={(e) => setNcrpFile(e.target.files?.[0] || null)} />
                  <label style={{ display: "flex", gap: 8, marginTop: 10, fontSize: 12.5 }}>
                    <input type="checkbox" checked={useLlm} onChange={(e) => setUseLlm(e.target.checked)} />
                    Enable local Ollama extraction assistance
                  </label>
                  <button
                    className="btn"
                    style={{ marginTop: 12 }}
                    disabled={busy || !canIngestScan || !ncrpFile}
                    onClick={() =>
                      handleLiveInvestigate({
                        fileObj: ncrpFile,
                        autoScan: autoScanLetter,
                      })
                    }
                  >
                    Ingest &amp; Investigate Spreadsheet
                  </button>
                </div>

                <div className="card">
                  <h2>Upload UPI / IMPS Transaction Log (.csv)</h2>
                  <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 12 }}>
                    Feeds the NetworkX directed account-to-account mule graph for fan-in/fan-out investigation alerts.
                  </p>
                  <input type="file" className="input" accept=".csv" onChange={(e) => setTxnFile(e.target.files?.[0] || null)} />
                  <button
                    className="btn"
                    style={{ marginTop: 12 }}
                    disabled={busy || !canIngestScan || !txnFile}
                    onClick={() => handleUpload("/api/ingest/transactions", txnFile, "UPI Transaction Log")}
                  >
                    Ingest Transaction Log
                  </button>
                </div>
              </div>

              {liveJob && (
                <div className="card" style={{ border: "1px solid #334155" }}>
                  <div className="row" style={{ marginBottom: 10 }}>
                    <div>
                      <h2 style={{ margin: 0 }}>
                        Live Pipeline Progress — {liveJob.input_label} ({liveJob.elapsed_seconds ?? 0}s)
                      </h2>
                      <span style={{ fontSize: 12, color: "#94a3b8" }}>
                        Status: <strong>{(liveJob.status || "running").toUpperCase()}</strong>
                        {liveJob.already_assessed ? " — Existing assessment linked (already assessed)" : ""}
                      </span>
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {liveJob.assessments?.length > 0 && (
                        <button
                          type="button"
                          className="btn sm"
                          onClick={() => handleInspectAssessment(liveJob.assessments[0].assessment_id)}
                        >
                          {liveJob.already_assessed
                            ? `Open Existing Result (${liveJob.assessments.length})`
                            : `Open Case Review (${liveJob.assessments.length})`}
                        </button>
                      )}
                      {liveJob.already_assessed && lastLiveInputRef.current && (
                        <button
                          type="button"
                          className="btn primary sm"
                          disabled={busy || !canIngestScan}
                          onClick={() =>
                            handleLiveInvestigate({
                              ...lastLiveInputRef.current,
                              forceRescan: true,
                            })
                          }
                        >
                          Re-scan
                        </button>
                      )}
                    </div>
                  </div>

                  {liveJob.error && (
                    <div
                      className="disclaimer-box"
                      role="alert"
                      style={{
                        marginBottom: 10,
                        borderColor: "rgba(239,68,68,0.55)",
                        color: "#fca5a5",
                        background: "rgba(127,29,29,0.22)",
                      }}
                    >
                      <strong>Polling / Pipeline Error:</strong> {liveJob.error}
                    </div>
                  )}

                  {liveJob.warnings?.length > 0 && (
                    <div className="disclaimer-box" style={{ marginBottom: 10, borderColor: "rgba(234,179,8,0.45)", color: "#fde047" }}>
                      <strong>System / Environment Notices:</strong>
                      <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                        {liveJob.warnings.map((w, i) => (
                          <li key={i} style={{ fontSize: 12 }}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="trace-timeline">
                    {(liveJob.stages || []).map((st) => {
                      const badgeKey =
                        st.status === "completed"
                          ? "CAPTURED"
                          : st.status === "degraded"
                          ? "Requires"
                          : st.status === "failed"
                          ? "FAILED_ACCESS"
                          : st.status === "running"
                          ? "Modified"
                          : st.status === "skipped"
                          ? "skipped"
                          : "pending";
                      return (
                        <div key={st.id} className={`decision-item ${st.status === "running" ? "triggered" : st.status === "degraded" ? "capped" : ""}`}>
                          <div className="row">
                            <strong style={{ fontSize: 12.5 }}>{st.label}</strong>
                            <span className={`badge ${badgeKey}`}>{(st.status || "pending").toUpperCase()}</span>
                          </div>
                          <div style={{ fontSize: 12, color: "#cbd5e1", marginTop: 4 }}>{st.message}</div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "rules" && (
            <div style={{ display: "grid", gap: 14 }}>
              <div className="card">
                <div className="row" style={{ marginBottom: 10 }}>
                  <div>
                    <h2>Official Threat Intelligence Feeds (Exact Full-URL Matching)</h2>
                    <span style={{ fontSize: 12, color: "#94a3b8" }}>
                      Synced URLs are stored and matched by full URL so one abusive path never blacklists an entire shared host.
                    </span>
                  </div>
                  <button
                    className="btn primary"
                    disabled={busy || !hasPerm("monitoring:configure")}
                    title={!hasPerm("monitoring:configure") ? "Restricted to Analyst, Admin, or Nodal Officer" : "Sync official URLhaus, OpenPhish, and PhishTank feeds"}
                    onClick={handleSyncThreatFeeds}
                  >
                    {busy ? "Syncing..." : "Sync Official Feeds"}
                  </button>
                </div>

                <div className="qr-grid">
                  {threatFeeds.map((tf) => {
                    const statusKey = (tf.status || "never_synced").toUpperCase();
                    const statusLabel =
                      tf.status === "unconfigured"
                        ? "UNCONFIGURED"
                        : tf.status === "failed"
                        ? "FAILED"
                        : tf.status === "synced"
                        ? "SYNCED"
                        : tf.status === "local_only"
                        ? "LOCAL DB"
                        : tf.status === "disabled"
                        ? "DISABLED"
                        : "NEVER SYNCED";
                    return (
                      <div key={tf.name} className="qr-card">
                        <div className="row">
                          <strong>{tf.name}</strong>
                          <span className={`badge ${statusKey}`}>{statusLabel}</span>
                        </div>
                        <div style={{ fontSize: 11.5, color: "#cbd5e1", marginTop: 6 }}>
                          <div><strong>Last Sync:</strong> {tf.last_synced_at ? new Date(tf.last_synced_at).toLocaleString() : "Never synced"}</div>
                          {tf.last_attempt_at && (
                            <div><strong>Last Attempt:</strong> {new Date(tf.last_attempt_at).toLocaleString()}</div>
                          )}
                          <div><strong>Stored Entries:</strong> {tf.indicators_total ?? 0}{tf.last_inserted > 0 ? ` (+${tf.last_inserted} new)` : ""} • <strong>Reliability:</strong> {tf.reliability ?? "N/A"}</div>
                        </div>
                        {tf.last_error && (
                          <div style={{ marginTop: 6, padding: "6px 8px", borderRadius: 6, background: "rgba(239,68,68,0.12)", border: "1px solid rgba(239,68,68,0.35)", fontSize: 11, color: "#fca5a5" }}>
                            <strong>{tf.status === "unconfigured" ? "Configuration Required:" : "Feed Failure:"}</strong> {tf.last_error}
                          </div>
                        )}
                        {tf.terms && (
                          <div style={{ fontSize: 10.5, color: "#94a3b8", marginTop: 6 }}>{tf.terms}</div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="card">
                <div className="row" style={{ marginBottom: 10 }}>
                  <div>
                    <h2>Risk &amp; Threat-Feed Policy Editor (config/rules.yaml)</h2>
                    <span style={{ fontSize: 12, color: "#94a3b8" }}>
                      Configure website &amp; payment rule weights, risk thresholds, and threat-intelligence sources cleanly with audit logging.
                    </span>
                  </div>
                  <button
                    className="btn success"
                    disabled={busy || !canConfigurePolicy}
                    title={!canConfigurePolicy ? "Restricted to Admin or Nodal Officer (DIG)" : "Save rules.yaml"}
                    onClick={handleSaveRules}
                  >
                    Save &amp; Audit-Log YAML
                  </button>
                </div>
                <textarea className="yaml" value={rulesYaml} onChange={(e) => setRulesYaml(e.target.value)} />
              </div>
            </div>
          )}
          </TabErrorBoundary>
        </>
      )}
    </div>
  );
}
