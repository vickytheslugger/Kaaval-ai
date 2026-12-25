import { useMemo, useState } from "react";

export function MonitoringTab({
  monitorStatus,
  monitorHistory,
  monitorAlerts,
  monitorCfgEnabled,
  setMonitorCfgEnabled,
  monitorCfgInterval,
  setMonitorCfgInterval,
  driftOnly,
  setDriftOnly,
  busy,
  canConfigureMonitoring,
  onRefresh,
  onRunMonitor,
  onSaveConfig,
  onAcknowledgeAlert,
  onInspectDomain,
}) {
  const [domainSearch, setDomainSearch] = useState("");
  const [alertFilter, setAlertFilter] = useState("ALL");

  const filteredAlerts = useMemo(() => {
    const q = domainSearch.trim().toLowerCase();
    return (monitorAlerts || []).filter((al) => {
      if (alertFilter === "UNACK" && al.acknowledged) return false;
      if (q && !String(al.domain || "").toLowerCase().includes(q) && !String(al.title || "").toLowerCase().includes(q)) return false;
      return true;
    });
  }, [monitorAlerts, domainSearch, alertFilter]);

  const filteredHistory = useMemo(() => {
    const q = domainSearch.trim().toLowerCase();
    return (monitorHistory || []).filter((h) => {
      if (q && !String(h.domain || "").toLowerCase().includes(q)) return false;
      return true;
    });
  }, [monitorHistory, domainSearch]);

  return (
    <div className="card">
      <div className="row" style={{ marginBottom: 12 }}>
        <div>
          <h2>Periodic Domain Monitoring, Infrastructure Drift &amp; Alerts</h2>
          <span style={{ fontSize: 12, color: "#94a3b8" }}>
            Tracks live availability, DNS A/NS/MX records, hosting org, SSL certificate, payment identifiers/gateways, blacklist status, and redirect drift against initial baselines.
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
                onRefresh(val);
              }}
            />
            Drift Only
          </label>
          <button type="button" className="btn secondary sm" onClick={() => onRefresh(driftOnly)}>
            Refresh
          </button>
          <button
            type="button"
            className="btn sm"
            disabled={busy || !canConfigureMonitoring}
            title={!canConfigureMonitoring ? "Sign in as Analyst, Admin, or Nodal Officer" : "Run live drift check now"}
            onClick={onRunMonitor}
          >
            {busy ? "Checking..." : "Run Monitor Now"}
          </button>
        </div>
      </div>

      {/* Scheduler Configuration */}
      <div className="auth-controls" style={{ marginBottom: 14, padding: 10, borderRadius: 8, background: "#020617", border: "1px solid #1e293b" }}>
        <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 12 }}>
          <input
            type="checkbox"
            checked={monitorCfgEnabled}
            disabled={!canConfigureMonitoring}
            onChange={(e) => setMonitorCfgEnabled(e.target.checked)}
          />
          Periodic Scheduler Enabled
        </label>
        <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 12 }}>
          Interval (seconds):
          <input
            type="number"
            className="input"
            style={{ width: 105 }}
            min={60}
            max={604800}
            disabled={!canConfigureMonitoring}
            value={monitorCfgInterval}
            onChange={(e) => setMonitorCfgInterval(e.target.value)}
          />
        </label>
        <button
          type="button"
          className="btn success sm"
          disabled={busy || !canConfigureMonitoring}
          onClick={onSaveConfig}
        >
          Save Monitor Config
        </button>
      </div>

      {/* Telemetry Summary */}
      <div className="intel-grid" style={{ marginBottom: 14 }}>
        <div className="intel-cell">
          <div className="k">Redis Cache Status</div>
          <div className="v" style={{ color: monitorStatus?.redis?.connected ? "#4ade80" : "#f87171" }}>
            {monitorStatus?.redis?.connected ? "Connected" : "Offline"} ({monitorStatus?.redis?.host}:{monitorStatus?.redis?.port})
          </div>
        </div>
        <div className="intel-cell">
          <div className="k">Cached Zone B Keys</div>
          <div className="v">
            {monitorStatus?.redis?.cached_zone_b_keys ?? 0} keys (TTL {monitorStatus?.redis?.ttl_seconds ?? 21600}s)
          </div>
        </div>
        <div className="intel-cell">
          <div className="k">Scheduler Status</div>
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

      <div className="filter-row">
        <input
          type="text"
          className="input"
          style={{ flex: "1 1 240px" }}
          placeholder="Filter alerts & history by domain or alert title..."
          value={domainSearch}
          onChange={(e) => setDomainSearch(e.target.value)}
        />
        <select style={{ width: "auto", minWidth: 170 }} value={alertFilter} onChange={(e) => setAlertFilter(e.target.value)}>
          <option value="ALL">All Monitoring Alerts ({(monitorAlerts || []).length})</option>
          <option value="UNACK">Unacknowledged Only</option>
        </select>
      </div>

      <h3>Active Monitoring Alerts ({filteredAlerts.length})</h3>
      {filteredAlerts.length === 0 ? (
        <div className="empty-state" style={{ padding: 14 }}>
          No monitoring change alerts matching current filter. Significant DNS, SSL, availability, content, payment, or blacklist changes appear here.
        </div>
      ) : (
        <div style={{ marginBottom: 14 }}>
          {filteredAlerts.map((al) => (
            <div key={al.id} className={`alert-card ${al.acknowledged ? "ack" : ""}`}>
              <div className="row">
                <div>
                  <span className={`badge ${al.severity === "Critical" ? "Critical" : al.severity === "High" ? "High" : "Medium"}`}>
                    {al.severity || "Medium"}
                  </span>{" "}
                  <strong>{al.domain}</strong> — {al.title}
                </div>
                <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  <span style={{ fontSize: 11, color: "#94a3b8" }}>{al.created_at ? new Date(al.created_at).toUTCString() : ""}</span>
                  {!al.acknowledged && canConfigureMonitoring && (
                    <button type="button" className="btn secondary sm" disabled={busy} onClick={() => onAcknowledgeAlert(al.id)}>
                      Acknowledge
                    </button>
                  )}
                  {al.acknowledged && <span className="badge STABLE">Ack ({al.acknowledged_by})</span>}
                </div>
              </div>
              <div style={{ color: "#cbd5e1", marginTop: 4 }}>{al.description}</div>
              {(al.old_value !== undefined || al.new_value !== undefined) && (
                <div style={{ fontSize: 11, color: "#7dd3fc", marginTop: 4 }}>
                  Old: <code>{JSON.stringify(al.old_value)}</code> -&gt; New: <code>{JSON.stringify(al.new_value)}</code>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      <h3>Domain Monitoring Snapshot History ({filteredHistory.length})</h3>
      {!filteredHistory.length ? (
        <div className="empty-state">No monitoring snapshots recorded yet. Click &quot;Run Monitor Now&quot; to check active domains.</div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="monitor-table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Status</th>
                <th>Online (Base -&gt; Live)</th>
                <th>HTTP (Base -&gt; Live)</th>
                <th>Meaningful Changes (Old -&gt; New)</th>
                <th>Trigger</th>
                <th>Checked At (UTC)</th>
              </tr>
            </thead>
            <tbody>
              {filteredHistory.map((row) => (
                <tr key={row.id}>
                  <td>
                    <button
                      type="button"
                      style={{ background: "none", border: "none", color: "#38bdf8", fontWeight: 700, cursor: "pointer", padding: 0 }}
                      onClick={() => onInspectDomain(row.domain)}
                    >
                      {row.domain}
                    </button>
                  </td>
                  <td><span className={`badge ${row.alert_type}`}>{row.alert_type}</span></td>
                  <td>{String(row.baseline_site_online)} -&gt; {String(row.live_site_online)}</td>
                  <td>{row.baseline_http_status ?? "N/A"} -&gt; {row.live_http_status ?? "Offline"}</td>
                  <td>
                    {row.changes_detail && row.changes_detail.length > 0
                      ? row.changes_detail.map((c, i) => (
                          <div key={i} style={{ fontSize: 11 }}>
                            <strong>{c.field}:</strong> {JSON.stringify(c.old)} -&gt; {JSON.stringify(c.new)}
                          </div>
                        ))
                      : row.drift_summary?.html_hash_changed
                        ? "HTML changed (visible text stable)"
                        : "Stable"}
                    {row.capture_failure_reason ? ` • ${row.capture_failure_reason}` : ""}
                  </td>
                  <td>{row.trigger_source}</td>
                  <td style={{ fontSize: 11 }}>{row.checked_at ? new Date(row.checked_at).toUTCString() : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function ReportsAndExportsTab({
  assessments,
  vaultReport,
  consolidatedPreview,
  busy,
  authToken,
  canVerifyVault,
  onDownloadXlsx,
  onLoadConsolidatedPreview,
  onVerifyVaultChain,
  onInspectAssessment,
}) {
  return (
    <div className="card">
      <div className="row" style={{ marginBottom: 12 }}>
        <div>
          <h2>Reports, 24-Column Consolidated Exports &amp; Evidence Integrity Audit</h2>
          <span style={{ fontSize: 12, color: "#94a3b8" }}>
            Export structured 24-column case matrices for NCRP/court briefings, audit the Evidence Vault hash chain, and track statutory legal-draft readiness across cases.
          </span>
        </div>
        <div className="subtabs">
          <button
            type="button"
            className="btn"
            disabled={!authToken}
            onClick={onDownloadXlsx}
          >
            Download 24-Col XLSX Report
          </button>
          <button
            type="button"
            className="btn secondary"
            disabled={busy || !authToken}
            onClick={onLoadConsolidatedPreview}
          >
            Preview Consolidated Data
          </button>
          <button
            type="button"
            className="btn secondary"
            disabled={busy || !canVerifyVault}
            onClick={onVerifyVaultChain}
          >
            Run Vault Integrity Audit
          </button>
        </div>
      </div>

      {vaultReport && (
        <div style={{ marginBottom: 14, padding: 12, borderRadius: 10, background: "#020617", border: "1px solid #334155" }}>
          <div className="row">
            <strong>Evidence Vault Cryptographic Integrity Report</strong>
            <span className={`badge ${vaultReport.chain_integrity}`}>{vaultReport.chain_integrity}</span>
          </div>
          <div className="intel-grid" style={{ marginTop: 8 }}>
            <div className="intel-cell"><div className="k">Vault Records</div><div className="v">{vaultReport.total_vault_records}</div></div>
            <div className="intel-cell"><div className="k">Manifests Verified</div><div className="v">{vaultReport.manifest_verified_records}</div></div>
            <div className="intel-cell"><div className="k">Failed-Access Records</div><div className="v">{vaultReport.failed_access_records_preserved}</div></div>
            <div className="intel-cell"><div className="k">Disk Artifacts Verified</div><div className="v">{vaultReport.disk_artifacts_verified}</div></div>
          </div>
          {vaultReport.tampered_records?.length > 0 && (
            <div className="offline-banner" style={{ marginTop: 8 }}>
              Tampering detected on {vaultReport.tampered_records.length} record(s):{" "}
              {vaultReport.tampered_records.map((r) => `${r.id} (${r.reason})`).join("; ")}
            </div>
          )}
          <div className="disclaimer-box">{vaultReport.custody_disclaimer}</div>
        </div>
      )}

      {consolidatedPreview && (
        <div style={{ marginBottom: 14, padding: 12, borderRadius: 10, background: "#020617", border: "1px solid #1e293b" }}>
          <div className="row" style={{ marginBottom: 6 }}>
            <strong>24-Column Consolidated Report Preview ({consolidatedPreview.rows_exported} domain(s))</strong>
            <span className="trace-chip">CSV &amp; XLSX synced on server</span>
          </div>
          {Array.isArray(consolidatedPreview.records) && consolidatedPreview.records.length > 0 ? (
            <div style={{ overflowX: "auto" }}>
              <table className="monitor-table">
                <thead>
                  <tr>
                    <th>Complaint ID</th>
                    <th>Domain</th>
                    <th>Fraud Type</th>
                    <th>Risk Level</th>
                    <th>Web / Pay Risk</th>
                    <th>Verification</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {consolidatedPreview.records.slice(0, 20).map((r, i) => (
                    <tr key={i}>
                      <td>{r["Complaint ID"]}</td>
                      <td><strong>{r["Domain"]}</strong></td>
                      <td>{r["Fraud Type"]}</td>
                      <td><span className={`badge ${r["Risk Level"]}`}>{r["Risk Level"]}</span></td>
                      <td>{r["Red-Flag Percentage"]}</td>
                      <td>{r["Human Verification"]}</td>
                      <td>{r["Action Recommended"]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p style={{ fontSize: 12, color: "#94a3b8" }}>No consolidated rows generated yet.</p>
          )}
        </div>
      )}

      <h3>Case Legal Draft &amp; Verification Readiness ({assessments.length})</h3>
      {assessments.length === 0 ? (
        <div className="empty-state">No investigated domains yet.</div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="monitor-table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Complaint</th>
                <th>Risk</th>
                <th>Human Verification</th>
                <th>Nodal Approval</th>
                <th>Draft Pack Status</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {assessments.map((a) => {
                const verified = ["Confirmed", "Modified"].includes(a.officer_verification_status);
                const approved = a.nodal_approval_status === "Approved";
                return (
                  <tr key={a.id}>
                    <td><strong>{a.domain}</strong></td>
                    <td>{a.ncrp_complaint_id}</td>
                    <td><span className={`badge ${a.risk_level}`}>{a.risk_level} ({a.overall_risk_pct ?? a.website_risk_pct}%)</span></td>
                    <td><span className={`badge ${verified ? "Confirmed" : "pending"}`}>{a.officer_verification_status}</span></td>
                    <td><span className={`badge ${approved ? "Approved" : "pending"}`}>{a.nodal_approval_status || "Pending"}</span></td>
                    <td>
                      {verified && approved
                        ? "Ready (DOCX & PDF Drafts Unlocked)"
                        : verified
                          ? "Awaiting Nodal Officer Approval"
                          : "Awaiting Analyst/Officer Verification"}
                    </td>
                    <td>
                      <button type="button" className="btn sm" onClick={() => onInspectAssessment(a.id)}>
                        Open Case
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
