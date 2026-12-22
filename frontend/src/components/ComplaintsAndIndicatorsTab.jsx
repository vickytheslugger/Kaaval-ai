import { useMemo, useState } from "react";

export function ComplaintsAndIndicatorsTab({
  complaints,
  indicators,
  assessments,
  loading,
  busy,
  canDeleteComplaint,
  onRefresh,
  onInspectAssessment,
  onDeleteComplaint,
}) {
  const [subTab, setSubTab] = useState("complaints");
  const [search, setSearch] = useState("");
  const [indTypeFilter, setIndTypeFilter] = useState("ALL");
  const [corrFilter, setCorrFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("newest");

  const filteredComplaints = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = (complaints || []).filter((c) => {
      if (!q) return true;
      const doms = Array.isArray(c.domains) ? c.domains.join(" ") : "";
      return (
        String(c.ncrp_complaint_id || "").toLowerCase().includes(q) ||
        String(c.raw_narrative || "").toLowerCase().includes(q) ||
        doms.toLowerCase().includes(q)
      );
    });
    if (sortBy === "indicators_desc") {
      return [...list].sort((a, b) => (b.indicator_count || 0) - (a.indicator_count || 0));
    }
    if (sortBy === "domains_desc") {
      return [...list].sort((a, b) => (b.domain_count || 0) - (a.domain_count || 0));
    }
    return list;
  }, [complaints, search, sortBy]);

  const filteredIndicators = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (indicators || []).filter((ind) => {
      if (indTypeFilter !== "ALL" && ind.indicator_type !== indTypeFilter) return false;
      if (corrFilter !== "ALL") {
        if (corrFilter === "Under Monitoring" && !ind.under_monitoring && ind.correlation_status !== "Under Monitoring") {
          return false;
        } else if (corrFilter === "Previously Actioned" && !ind.previously_actioned && ind.correlation_status !== "Previously Actioned") {
          return false;
        } else if (
          corrFilter !== "Under Monitoring" &&
          corrFilter !== "Previously Actioned" &&
          (ind.correlation_status || "New") !== corrFilter
        ) {
          return false;
        }
      }
      if (!q) return true;
      return (
        String(ind.normalized_value || "").toLowerCase().includes(q) ||
        String(ind.ncrp_complaint_id || "").toLowerCase().includes(q)
      );
    });
  }, [indicators, search, indTypeFilter, corrFilter]);

  const findAssessmentForDomain = (domain) =>
    (assessments || []).find((a) => String(a.domain).toLowerCase() === String(domain).toLowerCase())?.id;

  return (
    <div className="card">
      <div className="row" style={{ marginBottom: 12 }}>
        <div>
          <h2>Complaint Management &amp; Extracted Indicators</h2>
          <span style={{ fontSize: 12, color: "#94a3b8" }}>
            Browse ingested NCRP complaints, drill down into domain investigations, and inspect extracted URLs, UPI IDs, bank accounts, phones, and social indicators.
          </span>
        </div>
        <div className="subtabs">
          <button
            type="button"
            className={`btn sm ${subTab === "complaints" ? "" : "secondary"}`}
            onClick={() => setSubTab("complaints")}
          >
            Complaints ({complaints.length})
          </button>
          <button
            type="button"
            className={`btn sm ${subTab === "indicators" ? "" : "secondary"}`}
            onClick={() => setSubTab("indicators")}
          >
            Extracted Indicators ({indicators.length})
          </button>
          <button type="button" className="btn secondary sm" disabled={loading} onClick={onRefresh}>
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </div>

      <div className="filter-row">
        <input
          type="text"
          className="input"
          style={{ flex: "1 1 260px" }}
          placeholder="Search NCRP Complaint ID, domain, UPI, phone, or narrative..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        {subTab === "complaints" ? (
          <select style={{ width: "auto", minWidth: 180 }} value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
            <option value="newest">Sort: Newest Ingested</option>
            <option value="indicators_desc">Sort: Most Indicators</option>
            <option value="domains_desc">Sort: Most Domains</option>
          </select>
        ) : (
          <>
            <select style={{ width: "auto", minWidth: 150 }} value={indTypeFilter} onChange={(e) => setIndTypeFilter(e.target.value)}>
              <option value="ALL">All Types</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="upi_id">UPI ID</option>
              <option value="bank_acc">Bank Account</option>
              <option value="ifsc">IFSC</option>
              <option value="crypto_wallet">Crypto Wallet</option>
              <option value="social_handle">Social Handle / Profile</option>
              <option value="phone">Phone</option>
              <option value="email">Email</option>
            </select>
            <select style={{ width: "auto", minWidth: 170 }} value={corrFilter} onChange={(e) => setCorrFilter(e.target.value)}>
              <option value="ALL">All Correlation States</option>
              <option value="New">New</option>
              <option value="Correlated">Correlated</option>
              <option value="Previously Reported">Previously Reported</option>
              <option value="Previously Actioned">Previously Actioned</option>
              <option value="Under Monitoring">Under Monitoring</option>
              <option value="Syndicate">Syndicate</option>
            </select>
          </>
        )}
      </div>

      {loading ? (
        <div className="loading-box">Loading complaints and extracted indicators...</div>
      ) : subTab === "complaints" ? (
        filteredComplaints.length === 0 ? (
          <div className="empty-state">No complaints match your filter yet. Upload an NCRP CSV/XLSX or citizen letter in Tab 6 (Intake).</div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="monitor-table">
              <thead>
                <tr>
                  <th>Complaint Ref</th>
                  <th>Language &amp; Source</th>
                  <th>Domains / Indicators</th>
                  <th>Risk &amp; Review Status</th>
                  <th>Ingested (UTC)</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredComplaints.map((c) => (
                  <tr key={c.id}>
                    <td>
                      <strong>{c.ncrp_complaint_id}</strong>
                      <div style={{ fontSize: 11, color: "#94a3b8", maxWidth: 320, marginTop: 2 }}>
                        {String(c.raw_narrative || "").slice(0, 110)}{String(c.raw_narrative || "").length > 110 ? "..." : ""}
                      </div>
                    </td>
                    <td>
                      <span className="trace-chip">{c.language_tag || "EN/TA/Tanglish"}</span>
                      <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 4 }}>{c.source_file || "Direct entry"}</div>
                    </td>
                    <td>
                      <div><strong>{c.domain_count || 0}</strong> domains • <strong>{c.indicator_count || 0}</strong> indicators</div>
                      <div style={{ fontSize: 11, color: "#7dd3fc", marginTop: 2 }}>
                        {(c.domains || []).slice(0, 3).join(", ") || "No web domain"}
                      </div>
                    </td>
                    <td>
                      {c.primary_risk_level ? (
                        <span className={`badge ${c.primary_risk_level}`}>{c.primary_risk_level}</span>
                      ) : (
                        <span className="badge pending">Unscanned</span>
                      )}{" "}
                      <span className="badge pending">{c.primary_verification_status || "Pending"}</span>
                      {c.under_monitoring && (
                        <> <span className="badge UNDER_MONITORING">Under Monitoring</span></>
                      )}
                      {c.previously_actioned && (
                        <> <span className="badge PREVIOUSLY_ACTIONED">Previously Actioned</span></>
                      )}
                    </td>
                    <td style={{ fontSize: 11 }}>{c.ingested_at ? new Date(c.ingested_at).toUTCString() : "N/A"}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {c.primary_assessment_id && (
                          <button
                            type="button"
                            className="btn sm"
                            onClick={() => onInspectAssessment(c.primary_assessment_id)}
                          >
                            Inspect Case
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn danger sm"
                          disabled={busy || !canDeleteComplaint}
                          onClick={() => onDeleteComplaint(c.ncrp_complaint_id)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : filteredIndicators.length === 0 ? (
        <div className="empty-state">No extracted indicators match your filter.</div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="monitor-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Normalized Value</th>
                <th>Complaint ID</th>
                <th>Correlation Status</th>
                <th>First Seen</th>
                <th>Drill-Down</th>
              </tr>
            </thead>
            <tbody>
              {filteredIndicators.map((ind, idx) => {
                const aid = ind.indicator_type === "domain" ? findAssessmentForDomain(ind.normalized_value) : null;
                return (
                  <tr key={`${ind.ncrp_complaint_id}-${ind.indicator_type}-${ind.normalized_value}-${idx}`}>
                    <td><span className="trace-chip">{String(ind.indicator_type).toUpperCase()}</span></td>
                    <td><strong style={{ wordBreak: "break-all" }}>{ind.normalized_value}</strong></td>
                    <td>{ind.ncrp_complaint_id}</td>
                    <td>
                      <span className={`badge ${ind.correlation_status && ind.correlation_status !== "New" ? "High" : "pending"}`}>
                        {ind.correlation_status || "New"}
                      </span>
                      {ind.under_monitoring && (
                        <> <span className="badge UNDER_MONITORING">Under Monitoring</span></>
                      )}
                      {ind.previously_actioned && (
                        <> <span className="badge PREVIOUSLY_ACTIONED">Previously Actioned</span></>
                      )}
                    </td>
                    <td style={{ fontSize: 11 }}>{ind.first_seen ? new Date(ind.first_seen).toUTCString() : ""}</td>
                    <td>
                      {aid ? (
                        <button type="button" className="btn sm" onClick={() => onInspectAssessment(aid)}>
                          Open Assessment
                        </button>
                      ) : (
                        <span style={{ fontSize: 11, color: "#64748b" }}>—</span>
                      )}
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
