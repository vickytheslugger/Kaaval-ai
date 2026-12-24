export function WorkflowStepper({ detail }) {
  const hasDetail = Boolean(detail);
  const capturedOk = hasDetail && Boolean(detail.record_hash);
  const scoredOk = hasDetail && detail.website_risk_pct !== undefined && detail.payment_risk_pct !== undefined;
  const vStatus = detail?.officer_verification_status || "Pending";
  const isVerified = ["Confirmed", "Modified"].includes(vStatus);
  const isRejectedOrBenign = ["Rejected", "Benign/False Positive"].includes(vStatus);
  const isNodalApproved = detail?.nodal_approval_status === "Approved";
  const isNodalRejected = detail?.nodal_approval_status === "Rejected";

  const steps = [
    {
      num: "Step 1",
      title: "Complaint Intake",
      desc: hasDetail ? `Ref: ${detail.ncrp_complaint_id}` : "Upload NCRP / Citizen Letter",
      state: hasDetail ? "done" : "active",
    },
    {
      num: "Step 2",
      title: "Sandboxed Capture & Intel",
      desc: !hasDetail
        ? "URL, DNS, SSL, Payment & QR"
        : detail.capture_failure_reason
          ? `Failed access preserved (${detail.capture_failure_reason})`
          : `HTTP ${detail.http_status || "?"} • SHA-256 vaulted`,
      state: capturedOk ? "done" : hasDetail ? "active" : "",
    },
    {
      num: "Step 3",
      title: "Risk & AI Triage",
      desc: hasDetail
        ? `Web ${detail.website_risk_pct}% • Pay ${detail.payment_risk_pct}% (${detail.risk_level})`
        : "Dual website + payment score",
      state: scoredOk ? "done" : "",
    },
    {
      num: "Step 4",
      title: "Analyst / Officer Review",
      desc: hasDetail ? `Status: ${vStatus}` : "Confirm category & red flags",
      state: isVerified ? "done" : isRejectedOrBenign ? "blocked" : hasDetail ? "active" : "",
    },
    {
      num: "Step 5",
      title: "Nodal Approval & Drafts",
      desc: !hasDetail
        ? "Authorised review before notices"
        : isNodalApproved
          ? `Approved (${detail.nodal_approved_by || "Nodal"}) • Drafts ready`
          : isNodalRejected
            ? "Nodal approval rejected"
            : isVerified
              ? "Awaiting Nodal Officer approval"
              : "Locked until Step 4 Confirmed",
      state: isNodalApproved ? "done" : isNodalRejected ? "blocked" : isVerified ? "active" : "",
    },
  ];

  return (
    <section className="workflow-guide" aria-label="Investigation workflow progress">
      {steps.map((s) => (
        <div key={s.num} className={`wf-step ${s.state}`}>
          <div className="wf-num">{s.num}</div>
          <div className="wf-title">{s.title}</div>
          <div className="wf-desc">{s.desc}</div>
        </div>
      ))}
    </section>
  );
}

export function KpiDashboard({ stats, loading }) {
  if (loading && !stats) {
    return <div className="loading-box">Loading real-time station metrics from PostgreSQL...</div>;
  }
  if (!stats) return null;

  const cards = [
    { label: "Complaints Processed", val: stats.total_complaints ?? 0, sub: "NCRP & station letters", tone: "" },
    { label: "Extracted Indicators", val: stats.extracted_indicators ?? 0, sub: "URLs, VPAs, phones, banks", tone: "cyan" },
    { label: "Unique Domains", val: stats.unique_domains ?? 0, sub: `${stats.domains_assessed ?? 0} assessed • ${stats.under_monitoring_domains ?? 0} monitored • ${stats.previously_actioned_domains ?? 0} actioned`, tone: "" },
    { label: "Previously Reported", val: stats.previously_reported_domains ?? 0, sub: "Repeat / correlated domains", tone: "amber" },
    { label: "Threat-feed URLs loaded", val: stats.threat_feed_urls_loaded ?? stats.blacklisted_indicators ?? 0, sub: "Threat-feed entries stored", tone: "amber" },
    { label: "Feed-matched Indicators", val: stats.feed_matched_indicators ?? 0, sub: "Complaint indicators matching a feed", tone: (stats.feed_matched_indicators || 0) > 0 ? "crit" : "ok" },
    { label: "High / Critical Sites", val: stats.critical_high_risk ?? 0, sub: "Priority patrolling queue", tone: "crit" },
    { label: "Pending Verification", val: stats.pending_verification ?? 0, sub: `${stats.officer_verified ?? 0} confirmed/modified`, tone: "amber" },
    { label: "Monitoring Alerts", val: stats.monitoring_alerts ?? 0, sub: `${stats.hashed_screenshots ?? 0} screenshots • ${stats.flagged_mule_accounts ?? 0} mules`, tone: (stats.monitoring_alerts || 0) > 0 ? "crit" : "ok" },
  ];

  return (
    <section className="kpi-grid" aria-label="Investigation dashboard metrics">
      {cards.map((c) => (
        <div key={c.label} className="kpi">
          <div className="label">{c.label}</div>
          <div className={`val ${c.tone}`}>{c.val}</div>
          <div className="sub">{c.sub}</div>
        </div>
      ))}
    </section>
  );
}
