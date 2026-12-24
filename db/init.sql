CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Daily NCRP Complaints (Req a)
CREATE TABLE complaints (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ncrp_complaint_id VARCHAR(64) UNIQUE NOT NULL,
    raw_narrative TEXT NOT NULL,
    suspect_details TEXT,
    source_file VARCHAR(255),
    is_archived BOOLEAN NOT NULL DEFAULT FALSE,
    archived_at TIMESTAMPTZ,
    ingested_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Extracted Indicators & Correlation Status (Req b, c)
CREATE TABLE indicators (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    complaint_id UUID REFERENCES complaints(id) ON DELETE CASCADE,
    indicator_type VARCHAR(32) NOT NULL,
    raw_value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    correlation_status VARCHAR(32) DEFAULT 'New',
    first_seen TIMESTAMPTZ DEFAULT NOW(),
    last_seen TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_indicators_norm ON indicators(normalized_value);
CREATE UNIQUE INDEX idx_indicators_unique_comp_type_val ON indicators(complaint_id, indicator_type, normalized_value);

-- 3. Local & Authorised Blacklist Entries (Req f)
CREATE TABLE blacklist_entries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    indicator_value TEXT NOT NULL,
    status VARCHAR(32) NOT NULL,
    source_name VARCHAR(128) NOT NULL,
    source_reliability NUMERIC(3,2) DEFAULT 0.80,
    reason_category VARCHAR(128),
    related_case_ids TEXT[],
    record_reference TEXT,
    retrieved_at TIMESTAMPTZ DEFAULT NOW(),
    listed_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_blacklist_val ON blacklist_entries USING HASH (LOWER(indicator_value));

CREATE TABLE threat_feed_status (
    feed_name VARCHAR(128) PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    feed_type VARCHAR(64),
    status VARCHAR(32) NOT NULL,
    last_attempt_at TIMESTAMPTZ,
    last_synced_at TIMESTAMPTZ,
    last_error TEXT,
    indicators_total INTEGER DEFAULT 0,
    last_inserted INTEGER DEFAULT 0,
    terms TEXT,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 4. Financial & UPI Transaction Logs for NetworkX Mule Graph
CREATE TABLE transactions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    complaint_id UUID REFERENCES complaints(id) ON DELETE SET NULL,
    txn_ref_id VARCHAR(128) UNIQUE NOT NULL,
    sender_account VARCHAR(128) NOT NULL,
    receiver_account VARCHAR(128) NOT NULL,
    payment_rail VARCHAR(32) NOT NULL,
    amount_inr NUMERIC(14,2) NOT NULL,
    txn_timestamp TIMESTAMPTZ NOT NULL,
    flagged_for_investigation BOOLEAN DEFAULT FALSE
);
CREATE INDEX idx_txn_receiver ON transactions(receiver_account);
CREATE INDEX idx_txn_sender ON transactions(sender_account);

-- 5. Hash-Chained Evidence Vault & Domain Intel (Req d, e, n)
CREATE TABLE evidence_vault (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    indicator_id UUID REFERENCES indicators(id) ON DELETE RESTRICT,
    original_url TEXT NOT NULL,
    final_url TEXT,
    http_status INTEGER,
    redirect_chain JSONB DEFAULT '[]'::jsonb,
    capture_failure_reason VARCHAR(64),
    page_title TEXT,
    visible_text TEXT,
    detected_elements JSONB DEFAULT '{}'::jsonb,
    domain_intel JSONB DEFAULT '{}'::jsonb,
    evidence_source VARCHAR(128) DEFAULT 'sandboxed_playwright_zone_b',
    complaint_reference VARCHAR(64),
    payment_findings JSONB DEFAULT '{}'::jsonb,
    manifest JSONB DEFAULT '{}'::jsonb,
    manifest_sha256 CHAR(64),
    screenshot_path TEXT,
    screenshot_sha256 CHAR(64),
    html_path TEXT,
    html_sha256 CHAR(64),
    prev_record_hash CHAR(64) NOT NULL,
    record_hash CHAR(64) NOT NULL,
    captured_at TIMESTAMPTZ DEFAULT NOW()
);

-- 6. Dual Risk Assessment & Officer Verification (Req g, h, i, j, k, l)
CREATE TABLE risk_assessments (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    indicator_id UUID REFERENCES indicators(id) ON DELETE CASCADE,
    evidence_id UUID REFERENCES evidence_vault(id) ON DELETE SET NULL,
    payment_modes TEXT[] DEFAULT '{}',
    payment_gateway VARCHAR(128) DEFAULT 'Not Identified',
    gateway_domain VARCHAR(255),
    beneficiary_visible BOOLEAN DEFAULT FALSE,
    anonymous_payment BOOLEAN DEFAULT FALSE,
    suspicious_payment BOOLEAN DEFAULT FALSE,
    illegal_gateway_indicator VARCHAR(32) DEFAULT 'Requires Verification',
    payment_red_flags JSONB DEFAULT '[]'::jsonb,
    payment_risk_pct NUMERIC(5,2) DEFAULT 0.00,
    website_red_flags JSONB DEFAULT '[]'::jsonb,
    applicable_criteria_count INTEGER DEFAULT 0,
    weighted_risk_score NUMERIC(8,2) DEFAULT 0.00,
    website_risk_pct NUMERIC(5,2) DEFAULT 0.00,
    risk_level VARCHAR(16) DEFAULT 'Low',
    ai_website_type VARCHAR(128),
    ai_fraud_type VARCHAR(128),
    ai_confidence NUMERIC(4,3) DEFAULT 0.000,
    agent_trace JSONB DEFAULT '[]'::jsonb,
    officer_verification_status VARCHAR(64) DEFAULT 'Pending',
    officer_final_category VARCHAR(128),
    officer_remarks TEXT,
    action_recommended VARCHAR(32) DEFAULT 'Verify',
    verified_by VARCHAR(128),
    verified_at TIMESTAMPTZ,
    evidence_attachments JSONB DEFAULT '[]'::jsonb,
    verification_history JSONB DEFAULT '[]'::jsonb,
    nodal_approval_status VARCHAR(32) DEFAULT 'Pending',
    nodal_approved_by VARCHAR(128),
    nodal_approved_at TIMESTAMPTZ,
    nodal_remarks TEXT
);

-- 7. Officer Feedback Engine (No Unverified Auto-Retraining)
CREATE TABLE officer_feedback (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    assessment_id UUID REFERENCES risk_assessments(id) ON DELETE CASCADE,
    officer_id VARCHAR(128) NOT NULL,
    decision VARCHAR(32) NOT NULL,
    original_ai_label VARCHAR(128),
    corrected_label VARCHAR(128),
    false_positive_rules TEXT[],
    notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 8. Append-Only Audit Log
CREATE TABLE audit_log (
    id BIGSERIAL PRIMARY KEY,
    actor VARCHAR(128) NOT NULL,
    action VARCHAR(128) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id UUID,
    details JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 9. Periodic Domain Monitoring Config, Snapshots & Alerts (Req p)
CREATE TABLE domain_monitor_config (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    config_key VARCHAR(255) UNIQUE NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    interval_seconds INTEGER NOT NULL DEFAULT 1800,
    max_domains_per_cycle INTEGER NOT NULL DEFAULT 25,
    rate_limit_delay_ms INTEGER NOT NULL DEFAULT 500,
    request_timeout_seconds INTEGER NOT NULL DEFAULT 45,
    updated_by VARCHAR(128) DEFAULT 'SYSTEM_INIT',
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE domain_monitor_snapshots (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    indicator_id UUID REFERENCES indicators(id) ON DELETE SET NULL,
    domain VARCHAR(255) NOT NULL,
    baseline_evidence_id UUID REFERENCES evidence_vault(id) ON DELETE SET NULL,
    previous_snapshot_id UUID REFERENCES domain_monitor_snapshots(id) ON DELETE SET NULL,
    snapshot_type VARCHAR(32) NOT NULL DEFAULT 'periodic',
    checked_url TEXT NOT NULL,
    baseline_site_online BOOLEAN,
    live_site_online BOOLEAN,
    baseline_http_status INTEGER,
    live_http_status INTEGER,
    baseline_html_sha256 CHAR(64),
    live_html_sha256 CHAR(64),
    baseline_page_title TEXT,
    live_page_title TEXT,
    capture_failure_reason VARCHAR(64),
    drift_detected BOOLEAN DEFAULT FALSE,
    alert_type VARCHAR(32) NOT NULL DEFAULT 'STABLE',
    drift_summary JSONB DEFAULT '{}'::jsonb,
    old_values JSONB DEFAULT '{}'::jsonb,
    new_values JSONB DEFAULT '{}'::jsonb,
    changes_detail JSONB DEFAULT '[]'::jsonb,
    alerts_generated INTEGER DEFAULT 0,
    trigger_source VARCHAR(32) NOT NULL DEFAULT 'manual',
    checked_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_monitor_domain_time ON domain_monitor_snapshots(domain, checked_at DESC);
CREATE INDEX idx_monitor_drift ON domain_monitor_snapshots(drift_detected, checked_at DESC);

CREATE TABLE domain_monitor_alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    snapshot_id UUID REFERENCES domain_monitor_snapshots(id) ON DELETE CASCADE,
    indicator_id UUID REFERENCES indicators(id) ON DELETE SET NULL,
    domain VARCHAR(255) NOT NULL,
    alert_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'Medium',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    old_value JSONB,
    new_value JSONB,
    acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
    acknowledged_by VARCHAR(128),
    acknowledged_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_monitor_alerts_domain ON domain_monitor_alerts(domain, created_at DESC);
CREATE INDEX idx_monitor_alerts_ack ON domain_monitor_alerts(acknowledged, created_at DESC);