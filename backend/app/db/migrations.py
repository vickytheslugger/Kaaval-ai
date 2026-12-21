from backend.app.db.connection import get_db_conn


def ensure_schema_migrations() -> None:
    """Idempotently apply schema additions to running PostgreSQL databases without data loss."""
    conn = get_db_conn()
    try:
        with conn.cursor() as cur:
            # Ensure newer risk_assessments columns exist on pre-existing volumes
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS agent_trace JSONB DEFAULT '[]'::jsonb;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_approval_status VARCHAR(32) DEFAULT 'Pending';")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_approved_by VARCHAR(128);")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_approved_at TIMESTAMPTZ;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_remarks TEXT;")

            # Dedicated periodic domain monitoring snapshot & drift alert table (keeps evidence_vault hash chain clean)
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_monitor_snapshots (
                    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                    indicator_id UUID REFERENCES indicators(id) ON DELETE SET NULL,
                    domain VARCHAR(255) NOT NULL,
                    baseline_evidence_id UUID REFERENCES evidence_vault(id) ON DELETE SET NULL,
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
                    trigger_source VARCHAR(32) NOT NULL DEFAULT 'manual',
                    checked_at TIMESTAMPTZ DEFAULT NOW()
                );
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_monitor_domain_time ON domain_monitor_snapshots(domain, checked_at DESC);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_monitor_drift ON domain_monitor_snapshots(drift_detected, checked_at DESC);"
            )
        conn.commit()
    finally:
        conn.close()
