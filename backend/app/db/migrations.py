import os
from backend.app.db.connection import get_db_conn


def ensure_schema_migrations() -> None:
    """Idempotently apply schema additions to running PostgreSQL databases without data loss."""
    conn = get_db_conn()
    default_enabled = os.getenv("MONITOR_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
    default_interval = max(60, int(os.getenv("MONITOR_INTERVAL_SECONDS", "1800")))
    try:
        with conn.cursor() as cur:
            cur.execute("ALTER TABLE complaints ADD COLUMN IF NOT EXISTS is_archived BOOLEAN NOT NULL DEFAULT FALSE;")
            cur.execute("ALTER TABLE complaints ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;")
            cur.execute(
                """
                DO $$
                BEGIN
                    IF EXISTS (
                        SELECT 1
                        FROM information_schema.referential_constraints
                        WHERE constraint_name = 'evidence_vault_indicator_id_fkey'
                          AND delete_rule = 'CASCADE'
                    ) THEN
                        ALTER TABLE evidence_vault DROP CONSTRAINT evidence_vault_indicator_id_fkey;
                        ALTER TABLE evidence_vault
                            ADD CONSTRAINT evidence_vault_indicator_id_fkey
                            FOREIGN KEY (indicator_id) REFERENCES indicators(id) ON DELETE RESTRICT;
                    END IF;
                END $$;
                """
            )

            # Ensure newer risk_assessments and evidence_vault columns exist on pre-existing volumes
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS agent_trace JSONB DEFAULT '[]'::jsonb;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS decision_log JSONB DEFAULT '[]'::jsonb;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS evidence_attachments JSONB DEFAULT '[]'::jsonb;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS verification_history JSONB DEFAULT '[]'::jsonb;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_approval_status VARCHAR(32) DEFAULT 'Pending';")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_approved_by VARCHAR(128);")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_approved_at TIMESTAMPTZ;")
            cur.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS nodal_remarks TEXT;")

            cur.execute("ALTER TABLE evidence_vault ADD COLUMN IF NOT EXISTS evidence_source VARCHAR(128) DEFAULT 'sandboxed_playwright_zone_b';")
            cur.execute("ALTER TABLE evidence_vault ADD COLUMN IF NOT EXISTS complaint_reference VARCHAR(64);")
            cur.execute("ALTER TABLE evidence_vault ADD COLUMN IF NOT EXISTS payment_findings JSONB DEFAULT '{}'::jsonb;")
            cur.execute("ALTER TABLE evidence_vault ADD COLUMN IF NOT EXISTS manifest JSONB DEFAULT '{}'::jsonb;")
            cur.execute("ALTER TABLE evidence_vault ADD COLUMN IF NOT EXISTS manifest_sha256 CHAR(64);")

            # Threat intelligence metadata columns on blacklist_entries
            cur.execute("ALTER TABLE blacklist_entries ADD COLUMN IF NOT EXISTS record_reference TEXT;")
            cur.execute("ALTER TABLE blacklist_entries ADD COLUMN IF NOT EXISTS retrieved_at TIMESTAMPTZ DEFAULT NOW();")
            cur.execute("DROP INDEX IF EXISTS idx_blacklist_val;")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_blacklist_val ON blacklist_entries USING HASH (LOWER(indicator_value));")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_feed_status (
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
                """
            )

            # Ensure unique deduplication index on indicators exists on pre-existing volumes
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_indicators_unique_comp_type_val
                ON indicators(complaint_id, indicator_type, normalized_value);
                """
            )

            # DB-backed monitoring configuration table
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_monitor_config (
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
                """
            )
            cur.execute(
                """
                INSERT INTO domain_monitor_config (config_key, enabled, interval_seconds, updated_by)
                VALUES ('global', %s, %s, 'SYSTEM_INIT')
                ON CONFLICT (config_key) DO NOTHING;
                """,
                (default_enabled, default_interval),
            )

            # Dedicated periodic domain monitoring snapshot table (keeps evidence_vault hash chain clean)
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_monitor_snapshots (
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
                """
            )
            cur.execute("ALTER TABLE domain_monitor_snapshots ADD COLUMN IF NOT EXISTS previous_snapshot_id UUID;")
            cur.execute("ALTER TABLE domain_monitor_snapshots ADD COLUMN IF NOT EXISTS snapshot_type VARCHAR(32) NOT NULL DEFAULT 'periodic';")
            cur.execute("ALTER TABLE domain_monitor_snapshots ADD COLUMN IF NOT EXISTS old_values JSONB DEFAULT '{}'::jsonb;")
            cur.execute("ALTER TABLE domain_monitor_snapshots ADD COLUMN IF NOT EXISTS new_values JSONB DEFAULT '{}'::jsonb;")
            cur.execute("ALTER TABLE domain_monitor_snapshots ADD COLUMN IF NOT EXISTS changes_detail JSONB DEFAULT '[]'::jsonb;")
            cur.execute("ALTER TABLE domain_monitor_snapshots ADD COLUMN IF NOT EXISTS alerts_generated INTEGER DEFAULT 0;")

            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_monitor_domain_time ON domain_monitor_snapshots(domain, checked_at DESC);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_monitor_drift ON domain_monitor_snapshots(drift_detected, checked_at DESC);"
            )

            # Monitoring alerts table
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_monitor_alerts (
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
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_monitor_alerts_domain ON domain_monitor_alerts(domain, created_at DESC);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_monitor_alerts_ack ON domain_monitor_alerts(acknowledged, created_at DESC);"
            )
        conn.commit()
    finally:
        conn.close()
