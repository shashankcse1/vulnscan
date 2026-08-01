-- Wave 69: GitHub Secret Scanning alerts inbox (GHAS lite)
CREATE TABLE IF NOT EXISTS secret_scanning_alerts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    owner_repo VARCHAR(255) NOT NULL,
    github_alert_number INT,
    github_alert_url VARCHAR(1024),
    secret_type VARCHAR(128),
    secret_type_display_name VARCHAR(255),
    state VARCHAR(32) NOT NULL,
    resolution VARCHAR(64),
    resolved_at TIMESTAMP,
    resolved_by VARCHAR(255),
    resolved_comment VARCHAR(512),
    validity VARCHAR(32),
    location_path VARCHAR(1024),
    location_start_line INT,
    commit_sha VARCHAR(64),
    finding_ids_json VARCHAR(4096),
    scan_job_id UUID,
    raw_json VARCHAR(8192),
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_secret_scan_repo_num
    ON secret_scanning_alerts (owner_repo, github_alert_number);
CREATE INDEX IF NOT EXISTS idx_secret_scan_state ON secret_scanning_alerts (state);
CREATE INDEX IF NOT EXISTS idx_secret_scan_type ON secret_scanning_alerts (secret_type);
CREATE INDEX IF NOT EXISTS idx_secret_scan_tenant ON secret_scanning_alerts (tenant_id);
