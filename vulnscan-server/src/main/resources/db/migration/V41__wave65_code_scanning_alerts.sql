-- Wave 65: GitHub Code Scanning alerts inbox (GHAS lite)
CREATE TABLE IF NOT EXISTS code_scanning_alerts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    owner_repo VARCHAR(255) NOT NULL,
    github_alert_number INT,
    github_alert_url VARCHAR(1024),
    rule_id VARCHAR(255),
    rule_severity VARCHAR(32),
    tool_name VARCHAR(128),
    state VARCHAR(32) NOT NULL,
    dismissed_reason VARCHAR(64),
    dismissed_comment VARCHAR(512),
    dismissed_at TIMESTAMP,
    dismissed_by VARCHAR(255),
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

CREATE UNIQUE INDEX IF NOT EXISTS uq_cs_alert_repo_num
    ON code_scanning_alerts (owner_repo, github_alert_number);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_state ON code_scanning_alerts (state);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_severity ON code_scanning_alerts (rule_severity);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_repo ON code_scanning_alerts (owner_repo);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_rule ON code_scanning_alerts (rule_id);
CREATE INDEX IF NOT EXISTS idx_cs_alerts_tenant ON code_scanning_alerts (tenant_id);
