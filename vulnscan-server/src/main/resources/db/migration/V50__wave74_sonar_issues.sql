-- Wave 74: Sonar Issues inbox lite (bugs / vulns / code smells)
CREATE TABLE IF NOT EXISTS sonar_issues (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    project_key VARCHAR(255) NOT NULL,
    issue_key VARCHAR(128),
    rule_key VARCHAR(128) NOT NULL,
    message VARCHAR(512),
    issue_type VARCHAR(32) NOT NULL DEFAULT 'CODE_SMELL',
    severity VARCHAR(32) NOT NULL DEFAULT 'MAJOR',
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    resolution VARCHAR(32),
    effort VARCHAR(32),
    debt VARCHAR(32),
    file_path VARCHAR(1024),
    line_number INT,
    language VARCHAR(32),
    component_key VARCHAR(512),
    tags_json VARCHAR(1024),
    finding_ids_json VARCHAR(4096),
    scan_job_id UUID,
    resolved_at TIMESTAMP,
    resolved_by VARCHAR(255),
    resolve_comment VARCHAR(512),
    fingerprint VARCHAR(512) NOT NULL,
    raw_json VARCHAR(8192),
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sonar_issues_fingerprint
    ON sonar_issues (tenant_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_sonar_issues_status ON sonar_issues (status);
CREATE INDEX IF NOT EXISTS idx_sonar_issues_project ON sonar_issues (project_key);
CREATE INDEX IF NOT EXISTS idx_sonar_issues_type ON sonar_issues (issue_type);
CREATE INDEX IF NOT EXISTS idx_sonar_issues_severity ON sonar_issues (severity);
