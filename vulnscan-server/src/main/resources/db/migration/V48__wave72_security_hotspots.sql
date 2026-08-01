-- Wave 72: Sonar Security Hotspots inbox lite
CREATE TABLE IF NOT EXISTS security_hotspots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    project_key VARCHAR(255) NOT NULL,
    rule_key VARCHAR(128) NOT NULL,
    message VARCHAR(512),
    status VARCHAR(32) NOT NULL DEFAULT 'TO_REVIEW',
    resolution VARCHAR(32),
    vulnerability_probability VARCHAR(16),
    security_category VARCHAR(64),
    file_path VARCHAR(1024),
    line_number INT,
    language VARCHAR(32),
    component_key VARCHAR(512),
    finding_ids_json VARCHAR(4096),
    scan_job_id UUID,
    reviewed_at TIMESTAMP,
    reviewed_by VARCHAR(255),
    review_comment VARCHAR(512),
    fingerprint VARCHAR(512) NOT NULL,
    raw_json VARCHAR(8192),
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_security_hotspots_fingerprint
    ON security_hotspots (tenant_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_security_hotspots_status ON security_hotspots (status);
CREATE INDEX IF NOT EXISTS idx_security_hotspots_project ON security_hotspots (project_key);
CREATE INDEX IF NOT EXISTS idx_security_hotspots_category ON security_hotspots (security_category);
