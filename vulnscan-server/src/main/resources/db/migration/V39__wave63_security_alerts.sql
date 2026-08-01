-- Wave 63: Dependabot security-alerts inbox (GitHub Dependabot Alerts API lite)
CREATE TABLE IF NOT EXISTS security_alerts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    owner_repo VARCHAR(255) NOT NULL,
    github_alert_number INT,
    github_alert_url VARCHAR(1024),
    ghsa_id VARCHAR(64),
    cve_id VARCHAR(64),
    package_name VARCHAR(512),
    ecosystem VARCHAR(64),
    severity VARCHAR(32),
    state VARCHAR(32) NOT NULL,
    dismissed_reason VARCHAR(64),
    dismissed_comment VARCHAR(512),
    dismissed_at TIMESTAMP,
    dismissed_by VARCHAR(255),
    manifest_path VARCHAR(1024),
    vulnerable_range VARCHAR(255),
    first_patched VARCHAR(128),
    finding_ids_json VARCHAR(4096),
    fix_pr_id UUID,
    raw_json VARCHAR(8192),
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_security_alert_repo_num
    ON security_alerts (owner_repo, github_alert_number);
CREATE INDEX IF NOT EXISTS idx_security_alerts_state ON security_alerts (state);
CREATE INDEX IF NOT EXISTS idx_security_alerts_severity ON security_alerts (severity);
CREATE INDEX IF NOT EXISTS idx_security_alerts_repo ON security_alerts (owner_repo);
CREATE INDEX IF NOT EXISTS idx_security_alerts_cve ON security_alerts (cve_id);
CREATE INDEX IF NOT EXISTS idx_security_alerts_tenant ON security_alerts (tenant_id);
