-- Wave 78: Dependabot multi-org auto-PR / security-alerts lite
CREATE TABLE IF NOT EXISTS github_orgs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    org_login VARCHAR(255) NOT NULL,
    display_name VARCHAR(255),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    auto_pr_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    alert_sync_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    repo_count INT NOT NULL DEFAULT 0,
    last_synced_at TIMESTAMP,
    raw_json VARCHAR(4096),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_github_orgs_tenant_login
    ON github_orgs (tenant_id, org_login);
CREATE INDEX IF NOT EXISTS idx_github_orgs_login ON github_orgs (org_login);

ALTER TABLE auto_pr_config ADD COLUMN IF NOT EXISTS orgs_json VARCHAR(4096);

ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS org_login VARCHAR(255);
CREATE INDEX IF NOT EXISTS idx_security_alerts_org ON security_alerts (org_login);

-- Backfill org_login from owner_repo (left of '/')
UPDATE security_alerts
SET org_login = LOWER(SUBSTRING(owner_repo FROM 1 FOR POSITION('/' IN owner_repo) - 1))
WHERE org_login IS NULL AND POSITION('/' IN owner_repo) > 0;
