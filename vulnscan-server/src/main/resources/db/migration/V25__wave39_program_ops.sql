-- Wave 39: allowed licenses on analysis policy + Dependabot-style auto-PR schedule config

ALTER TABLE analysis_policies ADD COLUMN IF NOT EXISTS allowed_licenses VARCHAR(1024);

CREATE TABLE IF NOT EXISTS auto_pr_config (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    ecosystem VARCHAR(64),
    owner_repo VARCHAR(255),
    base_branch VARCHAR(128) NOT NULL DEFAULT 'main',
    max_prs_per_tick INT NOT NULL DEFAULT 5,
    last_run_at TIMESTAMP,
    last_status VARCHAR(64),
    last_planned INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL,
    updated_by VARCHAR(255)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_auto_pr_config_tenant ON auto_pr_config (tenant_id);
