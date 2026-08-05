-- Wave 104: GitHub Security Overview / GHAS trilogy dashboard rollups lite
-- (not full GitHub Advanced Security / Security Overview SaaS)

CREATE TABLE IF NOT EXISTS ghas_so_repos (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    owner_repo VARCHAR(255) NOT NULL,
    org_login VARCHAR(255),
    application_id UUID,
    dependabot_open INT NOT NULL DEFAULT 0,
    dependabot_dismissed INT NOT NULL DEFAULT 0,
    code_scanning_open INT NOT NULL DEFAULT 0,
    code_scanning_dismissed INT NOT NULL DEFAULT 0,
    secret_scanning_open INT NOT NULL DEFAULT 0,
    secret_scanning_resolved INT NOT NULL DEFAULT 0,
    critical_count INT NOT NULL DEFAULT 0,
    high_count INT NOT NULL DEFAULT 0,
    by_severity_json VARCHAR(2048),
    by_state_json VARCHAR(2048),
    by_alert_type_json VARCHAR(2048),
    by_ecosystem_json VARCHAR(2048),
    by_secret_type_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ghas_so_repos_tenant_repo
    ON ghas_so_repos (tenant_id, owner_repo);
CREATE INDEX IF NOT EXISTS idx_ghas_so_repos_repo ON ghas_so_repos (owner_repo);
CREATE INDEX IF NOT EXISTS idx_ghas_so_repos_org ON ghas_so_repos (org_login);
CREATE INDEX IF NOT EXISTS idx_ghas_so_repos_app ON ghas_so_repos (application_id);

CREATE TABLE IF NOT EXISTS ghas_so_rollup_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    scope_key VARCHAR(512) NOT NULL,
    dimension VARCHAR(64) NOT NULL,
    bucket VARCHAR(128) NOT NULL,
    count INT NOT NULL DEFAULT 0,
    sync_run_id UUID,
    captured_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ghas_so_rollups_scope ON ghas_so_rollup_snapshots (scope_key, captured_at);
CREATE INDEX IF NOT EXISTS idx_ghas_so_rollups_dim ON ghas_so_rollup_snapshots (dimension, bucket);

CREATE TABLE IF NOT EXISTS ghas_so_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    repos_seen INT NOT NULL DEFAULT 0,
    snapshots INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ghas_so_sync_runs_created ON ghas_so_sync_runs (created_at);
