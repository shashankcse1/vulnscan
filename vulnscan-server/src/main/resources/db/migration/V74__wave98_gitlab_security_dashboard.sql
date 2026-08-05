-- Wave 98: GitLab Security Dashboard rollups lite
-- (not GitLab Ultimate Security Dashboard / Security Center SaaS)

CREATE TABLE IF NOT EXISTS gitlab_sd_projects (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    group_path VARCHAR(512),
    project_path VARCHAR(512) NOT NULL,
    project_id BIGINT,
    application_id UUID,
    open_count INT NOT NULL DEFAULT 0,
    critical_count INT NOT NULL DEFAULT 0,
    high_count INT NOT NULL DEFAULT 0,
    medium_count INT NOT NULL DEFAULT 0,
    low_count INT NOT NULL DEFAULT 0,
    by_severity_json VARCHAR(2048),
    by_report_type_json VARCHAR(2048),
    by_state_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_gitlab_sd_projects_tenant_path
    ON gitlab_sd_projects (tenant_id, project_path);
CREATE INDEX IF NOT EXISTS idx_gitlab_sd_projects_group ON gitlab_sd_projects (group_path);
CREATE INDEX IF NOT EXISTS idx_gitlab_sd_projects_app ON gitlab_sd_projects (application_id);

CREATE TABLE IF NOT EXISTS gitlab_sd_rollup_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    scope_key VARCHAR(512) NOT NULL,
    dimension VARCHAR(64) NOT NULL,
    bucket VARCHAR(128) NOT NULL,
    count INT NOT NULL DEFAULT 0,
    sync_run_id UUID,
    captured_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gitlab_sd_rollups_scope ON gitlab_sd_rollup_snapshots (scope_key, captured_at);
CREATE INDEX IF NOT EXISTS idx_gitlab_sd_rollups_dim ON gitlab_sd_rollup_snapshots (dimension, bucket);

CREATE TABLE IF NOT EXISTS gitlab_sd_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    group_path VARCHAR(512),
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    projects_seen INT NOT NULL DEFAULT 0,
    snapshots INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gitlab_sd_sync_runs_created ON gitlab_sd_sync_runs (created_at);
