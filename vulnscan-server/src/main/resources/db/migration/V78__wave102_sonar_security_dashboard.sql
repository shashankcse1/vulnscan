-- Wave 102: Sonar Hotspots + Issues Security Dashboard rollups lite
-- (not SonarQube Security Hotspots / Issues SaaS)

CREATE TABLE IF NOT EXISTS sonar_sd_projects (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    project_key VARCHAR(255) NOT NULL,
    application_id UUID,
    hotspot_to_review INT NOT NULL DEFAULT 0,
    hotspot_reviewed INT NOT NULL DEFAULT 0,
    issue_open INT NOT NULL DEFAULT 0,
    issue_resolved INT NOT NULL DEFAULT 0,
    blocker_count INT NOT NULL DEFAULT 0,
    critical_count INT NOT NULL DEFAULT 0,
    major_count INT NOT NULL DEFAULT 0,
    by_hotspot_status_json VARCHAR(2048),
    by_category_json VARCHAR(2048),
    by_probability_json VARCHAR(2048),
    by_issue_type_json VARCHAR(2048),
    by_severity_json VARCHAR(2048),
    by_issue_status_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    last_synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sonar_sd_projects_tenant_key
    ON sonar_sd_projects (tenant_id, project_key);
CREATE INDEX IF NOT EXISTS idx_sonar_sd_projects_key ON sonar_sd_projects (project_key);
CREATE INDEX IF NOT EXISTS idx_sonar_sd_projects_app ON sonar_sd_projects (application_id);

CREATE TABLE IF NOT EXISTS sonar_sd_rollup_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    scope_key VARCHAR(512) NOT NULL,
    dimension VARCHAR(64) NOT NULL,
    bucket VARCHAR(128) NOT NULL,
    count INT NOT NULL DEFAULT 0,
    sync_run_id UUID,
    captured_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sonar_sd_rollups_scope ON sonar_sd_rollup_snapshots (scope_key, captured_at);
CREATE INDEX IF NOT EXISTS idx_sonar_sd_rollups_dim ON sonar_sd_rollup_snapshots (dimension, bucket);

CREATE TABLE IF NOT EXISTS sonar_sd_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    projects_seen INT NOT NULL DEFAULT 0,
    snapshots INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sonar_sd_sync_runs_created ON sonar_sd_sync_runs (created_at);
