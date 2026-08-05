-- Wave 86: Semgrep App deployment / project / policy catalog sync lite
CREATE TABLE IF NOT EXISTS semgrep_app_projects (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    deployment VARCHAR(255),
    primary_branch VARCHAR(128),
    application_id UUID,
    last_pulled_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_semgrep_app_proj_tenant_remote
    ON semgrep_app_projects (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_semgrep_app_proj_name ON semgrep_app_projects (name);
CREATE INDEX IF NOT EXISTS idx_semgrep_app_proj_app ON semgrep_app_projects (application_id);

CREATE TABLE IF NOT EXISTS semgrep_app_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    configs_json VARCHAR(2048) NOT NULL DEFAULT '[]',
    languages_json VARCHAR(512),
    project_catalog_id UUID,
    local_ruleset_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_semgrep_app_pol_tenant_remote
    ON semgrep_app_policies (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_semgrep_app_pol_name ON semgrep_app_policies (name);
CREATE INDEX IF NOT EXISTS idx_semgrep_app_pol_project ON semgrep_app_policies (project_catalog_id);

CREATE TABLE IF NOT EXISTS semgrep_app_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    pulled INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    error VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_semgrep_app_sync_created ON semgrep_app_sync_runs (created_at);

ALTER TABLE semgrep_rulesets ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
ALTER TABLE semgrep_rulesets ADD COLUMN IF NOT EXISTS source VARCHAR(32);
CREATE INDEX IF NOT EXISTS idx_semgrep_rulesets_external ON semgrep_rulesets (external_id);
