-- Wave 91: Sonar Quality Gate catalog + project-status sync lite
CREATE TABLE IF NOT EXISTS sonar_qg_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    conditions_json VARCHAR(8192) NOT NULL DEFAULT '[]',
    condition_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    sonar_project_key VARCHAR(255),
    last_status VARCHAR(32),
    last_status_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sonar_qg_tenant_remote
    ON sonar_qg_catalog (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_app ON sonar_qg_catalog (application_id);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_source ON sonar_qg_catalog (source);

CREATE TABLE IF NOT EXISTS sonar_qg_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    status_synced INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    error VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sonar_qg_sync_created ON sonar_qg_sync_runs (created_at);

CREATE TABLE IF NOT EXISTS sonar_qg_status_observations (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    catalog_id UUID,
    application_id UUID,
    sonar_project_key VARCHAR(255),
    status VARCHAR(32) NOT NULL,
    conditions_json VARCHAR(8192),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sonar_qg_obs_app ON sonar_qg_status_observations (application_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_obs_catalog ON sonar_qg_status_observations (catalog_id, created_at);
