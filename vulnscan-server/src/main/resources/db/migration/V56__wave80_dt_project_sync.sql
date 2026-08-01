-- Wave 80: Dependency-Track project catalog / sync lite
CREATE TABLE IF NOT EXISTS dt_project_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    dt_project_uuid VARCHAR(64) NOT NULL,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(128),
    classifier VARCHAR(64),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    application_id UUID,
    last_bom_pulled_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dt_project_catalog_tenant_uuid
    ON dt_project_catalog (tenant_id, dt_project_uuid);
CREATE INDEX IF NOT EXISTS idx_dt_project_catalog_name ON dt_project_catalog (name);
CREATE INDEX IF NOT EXISTS idx_dt_project_catalog_app ON dt_project_catalog (application_id);

CREATE TABLE IF NOT EXISTS dt_sync_runs (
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

CREATE INDEX IF NOT EXISTS idx_dt_sync_runs_created ON dt_sync_runs (created_at);
