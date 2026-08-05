-- Wave 99: Nuclei / ProjectDiscovery Cloud templateset sync lite
-- (not full PD Cloud / nuclei-templates marketplace SaaS)

ALTER TABLE nuclei_templatesets ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
ALTER TABLE nuclei_templatesets ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'LOCAL';
CREATE INDEX IF NOT EXISTS idx_nuclei_templatesets_external ON nuclei_templatesets (external_id);

CREATE TABLE IF NOT EXISTS nuclei_cloud_templatesets (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    description VARCHAR(1024),
    tags_json VARCHAR(2048),
    severities_json VARCHAR(256),
    template_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    local_templateset_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_nuclei_cloud_ts_tenant_remote
    ON nuclei_cloud_templatesets (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_nuclei_cloud_ts_name ON nuclei_cloud_templatesets (name);
CREATE INDEX IF NOT EXISTS idx_nuclei_cloud_ts_app ON nuclei_cloud_templatesets (application_id);

CREATE TABLE IF NOT EXISTS nuclei_cloud_templates (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    cloud_templateset_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(512) NOT NULL,
    severity VARCHAR(32),
    tags_json VARCHAR(2048),
    author VARCHAR(255),
    path VARCHAR(1024),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_nuclei_cloud_tpl_tenant_remote
    ON nuclei_cloud_templates (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_nuclei_cloud_tpl_set ON nuclei_cloud_templates (cloud_templateset_id);

CREATE TABLE IF NOT EXISTS nuclei_cloud_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    pulled INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nuclei_cloud_sync_runs_created ON nuclei_cloud_sync_runs (created_at);
