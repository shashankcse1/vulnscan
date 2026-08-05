-- Wave 88: Sonar Quality Profile / rule DB catalog sync lite
CREATE TABLE IF NOT EXISTS sonar_qp_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    language VARCHAR(32) NOT NULL,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    activations_json VARCHAR(8192) NOT NULL DEFAULT '[]',
    rule_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    local_profile_id UUID,
    last_pulled_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sonar_qp_catalog_tenant_remote
    ON sonar_qp_catalog (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_sonar_qp_catalog_lang ON sonar_qp_catalog (language);
CREATE INDEX IF NOT EXISTS idx_sonar_qp_catalog_name ON sonar_qp_catalog (name);
CREATE INDEX IF NOT EXISTS idx_sonar_qp_catalog_local ON sonar_qp_catalog (local_profile_id);

CREATE TABLE IF NOT EXISTS sonar_qp_sync_runs (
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

CREATE INDEX IF NOT EXISTS idx_sonar_qp_sync_created ON sonar_qp_sync_runs (created_at);

ALTER TABLE quality_profiles ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
ALTER TABLE quality_profiles ADD COLUMN IF NOT EXISTS source VARCHAR(32);
CREATE INDEX IF NOT EXISTS idx_quality_profiles_external ON quality_profiles (external_id);
