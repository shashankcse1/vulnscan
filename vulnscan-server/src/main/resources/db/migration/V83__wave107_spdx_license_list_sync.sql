-- Wave 107: SPDX License List catalog sync lite
-- (not Mend/FOSSA SaaS license graph)

CREATE TABLE IF NOT EXISTS spdx_license_lists (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    list_version VARCHAR(64),
    description VARCHAR(1024),
    license_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_spdx_license_lists_tenant_remote
    ON spdx_license_lists (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_spdx_license_lists_app ON spdx_license_lists (application_id);

CREATE TABLE IF NOT EXISTS spdx_licenses (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    list_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    license_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    reference VARCHAR(512),
    osi_approved BOOLEAN NOT NULL DEFAULT FALSE,
    fsf_libre BOOLEAN NOT NULL DEFAULT FALSE,
    deprecated BOOLEAN NOT NULL DEFAULT FALSE,
    category_cue VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_spdx_licenses_tenant_remote
    ON spdx_licenses (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_spdx_licenses_license_id ON spdx_licenses (license_id);
CREATE INDEX IF NOT EXISTS idx_spdx_licenses_list ON spdx_licenses (list_id);
CREATE INDEX IF NOT EXISTS idx_spdx_licenses_osi ON spdx_licenses (osi_approved);

CREATE TABLE IF NOT EXISTS spdx_license_cache (
    id UUID PRIMARY KEY,
    license_id VARCHAR(128) NOT NULL,
    name VARCHAR(255),
    osi_approved BOOLEAN NOT NULL DEFAULT FALSE,
    fsf_libre BOOLEAN NOT NULL DEFAULT FALSE,
    deprecated BOOLEAN NOT NULL DEFAULT FALSE,
    category_cue VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_spdx_license_cache_license ON spdx_license_cache (license_id);
CREATE INDEX IF NOT EXISTS idx_spdx_license_cache_osi ON spdx_license_cache (osi_approved);
CREATE INDEX IF NOT EXISTS idx_spdx_license_cache_expires ON spdx_license_cache (expires_at);

CREATE TABLE IF NOT EXISTS spdx_license_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_spdx_license_sync_runs_created ON spdx_license_sync_runs (created_at);
