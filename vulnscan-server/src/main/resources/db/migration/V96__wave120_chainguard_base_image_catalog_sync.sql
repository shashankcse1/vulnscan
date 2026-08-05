-- Wave 120: Chainguard / minimal base-image catalog sync lite
-- (not Chainguard Images / Enforce SaaS)

CREATE TABLE IF NOT EXISTS chainguard_catalogs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    catalog_type VARCHAR(32) NOT NULL,
    catalog_url VARCHAR(512),
    catalog_version VARCHAR(64),
    description VARCHAR(1024),
    image_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_chainguard_catalogs_tenant_remote
    ON chainguard_catalogs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_chainguard_catalogs_type ON chainguard_catalogs (catalog_type);
CREATE INDEX IF NOT EXISTS idx_chainguard_catalogs_app ON chainguard_catalogs (application_id);

CREATE TABLE IF NOT EXISTS chainguard_images (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    catalog_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    image_ref VARCHAR(255) NOT NULL,
    replaces VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_chainguard_images_tenant_remote
    ON chainguard_images (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_chainguard_images_ref ON chainguard_images (image_ref);
CREATE INDEX IF NOT EXISTS idx_chainguard_images_catalog ON chainguard_images (catalog_id);
CREATE INDEX IF NOT EXISTS idx_chainguard_images_tags ON chainguard_images (tags);

CREATE TABLE IF NOT EXISTS chainguard_image_cache (
    id UUID PRIMARY KEY,
    image_ref VARCHAR(255) NOT NULL,
    replaces VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    catalog_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_chainguard_image_cache_ref_replaces
    ON chainguard_image_cache (image_ref, replaces);
CREATE INDEX IF NOT EXISTS idx_chainguard_image_cache_ref ON chainguard_image_cache (image_ref);
CREATE INDEX IF NOT EXISTS idx_chainguard_image_cache_expires ON chainguard_image_cache (expires_at);

CREATE TABLE IF NOT EXISTS chainguard_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_chainguard_sync_runs_created ON chainguard_sync_runs (created_at);
