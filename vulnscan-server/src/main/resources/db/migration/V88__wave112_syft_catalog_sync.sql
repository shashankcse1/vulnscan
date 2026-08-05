-- Wave 112: Syft SBOM / package catalog sync lite
-- (not Anchore Enterprise SaaS)

CREATE TABLE IF NOT EXISTS syft_catalogs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    catalog_type VARCHAR(32) NOT NULL,
    catalog_url VARCHAR(512),
    catalog_version VARCHAR(64),
    description VARCHAR(1024),
    package_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_syft_catalogs_tenant_remote
    ON syft_catalogs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_syft_catalogs_type ON syft_catalogs (catalog_type);
CREATE INDEX IF NOT EXISTS idx_syft_catalogs_app ON syft_catalogs (application_id);

CREATE TABLE IF NOT EXISTS syft_packages (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    catalog_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    package_id VARCHAR(128) NOT NULL,
    purl VARCHAR(512),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_syft_packages_tenant_remote
    ON syft_packages (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_syft_packages_package ON syft_packages (package_id);
CREATE INDEX IF NOT EXISTS idx_syft_packages_catalog ON syft_packages (catalog_id);
CREATE INDEX IF NOT EXISTS idx_syft_packages_tags ON syft_packages (tags);

CREATE TABLE IF NOT EXISTS syft_package_cache (
    id UUID PRIMARY KEY,
    package_id VARCHAR(128) NOT NULL,
    purl VARCHAR(512),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_syft_package_cache_pkg_purl
    ON syft_package_cache (package_id, purl);
CREATE INDEX IF NOT EXISTS idx_syft_package_cache_package ON syft_package_cache (package_id);
CREATE INDEX IF NOT EXISTS idx_syft_package_cache_expires ON syft_package_cache (expires_at);

CREATE TABLE IF NOT EXISTS syft_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_syft_sync_runs_created ON syft_sync_runs (created_at);
