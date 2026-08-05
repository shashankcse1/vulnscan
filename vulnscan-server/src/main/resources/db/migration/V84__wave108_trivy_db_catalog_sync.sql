-- Wave 108: Trivy vulnerability DB catalog sync lite
-- (not Aqua/Trivy Enterprise SaaS rule registry)

CREATE TABLE IF NOT EXISTS trivy_db_mirrors (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    mirror_type VARCHAR(32) NOT NULL,
    repository VARCHAR(512),
    db_version VARCHAR(64),
    description VARCHAR(1024),
    advisory_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_trivy_db_mirrors_tenant_remote
    ON trivy_db_mirrors (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_trivy_db_mirrors_type ON trivy_db_mirrors (mirror_type);
CREATE INDEX IF NOT EXISTS idx_trivy_db_mirrors_app ON trivy_db_mirrors (application_id);

CREATE TABLE IF NOT EXISTS trivy_db_advisories (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mirror_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    vuln_id VARCHAR(128) NOT NULL,
    package_name VARCHAR(255),
    ecosystem VARCHAR(64),
    severity VARCHAR(32),
    fixed_version VARCHAR(128),
    title VARCHAR(512),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_trivy_db_advisories_tenant_remote
    ON trivy_db_advisories (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_trivy_db_advisories_vuln ON trivy_db_advisories (vuln_id);
CREATE INDEX IF NOT EXISTS idx_trivy_db_advisories_mirror ON trivy_db_advisories (mirror_id);
CREATE INDEX IF NOT EXISTS idx_trivy_db_advisories_ecosystem ON trivy_db_advisories (ecosystem);

CREATE TABLE IF NOT EXISTS trivy_db_cache (
    id UUID PRIMARY KEY,
    vuln_id VARCHAR(128) NOT NULL,
    package_name VARCHAR(255),
    ecosystem VARCHAR(64),
    severity VARCHAR(32),
    fixed_version VARCHAR(128),
    title VARCHAR(512),
    db_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_trivy_db_cache_vuln_pkg
    ON trivy_db_cache (vuln_id, package_name);
CREATE INDEX IF NOT EXISTS idx_trivy_db_cache_vuln ON trivy_db_cache (vuln_id);
CREATE INDEX IF NOT EXISTS idx_trivy_db_cache_expires ON trivy_db_cache (expires_at);

CREATE TABLE IF NOT EXISTS trivy_db_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_trivy_db_sync_runs_created ON trivy_db_sync_runs (created_at);
