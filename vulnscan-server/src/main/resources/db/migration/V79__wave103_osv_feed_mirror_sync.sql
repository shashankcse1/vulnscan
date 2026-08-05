-- Wave 103: OSV ecosystem feed / mirror catalog sync lite
-- (not full OSV GCS mirror / Dependency-Track SaaS feed sync)

CREATE TABLE IF NOT EXISTS osv_feed_ecosystems (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    description VARCHAR(1024),
    package_manager VARCHAR(64),
    advisory_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_osv_feed_ecosystems_tenant_remote
    ON osv_feed_ecosystems (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_osv_feed_ecosystems_name ON osv_feed_ecosystems (name);
CREATE INDEX IF NOT EXISTS idx_osv_feed_ecosystems_app ON osv_feed_ecosystems (application_id);

CREATE TABLE IF NOT EXISTS osv_feed_advisories (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    ecosystem_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    summary VARCHAR(1024),
    severity VARCHAR(32),
    package_name VARCHAR(255),
    ecosystem VARCHAR(64),
    aliases_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_osv_feed_advisories_tenant_remote
    ON osv_feed_advisories (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_osv_feed_advisories_eco ON osv_feed_advisories (ecosystem_id);
CREATE INDEX IF NOT EXISTS idx_osv_feed_advisories_pkg ON osv_feed_advisories (package_name);

CREATE TABLE IF NOT EXISTS osv_feed_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_osv_feed_sync_runs_created ON osv_feed_sync_runs (created_at);
