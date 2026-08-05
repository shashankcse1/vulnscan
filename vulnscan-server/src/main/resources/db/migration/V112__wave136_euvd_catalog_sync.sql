-- Wave 136: EUVD (European Vulnerability Database) feed catalog sync lite
-- (not ENISA EUVD SaaS product / not full NVD replacement / not commercial TIP)

CREATE TABLE IF NOT EXISTS euvd_feeds (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    feed_type VARCHAR(32) NOT NULL,
    feed_url VARCHAR(512),
    feed_version VARCHAR(64),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_euvd_feeds_tenant_remote
    ON euvd_feeds (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_euvd_feeds_type ON euvd_feeds (feed_type);
CREATE INDEX IF NOT EXISTS idx_euvd_feeds_app ON euvd_feeds (application_id);

CREATE TABLE IF NOT EXISTS euvd_advisories (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    feed_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    vuln_id VARCHAR(128) NOT NULL,
    alias_cve VARCHAR(128),
    severity VARCHAR(32),
    title VARCHAR(512),
    tags VARCHAR(512),
    version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_euvd_advisories_tenant_remote
    ON euvd_advisories (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_euvd_advisories_vuln ON euvd_advisories (vuln_id);
CREATE INDEX IF NOT EXISTS idx_euvd_advisories_alias ON euvd_advisories (alias_cve);
CREATE INDEX IF NOT EXISTS idx_euvd_advisories_feed ON euvd_advisories (feed_id);

CREATE TABLE IF NOT EXISTS euvd_advisory_cache (
    id UUID PRIMARY KEY,
    vuln_id VARCHAR(128) NOT NULL,
    alias_cve VARCHAR(128),
    severity VARCHAR(32),
    title VARCHAR(512),
    tags VARCHAR(512),
    feed_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_euvd_advisory_cache_vuln
    ON euvd_advisory_cache (vuln_id);
CREATE INDEX IF NOT EXISTS idx_euvd_advisory_cache_alias ON euvd_advisory_cache (alias_cve);
CREATE INDEX IF NOT EXISTS idx_euvd_advisory_cache_expires ON euvd_advisory_cache (expires_at);

CREATE TABLE IF NOT EXISTS euvd_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_euvd_sync_runs_created ON euvd_sync_runs (created_at);
