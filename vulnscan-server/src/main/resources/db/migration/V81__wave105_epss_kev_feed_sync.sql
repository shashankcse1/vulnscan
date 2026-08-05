-- Wave 105: EPSS / CISA KEV threat-intel feed catalog sync lite
-- (not commercial VPR / Wiz-class prioritization SaaS)

CREATE TABLE IF NOT EXISTS threat_intel_feeds (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    feed_type VARCHAR(32) NOT NULL,
    description VARCHAR(1024),
    entry_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_threat_intel_feeds_tenant_remote
    ON threat_intel_feeds (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_feeds_type ON threat_intel_feeds (feed_type);
CREATE INDEX IF NOT EXISTS idx_threat_intel_feeds_app ON threat_intel_feeds (application_id);

CREATE TABLE IF NOT EXISTS threat_intel_entries (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    feed_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    cve_id VARCHAR(64) NOT NULL,
    kev BOOLEAN NOT NULL DEFAULT FALSE,
    epss DOUBLE,
    percentile DOUBLE,
    vendor_project VARCHAR(255),
    product VARCHAR(255),
    due_date VARCHAR(32),
    severity_cue VARCHAR(32),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_threat_intel_entries_tenant_remote
    ON threat_intel_entries (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_entries_cve ON threat_intel_entries (cve_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_entries_feed ON threat_intel_entries (feed_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_entries_kev ON threat_intel_entries (kev);

CREATE TABLE IF NOT EXISTS threat_intel_cache (
    id UUID PRIMARY KEY,
    cve_id VARCHAR(64) NOT NULL,
    kev BOOLEAN NOT NULL DEFAULT FALSE,
    epss DOUBLE,
    percentile DOUBLE,
    vendor_project VARCHAR(255),
    product VARCHAR(255),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_threat_intel_cache_cve ON threat_intel_cache (cve_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_kev ON threat_intel_cache (kev);
CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_expires ON threat_intel_cache (expires_at);

CREATE TABLE IF NOT EXISTS threat_intel_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_threat_intel_sync_runs_created ON threat_intel_sync_runs (created_at);
