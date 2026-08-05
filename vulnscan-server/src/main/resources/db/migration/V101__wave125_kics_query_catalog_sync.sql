-- Wave 125: KICS query catalog sync lite
-- (not Checkmarx One / KICS Cloud SaaS)

CREATE TABLE IF NOT EXISTS kics_query_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    pack_type VARCHAR(32) NOT NULL,
    pack_url VARCHAR(512),
    pack_version VARCHAR(64),
    description VARCHAR(1024),
    query_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kics_query_packs_tenant_remote
    ON kics_query_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kics_query_packs_type ON kics_query_packs (pack_type);
CREATE INDEX IF NOT EXISTS idx_kics_query_packs_app ON kics_query_packs (application_id);

CREATE TABLE IF NOT EXISTS kics_queries (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    query_id VARCHAR(128) NOT NULL,
    platform VARCHAR(64),
    category VARCHAR(128),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_kics_queries_tenant_remote
    ON kics_queries (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kics_queries_query_id ON kics_queries (query_id);
CREATE INDEX IF NOT EXISTS idx_kics_queries_platform ON kics_queries (platform);
CREATE INDEX IF NOT EXISTS idx_kics_queries_pack ON kics_queries (pack_id);
CREATE INDEX IF NOT EXISTS idx_kics_queries_tags ON kics_queries (tags);

CREATE TABLE IF NOT EXISTS kics_query_cache (
    id UUID PRIMARY KEY,
    query_id VARCHAR(128) NOT NULL,
    platform VARCHAR(64) NOT NULL DEFAULT '',
    category VARCHAR(128),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    pack_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kics_query_cache_query_platform
    ON kics_query_cache (query_id, platform);
CREATE INDEX IF NOT EXISTS idx_kics_query_cache_expires ON kics_query_cache (expires_at);

CREATE TABLE IF NOT EXISTS kics_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_kics_sync_runs_created ON kics_sync_runs (created_at);
