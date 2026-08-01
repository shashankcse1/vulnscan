-- Wave 76: OSV.dev batch query cache / feed lite
CREATE TABLE IF NOT EXISTS osv_query_cache (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    ecosystem VARCHAR(64) NOT NULL,
    package_name VARCHAR(255) NOT NULL,
    package_version VARCHAR(128) NOT NULL,
    cache_key VARCHAR(512) NOT NULL,
    vulns_json VARCHAR(65536),
    vuln_count INT NOT NULL DEFAULT 0,
    hit_count INT NOT NULL DEFAULT 0,
    source VARCHAR(32) NOT NULL DEFAULT 'LIVE',
    queried_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_osv_query_cache_key
    ON osv_query_cache (tenant_id, cache_key);
CREATE INDEX IF NOT EXISTS idx_osv_query_cache_pkg
    ON osv_query_cache (ecosystem, package_name);
CREATE INDEX IF NOT EXISTS idx_osv_query_cache_expires
    ON osv_query_cache (expires_at);

CREATE TABLE IF NOT EXISTS osv_advisory_cache (
    id UUID PRIMARY KEY,
    vuln_id VARCHAR(128) NOT NULL,
    summary VARCHAR(1024),
    severity VARCHAR(32),
    aliases_json VARCHAR(2048),
    package_name VARCHAR(255),
    ecosystem VARCHAR(64),
    raw_json VARCHAR(16384),
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_osv_advisory_vuln
    ON osv_advisory_cache (vuln_id);
CREATE INDEX IF NOT EXISTS idx_osv_advisory_expires
    ON osv_advisory_cache (expires_at);
