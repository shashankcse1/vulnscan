-- Wave 118: kube-hunter attack-surface suite / vuln catalog sync lite
-- (not Aqua kube-hunter / commercial K8s attack-surface SaaS)

CREATE TABLE IF NOT EXISTS kube_hunter_suites (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    suite_type VARCHAR(32) NOT NULL,
    suite_url VARCHAR(512),
    suite_version VARCHAR(64),
    description VARCHAR(1024),
    vuln_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kube_hunter_suites_tenant_remote
    ON kube_hunter_suites (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_suites_type ON kube_hunter_suites (suite_type);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_suites_app ON kube_hunter_suites (application_id);

CREATE TABLE IF NOT EXISTS kube_hunter_vulns (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    suite_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    vid VARCHAR(128) NOT NULL,
    category VARCHAR(512),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_kube_hunter_vulns_tenant_remote
    ON kube_hunter_vulns (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_vulns_vid ON kube_hunter_vulns (vid);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_vulns_suite ON kube_hunter_vulns (suite_id);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_vulns_tags ON kube_hunter_vulns (tags);

CREATE TABLE IF NOT EXISTS kube_hunter_vuln_cache (
    id UUID PRIMARY KEY,
    vid VARCHAR(128) NOT NULL,
    category VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    suite_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kube_hunter_vuln_cache_vid_cat
    ON kube_hunter_vuln_cache (vid, category);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_vuln_cache_vid ON kube_hunter_vuln_cache (vid);
CREATE INDEX IF NOT EXISTS idx_kube_hunter_vuln_cache_expires ON kube_hunter_vuln_cache (expires_at);

CREATE TABLE IF NOT EXISTS kube_hunter_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_kube_hunter_sync_runs_created ON kube_hunter_sync_runs (created_at);
