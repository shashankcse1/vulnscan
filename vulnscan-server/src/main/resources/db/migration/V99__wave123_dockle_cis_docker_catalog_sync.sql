-- Wave 123: Dockle CIS Docker image best-practice catalog sync lite
-- (not Dockle Cloud / Aqua commercial CIS Docker SaaS)

CREATE TABLE IF NOT EXISTS dockle_benchmarks (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    benchmark_type VARCHAR(32) NOT NULL,
    benchmark_url VARCHAR(512),
    benchmark_version VARCHAR(64),
    description VARCHAR(1024),
    check_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dockle_benchmarks_tenant_remote
    ON dockle_benchmarks (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_dockle_benchmarks_type ON dockle_benchmarks (benchmark_type);
CREATE INDEX IF NOT EXISTS idx_dockle_benchmarks_app ON dockle_benchmarks (application_id);

CREATE TABLE IF NOT EXISTS dockle_checks (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    benchmark_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    check_id VARCHAR(32) NOT NULL,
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_dockle_checks_tenant_remote
    ON dockle_checks (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_dockle_checks_check_id ON dockle_checks (check_id);
CREATE INDEX IF NOT EXISTS idx_dockle_checks_benchmark ON dockle_checks (benchmark_id);
CREATE INDEX IF NOT EXISTS idx_dockle_checks_tags ON dockle_checks (tags);

CREATE TABLE IF NOT EXISTS dockle_check_cache (
    id UUID PRIMARY KEY,
    check_id VARCHAR(32) NOT NULL,
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    benchmark_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dockle_check_cache_check_id
    ON dockle_check_cache (check_id);
CREATE INDEX IF NOT EXISTS idx_dockle_check_cache_expires ON dockle_check_cache (expires_at);

CREATE TABLE IF NOT EXISTS dockle_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_dockle_sync_runs_created ON dockle_sync_runs (created_at);
