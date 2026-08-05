-- Wave 114: Prowler CSPM provider / check catalog sync lite
-- (not Prowler Cloud / Prisma CSPM SaaS)

CREATE TABLE IF NOT EXISTS prowler_providers (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    provider_type VARCHAR(32) NOT NULL,
    provider_url VARCHAR(512),
    provider_version VARCHAR(64),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_prowler_providers_tenant_remote
    ON prowler_providers (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_prowler_providers_type ON prowler_providers (provider_type);
CREATE INDEX IF NOT EXISTS idx_prowler_providers_app ON prowler_providers (application_id);

CREATE TABLE IF NOT EXISTS prowler_checks (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    provider_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    check_id VARCHAR(128) NOT NULL,
    cloud_service VARCHAR(512),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_prowler_checks_tenant_remote
    ON prowler_checks (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_prowler_checks_check ON prowler_checks (check_id);
CREATE INDEX IF NOT EXISTS idx_prowler_checks_provider ON prowler_checks (provider_id);
CREATE INDEX IF NOT EXISTS idx_prowler_checks_tags ON prowler_checks (tags);

CREATE TABLE IF NOT EXISTS prowler_check_cache (
    id UUID PRIMARY KEY,
    check_id VARCHAR(128) NOT NULL,
    cloud_service VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    provider_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_prowler_check_cache_chk_svc
    ON prowler_check_cache (check_id, cloud_service);
CREATE INDEX IF NOT EXISTS idx_prowler_check_cache_check ON prowler_check_cache (check_id);
CREATE INDEX IF NOT EXISTS idx_prowler_check_cache_expires ON prowler_check_cache (expires_at);

CREATE TABLE IF NOT EXISTS prowler_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_prowler_sync_runs_created ON prowler_sync_runs (created_at);
