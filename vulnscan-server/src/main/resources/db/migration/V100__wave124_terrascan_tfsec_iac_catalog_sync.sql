-- Wave 124: Terrascan / tfsec IaC policy catalog sync lite
-- (not Accurics/Tenable Terrascan SaaS / Aqua tfsec Cloud)

CREATE TABLE IF NOT EXISTS terrascan_policy_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    pack_type VARCHAR(32) NOT NULL,
    pack_url VARCHAR(512),
    pack_version VARCHAR(64),
    description VARCHAR(1024),
    rule_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_terrascan_policy_packs_tenant_remote
    ON terrascan_policy_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_terrascan_policy_packs_type ON terrascan_policy_packs (pack_type);
CREATE INDEX IF NOT EXISTS idx_terrascan_policy_packs_app ON terrascan_policy_packs (application_id);

CREATE TABLE IF NOT EXISTS terrascan_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    policy_id VARCHAR(128) NOT NULL,
    category VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    tags VARCHAR(128),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_terrascan_policies_tenant_remote
    ON terrascan_policies (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_terrascan_policies_policy_id ON terrascan_policies (policy_id);
CREATE INDEX IF NOT EXISTS idx_terrascan_policies_pack ON terrascan_policies (pack_id);
CREATE INDEX IF NOT EXISTS idx_terrascan_policies_category ON terrascan_policies (category);

CREATE TABLE IF NOT EXISTS terrascan_policy_cache (
    id UUID PRIMARY KEY,
    policy_id VARCHAR(128) NOT NULL,
    category VARCHAR(64),
    tags VARCHAR(128),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_terrascan_policy_cache_policy_category
    ON terrascan_policy_cache (policy_id, category);
CREATE INDEX IF NOT EXISTS idx_terrascan_policy_cache_expires ON terrascan_policy_cache (expires_at);

CREATE TABLE IF NOT EXISTS terrascan_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_terrascan_sync_runs_created ON terrascan_sync_runs (created_at);
