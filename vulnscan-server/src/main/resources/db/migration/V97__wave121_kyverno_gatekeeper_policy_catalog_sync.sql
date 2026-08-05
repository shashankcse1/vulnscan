-- Wave 121: Kyverno / Gatekeeper policy-pack / policy catalog sync lite
-- (not Kyverno Enterprise / Gatekeeper SaaS)

CREATE TABLE IF NOT EXISTS kyverno_policy_packs (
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_kyverno_policy_packs_tenant_remote
    ON kyverno_policy_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kyverno_policy_packs_type ON kyverno_policy_packs (pack_type);
CREATE INDEX IF NOT EXISTS idx_kyverno_policy_packs_app ON kyverno_policy_packs (application_id);

CREATE TABLE IF NOT EXISTS kyverno_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    policy_name VARCHAR(255) NOT NULL,
    policy_kind VARCHAR(128),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_kyverno_policies_tenant_remote
    ON kyverno_policies (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kyverno_policies_name ON kyverno_policies (policy_name);
CREATE INDEX IF NOT EXISTS idx_kyverno_policies_pack ON kyverno_policies (pack_id);
CREATE INDEX IF NOT EXISTS idx_kyverno_policies_tags ON kyverno_policies (tags);

CREATE TABLE IF NOT EXISTS kyverno_policy_cache (
    id UUID PRIMARY KEY,
    policy_name VARCHAR(255) NOT NULL,
    policy_kind VARCHAR(128),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_kyverno_policy_cache_name_kind
    ON kyverno_policy_cache (policy_name, policy_kind);
CREATE INDEX IF NOT EXISTS idx_kyverno_policy_cache_name ON kyverno_policy_cache (policy_name);
CREATE INDEX IF NOT EXISTS idx_kyverno_policy_cache_expires ON kyverno_policy_cache (expires_at);

CREATE TABLE IF NOT EXISTS kyverno_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_kyverno_sync_runs_created ON kyverno_sync_runs (created_at);
