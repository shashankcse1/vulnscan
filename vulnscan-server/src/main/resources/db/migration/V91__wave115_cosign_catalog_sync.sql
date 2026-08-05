-- Wave 115: Cosign trust-policy / key catalog sync lite
-- (not Cosign/Sigstore reference verifier — Rekor/Fulcio/TUF)

CREATE TABLE IF NOT EXISTS cosign_trust_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    policy_type VARCHAR(32) NOT NULL,
    policy_url VARCHAR(512),
    policy_version VARCHAR(64),
    description VARCHAR(1024),
    key_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cosign_trust_policies_tenant_remote
    ON cosign_trust_policies (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_cosign_trust_policies_type ON cosign_trust_policies (policy_type);
CREATE INDEX IF NOT EXISTS idx_cosign_trust_policies_app ON cosign_trust_policies (application_id);

CREATE TABLE IF NOT EXISTS cosign_keys (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    policy_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    key_id VARCHAR(128) NOT NULL,
    trust_identity VARCHAR(1024),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_cosign_keys_tenant_remote
    ON cosign_keys (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_cosign_keys_key ON cosign_keys (key_id);
CREATE INDEX IF NOT EXISTS idx_cosign_keys_policy ON cosign_keys (policy_id);
CREATE INDEX IF NOT EXISTS idx_cosign_keys_tags ON cosign_keys (tags);

CREATE TABLE IF NOT EXISTS cosign_key_cache (
    id UUID PRIMARY KEY,
    key_id VARCHAR(128) NOT NULL,
    trust_identity VARCHAR(1024),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    policy_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cosign_key_cache_key_ident
    ON cosign_key_cache (key_id, trust_identity);
CREATE INDEX IF NOT EXISTS idx_cosign_key_cache_key ON cosign_key_cache (key_id);
CREATE INDEX IF NOT EXISTS idx_cosign_key_cache_expires ON cosign_key_cache (expires_at);

CREATE TABLE IF NOT EXISTS cosign_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_cosign_sync_runs_created ON cosign_sync_runs (created_at);
