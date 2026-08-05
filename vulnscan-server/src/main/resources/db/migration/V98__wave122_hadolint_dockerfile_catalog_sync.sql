-- Wave 122: Hadolint Dockerfile rule catalog sync lite
-- (not Hadolint Cloud / commercial Dockerfile SaaS)

CREATE TABLE IF NOT EXISTS hadolint_configs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    config_type VARCHAR(32) NOT NULL,
    config_url VARCHAR(512),
    config_version VARCHAR(64),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_hadolint_configs_tenant_remote
    ON hadolint_configs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_hadolint_configs_type ON hadolint_configs (config_type);
CREATE INDEX IF NOT EXISTS idx_hadolint_configs_app ON hadolint_configs (application_id);

CREATE TABLE IF NOT EXISTS hadolint_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    config_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    rule_id VARCHAR(32) NOT NULL,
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_hadolint_rules_tenant_remote
    ON hadolint_rules (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_hadolint_rules_rule_id ON hadolint_rules (rule_id);
CREATE INDEX IF NOT EXISTS idx_hadolint_rules_config ON hadolint_rules (config_id);
CREATE INDEX IF NOT EXISTS idx_hadolint_rules_tags ON hadolint_rules (tags);

CREATE TABLE IF NOT EXISTS hadolint_rule_cache (
    id UUID PRIMARY KEY,
    rule_id VARCHAR(32) NOT NULL,
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    config_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_hadolint_rule_cache_rule_id
    ON hadolint_rule_cache (rule_id);
CREATE INDEX IF NOT EXISTS idx_hadolint_rule_cache_expires ON hadolint_rule_cache (expires_at);

CREATE TABLE IF NOT EXISTS hadolint_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_hadolint_sync_runs_created ON hadolint_sync_runs (created_at);
