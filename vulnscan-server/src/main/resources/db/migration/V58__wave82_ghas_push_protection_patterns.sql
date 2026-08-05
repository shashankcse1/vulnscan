-- Wave 82: GHAS custom patterns + push-protection policy catalog lite
CREATE TABLE IF NOT EXISTS secret_scanning_patterns (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    github_pattern_id VARCHAR(64),
    name VARCHAR(255) NOT NULL,
    secret_type VARCHAR(128),
    regex VARCHAR(2048) NOT NULL,
    description VARCHAR(1024),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    push_protection_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    owner_org VARCHAR(255),
    application_id UUID,
    owner_repo VARCHAR(255),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_ss_pattern_tenant_github
    ON secret_scanning_patterns (tenant_id, github_pattern_id);
CREATE INDEX IF NOT EXISTS idx_ss_pattern_name ON secret_scanning_patterns (name);
CREATE INDEX IF NOT EXISTS idx_ss_pattern_org ON secret_scanning_patterns (owner_org);

CREATE TABLE IF NOT EXISTS push_protection_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    scope VARCHAR(32) NOT NULL,
    owner_org VARCHAR(255),
    owner_repo VARCHAR(255),
    application_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    mode VARCHAR(32) NOT NULL DEFAULT 'BLOCK',
    pattern_ids_json VARCHAR(4096),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_push_prot_scope ON push_protection_policies (scope);
CREATE INDEX IF NOT EXISTS idx_push_prot_repo ON push_protection_policies (owner_repo);
