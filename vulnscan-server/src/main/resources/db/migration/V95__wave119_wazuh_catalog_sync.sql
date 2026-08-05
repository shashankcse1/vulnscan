-- Wave 119: Wazuh rule-pack / rule catalog sync lite
-- (not Wazuh Cloud / commercial SIEM SaaS)

CREATE TABLE IF NOT EXISTS wazuh_rule_packs (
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_wazuh_rule_packs_tenant_remote
    ON wazuh_rule_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_rule_packs_type ON wazuh_rule_packs (pack_type);
CREATE INDEX IF NOT EXISTS idx_wazuh_rule_packs_app ON wazuh_rule_packs (application_id);

CREATE TABLE IF NOT EXISTS wazuh_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    rule_id VARCHAR(255) NOT NULL,
    mitre_tactic VARCHAR(128),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_wazuh_rules_tenant_remote
    ON wazuh_rules (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_rules_rule ON wazuh_rules (rule_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_rules_pack ON wazuh_rules (pack_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_rules_tags ON wazuh_rules (tags);

CREATE TABLE IF NOT EXISTS wazuh_rule_cache (
    id UUID PRIMARY KEY,
    rule_id VARCHAR(255) NOT NULL,
    mitre_tactic VARCHAR(128),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_wazuh_rule_cache_rule_mitre
    ON wazuh_rule_cache (rule_id, mitre_tactic);
CREATE INDEX IF NOT EXISTS idx_wazuh_rule_cache_rule ON wazuh_rule_cache (rule_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_rule_cache_expires ON wazuh_rule_cache (expires_at);

CREATE TABLE IF NOT EXISTS wazuh_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_wazuh_sync_runs_created ON wazuh_sync_runs (created_at);
