-- Wave 101: Checkov / Bridgecrew policy pack catalog sync lite
-- (not full Bridgecrew / Prisma Cloud policy SaaS)

ALTER TABLE iac_rulesets ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
ALTER TABLE iac_rulesets ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'LOCAL';
CREATE INDEX IF NOT EXISTS idx_iac_rulesets_external ON iac_rulesets (external_id);

CREATE TABLE IF NOT EXISTS checkov_cloud_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    description VARCHAR(1024),
    engine VARCHAR(32) NOT NULL DEFAULT 'CHECKOV',
    frameworks_json VARCHAR(1024),
    severity VARCHAR(32),
    soft_fail BOOLEAN NOT NULL DEFAULT FALSE,
    application_id UUID,
    local_ruleset_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_checkov_cloud_packs_tenant_remote
    ON checkov_cloud_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_checkov_cloud_packs_name ON checkov_cloud_packs (name);
CREATE INDEX IF NOT EXISTS idx_checkov_cloud_packs_app ON checkov_cloud_packs (application_id);

CREATE TABLE IF NOT EXISTS checkov_cloud_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(512) NOT NULL,
    check_id VARCHAR(128),
    framework VARCHAR(64),
    severity VARCHAR(32),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_checkov_cloud_policies_tenant_remote
    ON checkov_cloud_policies (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_checkov_cloud_policies_pack ON checkov_cloud_policies (pack_id);

CREATE TABLE IF NOT EXISTS checkov_cloud_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_checkov_cloud_sync_runs_created ON checkov_cloud_sync_runs (created_at);
