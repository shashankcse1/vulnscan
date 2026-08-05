-- Wave 100: OWASP ZAP Automation Framework / ZAP Hub plan catalog sync lite
-- (not full ZAP Hub / Desktop AF / daemon-as-a-service SaaS)

ALTER TABLE zap_policies ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
ALTER TABLE zap_policies ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'LOCAL';
CREATE INDEX IF NOT EXISTS idx_zap_policies_external ON zap_policies (external_id);

CREATE TABLE IF NOT EXISTS zap_af_plans (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    description VARCHAR(1024),
    plan_kind VARCHAR(32) NOT NULL DEFAULT 'AF_YAML',
    scan_mode VARCHAR(32),
    ajax_spider BOOLEAN NOT NULL DEFAULT FALSE,
    alert_threshold VARCHAR(16),
    plan_yaml VARCHAR(16384),
    application_id UUID,
    local_policy_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_zap_af_plans_tenant_remote
    ON zap_af_plans (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_zap_af_plans_name ON zap_af_plans (name);
CREATE INDEX IF NOT EXISTS idx_zap_af_plans_app ON zap_af_plans (application_id);

CREATE TABLE IF NOT EXISTS zap_af_contexts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    plan_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(512) NOT NULL,
    include_paths_json VARCHAR(2048),
    exclude_paths_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_zap_af_contexts_tenant_remote
    ON zap_af_contexts (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_zap_af_contexts_plan ON zap_af_contexts (plan_id);

CREATE TABLE IF NOT EXISTS zap_af_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_zap_af_sync_runs_created ON zap_af_sync_runs (created_at);
