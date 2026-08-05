-- Wave 126: Kubescape framework / control catalog sync lite
-- (not ARMO Platform / Kubescape Cloud SaaS)

CREATE TABLE IF NOT EXISTS kubescape_frameworks (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    framework_type VARCHAR(32) NOT NULL,
    framework_url VARCHAR(512),
    framework_version VARCHAR(64),
    description VARCHAR(1024),
    control_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kubescape_frameworks_tenant_remote
    ON kubescape_frameworks (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kubescape_frameworks_type ON kubescape_frameworks (framework_type);
CREATE INDEX IF NOT EXISTS idx_kubescape_frameworks_app ON kubescape_frameworks (application_id);

CREATE TABLE IF NOT EXISTS kubescape_controls (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    framework_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    control_id VARCHAR(128) NOT NULL,
    category VARCHAR(512),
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_kubescape_controls_tenant_remote
    ON kubescape_controls (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kubescape_controls_control ON kubescape_controls (control_id);
CREATE INDEX IF NOT EXISTS idx_kubescape_controls_framework ON kubescape_controls (framework_id);
CREATE INDEX IF NOT EXISTS idx_kubescape_controls_tags ON kubescape_controls (tags);

CREATE TABLE IF NOT EXISTS kubescape_control_cache (
    id UUID PRIMARY KEY,
    control_id VARCHAR(128) NOT NULL,
    category VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    framework_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kubescape_control_cache_ctrl_cat
    ON kubescape_control_cache (control_id, category);
CREATE INDEX IF NOT EXISTS idx_kubescape_control_cache_control ON kubescape_control_cache (control_id);
CREATE INDEX IF NOT EXISTS idx_kubescape_control_cache_expires ON kubescape_control_cache (expires_at);

CREATE TABLE IF NOT EXISTS kubescape_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_kubescape_sync_runs_created ON kubescape_sync_runs (created_at);
