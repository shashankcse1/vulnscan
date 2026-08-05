-- Wave 83: Faraday workspace / host catalog sync lite
CREATE TABLE IF NOT EXISTS faraday_workspaces (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    faraday_workspace_id VARCHAR(64) NOT NULL,
    name VARCHAR(255) NOT NULL,
    description VARCHAR(1024),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    application_id UUID,
    last_exported_at TIMESTAMP,
    last_imported_at TIMESTAMP,
    host_count INT NOT NULL DEFAULT 0,
    vuln_count INT NOT NULL DEFAULT 0,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_faraday_ws_tenant_id
    ON faraday_workspaces (tenant_id, faraday_workspace_id);
CREATE INDEX IF NOT EXISTS idx_faraday_ws_name ON faraday_workspaces (name);
CREATE INDEX IF NOT EXISTS idx_faraday_ws_app ON faraday_workspaces (application_id);

CREATE TABLE IF NOT EXISTS faraday_hosts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    workspace_id UUID NOT NULL,
    faraday_host_id VARCHAR(64),
    name VARCHAR(255) NOT NULL,
    ip VARCHAR(64),
    os VARCHAR(128),
    services_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_faraday_hosts_ws ON faraday_hosts (workspace_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_faraday_host_ws_name
    ON faraday_hosts (workspace_id, name);

CREATE TABLE IF NOT EXISTS faraday_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    exported INT NOT NULL DEFAULT 0,
    imported INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    error VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_faraday_sync_runs_created ON faraday_sync_runs (created_at);
