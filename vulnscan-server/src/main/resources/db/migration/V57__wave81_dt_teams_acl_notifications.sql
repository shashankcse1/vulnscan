-- Wave 81: Dependency-Track teams / project ACL / notification rules lite
CREATE TABLE IF NOT EXISTS dt_team_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    dt_team_uuid VARCHAR(64) NOT NULL,
    name VARCHAR(255) NOT NULL,
    permissions_json VARCHAR(2048),
    local_group VARCHAR(255),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dt_team_catalog_tenant_uuid
    ON dt_team_catalog (tenant_id, dt_team_uuid);
CREATE INDEX IF NOT EXISTS idx_dt_team_catalog_name ON dt_team_catalog (name);

CREATE TABLE IF NOT EXISTS dt_team_members (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    team_id UUID NOT NULL,
    username VARCHAR(255) NOT NULL,
    email VARCHAR(255),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dt_team_members_team ON dt_team_members (team_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dt_team_members_team_user
    ON dt_team_members (team_id, username);

CREATE TABLE IF NOT EXISTS dt_project_acl (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    project_catalog_id UUID NOT NULL,
    team_id UUID NOT NULL,
    role VARCHAR(64) NOT NULL,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dt_project_acl
    ON dt_project_acl (tenant_id, project_catalog_id, team_id);
CREATE INDEX IF NOT EXISTS idx_dt_project_acl_project ON dt_project_acl (project_catalog_id);

CREATE TABLE IF NOT EXISTS dt_notification_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    dt_rule_uuid VARCHAR(64),
    name VARCHAR(255) NOT NULL,
    publisher VARCHAR(64),
    scope VARCHAR(64),
    trigger_type VARCHAR(64) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    project_catalog_id UUID,
    local_channel_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_dt_notification_trigger ON dt_notification_rules (trigger_type);
CREATE INDEX IF NOT EXISTS idx_dt_notification_name ON dt_notification_rules (name);
