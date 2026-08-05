-- Wave 85: Harbor tag retention policies + immutable tags (control plane; not blob daemon)
CREATE TABLE IF NOT EXISTS registry_retention_policies (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    name VARCHAR(255) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    keep_last_n INT NOT NULL DEFAULT 10,
    keep_days INT NOT NULL DEFAULT 30,
    tag_pattern VARCHAR(512) NOT NULL DEFAULT '.*',
    exclude_pattern VARCHAR(512),
    always_keep_latest BOOLEAN NOT NULL DEFAULT TRUE,
    source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255),
    tenant_id UUID
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_reg_retention_project
    ON registry_retention_policies (project_id);
CREATE INDEX IF NOT EXISTS idx_reg_retention_enabled ON registry_retention_policies (enabled);

CREATE TABLE IF NOT EXISTS registry_immutable_tags (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    tag_pattern VARCHAR(512) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    reason VARCHAR(1024),
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    tenant_id UUID
);

CREATE INDEX IF NOT EXISTS idx_reg_immutable_project ON registry_immutable_tags (project_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_reg_immutable_project_pattern
    ON registry_immutable_tags (project_id, tag_pattern);

ALTER TABLE registry_project_images ADD COLUMN IF NOT EXISTS immutable BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS registry_retention_runs (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    policy_id UUID,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    candidates INT NOT NULL DEFAULT 0,
    deleted INT NOT NULL DEFAULT 0,
    protected INT NOT NULL DEFAULT 0,
    detail_json VARCHAR(8192),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reg_retention_runs_project ON registry_retention_runs (project_id);
