-- Wave 64: Harbor per-project CVE allowlist + project webhooks
CREATE TABLE IF NOT EXISTS registry_cve_allowlist_items (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    cve_id VARCHAR(64) NOT NULL,
    package_name VARCHAR(512),
    reason VARCHAR(1024),
    expires_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    tenant_id UUID
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_reg_cve_allow_proj_cve
    ON registry_cve_allowlist_items (project_id, cve_id);
CREATE INDEX IF NOT EXISTS idx_reg_cve_allow_project ON registry_cve_allowlist_items (project_id);

CREATE TABLE IF NOT EXISTS registry_project_webhooks (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    name VARCHAR(128) NOT NULL,
    target_url VARCHAR(2048) NOT NULL,
    events VARCHAR(512),
    secret VARCHAR(255),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    min_severity VARCHAR(32),
    last_delivery_at TIMESTAMP,
    last_status VARCHAR(64),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255),
    tenant_id UUID
);

CREATE INDEX IF NOT EXISTS idx_reg_webhooks_project ON registry_project_webhooks (project_id);
