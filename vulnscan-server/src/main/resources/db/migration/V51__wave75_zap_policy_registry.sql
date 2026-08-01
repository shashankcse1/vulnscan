-- Wave 75: OWASP ZAP policy / scan context registry lite
CREATE TABLE IF NOT EXISTS zap_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(512),
    scan_mode VARCHAR(32) NOT NULL DEFAULT 'BASELINE',
    ajax_spider BOOLEAN NOT NULL DEFAULT FALSE,
    max_duration_min INT,
    alert_threshold VARCHAR(16),
    strength VARCHAR(16),
    include_paths_json VARCHAR(2048),
    exclude_paths_json VARCHAR(2048),
    fail_on_warn BOOLEAN NOT NULL DEFAULT FALSE,
    config_file VARCHAR(1024),
    context_file VARCHAR(1024),
    inline_config VARCHAR(16384),
    zap_options VARCHAR(1024),
    bundled BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_zap_policies_tenant_name
    ON zap_policies (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_zap_policies_tenant ON zap_policies (tenant_id);

CREATE TABLE IF NOT EXISTS zap_policy_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    application_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    priority INT NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_zap_bind_app_policy
    ON zap_policy_bindings (application_id, policy_id);
CREATE INDEX IF NOT EXISTS idx_zap_bind_app ON zap_policy_bindings (application_id);
