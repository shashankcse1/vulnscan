-- Wave 71: Trivy/Checkov IaC ruleset registry lite
CREATE TABLE IF NOT EXISTS iac_rulesets (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(512),
    engine VARCHAR(32) NOT NULL DEFAULT 'BOTH',
    frameworks_json VARCHAR(1024),
    checks_json VARCHAR(4096),
    skip_checks_json VARCHAR(4096),
    severity VARCHAR(32),
    policy_paths_json VARCHAR(2048),
    inline_policy VARCHAR(16384),
    soft_fail BOOLEAN NOT NULL DEFAULT FALSE,
    bundled BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_iac_rulesets_tenant_name
    ON iac_rulesets (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_iac_rulesets_tenant ON iac_rulesets (tenant_id);

CREATE TABLE IF NOT EXISTS iac_ruleset_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    application_id UUID NOT NULL,
    ruleset_id UUID NOT NULL,
    priority INT NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_iac_bind_app_ruleset
    ON iac_ruleset_bindings (application_id, ruleset_id);
CREATE INDEX IF NOT EXISTS idx_iac_bind_app ON iac_ruleset_bindings (application_id);
