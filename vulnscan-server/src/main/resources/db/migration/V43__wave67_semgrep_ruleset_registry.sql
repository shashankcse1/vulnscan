-- Wave 67: Semgrep project ruleset registry lite
CREATE TABLE IF NOT EXISTS semgrep_rulesets (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(512),
    kind VARCHAR(32) NOT NULL DEFAULT 'SEMGREP',
    configs_json VARCHAR(2048) NOT NULL,
    inline_yaml VARCHAR(16384),
    languages_json VARCHAR(512),
    bundled BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_semgrep_rulesets_tenant_name
    ON semgrep_rulesets (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_semgrep_rulesets_tenant ON semgrep_rulesets (tenant_id);

CREATE TABLE IF NOT EXISTS semgrep_ruleset_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    application_id UUID NOT NULL,
    ruleset_id UUID NOT NULL,
    priority INT NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_semgrep_bind_app_ruleset
    ON semgrep_ruleset_bindings (application_id, ruleset_id);
CREATE INDEX IF NOT EXISTS idx_semgrep_bind_app ON semgrep_ruleset_bindings (application_id);
