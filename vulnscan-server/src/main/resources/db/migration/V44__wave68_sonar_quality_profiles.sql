-- Wave 68: Sonar quality profiles lite (rule activation per language)
CREATE TABLE IF NOT EXISTS quality_profiles (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    language VARCHAR(32) NOT NULL,
    description VARCHAR(512),
    parent_profile_id UUID,
    bundled BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_qp_tenant_lang_name
    ON quality_profiles (tenant_id, language, name);
CREATE INDEX IF NOT EXISTS idx_qp_language ON quality_profiles (language);

CREATE TABLE IF NOT EXISTS quality_profile_activations (
    id UUID PRIMARY KEY,
    profile_id UUID NOT NULL,
    rule_key VARCHAR(256) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    severity VARCHAR(32),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_qp_act_profile_rule
    ON quality_profile_activations (profile_id, rule_key);
CREATE INDEX IF NOT EXISTS idx_qp_act_profile ON quality_profile_activations (profile_id);

CREATE TABLE IF NOT EXISTS quality_profile_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    application_id UUID NOT NULL,
    profile_id UUID NOT NULL,
    language VARCHAR(32) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_qp_bind_app_lang
    ON quality_profile_bindings (application_id, language);
CREATE INDEX IF NOT EXISTS idx_qp_bind_app ON quality_profile_bindings (application_id);
