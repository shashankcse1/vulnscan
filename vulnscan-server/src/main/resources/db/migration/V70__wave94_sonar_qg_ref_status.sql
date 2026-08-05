-- Wave 94: Sonar Quality Gate branch/PR ref-status control-plane lite
CREATE TABLE IF NOT EXISTS sonar_qg_ref_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    catalog_id UUID NOT NULL,
    application_id UUID,
    sonar_project_key VARCHAR(255) NOT NULL,
    ref_type VARCHAR(32) NOT NULL,
    ref_name VARCHAR(255) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_status VARCHAR(32),
    last_status_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sonar_qg_ref_binding
    ON sonar_qg_ref_bindings (tenant_id, catalog_id, sonar_project_key, ref_type, ref_name);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_ref_app ON sonar_qg_ref_bindings (application_id);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_ref_type ON sonar_qg_ref_bindings (ref_type, ref_name);

CREATE TABLE IF NOT EXISTS sonar_qg_ref_observations (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    binding_id UUID,
    catalog_id UUID,
    application_id UUID,
    sonar_project_key VARCHAR(255),
    ref_type VARCHAR(32) NOT NULL,
    ref_name VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL,
    conditions_json VARCHAR(8192),
    analysis_cue VARCHAR(255),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sonar_qg_ref_obs_binding ON sonar_qg_ref_observations (binding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_ref_obs_app ON sonar_qg_ref_observations (application_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sonar_qg_ref_obs_ref ON sonar_qg_ref_observations (ref_type, ref_name, created_at);
