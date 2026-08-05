-- Wave 90: OPA control-plane deepen lite (pack catalog + app bind + decision log)
CREATE TABLE IF NOT EXISTS opa_pack_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(64) NOT NULL,
    title VARCHAR(255),
    summary VARCHAR(1024),
    rego_text VARCHAR(16384) NOT NULL,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    application_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_opa_pack_tenant_name
    ON opa_pack_catalog (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_opa_pack_app ON opa_pack_catalog (application_id);
CREATE INDEX IF NOT EXISTS idx_opa_pack_source ON opa_pack_catalog (source);

CREATE TABLE IF NOT EXISTS opa_decision_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID,
    pack_name VARCHAR(64),
    scan_job_id UUID,
    application_id UUID,
    engine VARCHAR(32),
    passed BOOLEAN NOT NULL,
    violation_count INT NOT NULL DEFAULT 0,
    violations_json VARCHAR(8192),
    input_cue_json VARCHAR(4096),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_opa_decisions_app ON opa_decision_runs (application_id, created_at);
CREATE INDEX IF NOT EXISTS idx_opa_decisions_scan ON opa_decision_runs (scan_job_id);
CREATE INDEX IF NOT EXISTS idx_opa_decisions_created ON opa_decision_runs (created_at);

CREATE TABLE IF NOT EXISTS opa_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_opa_sync_created ON opa_sync_runs (created_at);
