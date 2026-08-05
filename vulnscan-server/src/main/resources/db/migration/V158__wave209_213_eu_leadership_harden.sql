-- Waves 209–213: article content-hash bindings, air-gap trust roots,
-- MSSP isolation drill runs, reference acceptance runs
-- (not ENISA filing / not eIDAS / not HSM / not full MSSP SaaS)

ALTER TABLE eu_control_evidence_bindings ADD COLUMN IF NOT EXISTS evidence_content_hash VARCHAR(128);
ALTER TABLE eu_control_evidence_bindings ADD COLUMN IF NOT EXISTS capsule_id UUID;
ALTER TABLE eu_control_evidence_bindings ADD COLUMN IF NOT EXISTS hashed_at TIMESTAMP;

CREATE TABLE IF NOT EXISTS airgap_trust_roots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    key_id VARCHAR(128) NOT NULL,
    public_key_pem VARCHAR(4096) NOT NULL,
    label VARCHAR(255),
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_airgap_trust_roots_tenant ON airgap_trust_roots (tenant_id);
CREATE INDEX IF NOT EXISTS idx_airgap_trust_roots_key ON airgap_trust_roots (key_id);

CREATE TABLE IF NOT EXISTS airgap_transfer_receipts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    manifest_hash VARCHAR(128) NOT NULL,
    key_id VARCHAR(128),
    export_bundle_id UUID,
    warehouse_id UUID,
    status VARCHAR(16) NOT NULL DEFAULT 'RECORDED',
    detail VARCHAR(2048),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_airgap_transfer_receipts_tenant ON airgap_transfer_receipts (tenant_id);
CREATE INDEX IF NOT EXISTS idx_airgap_transfer_receipts_hash ON airgap_transfer_receipts (manifest_hash);

CREATE TABLE IF NOT EXISTS mssp_isolation_drill_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pass BOOLEAN NOT NULL DEFAULT FALSE,
    checks_total INT NOT NULL DEFAULT 0,
    checks_passed INT NOT NULL DEFAULT 0,
    detail_json VARCHAR(8192),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mssp_isolation_drill_runs_tenant ON mssp_isolation_drill_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_mssp_isolation_drill_runs_created ON mssp_isolation_drill_runs (created_at);

CREATE TABLE IF NOT EXISTS eu_reference_acceptance_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    role_cue VARCHAR(32) NOT NULL,
    pass BOOLEAN NOT NULL DEFAULT FALSE,
    gate_pass BOOLEAN NOT NULL DEFAULT FALSE,
    path_completion_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    hashed_bindings INT NOT NULL DEFAULT 0,
    air_gap_freshness_status VARCHAR(16),
    isolation_pass BOOLEAN NOT NULL DEFAULT FALSE,
    detail_json VARCHAR(8192),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_ref_acceptance_runs_tenant ON eu_reference_acceptance_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_ref_acceptance_runs_created ON eu_reference_acceptance_runs (created_at);
