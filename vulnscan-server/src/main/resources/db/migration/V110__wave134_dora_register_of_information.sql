-- Wave 134: DORA Register of Information (RoI) lite
-- (not ESMA/ECB supervisory filing SaaS / not full GRC / not complete DORA RTS spreadsheet product)

CREATE TABLE IF NOT EXISTS dora_roi_entries (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    provider_name VARCHAR(255) NOT NULL,
    service_name VARCHAR(255) NOT NULL,
    function_type VARCHAR(32) NOT NULL,
    ict_service_type VARCHAR(32) NOT NULL,
    data_location VARCHAR(128),
    contract_end TIMESTAMP,
    exit_plan_present BOOLEAN NOT NULL DEFAULT FALSE,
    substitutability VARCHAR(32) NOT NULL,
    risk_rating VARCHAR(32) NOT NULL,
    application_id UUID,
    mssp_customer_id UUID,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    notes VARCHAR(1024),
    raw_json VARCHAR(4096),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dora_roi_entries_tenant_remote
    ON dora_roi_entries (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_dora_roi_entries_status ON dora_roi_entries (status);
CREATE INDEX IF NOT EXISTS idx_dora_roi_entries_function ON dora_roi_entries (function_type);
CREATE INDEX IF NOT EXISTS idx_dora_roi_entries_risk ON dora_roi_entries (risk_rating);
CREATE INDEX IF NOT EXISTS idx_dora_roi_entries_app ON dora_roi_entries (application_id);
CREATE INDEX IF NOT EXISTS idx_dora_roi_entries_mssp ON dora_roi_entries (mssp_customer_id);

CREATE TABLE IF NOT EXISTS dora_roi_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    entry_count INT NOT NULL DEFAULT 0,
    export_json VARCHAR(32768),
    generated_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'GENERATED',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dora_roi_packs_status ON dora_roi_packs (status);
CREATE INDEX IF NOT EXISTS idx_dora_roi_packs_generated ON dora_roi_packs (generated_at);

CREATE TABLE IF NOT EXISTS dora_roi_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    evaluated INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dora_roi_sync_runs_created ON dora_roi_sync_runs (created_at);
