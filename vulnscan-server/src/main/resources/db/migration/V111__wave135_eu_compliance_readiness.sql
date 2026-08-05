-- Wave 135: Unified EU compliance readiness control plane lite
-- (not full GRC suite / not notified-body certification product / not ESMA/ENISA filing SaaS)

CREATE TABLE IF NOT EXISTS eu_compliance_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    score_percent DOUBLE PRECISION NOT NULL,
    grade VARCHAR(2) NOT NULL,
    cra_score DOUBLE PRECISION,
    csaf_score DOUBLE PRECISION,
    cvd_score DOUBLE PRECISION,
    dora_score DOUBLE PRECISION,
    mssp_score DOUBLE PRECISION,
    blind_spot_score DOUBLE PRECISION,
    gaps_json VARCHAR(8192),
    summary_json VARCHAR(16384),
    source VARCHAR(32) NOT NULL DEFAULT 'LIVE',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_snapshots_tenant ON eu_compliance_snapshots (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_snapshots_created ON eu_compliance_snapshots (created_at);

CREATE TABLE IF NOT EXISTS eu_compliance_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    modules_synced INT NOT NULL DEFAULT 0,
    snapshots_created INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_sync_runs_created ON eu_compliance_sync_runs (created_at);
