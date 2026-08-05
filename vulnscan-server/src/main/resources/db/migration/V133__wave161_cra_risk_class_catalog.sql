-- Wave 161: CRA product risk-class / CE marking cue catalog lite
-- (not notified-body classification SaaS / not full CRA risk-engine)

CREATE TABLE IF NOT EXISTS cra_risk_classes (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    risk_class VARCHAR(32) NOT NULL DEFAULT 'DEFAULT',
    ce_marking BOOLEAN NOT NULL DEFAULT FALSE,
    intended_use_cue VARCHAR(512),
    standards_json VARCHAR(4096),
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    detail_json VARCHAR(4096),
    source VARCHAR(32) NOT NULL DEFAULT 'SYNC',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_risk_classes_tenant_product
    ON cra_risk_classes (tenant_id, product_remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_risk_classes_status ON cra_risk_classes (status);
CREATE INDEX IF NOT EXISTS idx_cra_risk_classes_risk_class ON cra_risk_classes (risk_class);

CREATE TABLE IF NOT EXISTS cra_risk_class_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    classified INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_risk_class_sync_runs_created ON cra_risk_class_sync_runs (created_at);
