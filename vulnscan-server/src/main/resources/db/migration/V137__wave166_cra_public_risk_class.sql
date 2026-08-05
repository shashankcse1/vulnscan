-- Wave 166: CRA public risk-class transparency lite
-- (not notified-body portal / not classification SaaS)

CREATE TABLE IF NOT EXISTS cra_public_risk_classes (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    risk_class VARCHAR(32) NOT NULL DEFAULT 'DEFAULT',
    ce_marking BOOLEAN NOT NULL DEFAULT FALSE,
    intended_use_cue VARCHAR(512),
    published BOOLEAN NOT NULL DEFAULT FALSE,
    public_token VARCHAR(32),
    source VARCHAR(32) NOT NULL DEFAULT 'SYNC',
    published_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_public_risk_classes_tenant_product
    ON cra_public_risk_classes (tenant_id, product_remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_public_risk_classes_published
    ON cra_public_risk_classes (published);
CREATE INDEX IF NOT EXISTS idx_cra_public_risk_classes_risk_class
    ON cra_public_risk_classes (risk_class);

CREATE TABLE IF NOT EXISTS cra_public_risk_class_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    published INT NOT NULL DEFAULT 0,
    upserted INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_risk_class_sync_runs_created
    ON cra_public_risk_class_sync_runs (created_at);
