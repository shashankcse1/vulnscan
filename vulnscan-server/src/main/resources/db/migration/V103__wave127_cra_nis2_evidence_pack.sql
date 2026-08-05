-- Wave 127: EU CRA / NIS2 product-security evidence pack lite
-- (not ENISA submission SaaS / full CRA notified-body product / NIS2 operator GRC suite)

CREATE TABLE IF NOT EXISTS cra_products (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    product_type VARCHAR(32) NOT NULL,
    version VARCHAR(64),
    application_id UUID,
    support_period_end TIMESTAMP,
    manufacturer VARCHAR(255),
    ce_marking BOOLEAN NOT NULL DEFAULT FALSE,
    sbom_required BOOLEAN NOT NULL DEFAULT TRUE,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    description VARCHAR(1024),
    raw_json VARCHAR(4096),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_products_tenant_remote
    ON cra_products (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_products_status ON cra_products (status);
CREATE INDEX IF NOT EXISTS idx_cra_products_app ON cra_products (application_id);

CREATE TABLE IF NOT EXISTS cra_obligations (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_id UUID,
    code VARCHAR(64) NOT NULL,
    framework VARCHAR(32) NOT NULL,
    title VARCHAR(512) NOT NULL,
    sla_hours INT,
    severity VARCHAR(32),
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    evidence_json VARCHAR(2048),
    due_at TIMESTAMP,
    met_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_obligations_tenant_product_code
    ON cra_obligations (tenant_id, product_id, code);
CREATE INDEX IF NOT EXISTS idx_cra_obligations_framework ON cra_obligations (framework);
CREATE INDEX IF NOT EXISTS idx_cra_obligations_status ON cra_obligations (status);
CREATE INDEX IF NOT EXISTS idx_cra_obligations_product ON cra_obligations (product_id);

CREATE TABLE IF NOT EXISTS cra_evidence_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_id UUID,
    pack_type VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    artifact_count INT NOT NULL DEFAULT 0,
    summary_json VARCHAR(4096),
    export_json VARCHAR(16384),
    generated_at TIMESTAMP,
    expires_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_cra_evidence_packs_product ON cra_evidence_packs (product_id);
CREATE INDEX IF NOT EXISTS idx_cra_evidence_packs_status ON cra_evidence_packs (status);

CREATE TABLE IF NOT EXISTS cra_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    pulled INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_sync_runs_created ON cra_sync_runs (created_at);
