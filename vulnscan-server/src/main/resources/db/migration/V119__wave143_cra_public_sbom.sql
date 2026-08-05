-- Wave 143: CRA Art.20 public product SBOM download lite
-- (not full SBOM exchange network / not Dependency-Track SaaS)

CREATE TABLE IF NOT EXISTS cra_public_sboms (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    format VARCHAR(32) NOT NULL,
    version VARCHAR(64),
    component_count INT NOT NULL DEFAULT 0,
    public_token VARCHAR(64),
    published BOOLEAN NOT NULL DEFAULT FALSE,
    document_json VARCHAR(16384),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    published_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_public_sboms_tenant_product
    ON cra_public_sboms (tenant_id, product_remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_public_sboms_published
    ON cra_public_sboms (published);
CREATE INDEX IF NOT EXISTS idx_cra_public_sboms_product
    ON cra_public_sboms (product_remote_id);

CREATE TABLE IF NOT EXISTS cra_public_sbom_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    published INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_sbom_sync_runs_tenant
    ON cra_public_sbom_sync_runs (tenant_id, created_at);
