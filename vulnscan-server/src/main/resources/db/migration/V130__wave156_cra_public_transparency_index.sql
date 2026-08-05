-- Wave 156: CRA public DoC + SBOM combined transparency index lite
-- (not notified-body portal / not ENISA registry SaaS / not full corporate CMS)

CREATE TABLE IF NOT EXISTS cra_public_transparency_index (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    product_name VARCHAR(255),
    product_version VARCHAR(64),
    product_status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    sbom_published BOOLEAN NOT NULL DEFAULT FALSE,
    doc_published BOOLEAN NOT NULL DEFAULT FALSE,
    dossier_excerpt_count INT NOT NULL DEFAULT 0,
    transparency_score INT NOT NULL DEFAULT 0,
    source VARCHAR(32) NOT NULL DEFAULT 'SYNC',
    indexed_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_public_transparency_index_tenant_product
    ON cra_public_transparency_index (tenant_id, product_remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_public_transparency_index_status
    ON cra_public_transparency_index (product_status);
CREATE INDEX IF NOT EXISTS idx_cra_public_transparency_index_score
    ON cra_public_transparency_index (transparency_score);

CREATE TABLE IF NOT EXISTS cra_public_transparency_index_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    indexed INT NOT NULL DEFAULT 0,
    published_sboms INT NOT NULL DEFAULT 0,
    published_docs INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_transparency_index_sync_runs_created
    ON cra_public_transparency_index_sync_runs (created_at);
