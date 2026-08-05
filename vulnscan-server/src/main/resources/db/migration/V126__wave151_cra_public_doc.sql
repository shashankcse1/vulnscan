-- Wave 151: CRA public Declaration of Conformity (DoC) download lite
-- (not notified-body portal / not eIDAS / not legal filing SaaS)

CREATE TABLE IF NOT EXISTS cra_public_docs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    doc_id UUID,
    remote_id VARCHAR(128),
    published BOOLEAN NOT NULL DEFAULT FALSE,
    document_json VARCHAR(16384),
    manufacturer_name VARCHAR(255),
    product_name VARCHAR(255),
    product_version VARCHAR(64),
    signed_at TIMESTAMP,
    public_token VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    published_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_public_docs_tenant_product
    ON cra_public_docs (tenant_id, product_remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_public_docs_published
    ON cra_public_docs (published);
CREATE INDEX IF NOT EXISTS idx_cra_public_docs_product
    ON cra_public_docs (product_remote_id);

CREATE TABLE IF NOT EXISTS cra_public_doc_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_cra_public_doc_sync_runs_tenant
    ON cra_public_doc_sync_runs (tenant_id, created_at);
