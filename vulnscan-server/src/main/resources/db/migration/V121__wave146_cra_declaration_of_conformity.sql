-- Wave 146: CRA EU Declaration of Conformity (DoC) lite
-- (not notified-body certification SaaS / not eIDAS qualified signature / not full legal DoC CMS)

CREATE TABLE IF NOT EXISTS cra_docs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128),
    product_remote_id VARCHAR(128),
    product_id UUID,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    manufacturer_name VARCHAR(255),
    product_name VARCHAR(255),
    product_version VARCHAR(64),
    standards_json VARCHAR(4096),
    essential_requirements_json VARCHAR(4096),
    signatory_name VARCHAR(255),
    signatory_role VARCHAR(128),
    place VARCHAR(255),
    signed_at TIMESTAMP,
    document_json VARCHAR(16384),
    summary_json VARCHAR(4096),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_docs_tenant_product
    ON cra_docs (tenant_id, product_id);
CREATE INDEX IF NOT EXISTS idx_cra_docs_status ON cra_docs (status);
CREATE INDEX IF NOT EXISTS idx_cra_docs_product ON cra_docs (product_id);
CREATE INDEX IF NOT EXISTS idx_cra_docs_product_remote ON cra_docs (product_remote_id);

CREATE TABLE IF NOT EXISTS cra_doc_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_doc_sync_runs_created ON cra_doc_sync_runs (created_at);
