-- Wave 106: OpenVEX document catalog sync lite
-- (not full OpenVEX Hub / supply-chain exception SaaS)

CREATE TABLE IF NOT EXISTS openvex_documents (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    author VARCHAR(255),
    role VARCHAR(128),
    document_url VARCHAR(1024),
    statement_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(16384),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_openvex_documents_tenant_remote
    ON openvex_documents (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_openvex_documents_name ON openvex_documents (name);
CREATE INDEX IF NOT EXISTS idx_openvex_documents_app ON openvex_documents (application_id);

CREATE TABLE IF NOT EXISTS openvex_statements (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    document_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    vulnerability VARCHAR(255) NOT NULL,
    status VARCHAR(64) NOT NULL,
    justification VARCHAR(255),
    status_notes VARCHAR(1024),
    product_id VARCHAR(512),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_openvex_statements_tenant_remote
    ON openvex_statements (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_openvex_statements_doc ON openvex_statements (document_id);
CREATE INDEX IF NOT EXISTS idx_openvex_statements_vuln ON openvex_statements (vulnerability);
CREATE INDEX IF NOT EXISTS idx_openvex_statements_status ON openvex_statements (status);

CREATE TABLE IF NOT EXISTS openvex_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_openvex_sync_runs_created ON openvex_sync_runs (created_at);
