-- Wave 132: MSSP multi-tenant evidence pack export lite
-- (not full MSSP portal SaaS / not encrypted per-tenant SaaS isolation product)

CREATE TABLE IF NOT EXISTS mssp_customers (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    customer_tenant_id UUID NOT NULL,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    tier VARCHAR(32) NOT NULL DEFAULT 'STANDARD',
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    contact_email VARCHAR(255),
    application_id UUID,
    notes VARCHAR(1024),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mssp_customers_tenant_remote
    ON mssp_customers (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_mssp_customers_status ON mssp_customers (status);
CREATE INDEX IF NOT EXISTS idx_mssp_customers_customer_tenant ON mssp_customers (customer_tenant_id);
CREATE INDEX IF NOT EXISTS idx_mssp_customers_app ON mssp_customers (application_id);

CREATE TABLE IF NOT EXISTS mssp_evidence_packs (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL,
    pack_type VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    artifact_count INT NOT NULL DEFAULT 0,
    summary_json VARCHAR(4096),
    export_json VARCHAR(32768),
    generated_at TIMESTAMP,
    expires_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mssp_evidence_packs_customer ON mssp_evidence_packs (customer_id);
CREATE INDEX IF NOT EXISTS idx_mssp_evidence_packs_status ON mssp_evidence_packs (status);
CREATE INDEX IF NOT EXISTS idx_mssp_evidence_packs_type ON mssp_evidence_packs (pack_type);

CREATE TABLE IF NOT EXISTS mssp_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_mssp_sync_runs_created ON mssp_sync_runs (created_at);
