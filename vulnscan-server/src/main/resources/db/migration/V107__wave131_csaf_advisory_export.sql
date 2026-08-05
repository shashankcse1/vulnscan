-- Wave 131: CSAF 2.0 advisory export lite for CRA Art.10
-- (not ENISA EVD submission SaaS / not full CSAF provider network / not Transparenz clone)

CREATE TABLE IF NOT EXISTS csaf_advisories (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    tracking_id VARCHAR(128) NOT NULL,
    title VARCHAR(512) NOT NULL,
    category VARCHAR(32) NOT NULL,
    product_id UUID,
    severity VARCHAR(32),
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    document_json VARCHAR(65536),
    cve_count INT NOT NULL DEFAULT 0,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    published_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_csaf_advisories_tenant_remote
    ON csaf_advisories (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_csaf_advisories_status ON csaf_advisories (status);
CREATE INDEX IF NOT EXISTS idx_csaf_advisories_category ON csaf_advisories (category);
CREATE INDEX IF NOT EXISTS idx_csaf_advisories_product ON csaf_advisories (product_id);
CREATE INDEX IF NOT EXISTS idx_csaf_advisories_tracking ON csaf_advisories (tracking_id);

CREATE TABLE IF NOT EXISTS csaf_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_csaf_sync_runs_created ON csaf_sync_runs (created_at);
