-- Wave 147: CRA support-period expiry watch lite
-- (not full lifecycle PLM SaaS / not manufacturer ERP)

CREATE TABLE IF NOT EXISTS cra_support_watches (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    product_name VARCHAR(255) NOT NULL,
    support_period_end TIMESTAMP,
    watch_status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
    severity VARCHAR(16) NOT NULL,
    days_remaining INT,
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    acked_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_cra_support_watches_tenant ON cra_support_watches (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cra_support_watches_status ON cra_support_watches (watch_status);
CREATE INDEX IF NOT EXISTS idx_cra_support_watches_product ON cra_support_watches (product_remote_id);
CREATE INDEX IF NOT EXISTS idx_cra_support_watches_created ON cra_support_watches (created_at);

CREATE TABLE IF NOT EXISTS cra_support_watch_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    watches_created INT NOT NULL DEFAULT 0,
    watches_evaluated INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_support_watch_sync_runs_created ON cra_support_watch_sync_runs (created_at);
