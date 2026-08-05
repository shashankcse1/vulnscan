-- Wave 154: MSSP per-customer EU compliance scorecard lite
-- (not full MSSP portal SaaS / not encrypted multi-tenant isolation product)

CREATE TABLE IF NOT EXISTS mssp_eu_scorecards (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    customer_id UUID NOT NULL,
    customer_remote_id VARCHAR(128) NOT NULL,
    score_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    grade VARCHAR(8) NOT NULL DEFAULT 'F',
    modules_json VARCHAR(8192),
    gaps_json VARCHAR(4096),
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    generated_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_mssp_eu_scorecards_tenant ON mssp_eu_scorecards (tenant_id);
CREATE INDEX IF NOT EXISTS idx_mssp_eu_scorecards_customer ON mssp_eu_scorecards (customer_id);
CREATE INDEX IF NOT EXISTS idx_mssp_eu_scorecards_status ON mssp_eu_scorecards (status);
CREATE INDEX IF NOT EXISTS idx_mssp_eu_scorecards_generated ON mssp_eu_scorecards (generated_at);

CREATE TABLE IF NOT EXISTS mssp_eu_scorecard_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    generated INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mssp_eu_scorecard_sync_runs_created ON mssp_eu_scorecard_sync_runs (created_at);
