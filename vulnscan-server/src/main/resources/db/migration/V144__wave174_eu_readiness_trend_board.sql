-- Wave 174: EU readiness historical trend board lite
-- (not BI SaaS / not GRC analytics product)

CREATE TABLE IF NOT EXISTS eu_readiness_trend_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    snapshot_count INT NOT NULL DEFAULT 0,
    grade_series_json VARCHAR(4096),
    score_series_json VARCHAR(4096),
    module_gap_series_json VARCHAR(8192),
    detail_json VARCHAR(16384),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_readiness_trend_snapshots_tenant ON eu_readiness_trend_snapshots (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_readiness_trend_snapshots_created ON eu_readiness_trend_snapshots (created_at);
