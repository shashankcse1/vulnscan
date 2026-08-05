-- Wave 178: CRA public portal → readiness trend public cues lite
-- (not public dashboard SaaS / not Grafana)

CREATE TABLE IF NOT EXISTS cra_public_portal_trend_cues (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    trend_direction VARCHAR(16),
    score_delta DOUBLE PRECISION,
    sparkline_points_json VARCHAR(8192),
    detail_json VARCHAR(4096),
    source VARCHAR(32) NOT NULL DEFAULT 'SYNC',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_portal_trend_cues_tenant ON cra_public_portal_trend_cues (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cra_public_portal_trend_cues_created ON cra_public_portal_trend_cues (created_at);

CREATE TABLE IF NOT EXISTS cra_public_portal_trend_cue_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    cues_created INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_portal_trend_cue_sync_runs_created ON cra_public_portal_trend_cue_sync_runs (created_at);
