-- Waves 204–207: EU leadership proof history, alerts, capsule links
-- (not Gartner MQ / not certification product)

CREATE TABLE IF NOT EXISTS eu_leadership_proof_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    role_cue VARCHAR(32),
    composite_score_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    grade VARCHAR(8),
    path_completion_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    article_coverage_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    air_gap_freshness_percent DOUBLE PRECISION NOT NULL DEFAULT 0,
    air_gap_freshness_status VARCHAR(16),
    mssp_isolation_pass BOOLEAN NOT NULL DEFAULT FALSE,
    gap_count INT NOT NULL DEFAULT 0,
    detail_json VARCHAR(16384),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_proof_snapshots_tenant ON eu_leadership_proof_snapshots (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_proof_snapshots_created ON eu_leadership_proof_snapshots (created_at);

CREATE TABLE IF NOT EXISTS eu_leadership_proof_alerts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    alert_type VARCHAR(32) NOT NULL,
    previous_grade VARCHAR(8),
    current_grade VARCHAR(8),
    previous_score DOUBLE PRECISION,
    current_score DOUBLE PRECISION,
    status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL,
    acked_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_eu_proof_alerts_tenant ON eu_leadership_proof_alerts (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_proof_alerts_status ON eu_leadership_proof_alerts (status);
CREATE INDEX IF NOT EXISTS idx_eu_proof_alerts_created ON eu_leadership_proof_alerts (created_at);

CREATE TABLE IF NOT EXISTS eu_leadership_proof_alert_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    alerts_created INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_proof_alert_sync_runs_created ON eu_leadership_proof_alert_sync_runs (created_at);

CREATE TABLE IF NOT EXISTS eu_leadership_proof_capsule_links (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    snapshot_id UUID,
    capsule_id UUID NOT NULL,
    remote_id VARCHAR(128),
    status VARCHAR(16) NOT NULL DEFAULT 'LINKED',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_proof_capsule_links_tenant ON eu_leadership_proof_capsule_links (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_proof_capsule_links_capsule ON eu_leadership_proof_capsule_links (capsule_id);

CREATE TABLE IF NOT EXISTS eu_leadership_proof_capsule_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    sealed INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_proof_capsule_sync_runs_created ON eu_leadership_proof_capsule_sync_runs (created_at);
