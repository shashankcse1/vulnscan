-- Wave 28: Leadership scorecard maturity trends (evaluator readiness — not Gartner MQ claim)
CREATE TABLE IF NOT EXISTS leadership_scorecard_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    captured_at TIMESTAMP NOT NULL,
    composite_score INT NOT NULL DEFAULT 0,
    grade VARCHAR(8),
    dimensions_json CLOB,
    drivers_json CLOB,
    posture_score INT
);

CREATE INDEX IF NOT EXISTS idx_leadership_scorecard_snap_captured
    ON leadership_scorecard_snapshots (captured_at);
CREATE INDEX IF NOT EXISTS idx_leadership_scorecard_snap_tenant
    ON leadership_scorecard_snapshots (tenant_id, captured_at);
