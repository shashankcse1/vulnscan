-- Wave 140: Continuous EU compliance detect lite
-- (not GRC automation SaaS / not continuous control monitoring product parity)

CREATE TABLE IF NOT EXISTS eu_compliance_detect_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    modules_touched VARCHAR(512),
    snapshot_id UUID,
    score_percent DOUBLE PRECISION,
    grade VARCHAR(2),
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_detect_runs_tenant ON eu_compliance_detect_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_detect_runs_created ON eu_compliance_detect_runs (created_at);
