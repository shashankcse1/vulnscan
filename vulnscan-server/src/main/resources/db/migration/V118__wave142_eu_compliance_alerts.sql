-- Wave 142: EU compliance grade-drop alerts / digest lite
-- (not PagerDuty enterprise SaaS / not full SIEM alerting product)

CREATE TABLE IF NOT EXISTS eu_compliance_alerts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    alert_type VARCHAR(32) NOT NULL,
    previous_grade VARCHAR(2),
    current_grade VARCHAR(2),
    previous_score DOUBLE PRECISION,
    current_score DOUBLE PRECISION,
    status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_alerts_tenant ON eu_compliance_alerts (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_alerts_status ON eu_compliance_alerts (status);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_alerts_type ON eu_compliance_alerts (alert_type);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_alerts_created ON eu_compliance_alerts (created_at);

CREATE TABLE IF NOT EXISTS eu_compliance_alert_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    alerts_created INT NOT NULL DEFAULT 0,
    alerts_evaluated INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_compliance_alert_sync_runs_created ON eu_compliance_alert_sync_runs (created_at);
