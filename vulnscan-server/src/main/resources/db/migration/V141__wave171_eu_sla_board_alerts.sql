-- Wave 171: EU SLA board → alerts/digest bridge lite
-- (not PagerDuty SaaS / not SIEM)

CREATE TABLE IF NOT EXISTS eu_sla_board_alerts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    alert_type VARCHAR(32) NOT NULL,
    previous_open_total INT,
    current_open_total INT,
    status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL,
    acked_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_alerts_tenant ON eu_sla_board_alerts (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_alerts_status ON eu_sla_board_alerts (status);
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_alerts_type ON eu_sla_board_alerts (alert_type);
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_alerts_created ON eu_sla_board_alerts (created_at);

CREATE TABLE IF NOT EXISTS eu_sla_board_alert_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_alert_sync_runs_created ON eu_sla_board_alert_sync_runs (created_at);
