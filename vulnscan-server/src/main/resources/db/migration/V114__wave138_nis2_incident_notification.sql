-- Wave 138: NIS2 Art.23 incident notification workflow lite
-- (not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps)

CREATE TABLE IF NOT EXISTS nis2_incidents (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    title VARCHAR(512) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'HIGH',
    status VARCHAR(32) NOT NULL DEFAULT 'DETECTED',
    entity_type VARCHAR(32) NOT NULL DEFAULT 'ESSENTIAL',
    impact_summary VARCHAR(2048),
    early_warning_due_at TIMESTAMP,
    notification_due_at TIMESTAMP,
    final_report_due_at TIMESTAMP,
    early_warning_sent_at TIMESTAMP,
    notification_sent_at TIMESTAMP,
    final_report_sent_at TIMESTAMP,
    related_cvd_case_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_nis2_incidents_tenant_remote
    ON nis2_incidents (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_nis2_incidents_status ON nis2_incidents (status);
CREATE INDEX IF NOT EXISTS idx_nis2_incidents_severity ON nis2_incidents (severity);
CREATE INDEX IF NOT EXISTS idx_nis2_incidents_entity_type ON nis2_incidents (entity_type);
CREATE INDEX IF NOT EXISTS idx_nis2_incidents_created ON nis2_incidents (created_at);
CREATE INDEX IF NOT EXISTS idx_nis2_incidents_cvd ON nis2_incidents (related_cvd_case_id);

CREATE TABLE IF NOT EXISTS nis2_incident_events (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    detail VARCHAR(2048),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nis2_incident_events_incident ON nis2_incident_events (incident_id);
CREATE INDEX IF NOT EXISTS idx_nis2_incident_events_type ON nis2_incident_events (event_type);
CREATE INDEX IF NOT EXISTS idx_nis2_incident_events_created ON nis2_incident_events (created_at);

CREATE TABLE IF NOT EXISTS nis2_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    evaluated INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nis2_sync_runs_created ON nis2_sync_runs (created_at);
