-- Phase 8: CISO program — ownership, SLA/playbook columns, waiver codes, EDR depth, asset criticality

ALTER TABLE findings ADD COLUMN IF NOT EXISTS sla_due_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS sla_breached BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS playbook_id VARCHAR(128);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS assignee VARCHAR(255);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS owner_hint VARCHAR(512);

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS owners VARCHAR(1024);

ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS reason_code VARCHAR(64) DEFAULT 'ACCEPTED_RISK';

ALTER TABLE cloud_assets ADD COLUMN IF NOT EXISTS criticality INTEGER NOT NULL DEFAULT 3;

ALTER TABLE edr_alerts ADD COLUMN IF NOT EXISTS tactic VARCHAR(128);
ALTER TABLE edr_alerts ADD COLUMN IF NOT EXISTS technique VARCHAR(128);
ALTER TABLE edr_alerts ADD COLUMN IF NOT EXISTS ioa_name VARCHAR(256);
ALTER TABLE edr_alerts ADD COLUMN IF NOT EXISTS incident_id UUID;

CREATE TABLE IF NOT EXISTS edr_incidents (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    external_id VARCHAR(512),
    title VARCHAR(512) NOT NULL,
    severity VARCHAR(32),
    status VARCHAR(64) DEFAULT 'open',
    hostname VARCHAR(512),
    alert_count INTEGER DEFAULT 0,
    summary TEXT,
    created_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS edr_iocs (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    external_id VARCHAR(512),
    ioc_type VARCHAR(64) NOT NULL,
    ioc_value VARCHAR(1024) NOT NULL,
    action VARCHAR(64),
    severity VARCHAR(32),
    source VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS host_vulns (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    hostname VARCHAR(512) NOT NULL,
    device_id VARCHAR(256),
    cve_id VARCHAR(64) NOT NULL,
    severity VARCHAR(32),
    product VARCHAR(512),
    exploited BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE,
    UNIQUE (provider, hostname, cve_id)
);

CREATE TABLE IF NOT EXISTS edr_policies (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    external_id VARCHAR(512),
    name VARCHAR(512) NOT NULL,
    policy_type VARCHAR(64),
    enabled BOOLEAN DEFAULT TRUE,
    assigned_hosts INTEGER DEFAULT 0,
    settings_json TEXT,
    synced_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_findings_assignee ON findings(assignee);
CREATE INDEX IF NOT EXISTS idx_findings_sla_breached ON findings(sla_breached);
CREATE INDEX IF NOT EXISTS idx_suppressions_reason_code ON suppressions(reason_code);
