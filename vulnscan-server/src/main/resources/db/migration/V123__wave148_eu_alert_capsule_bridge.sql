-- Wave 148: EU grade-alert → evidence capsule seal bridge lite
-- (not SIEM playbook SaaS / not SOAR / not eIDAS)

CREATE TABLE IF NOT EXISTS eu_alert_capsule_links (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    alert_id UUID NOT NULL,
    capsule_id UUID NOT NULL,
    remote_id VARCHAR(128),
    status VARCHAR(16) NOT NULL DEFAULT 'LINKED',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_alert_capsule_links_tenant ON eu_alert_capsule_links (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_alert_capsule_links_alert ON eu_alert_capsule_links (alert_id);
CREATE INDEX IF NOT EXISTS idx_eu_alert_capsule_links_capsule ON eu_alert_capsule_links (capsule_id);
CREATE INDEX IF NOT EXISTS idx_eu_alert_capsule_links_status ON eu_alert_capsule_links (status);
CREATE INDEX IF NOT EXISTS idx_eu_alert_capsule_links_created ON eu_alert_capsule_links (created_at);

CREATE TABLE IF NOT EXISTS eu_alert_capsule_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    links_created INT NOT NULL DEFAULT 0,
    sealed INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_alert_capsule_sync_runs_created ON eu_alert_capsule_sync_runs (created_at);
