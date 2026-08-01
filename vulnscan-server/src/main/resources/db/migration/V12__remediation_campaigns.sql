CREATE TABLE IF NOT EXISTS remediation_campaigns (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    campaign_key VARCHAR(256) NOT NULL,
    title VARCHAR(512),
    status VARCHAR(64) NOT NULL DEFAULT 'OPEN',
    assignee VARCHAR(256),
    playbook_hint VARCHAR(128),
    finding_ids_json CLOB,
    finding_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_remediation_campaigns_tenant ON remediation_campaigns (tenant_id);
CREATE INDEX IF NOT EXISTS idx_remediation_campaigns_status ON remediation_campaigns (status);
