-- Wave 11: campaign ticket linkage (DefectDojo engagement→Jira style)
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS ticket_key VARCHAR(128);
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS ticket_url VARCHAR(1024);
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS ticket_provider VARCHAR(64);

-- Wave 13: compliance pack snapshot history for drift deltas
CREATE TABLE IF NOT EXISTS compliance_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id VARCHAR(128) NOT NULL,
    pack_name VARCHAR(256),
    pass_count INT NOT NULL DEFAULT 0,
    fail_count INT NOT NULL DEFAULT 0,
    score INT NOT NULL DEFAULT 0,
    captured_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_compliance_snapshots_pack ON compliance_snapshots (pack_id, captured_at);
CREATE INDEX IF NOT EXISTS idx_compliance_snapshots_tenant ON compliance_snapshots (tenant_id);
