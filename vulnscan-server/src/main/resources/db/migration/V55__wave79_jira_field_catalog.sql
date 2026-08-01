-- Wave 79: Jira field catalog + attachment depth lite
CREATE TABLE IF NOT EXISTS jira_field_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    jira_field_id VARCHAR(64) NOT NULL,
    name VARCHAR(256) NOT NULL,
    field_type VARCHAR(64),
    custom BOOLEAN NOT NULL DEFAULT FALSE,
    system_key VARCHAR(64),
    schema_json VARCHAR(2048),
    project_key VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_jira_field_catalog_tenant_field
    ON jira_field_catalog (tenant_id, jira_field_id);
CREATE INDEX IF NOT EXISTS idx_jira_field_catalog_name ON jira_field_catalog (name);
CREATE INDEX IF NOT EXISTS idx_jira_field_catalog_custom ON jira_field_catalog (custom);

ALTER TABLE jira_field_maps ADD COLUMN IF NOT EXISTS catalog_field_id UUID;

ALTER TABLE ticket_attachment_stubs ADD COLUMN IF NOT EXISTS jira_attachment_id VARCHAR(64);
ALTER TABLE ticket_attachment_stubs ADD COLUMN IF NOT EXISTS download_cue VARCHAR(1024);
ALTER TABLE ticket_attachment_stubs ADD COLUMN IF NOT EXISTS mime_validated BOOLEAN DEFAULT FALSE;
ALTER TABLE ticket_attachment_stubs ADD COLUMN IF NOT EXISTS checksum_sha256 VARCHAR(64);
