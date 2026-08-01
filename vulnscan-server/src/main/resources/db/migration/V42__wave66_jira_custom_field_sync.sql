-- Wave 66: Jira custom-field sync lite (map CRUD + sync state + attachment stub)
CREATE TABLE IF NOT EXISTS jira_field_maps (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'jira',
    source_path VARCHAR(128) NOT NULL,
    jira_field_id VARCHAR(64) NOT NULL,
    value_transform VARCHAR(64),
    direction VARCHAR(32) NOT NULL DEFAULT 'BOTH',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255)
);

CREATE INDEX IF NOT EXISTS idx_jira_field_maps_tenant ON jira_field_maps (tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_jira_field_maps_tenant_src_field
    ON jira_field_maps (tenant_id, source_path, jira_field_id);

CREATE TABLE IF NOT EXISTS jira_field_sync_state (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    ticket_key VARCHAR(128) NOT NULL,
    field_map_id UUID NOT NULL,
    last_outbound_value VARCHAR(1024),
    last_inbound_value VARCHAR(1024),
    last_synced_at TIMESTAMP,
    last_status VARCHAR(64),
    last_error VARCHAR(512)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_jira_field_sync_ticket_map
    ON jira_field_sync_state (ticket_key, field_map_id);
CREATE INDEX IF NOT EXISTS idx_jira_field_sync_ticket ON jira_field_sync_state (ticket_key);

CREATE TABLE IF NOT EXISTS ticket_attachment_stubs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    ticket_key VARCHAR(128) NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'jira',
    filename VARCHAR(512) NOT NULL,
    content_type VARCHAR(128),
    size_bytes BIGINT,
    storage_ref VARCHAR(1024),
    mode VARCHAR(32) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE INDEX IF NOT EXISTS idx_ticket_attach_key ON ticket_attachment_stubs (ticket_key);
