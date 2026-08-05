-- Wave 87: ServiceNow field catalog lite (discover/bind; thin maps via jira_field_maps.provider=servicenow)
CREATE TABLE IF NOT EXISTS servicenow_field_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    field_name VARCHAR(128) NOT NULL,
    name VARCHAR(256) NOT NULL,
    table_name VARCHAR(64) NOT NULL DEFAULT 'incident',
    field_type VARCHAR(64),
    custom BOOLEAN NOT NULL DEFAULT FALSE,
    system_key VARCHAR(64),
    schema_json VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_snow_field_catalog_tenant_table_field
    ON servicenow_field_catalog (tenant_id, table_name, field_name);
CREATE INDEX IF NOT EXISTS idx_snow_field_catalog_name ON servicenow_field_catalog (name);
CREATE INDEX IF NOT EXISTS idx_snow_field_catalog_custom ON servicenow_field_catalog (custom);
CREATE INDEX IF NOT EXISTS idx_snow_field_catalog_table ON servicenow_field_catalog (table_name);
