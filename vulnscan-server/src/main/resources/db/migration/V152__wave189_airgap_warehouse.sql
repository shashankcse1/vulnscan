-- Wave 189: Air-gap signed bundle warehouse lite
-- (local filesystem warehouse — not cloud blob SaaS)

CREATE TABLE IF NOT EXISTS airgap_warehouse_entries (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    path VARCHAR(1024) NOT NULL,
    manifest_hash VARCHAR(128) NOT NULL,
    signature VARCHAR(512),
    domain_count INT NOT NULL DEFAULT 0,
    active BOOLEAN NOT NULL DEFAULT FALSE,
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_airgap_warehouse_entries_tenant ON airgap_warehouse_entries (tenant_id);
CREATE INDEX IF NOT EXISTS idx_airgap_warehouse_entries_hash ON airgap_warehouse_entries (manifest_hash);
CREATE INDEX IF NOT EXISTS idx_airgap_warehouse_entries_active ON airgap_warehouse_entries (active);
CREATE INDEX IF NOT EXISTS idx_airgap_warehouse_entries_created ON airgap_warehouse_entries (created_at);
