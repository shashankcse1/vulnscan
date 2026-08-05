-- Wave 130: Firmware / supplier SBOM merge + evidence lite
-- (not Finite State / Binarly binary analysis SaaS / not full FDA 524B product)

CREATE TABLE IF NOT EXISTS firmware_sboms (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    device_model VARCHAR(128),
    version VARCHAR(64),
    format VARCHAR(32) NOT NULL,
    application_id UUID,
    cra_product_id UUID,
    component_count INT NOT NULL DEFAULT 0,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_firmware_sboms_tenant_remote
    ON firmware_sboms (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_firmware_sboms_device_model ON firmware_sboms (device_model);
CREATE INDEX IF NOT EXISTS idx_firmware_sboms_app ON firmware_sboms (application_id);
CREATE INDEX IF NOT EXISTS idx_firmware_sboms_cra ON firmware_sboms (cra_product_id);

CREATE TABLE IF NOT EXISTS supplier_sboms (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    supplier_name VARCHAR(255) NOT NULL,
    product_name VARCHAR(255) NOT NULL,
    version VARCHAR(64),
    format VARCHAR(32) NOT NULL,
    component_count INT NOT NULL DEFAULT 0,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_supplier_sboms_tenant_remote
    ON supplier_sboms (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_supplier_sboms_supplier ON supplier_sboms (supplier_name);

CREATE TABLE IF NOT EXISTS firmware_sbom_merges (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    firmware_sbom_id UUID NOT NULL,
    supplier_sbom_id UUID,
    merge_status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    overlap_count INT NOT NULL DEFAULT 0,
    added_count INT NOT NULL DEFAULT 0,
    conflict_count INT NOT NULL DEFAULT 0,
    result_json VARCHAR(16384),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_firmware_sbom_merges_firmware ON firmware_sbom_merges (firmware_sbom_id);
CREATE INDEX IF NOT EXISTS idx_firmware_sbom_merges_supplier ON firmware_sbom_merges (supplier_sbom_id);
CREATE INDEX IF NOT EXISTS idx_firmware_sbom_merges_status ON firmware_sbom_merges (merge_status);

CREATE TABLE IF NOT EXISTS firmware_sbom_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    merged INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_firmware_sbom_sync_runs_created ON firmware_sbom_sync_runs (created_at);
