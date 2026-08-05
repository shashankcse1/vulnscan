-- Wave 89: ASM warehouse deepen lite (catalog + retention policy over exposure snapshots)
CREATE TABLE IF NOT EXISTS asm_warehouse_assets (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    asset_id UUID,
    asset_name VARCHAR(512) NOT NULL,
    asset_type VARCHAR(128),
    provider VARCHAR(64),
    tags_json VARCHAR(2048),
    public_exposure BOOLEAN NOT NULL DEFAULT FALSE,
    risk_score INT NOT NULL DEFAULT 0,
    open_ports_json VARCHAR(4096),
    last_batch_id UUID,
    last_seen_at TIMESTAMP NOT NULL,
    source VARCHAR(32) NOT NULL DEFAULT 'DERIVED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_asm_wh_asset_tenant
    ON asm_warehouse_assets (tenant_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_asm_wh_name ON asm_warehouse_assets (asset_name);
CREATE INDEX IF NOT EXISTS idx_asm_wh_provider ON asm_warehouse_assets (provider);
CREATE INDEX IF NOT EXISTS idx_asm_wh_public ON asm_warehouse_assets (public_exposure);
CREATE INDEX IF NOT EXISTS idx_asm_wh_risk ON asm_warehouse_assets (risk_score);

CREATE TABLE IF NOT EXISTS asm_retention_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    retention_days INT NOT NULL DEFAULT 365,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_executed_at TIMESTAMP,
    last_deleted INT NOT NULL DEFAULT 0,
    updated_by VARCHAR(255),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_asm_retention_tenant ON asm_retention_policies (tenant_id);
