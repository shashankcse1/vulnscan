-- Wave 18: ASM exposure history snapshots (delta warehouse lite)
CREATE TABLE IF NOT EXISTS asm_exposure_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    asset_id UUID,
    asset_name VARCHAR(512),
    asset_type VARCHAR(128),
    provider VARCHAR(64),
    public_exposure BOOLEAN NOT NULL DEFAULT FALSE,
    risk_score INT NOT NULL DEFAULT 0,
    open_ports_json CLOB,
    captured_at TIMESTAMP NOT NULL,
    batch_id UUID
);

CREATE INDEX IF NOT EXISTS idx_asm_snap_captured ON asm_exposure_snapshots (captured_at);
CREATE INDEX IF NOT EXISTS idx_asm_snap_tenant ON asm_exposure_snapshots (tenant_id, captured_at);
CREATE INDEX IF NOT EXISTS idx_asm_snap_batch ON asm_exposure_snapshots (batch_id);
