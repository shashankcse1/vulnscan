-- Wave 152: DORA RoI supervisory export pack deepen lite
-- (not ESMA/ECB live filing SaaS / not full RTS spreadsheet product)

CREATE TABLE IF NOT EXISTS dora_supervisory_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    pack_type VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    authority_name VARCHAR(255),
    member_state VARCHAR(8),
    payload_json VARCHAR(16384),
    summary_json VARCHAR(4096),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    exported_at TIMESTAMP,
    delivered_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dora_supervisory_packs_tenant_remote
    ON dora_supervisory_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_packs_status ON dora_supervisory_packs (status);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_packs_type ON dora_supervisory_packs (pack_type);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_packs_member_state ON dora_supervisory_packs (member_state);

CREATE TABLE IF NOT EXISTS dora_supervisory_pack_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    generated INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_pack_sync_runs_created
    ON dora_supervisory_pack_sync_runs (created_at);
