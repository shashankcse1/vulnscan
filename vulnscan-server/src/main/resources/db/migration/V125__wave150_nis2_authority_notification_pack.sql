-- Wave 150: NIS2 competent-authority notification pack lite
-- (not national CSIRT portal SaaS / not live ENISA/CSIRT filing / not ServiceNow SecOps)

CREATE TABLE IF NOT EXISTS nis2_authority_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    incident_id UUID,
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_nis2_authority_packs_tenant_remote
    ON nis2_authority_packs (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_nis2_authority_packs_incident ON nis2_authority_packs (incident_id);
CREATE INDEX IF NOT EXISTS idx_nis2_authority_packs_status ON nis2_authority_packs (status);
CREATE INDEX IF NOT EXISTS idx_nis2_authority_packs_type ON nis2_authority_packs (pack_type);
CREATE INDEX IF NOT EXISTS idx_nis2_authority_packs_member_state ON nis2_authority_packs (member_state);

CREATE TABLE IF NOT EXISTS nis2_authority_pack_sync_runs (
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
CREATE INDEX IF NOT EXISTS idx_nis2_authority_pack_sync_runs_created
    ON nis2_authority_pack_sync_runs (created_at);
