-- Wave 137: Signed auditor evidence capsules lite
-- (not eIDAS qualified signature SaaS / not full Notary/TSA product / not Stella Ops clone)

CREATE TABLE IF NOT EXISTS evidence_signing_keys (
    id UUID PRIMARY KEY,
    key_id VARCHAR(128) NOT NULL,
    alg VARCHAR(32) NOT NULL,
    public_key_pem VARCHAR(2048),
    secret_fingerprint VARCHAR(64),
    key_material VARCHAR(4096),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_signing_keys_key_id
    ON evidence_signing_keys (key_id);
CREATE INDEX IF NOT EXISTS idx_evidence_signing_keys_active ON evidence_signing_keys (active);

CREATE TABLE IF NOT EXISTS evidence_capsules (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128),
    capsule_type VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    payload_hash VARCHAR(64) NOT NULL,
    signature_alg VARCHAR(32) NOT NULL,
    signature_base64 VARCHAR(512) NOT NULL,
    public_key_id VARCHAR(128) NOT NULL,
    payload_json VARCHAR(16384),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    sealed_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_capsules_tenant_remote
    ON evidence_capsules (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_evidence_capsules_type ON evidence_capsules (capsule_type);
CREATE INDEX IF NOT EXISTS idx_evidence_capsules_status ON evidence_capsules (status);

CREATE TABLE IF NOT EXISTS evidence_capsule_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    sealed INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_capsule_sync_runs_created
    ON evidence_capsule_sync_runs (created_at);
