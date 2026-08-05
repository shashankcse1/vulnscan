-- Wave 197: per-tenant crypto envelope (AES-256-GCM data keys wrapped by the master KEK)
-- (envelope encryption for export payloads — not eIDAS / not an HSM-backed KMS)

CREATE TABLE IF NOT EXISTS tenant_data_keys (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    key_id VARCHAR(64) NOT NULL,
    wrapped_dek VARCHAR(512) NOT NULL,
    wrap_iv VARCHAR(64) NOT NULL,
    kek_fingerprint VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_data_keys_tenant ON tenant_data_keys (tenant_id);
CREATE INDEX IF NOT EXISTS idx_tenant_data_keys_key_id ON tenant_data_keys (key_id);
CREATE INDEX IF NOT EXISTS idx_tenant_data_keys_created ON tenant_data_keys (created_at);
