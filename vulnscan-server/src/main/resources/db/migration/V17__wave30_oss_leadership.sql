-- Wave 30: OSS leadership — API token CRUD, DT portfolio links, DD engagement lite
CREATE TABLE IF NOT EXISTS api_tokens (
    id UUID PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    token_prefix VARCHAR(16) NOT NULL,
    token_hash VARCHAR(128) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'ANALYST',
    tenant_id UUID,
    expires_at TIMESTAMP,
    last_used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    revoked_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_prefix ON api_tokens (token_prefix);
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens (token_hash);
CREATE INDEX IF NOT EXISTS idx_api_tokens_tenant ON api_tokens (tenant_id);

ALTER TABLE applications ADD COLUMN IF NOT EXISTS tenant_id UUID;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS criticality INT DEFAULT 3;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS tags VARCHAR(512);

ALTER TABLE sboms ADD COLUMN IF NOT EXISTS application_id UUID;
CREATE INDEX IF NOT EXISTS idx_sboms_application ON sboms (application_id);

ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS application_id UUID;
CREATE INDEX IF NOT EXISTS idx_remediation_campaigns_app ON remediation_campaigns (application_id);
