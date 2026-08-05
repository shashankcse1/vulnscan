-- Wave 139: CRA Art.13/14 public transparency endpoints lite
-- (not notified-body portal / not ENISA public registry SaaS / not full corporate website CMS)

CREATE TABLE IF NOT EXISTS cra_transparency_configs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    org_name VARCHAR(255) NOT NULL,
    disclosure_email VARCHAR(255),
    disclosure_url VARCHAR(1024),
    support_policy_url VARCHAR(1024),
    public_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_transparency_configs_tenant
    ON cra_transparency_configs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cra_transparency_configs_public
    ON cra_transparency_configs (public_enabled);
CREATE INDEX IF NOT EXISTS idx_cra_transparency_configs_updated
    ON cra_transparency_configs (updated_at);
