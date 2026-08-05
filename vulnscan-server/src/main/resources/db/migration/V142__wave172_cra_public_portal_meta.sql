-- Wave 172: CRA public manufacturer portal meta pack lite
-- (not CMS / not notified-body portal)

CREATE TABLE IF NOT EXISTS cra_public_portal_configs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    org_name VARCHAR(255) NOT NULL,
    disclosure_email VARCHAR(255),
    disclosure_url VARCHAR(1024),
    public_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    summary_json VARCHAR(8192),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_public_portal_configs_tenant
    ON cra_public_portal_configs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cra_public_portal_configs_public
    ON cra_public_portal_configs (public_enabled);
CREATE INDEX IF NOT EXISTS idx_cra_public_portal_configs_updated
    ON cra_public_portal_configs (updated_at);

CREATE TABLE IF NOT EXISTS cra_public_portal_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    products INT NOT NULL DEFAULT 0,
    published_sboms INT NOT NULL DEFAULT 0,
    published_docs INT NOT NULL DEFAULT 0,
    published_risk_classes INT NOT NULL DEFAULT 0,
    published_advisories INT NOT NULL DEFAULT 0,
    dossier_excerpts INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_portal_sync_runs_created
    ON cra_public_portal_sync_runs (created_at);
