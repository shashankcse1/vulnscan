-- Wave 96: Product Type SSO group → ACL bind lite
-- (not full OIDC IdP / user directory / federation broker / DD authz SaaS)

CREATE TABLE IF NOT EXISTS sso_group_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    group_key VARCHAR(255) NOT NULL,
    display_name VARCHAR(255),
    issuer VARCHAR(512),
    protocol VARCHAR(16) NOT NULL DEFAULT 'OIDC',
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(2048),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sso_group_tenant_key_issuer
    ON sso_group_catalog (tenant_id, group_key, issuer);
CREATE INDEX IF NOT EXISTS idx_sso_group_catalog_key ON sso_group_catalog (group_key);

CREATE TABLE IF NOT EXISTS sso_group_product_type_bindings (
    id UUID PRIMARY KEY,
    product_type_id UUID NOT NULL,
    group_catalog_id UUID NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'VIEWER',
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sso_group_bind_pt_group
    ON sso_group_product_type_bindings (product_type_id, group_catalog_id);
CREATE INDEX IF NOT EXISTS idx_sso_group_bind_pt ON sso_group_product_type_bindings (product_type_id);

CREATE TABLE IF NOT EXISTS sso_group_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    members_applied INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sso_group_sync_runs_created ON sso_group_sync_runs (created_at);
