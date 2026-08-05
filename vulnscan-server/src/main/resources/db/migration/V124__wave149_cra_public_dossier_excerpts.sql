-- Wave 149: CRA public dossier section excerpts lite
-- (not full public Annex VII CMS / not notified-body portal)

CREATE TABLE IF NOT EXISTS cra_public_dossier_excerpts (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128) NOT NULL,
    dossier_remote_id VARCHAR(128),
    section_code VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'MISSING',
    excerpt_json VARCHAR(8192),
    published BOOLEAN NOT NULL DEFAULT FALSE,
    published_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_public_dossier_excerpts_tenant_product_section
    ON cra_public_dossier_excerpts (tenant_id, product_remote_id, section_code);
CREATE INDEX IF NOT EXISTS idx_cra_public_dossier_excerpts_published
    ON cra_public_dossier_excerpts (published);
CREATE INDEX IF NOT EXISTS idx_cra_public_dossier_excerpts_product
    ON cra_public_dossier_excerpts (product_remote_id);

CREATE TABLE IF NOT EXISTS cra_public_dossier_excerpt_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    published INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_public_dossier_excerpt_sync_runs_tenant
    ON cra_public_dossier_excerpt_sync_runs (tenant_id, created_at);
