-- Wave 141: CRA Annex VII technical documentation dossier lite
-- (not notified-body certification SaaS / not full Annex VII CMS)

CREATE TABLE IF NOT EXISTS cra_dossiers (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128),
    product_id UUID,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    section_count INT NOT NULL DEFAULT 0,
    completeness_percent INT NOT NULL DEFAULT 0,
    summary_json VARCHAR(4096),
    export_json VARCHAR(16384),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    generated_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_dossiers_tenant_product
    ON cra_dossiers (tenant_id, product_id);
CREATE INDEX IF NOT EXISTS idx_cra_dossiers_status ON cra_dossiers (status);
CREATE INDEX IF NOT EXISTS idx_cra_dossiers_product ON cra_dossiers (product_id);

CREATE TABLE IF NOT EXISTS cra_dossier_sections (
    id UUID PRIMARY KEY,
    dossier_id UUID,
    code VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'MISSING',
    evidence_cue VARCHAR(512),
    detail_json VARCHAR(4096),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_dossier_sections_dossier ON cra_dossier_sections (dossier_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cra_dossier_sections_dossier_code
    ON cra_dossier_sections (dossier_id, code);

CREATE TABLE IF NOT EXISTS cra_dossier_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    generated INT NOT NULL DEFAULT 0,
    pulled INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_dossier_sync_runs_created ON cra_dossier_sync_runs (created_at);
