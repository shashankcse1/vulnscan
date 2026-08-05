-- Wave 92: Sigstore/SLSA provenance control-plane deepen lite
CREATE TABLE IF NOT EXISTS sigstore_attestation_catalog (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    image_ref VARCHAR(512),
    digest VARCHAR(128),
    predicate_type VARCHAR(255),
    builder_id VARCHAR(512),
    payload_type VARCHAR(128),
    subject_count INT NOT NULL DEFAULT 0,
    attestation_sha256 VARCHAR(128),
    attestation_json VARCHAR(16384) NOT NULL,
    application_id UUID,
    sbom_id UUID,
    last_passed BOOLEAN,
    last_evaluated_at TIMESTAMP,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sigstore_att_tenant_name
    ON sigstore_attestation_catalog (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_sigstore_att_digest ON sigstore_attestation_catalog (digest);
CREATE INDEX IF NOT EXISTS idx_sigstore_att_app ON sigstore_attestation_catalog (application_id);
CREATE INDEX IF NOT EXISTS idx_sigstore_att_source ON sigstore_attestation_catalog (source);

CREATE TABLE IF NOT EXISTS sigstore_verification_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    catalog_id UUID,
    application_id UUID,
    digest VARCHAR(128),
    passed BOOLEAN NOT NULL,
    violation_count INT NOT NULL DEFAULT 0,
    violations_json VARCHAR(8192),
    checks_json VARCHAR(8192),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sigstore_ver_catalog ON sigstore_verification_runs (catalog_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sigstore_ver_app ON sigstore_verification_runs (application_id, created_at);

CREATE TABLE IF NOT EXISTS sigstore_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sigstore_sync_created ON sigstore_sync_runs (created_at);
