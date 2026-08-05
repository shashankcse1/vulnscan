-- Wave 140: CSAF public advisory index deepen lite
-- (not ENISA EVD / not full CSAF provider network)

CREATE TABLE IF NOT EXISTS csaf_public_advisories (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    product_remote_id VARCHAR(128),
    advisory_id VARCHAR(128) NOT NULL,
    remote_id VARCHAR(128) NOT NULL,
    title VARCHAR(512) NOT NULL,
    severity_cue VARCHAR(32),
    published BOOLEAN NOT NULL DEFAULT FALSE,
    document_json VARCHAR(8192),
    source VARCHAR(32) NOT NULL DEFAULT 'SYNC',
    published_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_csaf_public_advisories_tenant_remote
    ON csaf_public_advisories (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_csaf_public_advisories_published ON csaf_public_advisories (published);
CREATE INDEX IF NOT EXISTS idx_csaf_public_advisories_advisory ON csaf_public_advisories (advisory_id);

CREATE TABLE IF NOT EXISTS csaf_public_advisory_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    published INT NOT NULL DEFAULT 0,
    upserted INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_csaf_public_advisory_sync_runs_created ON csaf_public_advisory_sync_runs (created_at);
