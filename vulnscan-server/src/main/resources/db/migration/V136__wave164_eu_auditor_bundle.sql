-- Wave 164: Unified EU auditor sneakernet bundle lite
-- (not GRC export SaaS / not eDelivery / not Stella Ops clone)

CREATE TABLE IF NOT EXISTS eu_auditor_bundles (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT',
    payload_json VARCHAR(16384),
    summary_json VARCHAR(4096),
    source VARCHAR(32) NOT NULL DEFAULT 'SYNC',
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundles_tenant ON eu_auditor_bundles (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundles_status ON eu_auditor_bundles (status);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundles_created ON eu_auditor_bundles (created_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_eu_auditor_bundles_tenant_remote
    ON eu_auditor_bundles (tenant_id, remote_id);

CREATE TABLE IF NOT EXISTS eu_auditor_bundle_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    bundles_created INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundle_sync_runs_created ON eu_auditor_bundle_sync_runs (created_at);
