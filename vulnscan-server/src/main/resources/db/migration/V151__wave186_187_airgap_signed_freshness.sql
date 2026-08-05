-- Wave 186/187: Signed air-gap catalog bundles + freshness SLA columns
-- (not physical appliance / not commercial air-gap sync SaaS)

ALTER TABLE airgap_domain_states ADD COLUMN IF NOT EXISTS last_verified_at TIMESTAMP;
ALTER TABLE airgap_domain_states ADD COLUMN IF NOT EXISTS max_age_days INT NOT NULL DEFAULT 7;
ALTER TABLE airgap_domain_states ADD COLUMN IF NOT EXISTS freshness_status VARCHAR(16);

CREATE TABLE IF NOT EXISTS airgap_signed_bundles (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    manifest_hash VARCHAR(128) NOT NULL,
    signature VARCHAR(512) NOT NULL,
    algorithm VARCHAR(32) NOT NULL DEFAULT 'ED25519',
    key_id VARCHAR(128) NOT NULL,
    public_key_pem VARCHAR(2048),
    domain_count INT NOT NULL DEFAULT 0,
    manifest_json VARCHAR(65536),
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_airgap_signed_bundles_tenant ON airgap_signed_bundles (tenant_id);
CREATE INDEX IF NOT EXISTS idx_airgap_signed_bundles_hash ON airgap_signed_bundles (manifest_hash);
CREATE INDEX IF NOT EXISTS idx_airgap_signed_bundles_created ON airgap_signed_bundles (created_at);

CREATE TABLE IF NOT EXISTS airgap_signed_bundle_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    succeeded INT NOT NULL DEFAULT 0,
    failed INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_airgap_signed_bundle_sync_runs_created ON airgap_signed_bundle_sync_runs (created_at);
