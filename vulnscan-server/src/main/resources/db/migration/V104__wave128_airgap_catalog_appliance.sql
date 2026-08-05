-- Wave 128: Air-gap catalog appliance control plane + blind-spot domain state
-- (not physical hardware appliance / not commercial air-gap sync SaaS)

CREATE TABLE IF NOT EXISTS airgap_bundle_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    domains_json VARCHAR(4096),
    succeeded INT NOT NULL DEFAULT 0,
    failed INT NOT NULL DEFAULT 0,
    detail VARCHAR(4096),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_airgap_bundle_runs_created ON airgap_bundle_runs (created_at);
CREATE INDEX IF NOT EXISTS idx_airgap_bundle_runs_tenant ON airgap_bundle_runs (tenant_id);

CREATE TABLE IF NOT EXISTS airgap_domain_states (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    domain VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    item_count INT NOT NULL DEFAULT 0,
    last_synced_at TIMESTAMP,
    detail VARCHAR(1024),
    updated_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_airgap_domain_states_tenant_domain
    ON airgap_domain_states (tenant_id, domain);
CREATE INDEX IF NOT EXISTS idx_airgap_domain_states_status ON airgap_domain_states (status);
