-- Wave 198/199: MSSP portal lite + customer evidence handoff manifest runs
-- (composes live scorecard / readiness / capsule / SLA state per customer tenant — not full MSSP portal SaaS)

CREATE TABLE IF NOT EXISTS mssp_portal_handoff_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    customer_id UUID NOT NULL,
    customer_remote_id VARCHAR(128),
    customer_tenant_id UUID,
    status VARCHAR(32) NOT NULL,
    dry_run BOOLEAN NOT NULL,
    manifest_hash VARCHAR(64),
    section_hashes_json VARCHAR(4096),
    envelope_key_id VARCHAR(64),
    enveloped BOOLEAN NOT NULL,
    section_count INTEGER NOT NULL,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mssp_portal_handoff_runs_tenant ON mssp_portal_handoff_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_mssp_portal_handoff_runs_customer ON mssp_portal_handoff_runs (customer_id);
CREATE INDEX IF NOT EXISTS idx_mssp_portal_handoff_runs_created ON mssp_portal_handoff_runs (created_at);
