-- Wave 179: EU auditor bundle → SLA/trend enrichment deepen lite
-- (not GRC export SaaS / not eDelivery)

CREATE TABLE IF NOT EXISTS eu_auditor_bundle_enrichments (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    bundle_id UUID NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'ENRICHED',
    enrichment_json VARCHAR(16384),
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundle_enrichments_tenant ON eu_auditor_bundle_enrichments (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundle_enrichments_bundle ON eu_auditor_bundle_enrichments (bundle_id);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundle_enrichments_status ON eu_auditor_bundle_enrichments (status);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundle_enrichments_created ON eu_auditor_bundle_enrichments (created_at);

CREATE TABLE IF NOT EXISTS eu_auditor_bundle_enrichment_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    enrichments_created INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_auditor_bundle_enrichment_sync_runs_created ON eu_auditor_bundle_enrichment_sync_runs (created_at);
