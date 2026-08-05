-- Wave 153: EUVD ↔ finding enrichment bridge lite
-- (not ENISA EUVD SaaS / not full TIP / not NVD replacement)

CREATE TABLE IF NOT EXISTS euvd_finding_enrichments (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    finding_id UUID NOT NULL,
    cve VARCHAR(128) NOT NULL,
    euvd_id VARCHAR(128),
    advisory_title VARCHAR(512),
    severity_cue VARCHAR(32),
    status VARCHAR(16) NOT NULL DEFAULT 'MISS',
    detail_json VARCHAR(4096),
    enriched_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_euvd_finding_enrichments_tenant_finding
    ON euvd_finding_enrichments (tenant_id, finding_id);
CREATE INDEX IF NOT EXISTS idx_euvd_finding_enrichments_cve ON euvd_finding_enrichments (cve);
CREATE INDEX IF NOT EXISTS idx_euvd_finding_enrichments_status ON euvd_finding_enrichments (status);
CREATE INDEX IF NOT EXISTS idx_euvd_finding_enrichments_enriched ON euvd_finding_enrichments (enriched_at);

CREATE TABLE IF NOT EXISTS euvd_finding_enrichment_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    scanned INT NOT NULL DEFAULT 0,
    matched INT NOT NULL DEFAULT 0,
    missed INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_euvd_finding_enrichment_sync_runs_created
    ON euvd_finding_enrichment_sync_runs (created_at);
