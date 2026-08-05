-- Wave 184: External QES handoff pack lite
-- (not eIDAS QES / not TSP product)

CREATE TABLE IF NOT EXISTS eu_qes_handoff_packs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'READY',
    capsule_id UUID,
    capsule_hash VARCHAR(128),
    doc_cue VARCHAR(32) NOT NULL DEFAULT 'LAB_CUE',
    tsp_fields_json VARCHAR(4096),
    checklist_json VARCHAR(4096),
    article_trace_json VARCHAR(16384),
    receipt_stub VARCHAR(2048),
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_qes_handoff_packs_tenant ON eu_qes_handoff_packs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_qes_handoff_packs_status ON eu_qes_handoff_packs (status);
CREATE INDEX IF NOT EXISTS idx_eu_qes_handoff_packs_created ON eu_qes_handoff_packs (created_at);

CREATE TABLE IF NOT EXISTS eu_qes_handoff_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    packs_created INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_qes_handoff_sync_runs_created ON eu_qes_handoff_sync_runs (created_at);
