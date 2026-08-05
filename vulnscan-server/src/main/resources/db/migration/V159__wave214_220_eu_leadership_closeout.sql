-- Waves 214–220: QES return receipt fields + evaluator share runs
-- (not eIDAS / not ENISA filing / not HSM)

ALTER TABLE eu_qes_handoff_packs ADD COLUMN IF NOT EXISTS returned_hash VARCHAR(128);
ALTER TABLE eu_qes_handoff_packs ADD COLUMN IF NOT EXISTS returned_at TIMESTAMP;
ALTER TABLE eu_qes_handoff_packs ADD COLUMN IF NOT EXISTS hash_match BOOLEAN;

CREATE TABLE IF NOT EXISTS eu_evaluator_share_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    role_cue VARCHAR(32) NOT NULL,
    pass BOOLEAN NOT NULL DEFAULT FALSE,
    acceptance_pass BOOLEAN NOT NULL DEFAULT FALSE,
    detail_json VARCHAR(16384),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_evaluator_share_runs_tenant ON eu_evaluator_share_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_evaluator_share_runs_created ON eu_evaluator_share_runs (created_at);
