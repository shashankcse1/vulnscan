-- Wave 139: Continuous EU SLA operations board lite
-- (not GRC CCM SaaS / not PagerDuty enterprise)

CREATE TABLE IF NOT EXISTS eu_sla_board_snapshots (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    score_cue VARCHAR(64),
    open_counts_json VARCHAR(4096),
    detail_json VARCHAR(16384),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_snapshots_tenant ON eu_sla_board_snapshots (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_sla_board_snapshots_created ON eu_sla_board_snapshots (created_at);
