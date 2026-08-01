-- Wave 53: configurable RiskScorer weight policy
CREATE TABLE IF NOT EXISTS risk_weight_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(64) NOT NULL DEFAULT 'default',
    exposure_public DOUBLE PRECISION NOT NULL DEFAULT 1.4,
    exposure_internal DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    exposure_unknown DOUBLE PRECISION NOT NULL DEFAULT 1.1,
    kev_boost DOUBLE PRECISION NOT NULL DEFAULT 1.5,
    epss_max_boost DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    reachable DOUBLE PRECISION NOT NULL DEFAULT 1.2,
    agent_gap_category DOUBLE PRECISION NOT NULL DEFAULT 1.25,
    agent_gap_tag DOUBLE PRECISION NOT NULL DEFAULT 1.2,
    criticality_base DOUBLE PRECISION NOT NULL DEFAULT 0.75,
    criticality_step DOUBLE PRECISION NOT NULL DEFAULT 0.1,
    updated_at TIMESTAMP,
    updated_by VARCHAR(255)
);

CREATE INDEX IF NOT EXISTS idx_risk_weight_policies_tenant ON risk_weight_policies (tenant_id);
