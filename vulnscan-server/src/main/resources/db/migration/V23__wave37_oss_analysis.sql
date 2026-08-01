-- Wave 37: DT-style analysis policy + ignore rules (Trivy-ignore lite)

CREATE TABLE IF NOT EXISTS analysis_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(64) NOT NULL DEFAULT 'default',
    max_critical INT NOT NULL DEFAULT 0,
    max_high INT NOT NULL DEFAULT -1,
    fail_at_or_above VARCHAR(16) NOT NULL DEFAULT 'CRITICAL',
    forbidden_licenses VARCHAR(1024),
    block_epss_above DOUBLE PRECISION,
    updated_at TIMESTAMP NOT NULL,
    updated_by VARCHAR(255)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_analysis_policies_tenant_name
    ON analysis_policies (tenant_id, name);

CREATE TABLE IF NOT EXISTS ignore_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    kind VARCHAR(32) NOT NULL DEFAULT 'CVE',
    pattern VARCHAR(512) NOT NULL,
    reason VARCHAR(512),
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_ignore_rules_tenant ON ignore_rules (tenant_id);
