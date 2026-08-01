-- Wave 38: auto-assignment rules (DefectDojo/Snyk ownership routing lite)

CREATE TABLE IF NOT EXISTS assign_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    match_severity VARCHAR(32),
    match_category VARCHAR(64),
    match_kev BOOLEAN,
    match_unassigned BOOLEAN NOT NULL DEFAULT TRUE,
    assignee VARCHAR(255) NOT NULL,
    priority INT NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_assign_rules_tenant ON assign_rules (tenant_id);
