-- Wave 62: DefectDojo Endpoint↔Finding binding
CREATE TABLE IF NOT EXISTS engagement_endpoint_findings (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL,
    endpoint_id UUID NOT NULL,
    finding_id UUID NOT NULL,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_eng_endpoint_finding
    ON engagement_endpoint_findings (endpoint_id, finding_id);
CREATE INDEX IF NOT EXISTS idx_eng_ep_findings_eng ON engagement_endpoint_findings (engagement_id);
CREATE INDEX IF NOT EXISTS idx_eng_ep_findings_finding ON engagement_endpoint_findings (finding_id);
