-- Wave 61: DefectDojo Test↔Finding binding + engagement notes
CREATE TABLE IF NOT EXISTS engagement_test_findings (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL,
    test_id UUID NOT NULL,
    finding_id UUID NOT NULL,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_eng_test_finding
    ON engagement_test_findings (test_id, finding_id);
CREATE INDEX IF NOT EXISTS idx_eng_test_findings_eng ON engagement_test_findings (engagement_id);
CREATE INDEX IF NOT EXISTS idx_eng_test_findings_finding ON engagement_test_findings (finding_id);

CREATE TABLE IF NOT EXISTS engagement_notes (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL,
    tenant_id UUID,
    author VARCHAR(255),
    body VARCHAR(8192) NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_eng_notes_eng ON engagement_notes (engagement_id, created_at);
