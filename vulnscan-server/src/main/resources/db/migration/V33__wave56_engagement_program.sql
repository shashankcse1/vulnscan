-- Wave 56: DefectDojo engagement lifecycle + checklist
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS started_at TIMESTAMP;
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS closed_at TIMESTAMP;
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS closed_by VARCHAR(255);
ALTER TABLE remediation_campaigns ADD COLUMN IF NOT EXISTS closure_reason VARCHAR(1024);

CREATE TABLE IF NOT EXISTS engagement_checklist_items (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL,
    title VARCHAR(512) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    assignee VARCHAR(255),
    due_at TIMESTAMP,
    completed_at TIMESTAMP,
    completed_by VARCHAR(255),
    sort_order INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP,
    updated_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_engagement_checklist_eng ON engagement_checklist_items (engagement_id);
