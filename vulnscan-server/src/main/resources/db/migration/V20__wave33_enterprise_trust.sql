-- Wave 33: Enterprise trust — dual-control suppressions + tenant scope
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS status VARCHAR(32) DEFAULT 'APPROVED';
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS approved_by VARCHAR(255);
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS approved_at TIMESTAMP;
ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS tenant_id UUID;

CREATE INDEX IF NOT EXISTS idx_suppressions_status ON suppressions (status);
CREATE INDEX IF NOT EXISTS idx_suppressions_tenant ON suppressions (tenant_id);

UPDATE suppressions SET status = 'APPROVED' WHERE status IS NULL;
