-- Soft tenancy: stamp scans + audit with optional tenant_id for list filtering / SIEM.
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS tenant_id UUID;
CREATE INDEX IF NOT EXISTS idx_scan_jobs_tenant_id ON scan_jobs (tenant_id);

ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS tenant_id UUID;
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_id ON audit_events (tenant_id);
