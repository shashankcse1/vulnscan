-- Harder soft tenancy: denormalize tenant_id onto findings + cloud_assets
ALTER TABLE findings ADD COLUMN IF NOT EXISTS tenant_id UUID;
CREATE INDEX IF NOT EXISTS idx_findings_tenant_id ON findings (tenant_id);
CREATE INDEX IF NOT EXISTS idx_findings_tenant_risk ON findings (tenant_id, risk_score);

UPDATE findings f
SET tenant_id = s.tenant_id
FROM scan_jobs s
WHERE f.scan_job_id = s.id AND f.tenant_id IS NULL AND s.tenant_id IS NOT NULL;

ALTER TABLE cloud_assets ADD COLUMN IF NOT EXISTS tenant_id UUID;
-- Backfill existing assets as unscoped sentinel
UPDATE cloud_assets
SET tenant_id = '00000000-0000-0000-0000-000000000000'
WHERE tenant_id IS NULL;

ALTER TABLE cloud_assets ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE cloud_assets ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-0000-0000-000000000000';

CREATE INDEX IF NOT EXISTS idx_cloud_assets_tenant_id ON cloud_assets (tenant_id);

-- Tenant-aware uniqueness (replace provider+external_id only)
ALTER TABLE cloud_assets DROP CONSTRAINT IF EXISTS cloud_assets_provider_external_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_cloud_assets_tenant_provider_ext
    ON cloud_assets (tenant_id, provider, external_id);
