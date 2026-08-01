-- Wave 40: multi-ecosystem auto-PRs, tenant SLA policy, exception expiry notify stamp

ALTER TABLE auto_pr_config ADD COLUMN IF NOT EXISTS ecosystems VARCHAR(512);

ALTER TABLE suppressions ADD COLUMN IF NOT EXISTS expired_notified_at TIMESTAMP;

CREATE TABLE IF NOT EXISTS sla_policies (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    defaults_json TEXT NOT NULL,
    accelerators_json TEXT,
    updated_at TIMESTAMP NOT NULL,
    updated_by VARCHAR(255)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sla_policies_tenant ON sla_policies (tenant_id);
