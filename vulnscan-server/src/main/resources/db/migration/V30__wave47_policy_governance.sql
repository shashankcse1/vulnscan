-- Wave 47: ignore rule expiry + scope for Trivy-ignore governance
ALTER TABLE ignore_rules ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP;
ALTER TABLE ignore_rules ADD COLUMN IF NOT EXISTS scope_type VARCHAR(32) DEFAULT 'GLOBAL';
ALTER TABLE ignore_rules ADD COLUMN IF NOT EXISTS scope_value VARCHAR(512);
ALTER TABLE ignore_rules ADD COLUMN IF NOT EXISTS justification VARCHAR(1024);
