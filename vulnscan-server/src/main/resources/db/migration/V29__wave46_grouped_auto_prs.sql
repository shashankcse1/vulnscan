-- Wave 46: Dependabot-style grouped auto-PR rules (JSON array string)
ALTER TABLE auto_pr_config ADD COLUMN IF NOT EXISTS group_rules VARCHAR(4096);
