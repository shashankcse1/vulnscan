-- Wave 54: Dependabot multi-repo targets on auto-PR config
ALTER TABLE auto_pr_config ADD COLUMN IF NOT EXISTS repos_json VARCHAR(8192);
