-- Wave 42: SBOM freshness on analysis policy + registry prior scan for CVE trend

ALTER TABLE analysis_policies ADD COLUMN IF NOT EXISTS max_sbom_age_days INT;

ALTER TABLE registry_projects ADD COLUMN IF NOT EXISTS prior_scan_id UUID;
