-- Wave 60: Dependabot-style Fix-PR lifecycle (persisted runs + PR state)
CREATE TABLE IF NOT EXISTS auto_pr_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    config_id UUID,
    status VARCHAR(32) NOT NULL,
    planned INT NOT NULL DEFAULT 0,
    repo_count INT NOT NULL DEFAULT 0,
    group_count INT NOT NULL DEFAULT 0,
    planned_by_repo_json VARCHAR(8192),
    error VARCHAR(2048),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auto_pr_runs_created ON auto_pr_runs (created_at);
CREATE INDEX IF NOT EXISTS idx_auto_pr_runs_tenant ON auto_pr_runs (tenant_id);

CREATE TABLE IF NOT EXISTS auto_pr_prs (
    id UUID PRIMARY KEY,
    run_id UUID,
    tenant_id UUID,
    scan_job_id UUID,
    owner_repo VARCHAR(255) NOT NULL,
    branch VARCHAR(255),
    base_branch VARCHAR(128),
    pr_url VARCHAR(1024),
    pr_number INT,
    state VARCHAR(32) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    finding_ids_json VARCHAR(4096),
    findings_closed INT,
    merged_at TIMESTAMP,
    last_synced_at TIMESTAMP,
    last_sync_detail VARCHAR(1024),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_auto_pr_prs_state ON auto_pr_prs (state);
CREATE INDEX IF NOT EXISTS idx_auto_pr_prs_repo ON auto_pr_prs (owner_repo);
CREATE INDEX IF NOT EXISTS idx_auto_pr_prs_scan ON auto_pr_prs (scan_job_id);
CREATE INDEX IF NOT EXISTS idx_auto_pr_prs_run ON auto_pr_prs (run_id);
