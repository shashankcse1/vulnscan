CREATE TABLE IF NOT EXISTS scan_jobs (
    id UUID PRIMARY KEY,
    target_type VARCHAR(64) NOT NULL,
    target VARCHAR(2048) NOT NULL,
    repository_id UUID,
    status VARCHAR(32) NOT NULL,
    options_json TEXT,
    engines_used VARCHAR(255),
    error_message VARCHAR(2048),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    started_at TIMESTAMP WITH TIME ZONE,
    finished_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY,
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    repository_id UUID,
    title VARCHAR(512) NOT NULL,
    description TEXT,
    severity VARCHAR(32) NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    category VARCHAR(64) NOT NULL,
    sub_category VARCHAR(128),
    language VARCHAR(64),
    ecosystem VARCHAR(64),
    cve_id VARCHAR(64),
    cwe_id VARCHAR(64),
    epss DOUBLE PRECISION,
    kev BOOLEAN NOT NULL DEFAULT FALSE,
    exposure VARCHAR(32),
    compliance_tags VARCHAR(512),
    package_name VARCHAR(255),
    package_version VARCHAR(128),
    location VARCHAR(1024),
    remediation TEXT,
    status VARCHAR(32),
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    fingerprint VARCHAR(128) NOT NULL,
    redacted BOOLEAN NOT NULL DEFAULT FALSE,
    engine_used VARCHAR(128),
    raw_tool VARCHAR(128),
    raw_evidence TEXT
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_job ON findings(scan_job_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS repositories (
    id UUID PRIMARY KEY,
    name VARCHAR(512) NOT NULL,
    clone_url VARCHAR(1024),
    html_url VARCHAR(1024),
    provider VARCHAR(32) NOT NULL,
    default_branch VARCHAR(128),
    local_path VARCHAR(2048),
    languages VARCHAR(1024),
    ecosystems VARCHAR(1024),
    manifests_json TEXT,
    monorepo BOOLEAN NOT NULL DEFAULT FALSE,
    sub_projects_json TEXT,
    last_discovered_at TIMESTAMP WITH TIME ZONE,
    last_scanned_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS applications (
    id UUID PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    owners VARCHAR(1024),
    repository_ids VARCHAR(4000),
    risk_score INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS suppressions (
    id UUID PRIMARY KEY,
    fingerprint VARCHAR(128) NOT NULL,
    reason VARCHAR(1024) NOT NULL,
    ticket VARCHAR(255),
    expires_on TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_suppressions_fingerprint ON suppressions(fingerprint);

CREATE TABLE IF NOT EXISTS scan_schedules (
    id UUID PRIMARY KEY,
    cron VARCHAR(128) NOT NULL,
    target_type VARCHAR(64) NOT NULL,
    target VARCHAR(2048) NOT NULL,
    options_json TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    action VARCHAR(128) NOT NULL,
    actor VARCHAR(255),
    resource_type VARCHAR(128),
    resource_id VARCHAR(255),
    details TEXT,
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS sboms (
    id UUID PRIMARY KEY,
    scan_job_id UUID,
    target VARCHAR(2048) NOT NULL,
    format VARCHAR(64) NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE,
    last_reeval_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_sboms_scan_job ON sboms(scan_job_id);
