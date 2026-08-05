-- Wave 133: CRA coordinated vulnerability disclosure (CVD) workflow lite
-- (not ENISA/CSIRT case-management SaaS / not full bug-bounty platform / not Transparenz clone)

CREATE TABLE IF NOT EXISTS cvd_cases (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    title VARCHAR(512) NOT NULL,
    cve VARCHAR(64),
    severity VARCHAR(32),
    product_id UUID,
    status VARCHAR(32) NOT NULL DEFAULT 'RECEIVED',
    reporter_channel VARCHAR(32) NOT NULL DEFAULT 'EMAIL',
    received_at TIMESTAMP NOT NULL,
    triage_due_at TIMESTAMP,
    fix_due_at TIMESTAMP,
    disclosed_at TIMESTAMP,
    csaf_advisory_id UUID,
    summary VARCHAR(2048),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cvd_cases_tenant_remote
    ON cvd_cases (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_cvd_cases_status ON cvd_cases (status);
CREATE INDEX IF NOT EXISTS idx_cvd_cases_severity ON cvd_cases (severity);
CREATE INDEX IF NOT EXISTS idx_cvd_cases_product ON cvd_cases (product_id);
CREATE INDEX IF NOT EXISTS idx_cvd_cases_received ON cvd_cases (received_at);
CREATE INDEX IF NOT EXISTS idx_cvd_cases_csaf ON cvd_cases (csaf_advisory_id);

CREATE TABLE IF NOT EXISTS cvd_case_events (
    id UUID PRIMARY KEY,
    case_id UUID NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    detail VARCHAR(2048),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cvd_case_events_case ON cvd_case_events (case_id);
CREATE INDEX IF NOT EXISTS idx_cvd_case_events_type ON cvd_case_events (event_type);
CREATE INDEX IF NOT EXISTS idx_cvd_case_events_created ON cvd_case_events (created_at);

CREATE TABLE IF NOT EXISTS cvd_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    evaluated INT NOT NULL DEFAULT 0,
    linked INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cvd_sync_runs_created ON cvd_sync_runs (created_at);
