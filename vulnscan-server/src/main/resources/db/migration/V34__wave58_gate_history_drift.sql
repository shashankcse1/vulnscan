-- Wave 58: quality gate evaluation history + baseline drift alert config
CREATE TABLE IF NOT EXISTS gate_evaluations (
    id UUID PRIMARY KEY,
    scan_job_id UUID NOT NULL,
    application_id UUID,
    tenant_id UUID,
    policy VARCHAR(64) NOT NULL,
    passed BOOLEAN NOT NULL,
    finding_count INT NOT NULL DEFAULT 0,
    violation_count INT NOT NULL DEFAULT 0,
    violations_json VARCHAR(8192),
    actor VARCHAR(255),
    created_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_gate_eval_app ON gate_evaluations (application_id, created_at);
CREATE INDEX IF NOT EXISTS idx_gate_eval_scan ON gate_evaluations (scan_job_id);

CREATE TABLE IF NOT EXISTS baseline_drift_alerts (
    id UUID PRIMARY KEY,
    application_id UUID NOT NULL,
    baseline_id UUID,
    tenant_id UUID,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    max_new INT NOT NULL DEFAULT 0,
    max_regressed INT NOT NULL DEFAULT 0,
    last_status VARCHAR(64),
    last_fired_at TIMESTAMP,
    last_new INT,
    last_regressed INT,
    updated_at TIMESTAMP,
    updated_by VARCHAR(255)
);

CREATE INDEX IF NOT EXISTS idx_baseline_drift_app ON baseline_drift_alerts (application_id);
