-- Wave 191: EU golden path orchestrator lite
-- (sequences existing EU compliance services — not a GRC workflow engine)

CREATE TABLE IF NOT EXISTS eu_golden_path_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    status VARCHAR(32) NOT NULL,
    current_step VARCHAR(64),
    next_action VARCHAR(512),
    detail_json VARCHAR(8192),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_runs_tenant ON eu_golden_path_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_runs_status ON eu_golden_path_runs (status);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_runs_created ON eu_golden_path_runs (created_at);

CREATE TABLE IF NOT EXISTS eu_golden_path_step_results (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL,
    tenant_id UUID,
    step_code VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    result_json VARCHAR(8192),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_step_results_run ON eu_golden_path_step_results (run_id);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_step_results_tenant ON eu_golden_path_step_results (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_step_results_step ON eu_golden_path_step_results (step_code);
CREATE INDEX IF NOT EXISTS idx_eu_golden_path_step_results_created ON eu_golden_path_step_results (created_at);
