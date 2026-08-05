-- Wave 129: Local-LLM fix assist (Ollama) lite
-- (not Copilot Autofix SaaS / not Snyk DeepCode AI cloud)

CREATE TABLE IF NOT EXISTS llm_assist_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    provider VARCHAR(32) NOT NULL,
    model VARCHAR(128),
    finding_id UUID,
    prompt_chars INT NOT NULL DEFAULT 0,
    response_chars INT NOT NULL DEFAULT 0,
    accepted BOOLEAN NOT NULL DEFAULT FALSE,
    detail VARCHAR(4096),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_assist_runs_created ON llm_assist_runs (created_at);
CREATE INDEX IF NOT EXISTS idx_llm_assist_runs_tenant ON llm_assist_runs (tenant_id);
CREATE INDEX IF NOT EXISTS idx_llm_assist_runs_finding ON llm_assist_runs (finding_id);

CREATE TABLE IF NOT EXISTS llm_assist_cache (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    fingerprint VARCHAR(256) NOT NULL,
    suggestion_json CLOB,
    provider VARCHAR(32) NOT NULL,
    model VARCHAR(128),
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_assist_cache_tenant_fp
    ON llm_assist_cache (tenant_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_llm_assist_cache_fetched ON llm_assist_cache (fetched_at);
