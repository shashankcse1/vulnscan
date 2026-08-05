-- Wave 157: CRA support-watch digest deepen (schedule cue + continuous EU hook)
-- (not full lifecycle PLM SaaS / not manufacturer ERP)

CREATE TABLE IF NOT EXISTS cra_support_watch_digest_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    open_watches INT NOT NULL DEFAULT 0,
    watches_evaluated INT NOT NULL DEFAULT 0,
    digest_sent INT NOT NULL DEFAULT 0,
    schedule_kind VARCHAR(32),
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cra_support_watch_digest_runs_tenant
    ON cra_support_watch_digest_runs (tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_cra_support_watch_digest_runs_kind
    ON cra_support_watch_digest_runs (schedule_kind);
