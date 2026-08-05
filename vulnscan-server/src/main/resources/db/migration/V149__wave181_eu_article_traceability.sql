-- Wave 181: EU article traceability registry lite
-- (not legal opinion / not notified-body certification)

CREATE TABLE IF NOT EXISTS eu_articles (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    code VARCHAR(64) NOT NULL,
    framework VARCHAR(16) NOT NULL,
    title VARCHAR(255) NOT NULL,
    article_ref VARCHAR(32) NOT NULL,
    version VARCHAR(16) NOT NULL DEFAULT 'v1',
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_articles_tenant ON eu_articles (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_articles_framework ON eu_articles (framework);
CREATE INDEX IF NOT EXISTS idx_eu_articles_code ON eu_articles (code);

CREATE TABLE IF NOT EXISTS eu_article_controls (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    article_id UUID NOT NULL,
    control_code VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_article_controls_tenant ON eu_article_controls (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_article_controls_article ON eu_article_controls (article_id);

CREATE TABLE IF NOT EXISTS eu_control_evidence_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    control_id UUID NOT NULL,
    artifact_type VARCHAR(32) NOT NULL,
    artifact_ref VARCHAR(255),
    status VARCHAR(16) NOT NULL DEFAULT 'GAP',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_control_evidence_bindings_tenant ON eu_control_evidence_bindings (tenant_id);
CREATE INDEX IF NOT EXISTS idx_eu_control_evidence_bindings_control ON eu_control_evidence_bindings (control_id);
CREATE INDEX IF NOT EXISTS idx_eu_control_evidence_bindings_status ON eu_control_evidence_bindings (status);

CREATE TABLE IF NOT EXISTS eu_article_trace_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    articles_seeded INT NOT NULL DEFAULT 0,
    controls_seeded INT NOT NULL DEFAULT 0,
    bindings_evaluated INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eu_article_trace_sync_runs_created ON eu_article_trace_sync_runs (created_at);
