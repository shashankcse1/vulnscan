-- Wave 34 — OSS CI leadership: baselines, notification channels, finding comments
CREATE TABLE IF NOT EXISTS scan_baselines (
    id UUID PRIMARY KEY,
    application_id UUID NOT NULL,
    name VARCHAR(255) NOT NULL,
    scan_job_id UUID,
    fingerprints_json CLOB NOT NULL,
    finding_count INT DEFAULT 0,
    locked_by VARCHAR(255),
    tenant_id UUID,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_baselines_app ON scan_baselines (application_id);

CREATE TABLE IF NOT EXISTS notification_channels (
    id UUID PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    channel_type VARCHAR(32) NOT NULL,
    target_url VARCHAR(2048) NOT NULL,
    events VARCHAR(512),
    secret_ref VARCHAR(255),
    enabled BOOLEAN DEFAULT TRUE,
    tenant_id UUID,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notification_channels_tenant ON notification_channels (tenant_id);

CREATE TABLE IF NOT EXISTS finding_comments (
    id UUID PRIMARY KEY,
    finding_id UUID NOT NULL,
    author VARCHAR(255) NOT NULL,
    body CLOB NOT NULL,
    tenant_id UUID,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_finding_comments_finding ON finding_comments (finding_id);
