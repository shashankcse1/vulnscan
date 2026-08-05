-- Wave 144: CVD / vulnerability reporter intake lite (CRA Art.14 public form API)
-- not bug-bounty platform / not HackerOne / not email MTA

CREATE TABLE IF NOT EXISTS cvd_intake_submissions (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    reporter_email_hash VARCHAR(128),
    reporter_channel VARCHAR(32) NOT NULL DEFAULT 'FORM',
    title VARCHAR(512) NOT NULL,
    cve VARCHAR(64),
    severity VARCHAR(32),
    product_remote_id VARCHAR(128),
    status VARCHAR(32) NOT NULL DEFAULT 'RECEIVED',
    case_id UUID,
    detail VARCHAR(4096),
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_cvd_intake_submissions_tenant_remote
    ON cvd_intake_submissions (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_cvd_intake_submissions_status ON cvd_intake_submissions (status);
CREATE INDEX IF NOT EXISTS idx_cvd_intake_submissions_case ON cvd_intake_submissions (case_id);
CREATE INDEX IF NOT EXISTS idx_cvd_intake_submissions_created ON cvd_intake_submissions (created_at);
