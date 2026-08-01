-- Wave 59: Dependency-Track-style vulnerability analysis state (component × CVE)
CREATE TABLE IF NOT EXISTS vulnerability_analyses (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    application_id UUID NOT NULL,
    finding_id UUID,
    fingerprint VARCHAR(128),
    component VARCHAR(512) NOT NULL,
    version VARCHAR(128),
    cve_id VARCHAR(64) NOT NULL,
    state VARCHAR(32) NOT NULL DEFAULT 'NOT_SET',
    response VARCHAR(64),
    justification VARCHAR(128),
    details VARCHAR(2048),
    updated_at TIMESTAMP NOT NULL,
    updated_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_vuln_analysis_key
    ON vulnerability_analyses (application_id, component, version, cve_id);
CREATE INDEX IF NOT EXISTS idx_vuln_analysis_cve ON vulnerability_analyses (cve_id);
CREATE INDEX IF NOT EXISTS idx_vuln_analysis_state ON vulnerability_analyses (state);
CREATE INDEX IF NOT EXISTS idx_vuln_analysis_fp ON vulnerability_analyses (fingerprint);
