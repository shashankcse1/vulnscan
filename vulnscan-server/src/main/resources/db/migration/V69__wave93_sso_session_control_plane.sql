-- Wave 93: IdP session control-plane lite (relying-party sessions — not a full IdP)
CREATE TABLE IF NOT EXISTS sso_sessions (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    token_sha256 VARCHAR(64) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL,
    protocol VARCHAR(16) NOT NULL DEFAULT 'UNKNOWN',
    issuer VARCHAR(512),
    issued_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP,
    revoke_reason VARCHAR(512),
    revoke_actor VARCHAR(255),
    seed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sso_sessions_token_hash ON sso_sessions (token_sha256);
CREATE INDEX IF NOT EXISTS idx_sso_sessions_subject ON sso_sessions (subject, expires_at);
CREATE INDEX IF NOT EXISTS idx_sso_sessions_tenant ON sso_sessions (tenant_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_sso_sessions_protocol ON sso_sessions (protocol);
CREATE INDEX IF NOT EXISTS idx_sso_sessions_active ON sso_sessions (revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS sso_session_events (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    session_id UUID,
    event_type VARCHAR(32) NOT NULL,
    subject VARCHAR(255),
    protocol VARCHAR(16),
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sso_session_events_created ON sso_session_events (created_at);
CREATE INDEX IF NOT EXISTS idx_sso_session_events_session ON sso_session_events (session_id, created_at);
