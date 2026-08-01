-- Wave 41: CVE/package watchlists

CREATE TABLE IF NOT EXISTS watchlists (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    kind VARCHAR(32) NOT NULL,
    watch_value VARCHAR(512) NOT NULL,
    note VARCHAR(1024),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_watchlists_kind ON watchlists (kind);
CREATE INDEX IF NOT EXISTS idx_watchlists_value ON watchlists (watch_value);
