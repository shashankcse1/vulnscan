CREATE TABLE IF NOT EXISTS cloud_assets (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    asset_type VARCHAR(64) NOT NULL,
    external_id VARCHAR(512) NOT NULL,
    name VARCHAR(512),
    region VARCHAR(128),
    account_id VARCHAR(128),
    public_exposure BOOLEAN DEFAULT FALSE,
    tags_json TEXT,
    metadata_json TEXT,
    last_seen_at TIMESTAMP WITH TIME ZONE,
    UNIQUE (provider, external_id)
);

CREATE TABLE IF NOT EXISTS cloud_asset_edges (
    id UUID PRIMARY KEY,
    from_asset_id UUID NOT NULL REFERENCES cloud_assets(id) ON DELETE CASCADE,
    to_asset_id UUID NOT NULL REFERENCES cloud_assets(id) ON DELETE CASCADE,
    relation VARCHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_assets_provider ON cloud_assets(provider);
CREATE INDEX IF NOT EXISTS idx_cloud_asset_edges_from ON cloud_asset_edges(from_asset_id);

CREATE TABLE IF NOT EXISTS edr_agents (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    hostname VARCHAR(512) NOT NULL,
    external_id VARCHAR(512),
    status VARCHAR(64),
    platform VARCHAR(128),
    agent_version VARCHAR(128),
    last_seen_at TIMESTAMP WITH TIME ZONE,
    contained BOOLEAN DEFAULT FALSE,
    metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS edr_alerts (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    external_id VARCHAR(512),
    title VARCHAR(512) NOT NULL,
    severity VARCHAR(32),
    hostname VARCHAR(512),
    status VARCHAR(64) DEFAULT 'open',
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_edr_alerts_status ON edr_alerts(status);

CREATE TABLE IF NOT EXISTS iast_events (
    id UUID PRIMARY KEY,
    agent_id VARCHAR(128),
    app_name VARCHAR(256),
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(32),
    title VARCHAR(512),
    location VARCHAR(1024),
    evidence TEXT,
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_iast_events_app ON iast_events(app_name);
