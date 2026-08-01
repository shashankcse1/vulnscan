-- EDR synced inventory (host groups, Discover apps, sensor tokens, ZTA, users)
CREATE TABLE IF NOT EXISTS edr_synced_assets (
    id UUID PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    kind VARCHAR(64) NOT NULL,
    external_id VARCHAR(512),
    name VARCHAR(512) NOT NULL,
    status VARCHAR(64),
    metadata_json TEXT,
    synced_at TIMESTAMP WITH TIME ZONE,
    UNIQUE (provider, kind, external_id)
);

CREATE INDEX IF NOT EXISTS idx_edr_synced_assets_kind ON edr_synced_assets(kind);
CREATE INDEX IF NOT EXISTS idx_edr_synced_assets_provider ON edr_synced_assets(provider);

-- Richer agent posture for CrowdStrike / Defender device sync
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS host_group VARCHAR(512);
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS last_login_user VARCHAR(256);
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS product_type VARCHAR(128);
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS ou VARCHAR(512);
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS site_name VARCHAR(256);
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS reduced_functionality BOOLEAN DEFAULT FALSE;
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS cloud_provider VARCHAR(64);
ALTER TABLE edr_agents ADD COLUMN IF NOT EXISTS cloud_instance_id VARCHAR(256);
