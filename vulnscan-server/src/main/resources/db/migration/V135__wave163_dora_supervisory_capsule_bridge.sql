-- Wave 163: DORA supervisory pack → evidence capsule seal bridge lite
-- (not ESMA filing / not eIDAS / not SOAR)

CREATE TABLE IF NOT EXISTS dora_supervisory_capsule_links (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    pack_id UUID NOT NULL,
    capsule_id UUID NOT NULL,
    remote_id VARCHAR(128),
    status VARCHAR(16) NOT NULL DEFAULT 'LINKED',
    detail VARCHAR(2048),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_capsule_links_tenant ON dora_supervisory_capsule_links (tenant_id);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_capsule_links_pack ON dora_supervisory_capsule_links (pack_id);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_capsule_links_capsule ON dora_supervisory_capsule_links (capsule_id);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_capsule_links_status ON dora_supervisory_capsule_links (status);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_capsule_links_created ON dora_supervisory_capsule_links (created_at);

CREATE TABLE IF NOT EXISTS dora_supervisory_capsule_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    links_created INT NOT NULL DEFAULT 0,
    sealed INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dora_supervisory_capsule_sync_runs_created ON dora_supervisory_capsule_sync_runs (created_at);
