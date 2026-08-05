-- Wave 111: TruffleHog detector / source catalog sync lite
-- (not TruffleHog Enterprise SaaS)

CREATE TABLE IF NOT EXISTS trufflehog_sources (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    source_type VARCHAR(32) NOT NULL,
    source_url VARCHAR(512),
    source_version VARCHAR(64),
    description VARCHAR(1024),
    detector_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_trufflehog_sources_tenant_remote
    ON trufflehog_sources (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_trufflehog_sources_type ON trufflehog_sources (source_type);
CREATE INDEX IF NOT EXISTS idx_trufflehog_sources_app ON trufflehog_sources (application_id);

CREATE TABLE IF NOT EXISTS trufflehog_detectors (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    source_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    detector_id VARCHAR(128) NOT NULL,
    include_filter VARCHAR(255),
    tags VARCHAR(64),
    severity VARCHAR(32),
    verified_cue VARCHAR(128),
    title VARCHAR(512),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_trufflehog_detectors_tenant_remote
    ON trufflehog_detectors (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_trufflehog_detectors_detector ON trufflehog_detectors (detector_id);
CREATE INDEX IF NOT EXISTS idx_trufflehog_detectors_source ON trufflehog_detectors (source_id);
CREATE INDEX IF NOT EXISTS idx_trufflehog_detectors_tags ON trufflehog_detectors (tags);

CREATE TABLE IF NOT EXISTS trufflehog_detector_cache (
    id UUID PRIMARY KEY,
    detector_id VARCHAR(128) NOT NULL,
    include_filter VARCHAR(255),
    tags VARCHAR(64),
    severity VARCHAR(32),
    verified_cue VARCHAR(128),
    title VARCHAR(512),
    source_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_trufflehog_detector_cache_det_filt
    ON trufflehog_detector_cache (detector_id, include_filter);
CREATE INDEX IF NOT EXISTS idx_trufflehog_detector_cache_detector ON trufflehog_detector_cache (detector_id);
CREATE INDEX IF NOT EXISTS idx_trufflehog_detector_cache_expires ON trufflehog_detector_cache (expires_at);

CREATE TABLE IF NOT EXISTS trufflehog_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    pulled INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trufflehog_sync_runs_created ON trufflehog_sync_runs (created_at);
