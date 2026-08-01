-- Wave 31 — Harbor-lite registry projects + DefectDojo Test/Endpoint lite
CREATE TABLE IF NOT EXISTS registry_projects (
    id UUID PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    registry_host VARCHAR(512) NOT NULL,
    project_path VARCHAR(512) NOT NULL,
    credentials_ref VARCHAR(255),
    tenant_id UUID,
    tags VARCHAR(512),
    last_scan_id UUID,
    last_images_json CLOB,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_registry_projects_tenant ON registry_projects (tenant_id);
CREATE INDEX IF NOT EXISTS idx_registry_projects_host ON registry_projects (registry_host);

CREATE TABLE IF NOT EXISTS registry_project_images (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    image_ref VARCHAR(1024) NOT NULL,
    tag VARCHAR(255),
    digest VARCHAR(255),
    last_seen_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_registry_project_images_project ON registry_project_images (project_id);

CREATE TABLE IF NOT EXISTS engagement_tests (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL,
    scan_id UUID,
    name VARCHAR(255) NOT NULL,
    test_type VARCHAR(64),
    tool VARCHAR(128),
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_engagement_tests_engagement ON engagement_tests (engagement_id);

CREATE TABLE IF NOT EXISTS engagement_endpoints (
    id UUID PRIMARY KEY,
    engagement_id UUID NOT NULL,
    host VARCHAR(512),
    path VARCHAR(1024),
    method VARCHAR(32),
    findings_count INT DEFAULT 0,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_engagement_endpoints_engagement ON engagement_endpoints (engagement_id);
