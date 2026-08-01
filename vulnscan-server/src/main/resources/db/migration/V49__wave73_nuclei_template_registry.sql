-- Wave 73: Nuclei template registry lite
CREATE TABLE IF NOT EXISTS nuclei_templatesets (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(512),
    tags_json VARCHAR(2048),
    templates_json VARCHAR(4096),
    exclude_tags_json VARCHAR(2048),
    severities_json VARCHAR(256),
    protocols_json VARCHAR(256),
    template_dir VARCHAR(1024),
    inline_yaml VARCHAR(16384),
    rate_limit INT,
    concurrency INT,
    bundled BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_nuclei_templatesets_tenant_name
    ON nuclei_templatesets (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_nuclei_templatesets_tenant ON nuclei_templatesets (tenant_id);

CREATE TABLE IF NOT EXISTS nuclei_templateset_bindings (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    application_id UUID NOT NULL,
    templateset_id UUID NOT NULL,
    priority INT NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_nuclei_bind_app_set
    ON nuclei_templateset_bindings (application_id, templateset_id);
CREATE INDEX IF NOT EXISTS idx_nuclei_bind_app ON nuclei_templateset_bindings (application_id);
