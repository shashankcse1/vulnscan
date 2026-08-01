CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY,
    slug VARCHAR(128) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE
);

CREATE TABLE IF NOT EXISTS tenant_memberships (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject VARCHAR(512) NOT NULL,
    role VARCHAR(32) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tenant_memberships_subject ON tenant_memberships(subject);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_memberships_unique ON tenant_memberships(tenant_id, subject);
