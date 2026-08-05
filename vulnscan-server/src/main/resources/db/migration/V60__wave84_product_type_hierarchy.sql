-- Wave 84: DefectDojo Product Type → Product (Application) → Engagement hierarchy lite
CREATE TABLE IF NOT EXISTS product_types (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    name VARCHAR(255) NOT NULL,
    description VARCHAR(1024),
    criticality INT DEFAULT 3,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_product_types_tenant_name
    ON product_types (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_product_types_name ON product_types (name);

ALTER TABLE applications ADD COLUMN IF NOT EXISTS product_type_id UUID;
CREATE INDEX IF NOT EXISTS idx_applications_product_type ON applications (product_type_id);
