-- Wave 95: DefectDojo Product Type members / ACL evaluate lite
-- (not full DD authorization SaaS; global AuthContext roles remain authoritative)

CREATE TABLE IF NOT EXISTS product_type_members (
    id UUID PRIMARY KEY,
    product_type_id UUID NOT NULL,
    subject VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'VIEWER',
    source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_product_type_members_pt_subject
    ON product_type_members (product_type_id, subject);
CREATE INDEX IF NOT EXISTS idx_product_type_members_subject ON product_type_members (subject);

CREATE TABLE IF NOT EXISTS product_type_acl_evaluations (
    id UUID PRIMARY KEY,
    product_type_id UUID,
    application_id UUID,
    subject VARCHAR(255) NOT NULL,
    action VARCHAR(64) NOT NULL,
    decision VARCHAR(16) NOT NULL,
    matched_role VARCHAR(32),
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pt_acl_eval_pt ON product_type_acl_evaluations (product_type_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pt_acl_eval_subject ON product_type_acl_evaluations (subject, created_at);

-- Optional Harbor catalog external ids (control-plane only; not blob daemon / live GC)
ALTER TABLE registry_robots ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
ALTER TABLE registry_replication_policies ADD COLUMN IF NOT EXISTS external_id VARCHAR(128);
