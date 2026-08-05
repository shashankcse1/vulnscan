-- Wave 97: Faraday workspace members / ACL evaluate lite
-- (not full Faraday multi-tenant RBAC SaaS / bidirectional finding product)

CREATE TABLE IF NOT EXISTS faraday_workspace_members (
    id UUID PRIMARY KEY,
    workspace_id UUID NOT NULL,
    subject VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'VIEWER',
    source VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_faraday_ws_members_ws_subject
    ON faraday_workspace_members (workspace_id, subject);
CREATE INDEX IF NOT EXISTS idx_faraday_ws_members_subject ON faraday_workspace_members (subject);

CREATE TABLE IF NOT EXISTS faraday_workspace_acl_evaluations (
    id UUID PRIMARY KEY,
    workspace_id UUID,
    subject VARCHAR(255) NOT NULL,
    action VARCHAR(64) NOT NULL,
    decision VARCHAR(16) NOT NULL,
    matched_role VARCHAR(32),
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_faraday_ws_acl_eval_ws ON faraday_workspace_acl_evaluations (workspace_id, created_at);
CREATE INDEX IF NOT EXISTS idx_faraday_ws_acl_eval_subject ON faraday_workspace_acl_evaluations (subject, created_at);
