-- Wave 35: mTLS audit (optional), Neo4j sync state, Harbor product, IAST agent registry

CREATE TABLE IF NOT EXISTS graph_sync_state (
    id UUID PRIMARY KEY,
    backend VARCHAR(32) NOT NULL DEFAULT 'neo4j',
    last_synced_at TIMESTAMP,
    node_count INT NOT NULL DEFAULT 0,
    edge_count INT NOT NULL DEFAULT 0,
    last_error VARCHAR(1024),
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS registry_robots (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    name VARCHAR(128) NOT NULL,
    token_prefix VARCHAR(16) NOT NULL,
    token_hash VARCHAR(128) NOT NULL,
    scopes VARCHAR(512),
    expires_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    created_by VARCHAR(255),
    revoked_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_registry_robots_project ON registry_robots (project_id);

CREATE TABLE IF NOT EXISTS registry_replication_policies (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    name VARCHAR(128) NOT NULL,
    dest_registry VARCHAR(512) NOT NULL,
    dest_project VARCHAR(512),
    trigger_mode VARCHAR(32) NOT NULL DEFAULT 'MANUAL',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL,
    last_run_at TIMESTAMP,
    last_status VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS idx_registry_repl_project ON registry_replication_policies (project_id);

CREATE TABLE IF NOT EXISTS registry_replication_runs (
    id UUID PRIMARY KEY,
    policy_id UUID NOT NULL,
    status VARCHAR(64) NOT NULL,
    detail VARCHAR(2048),
    started_at TIMESTAMP NOT NULL,
    finished_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS registry_gc_runs (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    status VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    detail VARCHAR(2048),
    started_at TIMESTAMP NOT NULL,
    finished_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS iast_agents (
    id UUID PRIMARY KEY,
    agent_key VARCHAR(128) NOT NULL,
    language VARCHAR(32) NOT NULL,
    app_name VARCHAR(256),
    version VARCHAR(64),
    last_seen_at TIMESTAMP NOT NULL,
    event_count BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iast_agents_key ON iast_agents (agent_key);
CREATE INDEX IF NOT EXISTS idx_iast_agents_language ON iast_agents (language);
