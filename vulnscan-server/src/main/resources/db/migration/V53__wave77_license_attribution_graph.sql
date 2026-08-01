-- Wave 77: FOSSA-class license dependency / attribution graph lite
CREATE TABLE IF NOT EXISTS license_graph_nodes (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    node_key VARCHAR(512) NOT NULL,
    node_type VARCHAR(32) NOT NULL,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(128),
    purl VARCHAR(512),
    license_ids_json VARCHAR(2048),
    compliance_status VARCHAR(32),
    sbom_id UUID,
    application_id UUID,
    package_name VARCHAR(255),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_license_graph_nodes_key
    ON license_graph_nodes (tenant_id, node_key);
CREATE INDEX IF NOT EXISTS idx_license_graph_nodes_type
    ON license_graph_nodes (node_type);
CREATE INDEX IF NOT EXISTS idx_license_graph_nodes_name
    ON license_graph_nodes (name);

CREATE TABLE IF NOT EXISTS license_graph_edges (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    from_node_id UUID NOT NULL,
    to_node_id UUID NOT NULL,
    relation VARCHAR(64) NOT NULL,
    sbom_id UUID,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_license_graph_edges_from
    ON license_graph_edges (from_node_id);
CREATE INDEX IF NOT EXISTS idx_license_graph_edges_to
    ON license_graph_edges (to_node_id);
CREATE INDEX IF NOT EXISTS idx_license_graph_edges_rel
    ON license_graph_edges (relation);
CREATE UNIQUE INDEX IF NOT EXISTS uq_license_graph_edges
    ON license_graph_edges (tenant_id, from_node_id, to_node_id, relation);
