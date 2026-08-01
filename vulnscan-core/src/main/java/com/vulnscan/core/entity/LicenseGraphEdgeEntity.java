package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 77 — depends-on / attributed-to edge in license graph. */
@Entity
@Table(name = "license_graph_edges")
public class LicenseGraphEdgeEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID fromNodeId;
    @Column(nullable = false)
    private UUID toNodeId;
    @Column(nullable = false, length = 64)
    private String relation;
    private UUID sbomId;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getFromNodeId() { return fromNodeId; }
    public void setFromNodeId(UUID fromNodeId) { this.fromNodeId = fromNodeId; }
    public UUID getToNodeId() { return toNodeId; }
    public void setToNodeId(UUID toNodeId) { this.toNodeId = toNodeId; }
    public String getRelation() { return relation; }
    public void setRelation(String relation) { this.relation = relation; }
    public UUID getSbomId() { return sbomId; }
    public void setSbomId(UUID sbomId) { this.sbomId = sbomId; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
