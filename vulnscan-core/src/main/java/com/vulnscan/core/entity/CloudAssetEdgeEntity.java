package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

@Entity
@Table(name = "cloud_asset_edges")
public class CloudAssetEdgeEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID fromAssetId;
    @Column(nullable = false)
    private UUID toAssetId;
    @Column(nullable = false)
    private String relation;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getFromAssetId() { return fromAssetId; }
    public void setFromAssetId(UUID fromAssetId) { this.fromAssetId = fromAssetId; }
    public UUID getToAssetId() { return toAssetId; }
    public void setToAssetId(UUID toAssetId) { this.toAssetId = toAssetId; }
    public String getRelation() { return relation; }
    public void setRelation(String relation) { this.relation = relation; }
}
