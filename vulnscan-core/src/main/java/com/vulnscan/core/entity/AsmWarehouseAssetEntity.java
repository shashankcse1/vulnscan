package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 89 — denormalized ASM warehouse asset catalog row (latest exposure per asset). */
@Entity
@Table(name = "asm_warehouse_assets")
public class AsmWarehouseAssetEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID assetId;
    @Column(nullable = false, length = 512)
    private String assetName;
    @Column(length = 128)
    private String assetType;
    @Column(length = 64)
    private String provider;
    @Column(length = 2048)
    private String tagsJson;
    @Column(nullable = false)
    private boolean publicExposure = false;
    @Column(nullable = false)
    private int riskScore = 0;
    @Column(length = 4096)
    private String openPortsJson;
    private UUID lastBatchId;
    @Column(nullable = false)
    private Instant lastSeenAt = Instant.now();
    @Column(nullable = false, length = 32)
    private String source = "DERIVED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getAssetId() { return assetId; }
    public void setAssetId(UUID assetId) { this.assetId = assetId; }
    public String getAssetName() { return assetName; }
    public void setAssetName(String assetName) { this.assetName = assetName; }
    public String getAssetType() { return assetType; }
    public void setAssetType(String assetType) { this.assetType = assetType; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getTagsJson() { return tagsJson; }
    public void setTagsJson(String tagsJson) { this.tagsJson = tagsJson; }
    public boolean isPublicExposure() { return publicExposure; }
    public void setPublicExposure(boolean publicExposure) { this.publicExposure = publicExposure; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public String getOpenPortsJson() { return openPortsJson; }
    public void setOpenPortsJson(String openPortsJson) { this.openPortsJson = openPortsJson; }
    public UUID getLastBatchId() { return lastBatchId; }
    public void setLastBatchId(UUID lastBatchId) { this.lastBatchId = lastBatchId; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
