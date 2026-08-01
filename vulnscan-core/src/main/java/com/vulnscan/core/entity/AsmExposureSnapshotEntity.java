package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/**
 * Wave 18 — point-in-time public/open-port exposure row for ASM history (not a commercial ASM warehouse).
 */
@Entity
@Table(name = "asm_exposure_snapshots")
public class AsmExposureSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID assetId;
    @Column(length = 512)
    private String assetName;
    @Column(length = 128)
    private String assetType;
    @Column(length = 64)
    private String provider;
    private boolean publicExposure;
    private int riskScore;
    @Lob
    private String openPortsJson;
    @Column(nullable = false)
    private Instant capturedAt = Instant.now();
    /** Snapshot batch id so a capture produces many rows with one batch. */
    private UUID batchId;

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
    public boolean isPublicExposure() { return publicExposure; }
    public void setPublicExposure(boolean publicExposure) { this.publicExposure = publicExposure; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public String getOpenPortsJson() { return openPortsJson; }
    public void setOpenPortsJson(String openPortsJson) { this.openPortsJson = openPortsJson; }
    public Instant getCapturedAt() { return capturedAt; }
    public void setCapturedAt(Instant capturedAt) { this.capturedAt = capturedAt; }
    public UUID getBatchId() { return batchId; }
    public void setBatchId(UUID batchId) { this.batchId = batchId; }
}
