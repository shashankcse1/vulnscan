package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 130 — Firmware + supplier SBOM merge result row. */
@Entity
@Table(name = "firmware_sbom_merges")
public class FirmwareSbomMergeEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID firmwareSbomId;
    private UUID supplierSbomId;
    @Column(nullable = false, length = 32)
    private String mergeStatus = "PENDING";
    @Column(nullable = false)
    private int overlapCount;
    @Column(nullable = false)
    private int addedCount;
    @Column(nullable = false)
    private int conflictCount;
    @Column(length = 16384)
    private String resultJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getFirmwareSbomId() { return firmwareSbomId; }
    public void setFirmwareSbomId(UUID firmwareSbomId) { this.firmwareSbomId = firmwareSbomId; }
    public UUID getSupplierSbomId() { return supplierSbomId; }
    public void setSupplierSbomId(UUID supplierSbomId) { this.supplierSbomId = supplierSbomId; }
    public String getMergeStatus() { return mergeStatus; }
    public void setMergeStatus(String mergeStatus) { this.mergeStatus = mergeStatus; }
    public int getOverlapCount() { return overlapCount; }
    public void setOverlapCount(int overlapCount) { this.overlapCount = overlapCount; }
    public int getAddedCount() { return addedCount; }
    public void setAddedCount(int addedCount) { this.addedCount = addedCount; }
    public int getConflictCount() { return conflictCount; }
    public void setConflictCount(int conflictCount) { this.conflictCount = conflictCount; }
    public String getResultJson() { return resultJson; }
    public void setResultJson(String resultJson) { this.resultJson = resultJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
