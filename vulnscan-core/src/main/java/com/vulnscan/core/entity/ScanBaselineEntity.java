package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 34 — SonarQube-style locked finding baseline for an application. */
@Entity
@Table(name = "scan_baselines")
public class ScanBaselineEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID applicationId;
    @Column(nullable = false)
    private String name;
    private UUID scanJobId;
    @Lob
    @Column(nullable = false)
    private String fingerprintsJson;
    private int findingCount;
    private String lockedBy;
    private UUID tenantId;
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public UUID getScanJobId() { return scanJobId; }
    public void setScanJobId(UUID scanJobId) { this.scanJobId = scanJobId; }
    public String getFingerprintsJson() { return fingerprintsJson; }
    public void setFingerprintsJson(String fingerprintsJson) { this.fingerprintsJson = fingerprintsJson; }
    public int getFindingCount() { return findingCount; }
    public void setFindingCount(int findingCount) { this.findingCount = findingCount; }
    public String getLockedBy() { return lockedBy; }
    public void setLockedBy(String lockedBy) { this.lockedBy = lockedBy; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
