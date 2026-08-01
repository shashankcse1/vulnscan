package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 60 — tracked Fix-PR lifecycle row. */
@Entity
@Table(name = "auto_pr_prs")
public class AutoPrPrEntity {
    @Id
    private UUID id;
    private UUID runId;
    private UUID tenantId;
    private UUID scanJobId;
    @Column(nullable = false, length = 255)
    private String ownerRepo;
    @Column(length = 255)
    private String branch;
    @Column(length = 128)
    private String baseBranch;
    @Column(length = 1024)
    private String prUrl;
    private Integer prNumber;
    @Column(nullable = false, length = 32)
    private String state;
    private boolean dryRun = true;
    @Column(length = 4096)
    private String findingIdsJson;
    private Integer findingsClosed;
    private Instant mergedAt;
    private Instant lastSyncedAt;
    @Column(length = 1024)
    private String lastSyncDetail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getRunId() { return runId; }
    public void setRunId(UUID runId) { this.runId = runId; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getScanJobId() { return scanJobId; }
    public void setScanJobId(UUID scanJobId) { this.scanJobId = scanJobId; }
    public String getOwnerRepo() { return ownerRepo; }
    public void setOwnerRepo(String ownerRepo) { this.ownerRepo = ownerRepo; }
    public String getBranch() { return branch; }
    public void setBranch(String branch) { this.branch = branch; }
    public String getBaseBranch() { return baseBranch; }
    public void setBaseBranch(String baseBranch) { this.baseBranch = baseBranch; }
    public String getPrUrl() { return prUrl; }
    public void setPrUrl(String prUrl) { this.prUrl = prUrl; }
    public Integer getPrNumber() { return prNumber; }
    public void setPrNumber(Integer prNumber) { this.prNumber = prNumber; }
    public String getState() { return state; }
    public void setState(String state) { this.state = state; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public String getFindingIdsJson() { return findingIdsJson; }
    public void setFindingIdsJson(String findingIdsJson) { this.findingIdsJson = findingIdsJson; }
    public Integer getFindingsClosed() { return findingsClosed; }
    public void setFindingsClosed(Integer findingsClosed) { this.findingsClosed = findingsClosed; }
    public Instant getMergedAt() { return mergedAt; }
    public void setMergedAt(Instant mergedAt) { this.mergedAt = mergedAt; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public String getLastSyncDetail() { return lastSyncDetail; }
    public void setLastSyncDetail(String lastSyncDetail) { this.lastSyncDetail = lastSyncDetail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
